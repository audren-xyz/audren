/**
 * Canonical Audren v2 key derivation (`audren/pq1/*`), Mode 1 `SelectiveDisclosureProof`,
 * Mode 2 read-only `FullViewingKey` (`spendPk`, `nk`, `xwingSeed`), deterministic Ed25519
 * `DefiSessionKeypair`, and `audren:` Payment URI codec matching `crates/client/src/keys.rs`
 * byte-for-byte.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { MAX_BUNDLES } from './constants.js';
import { encodePaymentId } from './crypto.js';
import type { SiblingRecord } from './layout.js';
import {
  base58Encode,
  formatAudrenAddress,
  formatAudrenFullAddress,
  parseAudrenAddress,
  toPubkeyBytes,
} from './pda.js';
import {
  computeDepositBundle,
  computeDepositUserPre,
  computeExecBundle,
  computeExecOutPre,
  computeExecPre,
  computeExecRfdPre,
  computeNoteCommitment,
  computePair01Nf,
  computeTransactBundle,
  deriveAssetId,
  deriveNullifierKey,
  deriveSpendPk,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
  maskToFrBe,
} from './poseidon.js';
import { computeKemKeyHash, xwingPublicKeyFromSeed } from './xwing.js';

const utf8Encoder = new TextEncoder();
const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

export const HKDF_SALT_ROOT = 'audren/pq1/root';
export const HKDF_INFO_SPEND_SK = 'audren/pq1/spend_sk';
export const HKDF_INFO_XWING_SEED = 'audren/pq1/xwing_sk';
export const HKDF_SALT_SUBACCOUNT = 'audren/pq1/subaccount';
export const HKDF_SALT_DEFI_SESSION = 'audren/pq1/defi_session';

export interface AudrenKeys {
  spendSk: bigint;
  spendSkBytes: Uint8Array;
  spendPk: bigint;
  spendPkBytes: Uint8Array;
  nk: bigint;
  nkBytes: Uint8Array;
  xwingSeed: Uint8Array;
  xwingPk: Uint8Array;
  kemKeyHash: Uint8Array;
  /** Compact v2 `aud1...` address (114 chars; requires `KemKeyRegistry` lookup for 3rd-party senders). */
  shortAddress: string;
  /** Self-contained zero-RPC v2 `audpq1...` address (embeds full 1,216 B X-Wing PK). */
  fullAddress: string;
  /** Alias for `shortAddress`. */
  address: string;
}

export interface FullViewingKey {
  spendPk: Uint8Array; // 32 B
  nk: Uint8Array; // 32 B (redacted)
  xwingSeed: Uint8Array; // 32 B (redacted)
}

export interface DefiSessionKeypair {
  protocolTag: string;
  sessionNonce: bigint;
  secretKey: Uint8Array; // 32 B Ed25519 seed (redacted)
  pubkey: Uint8Array; // 32 B
  pubkeyBase58: string;
}

export interface SelectiveDisclosureProof {
  recipientSpendPk: Uint8Array; // 32 B
  mint: Uint8Array; // 32 B
  amount: bigint;
  tweak: Uint8Array; // 32 B
  effectiveBlinding: Uint8Array; // 32 B
  stealthOwner: Uint8Array; // 32 B
  commitment: Uint8Array; // 32 B
  bundleIndex: bigint;
  slotInBundle: number;
}

export interface AudrenPaymentUriParams {
  address: string;
  amount?: bigint;
  mint?: string;
  memo?: string;
}

export interface ParsedAudrenPaymentUri {
  address: string;
  spendPk: Uint8Array;
  kemKeyHash: Uint8Array;
  xwingPk: Uint8Array | null;
  amount: bigint | null;
  mint: string | null;
  memo: string | null;
  paymentId: Uint8Array | null;
}

const NODE_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

function attachSecretRedaction<T extends object>(
  obj: T,
  secretKeys: ReadonlyArray<keyof T>,
  summary: () => Record<string, unknown>,
  label: string,
): T {
  for (const key of secretKeys) {
    const value = obj[key];
    Object.defineProperty(obj, key, {
      value,
      enumerable: false,
      writable: true,
      configurable: true,
    });
  }
  Object.defineProperty(obj, 'toJSON', {
    value: () => summary(),
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(obj, NODE_INSPECT_CUSTOM, {
    value: () => `${label} ${JSON.stringify(summary())}`,
    enumerable: false,
    configurable: true,
  });
  return obj;
}

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) {
    throw new RangeError(`u32 out of range: ${n}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

function u64le(n: bigint): Uint8Array {
  if (typeof n !== 'bigint' || n < 0n || n > U64_MAX) {
    throw new RangeError(`u64 out of range: ${String(n)}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function deriveKeysFromSeed(seed32: Uint8Array): AudrenKeys {
  if (!(seed32 instanceof Uint8Array) || seed32.byteLength !== 32) {
    throw new RangeError('Master seed must be a 32-byte Uint8Array');
  }
  const salt = utf8Encoder.encode(HKDF_SALT_ROOT);
  const spendRaw = hkdf(sha256, seed32, salt, utf8Encoder.encode(HKDF_INFO_SPEND_SK), 32);
  let spendSkBytes: Uint8Array;
  let spendSk: bigint;
  try {
    spendSkBytes = maskToFrBe(spendRaw);
    spendSk = frFromBeBytesStrict(spendSkBytes);
    if (spendSk === 0n) {
      spendSkBytes[31] = 1;
      spendSk = 1n;
    }
  } finally {
    spendRaw.fill(0);
  }
  const xwingSeed = hkdf(sha256, seed32, salt, utf8Encoder.encode(HKDF_INFO_XWING_SEED), 32);
  const spendPk = deriveSpendPk(spendSk);
  const nk = deriveNullifierKey(spendSk);
  const spendPkBytes = frToBeBytes(spendPk);
  const nkBytes = frToBeBytes(nk);
  const xwingPk = xwingPublicKeyFromSeed(xwingSeed);
  const kemKeyHash = computeKemKeyHash(xwingPk);
  const shortAddress = formatAudrenAddress(spendPkBytes, kemKeyHash);
  const fullAddress = formatAudrenFullAddress(spendPkBytes, xwingPk);

  return attachSecretRedaction(
    {
      spendSk,
      spendSkBytes,
      spendPk,
      spendPkBytes,
      nk,
      nkBytes,
      xwingSeed,
      xwingPk,
      kemKeyHash,
      shortAddress,
      fullAddress,
      address: shortAddress,
    },
    ['spendSk', 'spendSkBytes', 'nk', 'nkBytes', 'xwingSeed'],
    () => ({
      shortAddress,
      fullAddressLen: fullAddress.length,
      spendSk: '[REDACTED]',
      nk: '[REDACTED]',
      xwingSeed: '[REDACTED]',
    }),
    'AudrenKeys',
  );
}

export function deriveSubaccountKeys(masterSeed32: Uint8Array, index: number): AudrenKeys {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32) {
    throw new RangeError('Master seed must be a 32-byte Uint8Array');
  }
  const subSeed = hkdf(
    sha256,
    masterSeed32,
    utf8Encoder.encode(HKDF_SALT_SUBACCOUNT),
    u32le(index),
    32,
  );
  try {
    return deriveKeysFromSeed(subSeed);
  } finally {
    subSeed.fill(0);
  }
}

export function exportFullViewingKey(keysOrSeed: AudrenKeys | Uint8Array): FullViewingKey {
  const keys = keysOrSeed instanceof Uint8Array ? deriveKeysFromSeed(keysOrSeed) : keysOrSeed;
  const fvk: FullViewingKey = {
    spendPk: new Uint8Array(keys.spendPkBytes),
    nk: new Uint8Array(keys.nkBytes),
    xwingSeed: new Uint8Array(keys.xwingSeed),
  };
  return attachSecretRedaction(
    fvk,
    ['nk', 'xwingSeed'],
    () => ({
      spendPkLen: fvk.spendPk.byteLength,
      nk: '[REDACTED]',
      xwingSeed: '[REDACTED]',
    }),
    'FullViewingKey',
  );
}

export function exportSubaccountFullViewingKey(
  masterSeed32: Uint8Array,
  index: number,
): FullViewingKey {
  return exportFullViewingKey(deriveSubaccountKeys(masterSeed32, index));
}

export function deriveDefiSessionKeypair(
  keysOrSeed: AudrenKeys | Uint8Array,
  protocolTag: string,
  sessionNonce: bigint | number,
): DefiSessionKeypair {
  if (typeof protocolTag !== 'string') {
    throw new RangeError('protocolTag must be a 1..=64 UTF-8 byte string');
  }
  const tagBytes = utf8Encoder.encode(protocolTag);
  if (tagBytes.byteLength === 0 || tagBytes.byteLength > 64) {
    throw new RangeError('protocolTag must be 1..=64 UTF-8 bytes');
  }
  let nonce: bigint;
  if (typeof sessionNonce === 'number') {
    if (!Number.isSafeInteger(sessionNonce) || sessionNonce < 0) {
      throw new RangeError('sessionNonce number must be a non-negative safe integer (use bigint for > 2^53 - 1)');
    }
    nonce = BigInt(sessionNonce);
  } else if (typeof sessionNonce === 'bigint') {
    if (sessionNonce < 0n || sessionNonce > U64_MAX) {
      throw new RangeError('sessionNonce bigint must be in 0..=2^64-1');
    }
    nonce = sessionNonce;
  } else {
    throw new RangeError('sessionNonce must be a non-negative safe integer or u64 bigint');
  }
  const keys = keysOrSeed instanceof Uint8Array ? deriveKeysFromSeed(keysOrSeed) : keysOrSeed;
  const info = new Uint8Array(tagBytes.byteLength + 1 + 8);
  info.set(tagBytes, 0);
  info[tagBytes.byteLength] = 0;
  info.set(u64le(nonce), tagBytes.byteLength + 1);

  const secretKey = hkdf(
    sha256,
    keys.spendSkBytes,
    utf8Encoder.encode(HKDF_SALT_DEFI_SESSION),
    info,
    32,
  );
  const pubkey = ed25519.getPublicKey(secretKey);
  const pubkeyBase58 = base58Encode(pubkey);

  return attachSecretRedaction(
    { protocolTag, sessionNonce: nonce, secretKey, pubkey, pubkeyBase58 },
    ['secretKey'],
    () => ({ protocolTag, sessionNonce: nonce.toString(), pubkeyBase58, secretKey: '[REDACTED]' }),
    'DefiSessionKeypair',
  );
}

// =============================================================================
// Payment URI (`audren:<aud1...|audpq1...>?amount=...&mint=...&memo=...`)
// =============================================================================

function encodeRfc3986Component(input: string): string {
  // Match Rust `percent_encode_uri_component` byte-for-byte: keep ONLY RFC 3986 unreserved
  // bytes [A-Za-z0-9-_.~] unencoded (so `'`, `!`, `(`, `)`, `*` encode as `%27`, etc.).
  return encodeURIComponent(input).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`,
  );
}

export function buildAudrenPaymentUri(params: AudrenPaymentUriParams): string {
  const parsed = parseAudrenAddress(params.address);
  const parts: string[] = [];
  if (params.amount !== undefined) {
    if (typeof params.amount !== 'bigint' || params.amount <= 0n || params.amount > U64_MAX) {
      throw new RangeError('amount must be a positive u64 bigint');
    }
    parts.push(`amount=${params.amount.toString()}`);
  }
  if (params.mint !== undefined) {
    const canonicalMint = base58Encode(toPubkeyBytes(params.mint));
    parts.push(`mint=${canonicalMint}`);
  }
  if (params.memo !== undefined) {
    encodePaymentId(params.memo); // validate strictly
    parts.push(`memo=${encodeRfc3986Component(params.memo)}`);
  }
  return parts.length > 0 ? `audren:${parsed.encoded}?${parts.join('&')}` : `audren:${parsed.encoded}`;
}

export function parseAudrenPaymentUri(uri: string): ParsedAudrenPaymentUri {
  if (typeof uri !== 'string' || utf8Encoder.encode(uri).byteLength > 4_096) {
    throw new Error('Invalid audren: payment URI');
  }
  // Trim ONLY ASCII whitespace [ \t\r\n] identically to Rust so BOM (U+FEFF) and non-ASCII
  // whitespace are rejected consistently across all 4 SDKs.
  const trimmed = uri.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  if (trimmed.length === 0 || !trimmed.toLowerCase().startsWith('audren:')) {
    throw new Error('Payment URI must start with audren:');
  }
  const body = trimmed.slice('audren:'.length);
  if (body.startsWith('//')) {
    throw new Error('Unexpected // in audren: payment URI');
  }
  if (body.includes('#')) {
    throw new Error('Payment URI must not contain a raw # fragment');
  }
  const qIdx = body.indexOf('?');
  const addrPart = qIdx >= 0 ? body.slice(0, qIdx) : body;
  const queryPart = qIdx >= 0 ? body.slice(qIdx + 1) : null;
  const parsedAddr = parseAudrenAddress(addrPart);

  let amount: bigint | null = null;
  let mint: string | null = null;
  let memo: string | null = null;
  let paymentId: Uint8Array | null = null;

  if (queryPart !== null) {
    if (queryPart.length === 0) {
      throw new Error('Empty query string in audren: URI');
    }
    const seen = new Set<string>();
    for (const pair of queryPart.split('&')) {
      if (pair.length === 0) {
        throw new Error('Empty query parameter in audren: URI');
      }
      const eq = pair.indexOf('=');
      if (eq <= 0) throw new Error('Malformed query parameter in audren: URI');
      const k = pair.slice(0, eq);
      const rawVal = pair.slice(eq + 1);
      if (seen.has(k)) throw new Error('Duplicate query parameter in audren: URI');
      seen.add(k);
      const val = decodeURIComponent(rawVal);
      if (k === 'amount') {
        if (!/^[1-9][0-9]*$/.test(val)) throw new Error('Invalid amount in audren: URI');
        const a = BigInt(val);
        if (a > U64_MAX) throw new Error('amount exceeds u64 in audren: URI');
        amount = a;
      } else if (k === 'mint') {
        if (val !== val.trim() || val.length === 0) {
          throw new Error('Invalid mint in audren: URI');
        }
        mint = base58Encode(toPubkeyBytes(val));
      } else if (k === 'memo') {
        paymentId = encodePaymentId(val);
        memo = val;
      } else {
        throw new Error('Unsupported query parameter in audren: URI');
      }
    }
  }

  return {
    address: parsedAddr.encoded,
    spendPk: parsedAddr.spendPk,
    kemKeyHash: parsedAddr.kemKeyHash,
    xwingPk: parsedAddr.kind === 'full' ? parsedAddr.xwingPk : null,
    amount,
    mint,
    memo,
    paymentId,
  };
}

// =============================================================================
// Mode 1 SelectiveDisclosureProof Verification
// =============================================================================

export function verifySelectiveDisclosureFieldConsistency(proof: SelectiveDisclosureProof): boolean {
  try {
    if (proof.amount <= 0n || proof.amount > U64_MAX) return false;
    if (proof.bundleIndex < 0n || proof.bundleIndex >= MAX_BUNDLES) return false;
    if (!Number.isInteger(proof.slotInBundle) || proof.slotInBundle < 0 || proof.slotInBundle > 3) {
      return false;
    }
    if (proof.mint.byteLength !== 32) return false;
    const spk = frFromBeBytesStrict(proof.recipientSpendPk);
    const tw = frFromBeBytesStrict(proof.tweak);
    const bl = frFromBeBytesStrict(proof.effectiveBlinding);
    const stealth = deriveStealthOwner(spk, tw);
    if (!bytesEqual(frToBeBytes(stealth), proof.stealthOwner)) return false;
    const assetId = deriveAssetId(proof.mint);
    const cm = computeNoteCommitment(stealth, assetId, proof.amount, bl);
    return bytesEqual(frToBeBytes(cm), proof.commitment);
  } catch {
    return false;
  }
}

export function verifySelectiveDisclosureAgainstOnchainBundle(
  proof: SelectiveDisclosureProof,
  bundleLeafBe32: Uint8Array,
  siblingRecord?: SiblingRecord | null,
): boolean {
  if (!verifySelectiveDisclosureFieldConsistency(proof)) return false;
  try {
    const leafFr = frFromBeBytesStrict(bundleLeafBe32);
    const stealth = frFromBeBytesStrict(proof.stealthOwner);
    const bl = frFromBeBytesStrict(proof.effectiveBlinding);
    const cm = frFromBeBytesStrict(proof.commitment);
    const assetId = deriveAssetId(proof.mint);

    if (!siblingRecord) {
      if (proof.slotInBundle !== 0) return false;
      const userPre = computeDepositUserPre(stealth, bl);
      return computeDepositBundle(userPre, assetId, proof.amount, proof.bundleIndex) === leafFr;
    }

    if (siblingRecord.kind === 'transact') {
      const c0 = frFromBeBytesStrict(siblingRecord.cm0);
      const c1 = frFromBeBytesStrict(siblingRecord.cm1);
      const c2 = frFromBeBytesStrict(siblingRecord.cm2);
      const nf0 = frFromBeBytesStrict(siblingRecord.nf0);
      if (computeTransactBundle(c0, c1, c2, nf0) !== leafFr) return false;
      if (proof.slotInBundle === 0) return cm === c0;
      if (proof.slotInBundle === 1) return cm === c1;
      if (proof.slotInBundle === 2) return cm === c2;
      return false;
    }

    // ExecViaEscrow
    if (siblingRecord.bundleIndex !== proof.bundleIndex) return false;
    const c0 = frFromBeBytesStrict(siblingRecord.cm0);
    const c1 = frFromBeBytesStrict(siblingRecord.cm1);
    const op = frFromBeBytesStrict(siblingRecord.outPre);
    const rp = frFromBeBytesStrict(siblingRecord.rfdPre);
    const nf0 = frFromBeBytesStrict(siblingRecord.nf0);
    const pair01Nf = computePair01Nf(c0, c1, nf0);
    const ep = computeExecPre(pair01Nf, op, rp);
    if (
      computeExecBundle(ep, siblingRecord.actualOut, siblingRecord.netRefund, proof.bundleIndex) !==
      leafFr
    ) {
      return false;
    }
    if (proof.slotInBundle === 0) return cm === c0;
    if (proof.slotInBundle === 1) return cm === c1;
    if (proof.slotInBundle === 2) {
      return proof.amount === siblingRecord.actualOut && computeExecOutPre(stealth, assetId, bl) === op;
    }
    if (proof.slotInBundle === 3) {
      return (
        proof.amount === siblingRecord.netRefund && computeExecRfdPre(stealth, assetId, bl) === rp
      );
    }
    return false;
  } catch {
    return false;
  }
}
