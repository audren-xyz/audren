/**
 * Canonical Audren key derivation, Mode 1 `SelectiveDisclosureProof`,
 * Mode 2 read-only `FullViewingKey` (`spendPk`, `nk`, `viewSk`, `viewPk`),
 * and deterministic `DefiSessionKeypair` matching `crates/client/src/keys.rs` byte-for-byte.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { NUM_LANES } from './constants.js';
import { MAX_LEAVES_PER_LANE } from './layout.js';
import { base58Encode, formatAudrenAddress, parseAudrenAddress, toPubkeyBytes } from './pda.js';
import { decodePaymentIdUtf8, encodePaymentId, formatPaymentId, isZeroPaymentId, validateNk } from './crypto.js';
import {
  bytes32ToFrMasked,
  computeNoteCommitment,
  computeRealNullifier,
  deriveAssetId,
  deriveNullifierKey,
  deriveSpendPk,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
} from './poseidon.js';

const utf8Encoder = new TextEncoder();
const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

export interface AudrenKeys {
  spendSk: bigint;
  spendSkBytes: Uint8Array;
  spendPk: bigint;
  spendPkBytes: Uint8Array;
  nk: bigint;
  nkBytes: Uint8Array;
  viewSk: Uint8Array;
  viewPk: Uint8Array;
  address: string;
}

export interface FullViewingKey {
  spendPk: Uint8Array;
  nk: Uint8Array;
  viewSk: Uint8Array;
  viewPk: Uint8Array;
}

/**
 * Deterministic Solana Ed25519 keypair for stateful account-bound DeFi protocols
 * (borrowing, perp margin, CLMM positions).
 *
 * **Privacy boundary:** Each `sessionIndex` is a pseudonymous Solana wallet unlinkable to the
 * user's primary public wallet or other sessions when funded via relayed `Transact` Withdraw
 * and swept back via zero-dust `Deposit` (`DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT`).
 * All positions and transactions executed BY that session wallet on external DeFi protocols remain
 * public on Solana.
 */
export interface DefiSessionKeypair {
  sessionIndex: number;
  secretSeed: Uint8Array;
  pubkey: Uint8Array;
  pubkeyBase58: string;
}

export interface SelectiveDisclosureProof {
  poolId: number;
  laneId: number;
  leafIndex: bigint;
  stealthOwner: Uint8Array;
  mint: Uint8Array;
  amount: bigint;
  blinding: Uint8Array;
  commitment: Uint8Array;
}

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) {
    throw new RangeError(`u32 value out of range (expected 0..=${U32_MAX}), got ${n}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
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

export function deriveKeysFromSeed(seed32: Uint8Array): AudrenKeys {
  if (!(seed32 instanceof Uint8Array) || seed32.byteLength !== 32) {
    throw new RangeError(
      `Master seed must be 32 bytes (Uint8Array), got ${seed32 instanceof Uint8Array ? seed32.byteLength : String(seed32)}`,
    );
  }
  const salt = utf8Encoder.encode('audren/v1/root');
  const spendRaw = hkdf(sha256, seed32, salt, utf8Encoder.encode('audren/v1/spend_sk'), 32);
  let spendSk: bigint;
  try {
    spendSk = bytes32ToFrMasked(spendRaw);
  } finally {
    spendRaw.fill(0);
  }
  const spendPk = deriveSpendPk(spendSk);
  const nk = deriveNullifierKey(spendSk);

  const viewSk = hkdf(sha256, seed32, salt, utf8Encoder.encode('audren/v1/view_sk'), 32);
  const viewPk = x25519.getPublicKey(viewSk);

  const spendSkBytes = frToBeBytes(spendSk);
  const spendPkBytes = frToBeBytes(spendPk);
  const nkBytes = frToBeBytes(nk);
  const address = formatAudrenAddress(spendPkBytes, viewPk);

  return attachSecretRedaction(
    {
      spendSk,
      spendSkBytes,
      spendPk,
      spendPkBytes,
      nk,
      nkBytes,
      viewSk,
      viewPk,
      address,
    },
    ['spendSk', 'spendSkBytes', 'nk', 'nkBytes', 'viewSk'],
    () => ({ address, spendSk: '[REDACTED]', nk: '[REDACTED]', viewSk: '[REDACTED]' }),
    'AudrenKeys',
  );
}

export function deriveSubaccountKeys(masterSeed32: Uint8Array, accountIndex: number): AudrenKeys {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32) {
    throw new RangeError(
      `Master seed must be 32 bytes (Uint8Array), got ${masterSeed32 instanceof Uint8Array ? masterSeed32.byteLength : String(masterSeed32)}`,
    );
  }
  if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > U32_MAX) {
    throw new RangeError(`accountIndex must be a u32 integer in 0..=${U32_MAX}, got ${accountIndex}`);
  }
  if (accountIndex === 0) return deriveKeysFromSeed(masterSeed32);
  const child = hkdf(
    sha256,
    masterSeed32,
    utf8Encoder.encode('audren/v1/subaccount'),
    u32le(accountIndex),
    32,
  );
  try {
    return deriveKeysFromSeed(child);
  } finally {
    child.fill(0);
  }
}

/**
 * Derive a read-only Mode 2 `FullViewingKey` scoped strictly to HD sub-account `accountIndex`
 * (e.g. `#2 Merchant` or `#3 Payroll`), keeping the master seed and spend keys strictly offline.
 */
export function exportSubaccountFullViewingKey(
  masterSeed32: Uint8Array,
  accountIndex: number,
): FullViewingKey {
  const keys = deriveSubaccountKeys(masterSeed32, accountIndex);
  try {
    return exportFullViewingKey(keys);
  } finally {
    keys.spendSkBytes.fill(0);
    keys.nkBytes.fill(0);
    keys.viewSk.fill(0);
  }
}

export interface AudrenPaymentUriParams {
  /** Recipient BIP-350 Bech32m `aud1...` stealth meta-address. */
  address: string;
  /** Optional SPL / Token-2022 / WSOL mint (Base58 or 32-byte pubkey). */
  mint?: string | Uint8Array;
  /** Optional requested amount in atomic base units (`1..=2^64-1`). */
  amount?: bigint | number | string;
  /** Optional encrypted payment memo / invoice reference (`<= 14` UTF-8 bytes, `0x...` hex, or `Uint8Array`). */
  paymentId?: string | Uint8Array;
  /** Optional short display label (`<= 64` chars, non-encrypted UI context only). */
  label?: string;
}

export interface ParsedAudrenPaymentUri {
  address: string;
  mint?: string;
  amount?: bigint;
  /** Canonical 14-byte `payment_id` ready for `encryptNoteMemo(..., paymentId)`. */
  paymentIdBytes?: Uint8Array;
  /** Human-readable UTF-8 label or `0x...` hex representation of `paymentIdBytes`. */
  paymentIdDisplay?: string;
  label?: string;
}

function parseOptionalPositiveU64(raw: bigint | number | string): bigint {
  let v: bigint;
  if (typeof raw === 'bigint') {
    v = raw;
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) {
      throw new RangeError(`amount must be a safe integer, got ${String(raw)}`);
    }
    v = BigInt(raw);
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new RangeError(`amount must be a non-negative base-unit integer, got ${trimmed}`);
    }
    const stripped = trimmed.replace(/^0+/, '');
    if (stripped.length === 0 || stripped.length > 20) {
      throw new RangeError(`amount must be in 1..=2^64-1, got ${trimmed}`);
    }
    v = BigInt(stripped);
  } else {
    throw new RangeError(`amount must be a non-negative base-unit integer, got ${String(raw)}`);
  }
  if (v <= 0n || v > U64_MAX) {
    throw new RangeError(`amount must be in 1..=2^64-1, got ${v.toString()}`);
  }
  return v;
}

function bytesToHex28(bytes: Uint8Array): string {
  let hex = '0x';
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Build a canonical shielded payment request / invoice URI:
 * `audren:<aud1...>?mint=...&amount=...&paymentId=...&label=...`
 *
 * Strictly validates the `aud1...` address checksum & curve points, optional mint pubkey,
 * optional u64 base-unit amount, and optional `<= 14 B` encrypted `paymentId`.
 */
export function buildAudrenPaymentUri(params: AudrenPaymentUriParams): string {
  if (!params || typeof params !== 'object') {
    throw new RangeError('buildAudrenPaymentUri requires a params object');
  }
  const rawAddress = typeof params.address === 'string' ? params.address.trim() : '';
  const parsedAddr = parseAudrenAddress(rawAddress);
  const address = formatAudrenAddress(parsedAddr.spendPk, parsedAddr.viewPk);
  const qs = new URLSearchParams();
  if (params.mint !== undefined) {
    qs.set('mint', base58Encode(toPubkeyBytes(params.mint)));
  }
  if (params.amount !== undefined) {
    qs.set('amount', parseOptionalPositiveU64(params.amount).toString());
  }
  if (params.paymentId !== undefined) {
    const pid = encodePaymentId(params.paymentId);
    if (!isZeroPaymentId(pid)) {
      const utf8 = decodePaymentIdUtf8(pid);
      // Serialize UTF-8 memos that begin with 0x/0X or contain leading/trailing whitespace as
      // canonical 0x hex so `parseAudrenPaymentUri(buildAudrenPaymentUri(x))` is always lossless.
      const encodedParam =
        utf8 !== null && !/^0x/i.test(utf8) && utf8 === utf8.trim()
          ? utf8
          : bytesToHex28(pid);
      qs.set('paymentId', encodedParam);
    }
  }
  if (params.label !== undefined) {
    if (typeof params.label !== 'string') {
      throw new RangeError('label must be a string');
    }
    const cleanLabel = params.label.trim();
    if (cleanLabel.length > 64 || /[\x00-\x1f\x7f]/.test(cleanLabel)) {
      throw new RangeError('label must be <= 64 printable characters');
    }
    if (cleanLabel.length > 0) {
      qs.set('label', cleanLabel);
    }
  }
  const query = qs.toString();
  return query ? `audren:${address}?${query}` : `audren:${address}`;
}

/**
 * Parse either a native `audren:<aud1...>?...` payment URI or a web deep-link
 * (`https://audren.xyz/demo/?to=<aud1...>&memo=...&amount=...&mint=...`).
 * Strictly validates the `aud1...` address, mint, amount, and 14-byte `paymentId`.
 */
export function parseAudrenPaymentUri(rawInput: string): ParsedAudrenPaymentUri {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    throw new RangeError('Payment URI must be a non-empty string');
  }
  const trimmed = rawInput.trim();
  let rawAddress = '';
  let params: URLSearchParams;

  if (/^audren:/i.test(trimmed)) {
    const withoutFrag = trimmed.split('#', 1)[0]!;
    const rest = withoutFrag.slice('audren:'.length).replace(/^\/\//, '');
    const qIdx = rest.indexOf('?');
    rawAddress = (qIdx >= 0 ? rest.slice(0, qIdx) : rest).trim();
    params = new URLSearchParams(qIdx >= 0 ? rest.slice(qIdx + 1) : '');
  } else if (/^https?:\/\//i.test(trimmed)) {
    let u: URL;
    try {
      u = new URL(trimmed);
    } catch {
      throw new RangeError('Invalid payment link URL');
    }
    rawAddress = (u.searchParams.get('to') ?? u.searchParams.get('address') ?? '').trim();
    params = u.searchParams;
  } else {
    throw new RangeError('Payment URI must start with audren: or https://');
  }

  const getSingleParam = (name: string): string | undefined => {
    const all = params.getAll(name);
    if (all.length > 1) {
      throw new RangeError(`Duplicate "${name}" parameter in Audren payment URI`);
    }
    return all[0]?.trim() || undefined;
  };

  if (/^https?:\/\//i.test(trimmed)) {
    const toVals = params.getAll('to');
    const addrVals = params.getAll('address');
    if (toVals.length > 1 || addrVals.length > 1 || (toVals.length > 0 && addrVals.length > 0)) {
      throw new RangeError('Duplicate recipient address parameter in Audren payment URI');
    }
  }

  const parsedAddr = parseAudrenAddress(rawAddress);
  const address = formatAudrenAddress(parsedAddr.spendPk, parsedAddr.viewPk);
  const out: ParsedAudrenPaymentUri = { address };

  const mintRaw = getSingleParam('mint');
  if (mintRaw) {
    out.mint = base58Encode(toPubkeyBytes(mintRaw));
  }
  const amountRaw = getSingleParam('amount');
  if (amountRaw) {
    out.amount = parseOptionalPositiveU64(amountRaw);
  }
  const pidVals = params.getAll('paymentId');
  const memoVals = params.getAll('memo');
  const pidTrimmed = pidVals[0]?.trim() || '';
  const memoTrimmed = memoVals[0]?.trim() || '';
  if (pidVals.length > 1 || memoVals.length > 1 || (pidTrimmed && memoTrimmed)) {
    throw new RangeError('Duplicate paymentId/memo parameter in Audren payment URI');
  }
  const pidParam = pidTrimmed || memoTrimmed;
  if (pidParam) {
    const pid = encodePaymentId(pidParam);
    if (!isZeroPaymentId(pid)) {
      out.paymentIdBytes = pid;
      out.paymentIdDisplay = formatPaymentId(pid) ?? undefined;
    }
  }
  const labelRaw = getSingleParam('label');
  if (labelRaw) {
    if (labelRaw.length > 64 || /[\x00-\x1f\x7f]/.test(labelRaw)) {
      throw new RangeError('Payment URI label must be <= 64 printable characters');
    }
    out.label = labelRaw;
  }
  return out;
}

export function exportFullViewingKey(keys: AudrenKeys): FullViewingKey {
  if (
    !keys ||
    typeof keys !== 'object' ||
    !(keys.spendPkBytes instanceof Uint8Array) ||
    keys.spendPkBytes.byteLength !== 32 ||
    !(keys.nkBytes instanceof Uint8Array) ||
    keys.nkBytes.byteLength !== 32 ||
    !(keys.viewSk instanceof Uint8Array) ||
    keys.viewSk.byteLength !== 32 ||
    !(keys.viewPk instanceof Uint8Array) ||
    keys.viewPk.byteLength !== 32
  ) {
    throw new RangeError('keys must provide 32-byte Uint8Array spendPkBytes, nkBytes, viewSk, and viewPk');
  }
  validateNk(keys.nkBytes);
  const address = formatAudrenAddress(keys.spendPkBytes, keys.viewPk);
  return attachSecretRedaction(
    {
      spendPk: new Uint8Array(keys.spendPkBytes),
      nk: new Uint8Array(keys.nkBytes),
      viewSk: new Uint8Array(keys.viewSk),
      viewPk: new Uint8Array(keys.viewPk),
    },
    ['nk', 'viewSk'],
    () => ({ address, nk: '[REDACTED]', viewSk: '[REDACTED]' }),
    'FullViewingKey',
  );
}

export function deriveDefiSessionKeypair(
  masterSeed32: Uint8Array,
  sessionIndex: number,
): DefiSessionKeypair {
  if (!(masterSeed32 instanceof Uint8Array) || masterSeed32.byteLength !== 32) {
    throw new RangeError(
      `Master seed must be 32 bytes (Uint8Array), got ${masterSeed32 instanceof Uint8Array ? masterSeed32.byteLength : String(masterSeed32)}`,
    );
  }
  if (!Number.isInteger(sessionIndex) || sessionIndex < 0 || sessionIndex > U32_MAX) {
    throw new RangeError(`sessionIndex must be a u32 integer in 0..=${U32_MAX}, got ${sessionIndex}`);
  }
  const secretSeed = hkdf(
    sha256,
    masterSeed32,
    utf8Encoder.encode('audren/v1/defi_session'),
    u32le(sessionIndex),
    32,
  );
  const pubkey = ed25519.getPublicKey(secretSeed);
  const pubkeyBase58 = base58Encode(pubkey);
  return attachSecretRedaction(
    {
      sessionIndex,
      secretSeed,
      pubkey,
      pubkeyBase58,
    },
    ['secretSeed'],
    () => ({ sessionIndex, pubkeyBase58, secretSeed: '[REDACTED]' }),
    'DefiSessionKeypair',
  );
}

export function fvkStealthOwner(fvk: FullViewingKey, tweak: bigint): bigint {
  if (!fvk || typeof fvk !== 'object') {
    throw new RangeError('fvk must be an object');
  }
  return deriveStealthOwner(frFromBeBytesStrict(fvk.spendPk), tweak);
}

export function fvkRealNullifier(
  fvk: FullViewingKey,
  noteCm: bigint,
  globalLeafIndex: bigint,
): Uint8Array {
  if (!fvk || typeof fvk !== 'object') {
    throw new RangeError('fvk must be an object');
  }
  validateNk(fvk.nk);
  return frToBeBytes(computeRealNullifier(frFromBeBytesStrict(fvk.nk), noteCm, globalLeafIndex));
}

/**
 * Verify a Mode 1 per-transaction `SelectiveDisclosureProof` against an on-chain
 * `SubtreePage` leaf commitment in 1 Poseidon hash (reveals zero keys).
 *
 * Note: Mode 1 proves commitment preimage opening (`mint` + `amount` at a leaf), not exclusive
 * recipient ownership (any party who knows the opening preimage, such as the sender or a public
 * observer of `Deposit`/`ExecViaEscrow`, can construct the same opening).
 *
 * Enforces strict field bounds (`0 <= amount <= u64::MAX`, `0 <= leafIndex < MAX_LEAVES_PER_LANE`,
 * valid `u32` `poolId`, `0 <= laneId < NUM_LANES`, exact 32-byte arrays) so modular field aliasing
 * (`amount + k * r`) is unconditionally rejected.
 */
export function verifySelectiveDisclosureProof(
  proof: SelectiveDisclosureProof,
  onchainSubtreeLeaf: Uint8Array,
): boolean {
  if (
    !proof ||
    typeof proof !== 'object' ||
    !(onchainSubtreeLeaf instanceof Uint8Array) ||
    !(proof.stealthOwner instanceof Uint8Array) ||
    !(proof.mint instanceof Uint8Array) ||
    !(proof.blinding instanceof Uint8Array) ||
    !(proof.commitment instanceof Uint8Array) ||
    onchainSubtreeLeaf.byteLength !== 32 ||
    proof.stealthOwner.byteLength !== 32 ||
    proof.mint.byteLength !== 32 ||
    proof.blinding.byteLength !== 32 ||
    proof.commitment.byteLength !== 32
  ) {
    return false;
  }
  if (!Number.isInteger(proof.poolId) || proof.poolId < 0 || proof.poolId > U32_MAX) {
    return false;
  }
  if (!Number.isInteger(proof.laneId) || proof.laneId < 0 || proof.laneId >= NUM_LANES) {
    return false;
  }
  if (
    typeof proof.leafIndex !== 'bigint' ||
    proof.leafIndex < 0n ||
    proof.leafIndex >= MAX_LEAVES_PER_LANE
  ) {
    return false;
  }
  if (typeof proof.amount !== 'bigint' || proof.amount < 0n || proof.amount > U64_MAX) {
    return false;
  }
  try {
    const stealth = frFromBeBytesStrict(proof.stealthOwner);
    const blinding = frFromBeBytesStrict(proof.blinding);
    const assetId = deriveAssetId(proof.mint);
    const computed = frToBeBytes(computeNoteCommitment(stealth, assetId, proof.amount, blinding));
    for (let i = 0; i < 32; i++) {
      if (computed[i] !== proof.commitment[i] || computed[i] !== onchainSubtreeLeaf[i]) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}
