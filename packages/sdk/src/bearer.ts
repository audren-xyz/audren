/**
 * Audren v2 Portable Bearer Note Capability (PQ-symmetric memos, `audren-bearer/v2`, Bech32m `audb1...`)
 * matching `crates/client/src/bearer.rs` byte-for-byte.
 *
 * - 100% hash-based / PQ symmetric confidentiality (`nk`-keyed ChaCha20-Poly1305, `0 B` KEM overhead).
 * - Compact BIP-350 Bech32m (`audb1...`, version `0x02`):
 *   `version(1=0x02) || flags(1) || poolId(uvarint) || bundleIndex(uvarint) || memoIndex(uvarint) || secret(32)`.
 * - Strict `#fragment`-only URI transport (rejects bearer secrets in `?query` or `/path`).
 * - Deterministic HRW decoy-padded inspection for `BundlePage`, `MemoPage`, `SiblingPage`, and `NullifierPDA`.
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  BUNDLES_PER_PAGE,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  BN_OFF_BUNDLES,
  MAX_BUNDLES,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_DYNAMIC,
  MEMO_META_FLAG_REFUND,
  MEMO_META_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MEMO_PAYMENT_ID_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  SB_OFF_RECORDS,
  SIBLINGS_PER_PAGE,
  SIBLING_MAGIC,
  SIBLING_PAGE_LEN,
  SIBLING_RECORD_LEN,
} from './constants.js';
import {
  attachSecretRedaction,
  deriveDecoyKey,
  encodePaymentId,
  encryptSelfNoteMemo,
  formatPaymentId,
  prepareDynamicSelfNoteMemo,
  tryDecryptMemoEntry,
} from './crypto.js';
import { deriveKeysFromSeed, exportFullViewingKey, type AudrenKeys } from './keys.js';
import { decodeMemoMeta, decodeSiblingRecord, type SiblingRecord } from './layout.js';
import {
  base58Encode,
  bech32mDecodeBytes,
  bech32mEncodeBytes,
  deriveBundlePdaSync,
  deriveMemoPdaSync,
  deriveNullifierPdaSync,
  deriveSiblingPdaSync,
  toPubkeyBytes,
} from './pda.js';
import {
  computeDepositUserPre,
  computeNoteCommitment,
  deriveAssetId,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
  maskToFrBe,
} from './poseidon.js';
import { buildVerifiedOwnedNote, type OwnedNote } from './store.js';

export const BEARER_SCHEMA = 'audren-bearer/v2';
export const BEARER_VERSION_V2 = 0x02;
export const BEARER_HRP = 'audb';
export const BEARER_MAX_BECH32M_LEN = 96;

export const BEARER_NETWORK_MAINNET = 0;
export const BEARER_NETWORK_DEVNET = 1;
export const BEARER_NETWORK_CUSTOM = 2;

export const HKDF_SALT_BEARER_BRANCH = 'audren/pq1/bearer_branch';
export const HKDF_SALT_BEARER_NOTE = 'audren/pq1/bearer_note';
export const HKDF_INFO_BEARER_EPHEMERAL_SEED = 'audren/pq1/ephemeral_seed';
export const KDF_DOMAIN_BEARER_PAGE_DECOY = 'audren/pq1/bearer_page_decoy';
export const KDF_DOMAIN_BEARER_NF_DECOY = 'audren/pq1/bearer_nf_decoy';

export const DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS = 15;
export const MAX_BEARER_INSPECT_DECOY_NULLIFIERS = 63;

export type BearerNetwork = 'mainnet' | 'devnet' | 'custom';
export type BearerNoteStatus = 'unclaimed' | 'spent';

const utf8Encoder = new TextEncoder();
const asciiDecoder = new TextDecoder('ascii');
const BEARER_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');
const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

export interface DecodedBearerNote {
  token: string;
  version: number;
  network: BearerNetwork;
  poolId: number;
  bundleIndex: bigint;
  memoIndex: bigint;
  secret: Uint8Array; // 32 B (redacted)
}

export interface EncodeBearerNoteParams {
  network: BearerNetwork;
  poolId: number;
  bundleIndex: bigint | number;
  memoIndex: bigint | number;
  secret: Uint8Array;
}

export interface PreparedBearerNote {
  stealthOwner: Uint8Array;
  tweak: Uint8Array;
  blinding: Uint8Array;
  userPre: Uint8Array;
  commitment: Uint8Array;
  memo106: Uint8Array;
  amount: bigint;
  mint: Uint8Array;
  paymentId: Uint8Array;
}

export interface PreparedDynamicBearerDeposit {
  stealthOwner: Uint8Array;
  userPre: Uint8Array;
  tweak: Uint8Array;
  blinding: Uint8Array;
  dynMemoHead34: Uint8Array;
  dynMask72: Uint8Array;
  dynamicMemoInput106: Uint8Array;
}

export interface InspectedBearerNote {
  status: BearerNoteStatus;
  network: BearerNetwork;
  ownedNote: OwnedNote;
  mintBase58: string;
  paymentIdDisplay: string | null;
  nullifierPda: string;
}

export interface BearerInspectPagePlan {
  bundlePageSeq: bigint;
  memoPageSeq: bigint;
  targetBundlePda: string;
  targetMemoPda: string;
  addresses: string[];
  targetBundleIndex: number;
  targetMemoIndex: number;
}

export interface BearerInspectNullifierPlan {
  targetNullifierPda: string;
  addresses: string[];
  targetNullifierIndex: number;
}

export interface BearerInspectSiblingPlan {
  targetSiblingPda: string;
  addresses: string[];
  targetSiblingIndex: number;
}

function isAllZero32(b: Uint8Array): boolean {
  if (!(b instanceof Uint8Array) || b.byteLength !== 32) return true;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= b[i]!;
  return acc === 0;
}

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > U32_MAX) throw new RangeError(`u32 out of range: ${n}`);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  if (typeof n !== 'bigint' || n < 0n || n > U64_MAX) throw new RangeError(`u64 out of range: ${n}`);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function divCeil(a: bigint, b: bigint): bigint {
  return (a + b - 1n) / b;
}

function networkToU8(net: BearerNetwork): number {
  if (net === 'mainnet') return BEARER_NETWORK_MAINNET;
  if (net === 'devnet') return BEARER_NETWORK_DEVNET;
  if (net === 'custom') return BEARER_NETWORK_CUSTOM;
  throw new RangeError(`unsupported bearer network: ${String(net)}`);
}

function networkFromU8(v: number): BearerNetwork {
  if (v === BEARER_NETWORK_MAINNET) return 'mainnet';
  if (v === BEARER_NETWORK_DEVNET) return 'devnet';
  if (v === BEARER_NETWORK_CUSTOM) return 'custom';
  throw new RangeError(`unsupported audb1 network flag: ${v}`);
}

function encodeUvarint(v: bigint, out: number[]): void {
  let n = v;
  for (;;) {
    let byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) {
      out.push(byte | 0x80);
    } else {
      out.push(byte);
      return;
    }
  }
}

function decodeUvarint(buf: Uint8Array, state: { off: number }, maxVal: bigint): bigint {
  let val = 0n;
  let shift = 0n;
  const start = state.off;
  for (;;) {
    if (state.off >= buf.byteLength) throw new Error('truncated uvarint in audb1');
    const b = buf[state.off++]!;
    if (state.off - start > 1 && b === 0) throw new Error('non-canonical uvarint in audb1');
    if (shift >= 64n || (shift === 63n && (b & 0x7f) > 1)) {
      throw new Error('uvarint overflow in audb1');
    }
    val |= BigInt(b & 0x7f) << shift;
    if (val > maxVal) throw new Error('uvarint exceeds bounds in audb1');
    if ((b & 0x80) === 0) return val;
    shift += 7n;
  }
}

function redactDecodedBearer(obj: DecodedBearerNote): DecodedBearerNote {
  for (const k of ['token', 'secret'] as const) {
    Object.defineProperty(obj, k, {
      value: obj[k],
      writable: true,
      enumerable: false,
      configurable: true,
    });
  }
  const summary = () => ({
    version: obj.version,
    network: obj.network,
    poolId: obj.poolId,
    bundleIndex: obj.bundleIndex.toString(),
    memoIndex: obj.memoIndex.toString(),
    token: '[REDACTED]',
    secret: '[REDACTED]',
  });
  Object.defineProperty(obj, 'toJSON', { value: summary, enumerable: false, configurable: true });
  Object.defineProperty(obj, BEARER_INSPECT_CUSTOM, {
    value: () => `DecodedBearerNote ${JSON.stringify(summary())}`,
    enumerable: false,
    configurable: true,
  });
  return obj;
}

/** Deterministically derive a sender-recoverable 32-byte bearer secret from `masterSeed32`. */
export function deriveBearerSeed(masterSeed32: Uint8Array, bearerIndex: number): Uint8Array {
  if (isAllZero32(masterSeed32)) throw new RangeError('masterSeed must be non-zero 32 bytes');
  const out = hkdf(
    sha256,
    masterSeed32,
    utf8Encoder.encode(HKDF_SALT_BEARER_BRANCH),
    u32le(bearerIndex),
    32,
  );
  if (isAllZero32(out)) throw new Error('derived bearer seed is zero');
  return out;
}

/** Derive isolated ephemeral `AudrenKeys` from a 32-byte bearer `secret`. */
export function deriveBearerKeys(secret32: Uint8Array): AudrenKeys {
  if (isAllZero32(secret32)) throw new RangeError('bearer secret must be non-zero 32 bytes');
  const ephSeed = hkdf(
    sha256,
    secret32,
    utf8Encoder.encode(HKDF_SALT_BEARER_NOTE),
    utf8Encoder.encode(HKDF_INFO_BEARER_EPHEMERAL_SEED),
    32,
  );
  try {
    return deriveKeysFromSeed(ephSeed);
  } finally {
    ephSeed.fill(0);
  }
}

/** Prepare a static PQ symmetric bearer note ready for v2 `Deposit` (`0x12`) or `Transact` (`0x14`). */
export function prepareBearerNote(params: {
  secret: Uint8Array;
  amount: bigint;
  mint: string | Uint8Array;
  paymentId?: Uint8Array | string | null;
  epkOverride32?: Uint8Array;
}): PreparedBearerNote {
  if (typeof params.amount !== 'bigint' || params.amount <= 0n || params.amount > U64_MAX) {
    throw new RangeError('bearer note amount must be a positive u64 bigint');
  }
  const mintBytes = new Uint8Array(toPubkeyBytes(params.mint));
  const keys = deriveBearerKeys(params.secret);
  const fvk = exportFullViewingKey(keys);
  const pid14 = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  if (typeof params.paymentId === 'string') {
    if (params.paymentId.length > 0) {
      pid14.set(encodePaymentId(params.paymentId));
    }
  } else if (params.paymentId instanceof Uint8Array) {
    if (params.paymentId.byteLength !== MEMO_PAYMENT_ID_LEN) {
      throw new RangeError(`paymentId must be ${MEMO_PAYMENT_ID_LEN} bytes`);
    }
    pid14.set(params.paymentId);
  }
  const enc = encryptSelfNoteMemo(fvk, params.amount, mintBytes, pid14, params.epkOverride32);
  const twFr = frFromBeBytesStrict(enc.tweak);
  const blFr = frFromBeBytesStrict(enc.blinding);
  const stealth = deriveStealthOwner(keys.spendPk, twFr);
  const userPre = frToBeBytes(computeDepositUserPre(stealth, blFr));
  const commitment = frToBeBytes(
    computeNoteCommitment(stealth, deriveAssetId(mintBytes), params.amount, blFr),
  );
  return attachSecretRedaction(
    {
      stealthOwner: enc.stealthOwner,
      tweak: enc.tweak,
      blinding: enc.blinding,
      userPre,
      commitment,
      memo106: enc.memoEntry,
      amount: params.amount,
      mint: new Uint8Array(mintBytes),
      paymentId: pid14,
    },
    ['tweak', 'blinding'],
    () => ({
      amount: params.amount.toString(),
      mint: base58Encode(mintBytes),
      memo106Bytes: enc.memoEntry.byteLength,
      tweak: '[REDACTED]',
      blinding: '[REDACTED]',
    }),
    'PreparedBearerNote',
  );
}

/** Prepare a dynamic PQ-symmetric bearer deposit (`AUDQDYN1` XOR-masked `106 B` memo) for `Deposit 0x20`. */
export function prepareDynamicBearerDeposit(
  secret32: Uint8Array,
  epkOverride32?: Uint8Array,
): PreparedDynamicBearerDeposit {
  const keys = deriveBearerKeys(secret32);
  const fvk = exportFullViewingKey(keys);
  const prep = prepareDynamicSelfNoteMemo(fvk, epkOverride32);
  return attachSecretRedaction(
    {
      stealthOwner: prep.stealthOwner,
      userPre: prep.userPre,
      tweak: prep.tweak,
      blinding: prep.blinding,
      dynMemoHead34: prep.dynMemoHead,
      dynMask72: prep.dynMask72,
      dynamicMemoInput106: prep.memoInput106,
    },
    ['tweak', 'blinding', 'dynMask72', 'dynamicMemoInput106'],
    () => ({
      stealthOwnerBytes: prep.stealthOwner.byteLength,
      userPreBytes: prep.userPre.byteLength,
      dynMemoHeadBytes: prep.dynMemoHead.byteLength,
      tweak: '[REDACTED]',
      blinding: '[REDACTED]',
      dynMask72: '[REDACTED]',
      dynamicMemoInput106: '[REDACTED]',
    }),
    'PreparedDynamicBearerDeposit',
  );
}

/** Encode a v2 portable bearer note (PQ-symmetric memo) into a compact BIP-350 Bech32m `audb1...` string. */
export function encodeBearerNote(params: EncodeBearerNoteParams): string {
  const bundleIndex =
    typeof params.bundleIndex === 'bigint' ? params.bundleIndex : BigInt(params.bundleIndex);
  const memoIndex =
    typeof params.memoIndex === 'bigint' ? params.memoIndex : BigInt(params.memoIndex);
  if (!Number.isInteger(params.poolId) || params.poolId < 0 || params.poolId > U32_MAX) {
    throw new RangeError('bearer poolId out of u32 range');
  }
  if (bundleIndex < 0n || bundleIndex >= MAX_BUNDLES) {
    throw new RangeError('bearer bundleIndex out of range');
  }
  if (memoIndex < 0n || memoIndex > MAX_BUNDLES * 4n) {
    throw new RangeError('bearer memoIndex out of range');
  }
  if (isAllZero32(params.secret)) {
    throw new RangeError('bearer secret must be non-zero 32 bytes');
  }
  const bytes: number[] = [BEARER_VERSION_V2, networkToU8(params.network)];
  encodeUvarint(BigInt(params.poolId), bytes);
  encodeUvarint(bundleIndex, bytes);
  encodeUvarint(memoIndex, bytes);
  const raw = new Uint8Array(bytes.length + 32);
  raw.set(bytes, 0);
  raw.set(params.secret, bytes.length);
  try {
    return bech32mEncodeBytes(BEARER_HRP, raw, BEARER_MAX_BECH32M_LEN);
  } finally {
    raw.fill(0);
  }
}

function decodeRawAudb1(rawToken: string): DecodedBearerNote {
  if (rawToken.length < 12 || rawToken.length > BEARER_MAX_BECH32M_LEN) {
    throw new Error('invalid audb1 bearer length');
  }
  const { encoded, bytes } = bech32mDecodeBytes(rawToken, BEARER_HRP, BEARER_MAX_BECH32M_LEN);
  try {
    if (bytes.byteLength < 37 || bytes[0] !== BEARER_VERSION_V2 || (bytes[1]! & ~0b11) !== 0) {
      throw new Error('unsupported audb1 version or flags');
    }
    const network = networkFromU8(bytes[1]! & 0b11);
    const st = { off: 2 };
    const poolId = Number(decodeUvarint(bytes, st, BigInt(U32_MAX)));
    const bundleIndex = decodeUvarint(bytes, st, MAX_BUNDLES - 1n);
    const memoIndex = decodeUvarint(bytes, st, MAX_BUNDLES * 4n);
    if (bytes.byteLength - st.off !== 32) throw new Error('invalid audb1 secret length');
    const secret = bytes.slice(st.off, st.off + 32);
    if (isAllZero32(secret)) throw new Error('bearer secret must be non-zero');
    return redactDecodedBearer({
      token: encoded,
      version: BEARER_VERSION_V2,
      network,
      poolId,
      bundleIndex,
      memoIndex,
      secret,
    });
  } finally {
    bytes.fill(0);
  }
}

function isCanonicalIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isNumericTailLabel(label: string): boolean {
  return /^[0-9]+$/.test(label) || /^0[xX][0-9a-fA-F]*$/.test(label);
}

// Codex R13 #11: ASCII-only lowercasing matching Rust `str::to_ascii_lowercase()` so Unicode
// case-folding characters (e.g. U+212A KELVIN SIGN `K` -> `k`) are rejected identically across SDKs.
function asciiLowerCase(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

function isValidHttpsHost(host: string): boolean {
  if (host.length === 0 || host.length > 253 || host.startsWith('.') || host.endsWith('.')) {
    return false;
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    const inner = host.slice(1, -1);
    return inner.length > 0 && /^[0-9a-fA-F:.]+$/.test(inner);
  }
  const labels = host.split('.');
  const labelsOk = labels.every((label) => {
    const lowerLabel = asciiLowerCase(label);
    // Claude R12 F1 / Codex R12 #15: Reject all `xn--` Punycode/IDN labels identically to Rust
    // (eliminating UTS-46 cross-runtime drift and IDN homograph phishing on bearer claim links).
    return (
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith('-') &&
      !label.endsWith('-') &&
      !lowerLabel.startsWith('xn--') &&
      /^[a-zA-Z0-9-]+$/.test(label)
    );
  });
  if (!labelsOk) return false;
  // Claude R10 F1 / Codex R10 #16: Mirror Rust `is_valid_https_host` verbatim so numeric-tail
  // hosts must be strict canonical dotted-quad IPv4 addresses (rejecting 1.2.3.256, 12345, 0177.0.0.1).
  const last = labels[labels.length - 1] ?? '';
  if (isNumericTailLabel(last)) {
    return isCanonicalIpv4(host);
  }
  return true;
}

function isValidPort(port: string): boolean {
  if (port.length === 0 || port.length > 5 || !/^[0-9]+$/.test(port)) return false;
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65_535;
}

function parseHostAndPort(auth: string): { host: string; port?: string } | null {
  if (auth.length === 0 || auth.includes('@')) return null;
  if (auth.startsWith('[')) {
    const close = auth.indexOf(']');
    if (close < 0) return null;
    const host = auth.slice(0, close + 1);
    const rest = auth.slice(close + 1);
    if (rest.length === 0) return { host };
    if (rest.startsWith(':')) {
      const port = rest.slice(1);
      return isValidPort(port) ? { host, port } : null;
    }
    return null;
  }
  const colon = auth.indexOf(':');
  if (colon >= 0) {
    const host = auth.slice(0, colon);
    const port = auth.slice(colon + 1);
    return isValidPort(port) ? { host, port } : null;
  }
  return { host: auth };
}

// Claude R14 #1 / Codex R14 #11: Strict ASCII whitespace trimming identical to Rust
// `trim_ascii_whitespace` (eliminating JS U+FEFF vs Rust U+0085 divergence).
function trimAsciiWhitespace(s: string): string {
  return s.replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '');
}

function validateBearerClaimBaseUrl(raw: string): void {
  const trimmed = trimAsciiWhitespace(raw);
  if (
    trimmed.length === 0 ||
    /[^\x21-\x7e]/.test(trimmed) ||
    /[?#%\\"<>^`{}]/.test(trimmed)
  ) {
    throw new Error(
      'bearer claim base URL must contain only canonical printable ASCII URL characters without whitespace, control characters, backslash, query, fragment, or percent-encoding',
    );
  }
  const lower = asciiLowerCase(trimmed);
  if (lower.includes('audb1')) throw new Error('invalid bearer claim base URL');
  let validOrigin = false;
  if (lower.startsWith('https://')) {
    const rest = lower.slice('https://'.length);
    const slash = rest.indexOf('/');
    const auth = slash >= 0 ? rest.slice(0, slash) : rest;
    const parsedAuth = parseHostAndPort(auth);
    validOrigin = parsedAuth !== null && isValidHttpsHost(parsedAuth.host);
  } else if (lower.startsWith('http://')) {
    const rest = lower.slice('http://'.length);
    const slash = rest.indexOf('/');
    const auth = slash >= 0 ? rest.slice(0, slash) : rest;
    const parsedAuth = parseHostAndPort(auth);
    validOrigin =
      parsedAuth !== null &&
      (parsedAuth.host === 'localhost' ||
        parsedAuth.host === '127.0.0.1' ||
        parsedAuth.host === '[::1]');
    if (!validOrigin) {
      throw new Error('HTTP bearer claim base URL is allowed only for localhost/loopback');
    }
  } else {
    throw new Error('bearer claim base URL must use https:// (or localhost http://)');
  }
  if (!validOrigin) {
    throw new Error('invalid bearer claim base URL');
  }
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error('invalid bearer claim base URL');
  }
  if (u.username || u.password) throw new Error('invalid bearer claim base URL');
  if (u.protocol === 'https:') {
    if (!u.hostname || u.hostname.split('.').some((l) => asciiLowerCase(l).startsWith('xn--'))) {
      throw new Error('invalid bearer claim base URL');
    }
  } else if (u.protocol === 'http:') {
    if (u.hostname !== 'localhost' && u.hostname !== '127.0.0.1' && u.hostname !== '[::1]') {
      throw new Error('HTTP bearer claim base URL is allowed only for localhost/loopback');
    }
  } else {
    throw new Error('bearer claim base URL must use https:// (or localhost http://)');
  }
}

/** Build a `#fragment`-only bearer claim URI (`audren:claim#<audb1...>` or `<https-base>#<audb1...>`). */
export function buildBearerClaimUri(token: string, baseUrl?: string | null): string {
  const decoded = decodeRawAudb1(trimAsciiWhitespace(token));
  if (baseUrl === undefined || baseUrl === null) return `audren:claim#${decoded.token}`;
  validateBearerClaimBaseUrl(baseUrl);
  return `${trimAsciiWhitespace(baseUrl)}#${decoded.token}`;
}

/** Decode a raw `audb1...` token or `#fragment`-only bearer claim URI (strictly rejects `?query`/`/path` leaks). */
export function decodeBearerNote(input: string): DecodedBearerNote {
  if (typeof input !== 'string') throw new Error('bearer input must be a string');
  const trimmed = trimAsciiWhitespace(input);
  if (!trimmed) throw new Error('empty bearer input');
  const lower = asciiLowerCase(trimmed.slice(0, 8));
  if (lower.startsWith('audren:') || lower.startsWith('https://') || lower.startsWith('http://')) {
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx < 0) throw new Error('bearer claim URI must place audb1 strictly in #fragment');
    const beforeHash = trimmed.slice(0, hashIdx);
    const frag = trimmed.slice(hashIdx + 1);
    if (lower.startsWith('audren:')) {
      if (asciiLowerCase(beforeHash) !== 'audren:claim') {
        throw new Error('native bearer claim URI must use exact audren:claim#<audb1...> action');
      }
    } else {
      if (beforeHash !== trimAsciiWhitespace(beforeHash)) {
        throw new Error('bearer claim URI must not contain whitespace before #fragment');
      }
      validateBearerClaimBaseUrl(beforeHash);
    }
    return decodeRawAudb1(frag);
  }
  return decodeRawAudb1(trimmed);
}

/** Plan deterministic HRW decoy-padded `BundlePage` + `MemoPage` RPC batch matching Rust bit-for-bit. */
export function planBearerInspectPages(params: {
  decoded: DecodedBearerNote;
  totalBundles: bigint | number;
  totalMemos: bigint | number;
  programId?: string;
}): BearerInspectPagePlan {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const { decoded } = params;
  const totalBundles =
    typeof params.totalBundles === 'bigint' ? params.totalBundles : BigInt(params.totalBundles);
  const totalMemos =
    typeof params.totalMemos === 'bigint' ? params.totalMemos : BigInt(params.totalMemos);

  const keys = deriveBearerKeys(decoded.secret);
  const decoyKey = deriveDecoyKey(keys.nkBytes);

  const bSeq = decoded.bundleIndex / BigInt(BUNDLES_PER_PAGE);
  const mSeq = decoded.memoIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const targetBundlePda = deriveBundlePdaSync(decoded.poolId, bSeq, programId).address;
  const targetMemoPda = deriveMemoPdaSync(decoded.poolId, mSeq, programId).address;

  const set = new Set<string>([targetBundlePda, targetMemoPda]);
  const bundleSeqs = new Set<bigint>([bSeq]);
  const memoSeqs = new Set<bigint>([mSeq]);

  const rawBPages = divCeil(totalBundles, BigInt(BUNDLES_PER_PAGE));
  const rawMPages = divCeil(totalMemos, BigInt(MEMO_NOTES_PER_PAGE));
  const bPages = rawBPages > bSeq + 1n ? rawBPages : bSeq + 1n;
  const mPages = rawMPages > mSeq + 1n ? rawMPages : mSeq + 1n;

  const domainBytes = utf8Encoder.encode(KDF_DOMAIN_BEARER_PAGE_DECOY);
  for (let i = 0n; i < 3n; i++) {
    const d = sha256(concatBytes(domainBytes, decoyKey, u64le(i)));
    const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
    bundleSeqs.add(dv.getBigUint64(0, true) % bPages);
    memoSeqs.add(dv.getBigUint64(8, true) % mPages);
  }
  if (bPages > 1n && bundleSeqs.size < 2) bundleSeqs.add((bSeq + 1n) % bPages);
  if (mPages > 1n && memoSeqs.size < 2) memoSeqs.add((mSeq + 1n) % mPages);

  for (const db of bundleSeqs) set.add(deriveBundlePdaSync(decoded.poolId, db, programId).address);
  for (const dm of memoSeqs) set.add(deriveMemoPdaSync(decoded.poolId, dm, programId).address);

  const addresses = [...set].sort();
  return {
    bundlePageSeq: bSeq,
    memoPageSeq: mSeq,
    targetBundlePda,
    targetMemoPda,
    addresses,
    targetBundleIndex: addresses.indexOf(targetBundlePda),
    targetMemoIndex: addresses.indexOf(targetMemoPda),
  };
}

/** Plan deterministic decoy-padded `SiblingPage` RPC batch when `MemoMeta.siblingIndex != MEMO_INDEX_NONE`. */
export function planBearerInspectSiblings(params: {
  decoded: DecodedBearerNote;
  siblingIndex: number;
  totalSiblings: bigint | number;
  programId?: string;
}): BearerInspectSiblingPlan {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const { decoded } = params;
  const totalSiblings =
    typeof params.totalSiblings === 'bigint' ? params.totalSiblings : BigInt(params.totalSiblings);
  const keys = deriveBearerKeys(decoded.secret);
  const decoyKey = deriveDecoyKey(keys.nkBytes);

  const sSeq = BigInt(params.siblingIndex >>> 0) / BigInt(SIBLINGS_PER_PAGE);
  const targetSiblingPda = deriveSiblingPdaSync(decoded.poolId, sSeq, programId).address;
  const rawPages = divCeil(totalSiblings, BigInt(SIBLINGS_PER_PAGE));
  const sPages = rawPages > sSeq + 1n ? rawPages : sSeq + 1n;

  const seqs = new Set<bigint>([sSeq]);
  const domainBytes = utf8Encoder.encode(KDF_DOMAIN_BEARER_PAGE_DECOY);
  for (let i = 0n; i < 3n; i++) {
    const d = sha256(
      concatBytes(domainBytes, utf8Encoder.encode('sibling'), decoyKey, u64le(i)),
    );
    const v = new DataView(d.buffer, d.byteOffset, d.byteLength).getBigUint64(0, true);
    seqs.add(v % sPages);
  }
  if (sPages > 1n && seqs.size < 2) seqs.add((sSeq + 1n) % sPages);

  const set = new Set<string>();
  for (const s of seqs) set.add(deriveSiblingPdaSync(decoded.poolId, s, programId).address);
  const addresses = [...set].sort();
  return {
    targetSiblingPda,
    addresses,
    targetSiblingIndex: addresses.indexOf(targetSiblingPda),
  };
}

/** Plan deterministic decoy-padded `NullifierPDA` RPC batch matching Rust bit-for-bit. */
export function planBearerInspectNullifiers(params: {
  decoded: DecodedBearerNote;
  nullifier32: Uint8Array;
  decoyCount?: number;
  realDecoyPdas?: readonly string[];
  programId?: string;
}): BearerInspectNullifierPlan {
  if (params.nullifier32.byteLength !== 32) throw new RangeError('nullifier32 must be 32 bytes');
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const { decoded } = params;
  const keys = deriveBearerKeys(decoded.secret);
  const decoyKey = deriveDecoyKey(keys.nkBytes);
  const targetNullifierPda = deriveNullifierPdaSync(
    decoded.poolId,
    params.nullifier32,
    programId,
  ).address;

  const cap = Math.max(
    0,
    Math.min(
      MAX_BEARER_INSPECT_DECOY_NULLIFIERS,
      Math.trunc(params.decoyCount ?? DEFAULT_BEARER_INSPECT_DECOY_NULLIFIERS),
    ),
  );
  const set = new Set<string>([targetNullifierPda]);
  for (const d of params.realDecoyPdas ?? []) {
    if (set.size >= 1 + cap) break;
    set.add(d);
  }
  const domainBytes = utf8Encoder.encode(KDF_DOMAIN_BEARER_NF_DECOY);
  let nonce = 0n;
  while (set.size < 1 + cap) {
    const nfDecoy = maskToFrBe(
      sha256(concatBytes(domainBytes, decoyKey, params.nullifier32, u64le(nonce))),
    );
    set.add(deriveNullifierPdaSync(decoded.poolId, nfDecoy, programId).address);
    nonce++;
  }
  const addresses = [...set].sort();
  return {
    targetNullifierPda,
    addresses,
    targetNullifierIndex: addresses.indexOf(targetNullifierPda),
  };
}

/** Cryptographically verify an on-chain v2 bearer note from raw `BundlePage`, `MemoPage`, optional `SiblingPage`, and `NullifierPDA` status. */
export function verifyBearerNoteFromAccounts(params: {
  decoded: DecodedBearerNote;
  bundlePageRaw: Uint8Array;
  memoPageRaw: Uint8Array;
  siblingPageRaw?: Uint8Array | null;
  nullifierPdaOwnedByProgram: boolean;
  programId?: string;
}): InspectedBearerNote {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const { decoded, bundlePageRaw, memoPageRaw } = params;
  const keys = deriveBearerKeys(decoded.secret);
  const fvk = exportFullViewingKey(keys);

  const bSeq = decoded.bundleIndex / BigInt(BUNDLES_PER_PAGE);
  const bSlot = Number(decoded.bundleIndex % BigInt(BUNDLES_PER_PAGE));
  if (bundlePageRaw.byteLength !== BUNDLE_PAGE_LEN) throw new Error('invalid bearer BundlePage');
  const bv = new DataView(bundlePageRaw.buffer, bundlePageRaw.byteOffset, bundlePageRaw.byteLength);
  if (
    asciiDecoder.decode(bundlePageRaw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) !== BUNDLE_MAGIC ||
    bundlePageRaw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
    bv.getUint32(PG_OFF_POOL_ID, true) !== decoded.poolId ||
    bv.getBigUint64(PG_OFF_PAGE_SEQ, true) !== bSeq ||
    bv.getUint16(PG_OFF_COUNT, true) <= bSlot
  ) {
    throw new Error('invalid bearer BundlePage header or slot');
  }
  const bundleLeaf = new Uint8Array(
    bundlePageRaw.subarray(
      BN_OFF_BUNDLES + bSlot * 32,
      BN_OFF_BUNDLES + (bSlot + 1) * 32,
    ),
  );

  const mSeq = decoded.memoIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const mSlot = Number(decoded.memoIndex % BigInt(MEMO_NOTES_PER_PAGE));
  if (memoPageRaw.byteLength !== MEMO_PAGE_LEN) throw new Error('invalid bearer MemoPage');
  const mv = new DataView(memoPageRaw.buffer, memoPageRaw.byteOffset, memoPageRaw.byteLength);
  if (
    asciiDecoder.decode(memoPageRaw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) !== MEMO_MAGIC ||
    memoPageRaw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
    mv.getUint32(PG_OFF_POOL_ID, true) !== decoded.poolId ||
    mv.getBigUint64(PG_OFF_PAGE_SEQ, true) !== mSeq ||
    mv.getUint16(PG_OFF_COUNT, true) <= mSlot
  ) {
    throw new Error('invalid bearer MemoPage header or slot');
  }
  const meta = decodeMemoMeta(memoPageRaw, MM_OFF_METAS + mSlot * MEMO_META_LEN);
  if (!meta) throw new Error('corrupt bearer MemoMeta');
  if (BigInt(meta.bundleIndex >>> 0) !== decoded.bundleIndex) {
    throw new Error('bearer MemoMeta bundleIndex mismatch');
  }

  const memoEntry = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  memoEntry.set(memoPageRaw.subarray(MM_OFF_VIEW_TAGS + mSlot * 2, MM_OFF_VIEW_TAGS + (mSlot + 1) * 2), 0);
  memoEntry.set(
    memoPageRaw.subarray(MM_OFF_EPHEMERAL_PKS + mSlot * 32, MM_OFF_EPHEMERAL_PKS + (mSlot + 1) * 32),
    2,
  );
  memoEntry.set(
    memoPageRaw.subarray(
      MM_OFF_CIPHERTEXTS + mSlot * MEMO_CT_LEN,
      MM_OFF_CIPHERTEXTS + (mSlot + 1) * MEMO_CT_LEN,
    ),
    34,
  );

  const isDynamic = (meta.flags & MEMO_META_FLAG_DYNAMIC) !== 0;
  const isRefund = (meta.flags & MEMO_META_FLAG_REFUND) !== 0;
  const dec = tryDecryptMemoEntry(fvk, memoEntry, null, isDynamic, isRefund);
  if (!dec) throw new Error('bearer memo decryption failed');

  let sibRec: SiblingRecord | null = null;
  if (meta.siblingIndex !== MEMO_INDEX_NONE) {
    const raw = params.siblingPageRaw;
    if (!raw) throw new Error('SiblingPage required for bearer note');
    const sSeq = BigInt(meta.siblingIndex >>> 0) / BigInt(SIBLINGS_PER_PAGE);
    const sSlot = Number(BigInt(meta.siblingIndex >>> 0) % BigInt(SIBLINGS_PER_PAGE));
    if (raw.byteLength !== SIBLING_PAGE_LEN) throw new Error('invalid bearer SiblingPage');
    const sv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    if (
      asciiDecoder.decode(raw.subarray(PG_OFF_MAGIC, PG_OFF_MAGIC + 8)) !== SIBLING_MAGIC ||
      raw[PG_OFF_VERSION] !== PROTOCOL_VERSION ||
      sv.getUint32(PG_OFF_POOL_ID, true) !== decoded.poolId ||
      sv.getBigUint64(PG_OFF_PAGE_SEQ, true) !== sSeq ||
      sv.getUint16(PG_OFF_COUNT, true) <= sSlot
    ) {
      throw new Error('invalid bearer SiblingPage header or slot');
    }
    sibRec = decodeSiblingRecord(raw, SB_OFF_RECORDS + sSlot * SIBLING_RECORD_LEN);
    if (!sibRec) throw new Error('corrupt bearer SiblingRecord');
  }

  const ownedNote = buildVerifiedOwnedNote({
    poolId: decoded.poolId,
    fvk,
    memoIndex: decoded.memoIndex,
    meta,
    dec,
    bundleLeafBe: bundleLeaf,
    siblingRecord: sibRec,
  });
  ownedNote.spent = Boolean(params.nullifierPdaOwnedByProgram);
  const nullifierPda = deriveNullifierPdaSync(decoded.poolId, ownedNote.nullifier, programId).address;
  const mintBase58 = base58Encode(ownedNote.mint);
  const paymentIdDisplay = formatPaymentId(ownedNote.paymentId);
  const status = params.nullifierPdaOwnedByProgram ? ('spent' as const) : ('unclaimed' as const);
  attachSecretRedaction(
    ownedNote,
    ['tweak', 'blinding'],
    () => ({
      poolId: ownedNote.poolId,
      bundleIndex: ownedNote.bundleIndex.toString(),
      slotInBundle: ownedNote.slotInBundle,
      memoIndex: ownedNote.memoIndex.toString(),
      mint: mintBase58,
      amount: ownedNote.amount.toString(),
      spent: ownedNote.spent,
      tweak: '[REDACTED]',
      blinding: '[REDACTED]',
    }),
    'OwnedNote',
  );
  return attachSecretRedaction(
    {
      status,
      network: decoded.network,
      ownedNote,
      mintBase58,
      paymentIdDisplay,
      nullifierPda,
    },
    [],
    () => ({
      status,
      network: decoded.network,
      mintBase58,
      amount: ownedNote.amount.toString(),
      paymentIdDisplay: '[REDACTED]',
      nullifierPda: '[REDACTED]',
      ownedNote: '[REDACTED]',
    }),
    'InspectedBearerNote',
  );
}
