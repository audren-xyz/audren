/**
 * Pure TypeScript RFC 8439 ChaCha20-Poly1305 AEAD, PQ hybrid X-Wing 3rd-party note memos,
 * PQ symmetric `nk`-keyed self-note memos (`HKDF-SHA256`), constant-shape X-Wing self-change
 * padding, `AUDQDYN1` / `AUDQRFD1` dynamic memo prep & decryption, and `14 B` Payment ID codecs
 * matching `crates/client/src/keys.rs` byte-for-byte.
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  DYN_MEMO_HEAD_LEN,
  DYN_MEMO_MAGIC,
  DYN_REFUND_MAGIC,
  KDF_DOMAIN_BLIND,
  KDF_DOMAIN_DYN_BLIND,
  KDF_DOMAIN_DYN_MASK,
  KDF_DOMAIN_DYN_TWEAK,
  KDF_DOMAIN_MEMO_KEY,
  KDF_DOMAIN_MEMO_NONCE,
  KDF_DOMAIN_REFUND_BLIND,
  KDF_DOMAIN_REFUND_MASK_0,
  KDF_DOMAIN_REFUND_MASK_1,
  KDF_DOMAIN_REFUND_MASK_2,
  KDF_DOMAIN_TWEAK,
  KDF_DOMAIN_VIEW_TAG,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_PAYMENT_ID_LEN,
  MEMO_PLAINTEXT_LEN,
  MEMO_VERSION_V2,
  XWING_CT_LEN,
  XWING_NOTE_HKDF_SALT,
} from './constants.js';
import type { FullViewingKey } from './keys.js';
import { parseAudrenFullAddress, type ParsedFullAudrenAddress } from './pda.js';
import {
  computeDepositUserPre,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
  isCanonicalFr,
  maskToFrBe,
} from './poseidon.js';
import { computeKemId, xwingDecapsulate, xwingEncapsulate, xwingEncapsulateDerand } from './xwing.js';

export const HKDF_SALT_SELF_MEMO_ROOT = 'audren/pq1/self_memo_root';
export const HKDF_INFO_SELF_MEMO_KEY = 'audren/pq1/self_memo_key';
export const HKDF_SALT_DECOY_ROOT = 'audren/pq1/decoy_root';
export const HKDF_INFO_DECOY_KEY = 'audren/pq1/decoy_key';
export const KDF_DOMAIN_SELF_SHARED = 'audren/pq1/self_shared';

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const MEMO_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');
const U64_MAX = 0xffff_ffff_ffff_ffffn;

const DYN_MEMO_MAGIC_BYTES = utf8Encoder.encode(DYN_MEMO_MAGIC);
const DYN_REFUND_MAGIC_BYTES = utf8Encoder.encode(DYN_REFUND_MAGIC);

export function attachSecretRedaction<T extends object>(
  obj: T,
  secretProps: readonly string[],
  summary: () => Record<string, unknown>,
  label: string,
): T {
  for (const secretProp of secretProps) {
    if (Object.prototype.hasOwnProperty.call(obj, secretProp)) {
      const val = (obj as Record<string, unknown>)[secretProp];
      Object.defineProperty(obj, secretProp, {
        value: val,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    }
  }
  Object.defineProperty(obj, 'toJSON', {
    value: () => summary(),
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(obj, MEMO_INSPECT_CUSTOM, {
    value: () => `${label} ${JSON.stringify(summary())}`,
    enumerable: false,
    configurable: true,
  });
  return obj;
}

function attachMemoRedaction<T extends object>(
  obj: T,
  summary: () => Record<string, unknown>,
  label: string,
): T {
  return attachSecretRedaction(
    obj,
    ['tweak', 'blinding', 'dynMask72', 'memoInput106'],
    summary,
    label,
  );
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function sha256Domain(domain: string, data: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8Encoder.encode(domain), data));
}

function isAllZero32(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return true;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= bytes[i]!;
  return acc === 0;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

// =============================================================================
// RFC 8439 ChaCha20-Poly1305 AEAD (zero external cipher deps)
// =============================================================================

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(x: Uint32Array, a: number, b: number, c: number, d: number): void {
  x[a] = (x[a]! + x[b]!) >>> 0;
  x[d] = rotl32(x[d]! ^ x[a]!, 16);
  x[c] = (x[c]! + x[d]!) >>> 0;
  x[b] = rotl32(x[b]! ^ x[c]!, 12);
  x[a] = (x[a]! + x[b]!) >>> 0;
  x[d] = rotl32(x[d]! ^ x[a]!, 8);
  x[c] = (x[c]! + x[d]!) >>> 0;
  x[b] = rotl32(x[b]! ^ x[c]!, 7);
}

function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const kv = new DataView(key.buffer, key.byteOffset, key.byteLength);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  const state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) state[4 + i] = kv.getUint32(i * 4, true);
  state[12] = counter >>> 0;
  state[13] = nv.getUint32(0, true);
  state[14] = nv.getUint32(4, true);
  state[15] = nv.getUint32(8, true);

  const w = new Uint32Array(state);
  try {
    for (let i = 0; i < 10; i++) {
      quarterRound(w, 0, 4, 8, 12);
      quarterRound(w, 1, 5, 9, 13);
      quarterRound(w, 2, 6, 10, 14);
      quarterRound(w, 3, 7, 11, 15);
      quarterRound(w, 0, 5, 10, 15);
      quarterRound(w, 1, 6, 11, 12);
      quarterRound(w, 2, 7, 8, 13);
      quarterRound(w, 3, 4, 9, 14);
    }
    const out = new Uint8Array(64);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) {
      ov.setUint32(i * 4, (w[i]! + state[i]!) >>> 0, true);
    }
    return out;
  } finally {
    w.fill(0);
    state.fill(0);
  }
}

function chacha20Xor(
  key: Uint8Array,
  counter: number,
  nonce: Uint8Array,
  input: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(input.byteLength);
  let blockCounter = counter;
  for (let off = 0; off < input.byteLength; off += 64) {
    const ks = chacha20Block(key, blockCounter++, nonce);
    try {
      const n = Math.min(64, input.byteLength - off);
      for (let i = 0; i < n; i++) out[off + i] = input[off + i]! ^ ks[i]!;
    } finally {
      ks.fill(0);
    }
  }
  return out;
}

const POLY1305_P = (1n << 130n) - 5n;

function bytesToLeBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.byteLength - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]!);
  }
  return acc;
}

function poly1305Mac(msg: Uint8Array, otk32: Uint8Array): Uint8Array {
  const rBytes = new Uint8Array(otk32.subarray(0, 16));
  rBytes[3] = rBytes[3]! & 15;
  rBytes[7] = rBytes[7]! & 15;
  rBytes[11] = rBytes[11]! & 15;
  rBytes[15] = rBytes[15]! & 15;
  rBytes[4] = rBytes[4]! & 252;
  rBytes[8] = rBytes[8]! & 252;
  rBytes[12] = rBytes[12]! & 252;
  const r = bytesToLeBigInt(rBytes);
  const s = bytesToLeBigInt(otk32.subarray(16, 32));

  let acc = 0n;
  for (let off = 0; off < msg.byteLength; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.byteLength));
    const n = bytesToLeBigInt(chunk) | (1n << BigInt(chunk.byteLength * 8));
    acc = ((acc + n) * r) % POLY1305_P;
  }
  const tagVal = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  let t = tagVal;
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  return tag;
}

function buildPoly1305Input(aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const padAad = (16 - (aad.byteLength % 16)) % 16;
  const padCt = (16 - (ct.byteLength % 16)) % 16;
  const buf = new Uint8Array(aad.byteLength + padAad + ct.byteLength + padCt + 16);
  let off = 0;
  buf.set(aad, off);
  off += aad.byteLength + padAad;
  buf.set(ct, off);
  off += ct.byteLength + padCt;
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(off, BigInt(aad.byteLength), true);
  dv.setBigUint64(off + 8, BigInt(ct.byteLength), true);
  return buf;
}

export function chacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) {
    throw new RangeError('ChaCha20-Poly1305 key must be 32-byte Uint8Array');
  }
  if (!(nonce instanceof Uint8Array) || nonce.byteLength !== 12) {
    throw new RangeError('ChaCha20-Poly1305 nonce must be 12-byte Uint8Array');
  }
  const otkBlock = chacha20Block(key, 0, nonce);
  try {
    const otk = otkBlock.subarray(0, 32);
    const ct = chacha20Xor(key, 1, nonce, plaintext);
    const tag = poly1305Mac(buildPoly1305Input(aad, ct), otk);
    const out = new Uint8Array(ct.byteLength + 16);
    out.set(ct, 0);
    out.set(tag, ct.byteLength);
    return out;
  } finally {
    otkBlock.fill(0);
  }
}

export function chacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array | null {
  if (
    !(key instanceof Uint8Array) ||
    key.byteLength !== 32 ||
    !(nonce instanceof Uint8Array) ||
    nonce.byteLength !== 12 ||
    !(ciphertextWithTag instanceof Uint8Array) ||
    ciphertextWithTag.byteLength < 16
  ) {
    return null;
  }
  const ctLen = ciphertextWithTag.byteLength - 16;
  const ct = ciphertextWithTag.subarray(0, ctLen);
  const tag = ciphertextWithTag.subarray(ctLen);
  const otkBlock = chacha20Block(key, 0, nonce);
  try {
    const otk = otkBlock.subarray(0, 32);
    const expected = poly1305Mac(buildPoly1305Input(aad, ct), otk);
    if (!bytesEqual(tag, expected)) return null;
    return chacha20Xor(key, 1, nonce, ct);
  } finally {
    otkBlock.fill(0);
  }
}

// =============================================================================
// Payment ID Codecs (14 B structured memo field)
// =============================================================================

export function isZeroPaymentId(paymentId: Uint8Array): boolean {
  if (!(paymentId instanceof Uint8Array) || paymentId.byteLength !== MEMO_PAYMENT_ID_LEN) {
    return false;
  }
  for (let i = 0; i < MEMO_PAYMENT_ID_LEN; i++) {
    if (paymentId[i] !== 0) return false;
  }
  return true;
}

export function encodePaymentIdUtf8(text: string): Uint8Array {
  if (typeof text !== 'string' || text.length === 0) {
    throw new RangeError('UTF-8 paymentId must be 1..=14 bytes with no NUL bytes');
  }
  for (let i = 0; i < text.length; i++) {
    const cu = text.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new RangeError('UTF-8 paymentId must not contain unpaired UTF-16 surrogates');
      }
      i++;
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      throw new RangeError('UTF-8 paymentId must not contain unpaired UTF-16 surrogates');
    }
  }
  const bytes = utf8Encoder.encode(text);
  if (bytes.byteLength === 0 || bytes.byteLength > MEMO_PAYMENT_ID_LEN || bytes.includes(0)) {
    throw new RangeError('UTF-8 paymentId must be 1..=14 bytes with no NUL bytes');
  }
  const out = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  out.set(bytes, 0);
  return out;
}

export function encodePaymentIdHex(hexStr: string): Uint8Array {
  if (typeof hexStr !== 'string') {
    throw new RangeError('Invalid hex paymentId');
  }
  const s = hexStr.startsWith('0x') ? hexStr.slice(2) : hexStr;
  if (
    s.length === 0 ||
    s.length > MEMO_PAYMENT_ID_LEN * 2 ||
    s.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(s)
  ) {
    throw new RangeError('Invalid hex paymentId');
  }
  const out = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  for (let i = 0; i < s.length / 2; i++) {
    out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  if (isZeroPaymentId(out)) {
    throw new RangeError('paymentId must not be all-zero');
  }
  return out;
}

export function encodePaymentId(input: string): Uint8Array {
  return input.startsWith('0x') ? encodePaymentIdHex(input) : encodePaymentIdUtf8(input);
}

export function decodePaymentIdUtf8(paymentId: Uint8Array): string | null {
  if (!(paymentId instanceof Uint8Array) || paymentId.byteLength !== MEMO_PAYMENT_ID_LEN) {
    return null;
  }
  let len = MEMO_PAYMENT_ID_LEN;
  while (len > 0 && paymentId[len - 1] === 0) len--;
  if (len === 0) return null;
  for (let i = 0; i < len; i++) {
    if (paymentId[i] === 0) return null;
  }
  try {
    return utf8Decoder.decode(paymentId.subarray(0, len));
  } catch {
    return null;
  }
}

export function formatPaymentId(paymentId: Uint8Array): string | null {
  if (!(paymentId instanceof Uint8Array) || paymentId.byteLength !== MEMO_PAYMENT_ID_LEN) {
    throw new RangeError(`paymentId must be a ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array`);
  }
  if (isZeroPaymentId(paymentId)) return null;
  const text = decodePaymentIdUtf8(paymentId);
  if (
    text !== null &&
    text.length > 0 &&
    !/[\x00-\x1f\x7f-\x9f\uFEFF]/.test(text) &&
    !text.startsWith('0x')
  ) {
    try {
      const roundTrip = encodePaymentId(text);
      let same = roundTrip.byteLength === paymentId.byteLength;
      for (let i = 0; same && i < paymentId.byteLength; i++) {
        if (roundTrip[i] !== paymentId[i]) same = false;
      }
      if (same) return text;
    } catch {
      // Fall back to canonical 0x hex when text would not round-trip identically.
    }
  }
  let hex = '0x';
  for (let i = 0; i < MEMO_PAYMENT_ID_LEN; i++) {
    hex += paymentId[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

// =============================================================================
// PQ Key Derivation (`nk`-rooted self-memo & HRW decoy keys) & Memo KDFs
// =============================================================================

export function validateNk(nk: Uint8Array): void {
  if (!(nk instanceof Uint8Array) || nk.byteLength !== 32) {
    throw new RangeError('nk must be a 32-byte Uint8Array');
  }
  if (isAllZero32(nk) || !isCanonicalFr(nk)) {
    throw new RangeError('nk must be a non-zero canonical BLS12-381 Fr scalar');
  }
}

export function deriveSelfMemoKey(nk: Uint8Array): Uint8Array {
  validateNk(nk);
  return hkdf(
    sha256,
    nk,
    utf8Encoder.encode(HKDF_SALT_SELF_MEMO_ROOT),
    utf8Encoder.encode(HKDF_INFO_SELF_MEMO_KEY),
    32,
  );
}

export function deriveDecoyKey(nk: Uint8Array): Uint8Array {
  validateNk(nk);
  return hkdf(
    sha256,
    nk,
    utf8Encoder.encode(HKDF_SALT_DECOY_ROOT),
    utf8Encoder.encode(HKDF_INFO_DECOY_KEY),
    32,
  );
}

function deriveSelfShared(selfMemoKey: Uint8Array, epk32: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8Encoder.encode(KDF_DOMAIN_SELF_SHARED), selfMemoKey, epk32));
}

function deriveXWingNoteShared(xwingSs: Uint8Array, kemId: Uint8Array): Uint8Array {
  return hkdf(sha256, xwingSs, utf8Encoder.encode(XWING_NOTE_HKDF_SALT), kemId, 32);
}

function deriveViewTag(shared: Uint8Array): Uint8Array {
  return sha256Domain(KDF_DOMAIN_VIEW_TAG, shared).slice(0, 2);
}

function deriveMemoKeyNonce(shared: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  return {
    key: sha256Domain(KDF_DOMAIN_MEMO_KEY, shared),
    nonce: sha256Domain(KDF_DOMAIN_MEMO_NONCE, shared).slice(0, 12),
  };
}

function deriveStandardTweakBlinding(shared: Uint8Array): {
  tweak: Uint8Array;
  blinding: Uint8Array;
} {
  return {
    tweak: maskToFrBe(sha256Domain(KDF_DOMAIN_TWEAK, shared)),
    blinding: maskToFrBe(sha256Domain(KDF_DOMAIN_BLIND, shared)),
  };
}

function deriveDynamicParams(
  shared: Uint8Array,
  epk: Uint8Array,
): { tweak: Uint8Array; blinding: Uint8Array; dynMask72: Uint8Array } {
  return {
    tweak: maskToFrBe(sha256Domain(KDF_DOMAIN_DYN_TWEAK, shared)),
    blinding: maskToFrBe(sha256Domain(KDF_DOMAIN_DYN_BLIND, shared)),
    dynMask72: hkdf(sha256, shared, utf8Encoder.encode(KDF_DOMAIN_DYN_MASK), epk, MEMO_CT_LEN),
  };
}

export function deriveRefundBlinding(outBlinding32: Uint8Array): Uint8Array {
  if (!(outBlinding32 instanceof Uint8Array) || outBlinding32.byteLength !== 32) {
    throw new RangeError('outBlinding must be 32 bytes');
  }
  return maskToFrBe(sha256Domain(KDF_DOMAIN_REFUND_BLIND, outBlinding32));
}

export function deriveRefundMask72(dynMask72: Uint8Array): Uint8Array {
  if (!(dynMask72 instanceof Uint8Array) || dynMask72.byteLength !== MEMO_CT_LEN) {
    throw new RangeError(`dynMask72 must be ${MEMO_CT_LEN} bytes`);
  }
  const m0 = sha256Domain(KDF_DOMAIN_REFUND_MASK_0, dynMask72);
  const m1 = sha256Domain(KDF_DOMAIN_REFUND_MASK_1, dynMask72);
  const m2 = sha256Domain(KDF_DOMAIN_REFUND_MASK_2, dynMask72);
  const out = new Uint8Array(MEMO_CT_LEN);
  out.set(m0, 0);
  out.set(m1, 32);
  out.set(m2.subarray(0, 8), 64);
  return out;
}

// =============================================================================
// PQ Hybrid X-Wing (3rd-party) & PQ Symmetric `nk`-Keyed (Self) Note Memos
// =============================================================================

export interface EncryptedXWingMemo {
  memoEntry: Uint8Array; // 106 B
  kemCt: Uint8Array; // 1,120 B
  stealthOwner: Uint8Array; // 32 B
  tweak: Uint8Array; // 32 B (redacted)
  blinding: Uint8Array; // 32 B (redacted)
}

export interface EncryptedSelfMemo {
  memoEntry: Uint8Array; // 106 B
  stealthOwner: Uint8Array; // 32 B
  tweak: Uint8Array; // 32 B (redacted)
  blinding: Uint8Array; // 32 B (redacted)
}

export interface DynamicMemoPrep {
  dynMemoHead: Uint8Array; // 34 B
  dynMask72: Uint8Array; // 72 B (redacted)
  memoInput106: Uint8Array; // 106 B (redacted)
  kemCt: Uint8Array | null; // 1,120 B if X-Wing, null if self-memo
  stealthOwner: Uint8Array; // 32 B
  userPre: Uint8Array; // 32 B
  tweak: Uint8Array; // 32 B (redacted)
  blinding: Uint8Array; // 32 B (redacted)
}

export interface DecryptedMemo {
  amount: bigint;
  mint: Uint8Array; // 32 B
  paymentId: Uint8Array; // 14 B
  tweak: Uint8Array; // 32 B (redacted)
  blinding: Uint8Array; // 32 B (redacted)
  stealthOwner: Uint8Array; // 32 B
  isDynamic: boolean;
  isRefund: boolean;
  isSelfMemo: boolean;
}

function normalizePaymentIdInput(paymentId?: Uint8Array | string | null): Uint8Array {
  if (!paymentId) return new Uint8Array(MEMO_PAYMENT_ID_LEN);
  if (typeof paymentId === 'string') return encodePaymentId(paymentId);
  if (paymentId instanceof Uint8Array && paymentId.byteLength === MEMO_PAYMENT_ID_LEN) {
    return paymentId;
  }
  throw new RangeError(`paymentId must be a ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array or string`);
}

function encryptMemoFromShared(
  recipientSpendPk: Uint8Array,
  epk32: Uint8Array,
  shared: Uint8Array,
  amount: bigint,
  mint32: Uint8Array,
  paymentId14: Uint8Array,
): { memoEntry: Uint8Array; stealthOwner: Uint8Array; tweak: Uint8Array; blinding: Uint8Array } {
  if (typeof amount !== 'bigint' || amount < 0n || amount > U64_MAX) {
    throw new RangeError(`amount must be u64 bigint, got ${String(amount)}`);
  }
  if (!(mint32 instanceof Uint8Array) || mint32.byteLength !== 32) {
    throw new RangeError('mint must be 32-byte Uint8Array');
  }
  const spk = frFromBeBytesStrict(recipientSpendPk);
  const vt = deriveViewTag(shared);
  const { key, nonce } = deriveMemoKeyNonce(shared);
  const { tweak, blinding } = deriveStandardTweakBlinding(shared);
  const twFr = frFromBeBytesStrict(tweak);
  const stealthOwner = frToBeBytes(deriveStealthOwner(spk, twFr));

  const plain = new Uint8Array(MEMO_PLAINTEXT_LEN);
  plain[0] = MEMO_VERSION_V2;
  new DataView(plain.buffer).setBigUint64(1, amount, true);
  plain.set(mint32, 9);
  plain.set(paymentId14, 41);
  plain[55] = 0;

  const aad = new Uint8Array(DYN_MEMO_HEAD_LEN);
  aad.set(vt, 0);
  aad.set(epk32, 2);

  try {
    const ct = chacha20Poly1305Encrypt(key, nonce, plain, aad);
    const memoEntry = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    memoEntry.set(aad, 0);
    memoEntry.set(ct, DYN_MEMO_HEAD_LEN);
    return { memoEntry, stealthOwner, tweak, blinding };
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}

function resolveFullRecipient(recipient: ParsedFullAudrenAddress | string): ParsedFullAudrenAddress {
  return typeof recipient === 'string' ? parseAudrenFullAddress(recipient) : recipient;
}

/** Deterministic X-Wing 3rd-party note memo encryption (for test vectors & reproducible builds). */
export function encryptNoteMemoDerand(
  recipient: ParsedFullAudrenAddress | string,
  amount: bigint,
  mint32: Uint8Array,
  eseed64: Uint8Array,
  paymentId?: Uint8Array | string | null,
): EncryptedXWingMemo {
  const rec = resolveFullRecipient(recipient);
  const pid14 = normalizePaymentIdInput(paymentId);
  const { sharedSecret, ciphertext, kemId } = xwingEncapsulateDerand(rec.xwingPk, eseed64);
  const shared = deriveXWingNoteShared(sharedSecret, kemId);
  try {
    const enc = encryptMemoFromShared(rec.spendPk, kemId, shared, amount, mint32, pid14);
    return attachMemoRedaction(
      { ...enc, kemCt: ciphertext },
      () => ({
        memoEntryLen: enc.memoEntry.byteLength,
        kemCtLen: ciphertext.byteLength,
        tweak: '[REDACTED]',
        blinding: '[REDACTED]',
      }),
      'EncryptedXWingMemo',
    );
  } finally {
    sharedSecret.fill(0);
    shared.fill(0);
  }
}

/** Randomized X-Wing 3rd-party note memo encryption using `crypto.getRandomValues`. */
export function encryptNoteMemo(
  recipient: ParsedFullAudrenAddress | string,
  amount: bigint,
  mint32: Uint8Array,
  paymentId?: Uint8Array | string | null,
): EncryptedXWingMemo {
  const eseed = new Uint8Array(64);
  globalThis.crypto.getRandomValues(eseed);
  try {
    return encryptNoteMemoDerand(recipient, amount, mint32, eseed, paymentId);
  } finally {
    eseed.fill(0);
  }
}

/**
 * Encrypt self-change to the sender's OWN `audpq1...` X-Wing key for constant-shape 2-capsule
 * transfers while maintaining 100% seed recovery via the sender's `FullViewingKey`.
 */
export function encryptSelfChangeWithXWingPadding(
  senderFullAddress: ParsedFullAudrenAddress | string,
  amount: bigint,
  mint32: Uint8Array,
  paymentId?: Uint8Array | string | null,
): EncryptedXWingMemo {
  return encryptNoteMemo(senderFullAddress, amount, mint32, paymentId);
}

/** Encrypt a PQ symmetric `nk`-keyed self-memo (`0 B` KEM overhead, zero X-Wing capsule). */
export function encryptSelfNoteMemo(
  fvk: FullViewingKey,
  amount: bigint,
  mint32: Uint8Array,
  paymentId?: Uint8Array | string | null,
  epkOverride32?: Uint8Array,
): EncryptedSelfMemo {
  const selfKey = deriveSelfMemoKey(fvk.nk);
  const pid14 = normalizePaymentIdInput(paymentId);
  let epk: Uint8Array;
  if (epkOverride32) {
    if (epkOverride32.byteLength !== 32 || isAllZero32(epkOverride32)) {
      throw new RangeError('epkOverride32 must be non-zero 32 bytes');
    }
    epk = new Uint8Array(epkOverride32);
  } else {
    const rnd = new Uint8Array(32);
    do {
      globalThis.crypto.getRandomValues(rnd);
    } while (isAllZero32(rnd));
    epk = rnd;
  }
  const shared = deriveSelfShared(selfKey, epk);
  try {
    const enc = encryptMemoFromShared(fvk.spendPk, epk, shared, amount, mint32, pid14);
    return attachMemoRedaction(
      enc,
      () => ({
        memoEntryLen: enc.memoEntry.byteLength,
        tweak: '[REDACTED]',
        blinding: '[REDACTED]',
      }),
      'EncryptedSelfMemo',
    );
  } finally {
    selfKey.fill(0);
    shared.fill(0);
  }
}

/** Prepare a dynamic note memo (`Deposit 0x20` or `ExecViaEscrow` output) for a 3rd-party recipient (X-Wing). */
export function prepareDynamicNoteMemo(
  recipient: ParsedFullAudrenAddress | string,
  eseedOverride64?: Uint8Array,
): DynamicMemoPrep {
  const rec = resolveFullRecipient(recipient);
  const encap = eseedOverride64
    ? xwingEncapsulateDerand(rec.xwingPk, eseedOverride64)
    : xwingEncapsulate(rec.xwingPk);
  const shared = deriveXWingNoteShared(encap.sharedSecret, encap.kemId);
  try {
    const vt = deriveViewTag(shared);
    const { tweak, blinding, dynMask72 } = deriveDynamicParams(shared, encap.kemId);
    const spk = frFromBeBytesStrict(rec.spendPk);
    const stFr = deriveStealthOwner(spk, frFromBeBytesStrict(tweak));
    const stealthOwner = frToBeBytes(stFr);
    const userPre = frToBeBytes(computeDepositUserPre(stFr, frFromBeBytesStrict(blinding)));
    const dynMemoHead = new Uint8Array(DYN_MEMO_HEAD_LEN);
    dynMemoHead.set(vt, 0);
    dynMemoHead.set(encap.kemId, 2);
    const memoInput106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    memoInput106.set(dynMemoHead, 0);
    memoInput106.set(dynMask72, DYN_MEMO_HEAD_LEN);
    return attachMemoRedaction(
      {
        dynMemoHead,
        dynMask72,
        memoInput106,
        kemCt: encap.ciphertext,
        stealthOwner,
        userPre,
        tweak,
        blinding,
      },
      () => ({
        hasKemCt: true,
        tweak: '[REDACTED]',
        blinding: '[REDACTED]',
        dynMask72: '[REDACTED]',
      }),
      'DynamicMemoPrep',
    );
  } finally {
    encap.sharedSecret.fill(0);
    shared.fill(0);
  }
}

/** Prepare a PQ symmetric `nk`-keyed dynamic self-memo (`0 B` KEM). */
export function prepareDynamicSelfNoteMemo(
  fvk: FullViewingKey,
  epkOverride32?: Uint8Array,
): DynamicMemoPrep {
  const selfKey = deriveSelfMemoKey(fvk.nk);
  let epk: Uint8Array;
  if (epkOverride32) {
    if (epkOverride32.byteLength !== 32 || isAllZero32(epkOverride32)) {
      throw new RangeError('epkOverride32 must be non-zero 32 bytes');
    }
    epk = new Uint8Array(epkOverride32);
  } else {
    const rnd = new Uint8Array(32);
    do {
      globalThis.crypto.getRandomValues(rnd);
    } while (isAllZero32(rnd));
    epk = rnd;
  }
  const shared = deriveSelfShared(selfKey, epk);
  try {
    const vt = deriveViewTag(shared);
    const { tweak, blinding, dynMask72 } = deriveDynamicParams(shared, epk);
    const spk = frFromBeBytesStrict(fvk.spendPk);
    const stFr = deriveStealthOwner(spk, frFromBeBytesStrict(tweak));
    const stealthOwner = frToBeBytes(stFr);
    const userPre = frToBeBytes(computeDepositUserPre(stFr, frFromBeBytesStrict(blinding)));
    const dynMemoHead = new Uint8Array(DYN_MEMO_HEAD_LEN);
    dynMemoHead.set(vt, 0);
    dynMemoHead.set(epk, 2);
    const memoInput106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    memoInput106.set(dynMemoHead, 0);
    memoInput106.set(dynMask72, DYN_MEMO_HEAD_LEN);
    return attachMemoRedaction(
      {
        dynMemoHead,
        dynMask72,
        memoInput106,
        kemCt: null,
        stealthOwner,
        userPre,
        tweak,
        blinding,
      },
      () => ({
        hasKemCt: false,
        tweak: '[REDACTED]',
        blinding: '[REDACTED]',
        dynMask72: '[REDACTED]',
      }),
      'DynamicMemoPrep',
    );
  } finally {
    selfKey.fill(0);
    shared.fill(0);
  }
}

export function checkSelfMemoViewTag(
  fvk: FullViewingKey,
  viewTag2: Uint8Array,
  epk32: Uint8Array,
): boolean {
  if (viewTag2.byteLength !== 2 || epk32.byteLength !== 32) return false;
  try {
    const selfKey = deriveSelfMemoKey(fvk.nk);
    const shared = deriveSelfShared(selfKey, epk32);
    const expected = deriveViewTag(shared);
    selfKey.fill(0);
    shared.fill(0);
    return bytesEqual(expected, viewTag2);
  } catch {
    return false;
  }
}

/**
 * Attempt to decrypt a `106 B` SoA memo entry (X-Wing when `kemCt` is provided, or PQ symmetric
 * `nk`-keyed self-memo when `kemCt` is `null`), supporting static AEAD memos, dynamic `AUDQDYN1`
 * memos, and `ExecViaEscrow` `AUDQRFD1` refund memos.
 */
export function tryDecryptMemoEntry(
  fvk: FullViewingKey,
  memoEntry106: Uint8Array,
  kemCt: Uint8Array | null,
  isDynamic: boolean,
  isRefund: boolean,
): DecryptedMemo | null {
  if (!(memoEntry106 instanceof Uint8Array) || memoEntry106.byteLength !== MEMO_ENTRY_WIRE_LEN) {
    return null;
  }
  const vt = memoEntry106.subarray(0, 2);
  const epk = memoEntry106.subarray(2, 34);
  const ct = memoEntry106.subarray(34, MEMO_ENTRY_WIRE_LEN);

  let shared: Uint8Array;
  let isSelfMemo: boolean;
  if (kemCt !== null) {
    if (!(kemCt instanceof Uint8Array) || kemCt.byteLength !== XWING_CT_LEN) return null;
    if (!bytesEqual(computeKemId(kemCt), epk)) return null;
    let ss: Uint8Array;
    try {
      ss = xwingDecapsulate(fvk.xwingSeed, kemCt);
    } catch {
      return null;
    }
    try {
      shared = deriveXWingNoteShared(ss, epk);
    } finally {
      ss.fill(0);
    }
    isSelfMemo = false;
  } else {
    let selfKey: Uint8Array;
    try {
      selfKey = deriveSelfMemoKey(fvk.nk);
    } catch {
      return null;
    }
    try {
      shared = deriveSelfShared(selfKey, epk);
    } finally {
      selfKey.fill(0);
    }
    isSelfMemo = true;
  }

  try {
    if (!bytesEqual(deriveViewTag(shared), vt)) return null;
    if (!isCanonicalFr(fvk.spendPk)) return null;
    const spk = frFromBeBytesStrict(fvk.spendPk);

    if (isDynamic) {
      const { tweak, blinding: rawBlinding, dynMask72 } = deriveDynamicParams(shared, epk);
      const effectiveMask = isRefund ? deriveRefundMask72(dynMask72) : dynMask72;
      const plain = new Uint8Array(MEMO_CT_LEN);
      for (let i = 0; i < MEMO_CT_LEN; i++) plain[i] = ct[i]! ^ effectiveMask[i]!;
      const expectedMagic = isRefund ? DYN_REFUND_MAGIC_BYTES : DYN_MEMO_MAGIC_BYTES;
      if (!bytesEqual(plain.subarray(0, 8), expectedMagic)) return null;
      for (let i = 48; i < MEMO_CT_LEN; i++) {
        if (plain[i] !== 0) return null;
      }
      const amount = new DataView(plain.buffer).getBigUint64(8, true);
      const mint = plain.slice(16, 48);
      const blinding = isRefund ? deriveRefundBlinding(rawBlinding) : rawBlinding;
      const stealthOwner = frToBeBytes(deriveStealthOwner(spk, frFromBeBytesStrict(tweak)));
      return attachMemoRedaction(
        {
          amount,
          mint,
          paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
          tweak,
          blinding,
          stealthOwner,
          isDynamic: true,
          isRefund,
          isSelfMemo,
        },
        () => ({
          amount: amount.toString(),
          isDynamic: true,
          isRefund,
          isSelfMemo,
          tweak: '[REDACTED]',
          blinding: '[REDACTED]',
        }),
        'DecryptedMemo',
      );
    }

    if (isRefund) return null;
    const { key, nonce } = deriveMemoKeyNonce(shared);
    const aad = memoEntry106.subarray(0, DYN_MEMO_HEAD_LEN);
    let plain: Uint8Array | null;
    try {
      plain = chacha20Poly1305Decrypt(key, nonce, ct, aad);
    } finally {
      key.fill(0);
    }
    if (!plain || plain.byteLength !== MEMO_PLAINTEXT_LEN) return null;
    if (plain[0] !== MEMO_VERSION_V2 || plain[55] !== 0) return null;

    const amount = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getBigUint64(1, true);
    const mint = plain.slice(9, 41);
    const paymentId = plain.slice(41, 55);
    const { tweak, blinding } = deriveStandardTweakBlinding(shared);
    const stealthOwner = frToBeBytes(deriveStealthOwner(spk, frFromBeBytesStrict(tweak)));
    return attachMemoRedaction(
      {
        amount,
        mint,
        paymentId,
        tweak,
        blinding,
        stealthOwner,
        isDynamic: false,
        isRefund: false,
        isSelfMemo,
      },
      () => ({
        amount: amount.toString(),
        isDynamic: false,
        isRefund: false,
        isSelfMemo,
        tweak: '[REDACTED]',
        blinding: '[REDACTED]',
      }),
      'DecryptedMemo',
    );
  } finally {
    shared.fill(0);
  }
}
