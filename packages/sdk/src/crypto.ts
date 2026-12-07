/**
 * Pure TypeScript RFC 8439 ChaCha20-Poly1305 AEAD, post-quantum symmetric `nk`-rooted
 * self-note memos (`HKDF-SHA256`), X25519 low-order-safe versioned `106 B` SoA note memo
 * encryption/decryption (with `34 B` AEAD AAD + `14 B` `paymentId`), and domain-separated
 * `72 B` `AUD1DYN1` / `AUD1RFD1` XOR-masked dynamic memo helpers matching
 * `crates/client/src/keys.rs` byte-for-byte.
 */

import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  BN254_FR_MODULUS,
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
  MEMO_VERSION_V1,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
} from './constants.js';
import type { FullViewingKey } from './keys.js';
import { parseAudrenAddress } from './pda.js';
import {
  bytes32ToFrMasked,
  computeNoteCommitment,
  deriveAssetId,
  deriveStealthOwner,
  frFromBeBytesStrict,
  frToBeBytes,
  isCanonicalFr,
} from './poseidon.js';

export const HKDF_SALT_SELF_MEMO_ROOT = 'audren/v1/self_memo_root';
export const HKDF_INFO_SELF_MEMO_KEY = 'audren/v1/self_memo_key';
export const HKDF_SALT_DECOY_ROOT = 'audren/v1/decoy_root';
export const HKDF_INFO_DECOY_KEY = 'audren/v1/decoy_key';
export const KDF_DOMAIN_SELF_SHARED = 'audren/v1/self_shared';

const MEMO_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

function attachMemoRedaction<T extends object>(
  obj: T,
  summary: () => Record<string, unknown>,
  label: string,
): T {
  for (const secretProp of [
    'tweak',
    'blinding',
    'blindingBytes',
    'dynMask72',
    'dynamicMemoInput106',
  ] as const) {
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

const utf8Encoder = new TextEncoder();
const utf8DecoderStrict = new TextDecoder('utf-8', { fatal: true });
const DYN_MAGIC_BYTES = utf8Encoder.encode(DYN_MEMO_MAGIC);
const DYN_REFUND_MAGIC_BYTES = utf8Encoder.encode(DYN_REFUND_MAGIC);
const DYN_MASK_LABEL_BYTES = utf8Encoder.encode(KDF_DOMAIN_DYN_MASK);
const SELF_SHARED_LABEL_BYTES = utf8Encoder.encode(KDF_DOMAIN_SELF_SHARED);
const HKDF_SALT_SELF_MEMO_ROOT_BYTES = utf8Encoder.encode(HKDF_SALT_SELF_MEMO_ROOT);
const HKDF_INFO_SELF_MEMO_KEY_BYTES = utf8Encoder.encode(HKDF_INFO_SELF_MEMO_KEY);
const HKDF_SALT_DECOY_ROOT_BYTES = utf8Encoder.encode(HKDF_SALT_DECOY_ROOT);
const HKDF_INFO_DECOY_KEY_BYTES = utf8Encoder.encode(HKDF_INFO_DECOY_KEY);
const X25519_PROBE_SCALAR = new Uint8Array(32).fill(0x09);
const CURVE25519_P_LE = new Uint8Array([
  0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
]);
const U64_MAX = 0xffff_ffff_ffff_ffffn;

// =============================================================================
// RFC 8439 ChaCha20-Poly1305 AEAD (zero extra dependencies)
// =============================================================================

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a]! + s[b]!) >>> 0;
  s[d] = rotl32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotl32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]!) >>> 0;
  s[d] = rotl32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotl32(s[b]! ^ s[c]!, 7);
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
      for (let i = 0; i < n; i++) {
        out[off + i] = input[off + i]! ^ ks[i]!;
      }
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
    throw new RangeError(
      `ChaCha20-Poly1305 key must be 32-byte Uint8Array, got ${key instanceof Uint8Array ? key.byteLength : String(key)}`,
    );
  }
  if (!(nonce instanceof Uint8Array) || nonce.byteLength !== 12) {
    throw new RangeError(
      `ChaCha20-Poly1305 nonce must be 12-byte Uint8Array, got ${nonce instanceof Uint8Array ? nonce.byteLength : String(nonce)}`,
    );
  }
  if (!(plaintext instanceof Uint8Array)) {
    throw new RangeError('ChaCha20-Poly1305 plaintext must be a Uint8Array');
  }
  if (!(aad instanceof Uint8Array)) {
    throw new RangeError('ChaCha20-Poly1305 aad must be a Uint8Array');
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
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) {
    throw new RangeError(
      `ChaCha20-Poly1305 key must be 32-byte Uint8Array, got ${key instanceof Uint8Array ? key.byteLength : String(key)}`,
    );
  }
  if (!(nonce instanceof Uint8Array) || nonce.byteLength !== 12) {
    throw new RangeError(
      `ChaCha20-Poly1305 nonce must be 12-byte Uint8Array, got ${nonce instanceof Uint8Array ? nonce.byteLength : String(nonce)}`,
    );
  }
  if (
    !(ciphertextWithTag instanceof Uint8Array) ||
    ciphertextWithTag.byteLength < 16 ||
    !(aad instanceof Uint8Array)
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
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= tag[i]! ^ expected[i]!;
    if (diff !== 0) return null;
    return chacha20Xor(key, 1, nonce, ct);
  } finally {
    otkBlock.fill(0);
  }
}

// =============================================================================
// Audren v1 Versioned 106-Byte SoA Note Memos (72 B Ciphertext + 34 B AAD)
// =============================================================================

export interface DecryptedMemo {
  tweak: bigint;
  blinding: bigint;
  amount: bigint;
  mint: Uint8Array;
  memoVersion: number;
  memoFlags: number;
  paymentId: Uint8Array;
  isDynamic: boolean;
}

function isAllZero32(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return true;
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= bytes[i]!;
  return acc === 0;
}

/** Validate a 32-byte big-endian BN254 nullifier key `nk`: must be non-zero and strictly `< r`. */
export function validateNk(nk: Uint8Array): void {
  if (!(nk instanceof Uint8Array) || nk.byteLength !== 32) {
    throw new RangeError(
      `nk must be a 32-byte Uint8Array, got ${nk instanceof Uint8Array ? nk.byteLength : String(nk)}`,
    );
  }
  if (isAllZero32(nk) || !isCanonicalFr(nk)) {
    throw new RangeError('nk must be a non-zero canonical BN254 Fr scalar (< r)');
  }
}

/**
 * Derive the 32-byte post-quantum symmetric self-memo root key from `nk` via HKDF-SHA256:
 * `HKDF-SHA256(ikm = nk, salt = "audren/v1/self_memo_root", info = "audren/v1/self_memo_key")`.
 */
export function deriveSelfMemoKey(nk: Uint8Array): Uint8Array {
  validateNk(nk);
  return hkdf(sha256, nk, HKDF_SALT_SELF_MEMO_ROOT_BYTES, HKDF_INFO_SELF_MEMO_KEY_BYTES, 32);
}

/**
 * Derive the 32-byte post-quantum Rendezvous HRW decoy key from `nk` via HKDF-SHA256:
 * `HKDF-SHA256(ikm = nk, salt = "audren/v1/decoy_root", info = "audren/v1/decoy_key")`.
 */
export function deriveDecoyKey(nk: Uint8Array): Uint8Array {
  validateNk(nk);
  return hkdf(sha256, nk, HKDF_SALT_DECOY_ROOT_BYTES, HKDF_INFO_DECOY_KEY_BYTES, 32);
}

function isCanonicalCurve25519U(u: Uint8Array): boolean {
  if (!(u instanceof Uint8Array) || u.byteLength !== 32) return false;
  for (let i = 31; i >= 0; i--) {
    const ui = u[i]!;
    const pi = CURVE25519_P_LE[i]!;
    if (ui < pi) return true;
    if (ui > pi) return false;
  }
  return false;
}

function isContributoryX25519Point(pk: Uint8Array): boolean {
  const probe = computeContributorySharedSecret(X25519_PROBE_SCALAR, pk);
  if (!probe) return false;
  probe.fill(0);
  return true;
}

function deriveSelfShared(selfMemoKey: Uint8Array, epk: Uint8Array): Uint8Array {
  const buf = new Uint8Array(SELF_SHARED_LABEL_BYTES.byteLength + 64);
  try {
    buf.set(SELF_SHARED_LABEL_BYTES, 0);
    buf.set(selfMemoKey, SELF_SHARED_LABEL_BYTES.byteLength);
    buf.set(epk, SELF_SHARED_LABEL_BYTES.byteLength + 32);
    return sha256(buf);
  } finally {
    buf.fill(0);
  }
}

function computeContributorySharedSecret(secret32: Uint8Array, public32: Uint8Array): Uint8Array | null {
  if (
    !(secret32 instanceof Uint8Array) ||
    secret32.byteLength !== 32 ||
    !(public32 instanceof Uint8Array) ||
    public32.byteLength !== 32
  ) {
    return null;
  }
  if (isAllZero32(public32)) {
    return null;
  }
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(secret32, public32);
  } catch {
    return null;
  }
  if (isAllZero32(shared)) {
    return null;
  }
  return shared;
}

function sha256Labeled(label: string, data: Uint8Array): Uint8Array {
  if (!(data instanceof Uint8Array)) {
    throw new RangeError(`sha256Labeled data must be a Uint8Array, got ${String(data)}`);
  }
  const lb = utf8Encoder.encode(label);
  const buf = new Uint8Array(lb.byteLength + data.byteLength);
  try {
    buf.set(lb, 0);
    buf.set(data, lb.byteLength);
    return sha256(buf);
  } finally {
    buf.fill(0);
  }
}

function sha256LabeledSlice(label: string, data: Uint8Array, len: number): Uint8Array {
  const digest = sha256Labeled(label, data);
  try {
    return digest.slice(0, len);
  } finally {
    digest.fill(0);
  }
}

function sha256LabeledToFrMasked(label: string, data: Uint8Array): bigint {
  const digest = sha256Labeled(label, data);
  try {
    return bytes32ToFrMasked(digest);
  } finally {
    digest.fill(0);
  }
}

function deriveDynMask72(shared: Uint8Array): Uint8Array {
  if (!(shared instanceof Uint8Array) || shared.byteLength !== 32) {
    throw new RangeError('shared secret must be a 32-byte Uint8Array');
  }
  const buf = new Uint8Array(DYN_MASK_LABEL_BYTES.byteLength + 32 + 1);
  let b0: Uint8Array | null = null;
  let b1: Uint8Array | null = null;
  let b2: Uint8Array | null = null;
  try {
    buf.set(DYN_MASK_LABEL_BYTES, 0);
    buf.set(shared, DYN_MASK_LABEL_BYTES.byteLength);
    const out = new Uint8Array(MEMO_CT_LEN);
    buf[DYN_MASK_LABEL_BYTES.byteLength + 32] = 0;
    b0 = sha256(buf);
    out.set(b0, 0);
    buf[DYN_MASK_LABEL_BYTES.byteLength + 32] = 1;
    b1 = sha256(buf);
    out.set(b1, 32);
    buf[DYN_MASK_LABEL_BYTES.byteLength + 32] = 2;
    b2 = sha256(buf);
    out.set(b2.subarray(0, 8), 64);
    return out;
  } finally {
    buf.fill(0);
    b0?.fill(0);
    b1?.fill(0);
    b2?.fill(0);
  }
}

/**
 * Encrypt a versioned `106 B` SoA note memo (`view_tag[2] || epk[32] || ct[72]`) with
 * `34 B` AEAD AAD (`view_tag[2] || epk[32]`) and `56 B` plaintext
 * (`amount_le[8] || mint[32] || memo_ver[1](1) || memo_flags[1](0) || payment_id[14]`).
 *
 * Rejects low-order X25519 recipient public keys (non-contributory all-zero shared secret).
 */
export function encryptNoteMemo(
  recipientViewPk: Uint8Array,
  ephSecret32: Uint8Array,
  amount: bigint,
  mint32: Uint8Array,
  paymentId?: Uint8Array,
): { tweak: bigint; blinding: bigint; memo: Uint8Array } {
  if (
    !(recipientViewPk instanceof Uint8Array) ||
    recipientViewPk.byteLength !== 32 ||
    !(ephSecret32 instanceof Uint8Array) ||
    ephSecret32.byteLength !== 32 ||
    !(mint32 instanceof Uint8Array) ||
    mint32.byteLength !== 32
  ) {
    throw new RangeError('recipientViewPk, ephSecret32, and mint32 must be 32-byte Uint8Arrays');
  }
  if (typeof amount !== 'bigint' || amount < 0n || amount > U64_MAX) {
    throw new RangeError(`amount must be a u64 bigint in 0..=2^64-1, got ${String(amount)}`);
  }
  if (
    paymentId !== undefined &&
    (!(paymentId instanceof Uint8Array) || paymentId.byteLength !== MEMO_PAYMENT_ID_LEN)
  ) {
    throw new RangeError(
      `paymentId must be a ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array, got ${paymentId instanceof Uint8Array ? paymentId.byteLength : String(paymentId)}`,
    );
  }
  const ephPub = x25519.getPublicKey(ephSecret32);
  const shared = computeContributorySharedSecret(ephSecret32, recipientViewPk);
  if (!shared) {
    throw new Error('Low-order X25519 recipientViewPk (non-contributory shared secret)');
  }
  let aeadKey: Uint8Array | null = null;
  let nonce: Uint8Array | null = null;
  let plain: Uint8Array | null = null;
  try {
    const viewTag = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    aeadKey = sha256Labeled(KDF_DOMAIN_MEMO_KEY, shared);
    nonce = sha256LabeledSlice(KDF_DOMAIN_MEMO_NONCE, shared, 12);
    const tweak = sha256LabeledToFrMasked(KDF_DOMAIN_TWEAK, shared);
    const blinding = sha256LabeledToFrMasked(KDF_DOMAIN_BLIND, shared);

    const aad = new Uint8Array(DYN_MEMO_HEAD_LEN);
    aad.set(viewTag, 0);
    aad.set(ephPub, 2);

    plain = new Uint8Array(MEMO_PLAINTEXT_LEN);
    new DataView(plain.buffer).setBigUint64(0, amount, true);
    plain.set(mint32, 8);
    plain[40] = MEMO_VERSION_V1;
    plain[41] = 0;
    if (paymentId) {
      plain.set(paymentId, 42);
    }
    const ct72 = chacha20Poly1305Encrypt(aeadKey, nonce, plain, aad);

    const memo = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    memo.set(aad, 0);
    memo.set(ct72, DYN_MEMO_HEAD_LEN);
    return attachMemoRedaction(
      { tweak, blinding, memo },
      () => ({ tweak: '<REDACTED>', blinding: '<REDACTED>', memoBytes: memo.byteLength }),
      'EncryptedNoteMemo',
    );
  } finally {
    shared.fill(0);
    aeadKey?.fill(0);
    nonce?.fill(0);
    plain?.fill(0);
  }
}

/**
 * Encrypt a versioned `106 B` SoA self-note memo (`view_tag[2] || epk[32] || ct[72]`) using the
 * wallet's post-quantum symmetric `selfMemoKey = HKDF(nk)`. Wire-indistinguishable on-chain from
 * X25519 memos (`epk = X25519(rand32, G)`).
 */
export function encryptSelfNoteMemo(
  nk: Uint8Array,
  rand32: Uint8Array,
  amount: bigint,
  mint32: Uint8Array,
  paymentId?: Uint8Array,
): { tweak: bigint; blinding: bigint; memo: Uint8Array } {
  if (
    !(rand32 instanceof Uint8Array) ||
    rand32.byteLength !== 32 ||
    !(mint32 instanceof Uint8Array) ||
    mint32.byteLength !== 32
  ) {
    throw new RangeError('rand32 and mint32 must be 32-byte Uint8Arrays');
  }
  if (typeof amount !== 'bigint' || amount < 0n || amount > U64_MAX) {
    throw new RangeError(`amount must be a u64 bigint in 0..=2^64-1, got ${String(amount)}`);
  }
  if (
    paymentId !== undefined &&
    (!(paymentId instanceof Uint8Array) || paymentId.byteLength !== MEMO_PAYMENT_ID_LEN)
  ) {
    throw new RangeError(
      `paymentId must be a ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array, got ${paymentId instanceof Uint8Array ? paymentId.byteLength : String(paymentId)}`,
    );
  }
  const selfMemoKey = deriveSelfMemoKey(nk);
  let shared: Uint8Array | null = null;
  let aeadKey: Uint8Array | null = null;
  let nonce: Uint8Array | null = null;
  let plain: Uint8Array | null = null;
  try {
    const ephPub = x25519.getPublicKey(rand32);
    if (isAllZero32(ephPub)) {
      throw new Error('Degenerate ephemeral X25519 point');
    }
    shared = deriveSelfShared(selfMemoKey, ephPub);
    const viewTag = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    aeadKey = sha256Labeled(KDF_DOMAIN_MEMO_KEY, shared);
    nonce = sha256LabeledSlice(KDF_DOMAIN_MEMO_NONCE, shared, 12);
    const tweak = sha256LabeledToFrMasked(KDF_DOMAIN_TWEAK, shared);
    const blinding = sha256LabeledToFrMasked(KDF_DOMAIN_BLIND, shared);

    const aad = new Uint8Array(DYN_MEMO_HEAD_LEN);
    aad.set(viewTag, 0);
    aad.set(ephPub, 2);

    plain = new Uint8Array(MEMO_PLAINTEXT_LEN);
    new DataView(plain.buffer).setBigUint64(0, amount, true);
    plain.set(mint32, 8);
    plain[40] = MEMO_VERSION_V1;
    plain[41] = 0;
    if (paymentId) {
      plain.set(paymentId, 42);
    }
    const ct72 = chacha20Poly1305Encrypt(aeadKey, nonce, plain, aad);

    const memo = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
    memo.set(aad, 0);
    memo.set(ct72, DYN_MEMO_HEAD_LEN);
    return attachMemoRedaction(
      { tweak, blinding, memo },
      () => ({ tweak: '<REDACTED>', blinding: '<REDACTED>', memoBytes: memo.byteLength }),
      'EncryptedSelfNoteMemo',
    );
  } finally {
    selfMemoKey.fill(0);
    shared?.fill(0);
    aeadKey?.fill(0);
    nonce?.fill(0);
    plain?.fill(0);
  }
}

/**
 * Prepare domain-separated XOR-masked `72 B` `AUD1DYN1` (and optional `AUD1RFD1` refund)
 * dynamic memo parameters for any `ExecViaEscrow` DeFi action addressed to a third-party
 * recipient via X25519. Rejects low-order X25519 recipient public keys.
 */
export function prepareDynamicNoteMemo(
  recipientViewPk: Uint8Array,
  ephSecret32: Uint8Array,
): { tweak: bigint; blinding: bigint; dynHead34: Uint8Array; dynMask72: Uint8Array } {
  if (
    !(recipientViewPk instanceof Uint8Array) ||
    recipientViewPk.byteLength !== 32 ||
    !(ephSecret32 instanceof Uint8Array) ||
    ephSecret32.byteLength !== 32
  ) {
    throw new RangeError('recipientViewPk and ephSecret32 must be 32-byte Uint8Arrays');
  }
  const ephPub = x25519.getPublicKey(ephSecret32);
  const shared = computeContributorySharedSecret(ephSecret32, recipientViewPk);
  if (!shared) {
    throw new Error('Low-order X25519 recipientViewPk (non-contributory shared secret)');
  }
  try {
    const viewTag = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    const dynTweak = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_TWEAK, shared);
    const dynBlinding = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_BLIND, shared);
    const dynMask72 = deriveDynMask72(shared);

    const dynHead34 = new Uint8Array(DYN_MEMO_HEAD_LEN);
    dynHead34.set(viewTag, 0);
    dynHead34.set(ephPub, 2);
    return attachMemoRedaction(
      { tweak: dynTweak, blinding: dynBlinding, dynHead34, dynMask72 },
      () => ({
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
        dynHead34Bytes: dynHead34.byteLength,
        dynMask72: '<REDACTED>',
      }),
      'DynamicNoteMemoPrep',
    );
  } finally {
    shared.fill(0);
  }
}

/**
 * Prepare domain-separated XOR-masked `72 B` `AUD1DYN1` (and optional `AUD1RFD1` refund)
 * dynamic self-note memo parameters for `ExecViaEscrow` using the wallet's post-quantum
 * symmetric `selfMemoKey = HKDF(nk)` (wire-indistinguishable from X25519 dynamic memos).
 */
export function prepareDynamicSelfNoteMemo(
  nk: Uint8Array,
  rand32: Uint8Array,
): { tweak: bigint; blinding: bigint; dynHead34: Uint8Array; dynMask72: Uint8Array } {
  if (!(rand32 instanceof Uint8Array) || rand32.byteLength !== 32) {
    throw new RangeError('rand32 must be a 32-byte Uint8Array');
  }
  const selfMemoKey = deriveSelfMemoKey(nk);
  let shared: Uint8Array | null = null;
  try {
    const ephPub = x25519.getPublicKey(rand32);
    if (isAllZero32(ephPub)) {
      throw new Error('Degenerate ephemeral X25519 point');
    }
    shared = deriveSelfShared(selfMemoKey, ephPub);
    const viewTag = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    const dynTweak = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_TWEAK, shared);
    const dynBlinding = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_BLIND, shared);
    const dynMask72 = deriveDynMask72(shared);

    const dynHead34 = new Uint8Array(DYN_MEMO_HEAD_LEN);
    dynHead34.set(viewTag, 0);
    dynHead34.set(ephPub, 2);
    return attachMemoRedaction(
      { tweak: dynTweak, blinding: dynBlinding, dynHead34, dynMask72 },
      () => ({
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
        dynHead34Bytes: dynHead34.byteLength,
        dynMask72: '<REDACTED>',
      }),
      'DynamicSelfNoteMemoPrep',
    );
  } finally {
    selfMemoKey.fill(0);
    shared?.fill(0);
  }
}

export interface DynamicDepositPrep {
  stealthOwner: bigint;
  stealthOwnerBytes: Uint8Array;
  blinding: bigint;
  blindingBytes: Uint8Array;
  dynMemoHead34: Uint8Array;
  dynMask72: Uint8Array;
  dynamicMemoInput106: Uint8Array;
}

/**
 * Prepare a third-party dynamic-memo `Deposit` (`DEPOSIT_FLAG_DYNAMIC_MEMO = 0x20`) addressed to
 * any BIP-350 Bech32m `aud1...` address. Passes `dynamicMemoInput106` straight into
 * `buildDepositInstruction({ ..., dynamicMemo: true })` so the on-chain program XOR-masks the
 * actual post-transfer net vault balance delta (solving Token-2022 `TransferFeeConfig` and CPI
 * dynamic-amount deposits without knowing `committed_amount` ahead of time).
 */
export function prepareDynamicDepositForRecipient(
  recipientAddress: string,
  ephSecret32: Uint8Array,
): DynamicDepositPrep {
  const addr = parseAudrenAddress(recipientAddress);
  const spendPkFr = frFromBeBytesStrict(addr.spendPk);
  const { tweak, blinding, dynHead34, dynMask72 } = prepareDynamicNoteMemo(
    addr.viewPk,
    ephSecret32,
  );
  const stealthOwner = deriveStealthOwner(spendPkFr, tweak);
  const stealthOwnerBytes = frToBeBytes(stealthOwner);
  const blindingBytes = frToBeBytes(blinding);
  const dynamicMemoInput106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  dynamicMemoInput106.set(dynHead34, 0);
  dynamicMemoInput106.set(dynMask72, DYN_MEMO_HEAD_LEN);
  return attachMemoRedaction(
    {
      stealthOwner,
      stealthOwnerBytes,
      blinding,
      blindingBytes,
      dynMemoHead34: dynHead34,
      dynMask72,
      dynamicMemoInput106,
    },
    () => ({
      stealthOwner: '<REDACTED>',
      blinding: '<REDACTED>',
      dynMemoHead34Bytes: dynHead34.byteLength,
      dynMask72: '<REDACTED>',
      dynamicMemoInput106: '<REDACTED>',
    }),
    'DynamicDepositPrep',
  );
}

/**
 * Prepare a post-quantum symmetric (`nk`-keyed) dynamic-memo self-`Deposit`
 * (`DEPOSIT_FLAG_DYNAMIC_MEMO = 0x20`) for the wallet's own keys.
 */
export function prepareDynamicSelfDeposit(
  spendPk: bigint | Uint8Array,
  nk: Uint8Array,
  rand32: Uint8Array,
): DynamicDepositPrep {
  let spendPkFr: bigint;
  if (typeof spendPk === 'bigint') {
    if (spendPk < 0n || spendPk >= BN254_FR_MODULUS) {
      throw new RangeError('spendPk must be a canonical BN254 Fr scalar in 0..r-1');
    }
    spendPkFr = spendPk;
  } else {
    spendPkFr = frFromBeBytesStrict(spendPk);
  }
  const { tweak, blinding, dynHead34, dynMask72 } = prepareDynamicSelfNoteMemo(nk, rand32);
  const stealthOwner = deriveStealthOwner(spendPkFr, tweak);
  const stealthOwnerBytes = frToBeBytes(stealthOwner);
  const blindingBytes = frToBeBytes(blinding);
  const dynamicMemoInput106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  dynamicMemoInput106.set(dynHead34, 0);
  dynamicMemoInput106.set(dynMask72, DYN_MEMO_HEAD_LEN);
  return attachMemoRedaction(
    {
      stealthOwner,
      stealthOwnerBytes,
      blinding,
      blindingBytes,
      dynMemoHead34: dynHead34,
      dynMask72,
      dynamicMemoInput106,
    },
    () => ({
      stealthOwner: '<REDACTED>',
      blinding: '<REDACTED>',
      dynMemoHead34Bytes: dynHead34.byteLength,
      dynMask72: '<REDACTED>',
      dynamicMemoInput106: '<REDACTED>',
    }),
    'DynamicSelfDepositPrep',
  );
}

const KDF_DOMAIN_HIT_DEDUP = 'audren/v1/hit_dedup';
const KDF_DOMAIN_HIT_DEDUP_SELF = 'audren/v1/hit_dedup_self';

function decryptMemoPayloadForShared(
  shared: Uint8Array,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
  dedupDomain: string,
): { memo: DecryptedMemo; dedupTag: Uint8Array } | null {
  let aeadKey: Uint8Array | null = null;
  let nonce: Uint8Array | null = null;
  let dynMask72: Uint8Array | null = null;
  let plain: Uint8Array | null = null;
  const unmasked = new Uint8Array(MEMO_CT_LEN);
  try {
    const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    if (expVt[0] !== viewTag[0] || expVt[1] !== viewTag[1]) {
      return null;
    }

    aeadKey = sha256Labeled(KDF_DOMAIN_MEMO_KEY, shared);
    nonce = sha256LabeledSlice(KDF_DOMAIN_MEMO_NONCE, shared, 12);

    const aad = new Uint8Array(DYN_MEMO_HEAD_LEN);
    aad.set(viewTag, 0);
    aad.set(epk, 2);

    let memo: DecryptedMemo | null = null;
    let isRefund = false;
    plain = chacha20Poly1305Decrypt(aeadKey, nonce, ct72, aad);
    if (plain !== null) {
      if (plain.byteLength !== MEMO_PLAINTEXT_LEN || plain[40] !== MEMO_VERSION_V1) {
        return null;
      }
      const tweak = sha256LabeledToFrMasked(KDF_DOMAIN_TWEAK, shared);
      const blinding = sha256LabeledToFrMasked(KDF_DOMAIN_BLIND, shared);
      const dv = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
      memo = {
        tweak,
        blinding,
        amount: dv.getBigUint64(0, true),
        mint: plain.slice(8, 40),
        memoVersion: plain[40]!,
        memoFlags: plain[41]!,
        paymentId: plain.slice(42, 42 + MEMO_PAYMENT_ID_LEN),
        isDynamic: false,
      };
    } else {
      const dynTweak = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_TWEAK, shared);
      const dynBlinding = sha256LabeledToFrMasked(KDF_DOMAIN_DYN_BLIND, shared);
      dynMask72 = deriveDynMask72(shared);
      for (let i = 0; i < MEMO_CT_LEN; i++) {
        unmasked[i] = ct72[i]! ^ dynMask72[i]!;
      }
      let magicOk = true;
      for (let i = 0; i < 8; i++) {
        if (unmasked[i] !== DYN_MAGIC_BYTES[i]) {
          magicOk = false;
          break;
        }
      }
      let paddingOk = magicOk;
      if (paddingOk) {
        let padOr = 0;
        for (let i = 48; i < MEMO_CT_LEN; i++) {
          padOr |= unmasked[i]!;
        }
        paddingOk = padOr === 0;
      }
      if (paddingOk) {
        const dv = new DataView(unmasked.buffer);
        memo = {
          tweak: dynTweak,
          blinding: dynBlinding,
          amount: dv.getBigUint64(8, true),
          mint: unmasked.slice(16, 48),
          memoVersion: MEMO_VERSION_V1,
          memoFlags: 0,
          paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
          isDynamic: true,
        };
      } else {
        const m0 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_0, dynMask72);
        const m1 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_1, dynMask72);
        const m2 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_2, dynMask72);
        try {
          for (let i = 0; i < 32; i++) {
            unmasked[i] = ct72[i]! ^ m0[i]!;
            unmasked[32 + i] = ct72[32 + i]! ^ m1[i]!;
          }
          for (let i = 0; i < 8; i++) {
            unmasked[64 + i] = ct72[64 + i]! ^ m2[i]!;
          }
        } finally {
          m0.fill(0);
          m1.fill(0);
          m2.fill(0);
        }
        let rfdMagicOk = true;
        for (let i = 0; i < 8; i++) {
          if (unmasked[i] !== DYN_REFUND_MAGIC_BYTES[i]) {
            rfdMagicOk = false;
            break;
          }
        }
        let rfdPadOk = rfdMagicOk;
        if (rfdPadOk) {
          let padOr = 0;
          for (let i = 48; i < MEMO_CT_LEN; i++) {
            padOr |= unmasked[i]!;
          }
          rfdPadOk = padOr === 0;
        }
        if (rfdPadOk) {
          const dynBlindBe = frToBeBytes(dynBlinding);
          let rfdBlind: bigint;
          try {
            rfdBlind = sha256LabeledToFrMasked(KDF_DOMAIN_REFUND_BLIND, dynBlindBe);
          } finally {
            dynBlindBe.fill(0);
          }
          const dv = new DataView(unmasked.buffer);
          isRefund = true;
          memo = {
            tweak: dynTweak,
            blinding: rfdBlind,
            amount: dv.getBigUint64(8, true),
            mint: unmasked.slice(16, 48),
            memoVersion: MEMO_VERSION_V1,
            memoFlags: 1,
            paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
            isDynamic: true,
          };
        }
      }
    }
    if (!memo) {
      return null;
    }
    const redactedMemo = attachMemoRedaction(
      memo,
      () => ({
        tweak: '<REDACTED>',
        blinding: '<REDACTED>',
        amount: memo.amount.toString(),
        mintBytes: memo.mint.byteLength,
        memoVersion: memo.memoVersion,
        memoFlags: memo.memoFlags,
        isDynamic: memo.isDynamic,
      }),
      'DecryptedMemo',
    );
    let dedupTag: Uint8Array;
    if (isRefund) {
      const lb = utf8Encoder.encode(dedupDomain);
      const buf = new Uint8Array(lb.byteLength + 33);
      buf.set(lb, 0);
      buf.set(shared, lb.byteLength);
      buf[lb.byteLength + 32] = 2;
      dedupTag = sha256(buf);
      buf.fill(0);
    } else {
      dedupTag = sha256Labeled(dedupDomain, shared);
    }
    return { memo: redactedMemo, dedupTag };
  } finally {
    aeadKey?.fill(0);
    nonce?.fill(0);
    dynMask72?.fill(0);
    plain?.fill(0);
    unmasked.fill(0);
  }
}

function verifyDecryptedMemoCommitment(
  spendPkFr: bigint,
  candidate: DecryptedMemo,
  onchainCmBe: Uint8Array,
): boolean {
  const stealth = deriveStealthOwner(spendPkFr, candidate.tweak);
  const assetId = deriveAssetId(candidate.mint);
  const expectedCm = frToBeBytes(
    computeNoteCommitment(stealth, assetId, candidate.amount, candidate.blinding),
  );
  let cmDiff = 0;
  for (let i = 0; i < 32; i++) {
    cmDiff |= expectedCm[i]! ^ onchainCmBe[i]!;
  }
  return cmDiff === 0;
}

const PUBLIC_CANON_EPK_SCALAR = new Uint8Array(32);
PUBLIC_CANON_EPK_SCALAR[0] = 0x08;
PUBLIC_CANON_EPK_SCALAR[31] = 0x40;

/**
 * Public, key-independent canonicalization of a Curve25519 ephemeral public key modulo cofactor 8
 * and bit-255 / `u + p` non-canonicality (matches Rust `canonicalize_public_epk` bit-for-bit).
 * Returns `null` for all-zero and all 12 low-order points (curve + twist).
 */
export function canonicalizePublicEpk(epk: Uint8Array): Uint8Array | null {
  return computeContributorySharedSecret(PUBLIC_CANON_EPK_SCALAR, epk);
}

/**
 * Cached-key dual-branch view-tag prefilter (symmetric `selfMemoKey` fast path for canonical
 * `epk < p`, falling back to X25519 for third-party inbound notes).
 */
export function checkMemoViewTagWithKey(
  viewSk: Uint8Array,
  selfMemoKey: Uint8Array,
  viewTag: Uint8Array,
  epk: Uint8Array,
): boolean {
  if (
    !(viewSk instanceof Uint8Array) ||
    viewSk.byteLength !== 32 ||
    !(selfMemoKey instanceof Uint8Array) ||
    selfMemoKey.byteLength !== 32 ||
    !(viewTag instanceof Uint8Array) ||
    viewTag.byteLength !== 2 ||
    !(epk instanceof Uint8Array) ||
    epk.byteLength !== 32 ||
    isAllZero32(epk)
  ) {
    return false;
  }
  if (isCanonicalCurve25519U(epk)) {
    const sharedSelf = deriveSelfShared(selfMemoKey, epk);
    try {
      const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, sharedSelf, 2);
      if (expVt[0] === viewTag[0] && expVt[1] === viewTag[1]) {
        return isContributoryX25519Point(epk);
      }
    } finally {
      sharedSelf.fill(0);
    }
  }
  const shared = computeContributorySharedSecret(viewSk, epk);
  if (!shared) return false;
  try {
    const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, shared, 2);
    return expVt[0] === viewTag[0] && expVt[1] === viewTag[1];
  } finally {
    shared.fill(0);
  }
}

/**
 * Fast dual-branch (symmetric `selfMemoKey` + X25519) 2-byte view-tag prefilter for SoA
 * `MemoPage` scanning (`1 / 32,768` combined false-positive rate; rejects low-order X25519
 * ephemeral keys and invalid/zero `fvk.nk`).
 */
export function checkMemoViewTag(
  fvk: Pick<FullViewingKey, 'viewSk' | 'nk'>,
  viewTag: Uint8Array,
  epk: Uint8Array,
): boolean {
  if (!fvk || typeof fvk !== 'object') return false;
  let selfMemoKey: Uint8Array;
  try {
    selfMemoKey = deriveSelfMemoKey(fvk.nk);
  } catch {
    return false;
  }
  try {
    return checkMemoViewTagWithKey(fvk.viewSk, selfMemoKey, viewTag, epk);
  } finally {
    selfMemoKey.fill(0);
  }
}

/**
 * Cached-key dual-branch Pass 1C pre-filter for full `MemoPage` scans: checks symmetric
 * `selfMemoKey` (canonical `epk < p`) then falls back to X25519, returning a domain-separated
 * 32-byte dedup tag without exposing any unverified note plaintext.
 */
export function computeMemoScanDedupTagWithKey(
  viewSk: Uint8Array,
  selfMemoKey: Uint8Array,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
): Uint8Array | null {
  if (
    !(viewSk instanceof Uint8Array) ||
    viewSk.byteLength !== 32 ||
    !(selfMemoKey instanceof Uint8Array) ||
    selfMemoKey.byteLength !== 32 ||
    !(viewTag instanceof Uint8Array) ||
    viewTag.byteLength !== 2 ||
    !(epk instanceof Uint8Array) ||
    epk.byteLength !== 32 ||
    !(ct72 instanceof Uint8Array) ||
    ct72.byteLength !== MEMO_CT_LEN ||
    isAllZero32(epk)
  ) {
    return null;
  }
  if (isCanonicalCurve25519U(epk)) {
    const sharedSelf = deriveSelfShared(selfMemoKey, epk);
    try {
      const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, sharedSelf, 2);
      if (expVt[0] === viewTag[0] && expVt[1] === viewTag[1]) {
        if (!isContributoryX25519Point(epk)) {
          return null;
        }
        const hit = decryptMemoPayloadForShared(
          sharedSelf,
          viewTag,
          epk,
          ct72,
          KDF_DOMAIN_HIT_DEDUP_SELF,
        );
        if (hit) return hit.dedupTag;
      }
    } finally {
      sharedSelf.fill(0);
    }
  }
  const shared = computeContributorySharedSecret(viewSk, epk);
  if (!shared) return null;
  try {
    return (
      decryptMemoPayloadForShared(shared, viewTag, epk, ct72, KDF_DOMAIN_HIT_DEDUP)?.dedupTag ??
      null
    );
  } finally {
    shared.fill(0);
  }
}

/**
 * Dual-branch AEAD / `AUD1DYN1` / `AUD1RFD1` pre-filter for full `MemoPage` scans (`'strict'` mode):
 * returns a domain-separated `32 B` deduplication tag iff the payload decrypts/unmasks cleanly under
 * either the symmetric `nk` branch or X25519 branch, or `null` otherwise.
 */
export function computeMemoScanDedupTag(
  fvk: Pick<FullViewingKey, 'viewSk' | 'nk'>,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
): Uint8Array | null {
  if (!fvk || typeof fvk !== 'object') return null;
  let selfMemoKey: Uint8Array;
  try {
    selfMemoKey = deriveSelfMemoKey(fvk.nk);
  } catch {
    return null;
  }
  try {
    return computeMemoScanDedupTagWithKey(fvk.viewSk, selfMemoKey, viewTag, epk, ct72);
  } finally {
    selfMemoKey.fill(0);
  }
}

/**
 * Cached-key dual-branch memo decryption & mandatory `onchainCmBe` commitment verification.
 * Verifies `onchainCmBe` per branch (symmetric `selfMemoKey` first for canonical `epk < p`, then
 * X25519 fallback) so a view-tag collision or forged payload under one branch never shadows the other.
 */
export function tryDecryptAndVerifyMemoEntryWithKey(
  fvk: Pick<FullViewingKey, 'spendPk' | 'viewSk'>,
  selfMemoKey: Uint8Array,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
  onchainCmBe: Uint8Array,
): DecryptedMemo | null {
  if (
    !fvk ||
    typeof fvk !== 'object' ||
    !(fvk.viewSk instanceof Uint8Array) ||
    fvk.viewSk.byteLength !== 32 ||
    !(fvk.spendPk instanceof Uint8Array) ||
    fvk.spendPk.byteLength !== 32 ||
    !(selfMemoKey instanceof Uint8Array) ||
    selfMemoKey.byteLength !== 32 ||
    !(viewTag instanceof Uint8Array) ||
    viewTag.byteLength !== 2 ||
    !(epk instanceof Uint8Array) ||
    epk.byteLength !== 32 ||
    !(ct72 instanceof Uint8Array) ||
    ct72.byteLength !== MEMO_CT_LEN ||
    !(onchainCmBe instanceof Uint8Array) ||
    onchainCmBe.byteLength !== 32 ||
    isAllZero32(epk)
  ) {
    return null;
  }
  let spendPkFr: bigint;
  try {
    spendPkFr = frFromBeBytesStrict(fvk.spendPk);
  } catch {
    return null;
  }

  if (isCanonicalCurve25519U(epk)) {
    const sharedSelf = deriveSelfShared(selfMemoKey, epk);
    try {
      const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, sharedSelf, 2);
      if (expVt[0] === viewTag[0] && expVt[1] === viewTag[1]) {
        if (!isContributoryX25519Point(epk)) {
          return null;
        }
        const hit = decryptMemoPayloadForShared(
          sharedSelf,
          viewTag,
          epk,
          ct72,
          KDF_DOMAIN_HIT_DEDUP_SELF,
        );
        if (hit && verifyDecryptedMemoCommitment(spendPkFr, hit.memo, onchainCmBe)) {
          return hit.memo;
        }
      }
    } finally {
      sharedSelf.fill(0);
    }
  }

  const shared = computeContributorySharedSecret(fvk.viewSk, epk);
  if (!shared) return null;
  try {
    const hit = decryptMemoPayloadForShared(shared, viewTag, epk, ct72, KDF_DOMAIN_HIT_DEDUP);
    if (!hit) return null;
    return verifyDecryptedMemoCommitment(spendPkFr, hit.memo, onchainCmBe) ? hit.memo : null;
  } finally {
    shared.fill(0);
  }
}

/**
 * Decrypt or unmask a `106 B` `MemoPage` entry (`viewTag[2]`, `epk[32]`, `ct72[72]`) using the
 * dual-branch (post-quantum symmetric `nk` + X25519) decryptor AND mandatorily verify
 * `computeNoteCommitment(stealthOwner, deriveAssetId(mint), amount, blinding) == onchainCmBe`.
 * Rejects low-order X25519 ephemeral keys, invalid/zero `fvk.nk`, tampered AEAD AAD, non-v1
 * static memo versions, and non-zero trailing padding bytes on `AUD1DYN1` / `AUD1RFD1` memos.
 */
export function tryDecryptAndVerifyMemoEntry(
  fvk: FullViewingKey,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
  onchainCmBe: Uint8Array,
): DecryptedMemo | null {
  if (!fvk || typeof fvk !== 'object') return null;
  let selfMemoKey: Uint8Array;
  try {
    selfMemoKey = deriveSelfMemoKey(fvk.nk);
  } catch {
    return null;
  }
  try {
    return tryDecryptAndVerifyMemoEntryWithKey(fvk, selfMemoKey, viewTag, epk, ct72, onchainCmBe);
  } finally {
    selfMemoKey.fill(0);
  }
}

/**
 * Strictly decrypt and verify a post-quantum symmetric `nk`-keyed `106 B` `MemoPage` entry
 * (`viewTag[2]`, `epk[32]`, `ct72[72]`) against `onchainCmBe`, **strictly skipping** the
 * X25519 ECDH fallback branch (supports both static AEAD and dynamic `AUD1DYN1`/`AUD1RFD1`
 * self-memos). Used by `audren-bearer/v1` to guarantee 100% hash-based / PQ symmetric
 * confidentiality with zero X25519 HNDL exposure.
 */
export function tryDecryptAndVerifySelfMemoEntry(
  spendPk: Uint8Array,
  nk: Uint8Array,
  viewTag: Uint8Array,
  epk: Uint8Array,
  ct72: Uint8Array,
  onchainCmBe: Uint8Array,
): DecryptedMemo | null {
  if (
    !(spendPk instanceof Uint8Array) ||
    spendPk.byteLength !== 32 ||
    !(nk instanceof Uint8Array) ||
    nk.byteLength !== 32 ||
    !(viewTag instanceof Uint8Array) ||
    viewTag.byteLength !== 2 ||
    !(epk instanceof Uint8Array) ||
    epk.byteLength !== 32 ||
    !(ct72 instanceof Uint8Array) ||
    ct72.byteLength !== MEMO_CT_LEN ||
    !(onchainCmBe instanceof Uint8Array) ||
    onchainCmBe.byteLength !== 32 ||
    isAllZero32(epk) ||
    !isCanonicalCurve25519U(epk)
  ) {
    return null;
  }
  let spendPkFr: bigint;
  let selfMemoKey: Uint8Array;
  try {
    spendPkFr = frFromBeBytesStrict(spendPk);
    selfMemoKey = deriveSelfMemoKey(nk);
  } catch {
    return null;
  }
  let sharedSelf: Uint8Array | null = null;
  try {
    sharedSelf = deriveSelfShared(selfMemoKey, epk);
    const expVt = sha256LabeledSlice(KDF_DOMAIN_VIEW_TAG, sharedSelf, 2);
    if (expVt[0] !== viewTag[0] || expVt[1] !== viewTag[1]) {
      return null;
    }
    if (!isContributoryX25519Point(epk)) {
      return null;
    }
    const hit = decryptMemoPayloadForShared(
      sharedSelf,
      viewTag,
      epk,
      ct72,
      KDF_DOMAIN_HIT_DEDUP_SELF,
    );
    if (!hit) return null;
    return verifyDecryptedMemoCommitment(spendPkFr, hit.memo, onchainCmBe) ? hit.memo : null;
  } finally {
    selfMemoKey.fill(0);
    sharedSelf?.fill(0);
  }
}

/**
 * Strictly verify an inbound X25519 static ChaCha20-Poly1305 AEAD `106 B` note memo against
 * `onchainCmBe` using ONLY `(fvk.spendPk, fvk.viewSk)` — skipping the Track 2 symmetric `nk`
 * self-memo branch and rejecting unauthenticated dynamic XOR (`AUD1DYN1`/`AUD1RFD1`) memos.
 *
 * Designed for relayers / gateways validating third-party Mode 1 `cm2` shielded fee notes
 * without ever deriving `selfMemoKey` from `fvk.nk` on untrusted attacker input.
 */
export function tryDecryptAndVerifyX25519StaticMemo(
  fvk: Pick<FullViewingKey, 'spendPk' | 'viewSk'>,
  memoBytes: Uint8Array,
  onchainCmBe: Uint8Array,
): DecryptedMemo | null {
  if (
    !fvk ||
    typeof fvk !== 'object' ||
    !(fvk.viewSk instanceof Uint8Array) ||
    fvk.viewSk.byteLength !== 32 ||
    !(fvk.spendPk instanceof Uint8Array) ||
    fvk.spendPk.byteLength !== 32 ||
    !(memoBytes instanceof Uint8Array) ||
    memoBytes.byteLength !== MEMO_ENTRY_WIRE_LEN ||
    !(onchainCmBe instanceof Uint8Array) ||
    onchainCmBe.byteLength !== 32
  ) {
    return null;
  }
  let spendPkFr: bigint;
  try {
    spendPkFr = frFromBeBytesStrict(fvk.spendPk);
  } catch {
    return null;
  }
  const viewTag = memoBytes.subarray(0, 2);
  const epk = memoBytes.subarray(2, DYN_MEMO_HEAD_LEN);
  const ct72 = memoBytes.subarray(DYN_MEMO_HEAD_LEN, MEMO_ENTRY_WIRE_LEN);
  if (isAllZero32(epk)) return null;
  const shared = computeContributorySharedSecret(fvk.viewSk, epk);
  if (!shared) return null;
  try {
    const hit = decryptMemoPayloadForShared(shared, viewTag, epk, ct72, KDF_DOMAIN_HIT_DEDUP);
    if (!hit || hit.memo.isDynamic) return null;
    return verifyDecryptedMemoCommitment(spendPkFr, hit.memo, onchainCmBe) ? hit.memo : null;
  } finally {
    shared.fill(0);
  }
}

function randomUniformInt(bound: number): number {
  if (!Number.isInteger(bound) || bound <= 0) {
    throw new RangeError(`bound must be a positive integer, got ${bound}`);
  }
  if (bound === 1) return 0;
  // Unbiased rejection sampling over uint32 using CSPRNG (`crypto.getRandomValues`).
  const maxUnbiased = Math.floor(0x1_0000_0000 / bound) * bound;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    const v = buf[0]!;
    if (v < maxUnbiased) return v % bound;
  }
}

/**
 * Sample an unbiased uniform output lane ID in `0..activeLanes`, strictly independent of input notes.
 */
export function pickRandomLaneId(activeLanes: number): number {
  if (!Number.isInteger(activeLanes) || activeLanes < 1 || activeLanes > NUM_LANES) {
    throw new RangeError(`activeLanes must be an integer in 1..=${NUM_LANES}, got ${activeLanes}`);
  }
  return randomUniformInt(activeLanes);
}

/**
 * Sample an unbiased uniform `ExecViaEscrow` shard ID in `0..numShards`, strictly independent of input notes.
 */
export function pickRandomEscrowShard(numShards: number = NUM_ESCROW_SHARDS): number {
  if (!Number.isInteger(numShards) || numShards < 1 || numShards > NUM_ESCROW_SHARDS) {
    throw new RangeError(
      `numShards must be an integer in 1..=${NUM_ESCROW_SHARDS}, got ${numShards}`,
    );
  }
  return randomUniformInt(numShards);
}

/** Convenience wrapper accepting a single 106-byte wire memo slice. */
export function tryDecryptAndVerifyMemo(
  fvk: FullViewingKey,
  memo: Uint8Array,
  onchainCmBe: Uint8Array,
): DecryptedMemo | null {
  if (!(memo instanceof Uint8Array) || memo.byteLength !== MEMO_ENTRY_WIRE_LEN) return null;
  return tryDecryptAndVerifyMemoEntry(
    fvk,
    memo.subarray(0, 2),
    memo.subarray(2, 34),
    memo.subarray(34, MEMO_ENTRY_WIRE_LEN),
    onchainCmBe,
  );
}

// =============================================================================
// Encrypted Payment Memo (`payment_id`, 14 B) Ergonomic Codecs
// =============================================================================

/**
 * Returns `true` if `bytes` is a 14-byte all-zero `payment_id` (no memo attached).
 */
export function isZeroPaymentId(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== MEMO_PAYMENT_ID_LEN) {
    throw new RangeError(
      `paymentId must be a ${MEMO_PAYMENT_ID_LEN}-byte Uint8Array, got ${bytes instanceof Uint8Array ? bytes.byteLength : String(bytes)}`,
    );
  }
  let acc = 0;
  for (let i = 0; i < MEMO_PAYMENT_ID_LEN; i++) acc |= bytes[i]!;
  return acc === 0;
}

/**
 * Encode a printable UTF-8 label or invoice reference (up to `14` UTF-8 bytes) into a canonical
 * right-zero-padded 14-byte `paymentId` for {@link encryptNoteMemo}.
 * Rejects embedded NUL (`0x00`), ASCII control characters (`0x01..0x1f`, `0x7f`), and inputs exceeding 14 UTF-8 bytes.
 */
export function encodePaymentIdUtf8(text: string): Uint8Array {
  if (typeof text !== 'string') {
    throw new RangeError('paymentId UTF-8 input must be a string');
  }
  if (text.length > MEMO_PAYMENT_ID_LEN) {
    throw new RangeError(
      `paymentId UTF-8 length exceeds maximum ${MEMO_PAYMENT_ID_LEN} bytes`,
    );
  }
  const encoded = utf8Encoder.encode(text);
  if (encoded.byteLength > MEMO_PAYMENT_ID_LEN) {
    throw new RangeError(
      `paymentId UTF-8 length (${encoded.byteLength} B) exceeds maximum ${MEMO_PAYMENT_ID_LEN} bytes`,
    );
  }
  for (let i = 0; i < encoded.byteLength; i++) {
    const b = encoded[i]!;
    if (b < 0x20 || b === 0x7f) {
      throw new RangeError('paymentId UTF-8 text cannot contain NUL or ASCII control characters');
    }
  }
  const out = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  out.set(encoded, 0);
  return out;
}

/**
 * Encode a hexadecimal string (optional `0x` prefix, even length, up to 28 hex chars = 14 bytes)
 * into a canonical right-zero-padded 14-byte `paymentId` for {@link encryptNoteMemo}.
 */
export function encodePaymentIdHex(hex: string): Uint8Array {
  if (typeof hex !== 'string') {
    throw new RangeError('paymentId hex input must be a string');
  }
  const trimmed = hex.trim();
  const clean = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (clean.length % 2 !== 0 || clean.length > MEMO_PAYMENT_ID_LEN * 2 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new RangeError(
      `paymentId hex must be an even-length hex string of at most ${MEMO_PAYMENT_ID_LEN * 2} chars (14 bytes)`,
    );
  }
  const out = new Uint8Array(MEMO_PAYMENT_ID_LEN);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

/**
 * Ergonomic 1-call encoder for Audren's 14-byte AEAD-encrypted `payment_id` field:
 * - `Uint8Array` (0..=14 bytes) -> right-zero-padded 14-byte `Uint8Array`
 * - `0x...` hex string (0..=28 hex chars) -> decoded via {@link encodePaymentIdHex}
 * - Any other string (0..=14 UTF-8 bytes, e.g. `"INV-1042"` or `"Split dinner"`) -> {@link encodePaymentIdUtf8}
 */
export function encodePaymentId(input: string | Uint8Array): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.byteLength > MEMO_PAYMENT_ID_LEN) {
      throw new RangeError(
        `paymentId byte length (${input.byteLength} B) exceeds maximum ${MEMO_PAYMENT_ID_LEN} bytes`,
      );
    }
    const out = new Uint8Array(MEMO_PAYMENT_ID_LEN);
    out.set(input, 0);
    return out;
  }
  if (typeof input === 'string') {
    if (input.startsWith('0x') || input.startsWith('0X')) {
      return encodePaymentIdHex(input);
    }
    return encodePaymentIdUtf8(input);
  }
  throw new RangeError('paymentId must be a string or Uint8Array');
}

/**
 * Decode a 14-byte `paymentId` as printable UTF-8 after stripping trailing `0x00` padding.
 * Returns `null` if the ID is all-zero, contains embedded NUL or ASCII control characters, or is not valid UTF-8.
 */
export function decodePaymentIdUtf8(bytes: Uint8Array): string | null {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== MEMO_PAYMENT_ID_LEN) return null;
  let end = MEMO_PAYMENT_ID_LEN;
  while (end > 0 && bytes[end - 1] === 0) end--;
  if (end === 0) return null;
  for (let i = 0; i < end; i++) {
    const b = bytes[i]!;
    if (b < 0x20 || b === 0x7f) return null;
  }
  try {
    return utf8DecoderStrict.decode(bytes.subarray(0, end));
  } catch {
    return null;
  }
}

/**
 * Format a 14-byte `paymentId` for wallet/merchant display:
 * - returns `null` when all-zero (no memo attached),
 * - returns the decoded UTF-8 string when printable UTF-8 (e.g. `"INV-1042"`),
 * - otherwise returns `"0x..."` 28-char lowercase hex.
 */
export function formatPaymentId(bytes: Uint8Array): string | null {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== MEMO_PAYMENT_ID_LEN) return null;
  let acc = 0;
  for (let i = 0; i < MEMO_PAYMENT_ID_LEN; i++) acc |= bytes[i]!;
  if (acc === 0) return null;
  const utf8 = decodePaymentIdUtf8(bytes);
  if (utf8 !== null) return utf8;
  let hex = '0x';
  for (let i = 0; i < MEMO_PAYMENT_ID_LEN; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}
