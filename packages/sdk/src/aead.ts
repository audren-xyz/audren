/**
 * Pure RFC 8439 ChaCha20-Poly1305 AEAD & HKDF-SHA256 (zero external cipher dependencies).
 * Matches Rust `chacha20poly1305` and `hkdf<Sha256>` byte-for-byte in browsers, Workers, and Node 22+.
 */

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

const P1305 = (1n << 130n) - 5n;
const CLAMP_MASK = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  const kdv = new DataView(key.buffer, key.byteOffset, 32);
  const ndv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const init = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    kdv.getUint32(0, true), kdv.getUint32(4, true), kdv.getUint32(8, true), kdv.getUint32(12, true),
    kdv.getUint32(16, true), kdv.getUint32(20, true), kdv.getUint32(24, true), kdv.getUint32(28, true),
    counter >>> 0,
    ndv.getUint32(0, true), ndv.getUint32(4, true), ndv.getUint32(8, true),
  ]);
  const w = new Uint32Array(init);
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
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) {
    odv.setUint32(i * 4, (w[i] + init[i]) >>> 0, true);
  }
  return out;
}

function chacha20Xor(key: Uint8Array, counter: number, nonce: Uint8Array, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input.length);
  let blkCtr = counter >>> 0;
  for (let off = 0; off < input.length; off += 64) {
    const ks = chacha20Block(key, blkCtr, nonce);
    blkCtr = (blkCtr + 1) >>> 0;
    const end = Math.min(64, input.length - off);
    for (let i = 0; i < end; i++) {
      out[off + i] = input[off + i] ^ ks[i];
    }
  }
  return out;
}

function bytesToBigIntLE(b: Uint8Array, off: number, len: number): bigint {
  let acc = 0n;
  for (let i = len - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(b[off + i]);
  }
  return acc;
}

function poly1305Tag(otk32: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const r = bytesToBigIntLE(otk32, 0, 16) & CLAMP_MASK;
  const s = bytesToBigIntLE(otk32, 16, 16);
  const pad16 = (n: number) => (n % 16 === 0 ? 0 : 16 - (n % 16));
  const aadPad = pad16(aad.length);
  const ctPad = pad16(ct.length);
  const macData = new Uint8Array(aad.length + aadPad + ct.length + ctPad + 16);
  let p = 0;
  macData.set(aad, p); p += aad.length + aadPad;
  macData.set(ct, p); p += ct.length + ctPad;
  const dv = new DataView(macData.buffer);
  dv.setBigUint64(p, BigInt(aad.length), true);
  dv.setBigUint64(p + 8, BigInt(ct.length), true);

  let acc = 0n;
  for (let off = 0; off < macData.length; off += 16) {
    const blockLen = Math.min(16, macData.length - off);
    const n = bytesToBigIntLE(macData, off, blockLen) | (1n << BigInt(blockLen * 8));
    acc = ((acc + n) * r) % P1305;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number((acc >> BigInt(i * 8)) & 0xffn);
  }
  return tag;
}

export function hkdfSha256(ikm: Uint8Array, salt: Uint8Array | undefined, info: Uint8Array, length: number): Uint8Array {
  return hkdf(sha256, ikm, salt, info, length);
}

/** RFC 8439 ChaCha20-Poly1305 detached encryption returning `{ ciphertext, tag }`. */
export function chacha20Poly1305EncryptDetached(
  key32: Uint8Array,
  nonce12: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): { ciphertext: Uint8Array; tag: Uint8Array } {
  if (key32.length !== 32 || nonce12.length !== 12) {
    throw new RangeError("ChaCha20-Poly1305 requires 32-byte key and 12-byte nonce");
  }
  const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const ciphertext = chacha20Xor(key32, 1, nonce12, plaintext);
  const tag = poly1305Tag(otk, aad, ciphertext);
  return { ciphertext, tag };
}

/** RFC 8439 ChaCha20-Poly1305 detached decryption with constant-time tag check. Returns `null` on failure. */
export function chacha20Poly1305DecryptDetached(
  key32: Uint8Array,
  nonce12: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
  tag16: Uint8Array,
): Uint8Array | null {
  if (key32.length !== 32 || nonce12.length !== 12 || tag16.length !== 16) {
    return null;
  }
  const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const expected = poly1305Tag(otk, aad, ciphertext);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag16[i];
  if (diff !== 0) return null;
  return chacha20Xor(key32, 1, nonce12, ciphertext);
}
