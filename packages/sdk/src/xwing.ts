/**
 * Normative IETF `draft-connolly-cfrg-xwing-kem-11` hybrid post-quantum KEM
 * (ML-KEM-768 FIPS 203 + X25519 RFC 7748 + SHA3-256 combiner + SHAKE256 seed expander).
 *
 * Byte-for-byte identical to `crates/client/src/xwing.rs`.
 */

import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { KEM_ID_DOMAIN, XWING_CT_LEN, XWING_PK_LEN, XWING_SS_LEN } from './constants.js';

const utf8Encoder = new TextEncoder();
const XWING_LABEL = utf8Encoder.encode('\\.//^\\'); // 6 bytes per draft-connolly-cfrg-xwing-kem-11 §5.1
const KEM_ID_DOMAIN_BYTES = utf8Encoder.encode(KEM_ID_DOMAIN);
const XWING_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

const MLKEM768_EK_LEN = 1_184;
const MLKEM768_CT_LEN = 1_088;
const MLKEM_Q = 3_329;

const X25519_PROBE_SCALAR = new Uint8Array(32).fill(0x09);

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

function isAllZero(b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < b.byteLength; i++) acc |= b[i]!;
  return acc === 0;
}

/** Strict RFC 7748 contributory X25519 point check (rejects all-zero and all 8 low-order points). */
export function isContributoryX25519Point(pk32: Uint8Array): boolean {
  if (!(pk32 instanceof Uint8Array) || pk32.byteLength !== 32) return false;
  try {
    const shared = x25519.getSharedSecret(X25519_PROBE_SCALAR, pk32);
    return !isAllZero(shared);
  } catch {
    return false;
  }
}

/**
 * Validate a 1,216-byte X-Wing public key (`ek_M[1,184] || pk_X[32]`):
 * 1. Exact length `1,216 B`
 * 2. Every 12-bit coefficient of `ek_M[0..1152]` strictly `< 3329` (FIPS 203 Encapsulation Key Check)
 * 3. `pk_X` is a contributory X25519 point (non-zero, non-low-order)
 */
export function validateXWingPublicKey(pk: Uint8Array): void {
  if (!(pk instanceof Uint8Array) || pk.byteLength !== XWING_PK_LEN) {
    throw new RangeError(
      `X-Wing public key must be exactly ${XWING_PK_LEN} bytes (got ${pk instanceof Uint8Array ? pk.byteLength : typeof pk})`,
    );
  }
  // 3 * 256 = 768 12-bit coefficients packed into 1,152 bytes (3 bytes = 2 coefficients)
  for (let i = 0; i < 1_152; i += 3) {
    const b0 = pk[i]!;
    const b1 = pk[i + 1]!;
    const b2 = pk[i + 2]!;
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) {
      throw new RangeError('Invalid ML-KEM-768 encapsulation key: coefficient >= 3329');
    }
  }
  let seedOr = 0;
  for (let i = 1_152; i < MLKEM768_EK_LEN; i++) {
    seedOr |= pk[i]!;
  }
  if (seedOr === 0) {
    throw new RangeError('Invalid ML-KEM-768 encapsulation key: zero matrix seed rho');
  }
  const pkX = pk.subarray(MLKEM768_EK_LEN, XWING_PK_LEN);
  if (!isContributoryX25519Point(pkX)) {
    throw new RangeError('Invalid X-Wing public key: non-contributory X25519 point');
  }
}

function expandDecapsulationKey(seed32: Uint8Array): {
  mlkemSk: Uint8Array;
  mlkemPk: Uint8Array;
  x25519Sk: Uint8Array;
  x25519Pk: Uint8Array;
} {
  if (!(seed32 instanceof Uint8Array) || seed32.byteLength !== 32) {
    throw new RangeError('X-Wing seed must be exactly 32 bytes');
  }
  const expanded = shake256(seed32, { dkLen: 96 });
  const mlkemSeed64 = expanded.subarray(0, 64);
  const x25519Sk = expanded.slice(64, 96);
  const kp = ml_kem768.keygen(mlkemSeed64);
  const x25519Pk = x25519.getPublicKey(x25519Sk);
  expanded.fill(0);
  return {
    mlkemSk: kp.secretKey,
    mlkemPk: kp.publicKey,
    x25519Sk,
    x25519Pk,
  };
}

function combineXWing(
  ssM: Uint8Array,
  ssX: Uint8Array,
  ctX: Uint8Array,
  pkX: Uint8Array,
): Uint8Array {
  return sha3_256(concatBytes(ssM, ssX, ctX, pkX, XWING_LABEL));
}

/** Deterministically derive the 1,216-byte X-Wing public key from a 32-byte seed. */
export function xwingPublicKeyFromSeed(seed32: Uint8Array): Uint8Array {
  const dk = expandDecapsulationKey(seed32);
  const pk = concatBytes(dk.mlkemPk, dk.x25519Pk);
  dk.mlkemSk.fill(0);
  dk.x25519Sk.fill(0);
  return pk;
}

/** Compute `kem_key_hash = SHA-256(xwing_pk[1,216])`. */
export function computeKemKeyHash(xwingPk: Uint8Array): Uint8Array {
  validateXWingPublicKey(xwingPk);
  return sha256(xwingPk);
}

/** Compute `kem_id = SHA-256("audren/pq1/kem_id" || xwing_ct[1,120])`. */
export function computeKemId(ciphertext: Uint8Array): Uint8Array {
  if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength !== XWING_CT_LEN) {
    throw new RangeError(`X-Wing ciphertext must be exactly ${XWING_CT_LEN} bytes`);
  }
  return sha256(concatBytes(KEM_ID_DOMAIN_BYTES, ciphertext));
}

/** Deterministic X-Wing encapsulation (`eseed64 = m[32] || ek_X_sk[32]`, per draft-11 §5.3). */
export function xwingEncapsulateDerand(
  pk: Uint8Array,
  eseed64: Uint8Array,
): { sharedSecret: Uint8Array; ciphertext: Uint8Array; kemId: Uint8Array } {
  validateXWingPublicKey(pk);
  if (!(eseed64 instanceof Uint8Array) || eseed64.byteLength !== 64) {
    throw new RangeError('X-Wing eseed must be exactly 64 bytes');
  }
  const ekM = pk.subarray(0, MLKEM768_EK_LEN);
  const pkX = pk.subarray(MLKEM768_EK_LEN, XWING_PK_LEN);
  const m = eseed64.subarray(0, 32);
  const ekX = eseed64.subarray(32, 64);

  const ctX = x25519.getPublicKey(ekX);
  const ssX = x25519.getSharedSecret(ekX, pkX);
  if (isAllZero(ssX)) {
    throw new Error('Non-contributory X25519 shared secret during X-Wing encapsulation');
  }
  const { cipherText: ctM, sharedSecret: ssM } = ml_kem768.encapsulate(ekM, m);
  const sharedSecret = combineXWing(ssM, ssX, ctX, pkX);
  const ciphertext = concatBytes(ctM, ctX);
  const kemId = computeKemId(ciphertext);
  ssM.fill(0);
  ssX.fill(0);
  const result = { sharedSecret, ciphertext, kemId };
  Object.defineProperty(result, 'sharedSecret', {
    value: sharedSecret,
    writable: true,
    enumerable: false,
    configurable: true,
  });
  const summary = () => ({
    sharedSecret: '[REDACTED]',
    ciphertextBytes: ciphertext.byteLength,
    kemIdBytes: kemId.byteLength,
  });
  Object.defineProperty(result, 'toJSON', {
    value: summary,
    enumerable: false,
    configurable: true,
  });
  Object.defineProperty(result, XWING_INSPECT_CUSTOM, {
    value: () => `XWingEncapsulation ${JSON.stringify(summary())}`,
    enumerable: false,
    configurable: true,
  });
  return result;
}

/** Randomized X-Wing encapsulation using `crypto.getRandomValues`. */
export function xwingEncapsulate(
  pk: Uint8Array,
): { sharedSecret: Uint8Array; ciphertext: Uint8Array; kemId: Uint8Array } {
  const eseed = new Uint8Array(64);
  globalThis.crypto.getRandomValues(eseed);
  try {
    return xwingEncapsulateDerand(pk, eseed);
  } finally {
    eseed.fill(0);
  }
}

/** X-Wing decapsulation (`seed32`, `ciphertext[1,120]`) -> `32 B` shared secret. */
export function xwingDecapsulate(seed32: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength !== XWING_CT_LEN) {
    throw new RangeError(`X-Wing ciphertext must be exactly ${XWING_CT_LEN} bytes`);
  }
  const dk = expandDecapsulationKey(seed32);
  try {
    const ctM = ciphertext.subarray(0, MLKEM768_CT_LEN);
    const ctX = ciphertext.subarray(MLKEM768_CT_LEN, XWING_CT_LEN);
    const ssM = ml_kem768.decapsulate(ctM, dk.mlkemSk);
    let ssX: Uint8Array;
    try {
      ssX = x25519.getSharedSecret(dk.x25519Sk, ctX);
    } catch {
      // RFC 7748 / draft-connolly-cfrg-xwing-kem-11 / Rust x25519_dalek parity:
      // low-order ct_X produces the all-zero 32-byte X25519 output; ML-KEM-768 ss_M
      // still feeds the X-Wing combiner and the AEAD tag decides authenticity.
      ssX = new Uint8Array(32);
    }
    const ss = combineXWing(ssM, ssX, ctX, dk.x25519Pk);
    ssM.fill(0);
    ssX.fill(0);
    if (ss.byteLength !== XWING_SS_LEN) {
      throw new Error('Unexpected X-Wing shared secret length');
    }
    return ss;
  } finally {
    dk.mlkemSk.fill(0);
    dk.x25519Sk.fill(0);
  }
}
