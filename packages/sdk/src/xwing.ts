/**
 * Hybrid Post-Quantum X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`: ML-KEM-768 + X25519 + SHA3-256).
 * Matches `crates/audren-prover/src/xwing.rs` and official IETF KATs bit-for-bit.
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { XWING_CT_LEN, XWING_PK_LEN } from "./constants.js";
import { concatBytes } from "./pda.js";

const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]); // \.//^\

function combiner(
  ssM: Uint8Array,
  ssX: Uint8Array,
  ctX: Uint8Array,
  pkX: Uint8Array,
): Uint8Array {
  return sha3_256(concatBytes(ssM, ssX, ctX, pkX, XWING_LABEL));
}

function expandDecapKey(seed: Uint8Array) {
  if (seed.length !== 32) throw new Error("X-Wing seed must be 32 bytes");
  const expanded = shake256(seed, { dkLen: 96 });
  const mlkemSeed = expanded.slice(0, 64);
  const { publicKey: pkM, secretKey: dkM } = ml_kem768.keygen(mlkemSeed);
  const skX = expanded.slice(64, 96);
  const pkX = x25519.getPublicKey(skX);
  return { dkM, skX, pkM, pkX };
}

export function xwingDerivePublicKey(seed: Uint8Array): Uint8Array {
  const { pkM, pkX } = expandDecapKey(seed);
  return concatBytes(pkM, pkX);
}

export function xwingEncapsulateDeterministic(
  pk: Uint8Array,
  eseed: Uint8Array,
): { sharedSecret: Uint8Array; ciphertext: Uint8Array } {
  if (pk.length !== XWING_PK_LEN) throw new Error(`Expected ${XWING_PK_LEN} B X-Wing pk`);
  if (eseed.length !== 64) throw new Error("X-Wing eseed must be 64 bytes");
  const pkM = pk.subarray(0, 1184);
  const pkX = pk.subarray(1184, 1216);
  const { cipherText: ctM, sharedSecret: ssM } = ml_kem768.encapsulate(pkM, eseed.subarray(0, 32));
  const ekX = eseed.subarray(32, 64);
  const ctX = x25519.getPublicKey(ekX);
  const ssX = x25519.getSharedSecret(ekX, pkX);
  return {
    sharedSecret: combiner(ssM, ssX, ctX, pkX),
    ciphertext: concatBytes(ctM, ctX),
  };
}

export function xwingEncapsulate(pk: Uint8Array): { sharedSecret: Uint8Array; ciphertext: Uint8Array } {
  const eseed = crypto.getRandomValues(new Uint8Array(64));
  return xwingEncapsulateDeterministic(pk, eseed);
}

export function xwingDecapsulate(seed: Uint8Array, ct: Uint8Array): Uint8Array {
  if (ct.length !== XWING_CT_LEN) throw new Error(`Expected ${XWING_CT_LEN} B X-Wing ct`);
  const { dkM, skX, pkX } = expandDecapKey(seed);
  const ssM = ml_kem768.decapsulate(ct.subarray(0, 1088), dkM);
  const ctX = ct.subarray(1088, 1120);
  const ssX = x25519.getSharedSecret(skX, ctX);
  return combiner(ssM, ssX, ctX, pkX);
}
