/**
 * Mode 3 Post-Quantum ZK Threshold Balance Proof (`audren-balance-proof/v1`) in TypeScript/WASM.
 * Matches `crates/audren-client/src/disclosure.rs` byte-for-byte!
 *
 * Proves live unspent shielded holdings `>= threshold` for a specific mint WITHOUT revealing
 * exact balance or note secrets, using a real `SmallWood+GKR` WASM proof bound to a domain-separated
 * `ctx_hash` PLUS Depth-30 SHA-256 IMT non-membership witnesses verified against live `PoolState`!
 */

import { DOM, IMT_WITNESS_LEN, PUB_INPUT_LEN, SW_MODE } from "./constants.js";
import { bytesEqual, concatBytes, sha256Slices, utf8 } from "./pda.js";
import { digestToBytes, type DigestKb } from "./poseidon2.js";
import type { AudrenWasmProver, WasmInputWitness } from "./prover-entry.js";
import { IndexedNullifierTree, verifyImtNonMembership } from "./trees.js";

export interface ThresholdBalanceProof {
  proofBytes: Uint8Array;
  pubInputsBytes: Uint8Array;
  imtWitness0: Uint8Array;
  imtWitness1: Uint8Array;
  threshold: bigint;
  assetId: Uint8Array;
  challenge: Uint8Array;
  proveMs?: number;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

export function computeMode3CtxHash(assetId: Uint8Array, threshold: bigint, challenge: Uint8Array): Uint8Array {
  if (assetId.length !== 32 || challenge.length !== 32) {
    throw new RangeError("assetId and challenge must be 32 bytes");
  }
  return sha256Slices(utf8(DOM.MODE3_THRESHOLD), assetId, u64le(threshold), challenge);
}

/** Generate a real Mode 3 PQ ZK Threshold Balance Proof (`sum(inputs) >= threshold`) via WASM prover.
 *  When `imt` is supplied, BOTH `imtWitness0` and `imtWitness1` are derived directly from the proven
 *  public-input nullifiers `(pi.nf0, pi.nf1)` against the same IMT root (guaranteed valid on populated IMTs!). */
export function generateMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  spendSk: DigestKb;
  txAssetId: DigestKb;
  inputs: [WasmInputWitness, WasmInputWitness];
  cmRoot: DigestKb;
  imt?: IndexedNullifierTree;
  imtWitness0?: Uint8Array;
  imtWitness1?: Uint8Array;
  threshold: bigint;
  challenge: Uint8Array;
  seed?: Uint8Array;
}): ThresholdBalanceProof {
  if (params.threshold <= 0n) {
    throw new RangeError("Mode 3 threshold must be strictly greater than zero");
  }
  const total = params.inputs[0].amount + params.inputs[1].amount;
  if (total < params.threshold) {
    throw new Error(`Insufficient holdings (${total}) to prove threshold (${params.threshold})`);
  }
  const surplus = total - params.threshold;
  const assetId = digestToBytes(params.txAssetId);
  const ctxHash = computeMode3CtxHash(assetId, params.threshold, params.challenge);
  const dummyPk = new Uint32Array([7, 8, 9, 10, 11, 12, 13, 14]);
  const dummyBl = new Uint32Array([19, 20, 21, 22, 23, 24, 25, 26]);
  const { proofBytes, pubInputsBytes, proveMs } = params.prover.prove({
    mode: SW_MODE.SW128_DB,
    spendSk: params.spendSk,
    txAssetId: params.txAssetId,
    cmRoot: params.cmRoot,
    inputs: params.inputs,
    outputs: [
      { recipientPk: dummyPk, amount: surplus, blind: dummyBl },
      { recipientPk: dummyPk, amount: 0n, blind: dummyBl },
      { recipientPk: dummyPk, amount: 0n, blind: dummyBl },
    ],
    pubOut: params.threshold,
    fee: 0n,
    ctxHash,
    seed: params.seed,
  });
  const nf0 = pubInputsBytes.subarray(32, 64);
  const nf1 = pubInputsBytes.subarray(64, 96);
  const w0 = params.imt ? params.imt.nonMembershipWitness(nf0) : params.imtWitness0?.slice();
  const w1 = params.imt ? params.imt.nonMembershipWitness(nf1) : params.imtWitness1?.slice();
  if (!w0 || !w1) {
    throw new Error("Supply either `imt` or both (`imtWitness0`, `imtWitness1`) to generateMode3ThresholdProof");
  }
  return {
    proofBytes,
    pubInputsBytes,
    imtWitness0: w0,
    imtWitness1: w1,
    threshold: params.threshold,
    assetId,
    challenge: params.challenge.slice(),
    proveMs,
  };
}

/**
 * Cryptographically verify a Mode 3 PQ ZK Threshold Balance Proof offline against live `(cmRoot, nfRoot)`!
 * Checks: `root`, `pub_asset_id`, `pub_out == threshold`, `fee == 0`, `ctx_hash`, `SmallWood+GKR` WASM verify,
 * distinct nullifiers `nf0 != nf1`, AND both Depth-30 SHA-256 IMT non-membership witnesses!
 */
export function verifyMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  proof: ThresholdBalanceProof;
  expectedCmRoot: Uint8Array;
  expectedNfRoot: Uint8Array;
}): { ok: boolean; reason?: string } {
  const { proof: tbp, expectedCmRoot, expectedNfRoot } = params;
  if (tbp.pubInputsBytes.length !== PUB_INPUT_LEN) {
    return { ok: false, reason: "Invalid public inputs length" };
  }
  if (tbp.imtWitness0.length !== IMT_WITNESS_LEN || tbp.imtWitness1.length !== IMT_WITNESS_LEN) {
    return { ok: false, reason: "Invalid IMT witness length" };
  }
  // OptionAPublicInputs wire layout (272 B):
  // [0..32] root, [32..64] nf0, [64..96] nf1, [96..192] out_cm0..2,
  // [192..224] pub_asset_id, [224..232] pub_out, [232..240] fee, [240..272] ctx_hash
  const pi = tbp.pubInputsBytes;
  const dv = new DataView(pi.buffer, pi.byteOffset, pi.byteLength);
  const root = pi.subarray(0, 32);
  const nf0 = pi.subarray(32, 64);
  const nf1 = pi.subarray(64, 96);
  const pubAsset = pi.subarray(192, 224);
  const pubOut = dv.getBigUint64(224, true);
  const fee = dv.getBigUint64(232, true);
  const ctxHash = pi.subarray(240, 272);

  if (tbp.threshold <= 0n) return { ok: false, reason: "Threshold must be > 0" };
  if (!bytesEqual(root, expectedCmRoot)) return { ok: false, reason: "Commitment root mismatch" };
  if (!bytesEqual(pubAsset, tbp.assetId)) return { ok: false, reason: "Asset ID mismatch" };
  if (pubOut !== tbp.threshold || fee !== 0n) return { ok: false, reason: "Threshold or fee mismatch" };
  const expCtx = computeMode3CtxHash(tbp.assetId, tbp.threshold, tbp.challenge);
  if (!bytesEqual(ctxHash, expCtx)) return { ok: false, reason: "Challenge context hash mismatch" };
  if (bytesEqual(nf0, nf1)) return { ok: false, reason: "Duplicate nullifiers" };

  if (!params.prover.verify(tbp.proofBytes, tbp.pubInputsBytes, SW_MODE.SW128_DB)) {
    return { ok: false, reason: "SmallWood+GKR proof verification failed" };
  }
  if (!verifyImtNonMembership(expectedNfRoot, nf0, tbp.imtWitness0)) {
    return { ok: false, reason: "Input note #0 nullifier is already spent or IMT witness invalid" };
  }
  if (!verifyImtNonMembership(expectedNfRoot, nf1, tbp.imtWitness1)) {
    return { ok: false, reason: "Input note #1 nullifier is already spent or IMT witness invalid" };
  }
  return { ok: true };
}

export { concatBytes };
