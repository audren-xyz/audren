/**
 * Mode 3 Post-Quantum ZK Threshold Balance Proof (`audren-balance-proof/v1`) in TypeScript/WASM.
 * Matches `crates/audren-client/src/disclosure.rs` byte-for-byte!
 *
 * Proves live unspent shielded holdings `>= threshold` for a specific mint WITHOUT revealing
 * exact balance or note secrets, using a real `SmallWood+GKR` WASM proof bound to a domain-separated
 * `ctx_hash` PLUS Depth-30 SHA-256 IMT non-membership witnesses verified against live `PoolState`!
 */

import {
  DEFAULT_PROGRAM_ID,
  DOM,
  IMT_WITNESS_LEN,
  MAGIC,
  POOL_LEN,
  POOL_OFF,
  PUB_INPUT_LEN,
  SW_MODE,
  SYSVAR_CLOCK_ID,
  SYSVAR_OWNER_ID,
  TREE_DEPTH,
} from "./constants.js";
import { bytesEqual, bytesToHex, concatBytes, deriveAssetIdKb, hexToBytes, poolPda, sha256Slices, utf8 } from "./pda.js";
import {
  computeNoteCmKb,
  digestFromBytes,
  digestToBytes,
  merkleCompressKb,
  type DigestKb,
} from "./poseidon2.js";
import type { AudrenWasmProver, WasmInputWitness } from "./prover-entry.js";
import {
  CommitmentTree,
  IndexedNullifierTree,
  verifyImtNonMembership,
  type GmaLedgerState,
  type GmaRpcAccountReader,
} from "./trees.js";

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

// =============================================================================
// Mode 1 Portable Payment Receipt (`audren-receipt/v1`) — SURVIVES SPENDING!
// =============================================================================

export const PAYMENT_RECEIPT_VERSION = "audren-receipt/v1" as const;
export const PROOF_ENVELOPE_VERSION = "audren-proof-envelope/v1" as const;
export const MAX_PROOF_ENVELOPE_BYTES = 256 * 1024; // 256 KiB hard pre-parse cap

export interface PaymentReceiptEnvelope {
  version: typeof PAYMENT_RECEIPT_VERSION;
  cluster: string;
  programId: string;
  poolPda: string;
  bidx: string;
  slot: 0 | 1 | 2;
  leafIdx: number;
  mint: string;
  assetIdHex: string;
  amountAtomic: string;
  recipientStealthHex: string;
  blind4: [number, number, number, number];
  commitmentHex: string;
  merklePathHex: string[];
  cmRootHex: string;
  txSignature?: string;
  createdAtMs: number;
}

export interface PaymentReceiptVerdict {
  ok: boolean;
  /** True when checked against a live ledger where the note's commitment remains immutable even if spent. */
  survivedSpend: boolean;
  reason?: string;
}

/**
 * Create a portable Mode 1 payment receipt proving that one exact output commitment settled
 * inside the Commitment Tree for `(mint, amountAtomic)` — remains verifiable even after the
 * recipient has spent or swept the note, without revealing any spending or viewing keys!
 *
 * Boundary: proves settled on-chain value for this specific output; does not by itself prove
 * payer/payee real-world identity or an external invoice number.
 */
export function createPaymentReceipt(params: {
  cluster?: string;
  programId?: string;
  bidx: bigint;
  slot: 0 | 1 | 2;
  mint: string;
  amount: bigint;
  recipientStealth: DigestKb;
  blind4: Uint32Array;
  cmTree: CommitmentTree;
  txSignature?: string;
  nowMs?: number;
}): PaymentReceiptEnvelope {
  if (params.blind4.length !== 4) throw new RangeError("blind4 must have 4 u32 limbs");
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const leafIdx = Number(params.bidx) * 4 + params.slot;
  const assetId = deriveAssetIdKb(params.mint);
  const cm = computeNoteCmKb(params.recipientStealth, assetId, params.amount, params.blind4);
  const cmBytes = digestToBytes(cm);
  const onTree = digestToBytes(params.cmTree.get(0, BigInt(leafIdx)));
  if (!bytesEqual(cmBytes, onTree)) {
    throw new Error(`Computed output commitment does not match CommitmentTree leaf #${leafIdx}`);
  }
  const path = params.cmTree.path(leafIdx).map((d) => bytesToHex(digestToBytes(d)));
  return {
    version: PAYMENT_RECEIPT_VERSION,
    cluster: params.cluster ?? "mainnet-beta",
    programId: pid,
    poolPda: poolPda(pid).address,
    bidx: params.bidx.toString(),
    slot: params.slot,
    leafIdx,
    mint: params.mint,
    assetIdHex: bytesToHex(digestToBytes(assetId)),
    amountAtomic: params.amount.toString(),
    recipientStealthHex: bytesToHex(digestToBytes(params.recipientStealth)),
    blind4: [params.blind4[0] >>> 0, params.blind4[1] >>> 0, params.blind4[2] >>> 0, params.blind4[3] >>> 0],
    commitmentHex: bytesToHex(cmBytes),
    merklePathHex: path,
    cmRootHex: bytesToHex(params.cmTree.rootBytes()),
    txSignature: params.txSignature,
    createdAtMs: params.nowMs ?? Date.now(),
  };
}

/**
 * Verify a portable Mode 1 payment receipt against EITHER:
 * - a verified `GmaLedgerState` (confirms exact on-chain ledger record inclusion at `(bidx, slot)` —
 *   succeeds even if the recipient later spent or swept the note!), OR
 * - an independently trusted finalized `cmRoot` (stateless Depth-31 `Poseidon2-KB` Merkle inclusion check).
 */
export function verifyPaymentReceipt(
  receipt: PaymentReceiptEnvelope,
  trust: {
    ledger?: GmaLedgerState;
    trustedCmRoot?: Uint8Array;
    expectedMint?: string;
    expectedMinAmount?: bigint;
    expectedCluster?: string;
    expectedProgramId?: string;
  },
): PaymentReceiptVerdict {
  if (!receipt || receipt.version !== PAYMENT_RECEIPT_VERSION) {
    return { ok: false, survivedSpend: false, reason: "Unsupported receipt version" };
  }
  if (trust.expectedCluster && receipt.cluster !== trust.expectedCluster) {
    return { ok: false, survivedSpend: false, reason: `Cluster mismatch (${receipt.cluster} != ${trust.expectedCluster})` };
  }
  if (trust.expectedProgramId && receipt.programId !== trust.expectedProgramId) {
    return { ok: false, survivedSpend: false, reason: "Program ID mismatch" };
  }
  if (trust.expectedMint && receipt.mint !== trust.expectedMint) {
    return { ok: false, survivedSpend: false, reason: "Mint mismatch" };
  }
  let amount: bigint;
  let bidx: bigint;
  try {
    amount = BigInt(receipt.amountAtomic);
    bidx = BigInt(receipt.bidx);
  } catch {
    return { ok: false, survivedSpend: false, reason: "Invalid integer fields in receipt" };
  }
  if (amount <= 0n) return { ok: false, survivedSpend: false, reason: "Receipt amount must be > 0" };
  if (trust.expectedMinAmount !== undefined && amount < trust.expectedMinAmount) {
    return { ok: false, survivedSpend: false, reason: `Receipt amount (${amount}) below minimum (${trust.expectedMinAmount})` };
  }
  if (receipt.slot !== 0 && receipt.slot !== 1 && receipt.slot !== 2) {
    return { ok: false, survivedSpend: false, reason: "Invalid bundle slot" };
  }
  if (receipt.leafIdx !== Number(bidx) * 4 + receipt.slot) {
    return { ok: false, survivedSpend: false, reason: "leafIdx does not match bidx * 4 + slot" };
  }

  const expectedAsset = deriveAssetIdKb(receipt.mint);
  if (bytesToHex(digestToBytes(expectedAsset)) !== receipt.assetIdHex.toLowerCase()) {
    return { ok: false, survivedSpend: false, reason: "Asset ID does not match mint" };
  }
  const stealth = digestFromBytes(hexToBytes(receipt.recipientStealthHex));
  if (!stealth || !Array.isArray(receipt.blind4) || receipt.blind4.length !== 4) {
    return { ok: false, survivedSpend: false, reason: "Invalid stealth key or blinding limbs" };
  }
  const cm = computeNoteCmKb(stealth, expectedAsset, amount, new Uint32Array(receipt.blind4));
  const cmBytes = digestToBytes(cm);
  if (bytesToHex(cmBytes) !== receipt.commitmentHex.toLowerCase()) {
    return { ok: false, survivedSpend: false, reason: "Commitment preimage mismatch" };
  }

  // Verify Depth-31 Merkle proof up to `receipt.cmRootHex` (and against trustedCmRoot if supplied)
  if (!Array.isArray(receipt.merklePathHex) || receipt.merklePathHex.length !== TREE_DEPTH) {
    return { ok: false, survivedSpend: false, reason: `Expected ${TREE_DEPTH} Merkle siblings` };
  }
  let cur: DigestKb = cm;
  let idx = BigInt(receipt.leafIdx);
  for (let lvl = 0; lvl < TREE_DEPTH; lvl++) {
    const sib = digestFromBytes(hexToBytes(receipt.merklePathHex[lvl]));
    if (!sib) return { ok: false, survivedSpend: false, reason: `Invalid Merkle sibling at level ${lvl}` };
    cur = (idx & 1n) === 0n ? merkleCompressKb(cur, sib) : merkleCompressKb(sib, cur);
    idx >>= 1n;
  }
  const computedRoot = digestToBytes(cur);
  if (bytesToHex(computedRoot) !== receipt.cmRootHex.toLowerCase()) {
    return { ok: false, survivedSpend: false, reason: "Merkle inclusion path does not match receipt cmRootHex" };
  }

  if (trust.ledger) {
    const match = trust.ledger.records.find(
      (r) =>
        (r.kind === "deposit" && r.bidx === bidx && receipt.slot === 0 && bytesEqual(r.cm0, cmBytes)) ||
        (r.kind === "transact" &&
          r.bidx === bidx &&
          receipt.slot < r.nOut &&
          bytesEqual(r.cms[receipt.slot], cmBytes)),
    );
    if (!match) {
      return { ok: false, survivedSpend: false, reason: "Output commitment not found at (bidx, slot) in verified ledger" };
    }
    return { ok: true, survivedSpend: true };
  }

  if (trust.trustedCmRoot) {
    if (!bytesEqual(computedRoot, trust.trustedCmRoot)) {
      return { ok: false, survivedSpend: false, reason: "Receipt Merkle root does not match trusted on-chain cmRoot" };
    }
    return { ok: true, survivedSpend: true };
  }

  return {
    ok: false,
    survivedSpend: false,
    reason: "Supply either a verified `ledger` or an independently trusted `trustedCmRoot` to verify inclusion",
  };
}

// =============================================================================
// Automatic Finalized RPC Pool Observation & Current-State Mode 3 Verifier
// =============================================================================

export interface SolanaClockState {
  slot: bigint;
  epochStartTimestamp: bigint;
  epoch: bigint;
  leaderScheduleEpoch: bigint;
  unixTimestamp: number;
}

/** Parse Solana's canonical 40-byte `SysvarC1ock11111111111111111111111111111111` account. */
export function parseSolanaClockAccount(data: Uint8Array): SolanaClockState {
  if (data.byteLength < 40) {
    throw new RangeError(`Solana Clock sysvar must be at least 40 bytes (got ${data.byteLength})`);
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const slot = dv.getBigUint64(0, true);
  const epochStartTimestamp = dv.getBigInt64(8, true);
  const epoch = dv.getBigUint64(16, true);
  const leaderScheduleEpoch = dv.getBigUint64(24, true);
  const unixTimestampBig = dv.getBigInt64(32, true);
  const unixTimestamp = Number(unixTimestampBig);
  if (!Number.isSafeInteger(unixTimestamp) || unixTimestamp <= 0) {
    throw new RangeError(`Invalid Solana Clock unix_timestamp: ${unixTimestampBig.toString()}`);
  }
  return { slot, epochStartTimestamp, epoch, leaderScheduleEpoch, unixTimestamp };
}

export interface FinalizedPoolSnapshot {
  cluster: string;
  programId: string;
  poolPda: string;
  nextBundleIdx: bigint;
  cmRoot: Uint8Array;
  nfRoot: Uint8Array;
  /** On-chain Solana consensus slot from `SysvarC1ock`, when available from RPC. */
  slot?: bigint;
  /** On-chain Solana consensus Unix timestamp (seconds) from `SysvarC1ock`, when available from RPC. */
  unixTimestamp?: number;
}

/**
 * Fetch an authoritative `PoolState` snapshot + Solana consensus `SysvarC1ock` directly from Solana RPC
 * (defaults to `"finalized"`). Verifiers should ALWAYS call this instead of trusting roots or timestamps
 * embedded inside an untrusted proof or mediated by a Gateway!
 */
export async function fetchFinalizedPoolSnapshot(
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> & Partial<Pick<GmaRpcAccountReader, "getMultipleAccounts">>,
  opts?: { cluster?: string; programId?: string; commitment?: string; requireOnChainClock?: boolean },
): Promise<FinalizedPoolSnapshot> {
  const pid = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const pda = poolPda(pid).address;
  const commitment = opts?.commitment ?? "finalized";
  const [pAcc, cAcc] = await Promise.all([
    rpc.getAccountInfo(pda, commitment),
    rpc.getAccountInfo(SYSVAR_CLOCK_ID, commitment).catch(() => null),
  ]);
  const poolData = pAcc?.data ?? null;
  const clockData = cAcc?.data ?? null;

  if (!pAcc || !poolData || poolData.length < POOL_LEN || !bytesEqual(poolData.subarray(0, 8), utf8(MAGIC.POOL))) {
    throw new Error(`PoolState account (${pda}) missing or invalid on RPC`);
  }
  if (pAcc.owner !== pid) {
    throw new Error(`PoolState account (${pda}) owner mismatch: expected ${pid}, got ${pAcc.owner}`);
  }
  let slot: bigint | undefined;
  let unixTimestamp: number | undefined;
  if (cAcc && clockData && clockData.length === 40) {
    if (cAcc.owner && cAcc.owner !== SYSVAR_OWNER_ID) {
      if (opts?.requireOnChainClock) {
        throw new Error(`Solana SysvarC1ock owner mismatch: expected ${SYSVAR_OWNER_ID}, got ${cAcc.owner}`);
      }
    } else {
      try {
        const parsedClock = parseSolanaClockAccount(clockData);
        slot = parsedClock.slot;
        unixTimestamp = parsedClock.unixTimestamp;
      } catch (err) {
        if (opts?.requireOnChainClock) throw err;
      }
    }
  } else if (opts?.requireOnChainClock) {
    throw new Error(`Solana SysvarC1ock account (${SYSVAR_CLOCK_ID}) missing or invalid on RPC`);
  }
  const dv = new DataView(poolData.buffer, poolData.byteOffset, poolData.byteLength);
  return {
    cluster: opts?.cluster ?? "mainnet-beta",
    programId: pid,
    poolPda: pda,
    nextBundleIdx: dv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true),
    cmRoot: poolData.slice(POOL_OFF.CM_ROOT, POOL_OFF.CM_ROOT + 32),
    nfRoot: poolData.slice(POOL_OFF.NF_ROOT, POOL_OFF.NF_ROOT + 32),
    ...(slot !== undefined ? { slot } : {}),
    ...(unixTimestamp !== undefined ? { unixTimestamp } : {}),
  };
}

/** Fetch finalized Solana roots directly from RPC and verify a Mode 3 Threshold Balance Proof against live chain state. */
export async function verifyMode3ThresholdProofAgainstRpc(params: {
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo">;
  prover: AudrenWasmProver;
  proof: ThresholdBalanceProof;
  cluster?: string;
  programId?: string;
  commitment?: string;
}): Promise<{ ok: boolean; snapshot: FinalizedPoolSnapshot; reason?: string }> {
  const snapshot = await fetchFinalizedPoolSnapshot(params.rpc, {
    cluster: params.cluster,
    programId: params.programId,
    commitment: params.commitment ?? "finalized",
  });
  const res = verifyMode3ThresholdProof({
    prover: params.prover,
    proof: params.proof,
    expectedCmRoot: snapshot.cmRoot,
    expectedNfRoot: snapshot.nfRoot,
  });
  return { ...res, snapshot };
}

// =============================================================================
// Portable Versioned Proof Envelope (`audren-proof-envelope/v1`) — Body/File Transport
// =============================================================================

function bytesToB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export interface SerializedThresholdProofBody {
  cluster: string;
  programId: string;
  poolPda: string;
  mint: string;
  snapshotKind: "live" | "historical";
  snapshotSlot: string;
  cmRootHex: string;
  nfRootHex: string;
  thresholdAtomic: string;
  assetIdHex: string;
  challengeHex: string;
  proofBase64: string;
  pubInputsBase64: string;
  imtWitness0Base64: string;
  imtWitness1Base64: string;
}

export type PortableProofEnvelope =
  | { version: typeof PROOF_ENVELOPE_VERSION; kind: "payment_receipt"; receipt: PaymentReceiptEnvelope }
  | { version: typeof PROOF_ENVELOPE_VERSION; kind: "threshold_balance"; body: SerializedThresholdProofBody };

export function serializeThresholdProof(params: {
  proof: ThresholdBalanceProof;
  mint: string;
  cluster?: string;
  programId?: string;
  snapshotKind?: "live" | "historical";
  snapshotSlot?: bigint;
  cmRoot: Uint8Array;
  nfRoot: Uint8Array;
}): PortableProofEnvelope {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  return {
    version: PROOF_ENVELOPE_VERSION,
    kind: "threshold_balance",
    body: {
      cluster: params.cluster ?? "mainnet-beta",
      programId: pid,
      poolPda: poolPda(pid).address,
      mint: params.mint,
      snapshotKind: params.snapshotKind ?? "live",
      snapshotSlot: (params.snapshotSlot ?? 0n).toString(),
      cmRootHex: bytesToHex(params.cmRoot),
      nfRootHex: bytesToHex(params.nfRoot),
      thresholdAtomic: params.proof.threshold.toString(),
      assetIdHex: bytesToHex(params.proof.assetId),
      challengeHex: bytesToHex(params.proof.challenge),
      proofBase64: bytesToB64(params.proof.proofBytes),
      pubInputsBase64: bytesToB64(params.proof.pubInputsBytes),
      imtWitness0Base64: bytesToB64(params.proof.imtWitness0),
      imtWitness1Base64: bytesToB64(params.proof.imtWitness1),
    },
  };
}

export function deserializeThresholdProof(body: SerializedThresholdProofBody): ThresholdBalanceProof {
  return {
    proofBytes: b64ToBytes(body.proofBase64),
    pubInputsBytes: b64ToBytes(body.pubInputsBase64),
    imtWitness0: b64ToBytes(body.imtWitness0Base64),
    imtWitness1: b64ToBytes(body.imtWitness1Base64),
    threshold: BigInt(body.thresholdAtomic),
    assetId: hexToBytes(body.assetIdHex),
    challenge: hexToBytes(body.challengeHex),
  };
}

export function serializePaymentReceiptEnvelope(receipt: PaymentReceiptEnvelope): PortableProofEnvelope {
  return { version: PROOF_ENVELOPE_VERSION, kind: "payment_receipt", receipt };
}

/** Parse and validate a portable proof envelope JSON string, enforcing `MAX_PROOF_ENVELOPE_BYTES` BEFORE `JSON.parse`. */
export function parseProofEnvelope(jsonText: string): PortableProofEnvelope {
  if (typeof jsonText !== "string" || jsonText.length === 0) {
    throw new Error("Empty proof envelope");
  }
  const utf8Bytes = new TextEncoder().encode(jsonText).byteLength;
  if (utf8Bytes > MAX_PROOF_ENVELOPE_BYTES) {
    throw new Error(`Proof envelope (${utf8Bytes} UTF-8 bytes) exceeds maximum allowed size (${MAX_PROOF_ENVELOPE_BYTES} bytes)`);
  }
  const parsed = JSON.parse(jsonText) as PortableProofEnvelope;
  if (!parsed || parsed.version !== PROOF_ENVELOPE_VERSION) {
    throw new Error(`Unsupported proof envelope version (expected ${PROOF_ENVELOPE_VERSION})`);
  }
  if (parsed.kind !== "payment_receipt" && parsed.kind !== "threshold_balance") {
    throw new Error("Unknown proof envelope kind");
  }
  return parsed;
}
