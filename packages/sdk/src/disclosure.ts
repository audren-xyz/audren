/**
 * Mode 1 Portable Payment Receipt (`audren-receipt/v2`) &
 * Mode 3 Post-Quantum ZK Threshold Balance Proof (`audren-balance-proof/v2`).
 *
 * Matches `crates/audren-client/src/disclosure.rs` byte-for-byte!
 */

import {
  DEFAULT_PROGRAM_ID,
  MAGIC,
  MASP_POOL_SIZE,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSVAR_CLOCK_ID,
  SYSVAR_OWNER_ID,
  type ProofSuiteId,
} from "./constants.js";
import {
  bytesEqual,
  bytesToHex,
  deriveAssetId,
  hexToBytes,
  maspPoolPda,
  pubkeyBytes,
  sha256Slices,
  utf8,
} from "./pda.js";
import {
  assetIdToBytes,
  digestFromBytes,
  digestToBytes,
  hashNoteU64,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";
import type { AudrenWasmProver } from "./prover-entry.js";
import {
  buildFullBasePos,
  computeForestSnapshotHash,
  parseImtShard,
  parseMaspPool,
  verifyImtNonMembershipBytes,
  type AudrenInputWitness,
  type AudrenLedgerState,
  type GmaRpcAccountReader,
  type ImtClient,
} from "./trees.js";
import { imtShardPda } from "./pda.js";

export const PAYMENT_RECEIPT_VERSION = "audren-receipt/v2" as const;
export const SELECTIVE_DISCLOSURE_BUNDLE_VERSION = "audren-disclosure-bundle/v1" as const;
export const MAX_DISCLOSURE_BUNDLE_RECEIPTS = 256;
export const PROOF_ENVELOPE_VERSION = "audren-proof-envelope/v2" as const;
export const MAX_PROOF_ENVELOPE_BYTES = 256 * 1024;

// =============================================================================
// Mode 1: Portable Payment Receipt (`0` Solana TXs — SURVIVES SPENDING!)
// =============================================================================

export interface PaymentReceiptEnvelope {
  version: typeof PAYMENT_RECEIPT_VERSION;
  cluster: string;
  programId: string;
  epoch: number;
  globalPos: number;
  mint: string;
  assetIdHex: string;
  amountAtomic: string;
  ownerPkHex: string;
  rhoHex: string;
  commitmentHex: string;
  invRefHex?: string;
  txSignature?: string;
  createdAtMs: number;
}

export function createPaymentReceipt(params: {
  cluster?: string;
  programId?: string;
  epoch?: number;
  globalPos: number;
  mint: string;
  amount: bigint;
  ownerPk: DigestKb;
  rho: DigestKb;
  invRef?: Uint8Array;
  txSignature?: string;
  nowMs?: number;
}): PaymentReceiptEnvelope {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const assetId = deriveAssetId(params.mint);
  const cm = hashNoteU64(params.ownerPk, params.rho, params.amount, assetId);
  return {
    version: PAYMENT_RECEIPT_VERSION,
    cluster: params.cluster ?? "mainnet-beta",
    programId: pid,
    epoch: params.epoch ?? 0,
    globalPos: params.globalPos,
    mint: params.mint,
    assetIdHex: bytesToHex(assetIdToBytes(assetId)),
    amountAtomic: params.amount.toString(),
    ownerPkHex: bytesToHex(digestToBytes(params.ownerPk)),
    rhoHex: bytesToHex(digestToBytes(params.rho)),
    commitmentHex: bytesToHex(digestToBytes(cm)),
    ...(params.invRef ? { invRefHex: bytesToHex(params.invRef) } : {}),
    txSignature: params.txSignature,
    createdAtMs: params.nowMs ?? Date.now(),
  };
}

export function verifyPaymentReceipt(
  receipt: PaymentReceiptEnvelope,
  trust?: {
    ledger?: AudrenLedgerState;
    onChainLeafCm?: Uint8Array;
    expectedMint?: string;
    expectedMinAmount?: bigint;
    expectedCluster?: string;
    expectedProgramId?: string;
  },
): { ok: boolean; survivedSpend: boolean; reason?: string } {
  if (!receipt || receipt.version !== PAYMENT_RECEIPT_VERSION) {
    return { ok: false, survivedSpend: false, reason: "Unsupported receipt version" };
  }
  if (trust?.expectedCluster && receipt.cluster !== trust.expectedCluster) {
    return { ok: false, survivedSpend: false, reason: "Cluster mismatch" };
  }
  if (trust?.expectedProgramId && receipt.programId !== trust.expectedProgramId) {
    return { ok: false, survivedSpend: false, reason: "Program ID mismatch" };
  }
  if (trust?.expectedMint && receipt.mint !== trust.expectedMint) {
    return { ok: false, survivedSpend: false, reason: "Mint mismatch" };
  }
  let amount: bigint;
  try {
    amount = BigInt(receipt.amountAtomic);
  } catch {
    return { ok: false, survivedSpend: false, reason: "Invalid receipt amount" };
  }
  if (amount <= 0n || amount > 0xffff_ffff_ffff_ffffn) {
    return { ok: false, survivedSpend: false, reason: "Amount must be within 1..=u64::MAX" };
  }
  if (trust?.expectedMinAmount !== undefined && amount < trust.expectedMinAmount) {
    return { ok: false, survivedSpend: false, reason: "Receipt amount below minimum" };
  }
  if (
    typeof receipt.ownerPkHex !== "string" ||
    typeof receipt.rhoHex !== "string" ||
    typeof receipt.mint !== "string" ||
    typeof receipt.assetIdHex !== "string" ||
    typeof receipt.commitmentHex !== "string"
  ) {
    return { ok: false, survivedSpend: false, reason: "Malformed receipt fields" };
  }
  let pk: DigestKb | null;
  let rho: DigestKb | null;
  let assetId: AssetIdKb;
  let cmBytes: Uint8Array;
  try {
    pk = digestFromBytes(hexToBytes(receipt.ownerPkHex));
    rho = digestFromBytes(hexToBytes(receipt.rhoHex));
    if (!pk || !rho) return { ok: false, survivedSpend: false, reason: "Invalid KoalaBear digest" };
    assetId = deriveAssetId(receipt.mint);
    if (bytesToHex(assetIdToBytes(assetId)) !== receipt.assetIdHex.toLowerCase()) {
      return { ok: false, survivedSpend: false, reason: "Asset ID does not match mint" };
    }
    cmBytes = digestToBytes(hashNoteU64(pk, rho, amount, assetId));
  } catch (err) {
    return { ok: false, survivedSpend: false, reason: `Malformed receipt encoding: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (bytesToHex(cmBytes) !== receipt.commitmentHex.toLowerCase()) {
    return { ok: false, survivedSpend: false, reason: "Commitment preimage mismatch" };
  }
  if (trust?.ledger) {
    if (receipt.epoch !== trust.ledger.epoch) {
      return { ok: false, survivedSpend: false, reason: "Epoch mismatch against ledger" };
    }
    const leaf = trust.ledger.leaves[receipt.globalPos];
    if (!leaf || !bytesEqual(digestToBytes(leaf), cmBytes)) {
      return { ok: false, survivedSpend: false, reason: "Commitment not found at globalPos in verified LeafPage" };
    }
    return { ok: true, survivedSpend: true };
  }
  if (trust?.onChainLeafCm) {
    if (!bytesEqual(trust.onChainLeafCm, cmBytes)) {
      return { ok: false, survivedSpend: false, reason: "Commitment does not match on-chain leaf" };
    }
    return { ok: true, survivedSpend: true };
  }
  return { ok: true, survivedSpend: true };
}

/**
 * Multi-TX Selective Disclosure Bundle (`audren-disclosure-bundle/v1`, `0` Solana TXs):
 * proves a chosen subset of `PaymentReceiptEnvelope`s (e.g., vendor invoices or tax-year payments)
 * against verified on-chain `LeafPage` commitments with duplicate-receipt rejection and verified
 * per-mint totals — WITHOUT ever sharing a viewing key!
 */
export interface SelectiveDisclosureBundle {
  version: typeof SELECTIVE_DISCLOSURE_BUNDLE_VERSION;
  label: string;
  receipts: PaymentReceiptEnvelope[];
  createdAtMs: number;
}

export interface SelectiveDisclosureBundleVerification {
  ok: boolean;
  verifiedCount: number;
  totalsByMint: Record<string, bigint>;
  totalsByMintAtomic: Record<string, string>;
  reason?: string;
  failedIndex?: number;
}

export function createSelectiveDisclosureBundle(params: {
  label: string;
  receipts: readonly PaymentReceiptEnvelope[];
  nowMs?: number;
}): SelectiveDisclosureBundle {
  const label = params.label.trim();
  const labelBytes = utf8(label);
  if (labelBytes.length === 0 || labelBytes.length > 64) {
    throw new RangeError("Selective disclosure bundle label must be 1..=64 UTF-8 bytes");
  }
  if (params.receipts.length === 0 || params.receipts.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS) {
    throw new RangeError(`Selective disclosure bundle must contain 1..=${MAX_DISCLOSURE_BUNDLE_RECEIPTS} receipts`);
  }
  return {
    version: SELECTIVE_DISCLOSURE_BUNDLE_VERSION,
    label,
    receipts: params.receipts.map((r) => ({ ...r })),
    createdAtMs: params.nowMs ?? Date.now(),
  };
}

export function verifySelectiveDisclosureBundle(
  bundle: SelectiveDisclosureBundle,
  trust?: {
    ledger?: AudrenLedgerState;
    expectedCluster?: string;
    expectedProgramId?: string;
    expectedMint?: string;
  },
): SelectiveDisclosureBundleVerification {
  const fail = (reason: string, failedIndex?: number): SelectiveDisclosureBundleVerification => ({
    ok: false,
    verifiedCount: 0,
    totalsByMint: {},
    totalsByMintAtomic: {},
    reason,
    ...(failedIndex !== undefined ? { failedIndex } : {}),
  });
  if (!bundle || bundle.version !== SELECTIVE_DISCLOSURE_BUNDLE_VERSION) {
    return fail("Unsupported selective disclosure bundle version");
  }
  const labelBytes = utf8(typeof bundle.label === "string" ? bundle.label.trim() : "");
  if (labelBytes.length === 0 || labelBytes.length > 64) {
    return fail("Bundle label must be 1..=64 UTF-8 bytes");
  }
  if (
    !Array.isArray(bundle.receipts) ||
    bundle.receipts.length === 0 ||
    bundle.receipts.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS
  ) {
    return fail(`Bundle must contain 1..=${MAX_DISCLOSURE_BUNDLE_RECEIPTS} receipts`);
  }
  const seen = new Set<string>();
  const seenCommitments = new Set<string>();
  const totalsByMint: Record<string, bigint> = {};
  const bundleCluster = bundle.receipts[0]?.cluster;
  const bundleProgramId = bundle.receipts[0]?.programId;
  for (let i = 0; i < bundle.receipts.length; i++) {
    const r = bundle.receipts[i];
    if (!r || !Number.isInteger(r.epoch) || r.epoch < 0 || !Number.isInteger(r.globalPos) || r.globalPos < 0) {
      return fail(`Invalid epoch or globalPos at index ${i}`, i);
    }
    if (r.cluster !== bundleCluster || r.programId !== bundleProgramId) {
      return fail(`Receipts in a disclosure bundle must share the same cluster and programId (mismatch at index ${i})`, i);
    }
    const dedupKey = `${r.epoch}|${r.globalPos}`;
    if (seen.has(dedupKey)) {
      return fail(`Duplicate (epoch, globalPos) receipt at index ${i}`, i);
    }
    seen.add(dedupKey);
    const res = verifyPaymentReceipt(r, trust);
    if (!res.ok) {
      return fail(res.reason ?? `Receipt verification failed at index ${i}`, i);
    }
    const cmNorm = r.commitmentHex.toLowerCase();
    if (seenCommitments.has(cmNorm)) {
      return fail(`Duplicate note commitment at index ${i}`, i);
    }
    seenCommitments.add(cmNorm);
    totalsByMint[r.mint] = (totalsByMint[r.mint] ?? 0n) + BigInt(r.amountAtomic);
  }
  const totalsByMintAtomic: Record<string, string> = {};
  for (const [mint, total] of Object.entries(totalsByMint)) {
    totalsByMintAtomic[mint] = total.toString();
  }
  return {
    ok: true,
    verifiedCount: bundle.receipts.length,
    totalsByMint,
    totalsByMintAtomic,
  };
}

// =============================================================================
// Mode 3: Post-Quantum ZK Threshold Balance Proof (`0` Solana TXs!)
// =============================================================================

export interface ImtShardSnapshot {
  shardId: number;
  nextIdx: number;
  root: Uint8Array; // 32 B
}

export interface PermissionSnapshot {
  slot: bigint;
  epoch: number;
  forestSeq: number;
  forestHash: Uint8Array; // 32 B
  imtShards: ImtShardSnapshot[];
}

export function computeImtRootsDigest(shards: readonly ImtShardSnapshot[]): Uint8Array {
  const sorted = shards.slice().sort((a, b) => a.shardId - b.shardId);
  const buf = new Uint8Array(sorted.length * 37);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < sorted.length; i++) {
    const off = i * 37;
    buf[off] = sorted[i].shardId & 0xff;
    dv.setUint32(off + 1, sorted[i].nextIdx >>> 0, true);
    buf.set(sorted[i].root, off + 5);
  }
  return sha256Slices(utf8("AUDR-IMT-SNAP|"), buf);
}

export function permissionSnapshotsEqual(a: PermissionSnapshot, b: PermissionSnapshot): boolean {
  if (
    a.slot !== b.slot ||
    a.epoch !== b.epoch ||
    a.forestSeq !== b.forestSeq ||
    !bytesEqual(a.forestHash, b.forestHash) ||
    a.imtShards.length !== b.imtShards.length
  ) {
    return false;
  }
  const sa = a.imtShards.slice().sort((x, y) => x.shardId - y.shardId);
  const sb = b.imtShards.slice().sort((x, y) => x.shardId - y.shardId);
  for (let i = 0; i < sa.length; i++) {
    if (sa[i].shardId !== sb[i].shardId || sa[i].nextIdx !== sb[i].nextIdx || !bytesEqual(sa[i].root, sb[i].root)) {
      return false;
    }
  }
  return true;
}

export interface ImtNonMembershipProof {
  shardId: number;
  nextIdx: number;
  witnessBytes: Uint8Array;
}

export interface ThresholdBalanceProof {
  suiteId: ProofSuiteId;
  programId: string;
  epoch: number;
  expiresAtSlot: bigint;
  verifierId: Uint8Array; // 32 B
  scopeId: number;
  proofBytes: Uint8Array;
  nf1: Uint8Array; // 32 B
  nf2?: Uint8Array; // 32 B
  cmSurplus: Uint8Array; // 32 B
  imtProof1: ImtNonMembershipProof;
  imtProof2?: ImtNonMembershipProof;
  threshold: bigint;
  assetId: AssetIdKb;
  challenge: Uint8Array; // 32 B
  proveMs?: number;
}

/** Generate a Mode 3 PQ ZK Threshold Balance Proof (`SUITE_1IN_UNION` for 1 note, `SUITE_2IN_UNION` for 2 notes — 100% zero-conjecture!). */
export function generateMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  programId?: string;
  epoch: number;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  imt: ImtClient;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  threshold: bigint;
  expiresAtSlot: bigint;
  verifierId: Uint8Array;
  scopeId: number;
  challenge: Uint8Array;
  seed?: Uint8Array;
}): ThresholdBalanceProof {
  if (params.threshold <= 0n) throw new RangeError("Mode 3 threshold must be > 0");
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const hasIn2 = Boolean(params.in2);
  const suiteId: ProofSuiteId = hasIn2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const proved = params.prover.proveMode3({
    suiteId,
    programId: pid,
    epoch: params.epoch,
    forestRoots: params.forestRoots,
    forestBasePos: params.forestBasePos,
    in1: params.in1,
    in2: params.in2,
    minThreshold: params.threshold,
    expiresAtSlot: params.expiresAtSlot,
    verifierId: params.verifierId,
    scopeId: params.scopeId,
    verifierChallenge: params.challenge,
    seed: params.seed,
  });

  const s1 = proved.nf1[0];
  const imtProof1: ImtNonMembershipProof = {
    shardId: s1,
    nextIdx: params.imt.shards[s1].nextIdx(),
    witnessBytes: params.imt.buildWitness(proved.nf1),
  };

  let nf2: Uint8Array | undefined;
  let imtProof2: ImtNonMembershipProof | undefined;
  if (hasIn2) {
    if (bytesEqual(proved.nf2, proved.nf1)) throw new Error("Duplicate nullifiers in 2-in Mode 3 proof");
    nf2 = proved.nf2;
    const s2 = nf2[0];
    imtProof2 = {
      shardId: s2,
      nextIdx: params.imt.shards[s2].nextIdx(),
      witnessBytes: params.imt.buildWitness(nf2),
    };
  }

  return {
    suiteId,
    programId: pid,
    epoch: params.epoch,
    expiresAtSlot: params.expiresAtSlot,
    verifierId: params.verifierId.slice(),
    scopeId: params.scopeId,
    proofBytes: proved.proofBytes,
    nf1: proved.nf1,
    nf2,
    cmSurplus: proved.remCm,
    imtProof1,
    imtProof2,
    threshold: params.threshold,
    assetId: [params.in1.assetId[0], params.in1.assetId[1]],
    challenge: params.challenge.slice(),
    proveMs: proved.proveMs,
  };
}

/** Verify a Mode 3 PQ ZK Threshold Balance Proof offline against `MaspPool` forest + `PermissionSnapshot` IMT shard root(s). */
export function verifyMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  proof: ThresholdBalanceProof;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  snapshot: PermissionSnapshot;
  currentSlot: bigint;
}): { ok: boolean; reason?: string } {
  const { proof: tbp, forestRoots, forestBasePos, snapshot, currentSlot } = params;
  if (tbp.threshold <= 0n || tbp.epoch !== snapshot.epoch) {
    return { ok: false, reason: "Invalid threshold or epoch mismatch" };
  }
  const fHash = computeForestSnapshotHash(forestRoots, forestBasePos);
  if (!bytesEqual(fHash, snapshot.forestHash)) {
    return { ok: false, reason: "MaspPool forest snapshot hash mismatch" };
  }
  if (tbp.nf2 && bytesEqual(tbp.nf1, tbp.nf2)) {
    return { ok: false, reason: "Duplicate nullifiers" };
  }
  const cryptoOk = params.prover.verifyMode3({
    suiteId: tbp.suiteId,
    programId: tbp.programId,
    epoch: tbp.epoch,
    forestRoots,
    forestBasePos,
    nf1: tbp.nf1,
    nf2: tbp.nf2,
    remCm: tbp.cmSurplus,
    minThreshold: tbp.threshold,
    assetId: tbp.assetId,
    expiresAtSlot: tbp.expiresAtSlot,
    currentSlot,
    verifierId: tbp.verifierId,
    scopeId: tbp.scopeId,
    verifierChallenge: tbp.challenge,
    proofBytes: tbp.proofBytes,
  });
  if (!cryptoOk) {
    return { ok: false, reason: "SmallWood+GKR Mode 3 verification failed" };
  }

  const s1 = tbp.nf1[0];
  const snap1 = snapshot.imtShards.find((s) => s.shardId === s1);
  if (
    !snap1 ||
    tbp.imtProof1.shardId !== s1 ||
    snap1.nextIdx !== tbp.imtProof1.nextIdx ||
    !verifyImtNonMembershipBytes(snap1.root, snap1.nextIdx, tbp.nf1, tbp.imtProof1.witnessBytes)
  ) {
    return { ok: false, reason: "Input note #1 nullifier is spent or IMT shard witness invalid" };
  }

  if (tbp.nf2) {
    const p2 = tbp.imtProof2;
    const s2 = tbp.nf2[0];
    const snap2 = snapshot.imtShards.find((s) => s.shardId === s2);
    if (
      !p2 ||
      !snap2 ||
      p2.shardId !== s2 ||
      snap2.nextIdx !== p2.nextIdx ||
      !verifyImtNonMembershipBytes(snap2.root, snap2.nextIdx, tbp.nf2, p2.witnessBytes)
    ) {
      return { ok: false, reason: "Input note #2 nullifier is spent or IMT shard witness invalid" };
    }
  }
  return { ok: true };
}

// =============================================================================
// Authoritative Solana Consensus Clock & Finalized Pool/IMT Snapshot Reader
// =============================================================================

export interface SolanaClockState {
  slot: bigint;
  epochStartTimestamp: bigint;
  epoch: bigint;
  leaderScheduleEpoch: bigint;
  unixTimestamp: number;
}

export function parseSolanaClockAccount(data: Uint8Array): SolanaClockState {
  if (data.byteLength < 40) throw new RangeError(`Clock sysvar must be >= 40 B, got ${data.byteLength}`);
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const unixTimestamp = Number(dv.getBigInt64(32, true));
  if (!Number.isSafeInteger(unixTimestamp) || unixTimestamp <= 0) {
    throw new RangeError(`Invalid Solana Clock unix_timestamp: ${unixTimestamp}`);
  }
  return {
    slot: dv.getBigUint64(0, true),
    epochStartTimestamp: dv.getBigInt64(8, true),
    epoch: dv.getBigUint64(16, true),
    leaderScheduleEpoch: dv.getBigUint64(24, true),
    unixTimestamp,
  };
}

export interface FinalizedMaspSnapshot {
  cluster: string;
  programId: string;
  poolPda: string;
  epoch: number;
  forestSeq: number;
  forestRoots: DigestKb[];
  forestBasePos: Uint32Array;
  forestHash: Uint8Array;
  imtShards: ImtShardSnapshot[];
  slot?: bigint;
  unixTimestamp?: number;
}

export async function fetchFinalizedPoolSnapshot(
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> & Partial<Pick<GmaRpcAccountReader, "getMultipleAccounts">>,
  opts?: {
    cluster?: string;
    programId?: string;
    epoch?: number;
    shardIds?: readonly number[];
    commitment?: string;
    requireOnChainClock?: boolean;
  },
): Promise<FinalizedMaspSnapshot> {
  const pid = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts?.epoch ?? 0;
  const commitment = opts?.commitment ?? "finalized";
  const pda = maspPoolPda(pid, epoch).address;
  const shardIds = Array.from(new Set(opts?.shardIds ?? []));

  const [pAcc, cAcc, ...shardAccs] = await Promise.all([
    rpc.getAccountInfo(pda, commitment),
    rpc.getAccountInfo(SYSVAR_CLOCK_ID, commitment).catch(() => null),
    ...shardIds.map((s) => rpc.getAccountInfo(imtShardPda(pid, epoch, s).address, commitment)),
  ]);

  if (!pAcc || pAcc.data.length !== MASP_POOL_SIZE || !bytesEqual(pAcc.data.subarray(0, 8), utf8(MAGIC.POOL))) {
    throw new Error(`MaspPool (${pda}) missing or invalid on RPC`);
  }
  if (pAcc.owner !== pid) throw new Error(`MaspPool owner mismatch: expected ${pid}, got ${pAcc.owner}`);
  const pool = parseMaspPool(pAcc.data);
  const forestBasePos = buildFullBasePos(pool.activeBasePos, pool.sealedCount);
  const forestHash = computeForestSnapshotHash(pool.roots, forestBasePos);

  const imtShards: ImtShardSnapshot[] = [];
  for (let i = 0; i < shardIds.length; i++) {
    const sAcc = shardAccs[i];
    if (sAcc && sAcc.owner === pid) {
      const parsed = parseImtShard(sAcc.data);
      imtShards.push({ shardId: parsed.shard, nextIdx: parsed.nextIdx, root: parsed.root });
    }
  }

  let slot: bigint | undefined;
  let unixTimestamp: number | undefined;
  if (cAcc && cAcc.data.length === 40 && (!cAcc.owner || cAcc.owner === SYSVAR_OWNER_ID)) {
    const clk = parseSolanaClockAccount(cAcc.data);
    slot = clk.slot;
    unixTimestamp = clk.unixTimestamp;
  } else if (opts?.requireOnChainClock) {
    throw new Error("Solana SysvarC1ock missing or invalid on RPC");
  }

  return {
    cluster: opts?.cluster ?? "mainnet-beta",
    programId: pid,
    poolPda: pda,
    epoch,
    forestSeq: pool.nextSeq,
    forestRoots: pool.roots,
    forestBasePos,
    forestHash,
    imtShards,
    ...(slot !== undefined ? { slot } : {}),
    ...(unixTimestamp !== undefined ? { unixTimestamp } : {}),
  };
}

export { pubkeyBytes };
