/**
 * Audren Proof Permissions (`audren-permission/v2`) — First-Class Scoped, Expiring,
 * Recurring, Scheduled, Historical & Revocable Zero-Knowledge Disclosure (`0` Solana TXs!).
 *
 * Matches `crates/audren-client/src/disclosure.rs::compute_permission_challenge` byte-for-byte!
 */

import { DEFAULT_PROGRAM_ID } from "./constants.js";
import {
  computeImtRootsDigest,
  fetchFinalizedPoolSnapshot,
  generateMode3ThresholdProof,
  permissionSnapshotsEqual,
  verifyMode3ThresholdProof,
  type PermissionSnapshot,
  type ThresholdBalanceProof,
} from "./disclosure.js";
import {
  base58Decode,
  bytesEqual,
  bytesToHex,
  deriveAssetId,
  hexToBytes,
  maspPoolPda,
  sha256Slices,
  utf8,
} from "./pda.js";
import type { DigestKb } from "./poseidon2.js";
import type { AudrenWasmProver } from "./prover-entry.js";
import type { AudrenInputWitness, GmaRpcAccountReader, ImtClient } from "./trees.js";

export const DOM_PERMISSION_CHALLENGE = "AUDR-PERM-CHALLENGE-V2|";

export type SnapshotKind = "live" | "historical";

export interface ProofPermissionGrant {
  readonly grantId: Uint8Array; // 32 B
  readonly cluster: string;
  readonly programId: string;
  readonly poolPda: string;
  readonly epoch: number;
  readonly recipient: string;
  readonly purpose: string;
  readonly mint: string;
  readonly minAmount: bigint;
  readonly validFromSec: number;
  readonly validUntilSec: number | null;
  readonly cadenceSec: number;
  readonly maxUses: number | null;
  readonly proofTtlSec: number;
  readonly snapshotKind: SnapshotKind;
  readonly historicalSnapshot?: PermissionSnapshot;
  readonly singleUse: boolean;
  revokedAtSec: number | null;
}

export interface ApproveGrantInput {
  grantId?: Uint8Array;
  cluster?: string;
  programId?: string;
  poolPda?: string;
  epoch?: number;
  recipient: string;
  purpose: string;
  mint: string;
  minAmount: bigint;
  validFromSec: number;
  validUntilSec?: number | null;
  cadenceSec?: number;
  maxUses?: number | null;
  proofTtlSec: number;
  snapshotKind?: SnapshotKind;
  historicalSnapshot?: PermissionSnapshot;
  singleUse?: boolean;
}

export interface ProofPermissionRequest {
  readonly grantId: Uint8Array; // 32 B
  readonly requestNonce: Uint8Array; // 32 B
  readonly periodIndex: bigint;
  readonly issuedAtSec: number;
  readonly notBeforeSec: number;
  readonly expiresAtSec: number;
  readonly snapshot: PermissionSnapshot;
}

export interface PermissionedHoldingsProof {
  readonly grantId: Uint8Array;
  readonly request: ProofPermissionRequest;
  readonly proof: ThresholdBalanceProof;
}

export type PermissionRejectCode =
  | "unknown_grant"
  | "recipient_mismatch"
  | "purpose_mismatch"
  | "revoked"
  | "not_yet_active"
  | "grant_expired"
  | "not_yet_valid"
  | "proof_expired"
  | "limit_reached"
  | "period_already_used"
  | "already_used"
  | "snapshot_mismatch"
  | "snapshot_too_old"
  | "historical_snapshot_untrusted"
  | "program_mismatch"
  | "cluster_mismatch"
  | "pool_mismatch"
  | "mint_mismatch"
  | "min_amount_mismatch"
  | "challenge_mismatch"
  | "terms_mismatch"
  | "crypto_failed";

export interface PermissionVerdict {
  ok: boolean;
  code?: PermissionRejectCode;
  reason?: string;
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint | number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, typeof v === "bigint" ? v : BigInt(Math.trunc(v)), true);
  return b;
}

function lenPrefixedUtf8(s: string): Uint8Array[] {
  const raw = utf8(s);
  return [u32le(raw.length), raw];
}

function rand32(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

function mintBytes32(mint: string): Uint8Array {
  if (mint === "11111111111111111111111111111111") return new Uint8Array(32);
  return base58Decode(mint);
}

/**
 * Deterministic binary challenge digest matching `crates/audren-client/src/disclosure.rs::compute_permission_challenge`
 * byte-for-byte!
 */
export function computePermissionChallenge(
  grant: ProofPermissionGrant,
  req: ProofPermissionRequest,
): Uint8Array {
  if (grant.grantId.length !== 32 || req.grantId.length !== 32 || req.requestNonce.length !== 32) {
    throw new RangeError("grantId and requestNonce must be 32 bytes");
  }
  const imtDig = computeImtRootsDigest(req.snapshot.imtShards);
  return sha256Slices(
    utf8(DOM_PERMISSION_CHALLENGE),
    u32le(grant.epoch),
    ...lenPrefixedUtf8(grant.cluster),
    base58Decode(grant.programId),
    base58Decode(grant.poolPda),
    grant.grantId,
    ...lenPrefixedUtf8(grant.recipient),
    ...lenPrefixedUtf8(grant.purpose),
    mintBytes32(grant.mint),
    u64le(grant.minAmount),
    u64le(grant.validFromSec),
    u64le(grant.validUntilSec ?? 0),
    u64le(grant.cadenceSec),
    u32le(grant.maxUses ?? 0),
    new Uint8Array([grant.snapshotKind === "historical" ? 1 : 0]),
    req.requestNonce,
    u64le(req.periodIndex),
    u64le(req.issuedAtSec),
    u64le(req.notBeforeSec),
    u64le(req.expiresAtSec),
    new Uint8Array([grant.singleUse ? 1 : 0]),
    u64le(req.snapshot.slot),
    u32le(req.snapshot.forestSeq),
    req.snapshot.forestHash,
    imtDig,
  );
}

export function computePermissionPeriod(grant: ProofPermissionGrant, nowSec: number): bigint {
  if (nowSec < grant.validFromSec) return -1n;
  if (grant.cadenceSec <= 0) return 0n;
  return BigInt(Math.floor((nowSec - grant.validFromSec) / grant.cadenceSec));
}

function validatePolicyCommon(params: {
  grant: ProofPermissionGrant;
  req: ProofPermissionRequest;
  expectedRecipient: string;
  expectedPurpose?: string;
  nowSec: number;
  currentSnapshot?: PermissionSnapshot;
  latestSlot?: bigint;
  maxSnapshotAgeSlots?: bigint;
}): PermissionVerdict {
  const { grant, req, expectedRecipient, expectedPurpose, nowSec, currentSnapshot, maxSnapshotAgeSlots } = params;
  if (!bytesEqual(grant.grantId, req.grantId) || grant.epoch !== req.snapshot.epoch) {
    return { ok: false, code: "terms_mismatch", reason: "Grant ID or epoch mismatch" };
  }
  if (expectedRecipient !== grant.recipient) {
    return { ok: false, code: "recipient_mismatch", reason: `Proof is restricted to recipient "${grant.recipient}"` };
  }
  if (expectedPurpose !== undefined && expectedPurpose !== grant.purpose) {
    return { ok: false, code: "purpose_mismatch", reason: `Proof is restricted to purpose "${grant.purpose}"` };
  }
  if (grant.revokedAtSec !== null) {
    return { ok: false, code: "revoked", reason: "Permission was revoked by the wallet owner" };
  }
  if (nowSec < grant.validFromSec) {
    return { ok: false, code: "not_yet_active", reason: "Permission is scheduled for a future start time" };
  }
  if (grant.validUntilSec !== null && nowSec >= grant.validUntilSec) {
    return { ok: false, code: "grant_expired", reason: "Permission window has ended" };
  }
  if (req.expiresAtSec <= req.notBeforeSec) {
    return { ok: false, code: "terms_mismatch", reason: "Proof acceptance window must have positive duration" };
  }
  if (nowSec < req.notBeforeSec) {
    return { ok: false, code: "not_yet_valid", reason: "Proof is scheduled and not yet valid" };
  }
  if (nowSec >= req.expiresAtSec) {
    return { ok: false, code: "proof_expired", reason: "Proof acceptance window has expired" };
  }
  if (req.notBeforeSec < req.issuedAtSec || req.expiresAtSec > req.notBeforeSec + grant.proofTtlSec) {
    return { ok: false, code: "terms_mismatch", reason: "Invalid proof validity bounds" };
  }
  if (grant.validUntilSec !== null && req.expiresAtSec > grant.validUntilSec) {
    return { ok: false, code: "terms_mismatch", reason: "Request expiry exceeds permission validUntilSec" };
  }
  if (grant.cadenceSec > 0 && req.periodIndex !== computePermissionPeriod(grant, nowSec)) {
    return { ok: false, code: "terms_mismatch", reason: "Request period does not match active cadence window" };
  }
  if (params.latestSlot !== undefined && req.snapshot.slot > params.latestSlot) {
    return { ok: false, code: "snapshot_mismatch", reason: "Proof snapshot slot exceeds latest finalized slot" };
  }
  if (grant.snapshotKind === "historical") {
    const h = grant.historicalSnapshot;
    if (!h || !permissionSnapshotsEqual(req.snapshot, h)) {
      return { ok: false, code: "snapshot_mismatch", reason: "Historical snapshot mismatch" };
    }
    if (currentSnapshot && !permissionSnapshotsEqual(currentSnapshot, h)) {
      return { ok: false, code: "snapshot_mismatch", reason: "Trusted snapshot does not match pinned historical slot" };
    }
  } else if (currentSnapshot) {
    if (!permissionSnapshotsEqual(req.snapshot, currentSnapshot)) {
      return { ok: false, code: "snapshot_mismatch", reason: "Pool state does not match authenticated Solana snapshot" };
    }
    if (params.latestSlot !== undefined && maxSnapshotAgeSlots !== undefined) {
      if (params.latestSlot > currentSnapshot.slot && params.latestSlot - currentSnapshot.slot > maxSnapshotAgeSlots) {
        return { ok: false, code: "snapshot_too_old", reason: "Live snapshot exceeds maximum allowed slot age" };
      }
    }
  }
  return { ok: true };
}

export class WalletPermissionController {
  private readonly grants = new Map<string, ProofPermissionGrant>();
  private readonly issuedCounts = new Map<string, number>();
  private readonly issuedPeriods = new Set<string>();

  approveGrant(input: ApproveGrantInput): ProofPermissionGrant {
    if (input.minAmount <= 0n) throw new RangeError("minAmount must be > 0");
    if (input.proofTtlSec <= 0) throw new RangeError("proofTtlSec must be > 0");
    if (input.validUntilSec !== undefined && input.validUntilSec !== null && input.validUntilSec <= input.validFromSec) {
      throw new RangeError("validUntilSec must be > validFromSec");
    }
    const snapshotKind: SnapshotKind = input.snapshotKind ?? "live";
    if (snapshotKind === "historical" && !input.historicalSnapshot) {
      throw new RangeError("historicalSnapshot is required when snapshotKind === 'historical'");
    }
    const programId = input.programId ?? DEFAULT_PROGRAM_ID;
    const epoch = input.epoch ?? 0;
    const grant: ProofPermissionGrant = {
      grantId: input.grantId ? input.grantId.slice() : rand32(),
      cluster: input.cluster ?? "mainnet-beta",
      programId,
      poolPda: input.poolPda ?? maspPoolPda(programId, epoch).address,
      epoch,
      recipient: input.recipient,
      purpose: input.purpose,
      mint: input.mint,
      minAmount: input.minAmount,
      validFromSec: input.validFromSec,
      validUntilSec: input.validUntilSec ?? null,
      cadenceSec: input.cadenceSec ?? 0,
      maxUses: input.maxUses ?? null,
      proofTtlSec: input.proofTtlSec,
      snapshotKind,
      historicalSnapshot: input.historicalSnapshot,
      singleUse: input.singleUse ?? true,
      revokedAtSec: null,
    };
    const key = bytesToHex(grant.grantId);
    this.grants.set(key, grant);
    this.issuedCounts.set(key, 0);
    return grant;
  }

  getGrant(grantId: Uint8Array): ProofPermissionGrant | undefined {
    return this.grants.get(bytesToHex(grantId));
  }

  listGrants(): ProofPermissionGrant[] {
    return Array.from(this.grants.values());
  }

  revokeGrant(grantId: Uint8Array, nowSec: number): boolean {
    const g = this.grants.get(bytesToHex(grantId));
    if (!g) return false;
    g.revokedAtSec = nowSec;
    return true;
  }

  answerRequest(params: {
    grantId: Uint8Array;
    request: ProofPermissionRequest;
    nowSec: number;
    prover: AudrenWasmProver;
    forestRoots: readonly DigestKb[];
    forestBasePos: Uint32Array;
    imt: ImtClient;
    in1: AudrenInputWitness;
    in2?: AudrenInputWitness;
    expiresAtSlot: bigint;
    scopeId?: number;
    currentSnapshot?: PermissionSnapshot;
    seed?: Uint8Array;
  }): { ok: true; presentation: PermissionedHoldingsProof } | { ok: false; code: PermissionRejectCode; reason: string } {
    const key = bytesToHex(params.grantId);
    const grant = this.grants.get(key);
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Permission grant not found" };
    const common = validatePolicyCommon({
      grant,
      req: params.request,
      expectedRecipient: grant.recipient,
      expectedPurpose: grant.purpose,
      nowSec: params.nowSec,
      currentSnapshot: params.currentSnapshot,
    });
    if (!common.ok) return { ok: false, code: common.code!, reason: common.reason! };
    const used = this.issuedCounts.get(key) ?? 0;
    if (grant.maxUses !== null && used >= grant.maxUses) {
      return { ok: false, code: "limit_reached", reason: `Permission limit of ${grant.maxUses} checks reached` };
    }
    const pKey = `${key}:${params.request.periodIndex.toString()}`;
    if (grant.cadenceSec > 0 && this.issuedPeriods.has(pKey)) {
      return { ok: false, code: "period_already_used", reason: "Already answered in this cadence window" };
    }
    const challenge = computePermissionChallenge(grant, params.request);
    const verifierId = sha256Slices(utf8("verifier|"), utf8(grant.recipient));
    const proof = generateMode3ThresholdProof({
      prover: params.prover,
      programId: grant.programId,
      epoch: grant.epoch,
      forestRoots: params.forestRoots,
      forestBasePos: params.forestBasePos,
      imt: params.imt,
      in1: params.in1,
      in2: params.in2,
      threshold: grant.minAmount,
      expiresAtSlot: params.expiresAtSlot,
      verifierId,
      scopeId: params.scopeId ?? 1,
      challenge,
      seed: params.seed,
    });
    this.issuedCounts.set(key, used + 1);
    if (grant.cadenceSec > 0) this.issuedPeriods.add(pKey);
    return {
      ok: true,
      presentation: { grantId: grant.grantId.slice(), request: params.request, proof },
    };
  }
}

export class PermissionProofVerifier {
  private readonly grants = new Map<string, ProofPermissionGrant>();
  private readonly consumedNonces = new Set<string>();
  private readonly consumedPeriods = new Set<string>();
  private readonly consumedCounts = new Map<string, number>();

  registerGrant(grant: ProofPermissionGrant): void {
    const key = bytesToHex(grant.grantId);
    this.grants.set(key, { ...grant, grantId: grant.grantId.slice() });
    if (!this.consumedCounts.has(key)) this.consumedCounts.set(key, 0);
  }

  revokeGrant(grantId: Uint8Array, nowSec: number): boolean {
    const g = this.grants.get(bytesToHex(grantId));
    if (!g) return false;
    g.revokedAtSec = nowSec;
    return true;
  }

  issueRequest(params: {
    grantId: Uint8Array;
    nowSec: number;
    snapshot: PermissionSnapshot;
    notBeforeSec?: number;
    requestNonce?: Uint8Array;
  }): ProofPermissionRequest {
    const g = this.grants.get(bytesToHex(params.grantId));
    if (!g) throw new Error("Unregistered permission grant");
    const notBeforeSec = Math.max(params.notBeforeSec ?? params.nowSec, g.validFromSec);
    const periodIndex = computePermissionPeriod(g, notBeforeSec);
    let expiresAtSec = notBeforeSec + g.proofTtlSec;
    if (g.validUntilSec !== null) expiresAtSec = Math.min(expiresAtSec, g.validUntilSec);
    if (g.cadenceSec > 0 && periodIndex >= 0n) {
      expiresAtSec = Math.min(expiresAtSec, g.validFromSec + Number(periodIndex + 1n) * g.cadenceSec);
    }
    const snap = g.snapshotKind === "historical" && g.historicalSnapshot ? g.historicalSnapshot : params.snapshot;
    return {
      grantId: g.grantId.slice(),
      requestNonce: params.requestNonce ? params.requestNonce.slice() : rand32(),
      periodIndex: periodIndex < 0n ? 0n : periodIndex,
      issuedAtSec: params.nowSec,
      notBeforeSec,
      expiresAtSec,
      snapshot: snap,
    };
  }

  verifyPresentation(params: {
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    forestRoots: readonly DigestKb[];
    forestBasePos: Uint32Array;
    expectedRecipient: string;
    expectedPurpose?: string;
    nowSec: number;
    trustedSnapshot: PermissionSnapshot;
    latestSlot?: bigint;
    maxSnapshotAgeSlots?: bigint;
  }): PermissionVerdict {
    const { presentation, prover, forestRoots, forestBasePos, expectedRecipient, expectedPurpose, nowSec, trustedSnapshot } = params;
    const key = bytesToHex(presentation.grantId);
    const grant = this.grants.get(key);
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };

    const common = validatePolicyCommon({
      grant,
      req: presentation.request,
      expectedRecipient,
      expectedPurpose,
      nowSec,
      currentSnapshot: trustedSnapshot,
      latestSlot: params.latestSlot,
      maxSnapshotAgeSlots: params.maxSnapshotAgeSlots,
    });
    if (!common.ok) return common;

    const nonceKey = bytesToHex(presentation.request.requestNonce);
    if (grant.singleUse && this.consumedNonces.has(nonceKey)) {
      return { ok: false, code: "already_used", reason: "One-time proof has already been redeemed" };
    }
    const used = this.consumedCounts.get(key) ?? 0;
    if (grant.maxUses !== null && used >= grant.maxUses) {
      return { ok: false, code: "limit_reached", reason: `Permission limit of ${grant.maxUses} verifications reached` };
    }
    const pKey = `${key}:${presentation.request.periodIndex.toString()}`;
    if (grant.cadenceSec > 0 && this.consumedPeriods.has(pKey)) {
      return { ok: false, code: "period_already_used", reason: "Proof already accepted in this cadence window" };
    }

    const expectedChallenge = computePermissionChallenge(grant, presentation.request);
    if (!bytesEqual(presentation.proof.challenge, expectedChallenge)) {
      return { ok: false, code: "challenge_mismatch", reason: "Proof challenge mismatch" };
    }
    const expectedAsset = deriveAssetId(mintBytes32(grant.mint));
    if (
      presentation.proof.threshold !== grant.minAmount ||
      presentation.proof.assetId[0] !== expectedAsset[0] ||
      presentation.proof.assetId[1] !== expectedAsset[1] ||
      presentation.proof.programId !== grant.programId ||
      presentation.proof.epoch !== grant.epoch
    ) {
      return { ok: false, code: "terms_mismatch", reason: "Proof asset, threshold, or program mismatch" };
    }

    const cryptoRes = verifyMode3ThresholdProof({
      prover,
      proof: presentation.proof,
      forestRoots,
      forestBasePos,
      snapshot: trustedSnapshot,
      currentSlot: trustedSnapshot.slot,
    });
    if (!cryptoRes.ok) {
      return { ok: false, code: "crypto_failed", reason: cryptoRes.reason ?? "Cryptographic verification failed" };
    }

    if (grant.singleUse) this.consumedNonces.add(nonceKey);
    if (grant.cadenceSec > 0) this.consumedPeriods.add(pKey);
    this.consumedCounts.set(key, used + 1);
    return { ok: true };
  }

  async verifyPresentationAgainstRpc(params: {
    rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> & Partial<Pick<GmaRpcAccountReader, "getMultipleAccounts">>;
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    expectedRecipient: string;
    expectedPurpose?: string;
    nowSec?: number;
    commitment?: string;
  }): Promise<PermissionVerdict & { chainSlot?: bigint; chainUnixTimestamp?: number }> {
    const grant = this.grants.get(bytesToHex(params.presentation.grantId));
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };
    const shardIds = [params.presentation.proof.imtProof1.shardId];
    if (params.presentation.proof.imtProof2) shardIds.push(params.presentation.proof.imtProof2.shardId);
    const snap = await fetchFinalizedPoolSnapshot(params.rpc, {
      cluster: grant.cluster,
      programId: grant.programId,
      epoch: grant.epoch,
      shardIds,
      commitment: params.commitment ?? "finalized",
      requireOnChainClock: params.nowSec === undefined,
    });
    const effectiveNowSec = params.nowSec ?? snap.unixTimestamp;
    if (effectiveNowSec === undefined) {
      return { ok: false, code: "terms_mismatch", reason: "Unable to read authoritative on-chain Solana Clock" };
    }
    const trustedSnapshot: PermissionSnapshot =
      grant.snapshotKind === "historical" && grant.historicalSnapshot
        ? grant.historicalSnapshot
        : {
            slot: params.presentation.request.snapshot.slot,
            epoch: snap.epoch,
            forestSeq: snap.forestSeq,
            forestHash: snap.forestHash,
            imtShards: snap.imtShards,
          };
    const verdict = this.verifyPresentation({
      presentation: params.presentation,
      prover: params.prover,
      forestRoots: snap.forestRoots,
      forestBasePos: snap.forestBasePos,
      expectedRecipient: params.expectedRecipient,
      expectedPurpose: params.expectedPurpose,
      nowSec: effectiveNowSec,
      trustedSnapshot,
      latestSlot: snap.slot,
    });
    return {
      ...verdict,
      ...(snap.slot !== undefined ? { chainSlot: snap.slot } : {}),
      ...(snap.unixTimestamp !== undefined ? { chainUnixTimestamp: snap.unixTimestamp } : {}),
    };
  }
}

export { hexToBytes };
