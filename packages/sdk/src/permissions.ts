/**
 * Audren Proof Permissions (`audren-permission/v1`) — First-Class Scoped, Expiring,
 * Recurring, Scheduled, Historical & Revocable Zero-Knowledge Disclosure.
 *
 * Separates three orthogonal decisions cleanly:
 * 1. **Snapshot** (`snapshotSlot`, `cmRoot`, `nfRoot`): *when* did the wallet hold the funds? (live or authenticated historical slot)
 * 2. **Acceptance** (`requestNonce`, `notBeforeSec`, `expiresAtSec`, `singleUse`): *who* may accept this specific proof, for *what* purpose, *when*, and *how many times*?
 * 3. **Permission Grant** (`validFromSec`, `validUntilSec`, `cadenceSec`, `maxUses`, `revokedAtSec`): *until when* and *how often* may the wallet issue fresh answers?
 *
 * Binds all terms via deterministic binary SHA-256 (`audren/pq/disclose_perm/v1|`) directly into
 * Audren's `SmallWood+GKR` Mode 3 32-byte `challenge` — zero on-chain changes, zero Solana tx per check!
 *
 * Honest cryptographic boundary: expiration, scheduled start, and single-use acceptance are enforced
 * by cooperating verifiers; revocation stops all future wallet answers immediately; a retained copy
 * of an already-issued proof remains mathematically verifiable against its original snapshot roots.
 * That is why Audren never distributes a permanent viewing key for temporary checks.
 */

import {
  DEFAULT_PROGRAM_ID,
} from "./constants.js";
import {
  MAX_PROOF_ENVELOPE_BYTES,
  deserializeThresholdProof,
  fetchFinalizedPoolSnapshot,
  generateMode3ThresholdProof,
  serializeThresholdProof,
  verifyMode3ThresholdProof,
  type SerializedThresholdProofBody,
  type ThresholdBalanceProof,
} from "./disclosure.js";
import { base58Decode, bytesEqual, bytesToHex, deriveAssetIdKb, hexToBytes, poolPda, sha256Slices, utf8 } from "./pda.js";
import { digestToBytes, type DigestKb } from "./poseidon2.js";
import type { AudrenWasmProver, WasmInputWitness } from "./prover-entry.js";
import type { CommitmentTree, GmaRpcAccountReader, IndexedNullifierTree } from "./trees.js";

export const DOM_PERMISSION_CHALLENGE = "audren/pq/disclose_perm/v1|";

export type SnapshotKind = "live" | "historical";

export interface PermissionSnapshot {
  slot: bigint;
  cmRoot: Uint8Array;
  nfRoot: Uint8Array;
}

export interface ProofPermissionGrant {
  readonly grantId: Uint8Array; // 32 bytes
  readonly cluster: string;
  readonly programId: string;
  readonly poolPda: string;
  readonly recipient: string;
  readonly purpose: string;
  readonly mint: string;
  readonly minAmount: bigint;
  readonly validFromSec: number;
  /** `null` means ongoing until explicitly revoked. */
  readonly validUntilSec: number | null;
  /** Minimum interval between checks in seconds (`0` = no cadence windowing; single or bounded uses). */
  readonly cadenceSec: number;
  /** Maximum total checks allowed across the grant (`null` = unlimited until expiry/revocation). */
  readonly maxUses: number | null;
  /** Maximum lifetime in seconds for each individual issued proof (e.g. `300` = 5 minutes). */
  readonly proofTtlSec: number;
  readonly snapshotKind: SnapshotKind;
  /** Required when `snapshotKind === "historical"` (authenticated as-of finalized slot roots). */
  readonly historicalSnapshot?: PermissionSnapshot;
  readonly singleUse: boolean;
  revokedAtSec: number | null;
}

export interface ApproveGrantInput {
  grantId?: Uint8Array;
  cluster?: string;
  programId?: string;
  poolPda?: string;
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
  readonly grantId: Uint8Array; // 32 bytes
  readonly requestNonce: Uint8Array; // 32 bytes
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
  const out = new Uint8Array(32);
  crypto.getRandomValues(out);
  return out;
}

/**
 * Deterministic binary challenge digest matching `crates/audren-client/src/disclosure.rs::compute_permission_challenge` byte-for-byte.
 * Binds cluster, program, pool, grant terms, recipient, purpose, dates, cadence, max uses, snapshot,
 * per-request nonce, scheduled `notBefore`, and expiration into the 32-byte Mode 3 `challenge`.
 */
export function computePermissionChallenge(
  grant: ProofPermissionGrant,
  req: ProofPermissionRequest,
): Uint8Array {
  if (grant.grantId.length !== 32 || req.grantId.length !== 32 || req.requestNonce.length !== 32) {
    throw new RangeError("grantId and requestNonce must be 32 bytes");
  }
  if (req.snapshot.cmRoot.length !== 32 || req.snapshot.nfRoot.length !== 32) {
    throw new RangeError("snapshot roots must be 32 bytes");
  }
  return sha256Slices(
    utf8(DOM_PERMISSION_CHALLENGE),
    ...lenPrefixedUtf8(grant.cluster),
    base58Decode(grant.programId),
    base58Decode(grant.poolPda),
    grant.grantId,
    ...lenPrefixedUtf8(grant.recipient),
    ...lenPrefixedUtf8(grant.purpose),
    base58Decode(grant.mint),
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
    req.snapshot.cmRoot,
    req.snapshot.nfRoot,
  );
}

/** Compute the active cadence period index for `nowSec` under `grant`, or `0n` if unthrottled. */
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
  if (!bytesEqual(grant.grantId, req.grantId)) {
    return { ok: false, code: "terms_mismatch", reason: "Request grantId does not match grant" };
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
  if (
    !Number.isSafeInteger(nowSec) ||
    nowSec < 0 ||
    !Number.isSafeInteger(grant.validFromSec) ||
    grant.validFromSec < 0 ||
    (grant.validUntilSec !== null && (!Number.isSafeInteger(grant.validUntilSec) || grant.validUntilSec <= grant.validFromSec)) ||
    !Number.isSafeInteger(req.issuedAtSec) ||
    req.issuedAtSec < 0 ||
    !Number.isSafeInteger(req.notBeforeSec) ||
    req.notBeforeSec < 0 ||
    !Number.isSafeInteger(req.expiresAtSec) ||
    req.expiresAtSec < 0
  ) {
    return { ok: false, code: "terms_mismatch", reason: "Invalid permission timestamp" };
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
  if (req.notBeforeSec < req.issuedAtSec) {
    return { ok: false, code: "terms_mismatch", reason: "Request notBeforeSec precedes issuedAtSec" };
  }
  if (req.expiresAtSec > req.notBeforeSec + grant.proofTtlSec) {
    return { ok: false, code: "terms_mismatch", reason: "Request acceptance window exceeds permission proofTtlSec" };
  }
  if (grant.validUntilSec !== null && req.expiresAtSec > grant.validUntilSec) {
    return { ok: false, code: "terms_mismatch", reason: "Request expiry exceeds permission validUntilSec" };
  }
  if (req.periodIndex < 0n) {
    return { ok: false, code: "not_yet_active", reason: "Invalid negative period index" };
  }
  if (grant.cadenceSec > 0) {
    const activePeriod = computePermissionPeriod(grant, nowSec);
    if (req.periodIndex !== activePeriod) {
      return { ok: false, code: "terms_mismatch", reason: "Request period does not match active cadence window" };
    }
  }
  if (params.latestSlot !== undefined && req.snapshot.slot > params.latestSlot) {
    return { ok: false, code: "snapshot_mismatch", reason: "Proof snapshot slot exceeds Solana's latest finalized slot" };
  }
  if (grant.snapshotKind === "historical") {
    const h = grant.historicalSnapshot;
    if (!h) {
      return { ok: false, code: "snapshot_mismatch", reason: "Historical permission missing authenticated snapshot" };
    }
    if (req.snapshot.slot !== h.slot || !bytesEqual(req.snapshot.cmRoot, h.cmRoot) || !bytesEqual(req.snapshot.nfRoot, h.nfRoot)) {
      return { ok: false, code: "snapshot_mismatch", reason: "Historical snapshot roots do not match pinned as-of slot" };
    }
    if (
      currentSnapshot &&
      (currentSnapshot.slot !== h.slot ||
        !bytesEqual(currentSnapshot.cmRoot, h.cmRoot) ||
        !bytesEqual(currentSnapshot.nfRoot, h.nfRoot))
    ) {
      return { ok: false, code: "snapshot_mismatch", reason: "Trusted snapshot does not match pinned historical as-of slot" };
    }
  } else if (currentSnapshot) {
    if (
      req.snapshot.slot !== currentSnapshot.slot ||
      !bytesEqual(req.snapshot.cmRoot, currentSnapshot.cmRoot) ||
      !bytesEqual(req.snapshot.nfRoot, currentSnapshot.nfRoot)
    ) {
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

/**
 * Wallet-side Proof Permission Controller.
 * Holds approved grants, tracks issued periods/uses, enforces revocation, and mints fresh
 * SmallWood+GKR Mode 3 proofs ONLY when every permission invariant passes.
 */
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
    const grant: ProofPermissionGrant = {
      grantId: input.grantId ? input.grantId.slice() : rand32(),
      cluster: input.cluster ?? "mainnet-beta",
      programId,
      poolPda: input.poolPda ?? poolPda(programId).address,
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
      historicalSnapshot: input.historicalSnapshot
        ? {
            slot: input.historicalSnapshot.slot,
            cmRoot: input.historicalSnapshot.cmRoot.slice(),
            nfRoot: input.historicalSnapshot.nfRoot.slice(),
          }
        : undefined,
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

  issuedCount(grantId: Uint8Array): number {
    return this.issuedCounts.get(bytesToHex(grantId)) ?? 0;
  }

  revokeGrant(grantId: Uint8Array, nowSec: number): boolean {
    const g = this.grants.get(bytesToHex(grantId));
    if (!g) return false;
    g.revokedAtSec = nowSec;
    return true;
  }

  canAnswer(params: {
    grantId: Uint8Array;
    request: ProofPermissionRequest;
    nowSec: number;
    currentSnapshot?: PermissionSnapshot;
  }): PermissionVerdict {
    const key = bytesToHex(params.grantId);
    const grant = this.grants.get(key);
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Permission grant not found in wallet" };
    const common = validatePolicyCommon({
      grant,
      req: params.request,
      expectedRecipient: grant.recipient,
      expectedPurpose: grant.purpose,
      nowSec: params.nowSec,
      currentSnapshot: params.currentSnapshot,
    });
    if (!common.ok) return common;
    const used = this.issuedCounts.get(key) ?? 0;
    if (grant.maxUses !== null && used >= grant.maxUses) {
      return { ok: false, code: "limit_reached", reason: `Permission limit of ${grant.maxUses} checks reached` };
    }
    if (grant.cadenceSec > 0) {
      const pKey = `${key}:${params.request.periodIndex.toString()}`;
      if (this.issuedPeriods.has(pKey)) {
        return { ok: false, code: "period_already_used", reason: "Wallet already answered a check in this cadence period" };
      }
    }
    return { ok: true };
  }

  answerRequest(params: {
    grantId: Uint8Array;
    request: ProofPermissionRequest;
    nowSec: number;
    prover: AudrenWasmProver;
    spendSk: DigestKb;
    inputs: [WasmInputWitness, WasmInputWitness];
    cmTree: CommitmentTree;
    imt: IndexedNullifierTree;
    currentSnapshot?: PermissionSnapshot;
    seed?: Uint8Array;
  }): { ok: true; presentation: PermissionedHoldingsProof } | { ok: false; code: PermissionRejectCode; reason: string } {
    const check = this.canAnswer({
      grantId: params.grantId,
      request: params.request,
      nowSec: params.nowSec,
      currentSnapshot: params.currentSnapshot,
    });
    if (!check.ok) {
      return { ok: false, code: check.code!, reason: check.reason! };
    }
    const key = bytesToHex(params.grantId);
    const grant = this.grants.get(key)!;
    // Verify local tree state matches the exact requested snapshot roots before proving!
    if (
      !bytesEqual(params.cmTree.rootBytes(), params.request.snapshot.cmRoot) ||
      !bytesEqual(params.imt.root(), params.request.snapshot.nfRoot)
    ) {
      return {
        ok: false,
        code: "snapshot_mismatch",
        reason: "Local wallet CommitmentTree / IMT does not match requested snapshot roots",
      };
    }
    const challenge = computePermissionChallenge(grant, params.request);
    const proof = generateMode3ThresholdProof({
      prover: params.prover,
      spendSk: params.spendSk,
      txAssetId: deriveAssetIdKb(grant.mint),
      inputs: params.inputs,
      cmRoot: params.cmTree.root(),
      imt: params.imt,
      threshold: grant.minAmount,
      challenge,
      seed: params.seed,
    });
    this.issuedCounts.set(key, (this.issuedCounts.get(key) ?? 0) + 1);
    if (grant.cadenceSec > 0) {
      this.issuedPeriods.add(`${key}:${params.request.periodIndex.toString()}`);
    }
    return {
      ok: true,
      presentation: {
        grantId: grant.grantId.slice(),
        request: params.request,
        proof,
      },
    };
  }

  /** Export durable JSON-safe snapshot of all wallet permission grants, issued counters, and revocations. */
  exportState(): SerializedPermissionControllerState {
    return {
      version: "audren-permission-store/v1",
      grants: Array.from(this.grants.values()).map(serializeGrant),
      issuedCounts: Object.fromEntries(this.issuedCounts.entries()),
      issuedPeriods: Array.from(this.issuedPeriods.values()),
    };
  }

  /** Restore a `WalletPermissionController` cleanly across page reloads or process restarts. */
  static importState(raw: unknown): WalletPermissionController {
    const ctrl = new WalletPermissionController();
    if (!raw || typeof raw !== "object") return ctrl;
    const st = raw as SerializedPermissionControllerState;
    if (st.version !== "audren-permission-store/v1" || !Array.isArray(st.grants)) return ctrl;
    for (const sg of st.grants) {
      const g = deserializeGrant(sg);
      const key = bytesToHex(g.grantId);
      ctrl.grants.set(key, g);
      ctrl.issuedCounts.set(key, Number(st.issuedCounts?.[key] ?? 0));
    }
    if (Array.isArray(st.issuedPeriods)) {
      for (const p of st.issuedPeriods) {
        if (typeof p === "string") ctrl.issuedPeriods.add(p);
      }
    }
    return ctrl;
  }
}

/**
 * Verifier-side Proof Permission Enforcer.
 * Stores independently registered permission grants, issues single-use time-bounded challenges,
 * verifies SmallWood+GKR proofs + IMT witnesses against trusted Solana state, and enforces
 * atomic single-use / per-period redemption and immediate revocation.
 */
export class PermissionProofVerifier {
  private readonly grants = new Map<string, ProofPermissionGrant>();
  private readonly consumedNonces = new Set<string>();
  private readonly consumedPeriods = new Set<string>();
  private readonly consumedCounts = new Map<string, number>();

  registerGrant(grant: ProofPermissionGrant): void {
    const key = bytesToHex(grant.grantId);
    this.grants.set(key, {
      ...grant,
      grantId: grant.grantId.slice(),
      historicalSnapshot: grant.historicalSnapshot
        ? {
            slot: grant.historicalSnapshot.slot,
            cmRoot: grant.historicalSnapshot.cmRoot.slice(),
            nfRoot: grant.historicalSnapshot.nfRoot.slice(),
          }
        : undefined,
    });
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
    if (!g) throw new Error("Cannot issue request for unregistered grant");
    const notBeforeSec = Math.max(params.notBeforeSec ?? params.nowSec, g.validFromSec);
    const periodIndex = computePermissionPeriod(g, notBeforeSec);
    let expiresAtSec = notBeforeSec + g.proofTtlSec;
    if (g.validUntilSec !== null) expiresAtSec = Math.min(expiresAtSec, g.validUntilSec);
    if (g.cadenceSec > 0 && periodIndex >= 0n) {
      const periodEnd = g.validFromSec + Number(periodIndex + 1n) * g.cadenceSec;
      expiresAtSec = Math.min(expiresAtSec, periodEnd);
    }
    const snap = g.snapshotKind === "historical" && g.historicalSnapshot ? g.historicalSnapshot : params.snapshot;
    return {
      grantId: g.grantId.slice(),
      requestNonce: params.requestNonce ? params.requestNonce.slice() : rand32(),
      periodIndex: periodIndex < 0n ? 0n : periodIndex,
      issuedAtSec: params.nowSec,
      notBeforeSec,
      expiresAtSec,
      snapshot: {
        slot: snap.slot,
        cmRoot: snap.cmRoot.slice(),
        nfRoot: snap.nfRoot.slice(),
      },
    };
  }

  verifyPresentation(params: {
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    expectedRecipient: string;
    expectedPurpose?: string;
    nowSec: number;
    /** Authenticated Solana pool roots for the proof's slot (live or verified historical). */
    trustedSnapshot: PermissionSnapshot;
    /** Optional current cluster slot when enforcing a `maxSnapshotAgeSlots` freshness bound. */
    latestSlot?: bigint;
    maxSnapshotAgeSlots?: bigint;
  }): PermissionVerdict {
    const { presentation, prover, expectedRecipient, expectedPurpose, nowSec, trustedSnapshot, latestSlot, maxSnapshotAgeSlots } = params;
    const key = bytesToHex(presentation.grantId);
    const grant = this.grants.get(key);
    if (!grant) {
      return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };
    }
    const common = validatePolicyCommon({
      grant,
      req: presentation.request,
      expectedRecipient,
      expectedPurpose,
      nowSec,
      currentSnapshot: trustedSnapshot,
      latestSlot,
      maxSnapshotAgeSlots,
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
      return { ok: false, code: "period_already_used", reason: "A proof was already accepted in this cadence window" };
    }

    const expectedChallenge = computePermissionChallenge(grant, presentation.request);
    if (!bytesEqual(presentation.proof.challenge, expectedChallenge)) {
      return { ok: false, code: "challenge_mismatch", reason: "Proof challenge does not bind these exact permission terms" };
    }
    const expectedAsset = digestToBytes(deriveAssetIdKb(grant.mint));
    if (presentation.proof.threshold !== grant.minAmount || !bytesEqual(presentation.proof.assetId, expectedAsset)) {
      return { ok: false, code: "terms_mismatch", reason: "Proof asset or minimum threshold does not match permission grant" };
    }

    const cryptoRes = verifyMode3ThresholdProof({
      prover,
      proof: presentation.proof,
      expectedCmRoot: trustedSnapshot.cmRoot,
      expectedNfRoot: trustedSnapshot.nfRoot,
    });
    if (!cryptoRes.ok) {
      return { ok: false, code: "crypto_failed", reason: cryptoRes.reason ?? "Cryptographic verification failed" };
    }

    if (grant.singleUse) this.consumedNonces.add(nonceKey);
    if (grant.cadenceSec > 0) this.consumedPeriods.add(pKey);
    this.consumedCounts.set(key, used + 1);
    return { ok: true };
  }

  /**
   * Fetch live finalized Solana `PoolState` roots AND on-chain Solana `SysvarC1ock` (`slot`, `unix_timestamp`)
   * directly from Solana RPC — ZERO Gateway required and never trusting roots, programs, or clocks embedded in the proof!
   */
  async verifyPresentationAgainstRpc(params: {
    rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> & Partial<Pick<GmaRpcAccountReader, "getMultipleAccounts">>;
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    expectedRecipient: string;
    expectedPurpose?: string;
    expectedProgramId?: string;
    expectedCluster?: string;
    expectedPoolPda?: string;
    expectedMint?: string;
    expectedMinAmount?: bigint;
    /** Independently authenticated historical roots supplied by the verifier (required when verifying untrusted historical grants). */
    trustedHistoricalSnapshot?: PermissionSnapshot;
    /** Optional explicit timestamp override (testing only); defaults strictly to on-chain Solana `SysvarC1ock.unix_timestamp`. */
    nowSec?: number;
    /** Maximum allowed age in Solana slots between `presentation.request.snapshot.slot` and `SysvarC1ock.slot` for live grants. Defaults to a window matching `grant.proofTtlSec`. */
    maxSnapshotAgeSlots?: bigint;
    commitment?: string;
  }): Promise<PermissionVerdict & { chainSlot?: bigint; chainUnixTimestamp?: number }> {
    const grant = this.grants.get(bytesToHex(params.presentation.grantId));
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };

    const expectedProgramId = params.expectedProgramId ?? DEFAULT_PROGRAM_ID;
    if (grant.programId !== expectedProgramId) {
      return {
        ok: false,
        code: "program_mismatch",
        reason: `Proof programId (${grant.programId}) does not match expected Audren program (${expectedProgramId})`,
      };
    }
    const canonicalPool = params.expectedPoolPda ?? poolPda(expectedProgramId).address;
    if (grant.poolPda !== canonicalPool) {
      return {
        ok: false,
        code: "pool_mismatch",
        reason: `Proof poolPda (${grant.poolPda}) does not match canonical pool (${canonicalPool})`,
      };
    }
    if (params.expectedCluster !== undefined && grant.cluster !== params.expectedCluster) {
      return {
        ok: false,
        code: "cluster_mismatch",
        reason: `Proof cluster (${grant.cluster}) does not match expected cluster (${params.expectedCluster})`,
      };
    }
    if (params.expectedMint !== undefined && grant.mint !== params.expectedMint) {
      return {
        ok: false,
        code: "mint_mismatch",
        reason: `Proof asset mint (${grant.mint}) does not match expected mint (${params.expectedMint})`,
      };
    }
    if (params.expectedMinAmount !== undefined && grant.minAmount < params.expectedMinAmount) {
      return {
        ok: false,
        code: "min_amount_mismatch",
        reason: `Proof minimum threshold (${grant.minAmount}) is below required minimum (${params.expectedMinAmount})`,
      };
    }

    const snap = await fetchFinalizedPoolSnapshot(params.rpc, {
      cluster: params.expectedCluster ?? grant.cluster,
      programId: expectedProgramId,
      commitment: params.commitment ?? "finalized",
      requireOnChainClock: params.nowSec === undefined,
    });
    const effectiveNowSec = params.nowSec ?? snap.unixTimestamp;
    if (effectiveNowSec === undefined) {
      return { ok: false, code: "terms_mismatch", reason: "Unable to read authoritative on-chain Solana Clock timestamp" };
    }
    let trustedSnapshot: PermissionSnapshot;
    if (grant.snapshotKind === "historical") {
      const hist = params.trustedHistoricalSnapshot ?? grant.historicalSnapshot;
      if (!hist) {
        return {
          ok: false,
          code: "historical_snapshot_untrusted",
          reason: "Historical balance proofs require independently authenticated historical snapshot roots",
        };
      }
      trustedSnapshot = hist;
    } else {
      trustedSnapshot = {
        slot: params.presentation.request.snapshot.slot,
        cmRoot: snap.cmRoot,
        nfRoot: snap.nfRoot,
      };
    }
    // Derive default slot freshness bound from the proof's own validity TTL (~400ms/slot + 120s buffer) so
    // valid 5-minute or 1-hour live proofs do not falsely expire under a hard 300-slot cap.
    const derivedMaxAge =
      params.maxSnapshotAgeSlots ??
      BigInt(Math.max(300, Math.ceil((grant.proofTtlSec + 120) / 0.4)));
    const verdict = this.verifyPresentation({
      presentation: params.presentation,
      prover: params.prover,
      expectedRecipient: params.expectedRecipient,
      expectedPurpose: params.expectedPurpose,
      nowSec: effectiveNowSec,
      trustedSnapshot,
      latestSlot: snap.slot,
      maxSnapshotAgeSlots: derivedMaxAge,
    });
    return {
      ...verdict,
      ...(snap.slot !== undefined ? { chainSlot: snap.slot } : {}),
      ...(snap.unixTimestamp !== undefined ? { chainUnixTimestamp: snap.unixTimestamp } : {}),
    };
  }

  /** Remove a grant only if it has zero consumed uses (used internally to avoid polluting persistent verifiers on failed envelopes). */
  _rollbackUnregisteredGrant(grantId: Uint8Array): void {
    const key = bytesToHex(grantId);
    if ((this.consumedCounts.get(key) ?? 0) === 0) {
      this.grants.delete(key);
    }
  }

  /** Export durable JSON-safe snapshot of registered grants, consumed one-time nonces, and cadence periods. */
  exportState(): SerializedPermissionVerifierState {
    return {
      version: "audren-permission-verifier/v1",
      grants: Array.from(this.grants.values()).map(serializeGrant),
      consumedNonces: Array.from(this.consumedNonces.values()),
      consumedPeriods: Array.from(this.consumedPeriods.values()),
      consumedCounts: Object.fromEntries(this.consumedCounts.entries()),
    };
  }

  /** Restore a `PermissionProofVerifier` across process restarts without ever forgetting redeemed nonces or revocations! */
  static importState(raw: unknown): PermissionProofVerifier {
    const ver = new PermissionProofVerifier();
    if (!raw || typeof raw !== "object") return ver;
    const st = raw as SerializedPermissionVerifierState;
    if (st.version !== "audren-permission-verifier/v1" || !Array.isArray(st.grants)) return ver;
    for (const sg of st.grants) {
      const g = deserializeGrant(sg);
      const key = bytesToHex(g.grantId);
      ver.grants.set(key, g);
      ver.consumedCounts.set(key, Number(st.consumedCounts?.[key] ?? 0));
    }
    if (Array.isArray(st.consumedNonces)) {
      for (const n of st.consumedNonces) if (typeof n === "string") ver.consumedNonces.add(n);
    }
    if (Array.isArray(st.consumedPeriods)) {
      for (const p of st.consumedPeriods) if (typeof p === "string") ver.consumedPeriods.add(p);
    }
    return ver;
  }
}

export interface SerializedPermissionGrant {
  grantIdHex: string;
  cluster: string;
  programId: string;
  poolPda: string;
  recipient: string;
  purpose: string;
  mint: string;
  minAmountAtomic: string;
  validFromSec: number;
  validUntilSec: number | null;
  cadenceSec: number;
  maxUses: number | null;
  proofTtlSec: number;
  snapshotKind: SnapshotKind;
  historicalSnapshot?: { slot: string; cmRootHex: string; nfRootHex: string };
  singleUse: boolean;
  revokedAtSec: number | null;
}

export interface SerializedPermissionControllerState {
  version: "audren-permission-store/v1";
  grants: SerializedPermissionGrant[];
  issuedCounts: Record<string, number>;
  issuedPeriods: string[];
}

export interface SerializedPermissionVerifierState {
  version: "audren-permission-verifier/v1";
  grants: SerializedPermissionGrant[];
  consumedNonces: string[];
  consumedPeriods: string[];
  consumedCounts: Record<string, number>;
}

function serializeGrant(g: ProofPermissionGrant): SerializedPermissionGrant {
  return {
    grantIdHex: bytesToHex(g.grantId),
    cluster: g.cluster,
    programId: g.programId,
    poolPda: g.poolPda,
    recipient: g.recipient,
    purpose: g.purpose,
    mint: g.mint,
    minAmountAtomic: g.minAmount.toString(),
    validFromSec: g.validFromSec,
    validUntilSec: g.validUntilSec,
    cadenceSec: g.cadenceSec,
    maxUses: g.maxUses,
    proofTtlSec: g.proofTtlSec,
    snapshotKind: g.snapshotKind,
    historicalSnapshot: g.historicalSnapshot
      ? {
          slot: g.historicalSnapshot.slot.toString(),
          cmRootHex: bytesToHex(g.historicalSnapshot.cmRoot),
          nfRootHex: bytesToHex(g.historicalSnapshot.nfRoot),
        }
      : undefined,
    singleUse: g.singleUse,
    revokedAtSec: g.revokedAtSec,
  };
}

function deserializeGrant(s: SerializedPermissionGrant): ProofPermissionGrant {
  return {
    grantId: hexToGrantId(s.grantIdHex),
    cluster: s.cluster,
    programId: s.programId,
    poolPda: s.poolPda,
    recipient: s.recipient,
    purpose: s.purpose,
    mint: s.mint,
    minAmount: BigInt(s.minAmountAtomic),
    validFromSec: s.validFromSec,
    validUntilSec: s.validUntilSec,
    cadenceSec: s.cadenceSec,
    maxUses: s.maxUses,
    proofTtlSec: s.proofTtlSec,
    snapshotKind: s.snapshotKind,
    historicalSnapshot: s.historicalSnapshot
      ? {
          slot: BigInt(s.historicalSnapshot.slot),
          cmRoot: hexToBytes(s.historicalSnapshot.cmRootHex),
          nfRoot: hexToBytes(s.historicalSnapshot.nfRootHex),
        }
      : undefined,
    singleUse: s.singleUse,
    revokedAtSec: s.revokedAtSec,
  };
}

export function hexToGrantId(hex: string): Uint8Array {
  const b = hexToBytes(hex);
  if (b.length !== 32) throw new RangeError("grantId hex must be 32 bytes");
  return b;
}

// =============================================================================
// Portable Permission Presentation Envelope (`audren-permission-presentation/v1`)
// Carries full bound grant + request terms + SmallWood+GKR proof so ANY recipient
// can verify recipient/purpose/expiry/slot directly against Solana PoolState + SysvarC1ock
// with ZERO Gateway dependency!
// =============================================================================

export const PERMISSION_ENVELOPE_VERSION = "audren-permission-presentation/v1" as const;

export interface SerializedPermissionRequest {
  grantIdHex: string;
  requestNonceHex: string;
  periodIndex: string;
  issuedAtSec: number;
  notBeforeSec: number;
  expiresAtSec: number;
  snapshot: { slot: string; cmRootHex: string; nfRootHex: string };
}

export interface PermissionPresentationEnvelope {
  version: typeof PERMISSION_ENVELOPE_VERSION;
  grant: SerializedPermissionGrant;
  request: SerializedPermissionRequest;
  proof: SerializedThresholdProofBody;
}

export function serializePermissionPresentation(
  grant: ProofPermissionGrant,
  presentation: PermissionedHoldingsProof,
): PermissionPresentationEnvelope {
  const thresholdEnv = serializeThresholdProof({
    proof: presentation.proof,
    mint: grant.mint,
    cluster: grant.cluster,
    programId: grant.programId,
    snapshotKind: grant.snapshotKind,
    snapshotSlot: presentation.request.snapshot.slot,
    cmRoot: presentation.request.snapshot.cmRoot,
    nfRoot: presentation.request.snapshot.nfRoot,
  });
  if (thresholdEnv.kind !== "threshold_balance") {
    throw new Error("Expected threshold_balance envelope");
  }
  return {
    version: PERMISSION_ENVELOPE_VERSION,
    grant: serializeGrant(grant),
    request: {
      grantIdHex: bytesToHex(presentation.request.grantId),
      requestNonceHex: bytesToHex(presentation.request.requestNonce),
      periodIndex: presentation.request.periodIndex.toString(),
      issuedAtSec: presentation.request.issuedAtSec,
      notBeforeSec: presentation.request.notBeforeSec,
      expiresAtSec: presentation.request.expiresAtSec,
      snapshot: {
        slot: presentation.request.snapshot.slot.toString(),
        cmRootHex: bytesToHex(presentation.request.snapshot.cmRoot),
        nfRootHex: bytesToHex(presentation.request.snapshot.nfRoot),
      },
    },
    proof: thresholdEnv.body,
  };
}

export function parsePermissionPresentation(jsonText: string): {
  grant: ProofPermissionGrant;
  presentation: PermissionedHoldingsProof;
} {
  if (typeof jsonText !== "string" || jsonText.length === 0) {
    throw new Error("Empty permission presentation envelope");
  }
  const utf8Bytes = new TextEncoder().encode(jsonText).byteLength;
  if (utf8Bytes > MAX_PROOF_ENVELOPE_BYTES) {
    throw new Error(
      `Permission envelope (${utf8Bytes} UTF-8 bytes) exceeds maximum allowed size (${MAX_PROOF_ENVELOPE_BYTES} bytes)`,
    );
  }
  const parsed = JSON.parse(jsonText) as PermissionPresentationEnvelope;
  if (!parsed || parsed.version !== PERMISSION_ENVELOPE_VERSION || !parsed.grant || !parsed.request || !parsed.proof) {
    throw new Error(`Unsupported permission envelope (expected ${PERMISSION_ENVELOPE_VERSION})`);
  }
  const grant = deserializeGrant(parsed.grant);
  const request: ProofPermissionRequest = {
    grantId: hexToGrantId(parsed.request.grantIdHex),
    requestNonce: hexToGrantId(parsed.request.requestNonceHex),
    periodIndex: BigInt(parsed.request.periodIndex),
    issuedAtSec: parsed.request.issuedAtSec,
    notBeforeSec: parsed.request.notBeforeSec,
    expiresAtSec: parsed.request.expiresAtSec,
    snapshot: {
      slot: BigInt(parsed.request.snapshot.slot),
      cmRoot: hexToBytes(parsed.request.snapshot.cmRootHex),
      nfRoot: hexToBytes(parsed.request.snapshot.nfRootHex),
    },
  };
  const proof = deserializeThresholdProof(parsed.proof);
  return {
    grant,
    presentation: {
      grantId: grant.grantId.slice(),
      request,
      proof,
    },
  };
}

function grantsEqualExceptRevocation(a: ProofPermissionGrant, b: ProofPermissionGrant): boolean {
  if (
    !bytesEqual(a.grantId, b.grantId) ||
    a.cluster !== b.cluster ||
    a.programId !== b.programId ||
    a.poolPda !== b.poolPda ||
    a.recipient !== b.recipient ||
    a.purpose !== b.purpose ||
    a.mint !== b.mint ||
    a.minAmount !== b.minAmount ||
    a.validFromSec !== b.validFromSec ||
    a.validUntilSec !== b.validUntilSec ||
    a.cadenceSec !== b.cadenceSec ||
    a.maxUses !== b.maxUses ||
    a.proofTtlSec !== b.proofTtlSec ||
    a.snapshotKind !== b.snapshotKind ||
    a.singleUse !== b.singleUse
  ) {
    return false;
  }
  if (a.snapshotKind === "historical") {
    if (!a.historicalSnapshot || !b.historicalSnapshot) return false;
    return (
      a.historicalSnapshot.slot === b.historicalSnapshot.slot &&
      bytesEqual(a.historicalSnapshot.cmRoot, b.historicalSnapshot.cmRoot) &&
      bytesEqual(a.historicalSnapshot.nfRoot, b.historicalSnapshot.nfRoot)
    );
  }
  return true;
}

/**
 * Independently verify a copied/portable `audren-permission-presentation/v1` envelope directly
 * against Solana RPC (`PoolState` + `SysvarC1ock`) with ZERO Gateway dependency!
 *
 * Security invariants enforced:
 * - Never trusts `programId`, `poolPda`, or `cluster` blindly: defaults to `DEFAULT_PROGRAM_ID` and checks on-chain account `owner`.
 * - Never trusts historical snapshot roots embedded inside an untrusted envelope: historical envelopes require
 *   either a pre-registered out-of-band grant on `verifier` OR caller-supplied `trustedHistoricalSnapshot`.
 * - When a grant is already registered on `verifier`, rejects any envelope whose terms differ from the registered grant
 *   and always returns the trusted registered grant.
 */
export async function verifyPermissionEnvelopeAgainstRpc(params: {
  envelope: string | PermissionPresentationEnvelope;
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> & Partial<Pick<GmaRpcAccountReader, "getMultipleAccounts">>;
  prover: AudrenWasmProver;
  expectedRecipient: string;
  expectedPurpose?: string;
  expectedProgramId?: string;
  expectedCluster?: string;
  expectedPoolPda?: string;
  expectedMint?: string;
  expectedMinAmount?: bigint;
  /** Independently authenticated historical roots (required for unregistered historical envelopes). */
  trustedHistoricalSnapshot?: PermissionSnapshot;
  verifier?: PermissionProofVerifier;
  nowSec?: number;
  maxSnapshotAgeSlots?: bigint;
  commitment?: string;
}): Promise<PermissionVerdict & { grant?: ProofPermissionGrant; chainSlot?: bigint; chainUnixTimestamp?: number }> {
  const { grant: envelopeGrant, presentation } = parsePermissionPresentation(
    typeof params.envelope === "string" ? params.envelope : JSON.stringify(params.envelope),
  );
  const ver = params.verifier ?? new PermissionProofVerifier();
  const grantHex = bytesToHex(envelopeGrant.grantId);
  const existingSerialized = ver.exportState().grants.find((g) => g.grantIdHex === grantHex);
  let authoritativeGrant: ProofPermissionGrant;

  if (existingSerialized) {
    authoritativeGrant = deserializeGrant(existingSerialized);
    if (!grantsEqualExceptRevocation(authoritativeGrant, envelopeGrant)) {
      return {
        ok: false,
        code: "terms_mismatch",
        reason: "Envelope grant terms do not match the registered permission grant",
        grant: authoritativeGrant,
      };
    }
  } else {
    if (envelopeGrant.snapshotKind === "historical") {
      if (!params.trustedHistoricalSnapshot) {
        return {
          ok: false,
          code: "historical_snapshot_untrusted",
          reason:
            "Refusing to trust historical roots embedded inside an untrusted envelope — supply independently authenticated trustedHistoricalSnapshot or pre-register the grant out of band.",
        };
      }
      if (
        !envelopeGrant.historicalSnapshot ||
        envelopeGrant.historicalSnapshot.slot !== params.trustedHistoricalSnapshot.slot ||
        !bytesEqual(envelopeGrant.historicalSnapshot.cmRoot, params.trustedHistoricalSnapshot.cmRoot) ||
        !bytesEqual(envelopeGrant.historicalSnapshot.nfRoot, params.trustedHistoricalSnapshot.nfRoot)
      ) {
        return {
          ok: false,
          code: "snapshot_mismatch",
          reason: "Envelope historical snapshot does not match caller-supplied trustedHistoricalSnapshot",
        };
      }
    }
    const expectedProgramId = params.expectedProgramId ?? DEFAULT_PROGRAM_ID;
    if (envelopeGrant.programId !== expectedProgramId) {
      return {
        ok: false,
        code: "program_mismatch",
        reason: `Envelope programId (${envelopeGrant.programId}) does not match expected Audren program (${expectedProgramId})`,
      };
    }
    const canonicalPool = params.expectedPoolPda ?? poolPda(expectedProgramId).address;
    if (envelopeGrant.poolPda !== canonicalPool) {
      return {
        ok: false,
        code: "pool_mismatch",
        reason: `Envelope poolPda (${envelopeGrant.poolPda}) does not match canonical pool (${canonicalPool})`,
      };
    }
    if (params.expectedCluster !== undefined && envelopeGrant.cluster !== params.expectedCluster) {
      return {
        ok: false,
        code: "cluster_mismatch",
        reason: `Envelope cluster (${envelopeGrant.cluster}) does not match expected cluster (${params.expectedCluster})`,
      };
    }
    if (params.expectedMint !== undefined && envelopeGrant.mint !== params.expectedMint) {
      return {
        ok: false,
        code: "mint_mismatch",
        reason: `Envelope asset mint (${envelopeGrant.mint}) does not match expected mint (${params.expectedMint})`,
      };
    }
    if (params.expectedMinAmount !== undefined && envelopeGrant.minAmount < params.expectedMinAmount) {
      return {
        ok: false,
        code: "min_amount_mismatch",
        reason: `Envelope minimum threshold (${envelopeGrant.minAmount}) is below required minimum (${params.expectedMinAmount})`,
      };
    }
    ver.registerGrant(envelopeGrant);
    authoritativeGrant = envelopeGrant;
  }

  const res = await ver.verifyPresentationAgainstRpc({
    rpc: params.rpc,
    presentation,
    prover: params.prover,
    expectedRecipient: params.expectedRecipient,
    expectedPurpose: params.expectedPurpose,
    expectedProgramId: params.expectedProgramId ?? DEFAULT_PROGRAM_ID,
    expectedCluster: params.expectedCluster,
    expectedPoolPda: params.expectedPoolPda,
    expectedMint: params.expectedMint,
    expectedMinAmount: params.expectedMinAmount,
    trustedHistoricalSnapshot: params.trustedHistoricalSnapshot,
    nowSec: params.nowSec,
    maxSnapshotAgeSlots: params.maxSnapshotAgeSlots,
    commitment: params.commitment,
  });
  if (!existingSerialized && !res.ok) {
    ver._rollbackUnregisteredGrant(envelopeGrant.grantId);
  }
  return { ...res, grant: authoritativeGrant };
}
