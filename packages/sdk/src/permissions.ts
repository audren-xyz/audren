/**
 * Audren Proof Permissions (`audren-permission/v2`): zero-knowledge balance proofs limited by recipient,
 * purpose, expiry, cadence, number of uses and snapshot. Issuing and verifying one sends no transaction.
 *
 * Matches `crates/audren-client/src/disclosure.rs::compute_permission_challenge` byte-for-byte.
 */

import { DEFAULT_PROGRAM_ID } from "./constants.js";
import {
  computeImtRootsDigest,
  fetchFinalizedPoolSnapshot,
  generateMode3ThresholdProof,
  permissionSnapshotsEqual,
  readImtShardSnapshots,
  verifyMode3ThresholdProof,
  type PermissionSnapshot,
  type SnapshotRpcReader,
  type ThresholdBalanceProof,
} from "./disclosure.js";
import {
  base58Decode,
  bytesEqual,
  bytesToHex,
  canonicalClusterName,
  deriveAssetId,
  imtShardOf,
  isByteArray,
  maspPoolPda,
  pubkeyBytes,
  sha256Slices,
  u32le,
  u64le,
  U64_MAX,
  utf8,
} from "./pda.js";
import { isClusterName } from "./internal.js";
import type { DigestKb } from "./poseidon2.js";
import type { AudrenWasmProver } from "./prover-entry.js";
import {
  assetMintProblem,
  type AudrenInputWitness,
  type ImtClient,
  type ParsedAssetVault,
} from "./trees.js";

export const DOM_PERMISSION_CHALLENGE = "AUDR-PERM-CHALLENGE-V2|";
/**
 * Slots per second used to turn a proof lifetime in seconds into the latest slot a proof may name as
 * its expiry: Solana's target rate, the same one the program's `SLOTS_PER_DAY = 432,000` assumes.
 */
export const PERMISSION_MAX_SLOTS_PER_SEC = 5n;

/**
 * Oldest live snapshot `verifyPresentation` accepts unless told otherwise. A proof shows that the notes were unspent at
 * its snapshot and says nothing about the time since. 3,000 slots are 10 minutes at `PERMISSION_MAX_SLOTS_PER_SEC` and 20
 * at 400 ms per slot, which leaves a phone enough time to prove.
 */
export const DEFAULT_MAX_SNAPSHOT_AGE_SLOTS = 3_000n;

/** Longest `purpose` of a grant, in UTF-8 bytes. */
export const MAX_PERMISSION_PURPOSE_BYTES = 1_024;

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
  readonly decimals: number;
  /** `AssetVault.attempt` of the token. */
  readonly attempt: number;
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
  /** Decimals of the mint. The proof is about exactly this token, so a wrong value makes every proof fail. */
  decimals: number;
  /** Defaults to 0 (`findAsset`). */
  attempt?: number;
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
  | "unissued_request"
  | "crypto_failed";

export interface PermissionVerdict {
  ok: boolean;
  code?: PermissionRejectCode;
  reason?: string;
  /** On success: exactly what was proven, taken from the verifier's own registered terms. */
  verified?: {
    cluster: string;
    programId: string;
    epoch: number;
    mint: string;
    decimals: number;
    minAmount: bigint;
    recipient: string;
    purpose: string;
    /** The proof holds as of this slot. A note may have been spent in any later one. */
    snapshotSlot: bigint;
    /**
     * The scope the wallet made the proof for (`answerRequest({ scopeId })`, `1` when it chose none). The request does
     * not name a scope, so if you use scopes, pass `expectedScopeId` or check this.
     */
    scopeId: number;
  };
  /**
   * On success: the names of everything this acceptance used up (empty when the grant limits nothing). One verifier
   * object remembers them itself. If you run several, or restart, insert all of them in one transaction into a shared
   * table with a unique key BEFORE you grant anything, and treat an existing key as "already used". On start, and when
   * an insert fails, pass the stored keys of the grant to `PermissionProofVerifier.registerUsed`.
   */
  useKeys?: string[];
}

/**
 * The terms a relying party requires before it will accept a grant. A grant object arrives from the
 * wallet side, so every field that decides what a proof means is compared with these before the
 * grant is registered.
 */
export interface GrantExpectations {
  /** Mint the holdings must be in (`SYSTEM_PROGRAM_ID` for native SOL). */
  mint: string;
  decimals: number;
  /** Defaults to 0 (`findAsset`). */
  attempt?: number;
  /** Smallest balance threshold the relying party accepts. */
  minAmount: bigint;
  /** Recipient identity the proofs must be addressed to (this relying party). */
  recipient: string;
  purpose?: string;
  /** Defaults to `"mainnet-beta"`. */
  cluster?: string;
  /** Defaults to `DEFAULT_PROGRAM_ID`. */
  programId?: string;
  /** Defaults to `0`. */
  epoch?: number;
  /**
   * Defaults to `"live"`: every proof must hold against the chain as it is when verified. Accept
   * `"historical"` only together with `historicalSnapshot`: a proof against an old snapshot says the
   * funds existed then, not that they are still unspent.
   */
  snapshotKind?: SnapshotKind;
  /** The exact snapshot a historical grant must be pinned to (read from chain by the relying party). */
  historicalSnapshot?: PermissionSnapshot;
  /** Defaults to `true`: each request is accepted once. Pass `false` to accept a grant that allows re-presenting a proof. */
  singleUse?: boolean;
  /** Longest proof lifetime accepted, in seconds. Defaults to `DEFAULT_MAX_PROOF_TTL_SEC` (one hour). */
  maxProofTtlSec?: number;
}

/** Most unexpired requests a verifier keeps for one grant. Counted per grant, so a customer who asks for many cannot block another. */
export const MAX_OPEN_REQUESTS_PER_GRANT = 256;

/** Longest `proofTtlSec` a relying party accepts unless it says otherwise. */
export const DEFAULT_MAX_PROOF_TTL_SEC = 3600;

export class PermissionGrantRejectedError extends Error {
  readonly code: PermissionRejectCode;

  constructor(code: PermissionRejectCode, message: string) {
    super(message);
    this.name = "PermissionGrantRejectedError";
    this.code = code;
  }
}

function secondsLe(sec: number): Uint8Array {
  return u64le(BigInt(Math.trunc(sec)));
}

function lenPrefixedUtf8(s: string): Uint8Array[] {
  const raw = utf8(s);
  return [u32le(raw.length), raw];
}

function assertPurpose(purpose: unknown): asserts purpose is string {
  if (typeof purpose === "string" && purpose.length <= MAX_PERMISSION_PURPOSE_BYTES && utf8(purpose).length <= MAX_PERMISSION_PURPOSE_BYTES) return;
  throw new RangeError(`purpose must be text of at most ${MAX_PERMISSION_PURPOSE_BYTES} bytes`);
}

function rand32(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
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
    ...lenPrefixedUtf8(canonicalClusterName(grant.cluster)),
    base58Decode(grant.programId),
    base58Decode(grant.poolPda),
    grant.grantId,
    ...lenPrefixedUtf8(grant.recipient),
    ...lenPrefixedUtf8(grant.purpose),
    pubkeyBytes(grant.mint),
    new Uint8Array([grant.decimals, grant.attempt]),
    u64le(grant.minAmount),
    secondsLe(grant.validFromSec),
    secondsLe(grant.validUntilSec ?? 0),
    secondsLe(grant.cadenceSec),
    u32le(grant.maxUses ?? 0),
    new Uint8Array([grant.snapshotKind === "historical" ? 1 : 0]),
    req.requestNonce,
    u64le(req.periodIndex),
    secondsLe(req.issuedAtSec),
    secondsLe(req.notBeforeSec),
    secondsLe(req.expiresAtSec),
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
        return {
          ok: false,
          code: "snapshot_too_old",
          reason:
            `The proof is ${params.latestSlot - currentSnapshot.slot} slots old and at most ${maxSnapshotAgeSlots} are accepted, ` +
            "because the funds may have been spent since. Issue a new request with a fresh snapshot.",
        };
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
    assertPurpose(input.purpose);
    deriveAssetId(input.mint, input.decimals, input.attempt); // Throws when the token is not a possible one.
    const snapshotKind: SnapshotKind = input.snapshotKind ?? "live";
    if (snapshotKind === "historical" && !input.historicalSnapshot) {
      throw new RangeError("historicalSnapshot is required when snapshotKind === 'historical'");
    }
    const programId = input.programId ?? DEFAULT_PROGRAM_ID;
    const epoch = input.epoch ?? 0;
    const grant: ProofPermissionGrant = {
      grantId: input.grantId ? input.grantId.slice() : rand32(),
      cluster: canonicalClusterName(input.cluster ?? "mainnet-beta"),
      programId,
      poolPda: input.poolPda ?? maspPoolPda(programId, epoch).address,
      epoch,
      recipient: input.recipient,
      purpose: input.purpose,
      mint: input.mint,
      decimals: input.decimals,
      attempt: input.attempt ?? 0,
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

/** Copies what the presenter sent and returns `null` when a byte field is not a real `Uint8Array` of 32 bytes. */
function readPresentation(presented: PermissionedHoldingsProof): PermissionedHoldingsProof | null {
  const { grantId, request, proof } = presented ?? {};
  if (!request || typeof request !== "object" || !proof || typeof proof !== "object") return null;
  const { requestNonce, snapshot } = request;
  if (!isByteArray(grantId, 32) || !isByteArray(request.grantId, 32) || !isByteArray(requestNonce, 32)) return null;
  if (typeof request.periodIndex !== "bigint" || !snapshot || typeof snapshot.slot !== "bigint") return null;
  const imtShards = readImtShardSnapshots(snapshot.imtShards);
  if (!isByteArray(snapshot.forestHash, 32) || !imtShards) return null;
  return {
    grantId: new Uint8Array(grantId),
    request: {
      ...request,
      grantId: new Uint8Array(request.grantId),
      requestNonce: new Uint8Array(requestNonce),
      snapshot: {
        ...snapshot,
        forestHash: new Uint8Array(snapshot.forestHash),
        imtShards,
      },
    },
    proof,
  };
}

const MALFORMED_PRESENTATION: PermissionVerdict = {
  ok: false,
  code: "terms_mismatch",
  reason: "Malformed presentation: a field is missing or has the wrong type or length",
};

const USE_KEY = /^(?:nonce:[0-9a-f]{64}|period:[0-9a-f]{64}:\d{1,20}|use:([0-9a-f]{64}):([1-9]\d{0,14}))$/;

export class PermissionProofVerifier {
  private readonly grants = new Map<string, ProofPermissionGrant>();
  /** Every use key accepted here or passed to `registerUsed`. */
  private readonly used = new Set<string>();
  /** Grant id hex -> the highest use number known for it. */
  private readonly useCounts = new Map<string, number>();
  /** The `nowSec` last passed to `issueRequest` or `verifyPresentation`; tells `registerGrant` which grants have ended. */
  private lastNowSec = -Infinity;
  /** The whole second of `lastNowSec` at which `registerGrant` last looked for ended grants. */
  private sweptAtSec = -Infinity;
  /** Grant id hex -> requestNonce hex -> challenge hex of every request this verifier issued or adopted. */
  private readonly issuedRequests = new Map<string, Map<string, { challengeHex: string; expiresAtSec: number }>>();

  /**
   * Accepts a grant only if it matches what this relying party requires. Throws
   * `PermissionGrantRejectedError` (nothing is registered) when the grant names another program,
   * cluster, pool, mint or recipient, or a threshold below `expected.minAmount`.
   *
   * Also forgets the registered grants that had ended by the last `nowSec` given to `issueRequest` or
   * `verifyPresentation`; proofs for them are then refused as `unknown_grant`. A grant without an end stays until
   * `removeGrant`.
   */
  registerGrant(received: ProofPermissionGrant, expected: GrantExpectations): void {
    const reject = (code: PermissionRejectCode, message: string): never => {
      throw new PermissionGrantRejectedError(code, message);
    };
    if (!expected) reject("terms_mismatch", "Grant expectations are required");
    if (!received || typeof received !== "object" || !(received.grantId instanceof Uint8Array)) {
      reject("terms_mismatch", "Grant is malformed");
    }
    this.forgetEndedGrants();
    // Every field is read once into a private copy; that copy is what gets checked and stored, and nothing else is kept.
    const past = received.historicalSnapshot;
    const pastShards = past ? readImtShardSnapshots(past.imtShards) : [];
    if (!pastShards) return reject("terms_mismatch", "Grant carries a malformed historical snapshot");
    const grant: ProofPermissionGrant = {
      grantId: received.grantId.slice(),
      cluster: isClusterName(received.cluster) ? canonicalClusterName(received.cluster) : "",
      programId: received.programId,
      poolPda: received.poolPda,
      epoch: received.epoch,
      recipient: received.recipient,
      purpose: received.purpose,
      mint: received.mint,
      decimals: received.decimals,
      attempt: received.attempt,
      minAmount: received.minAmount,
      validFromSec: received.validFromSec,
      validUntilSec: received.validUntilSec ?? null,
      cadenceSec: received.cadenceSec,
      maxUses: received.maxUses ?? null,
      proofTtlSec: received.proofTtlSec,
      snapshotKind: received.snapshotKind,
      historicalSnapshot: past
        ? {
            slot: past.slot,
            epoch: past.epoch,
            forestSeq: past.forestSeq,
            forestHash: Uint8Array.from(past.forestHash),
            imtShards: pastShards,
          }
        : undefined,
      singleUse: received.singleUse,
      revokedAtSec: received.revokedAtSec ?? null,
    };
    if (this.grants.has(bytesToHex(grant.grantId))) reject("terms_mismatch", "A grant with this id is already registered");
    try {
      assertPurpose(grant.purpose);
    } catch (err) {
      reject("purpose_mismatch", `Grant ${(err as Error).message}`);
    }
    const isTime = (value: unknown): boolean => typeof value === "number" && Number.isFinite(value);
    if (!isTime(grant.validFromSec) || !isTime(grant.cadenceSec) || (grant.validUntilSec !== null && !isTime(grant.validUntilSec))) {
      reject("terms_mismatch", "Grant times must be numbers of seconds");
    }
    if (grant.maxUses !== null && !isTime(grant.maxUses)) reject("terms_mismatch", "Grant maxUses must be a number or null");
    const programId = expected.programId ?? DEFAULT_PROGRAM_ID;
    const cluster = canonicalClusterName(expected.cluster ?? "mainnet-beta");
    const epoch = expected.epoch ?? 0;
    if (grant.grantId.length !== 32) reject("terms_mismatch", "grantId must be 32 bytes");
    if (grant.programId !== programId) reject("program_mismatch", "Grant is for a different program");
    if (grant.cluster !== cluster) reject("cluster_mismatch", "Grant is for a different cluster");
    if (grant.epoch !== epoch || grant.poolPda !== maspPoolPda(programId, epoch).address) {
      reject("pool_mismatch", "Grant does not name this program's pool");
    }
    if (grant.mint !== expected.mint || grant.decimals !== expected.decimals || grant.attempt !== (expected.attempt ?? 0)) {
      reject("mint_mismatch", "Grant is for a different token");
    }
    if (typeof expected.minAmount !== "bigint" || expected.minAmount <= 0n || expected.minAmount > U64_MAX) {
      reject("min_amount_mismatch", "expected.minAmount must be a bigint between 1 and 2^64-1");
    }
    if (typeof grant.minAmount !== "bigint" || grant.minAmount > U64_MAX || grant.minAmount < expected.minAmount) {
      reject("min_amount_mismatch", "Grant threshold is below the required minimum");
    }
    const snapshotKind = expected.snapshotKind ?? "live";
    if (grant.snapshotKind !== snapshotKind) {
      reject(
        "historical_snapshot_untrusted",
        snapshotKind === "live"
          ? "Grant is pinned to a past snapshot; this verifier requires proofs against the live chain"
          : "Grant is not pinned to the expected historical snapshot",
      );
    }
    if (snapshotKind === "historical") {
      if (!expected.historicalSnapshot) reject("historical_snapshot_untrusted", "expected.historicalSnapshot is required to accept a historical grant");
      if (!grant.historicalSnapshot || !permissionSnapshotsEqual(grant.historicalSnapshot, expected.historicalSnapshot as PermissionSnapshot)) {
        reject("historical_snapshot_untrusted", "Grant is pinned to a different snapshot than the one expected");
      }
    } else if (grant.historicalSnapshot !== undefined) {
      reject("historical_snapshot_untrusted", "A live grant must not carry a historical snapshot");
    }
    if (grant.singleUse !== (expected.singleUse ?? true)) {
      reject("terms_mismatch", "Grant single-use setting differs from what this verifier requires");
    }
    const maxTtl = expected.maxProofTtlSec ?? DEFAULT_MAX_PROOF_TTL_SEC;
    if (typeof maxTtl !== "number" || Number.isNaN(maxTtl) || maxTtl <= 0) reject("terms_mismatch", "expected.maxProofTtlSec must be a positive number");
    if (!Number.isSafeInteger(grant.proofTtlSec) || grant.proofTtlSec <= 0 || grant.proofTtlSec > maxTtl) {
      reject("terms_mismatch", `Grant proof lifetime must be between 1 and ${maxTtl} seconds`);
    }
    if (grant.recipient !== expected.recipient) reject("recipient_mismatch", "Grant is addressed to a different recipient");
    if (expected.purpose !== undefined && grant.purpose !== expected.purpose) {
      reject("purpose_mismatch", "Grant is for a different purpose");
    }
    this.grants.set(bytesToHex(grant.grantId), grant);
  }

  /** Drops grants and their open requests. What they used up stays recorded, so registering one again resets no limit. */
  private forgetGrant(key: string): boolean {
    this.issuedRequests.delete(key);
    return this.grants.delete(key);
  }

  /** Looks through all grants at most once per second, so that many registrations stay cheap. */
  private forgetEndedGrants(): void {
    const second = Math.floor(this.lastNowSec);
    if (second === this.sweptAtSec) return;
    this.sweptAtSec = second;
    for (const [key, held] of this.grants) {
      if (held.validUntilSec !== null && this.lastNowSec >= held.validUntilSec) this.forgetGrant(key);
    }
  }

  /**
   * Removes a grant this verifier no longer needs, for example one without an end. Its proofs are then refused as
   * `unknown_grant`. The uses it had stay recorded: registering the same grant again does not reset a limit. Returns
   * `false` when the grant is not registered.
   */
  removeGrant(grantId: Uint8Array): boolean {
    return this.forgetGrant(bytesToHex(grantId));
  }

  /**
   * Marks uses as spent that another verifier, or this one before a restart, accepted: the `useKeys` of its verdicts.
   * May be called before or after `registerGrant`, and more than once with the same keys.
   */
  registerUsed(useKeys: Iterable<string>): void {
    const keys = Array.from(useKeys);
    const matches = keys.map((key) => USE_KEY.exec(key));
    const unknown = matches.indexOf(null);
    if (unknown >= 0) {
      throw new RangeError(`Not a permission use key (item ${unknown}); nothing was registered. Pass the useKeys of a verdict unchanged.`);
    }
    for (const [i, key] of keys.entries()) {
      this.used.add(key);
      const [, grantKey, useNumber] = matches[i]!;
      if (grantKey) this.useCounts.set(grantKey, Math.max(this.useCounts.get(grantKey) ?? 0, Number(useNumber)));
    }
  }

  /**
   * Makes this verifier accept a request another instance issued (e.g. loaded from a shared store).
   * Only requests registered here or returned by `issueRequest` are ever accepted in a presentation.
   *
   * Each verifier object remembers only the uses it accepted itself. When two of them know the same request, both would
   * accept its proof once: record `PermissionVerdict.useKeys` in a shared store as described there.
   */
  registerIssuedRequest(request: ProofPermissionRequest): void {
    const g = this.grants.get(bytesToHex(request.grantId));
    if (!g) throw new Error("Unregistered permission grant");
    // Requests whose window has closed can never be accepted again; dropping them keeps the table bounded.
    const issuedAt = Number.isFinite(request.issuedAtSec) ? request.issuedAtSec : 0;
    const grantKey = bytesToHex(request.grantId);
    const open = this.issuedRequests.get(grantKey) ?? new Map<string, { challengeHex: string; expiresAtSec: number }>();
    for (const [nonce, entry] of open) {
      if (entry.expiresAtSec <= issuedAt) open.delete(nonce);
    }
    if (open.size >= MAX_OPEN_REQUESTS_PER_GRANT) {
      throw new Error(`This grant already has ${MAX_OPEN_REQUESTS_PER_GRANT} open requests; wait for one of them to expire`);
    }
    this.issuedRequests.set(grantKey, open);
    open.set(bytesToHex(request.requestNonce), {
      challengeHex: bytesToHex(computePermissionChallenge(g, request)),
      expiresAtSec: request.expiresAtSec,
    });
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
    if (Number.isFinite(params.nowSec)) this.lastNowSec = params.nowSec;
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
    const request: ProofPermissionRequest = {
      grantId: g.grantId.slice(),
      requestNonce: params.requestNonce ? params.requestNonce.slice() : rand32(),
      periodIndex: periodIndex < 0n ? 0n : periodIndex,
      issuedAtSec: params.nowSec,
      notBeforeSec,
      expiresAtSec,
      snapshot: snap,
    };
    this.registerIssuedRequest(request);
    return request;
  }

  /**
   * Checks a presentation against a snapshot and a slot this verifier read itself (`fetchFinalizedPoolSnapshot`).
   *
   * `ok` means that the funds were there and unspent at `verified.snapshotSlot`, not that they still are. A live snapshot
   * more than `maxSnapshotAgeSlots` older than `latestSlot` is refused (`snapshot_too_old`).
   */
  verifyPresentation(params: {
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    forestRoots: readonly DigestKb[];
    forestBasePos: Uint32Array;
    expectedRecipient: string;
    expectedPurpose?: string;
    nowSec: number;
    trustedSnapshot: PermissionSnapshot;
    /** Current Solana slot, read by the verifier itself. Proof expiry is judged against it. */
    latestSlot: bigint;
    /** The on-chain `AssetVault` of the grant's token (`readAssetVaults`): an asset id alone does not identify a token. */
    assetVaults: readonly ParsedAssetVault[];
    /** Defaults to `DEFAULT_MAX_SNAPSHOT_AGE_SLOTS`. */
    maxSnapshotAgeSlots?: bigint;
    /** The scope the proof must have been made for. Without it any scope is accepted; `verified.scopeId` says which. */
    expectedScopeId?: number;
  }): PermissionVerdict {
    const { prover, forestRoots, forestBasePos, expectedRecipient, expectedPurpose, nowSec, trustedSnapshot } = params;
    const presentation = readPresentation(params.presentation);
    if (!presentation) return MALFORMED_PRESENTATION;
    const key = bytesToHex(presentation.grantId);
    const grant = this.grants.get(key);
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };
    if (typeof params.latestSlot !== "bigint" || params.latestSlot < 0n) {
      return { ok: false, code: "terms_mismatch", reason: "latestSlot (the current Solana slot, read by the verifier) is required" };
    }
    if (typeof nowSec !== "number" || !Number.isFinite(nowSec) || nowSec < 0) {
      return { ok: false, code: "terms_mismatch", reason: "nowSec (the current time in seconds, from the verifier's clock) is required" };
    }
    this.lastNowSec = nowSec;
    const maxSnapshotAgeSlots = params.maxSnapshotAgeSlots ?? DEFAULT_MAX_SNAPSHOT_AGE_SLOTS;
    if (typeof maxSnapshotAgeSlots !== "bigint") {
      return { ok: false, code: "terms_mismatch", reason: "maxSnapshotAgeSlots must be a bigint" };
    }

    const common = validatePolicyCommon({
      grant,
      req: presentation.request,
      expectedRecipient,
      expectedPurpose,
      nowSec,
      currentSnapshot: trustedSnapshot,
      latestSlot: params.latestSlot,
      maxSnapshotAgeSlots,
    });
    if (!common.ok) return common;

    const mintProblem = assetMintProblem(params.assetVaults, grant.epoch, grant);
    if (mintProblem) return { ok: false, code: "mint_mismatch", reason: mintProblem };

    const nonceKey = bytesToHex(presentation.request.requestNonce);
    const nonceUse = `nonce:${nonceKey}`;
    if (grant.singleUse && this.used.has(nonceUse)) {
      return { ok: false, code: "already_used", reason: "One-time proof has already been redeemed" };
    }
    const useCount = this.useCounts.get(key) ?? 0;
    if (grant.maxUses !== null && useCount >= grant.maxUses) {
      return { ok: false, code: "limit_reached", reason: `Permission limit of ${grant.maxUses} verifications reached` };
    }
    const periodUse = `period:${key}:${presentation.request.periodIndex}`;
    if (grant.cadenceSec > 0 && this.used.has(periodUse)) {
      return { ok: false, code: "period_already_used", reason: "Proof already accepted in this cadence window" };
    }

    const expectedChallenge = computePermissionChallenge(grant, presentation.request);
    // The request must be one THIS verifier issued: its nonce, times and snapshot are then the verifier's, not the prover's.
    if (this.issuedRequests.get(key)?.get(nonceKey)?.challengeHex !== bytesToHex(expectedChallenge)) {
      return { ok: false, code: "unissued_request", reason: "Proof answers a request this verifier did not issue" };
    }
    if (!isByteArray(presentation.proof.challenge, 32) || !bytesEqual(presentation.proof.challenge, expectedChallenge)) {
      return { ok: false, code: "challenge_mismatch", reason: "Proof challenge mismatch" };
    }
    if (presentation.proof.threshold !== grant.minAmount || presentation.proof.epoch !== grant.epoch) {
      return { ok: false, code: "terms_mismatch", reason: "Proof asset, threshold, or program mismatch" };
    }
    if (params.expectedScopeId !== undefined && presentation.proof.scopeId !== params.expectedScopeId) {
      return { ok: false, code: "terms_mismatch", reason: "Proof was made for another scope than the expected one" };
    }
    // A proof may not stay valid far beyond the request it answers: its slot expiry is held to the
    // grant's proof lifetime at Solana's target slot rate.
    const chainSlot = params.latestSlot;
    if (presentation.proof.expiresAtSlot > chainSlot + BigInt(grant.proofTtlSec) * PERMISSION_MAX_SLOTS_PER_SEC) {
      return { ok: false, code: "terms_mismatch", reason: "Proof slot expiry exceeds the permitted proof lifetime" };
    }

    const cryptoRes = verifyMode3ThresholdProof({
      prover,
      proof: presentation.proof,
      forestRoots,
      forestBasePos,
      snapshot: trustedSnapshot,
      currentSlot: chainSlot,
      assetVaults: params.assetVaults,
      expected: {
        programId: grant.programId,
        asset: grant,
        minThreshold: grant.minAmount,
        verifierId: sha256Slices(utf8("verifier|"), utf8(expectedRecipient)),
        challenge: expectedChallenge,
        scopeId: params.expectedScopeId,
      },
    });
    if (!cryptoRes.ok || cryptoRes.scopeId === undefined) {
      return { ok: false, code: "crypto_failed", reason: cryptoRes.reason ?? "Cryptographic verification failed" };
    }

    const useKeys = [
      ...(grant.singleUse ? [nonceUse] : []),
      ...(grant.cadenceSec > 0 ? [periodUse] : []),
      ...(grant.maxUses !== null ? [`use:${key}:${useCount + 1}`] : []),
    ];
    this.registerUsed(useKeys);
    return {
      ok: true,
      useKeys,
      verified: {
        cluster: grant.cluster,
        programId: grant.programId,
        epoch: grant.epoch,
        mint: grant.mint,
        decimals: grant.decimals,
        minAmount: grant.minAmount,
        recipient: grant.recipient,
        purpose: grant.purpose,
        snapshotSlot: trustedSnapshot.slot,
        scopeId: cryptoRes.scopeId,
      },
    };
  }

  /**
   * Reads the pool, its nullifier shards and the Solana clock over RPC, all as of one moment, and verifies a presentation
   * against them. A live proof is accepted while the pool still equals the request's snapshot, so on success the funds are
   * unspent as of `chainSlot`.
   *
   * RPC serves the pool as it is now. A grant with a `historicalSnapshot` therefore verifies here only
   * while the pool still equals that snapshot; for an older one, call `verifyPresentation` with the
   * forest roots of the snapshot, taken from an archive the verifier trusts.
   */
  async verifyPresentationAgainstRpc(params: {
    rpc: SnapshotRpcReader;
    presentation: PermissionedHoldingsProof;
    prover: AudrenWasmProver;
    expectedRecipient: string;
    expectedPurpose?: string;
    /** See `verifyPresentation`. */
    expectedScopeId?: number;
    nowSec?: number;
    commitment?: string;
  }): Promise<PermissionVerdict & { chainSlot?: bigint; chainUnixTimestamp?: number }> {
    const presentation = readPresentation(params.presentation);
    if (!presentation) return MALFORMED_PRESENTATION;
    const grant = this.grants.get(bytesToHex(presentation.grantId));
    if (!grant) return { ok: false, code: "unknown_grant", reason: "Unknown permission grant" };
    // The shards the request was issued with, and those of the proof .
    const shardIds = [...new Set([
      ...presentation.request.snapshot.imtShards.map((shard) => shard.shardId),
      ...[presentation.proof.nf1, presentation.proof.nf2].flatMap((nf) => (isByteArray(nf, 32) ? [imtShardOf(nf)] : [])),
    ])];
    const snap = await fetchFinalizedPoolSnapshot(params.rpc, {
      cluster: grant.cluster,
      programId: grant.programId,
      epoch: grant.epoch,
      shardIds,
      assets: [grant],
      commitment: params.commitment ?? "finalized",
      requireOnChainClock: true,
    });
    const effectiveNowSec = params.nowSec ?? snap.unixTimestamp;
    if (effectiveNowSec === undefined || snap.slot === undefined) {
      return { ok: false, code: "terms_mismatch", reason: "Unable to read authoritative on-chain Solana Clock" };
    }
    const trustedSnapshot: PermissionSnapshot =
      grant.snapshotKind === "historical" && grant.historicalSnapshot
        ? grant.historicalSnapshot
        : {
            slot: presentation.request.snapshot.slot,
            epoch: snap.epoch,
            forestSeq: snap.forestSeq,
            forestHash: snap.forestHash,
            imtShards: snap.imtShards,
          };
    const verdict = this.verifyPresentation({
      presentation,
      prover: params.prover,
      forestRoots: snap.forestRoots,
      forestBasePos: snap.forestBasePos,
      expectedRecipient: params.expectedRecipient,
      expectedPurpose: params.expectedPurpose,
      nowSec: effectiveNowSec,
      trustedSnapshot,
      latestSlot: snap.slot,
      assetVaults: snap.assetVaults,
      expectedScopeId: params.expectedScopeId,
      // The pool and shards read just now are compared with the request's, so its slot does not matter.
      maxSnapshotAgeSlots: snap.slot,
    });
    return {
      ...verdict,
      ...(snap.slot !== undefined ? { chainSlot: snap.slot } : {}),
      ...(snap.unixTimestamp !== undefined ? { chainUnixTimestamp: snap.unixTimestamp } : {}),
    };
  }
}
