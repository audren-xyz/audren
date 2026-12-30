import {
  AudrenWallet, DEFAULT_MAX_SNAPSHOT_AGE_SLOTS, ImtClient, ImtShardClient, MAX_PERMISSION_PURPOSE_BYTES, NATIVE_SOL_ASSET,
  PERMISSION_MAX_SLOTS_PER_SEC, PermissionProofVerifier, RedundantForestClient, USDC_MINT, USDC_MINT_DEVNET, WSOL_MINT,
  WalletPermissionController, computeForestSnapshotHash, deriveAssetId, digestFromSeed, digestToBytes, formatTokenAmount,
  hashNoteU64, hashNullifier, imtShardOf, lookupWellKnownToken, sha256Slices,
  type AudrenInputWitness, type DigestKb, type ParsedAssetVault, type PermissionSnapshot,
  type PermissionedHoldingsProof, type ProofPermissionGrant,
} from "@audren-xyz/sdk";
import type { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import type { ClusterId } from "@/components/demo/demo-types";
import { BALANCE_EXAMPLES, type BalanceExample } from "./balance-example";
import { AUDREN } from "./protocol";
import { assetIdOf, assetRef, sampleAssetVaults, type DiscoveredAsset } from "./asset-discovery";

export type DurationPreset = "once" | "24h" | "7d" | "30d" | "scheduled" | "until_revoked";
export type CadencePreset = "once" | "daily" | "max3";
export type ProofTtlPreset = "60s" | "5m" | "1h";

interface EnforcementCheck {
  label: string;
  passed: boolean;
  detail: string;
}

interface ActivePermissionDemo {
  grant: ProofPermissionGrant;
  presentation: PermissionedHoldingsProof;
  verifiedOk: boolean;
  sourceLabel: "live_vault" | "synthetic_fixture";
  sourceDetail: string;
  assetSymbol: string;
  decimals: number;
  proveMs: number;
  proofBytesLen: number;
  checks: EnforcementCheck[];
  revoked: boolean;
  revokeCheckDetail?: string;
  controller: WalletPermissionController;
  verifier: PermissionProofVerifier;
  snapshot: PermissionSnapshot;
  evalNowSec: number;
  forestRoots: DigestKb[];
  forestBasePos: Uint32Array;
  imt: ImtClient;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  slot: bigint;
}

export const SAMPLE_PRESETS: Record<
  string,
  { recipient: string; purpose: string; threshold: string; preferAsset: "sol" | "usdc"; duration?: DurationPreset; cadence?: CadencePreset }
> = {
  "vip-sol": {
    recipient: BALANCE_EXAMPLES["vip-sol"].audience,
    purpose: "20 SOL minimum membership check",
    threshold: BALANCE_EXAMPLES["vip-sol"].threshold,
    preferAsset: "sol",
    duration: "once",
    cadence: "once",
  },
  "otc-usdc": {
    recipient: BALANCE_EXAMPLES["otc-usdc"].audience,
    purpose: "Trading eligibility (10,000 USDC minimum)",
    threshold: BALANCE_EXAMPLES["otc-usdc"].threshold,
    preferAsset: "usdc",
    duration: "30d",
    cadence: "daily",
  },
  "asset-only": {
    recipient: "Solana App",
    purpose: "Prove a positive SOL balance",
    threshold: "0.000000001",
    preferAsset: "sol",
    duration: "once",
    cadence: "once",
  },
  "portfolio-sol-usdc": {
    recipient: "Prime Venue",
    purpose: "Dual-asset reserve eligibility",
    threshold: "20",
    preferAsset: "sol",
    duration: "7d",
    cadence: "max3",
  },
  receipt: {
    recipient: "Accountant",
    purpose: "Single payment verification",
    threshold: "420",
    preferAsset: "usdc",
    duration: "once",
    cadence: "once",
  },
};

/** Round down to one significant digit near half the provable amount.
 * A single atomic unit has no smaller positive minimum. */
export function suggestedProofMinimum(available: bigint): bigint {
  if (available <= 0n) return 0n;
  if (available === 1n) return 1n;
  const half = available / 2n;
  const unit = 10n ** BigInt(half.toString().length - 1);
  return (half / unit) * unit;
}

export function formatThresholdDisplay(amount: bigint, decimals: number, symbol: string): string {
  if (symbol === "SOL" && amount > 0n && amount < 10_000n) {
    return `${amount.toString()} lamport${amount === 1n ? "" : "s"}`;
  }
  return `${formatTokenAmount(amount, decimals, decimals)} ${symbol}`;
}

export const U64_MAX = (1n << 64n) - 1n;

/** Pick a representable sample amount even for tokens with 18 decimal places. */
export function sampleMinimumInput(decimals: number): string {
  return 100n * 10n ** BigInt(decimals) <= U64_MAX ? "100" : "1";
}

/** Refusals of a proof that need more than the SDK's own words. */
const PLAIN_REFUSALS: Record<string, string> = {
  snapshot_too_old:
    "This proof is about an older state of the pool, and the funds may have been spent since. The verifier asks for a new proof.",
};

function refusalText(verdict: { code?: string; reason?: string }): string {
  return PLAIN_REFUSALS[verdict.code ?? ""] ?? `Rejected (${verdict.code}): ${verdict.reason ?? ""}`;
}

/**
 * The part of a purpose that fits into a permission. `suffix` is what the app adds to it. The cut falls between two
 * characters, never inside one.
 */
export function fitPurpose(text: string, suffix = ""): string {
  const size = (s: string) => new TextEncoder().encode(s).length;
  let room = MAX_PERMISSION_PURPOSE_BYTES - size(suffix);
  if (size(text) <= room) return text;
  let kept = "";
  for (const char of text) {
    room -= size(char);
    if (room < 0) break;
    kept += char;
  }
  return kept;
}

type ProofAsset = Pick<DiscoveredAsset, "mint" | "symbol" | "decimals" | "attempt" | "isNativeSol">;

/** Everything spent into one shard, in order. The first `folded` are in its tree, the rest still wait to be folded. */
type SpentShard = { shardId: number; claims: Uint8Array[]; folded: number };

/** The shards these notes would be spent into: all a proof about them needs to know of what was spent. */
export function spentShards(imt: ImtClient, inputs: readonly AudrenInputWitness[]): SpentShard[] {
  return [...new Set(inputs.map((input) => imtShardOf(nullifierOf(input))))].map((shardId) => {
    const { leaves, pending } = imt.shards[shardId];
    return { shardId, claims: [...leaves.slice(1).map((leaf) => leaf.val), ...pending], folded: leaves.length - 1 };
  });
}

function imtOf(shards: readonly SpentShard[]): ImtClient {
  const imt = new ImtClient();
  for (const { shardId, claims, folded } of shards) imt.shards[shardId] = ImtShardClient.fromNullifiers(claims, folded);
  return imt;
}

function nullifierOf(input: AudrenInputWitness): Uint8Array {
  return digestToBytes(hashNullifier(input.nk, input.rho, input.basePos + input.localPath));
}

export type PermissionSource = Pick<ActivePermissionDemo,
  "sourceLabel" | "sourceDetail" | "forestRoots" | "forestBasePos" | "imt" | "in1" | "in2" | "slot"
> & {
  forestSeq: number;
  /** The pool's vaults as read from Solana, or the sample's own. They say which mint is behind the notes' asset id. */
  assetVaults: readonly ParsedAssetVault[];
};

export function sampleSource(targetAsset: ProofAsset, minAmount: bigint): PermissionSource {
  // Explicit offline synthetic fixture (never confused with real wallet funds!)
  const syntheticWallet = AudrenWallet.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
  const aid = assetIdOf(targetAsset);
  const bonus = minAmount / 2n > 0n ? minAmount / 2n : 1n;
  const syntheticAmt = minAmount + bonus <= U64_MAX ? minAmount + bonus : U64_MAX;
  const rho = digestFromSeed("AUDR-PERM-DEMO-RHO|", crypto.getRandomValues(new Uint8Array(32)));
  const cm = hashNoteU64(syntheticWallet.ownerPk, rho, syntheticAmt, aid);
  const f = new RedundantForestClient();
  const pos = f.append(cm);
  return {
    forestRoots: f.forestRoots(),
    forestBasePos: f.forestBasePos(),
    forestSeq: f.nextSeq,
    imt: new ImtClient(),
    in1: f.witnessFor(syntheticWallet.spendSk, syntheticWallet.nk, rho, syntheticAmt, aid, pos),
    slot: 1n,
    assetVaults: sampleAssetVaults([assetRef(targetAsset)]),
    sourceLabel: "synthetic_fixture",
    sourceDetail: `This example uses ${formatThresholdDisplay(syntheticAmt, targetAsset.decimals, targetAsset.symbol)} in sample funds. It does not check your live balance.`,
  };
}

type PermissionOptions = {
  prover: AudrenWasmProver;
  targetAsset: ProofAsset;
  cluster: ClusterId;
  minAmount: bigint;
  rec: string;
  purp: string;
  nowSec: number;
  durationPreset: DurationPreset;
  effectiveCadencePreset: CadencePreset;
  ttlPreset: ProofTtlPreset;
  snapshotKind: "live" | "historical";
};

// The caller chooses the source explicitly. No RPC, browser state or vault access here.
function checkPermission(options: PermissionOptions, source: PermissionSource): ActivePermissionDemo {
  const { prover, cluster, targetAsset, minAmount, rec, purp, nowSec,
    durationPreset, effectiveCadencePreset, ttlPreset, snapshotKind } = options;
  const { forestRoots, forestBasePos, forestSeq, imt, in1, in2, slot, assetVaults, sourceLabel, sourceDetail } = source;
  const validFromSec = durationPreset === "scheduled" ? nowSec + 86_400 : nowSec - 10;
  const validUntilSec =
    durationPreset === "once"
      ? nowSec + 3600
      : durationPreset === "24h"
        ? nowSec + 86_400
        : durationPreset === "7d"
          ? nowSec + 7 * 86_400
          : durationPreset === "30d"
            ? nowSec + 30 * 86_400
            : durationPreset === "scheduled"
              ? nowSec + 8 * 86_400
              : null;
  const cadenceSec = effectiveCadencePreset === "daily" ? 86_400 : 0;
  const maxUses = durationPreset === "once" || effectiveCadencePreset === "once" ? 1 : effectiveCadencePreset === "max3" ? 3 : null;
  const proofTtlSec = ttlPreset === "60s" ? 60 : ttlPreset === "5m" ? 300 : 3600;

  const inputs = in2 ? [in1, in2] : [in1];
  const makeSnapshot = (curImt: ImtClient, snapSlot: bigint): PermissionSnapshot => ({
    slot: snapSlot,
    epoch: 0,
    forestSeq,
    forestHash: computeForestSnapshotHash(forestRoots, forestBasePos),
    imtShards: curImt.snapshotFor(inputs.map(nullifierOf)),
  });

  const snapshot = makeSnapshot(imt, slot);
  const controller = new WalletPermissionController();
  const verifier = new PermissionProofVerifier();

  const grant = controller.approveGrant({
    cluster,
    programId: AUDREN.programId,
    epoch: 0,
    recipient: rec,
    purpose: purp,
    ...assetRef(targetAsset),
    minAmount,
    validFromSec,
    validUntilSec,
    cadenceSec,
    maxUses,
    proofTtlSec,
    snapshotKind,
    historicalSnapshot: snapshotKind === "historical" ? snapshot : undefined,
    singleUse: true,
  });
  // The relying party's own terms: a grant that names any other program, pool, token, threshold or
  // recipient is refused at registration, before a single proof is looked at.
  const liveTerms = {
    cluster,
    programId: AUDREN.programId,
    epoch: 0,
    ...assetRef(targetAsset),
    minAmount,
    recipient: rec,
    purpose: purp,
  };
  // A relying party accepts a proof about a past snapshot only when it asked for exactly that snapshot.
  const grantTerms =
    snapshotKind === "historical"
      ? { ...liveTerms, snapshotKind: "historical" as const, historicalSnapshot: snapshot }
      : liveTerms;
  verifier.registerGrant(grant, grantTerms);

  const evalNowSec = durationPreset === "scheduled" ? validFromSec + 60 : nowSec;
  const req = verifier.issueRequest({
    grantId: grant.grantId,
    nowSec: evalNowSec,
    snapshot,
  });

  const answered = controller.answerRequest({
    grantId: grant.grantId,
    request: req,
    nowSec: evalNowSec,
    prover,
    forestRoots,
    forestBasePos,
    imt,
    in1,
    in2,
    expiresAtSlot: slot + BigInt(proofTtlSec) * PERMISSION_MAX_SLOTS_PER_SEC,
    currentSnapshot: snapshot,
  });
  if (!answered.ok) {
    throw new Error(`Wallet declined proof request: ${answered.reason}`);
  }

  const pres = answered.presentation;
  const checks: EnforcementCheck[] = [];

  // 1. Valid verification
  const okVerdict = verifier.verifyPresentation({
    presentation: pres,
    prover,
    forestRoots,
    forestBasePos,
    expectedRecipient: rec,
    expectedPurpose: purp,
    nowSec: evalNowSec,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults,
  });
  checks.push({
    label:
      durationPreset === "scheduled"
        ? "Scheduled balance proof accepted (simulated future time: tomorrow + 1 min)"
        : "Valid balance proof accepted",
    passed: okVerdict.ok,
    detail: okVerdict.ok ? "Proof, threshold, unspent state, recipient & purpose verified." : refusalText(okVerdict),
  });

  // 2. Single-use replay rejected
  const replayVerdict = verifier.verifyPresentation({
    presentation: pres,
    prover,
    forestRoots,
    forestBasePos,
    expectedRecipient: rec,
    expectedPurpose: purp,
    nowSec: evalNowSec,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults,
  });
  checks.push({
    label: "Reusing the same proof is blocked",
    passed: !replayVerdict.ok && replayVerdict.code === "already_used",
    detail: refusalText(replayVerdict),
  });

  // 3. Wrong recipient rejected (fresh verifier instance)
  const freshVerifier = new PermissionProofVerifier();
  freshVerifier.registerGrant(grant, grantTerms);
  freshVerifier.registerIssuedRequest(req);
  const wrongRec = freshVerifier.verifyPresentation({
    presentation: pres,
    prover,
    forestRoots,
    forestBasePos,
    expectedRecipient: `${rec} (Unauthorized Third Party)`,
    expectedPurpose: purp,
    nowSec: evalNowSec,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults,
  });
  checks.push({
    label: "Wrong recipient rejected",
    passed: !wrongRec.ok && wrongRec.code === "recipient_mismatch",
    detail: refusalText(wrongRec),
  });

  // 4. Expired proof rejected
  const expiredVerdict = freshVerifier.verifyPresentation({
    presentation: pres,
    prover,
    forestRoots,
    forestBasePos,
    expectedRecipient: rec,
    expectedPurpose: purp,
    nowSec: req.expiresAtSec + 5,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults,
  });
  checks.push({
    label: "Expired proof rejected",
    passed: !expiredVerdict.ok,
    detail: refusalText(expiredVerdict),
  });

  // 5. Post-spend state check: spend note #1 in a copy. A full queue takes no spend, so what waits is folded first.
  const nf1 = nullifierOf(in1);
  const spentImt = imtOf(spentShards(imt, inputs));
  spentImt.shardFor(nf1).fold();
  spentImt.claim(nf1);
  const postSpendSnap = makeSnapshot(spentImt, slot + 1n);
  if (snapshotKind === "live") {
    const postSpendVerdict = freshVerifier.verifyPresentation({
      presentation: pres,
      prover,
      forestRoots,
      forestBasePos,
      expectedRecipient: rec,
      expectedPurpose: purp,
      nowSec: evalNowSec,
      trustedSnapshot: postSpendSnap, latestSlot: postSpendSnap.slot, assetVaults,
    });
    checks.push({
      label: "Post-spend replay rejected",
      passed: !postSpendVerdict.ok,
      detail: refusalText(postSpendVerdict),
    });
    const staleVerdict = freshVerifier.verifyPresentation({
      presentation: pres,
      prover,
      forestRoots,
      forestBasePos,
      expectedRecipient: rec,
      expectedPurpose: purp,
      nowSec: evalNowSec,
      trustedSnapshot: snapshot, latestSlot: snapshot.slot + DEFAULT_MAX_SNAPSHOT_AGE_SLOTS + 1n, assetVaults,
    });
    checks.push({
      label: "Proof about an old state of the pool rejected",
      passed: !staleVerdict.ok && staleVerdict.code === "snapshot_too_old",
      detail: refusalText(staleVerdict),
    });
  } else {
    // Historical mode: MUST still verify against its pinned historical snapshot AND fail against post-spend live IMT!
    const histVerifier = new PermissionProofVerifier();
    histVerifier.registerGrant(grant, grantTerms);
    histVerifier.registerIssuedRequest(req);
    const histVerdict = histVerifier.verifyPresentation({
      presentation: pres,
      prover,
      forestRoots,
      forestBasePos,
      expectedRecipient: rec,
      expectedPurpose: purp,
      nowSec: evalNowSec,
      trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults,
    });
    const liveVerifierAfterSpend = new PermissionProofVerifier();
    liveVerifierAfterSpend.registerGrant({ ...grant, snapshotKind: "live", historicalSnapshot: undefined }, liveTerms);
    liveVerifierAfterSpend.registerIssuedRequest(req);
    const postSpendLiveVerdict = liveVerifierAfterSpend.verifyPresentation({
      presentation: pres,
      prover,
      forestRoots,
      forestBasePos,
      expectedRecipient: rec,
      expectedPurpose: purp,
      nowSec: evalNowSec,
      trustedSnapshot: postSpendSnap, latestSlot: postSpendSnap.slot, assetVaults,
    });
    checks.push({
      label: "Historical snapshot pinned independently of later spends",
      passed: histVerdict.ok && !postSpendLiveVerdict.ok,
      detail:
        histVerdict.ok && !postSpendLiveVerdict.ok
          ? `Verified against pinned slot #${slot.toString()} while rejected (${postSpendLiveVerdict.code}) against post-spend slot #${(slot + 1n).toString()}.`
          : `Unexpected historical check result (hist=${histVerdict.ok}, postSpendRejected=${!postSpendLiveVerdict.ok}).`,
    });
  }

  // 6. Revocation enforcement check on an isolated controller copy (keeps the user's active grant unrevoked!)
  const revokeTestController = new WalletPermissionController();
  const revokeTestGrant = revokeTestController.approveGrant({
    cluster,
    programId: AUDREN.programId,
    epoch: 0,
    recipient: rec,
    purpose: purp,
    ...assetRef(targetAsset),
    minAmount,
    validFromSec,
    validUntilSec,
    cadenceSec,
    maxUses,
    proofTtlSec,
    snapshotKind,
    historicalSnapshot: snapshotKind === "historical" ? snapshot : undefined,
    singleUse: true,
  });
  const revokeTestVerifier = new PermissionProofVerifier();
  revokeTestVerifier.registerGrant(revokeTestGrant, grantTerms);
  revokeTestController.revokeGrant(revokeTestGrant.grantId, evalNowSec + 1);
  const afterRevoke = revokeTestController.answerRequest({
    grantId: revokeTestGrant.grantId,
    request: revokeTestVerifier.issueRequest({ grantId: revokeTestGrant.grantId, nowSec: evalNowSec + 2, snapshot }),
    nowSec: evalNowSec + 2,
    prover,
    forestRoots,
    forestBasePos,
    imt,
    in1,
    in2,
    expiresAtSlot: slot + BigInt(proofTtlSec) * PERMISSION_MAX_SLOTS_PER_SEC,
    currentSnapshot: snapshot,
  });
  checks.push({
    label: "Revoked permission stops future proofs (simulated copy)",
    passed: !afterRevoke.ok && afterRevoke.code === "revoked",
    detail: !afterRevoke.ok ? `Rejected (${afterRevoke.code}): ${afterRevoke.reason}` : "Unexpectedly issued",
  });

  return {
    grant,
    presentation: pres,
    verifiedOk: okVerdict.ok,
    sourceLabel,
    sourceDetail,
    assetSymbol: targetAsset.symbol,
    decimals: targetAsset.decimals,
    proveMs: pres.proof.proveMs ?? 0,
    proofBytesLen: pres.proof.proofBytes.length,
    checks,
    revoked: false,
    controller,
    verifier,
    snapshot,
    evalNowSec,
    forestRoots,
    forestBasePos,
    imt,
    in1,
    in2,
    slot,
  };
}

function revokePermission(activeResult: ActivePermissionDemo, prover: AudrenWasmProver): ActivePermissionDemo {
  const revokeAt = activeResult.evalNowSec + 5;
  activeResult.controller.revokeGrant(activeResult.grant.grantId, revokeAt);
  const followUp = activeResult.controller.answerRequest({
    grantId: activeResult.grant.grantId,
    request: activeResult.verifier.issueRequest({
      grantId: activeResult.grant.grantId,
      nowSec: revokeAt + 1,
      snapshot: activeResult.snapshot,
    }),
    nowSec: revokeAt + 1,
    prover,
    forestRoots: activeResult.forestRoots,
    forestBasePos: activeResult.forestBasePos,
    imt: activeResult.imt,
    in1: activeResult.in1,
    in2: activeResult.in2,
    expiresAtSlot: activeResult.slot + BigInt(activeResult.grant.proofTtlSec) * PERMISSION_MAX_SLOTS_PER_SEC,
    currentSnapshot: activeResult.snapshot,
  });
  return {
    ...activeResult,
    revoked: true,
    revokeCheckDetail: !followUp.ok
      ? `Permission revoked. The verifier rejected the next request (${followUp.code}).`
      : "Unexpectedly issued after revoke.",
  };
}

type ProveRequest = { kind: "prove"; id: number; options: Omit<PermissionOptions, "prover"> };
type RevokeRequest = { kind: "revoke"; id: number };
type LiveRequest = ProveRequest & {
  /** `spent`: `spentShards` of the notes behind the proof. */
  source: Omit<PermissionSource, "sourceLabel" | "imt"> & { spent: readonly SpentShard[] };
};
export type LivePermissionRequest = LiveRequest | RevokeRequest;
export type PermissionSampleRequest = ProveRequest | RevokeRequest;
export type PortfolioRequest = { kind: "portfolio"; cluster: ClusterId; recipient: string; purpose: string };
export type PortfolioReport = { ok: boolean; detail: string };

export type PermissionReport = Pick<ActivePermissionDemo,
  "verifiedOk" | "sourceLabel" | "sourceDetail" | "assetSymbol" | "decimals" |
  "proveMs" | "proofBytesLen" | "checks" | "revoked" | "revokeCheckDetail"
> & {
  requestId: number;
  grant: Pick<ProofPermissionGrant, "minAmount" | "mint" | "recipient" | "purpose">;
  expiresAtSec: number;
};

// Keep one local grant for the optional revocation check. Neither the verifier,
// the proof nor the witnesses belong in the display report.
function permissionSession<T extends ProveRequest>(sourceFor: (request: T) => PermissionSource, retry: string) {
  let last: { id: number; result: ActivePermissionDemo } | null = null;
  function evaluate(input: T | RevokeRequest, prover: AudrenWasmProver): PermissionReport {
    if (input.kind === "prove") {
      last = null;
      const source = sourceFor(input);
      last = { id: input.id, result: checkPermission({ ...input.options, prover }, source) };
    } else {
      if (last?.id !== input.id || last.result.revoked) throw new Error(retry);
      last.result = revokePermission(last.result, prover);
    }
    const { grant, presentation, verifiedOk, sourceLabel, sourceDetail, assetSymbol, decimals,
      proveMs, proofBytesLen, checks, revoked, revokeCheckDetail } = last.result;
    const { minAmount, mint, recipient, purpose } = grant;
    return {
      requestId: input.id, grant: { minAmount, mint, recipient, purpose },
      expiresAtSec: presentation.request.expiresAtSec, verifiedOk, sourceLabel,
      sourceDetail, assetSymbol, decimals, proveMs, proofBytesLen, checks, revoked, revokeCheckDetail,
    };
  }
  return { evaluate, clear: () => { last = null; } };
}

export function createLivePermission() {
  return permissionSession<LiveRequest>(({ source }) => {
    const { spent, ...snapshot } = source;
    return { ...snapshot, sourceLabel: "live_vault", imt: imtOf(spent) };
  }, "Prove your live balance again before revoking.");
}

export function createPermissionSample() {
  const sample = permissionSession<ProveRequest>(
    ({ options: { targetAsset, minAmount } }) => sampleSource(targetAsset, minAmount),
    "Run the sample again before revoking it.",
  );
  return (request: PermissionSampleRequest | PortfolioRequest, prover: AudrenWasmProver) => {
    if (request.kind === "portfolio") return checkPortfolioExample(request, prover);
    return sample.evaluate(request, prover);
  };
}

export type PreviewRequest = { id: BalanceExample; cluster: ClusterId };
export type PreviewReport = { verifiedOk: boolean; checks: Pick<EnforcementCheck, "label" | "passed">[] };

// The preview accepts only the names of fixed examples. Only the check labels
// and outcomes are needed by the UI, even when the browser has no Worker API.
export function checkBalanceExample({ id, cluster }: PreviewRequest, prover: AudrenWasmProver): PreviewReport {
  if (id !== "vip-sol" && id !== "otc-usdc") throw new Error("Unknown balance example.");
  const preset = SAMPLE_PRESETS[id];
  const isNativeSol = preset.preferAsset === "sol";
  const mint = cluster === "devnet" ? USDC_MINT_DEVNET : USDC_MINT;
  const asset = isNativeSol ? { mint: WSOL_MINT, symbol: "SOL", decimals: 9 } : lookupWellKnownToken(mint, cluster);
  if (!asset) throw new Error("The USDC example is unavailable on this network.");
  const targetAsset = { ...asset, isNativeSol };
  const minAmount = BigInt(preset.threshold) * 10n ** BigInt(asset.decimals);
  const result = checkPermission({
    prover, cluster, targetAsset, minAmount,
    rec: preset.recipient,
    purp: preset.purpose,
    nowSec: Math.floor(Date.now() / 1000),
    durationPreset: preset.duration ?? "once",
    effectiveCadencePreset: preset.cadence ?? "once",
    ttlPreset: "5m",
    snapshotKind: "live",
  }, sampleSource(targetAsset, minAmount));
  return {
    verifiedOk: result.verifiedOk && result.checks.every((check) => check.passed),
    checks: result.checks.map(({ label, passed }) => ({ label, passed })),
  };
}

// The two synthetic assets deliberately share a single verifier challenge.
function checkPortfolioExample({ cluster, recipient, purpose }: PortfolioRequest, prover: AudrenWasmProver): PortfolioReport {
  const sol = NATIVE_SOL_ASSET;
  const usdc = { mint: cluster === "devnet" ? USDC_MINT_DEVNET : USDC_MINT, decimals: 6 };
  const randomBytes = (size: number) => crypto.getRandomValues(new Uint8Array(size));
  const demoW = AudrenWallet.fromSeed(randomBytes(32));
  const solAid = deriveAssetId(sol.mint, sol.decimals);
  const usdcAid = deriveAssetId(usdc.mint, usdc.decimals);
  const assetVaults = sampleAssetVaults([sol, usdc]);
  const solAmt = 42_800_000_000n; // 42.8 SOL
  const usdcAmt = 18_400_000_000n; // 18,400 USDC
  const rhoSol = digestFromSeed("AUDR-DUAL-SOL|", randomBytes(32));
  const rhoUsdc = digestFromSeed("AUDR-DUAL-USDC|", randomBytes(32));
  const cmSol = hashNoteU64(demoW.ownerPk, rhoSol, solAmt, solAid);
  const cmUsdc = hashNoteU64(demoW.ownerPk, rhoUsdc, usdcAmt, usdcAid);
  const f = new RedundantForestClient();
  const posSol = f.append(cmSol);
  const posUsdc = f.append(cmUsdc);
  const forestRoots = f.forestRoots();
  const forestBasePos = f.forestBasePos();
  const imt = new ImtClient();
  const inSol = f.witnessFor(demoW.spendSk, demoW.nk, rhoSol, solAmt, solAid, posSol);
  const inUsdc = f.witnessFor(demoW.spendSk, demoW.nk, rhoUsdc, usdcAmt, usdcAid, posUsdc);
  const snapshot: PermissionSnapshot = {
    slot: 1n,
    epoch: 0,
    forestSeq: f.nextSeq,
    forestHash: computeForestSnapshotHash(forestRoots, forestBasePos),
    imtShards: imt.snapshotFor([inSol, inUsdc].map(nullifierOf)),
  };
  const nowSec = Math.floor(Date.now() / 1000);
  const sessionChallenge = randomBytes(32);
  const solNonce = sha256Slices(sessionChallenge, new TextEncoder().encode("|sol"));
  const usdcNonce = sha256Slices(sessionChallenge, new TextEncoder().encode("|usdc"));
  const rec = recipient.trim() || "Prime Venue";
  const solPurp = `${fitPurpose(purpose.trim(), " (SOL leg)") || "Dual-asset reserve eligibility"} (SOL leg)`;
  const usdcPurp = `${fitPurpose(purpose.trim(), " (USDC leg)") || "Dual-asset reserve eligibility"} (USDC leg)`;
  const controller = new WalletPermissionController();
  const verifier = new PermissionProofVerifier();
  const grantSol = controller.approveGrant({
    cluster,
    programId: AUDREN.programId,
    epoch: 0,
    recipient: rec,
    purpose: solPurp,
    ...sol,
    minAmount: 20_000_000_000n,
    validFromSec: nowSec - 10,
    validUntilSec: nowSec + 7 * 86_400,
    cadenceSec: 0,
    maxUses: 3,
    proofTtlSec: 300,
    snapshotKind: "live",
    singleUse: true,
  });
  const grantUsdc = controller.approveGrant({
    cluster,
    programId: AUDREN.programId,
    epoch: 0,
    recipient: rec,
    purpose: usdcPurp,
    ...usdc,
    minAmount: 10_000_000_000n,
    validFromSec: nowSec - 10,
    validUntilSec: nowSec + 7 * 86_400,
    cadenceSec: 0,
    maxUses: 3,
    proofTtlSec: 300,
    snapshotKind: "live",
    singleUse: true,
  });
  const dualTerms = { cluster, programId: AUDREN.programId, epoch: 0, recipient: rec };
  verifier.registerGrant(grantSol, {
    ...dualTerms,
    ...sol,
    minAmount: 20_000_000_000n,
    purpose: solPurp,
  });
  verifier.registerGrant(grantUsdc, { ...dualTerms, ...usdc, minAmount: 10_000_000_000n, purpose: usdcPurp });
  const reqSol = verifier.issueRequest({ grantId: grantSol.grantId, nowSec, snapshot, requestNonce: solNonce });
  const reqUsdc = verifier.issueRequest({ grantId: grantUsdc.grantId, nowSec, snapshot, requestNonce: usdcNonce });
  const ansSol = controller.answerRequest({
    grantId: grantSol.grantId, request: reqSol, nowSec, prover, forestRoots, forestBasePos, imt, in1: inSol,
    expiresAtSlot: snapshot.slot + 900n, currentSnapshot: snapshot,
  });
  const ansUsdc = controller.answerRequest({
    grantId: grantUsdc.grantId, request: reqUsdc, nowSec, prover, forestRoots, forestBasePos, imt, in1: inUsdc,
    expiresAtSlot: snapshot.slot + 900n, currentSnapshot: snapshot,
  });
  if (!ansSol.ok || !ansSol.presentation || !ansUsdc.ok || !ansUsdc.presentation) {
    throw new Error("Dual-asset proof generation failed");
  }
  const vSol = verifier.verifyPresentation({
    prover, presentation: ansSol.presentation, forestRoots, forestBasePos,
    expectedRecipient: rec, expectedPurpose: solPurp,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults, nowSec,
  });
  const vUsdc = verifier.verifyPresentation({
    prover, presentation: ansUsdc.presentation, forestRoots, forestBasePos,
    expectedRecipient: rec, expectedPurpose: usdcPurp,
    trustedSnapshot: snapshot, latestSlot: snapshot.slot, assetVaults, nowSec,
  });
  const totalBytes = ansSol.presentation.proof.proofBytes.length + ansUsdc.presentation.proof.proofBytes.length;
  const totalMs = (ansSol.presentation.proof.proveMs ?? 0) + (ansUsdc.presentation.proof.proveMs ?? 0);
  return {
    ok: vSol.ok && vUsdc.ok,
    detail:
      vSol.ok && vUsdc.ok
        ? `Offline synthetic dual-asset sample verified (2 independent proofs sharing 1 verifier challenge, 0 Solana txs): >= 20 SOL (from 42.8 SOL sealed) AND >= 10,000 USDC (from 18,400 USDC sealed) · ${totalBytes.toLocaleString()} B total · ${totalMs.toFixed(1)} ms locally.`
        : `Dual-asset verification failed: SOL=${vSol.ok ? "ok" : vSol.reason}, USDC=${vUsdc.ok ? "ok" : vUsdc.reason}`,
  };
}
