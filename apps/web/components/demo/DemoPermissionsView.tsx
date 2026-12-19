"use client";

import { useMemo, useState } from "react";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Loader2,
  Plus,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  AudrenWallet,
  ImtClient,
  PermissionProofVerifier,
  RedundantForestClient,
  SolanaRpcClient,
  WalletPermissionController,
  WSOL_MINT,
  computeForestSnapshotHash,
  createPaymentReceipt,
  digestFromSeed,
  digestToBytes,
  formatTokenAmount,
  hashNoteU64,
  hashNullifier,
  parseTokenAmount,
  selectSpendableNotes,
  shortMintLabel,
  verifyPaymentReceipt,
  type AudrenInputWitness,
  type AudrenLedgerState,
  type DigestKb,
  type PermissionSnapshot,
  type PermissionedHoldingsProof,
  type ProofPermissionGrant,
  type RecoveredNote,
} from "@audren-xyz/sdk";
import { AUDREN } from "@/lib/protocol";
import { parseStrictWebAmount } from "@/lib/withdrawal-plan";
import {
  NATIVE_SOL_ASSET_KEY,
  assetIdForToken,
  formatCompactBalance,
  isDisplayableBalance,
  isValidSolanaPubkey,
  loadVerifiedProver,
  randomBytes,
  yieldToPaint,
  type ClusterId,
  type DiscoveredAsset,
} from "./demo-types";

type DurationPreset = "once" | "24h" | "7d" | "30d" | "scheduled" | "until_revoked";
type CadencePreset = "once" | "daily" | "max3";
type ProofTtlPreset = "60s" | "5m" | "1h";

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

const SAMPLE_PRESETS: Record<
  string,
  { recipient: string; purpose: string; threshold: string; preferAsset: "sol" | "usdc"; duration?: DurationPreset; cadence?: CadencePreset }
> = {
  "vip-sol": {
    recipient: "Gated Community",
    purpose: "20 SOL minimum membership check",
    threshold: "20",
    preferAsset: "sol",
    duration: "once",
    cadence: "once",
  },
  "otc-usdc": {
    recipient: "Institutional Desk",
    purpose: "Trading eligibility (10,000 USDC minimum)",
    threshold: "10000",
    preferAsset: "usdc",
    duration: "30d",
    cadence: "daily",
  },
  "asset-only": {
    recipient: "Solana App",
    purpose: "Prove positive SOL holding (exact balance hidden)",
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

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

export function DemoPermissionsView(props: {
  cluster: ClusterId;
  rpc: SolanaRpcClient;
  wallet: AudrenWallet | null;
  ledger: AudrenLedgerState | null;
  shieldedNotes: readonly RecoveredNote[];
  discoveredAssets: readonly DiscoveredAsset[];
  onAddCustomMint: (mint: string) => Promise<void>;
  initialSample?: string | null;
}) {
  const { cluster, rpc, wallet, ledger, shieldedNotes, discoveredAssets, onAddCustomMint, initialSample } = props;
  const preset = initialSample && initialSample in SAMPLE_PRESETS ? SAMPLE_PRESETS[initialSample] : null;

  // Dynamic asset list: NEVER hardcode SOL/USDC — derive from connected wallet, shielded notes, and cluster catalog!
  const assetOptions = useMemo(() => {
    const out: Array<DiscoveredAsset & { shieldedBalance: bigint }> = [];
    for (const a of discoveredAssets) {
      const aid = assetIdForToken(a.mint, a.isNativeSol);
      let shieldedBalance = 0n;
      for (const n of shieldedNotes) {
        if (n.amount > 0n && n.assetId[0] === aid[0] && n.assetId[1] === aid[1]) {
          shieldedBalance += n.amount;
        }
      }
      out.push({ ...a, shieldedBalance });
    }
    // Sort shielded balances first, then public balances, then native SOL & named symbols before truncated mints
    const symbolRank = (a: (typeof out)[number]) => {
      if (a.isNativeSol) return 0;
      if (a.symbol.includes("…")) return 3;
      if (!/^[A-Za-z]/.test(a.symbol)) return 2;
      return 1;
    };
    return out.sort((a, b) => {
      const aSh = a.shieldedBalance > 0n ? 1 : 0;
      const bSh = b.shieldedBalance > 0n ? 1 : 0;
      if (aSh !== bSh) return bSh - aSh;
      const aPub = a.publicBalance > 0n ? 1 : 0;
      const bPub = b.publicBalance > 0n ? 1 : 0;
      if (aPub !== bPub) return bPub - aPub;
      const rDiff = symbolRank(a) - symbolRank(b);
      if (rDiff !== 0) return rDiff;
      return a.symbol.localeCompare(b.symbol);
    });
  }, [discoveredAssets, shieldedNotes]);

  const [selectedAssetKey, setSelectedAssetKey] = useState<string>("");
  const [customMintInput, setCustomMintInput] = useState("");
  const [addingMint, setAddingMint] = useState(false);

  const activeAsset = useMemo(() => {
    const found = assetOptions.find((a) => a.assetKey === selectedAssetKey);
    if (found) return found;
    if (preset?.preferAsset === "usdc") {
      const usdc = assetOptions.find((a) => a.symbol.toUpperCase() === "USDC");
      if (usdc) return usdc;
    } else if (preset?.preferAsset === "sol") {
      const sol = assetOptions.find((a) => a.assetKey === NATIVE_SOL_ASSET_KEY);
      if (sol) return sol;
    }
    return assetOptions[0] ?? null;
  }, [assetOptions, selectedAssetKey, preset]);

  const ownedAssets = useMemo(
    () =>
      assetOptions.filter(
        (a) =>
          a.shieldedBalance > 0n ||
          isDisplayableBalance(a.publicBalance, a.decimals) ||
          a.assetKey === selectedAssetKey,
      ),
    [assetOptions, selectedAssetKey],
  );
  const otherAssets = useMemo(
    () =>
      assetOptions.filter(
        (a) =>
          a.shieldedBalance === 0n &&
          !isDisplayableBalance(a.publicBalance, a.decimals) &&
          a.assetKey !== selectedAssetKey,
      ),
    [assetOptions, selectedAssetKey],
  );

  const [recipient, setRecipient] = useState(() => preset?.recipient ?? "Institutional Desk");
  const [purpose, setPurpose] = useState(() => preset?.purpose ?? "Trading eligibility");
  const [minThresholdInput, setMinThresholdInput] = useState(() => preset?.threshold ?? "100");
  const [thresholdDirty, setThresholdDirty] = useState(() => Boolean(preset));
  const [snapshotKind, setSnapshotKind] = useState<"live" | "historical">("live");
  const [durationPreset, setDurationPreset] = useState<DurationPreset>(() => preset?.duration ?? "30d");
  const [cadencePreset, setCadencePreset] = useState<CadencePreset>(() => preset?.cadence ?? "daily");
  const [ttlPreset, setTtlPreset] = useState<ProofTtlPreset>("5m");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<ActivePermissionDemo | null>(null);
  const [receiptResult, setReceiptResult] = useState<{ ok: boolean; detail: string } | null>(null);

  // Smart default: if the user has live shielded balance in the active asset and has not typed a custom threshold yet,
  // preserve full decimal precision so even 1-lamport Vault holdings work cleanly on the first click.
  const effectiveThresholdInput =
    !thresholdDirty && activeAsset && activeAsset.shieldedBalance > 0n
      ? formatTokenAmount(activeAsset.shieldedBalance, activeAsset.decimals, activeAsset.decimals)
      : minThresholdInput;

  // Determine whether the user's LIVE shielded Vault covers the requested threshold!
  const parsedThreshold = useMemo(() => {
    if (!activeAsset) return 0n;
    try {
      const v = parseStrictWebAmount(effectiveThresholdInput, activeAsset.decimals);
      return v > 0n ? v : 0n;
    } catch {
      return 0n;
    }
  }, [activeAsset, effectiveThresholdInput]);

  const liveEligibleSelection = useMemo(() => {
    if (!activeAsset || !wallet || !ledger || parsedThreshold <= 0n) return null;
    const aid = assetIdForToken(activeAsset.mint, activeAsset.isNativeSol);
    const sel = selectSpendableNotes(shieldedNotes, aid, parsedThreshold);
    return sel.ok ? sel : null;
  }, [activeAsset, wallet, ledger, parsedThreshold, shieldedNotes]);

  const isLiveBacked = Boolean(liveEligibleSelection);

  async function handleAddCustomPermissionMint() {
    const m = customMintInput.trim();
    if (!isValidSolanaPubkey(m)) {
      setError("Enter a valid 32-byte Base58 Solana mint address.");
      return;
    }
    setAddingMint(true);
    setError(null);
    try {
      await onAddCustomMint(m);
      setSelectedAssetKey(m);
      setCustomMintInput("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setAddingMint(false);
    }
  }

  async function runApproveAndVerify(overrideOpts?: {
    mint?: string;
    symbol?: string;
    decimals?: number;
    isNativeSol?: boolean;
    thresholdAtomic?: bigint;
    recipientLabel?: string;
    purposeLabel?: string;
    forceSynthetic?: boolean;
  }) {
    if (busy) return;
    setBusy(true);
    setError(null);
    setReceiptResult(null);
    await yieldToPaint();
    try {
      const { prover } = await loadVerifiedProver();

      const targetAsset = overrideOpts?.mint
        ? {
            mint: overrideOpts.mint,
            symbol: overrideOpts.symbol ?? shortMintLabel(overrideOpts.mint),
            decimals: overrideOpts.decimals ?? 6,
            isNativeSol: overrideOpts.isNativeSol ?? false,
          }
        : activeAsset ?? {
            mint: WSOL_MINT,
            symbol: "SOL",
            decimals: 9,
            isNativeSol: true,
          };

      const minAmount =
        overrideOpts?.thresholdAtomic ??
        parseStrictWebAmount(effectiveThresholdInput, targetAsset.decimals);
      if (minAmount <= 0n) throw new Error("Minimum threshold must be greater than 0.");

      const rec = (overrideOpts?.recipientLabel ?? recipient).trim() || "Authorized Verifier";
      const purp = (overrideOpts?.purposeLabel ?? purpose).trim() || "Balance verification";

      const nowSec = Math.floor(Date.now() / 1000);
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
      const cadenceSec = cadencePreset === "daily" ? 86_400 : 0;
      const maxUses = durationPreset === "once" || cadencePreset === "once" ? 1 : cadencePreset === "max3" ? 3 : null;
      const proofTtlSec = ttlPreset === "60s" ? 60 : ttlPreset === "5m" ? 300 : 3600;

      // Choose LIVE shielded vault notes if available & sufficient; otherwise clearly construct an OFFLINE SYNTHETIC FIXTURE!
      const aid = assetIdForToken(targetAsset.mint, targetAsset.isNativeSol);
      const liveSel =
        !overrideOpts?.forceSynthetic && wallet && ledger
          ? selectSpendableNotes(shieldedNotes, aid, minAmount)
          : null;

      let sourceLabel: "live_vault" | "synthetic_fixture" = "synthetic_fixture";
      let sourceDetail = "";
      let forestRoots: DigestKb[];
      let forestBasePos: Uint32Array;
      let imt: ImtClient;
      let in1: AudrenInputWitness;
      let in2: AudrenInputWitness | undefined;
      let slot = 480_000_000n;
      let forestSeq = 1;

      if (liveSel && liveSel.ok && wallet && ledger) {
        const liveSlot = await rpc.getSlot("confirmed");
        slot = BigInt(liveSlot);
        sourceLabel = "live_vault";
        sourceDetail = `Backed by ${liveSel.selected.length} live unspent note(s) in your synced Epoch 0 Shielded Vault at slot #${slot.toString()} (${formatTokenAmount(liveSel.totalSelected, targetAsset.decimals, 4)} ${targetAsset.symbol} held — exact balance hidden).`;
        forestRoots = ledger.forest.forestRoots();
        forestBasePos = ledger.forest.forestBasePos();
        forestSeq = ledger.forest.nextSeq;
        // Clone IMT so our post-spend test never mutates the live synced ledger!
        imt = new ImtClient();
        for (const nf of ledger.spentNullifiers) {
          imt.insert(nf);
        }
        const n1 = liveSel.selected[0];
        in1 = ledger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        );
        if (liveSel.selected.length === 2) {
          const n2 = liveSel.selected[1];
          in2 = ledger.forest.witnessFor(
            n2.ephemSpendSk ?? wallet.spendSk,
            n2.ephemNk ?? wallet.nk,
            n2.rho,
            n2.amount,
            n2.assetId,
            n2.globalPos,
          );
        }
      } else {
        // Explicit offline synthetic fixture (never confused with real wallet funds!)
        const syntheticWallet = AudrenWallet.fromSeed(randomBytes(32));
        const syntheticAmt = minAmount + (minAmount / 2n > 0n ? minAmount / 2n : 1n);
        const rho = digestFromSeed("AUDR-PERM-DEMO-RHO|", randomBytes(32));
        const cm = hashNoteU64(syntheticWallet.ownerPk, rho, syntheticAmt, aid);
        const f = new RedundantForestClient();
        const pos = f.append(cm);
        forestRoots = f.forestRoots();
        forestBasePos = f.forestBasePos();
        forestSeq = f.nextSeq;
        imt = new ImtClient();
        in1 = f.witnessFor(syntheticWallet.spendSk, syntheticWallet.nk, rho, syntheticAmt, aid, pos);
        slot = 1n; // Offline synthetic fixture slot
        sourceLabel = "synthetic_fixture";
        sourceDetail = `Offline synthetic fixture (${formatTokenAmount(syntheticAmt, targetAsset.decimals, 4)} ${targetAsset.symbol} sample note — NOT your live wallet balance). Shield funds in Wallet to prove live holdings.`;
      }

      const nf1Pos = in1.basePos + in1.localPath;
      const nf1 = digestToBytes(hashNullifier(in1.nk, in1.rho, nf1Pos));
      const shardIds = new Set<number>([nf1[0]]);
      if (in2) {
        const nf2Pos = in2.basePos + in2.localPath;
        shardIds.add(digestToBytes(hashNullifier(in2.nk, in2.rho, nf2Pos))[0]);
      }
      const makeSnapshot = (curImt: ImtClient, snapSlot: bigint): PermissionSnapshot => ({
        slot: snapSlot,
        epoch: 0,
        forestSeq,
        forestHash: computeForestSnapshotHash(forestRoots, forestBasePos),
        imtShards: Array.from(shardIds).map((sid) => ({
          shardId: sid,
          nextIdx: curImt.shards[sid].nextIdx(),
          root: curImt.shards[sid].root(),
        })),
      });

      const snapshot = makeSnapshot(imt, slot);
      const grantMintParam = targetAsset.isNativeSol ? "11111111111111111111111111111111" : targetAsset.mint;
      const controller = new WalletPermissionController();
      const verifier = new PermissionProofVerifier();

      const grant = controller.approveGrant({
        cluster,
        programId: AUDREN.programId,
        epoch: 0,
        recipient: rec,
        purpose: purp,
        mint: grantMintParam,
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
      verifier.registerGrant(grant);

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
        expiresAtSlot: slot + 1000n,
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
        trustedSnapshot: snapshot,
      });
      checks.push({
        label: "Valid balance proof accepted",
        passed: okVerdict.ok,
        detail: okVerdict.ok ? "Proof, threshold, unspent state, recipient & purpose verified." : `${okVerdict.code}: ${okVerdict.reason}`,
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
        trustedSnapshot: snapshot,
      });
      checks.push({
        label: "Second use (replay) rejected",
        passed: !replayVerdict.ok && replayVerdict.code === "already_used",
        detail: `Rejected (${replayVerdict.code}): ${replayVerdict.reason ?? ""}`,
      });

      // 3. Wrong recipient rejected (fresh verifier instance)
      const freshVerifier = new PermissionProofVerifier();
      freshVerifier.registerGrant(grant);
      const wrongRec = freshVerifier.verifyPresentation({
        presentation: pres,
        prover,
        forestRoots,
        forestBasePos,
        expectedRecipient: `${rec} (Unauthorized Third Party)`,
        expectedPurpose: purp,
        nowSec: evalNowSec,
        trustedSnapshot: snapshot,
      });
      checks.push({
        label: "Wrong recipient rejected",
        passed: !wrongRec.ok && wrongRec.code === "recipient_mismatch",
        detail: `Rejected (${wrongRec.code}): ${wrongRec.reason ?? ""}`,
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
        trustedSnapshot: snapshot,
      });
      checks.push({
        label: "Expired proof rejected",
        passed: !expiredVerdict.ok,
        detail: `Rejected (${expiredVerdict.code}): ${expiredVerdict.reason ?? ""}`,
      });

      // 5. Post-spend state check (simulate spending note #1 into IMT shard!)
      const spentImt = new ImtClient();
      for (const sid of shardIds) {
        for (const leaf of imt.shards[sid].leaves) {
          if (leaf.val.some((b) => b !== 0)) spentImt.insert(leaf.val);
        }
      }
      spentImt.insert(nf1);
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
          trustedSnapshot: postSpendSnap,
        });
        checks.push({
          label: "Post-spend replay rejected",
          passed: !postSpendVerdict.ok,
          detail: `Rejected (${postSpendVerdict.code}): ${postSpendVerdict.reason ?? ""}`,
        });
      } else {
        // Historical mode: MUST still verify against its pinned historical snapshot AND fail against post-spend live IMT!
        const histVerifier = new PermissionProofVerifier();
        histVerifier.registerGrant(grant);
        const histVerdict = histVerifier.verifyPresentation({
          presentation: pres,
          prover,
          forestRoots,
          forestBasePos,
          expectedRecipient: rec,
          expectedPurpose: purp,
          nowSec: evalNowSec,
          trustedSnapshot: snapshot,
        });
        const liveVerifierAfterSpend = new PermissionProofVerifier();
        liveVerifierAfterSpend.registerGrant({ ...grant, snapshotKind: "live", historicalSnapshot: undefined });
        const postSpendLiveVerdict = liveVerifierAfterSpend.verifyPresentation({
          presentation: pres,
          prover,
          forestRoots,
          forestBasePos,
          expectedRecipient: rec,
          expectedPurpose: purp,
          nowSec: evalNowSec,
          trustedSnapshot: postSpendSnap,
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
        mint: grantMintParam,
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
      revokeTestVerifier.registerGrant(revokeTestGrant);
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
        expiresAtSlot: slot + 1000n,
        currentSnapshot: snapshot,
      });
      checks.push({
        label: "Revoked permission stops future proofs (simulated copy)",
        passed: !afterRevoke.ok && afterRevoke.code === "revoked",
        detail: !afterRevoke.ok ? `Rejected (${afterRevoke.code}): ${afterRevoke.reason}` : "Unexpectedly issued",
      });

      setActiveResult({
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
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeActiveGrant() {
    if (!activeResult || activeResult.revoked) return;
    const { prover } = await loadVerifiedProver();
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
      expiresAtSlot: activeResult.slot + 1000n,
      currentSnapshot: activeResult.snapshot,
    });
    setActiveResult((prev) =>
      prev
        ? {
            ...prev,
            revoked: true,
            revokeCheckDetail: !followUp.ok
              ? `Permission revoked — follow-up proof request rejected (${followUp.code}).`
              : "Unexpectedly issued after revoke.",
          }
        : null,
    );
  }

  function runMode1ReceiptDemo() {
    setError(null);
    const demoW = AudrenWallet.fromSeed(randomBytes(32));
    const asset = activeAsset ?? { mint: WSOL_MINT, symbol: "SOL", decimals: 9, isNativeSol: true };
    const aid = assetIdForToken(asset.mint, asset.isNativeSol);
    const amt = parseTokenAmount("420", asset.decimals);
    const rho = digestFromSeed("AUDR-DEMO-RECEIPT|", randomBytes(32));
    const cm = hashNoteU64(demoW.ownerPk, rho, amt, aid);
    const f = new RedundantForestClient();
    const pos = f.append(cm);
    const receipt = createPaymentReceipt({
      programId: AUDREN.programId,
      epoch: 0,
      globalPos: pos,
      ownerPk: demoW.ownerPk,
      rho,
      amount: amt,
      mint: asset.isNativeSol ? "11111111111111111111111111111111" : asset.mint,
    });
    const ok = verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(cm) });
    setReceiptResult({
      ok: ok.ok,
      detail: ok.ok
        ? `Offline synthetic sample: Mode 1 Payment Receipt verified for 420 ${asset.symbol} at forest pos #${pos} — all other notes stay sealed.`
        : `Verification failed: ${ok.reason ?? "mismatch"}`,
    });
  }

  return (
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 360px), 1fr))", gap: 20, alignItems: "start" }}>
      {/* LEFT: Share proof of funds builder */}
      <div
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 10,
            paddingBottom: 14,
            borderBottom: "1px solid var(--rule)",
          }}
        >
          <strong style={{ fontSize: 15, fontWeight: 600 }}>Share proof of funds</strong>
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 12,
              padding: "4px 10px",
              borderRadius: 4,
              background: "var(--vault-tint)",
              color: "var(--vault)",
              border: "1px solid var(--vault-rule)",
              whiteSpace: "nowrap",
            }}
          >
            0 Solana txs
          </span>
        </div>

        <p style={{ fontSize: 13.5, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
          Separates <strong style={{ color: "var(--ink)" }}>snapshot time</strong>,{" "}
          <strong style={{ color: "var(--ink)" }}>proof expiration</strong>, and{" "}
          <strong style={{ color: "var(--ink)" }}>permission duration</strong>—without ever sharing your spending key or
          permanent viewing key.
        </p>

        {/* Explicit Data Source Indicator */}
        <div
          style={{
            padding: "9px 12px",
            borderRadius: 4,
            border: isLiveBacked ? "1px solid var(--vault-rule)" : "1px solid var(--rule)",
            background: isLiveBacked ? "var(--vault-tint)" : "var(--paper)",
            fontSize: 12.5,
            lineHeight: 1.5,
            color: isLiveBacked ? "var(--vault)" : "var(--ink-secondary)",
          }}
        >
          <strong>{isLiveBacked ? "Live Vault:" : "Sample mode:"}</strong>{" "}
          {isLiveBacked
            ? `Backed by your shielded ${activeAsset!.symbol} (${formatCompactBalance(liveEligibleSelection!.totalSelected, activeAsset!.decimals, 6)} available — exact balance stays hidden).`
            : activeAsset && activeAsset.shieldedBalance > 0n
              ? `Threshold exceeds your shielded ${activeAsset.symbol} (${formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)}). Lower it to prove live holdings, or run as a labeled sample.`
              : `No shielded ${activeAsset?.symbol ?? "asset"} balance yet — proofs run against a clearly labeled offline sample until you shield funds in Wallet.`}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12 }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Recipient</span>
            <input name="permissionRecipient" type="text" value={recipient} onChange={(e) => setRecipient(e.target.value)} style={INPUT_STYLE} />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Purpose</span>
            <input name="permissionPurpose" type="text" value={purpose} onChange={(e) => setPurpose(e.target.value)} style={INPUT_STYLE} />
          </label>
        </div>

        {/* Dynamic Asset Selector (Zero Hardcoded SOL/USDC Buttons!) */}
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
            Asset (from your connected wallet &amp; Vault, or paste any SPL / Token-2022 mint)
          </span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <select
              name="permissionAsset"
              aria-label="Select asset for Proof Permission"
              value={activeAsset?.assetKey ?? ""}
              onChange={(e) => {
                setSelectedAssetKey(e.target.value);
                setThresholdDirty(false);
              }}
              style={{ ...INPUT_STYLE, flex: "1 1 200px", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
            >
              {ownedAssets.length > 0 && (
                <optgroup label="Your Wallet & Shielded Vault">
                  {ownedAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {a.symbol} {!a.isNativeSol ? `(${a.shortMint})` : "— Native Solana"}
                      {a.shieldedBalance > 0n
                        ? ` · Vault ${formatCompactBalance(a.shieldedBalance, a.decimals, 6)}`
                        : ` · Wallet ${formatCompactBalance(a.publicBalance, a.decimals, 6)}`}
                    </option>
                  ))}
                </optgroup>
              )}
              {otherAssets.length > 0 && (
                <optgroup label={ownedAssets.length > 0 ? "Other Cluster Assets" : "Cluster Assets"}>
                  {otherAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {a.symbol} {!a.isNativeSol ? `(${a.shortMint})` : "— Native Solana"}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            {activeAsset && activeAsset.shieldedBalance > 0n && (
              <button
                type="button"
                className="btn-secondary"
                style={{ whiteSpace: "nowrap", fontSize: 12, padding: "8px 11px" }}
                onClick={() => {
                  setMinThresholdInput(formatTokenAmount(activeAsset.shieldedBalance, activeAsset.decimals, activeAsset.decimals));
                  setThresholdDirty(true);
                }}
              >
                Use live Vault ({formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)} {activeAsset.symbol})
              </button>
            )}
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <input
              name="permissionCustomMint"
              aria-label="Paste any SPL or Token-2022 mint address"
              type="text"
              value={customMintInput}
              onChange={(e) => setCustomMintInput(e.target.value)}
              placeholder="Paste any SPL or Token-2022 mint address…"
              style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontFamily: "var(--font-mono)", fontSize: 12 }}
            />
            <button
              type="button"
              className="btn-secondary"
              disabled={addingMint || !customMintInput.trim()}
              onClick={handleAddCustomPermissionMint}
              style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74, padding: "8px 12px", fontSize: 12.5 }}
            >
              {addingMint ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />} Add
            </button>
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12, alignItems: "end" }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>
              Minimum {activeAsset?.symbol ?? "asset"} threshold (exact balance hidden)
            </span>
            <input
              name="permissionMinThreshold"
              type="text"
              inputMode="decimal"
              value={effectiveThresholdInput}
              onChange={(e) => {
                setMinThresholdInput(e.target.value);
                setThresholdDirty(true);
              }}
              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
            />
          </label>
          <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Snapshot</span>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
              {(["live", "historical"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className={snapshotKind === k ? "btn-primary" : "btn-secondary"}
                  style={{ padding: "8px 11px", fontSize: 12.5 }}
                  onClick={() => setSnapshotKind(k)}
                >
                  {k === "live" ? "Live" : "Historical"}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <span style={{ fontSize: 12.5, color: "var(--muted)" }}>Permission duration</span>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 6 }}>
            {(
              [
                ["once", "Once"],
                ["24h", "24 hours"],
                ["7d", "7 days"],
                ["30d", "30 days"],
                ["scheduled", "Starts tomorrow"],
                ["until_revoked", "Until revoked"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={durationPreset === id ? "btn-primary" : "btn-secondary"}
                style={{ padding: "8px 8px", fontSize: 12.5 }}
                onClick={() => setDurationPreset(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>Verification cadence</span>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 6 }}>
              {(
                [
                  ["once", "Once"],
                  ["daily", "Once daily"],
                  ["max3", "Max 3 checks"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={cadencePreset === id ? "btn-primary" : "btn-secondary"}
                  style={{ padding: "8px 8px", fontSize: 12.5 }}
                  onClick={() => setCadencePreset(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>Proof validity</span>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 6 }}>
              {(
                [
                  ["60s", "60 sec"],
                  ["5m", "5 min"],
                  ["1h", "1 hour"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={ttlPreset === id ? "btn-primary" : "btn-secondary"}
                  style={{ padding: "8px 8px", fontSize: 12.5 }}
                  onClick={() => setTtlPreset(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <button
          type="button"
          className="btn-primary"
          disabled={busy}
          onClick={() => runApproveAndVerify()}
          style={{ width: "100%", justifyContent: "center", padding: "12px 16px", fontSize: 14 }}
        >
          {busy ? (
            <>
              <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying…
            </>
          ) : (
            <>
              <ShieldCheck size={15} /> Approve permission &amp; issue proof
            </>
          )}
        </button>

        {error && (
          <div
            style={{
              display: "flex",
              gap: 8,
              padding: 10,
              borderRadius: 4,
              border: "1px solid var(--vermilion)",
              background: "var(--vermilion-tint)",
              color: "var(--vermilion)",
              fontSize: 12.5,
            }}
          >
            <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* RIGHT: Live verification & enforcement output */}
      <div
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
      >
        <div style={{ paddingBottom: 14, borderBottom: "1px solid var(--rule)" }}>
          <strong style={{ fontSize: 15, fontWeight: 600 }}>Live verification &amp; enforcement</strong>
        </div>

        {!activeResult ? (
          <div
            style={{
              padding: 16,
              borderRadius: 4,
              background: "var(--bone)",
              fontSize: 13.5,
              lineHeight: 1.58,
              color: "var(--ink-secondary)",
            }}
          >
            Click <strong style={{ color: "var(--ink)" }}>Approve permission &amp; issue proof</strong> to generate a
            real zero-knowledge proof in your browser bound to your exact recipient, purpose, cadence, and validity
            window—then test replay, expiration, wrong recipient, post-spend invalidation, and instant revocation live.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div
              style={{
                padding: "11px 13px",
                borderRadius: 4,
                border: !activeResult.verifiedOk
                  ? "1px solid var(--vermilion)"
                  : activeResult.sourceLabel === "live_vault"
                    ? "1px solid var(--vault-rule)"
                    : "1px solid var(--rule)",
                background: !activeResult.verifiedOk
                  ? "var(--vermilion-tint)"
                  : activeResult.sourceLabel === "live_vault"
                    ? "var(--vault-tint)"
                    : "var(--paper)",
                fontSize: 12.5,
                lineHeight: 1.5,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span
                  style={{
                    fontWeight: 600,
                    color: !activeResult.verifiedOk
                      ? "var(--vermilion)"
                      : activeResult.sourceLabel === "live_vault"
                        ? "var(--vault)"
                        : "var(--ink)",
                  }}
                >
                  {!activeResult.verifiedOk
                    ? "Proof Verification Failed"
                    : activeResult.sourceLabel === "live_vault"
                      ? "Verified Live Shielded Vault Proof"
                      : "Verified Offline Sample Proof (not live balance)"}
                </span>
                {activeResult.verifiedOk && !activeResult.revoked && (
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ fontSize: 11.5, padding: "4px 9px" }}
                    onClick={() => void handleRevokeActiveGrant()}
                  >
                    Revoke permission now
                  </button>
                )}
                {activeResult.revoked && (
                  <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--vermilion)" }}>
                    Revoked
                  </span>
                )}
              </div>
              <div style={{ color: "var(--muted)", marginTop: 3 }}>{activeResult.sourceDetail}</div>
              {activeResult.revokeCheckDetail && (
                <div style={{ color: "var(--vermilion)", marginTop: 4, fontWeight: 500 }}>{activeResult.revokeCheckDetail}</div>
              )}
              <div style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, marginTop: 6 }}>
                Threshold: &ge; {formatCompactBalance(activeResult.grant.minAmount, activeResult.decimals, 6)} {activeResult.assetSymbol} ·{" "}
                {activeResult.proofBytesLen.toLocaleString()} B proof · {activeResult.proveMs.toFixed(1)} ms locally
              </div>
            </div>

            <div style={{ fontSize: 12, color: "var(--muted)" }}>
              Local enforcement checks (real proof + simulated replay, expiry, wrong recipient, post-spend &amp; revocation):
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
              {activeResult.checks.map((c) => (
                <div
                  key={c.label}
                  style={{
                    display: "flex",
                    gap: 9,
                    alignItems: "flex-start",
                    padding: "9px 11px",
                    borderRadius: 4,
                    border: "1px solid var(--rule)",
                    background: "var(--paper)",
                    fontSize: 12.5,
                  }}
                >
                  {c.passed ? (
                    <CheckCircle2 size={15} color="var(--vault)" style={{ flexShrink: 0, marginTop: 2 }} />
                  ) : (
                    <XCircle size={15} color="var(--vermilion)" style={{ flexShrink: 0, marginTop: 2 }} />
                  )}
                  <div>
                    <div style={{ fontWeight: 600 }}>{c.label}</div>
                    <div style={{ color: "var(--muted)", marginTop: 2 }}>{c.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <p style={{ fontSize: 12.5, color: "var(--muted)", margin: 0, lineHeight: 1.58 }}>
          <strong style={{ color: "var(--ink)" }}>Cryptographic boundary:</strong> Expiration and single-use are enforced
          by cooperating verifiers; revocation stops all future proofs immediately. Already-copied proofs remain
          mathematically verifiable against their historical snapshot, which is why Audren never shares your permanent
          viewing key for temporary checks.
        </p>

        <details style={{ borderTop: "1px solid var(--rule)", paddingTop: 14 }}>
          <summary style={{ cursor: "pointer", fontSize: 13, fontWeight: 600, color: "var(--ink)" }}>
            Try offline sample claims (synthetic)
          </summary>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
            <button
              type="button"
              className="btn-secondary"
              disabled={busy}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={() =>
                runApproveAndVerify({
                  mint: activeAsset?.mint ?? WSOL_MINT,
                  symbol: activeAsset?.symbol ?? "SOL",
                  decimals: activeAsset?.decimals ?? 9,
                  isNativeSol: activeAsset?.isNativeSol ?? true,
                  thresholdAtomic: parseTokenAmount("20", activeAsset?.decimals ?? 9),
                  recipientLabel: "Venue Eligibility Desk",
                  purposeLabel: "Minimum reserve check (sample fixture)",
                  forceSynthetic: true,
                })
              }
            >
              {busy ? "Proving…" : `Sample ≥ 20 ${activeAsset?.symbol ?? "SOL"} (fixture)`}
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={busy}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={runMode1ReceiptDemo}
            >
              <Check size={12} /> Mode 1 Payment Receipt (fixture)
            </button>
          </div>
          {receiptResult && (
            <div style={{ marginTop: 10, padding: 10, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5 }}>
              {receiptResult.detail}
            </div>
          )}
        </details>
      </div>
    </div>
  );
}
