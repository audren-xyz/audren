"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { BALANCE_EXAMPLES, balanceHref, type BalanceExample } from "@/lib/balance-example";
import previewStyles from "./BalancePreview.module.css";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  KeyRound,
  Loader2,
  Plus,
  SearchCheck,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  AudrenLedgerState,
  AudrenWallet,
  ContactChannelBook,
  ImtClient,
  PermissionProofVerifier,
  RedundantForestClient,
  SolanaRpcClient,
  PERMISSION_MAX_SLOTS_PER_SEC,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WalletPermissionController,
  WSOL_MINT,
  computeForestSnapshotHash,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  digestFromSeed,
  digestToBytes,
  formatTokenAmount,
  hashNoteU64,
  hashNullifier,
  hashPk,
  lookupWellKnownToken,
  selectSpendableNotes,
  sha256Slices,
  shortMintLabel,
  verifyPaymentReceipt,
  verifySelectiveDisclosureBundle,
  type AudrenInputWitness,
  type DigestKb,
  type PermissionSnapshot,
  type PermissionedHoldingsProof,
  type ProofPermissionGrant,
  type RecoveredNote,
} from "@audren-xyz/sdk";
import { NATIVE_SOL_ASSET_KEY, tokenLabel, type DiscoveredAsset } from "@/lib/asset-discovery";
import { syncLedgerAboveFloor } from "@/lib/ledger-floor";
import { AUDREN } from "@/lib/protocol";
import { getVaultStorage } from "@/lib/vault-storage";
import { largestTwoTotal } from "@/lib/note-quotes";
import { parseStrictWebAmount } from "@/lib/withdrawal-plan";
import {
  assetIdForToken,
  formatCompactBalance,
  isDisplayableBalance,
  isValidSolanaPubkey,
  loadVerifiedProver,
  randomBytes,
  sortAssetsForDisplay,
  yieldToPaint,
  type ClusterId,
  type SavedOutgoingReceiptRecord,
} from "./demo-types";
import { AuditorVerifierPanel, ShareTxAuditPanel } from "./DemoDisclosureViews";

export type PermissionsSubView = "share" | "verify" | "balance";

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
    threshold: BALANCE_EXAMPLES["vip-sol"].threshold,
    preferAsset: "sol",
    duration: "once",
    cadence: "once",
  },
  "otc-usdc": {
    recipient: "Institutional Desk",
    purpose: "Trading eligibility (10,000 USDC minimum)",
    threshold: BALANCE_EXAMPLES["otc-usdc"].threshold,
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

function formatThresholdDisplay(amount: bigint, decimals: number, symbol: string): string {
  if (symbol === "SOL" && amount > 0n && amount < 10_000n) {
    return `${amount.toString()} lamport${amount === 1n ? "" : "s"}`;
  }
  return `${formatTokenAmount(amount, decimals, decimals)} ${symbol}`;
}

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

const U64_MAX = (1n << 64n) - 1n;

function safeSampleAtomic(preferredWhole: bigint, decimals: number): bigint {
  const safeMax = U64_MAX / 2n;
  const scale = 10n ** BigInt(Math.max(0, Math.min(decimals, 18)));
  const wanted = preferredWhole * scale;
  if (wanted > 0n && wanted <= safeMax) return wanted;
  // For high-decimal (17–18 dec) mints, pick the largest clean whole unit (or 10^12 atomic) <= safeMax
  if (scale <= safeMax) return scale;
  return 10n ** 12n;
}

export function DemoPermissionsView(props: {
  cluster: ClusterId;
  rpc: SolanaRpcClient;
  wallet: AudrenWallet | null;
  ledger: AudrenLedgerState | null;
  shieldedNotes: readonly RecoveredNote[];
  allVaultNotes: readonly RecoveredNote[];
  outgoingReceipts: readonly SavedOutgoingReceiptRecord[];
  contactBook: ContactChannelBook;
  discoveredAssets: readonly DiscoveredAsset[];
  subView: PermissionsSubView;
  onSubViewChange: (next: PermissionsSubView) => void;
  auditorDraftInput: string;
  onAuditorDraftInputChange: (next: string) => void;
  auditorDraftRecipient: string;
  onAuditorDraftRecipientChange: (next: string) => void;
  auditorAutoVerifyNonce: number;
  onInspectInVerifier: (payload: string) => void;
  onAddCustomMint: (mint: string) => Promise<boolean>;
  onSaveRecoveredOutgoing: (recs: SavedOutgoingReceiptRecord[]) => { persisted: boolean; error?: string };
  onSwitchCluster?: (next: ClusterId) => void;
  initialSample?: string | null;
  balancePreview: BalanceExample | null;
}) {
  const {
    cluster,
    rpc,
    wallet,
    ledger,
    shieldedNotes,
    allVaultNotes,
    outgoingReceipts,
    contactBook,
    discoveredAssets,
    subView,
    onSubViewChange,
    auditorDraftInput,
    onAuditorDraftInputChange,
    auditorDraftRecipient,
    onAuditorDraftRecipientChange,
    auditorAutoVerifyNonce,
    onInspectInVerifier,
    onAddCustomMint,
    onSaveRecoveredOutgoing,
    onSwitchCluster,
    initialSample,
    balancePreview,
  } = props;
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
    return sortAssetsForDisplay(out);
  }, [discoveredAssets, shieldedNotes]);

  const [selectedAssetKey, setSelectedAssetKey] = useState<string>("");
  const [customMintInput, setCustomMintInput] = useState("");
  const [addingMint, setAddingMint] = useState(false);

  const usdcMint = cluster === "devnet" ? USDC_MINT_DEVNET : USDC_MINT;
  const activeAsset = useMemo(() => {
    if (balancePreview) return null;
    const found = assetOptions.find((a) => a.assetKey === selectedAssetKey);
    if (found) return found;
    if (preset?.preferAsset === "usdc") {
      // Matched by mint address: a symbol is text a token's creator chose.
      return assetOptions.find((a) => !a.isNativeSol && a.mint === usdcMint) ?? null;
    } else if (preset?.preferAsset === "sol") {
      const sol = assetOptions.find((a) => a.assetKey === NATIVE_SOL_ASSET_KEY);
      if (sol) return sol;
    }
    return assetOptions[0] ?? null;
  }, [assetOptions, selectedAssetKey, preset, usdcMint, balancePreview]);

  // Before RPC discovery finishes, keep the offline example in its named
  // currency. Never add a sample token or balance to the live asset list.
  const offlineToken = !activeAsset && preset?.preferAsset === "usdc"
    ? lookupWellKnownToken(usdcMint, cluster)
    : undefined;
  const sampleSymbol = offlineToken?.symbol ?? (preset?.preferAsset === "sol" ? "SOL" : undefined);
  function trySample() {
    if (balancePreview === "otc-usdc" && !offlineToken) {
      setError("The USDC example is unavailable on this network.");
      return;
    }
    void runApproveAndVerify({ ...offlineToken, forceSynthetic: true });
  }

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

  const sampleAction = useRef<HTMLButtonElement>(null);
  const sampleReport = useRef<HTMLDivElement>(null);
  const sampleError = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    const alert = sampleError.current;
    const action = sampleAction.current;
    if (!error || !alert || !action) return;
    const bounds = action.getBoundingClientRect();
    if (bounds.bottom > 0 && bounds.top < window.innerHeight && alert.getBoundingClientRect().bottom > window.innerHeight) {
      action.scrollIntoView({ block: "center" });
    }
  }, [error]);
  useEffect(() => {
    if (activeResult?.sourceLabel !== "synthetic_fixture" || activeResult.revoked) return;
    const report = sampleReport.current;
    const button = sampleAction.current;
    if (!report || !button) return;
    const { top, bottom } = button.getBoundingClientRect();
    if (bottom <= 0 || top >= window.innerHeight) return;
    const bounds = report.getBoundingClientRect();
    if (bounds.top < 68 || bounds.bottom > window.innerHeight) report.scrollIntoView({ block: "start" });
    if (document.activeElement === button || document.activeElement === document.body) {
      report.focus({ preventScroll: true });
    }
    return keepVisibleOnRotation([report]);
  }, [activeResult]);

  // Default to the maximum currently 2-note provable amount (not total across 3+ notes)
  // so 3-note vaults never fail immediately or fall back silently to a synthetic sample.
  const maxProvableLive = useMemo(() => {
    if (!activeAsset) return 0n;
    const aid = assetIdForToken(activeAsset.mint, activeAsset.isNativeSol);
    const matching = shieldedNotes.filter((n) => n.assetId[0] === aid[0] && n.assetId[1] === aid[1]);
    return matching.length > 0 ? largestTwoTotal(matching) : 0n;
  }, [activeAsset, shieldedNotes]);

  const effectiveThresholdInput =
    !thresholdDirty && activeAsset && maxProvableLive > 0n
      ? formatTokenAmount(maxProvableLive, activeAsset.decimals, activeAsset.decimals)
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

  const liveSelectionResult = useMemo(() => {
    if (!activeAsset || !wallet || !ledger || parsedThreshold <= 0n) return null;
    const aid = assetIdForToken(activeAsset.mint, activeAsset.isNativeSol);
    return selectSpendableNotes(shieldedNotes, aid, parsedThreshold);
  }, [activeAsset, wallet, ledger, parsedThreshold, shieldedNotes]);

  const liveEligibleSelection = liveSelectionResult?.ok ? liveSelectionResult : null;
  const needsNoteConsolidation = Boolean(
    activeAsset &&
      parsedThreshold > 0n &&
      parsedThreshold <= activeAsset.shieldedBalance &&
      liveSelectionResult &&
      !liveSelectionResult.ok &&
      liveSelectionResult.needsConsolidation,
  );
  const isLiveBacked = Boolean(liveEligibleSelection);
  const effectiveCadencePreset: CadencePreset = durationPreset === "once" ? "once" : cadencePreset;

  async function handleAddCustomPermissionMint() {
    const m = customMintInput.trim();
    if (!isValidSolanaPubkey(m)) {
      setError("Enter a valid 32-byte Base58 Solana mint address.");
      return;
    }
    setAddingMint(true);
    setError(null);
    try {
      const added = await onAddCustomMint(m);
      if (added) {
        setSelectedAssetKey(m);
        setCustomMintInput("");
      } else {
        // Parent displays the specific validation or RPC verification error in the top Permissions alert banner.
        setError(null);
      }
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
    if (balancePreview) setActiveResult(null);
    await yieldToPaint();
    try {
      const prover = await loadVerifiedProver().catch((cause) => {
        if (!overrideOpts?.forceSynthetic) throw cause;
        throw new Error("The proof tool couldn’t load. Check your connection and try again. No funds moved.");
      });

      const targetAsset = overrideOpts?.mint
        ? {
            mint: overrideOpts.mint,
            symbol: overrideOpts.symbol ?? shortMintLabel(overrideOpts.mint),
            decimals: overrideOpts.decimals ?? 6,
            isNativeSol: overrideOpts.isNativeSol ?? false,
          }
        : activeAsset
          ? { mint: activeAsset.mint, symbol: tokenLabel(activeAsset), decimals: activeAsset.decimals, isNativeSol: Boolean(activeAsset.isNativeSol) }
          : {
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
      const cadenceSec = effectiveCadencePreset === "daily" ? 86_400 : 0;
      const maxUses = durationPreset === "once" || effectiveCadencePreset === "once" ? 1 : effectiveCadencePreset === "max3" ? 3 : null;
      const proofTtlSec = ttlPreset === "60s" ? 60 : ttlPreset === "5m" ? 300 : 3600;

      // When proving live holdings, refresh ledger state and chain slot together so roots,
      // IMT shards, and slot come from one consistent live snapshot.
      const aid = assetIdForToken(targetAsset.mint, targetAsset.isNativeSol);
      let sourceLabel: "live_vault" | "synthetic_fixture" = "synthetic_fixture";
      let sourceDetail = "";
      let forestRoots: DigestKb[];
      let forestBasePos: Uint32Array;
      let imt: ImtClient;
      let in1: AudrenInputWitness;
      let in2: AudrenInputWitness | undefined;
      let slot = 480_000_000n;
      let forestSeq = 1;

      if (!overrideOpts?.forceSynthetic && wallet && ledger) {
        const [freshLedger, liveSlot] = await Promise.all([
          syncLedgerAboveFloor(rpc, { storage: getVaultStorage(), cluster, programId: AUDREN.programId }),
          rpc.getSlot("confirmed"),
        ]);
        const freshRec = wallet.recoverFromLedger(freshLedger);
        const liveSel = selectSpendableNotes(freshRec.unspent, aid, minAmount);
        if (!liveSel.ok) {
          throw new Error(
            liveSel.needsConsolidation
              ? `Your live ${targetAsset.symbol} balance spans 3+ notes. Lower the threshold to at most the top 2 notes, or combine notes in Private Send first.`
              : `Your live Vault holds less than ${formatThresholdDisplay(minAmount, targetAsset.decimals, targetAsset.symbol)}. Lower the threshold or click "Try sample proof" instead.`,
          );
        }
        slot = BigInt(liveSlot);
        sourceLabel = "live_vault";
        sourceDetail = `Backed by ${liveSel.selected.length} live unspent note(s) in your freshly synced Epoch 0 Shielded Vault at slot #${slot.toString()} (${formatThresholdDisplay(liveSel.totalSelected, targetAsset.decimals, targetAsset.symbol)} held — exact balance hidden).`;
        forestRoots = freshLedger.forest.forestRoots();
        forestBasePos = freshLedger.forest.forestBasePos();
        forestSeq = freshLedger.forest.nextSeq;
        // Clone IMT so our post-spend simulation check never mutates the live synced ledger!
        imt = new ImtClient();
        for (const nf of freshLedger.spentNullifiers) {
          imt.insert(nf);
        }
        const n1 = liveSel.selected[0];
        in1 = freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        );
        if (liveSel.selected.length === 2) {
          const n2 = liveSel.selected[1];
          in2 = freshLedger.forest.witnessFor(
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
        const bonus = minAmount / 2n > 0n ? minAmount / 2n : 1n;
        const syntheticAmt = minAmount + bonus <= U64_MAX ? minAmount + bonus : U64_MAX;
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
        sourceDetail = `This example uses ${formatThresholdDisplay(syntheticAmt, targetAsset.decimals, targetAsset.symbol)} in sample funds. It does not check your live balance.`;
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
      // The relying party's own terms: a grant that names any other program, pool, token, threshold or
      // recipient is refused at registration, before a single proof is looked at.
      const liveTerms = {
        cluster,
        programId: AUDREN.programId,
        epoch: 0,
        mint: grantMintParam,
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
        trustedSnapshot: snapshot, latestSlot: snapshot.slot,
      });
      checks.push({
        label:
          durationPreset === "scheduled"
            ? "Scheduled balance proof accepted (simulated future time: tomorrow + 1 min)"
            : "Valid balance proof accepted",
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
        trustedSnapshot: snapshot, latestSlot: snapshot.slot,
      });
      checks.push({
        label: "Second use (replay) rejected",
        passed: !replayVerdict.ok && replayVerdict.code === "already_used",
        detail: `Rejected (${replayVerdict.code}): ${replayVerdict.reason ?? ""}`,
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
        trustedSnapshot: snapshot, latestSlot: snapshot.slot,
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
        trustedSnapshot: snapshot, latestSlot: snapshot.slot,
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
          trustedSnapshot: postSpendSnap, latestSlot: postSpendSnap.slot,
        });
        checks.push({
          label: "Post-spend replay rejected",
          passed: !postSpendVerdict.ok,
          detail: `Rejected (${postSpendVerdict.code}): ${postSpendVerdict.reason ?? ""}`,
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
          trustedSnapshot: snapshot, latestSlot: snapshot.slot,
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
          trustedSnapshot: postSpendSnap, latestSlot: postSpendSnap.slot,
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
    const prover = await loadVerifiedProver();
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
    const amt = safeSampleAtomic(420n, asset.decimals);
    const amtDisplay = formatTokenAmount(amt, asset.decimals, Math.min(asset.decimals, 6));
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
        ? `Offline synthetic sample: Mode 1 Payment Receipt verified for ${amtDisplay} ${tokenLabel(asset)} at forest pos #${pos} — all other notes stay sealed.`
        : `Verification failed: ${ok.reason ?? "mismatch"}`,
    });
  }

  function runMultiTxBundleDemo() {
    setError(null);
    // If user has live synced Vault notes + ledger, verify a real multi-note Selective Disclosure Bundle against live LeafPages!
    if (wallet && ledger && shieldedNotes.length > 0) {
      const resolvedEntries: Array<{ note: RecoveredNote; mint: string }> = [];
      let skippedUnknownMints = 0;
      for (const n of shieldedNotes) {
        const matched = assetOptions.find((a) => {
          const aid = assetIdForToken(a.mint, a.isNativeSol);
          return aid[0] === n.assetId[0] && aid[1] === n.assetId[1];
        });
        if (!matched) {
          skippedUnknownMints += 1;
          continue;
        }
        resolvedEntries.push({
          note: n,
          mint: matched.isNativeSol ? "11111111111111111111111111111111" : matched.mint,
        });
        if (resolvedEntries.length >= 5) break;
      }
      if (resolvedEntries.length === 0) {
        setReceiptResult({
          ok: false,
          detail:
            "None of your shielded notes match a known mint yet — paste the custom SPL or Token-2022 mint address in the asset picker above, then re-run bundle verification.",
        });
        return;
      }
      const receipts = resolvedEntries.map(({ note: n, mint }) => {
        const noteOwnerPk = n.ephemSpendSk && n.ephemNk ? hashPk(n.ephemSpendSk, n.ephemNk) : wallet.ownerPk;
        return createPaymentReceipt({
          cluster,
          programId: AUDREN.programId,
          epoch: ledger.epoch,
          globalPos: n.globalPos,
          ownerPk: noteOwnerPk,
          rho: n.rho,
          amount: n.amount,
          mint,
          invRef: n.invRef,
        });
      });
      const bundle = createSelectiveDisclosureBundle({ label: "Live Vault Audit Subset", receipts });
      const vOk = verifySelectiveDisclosureBundle(bundle, { ledger, expectedCluster: cluster, expectedProgramId: AUDREN.programId });
      const vDup = verifySelectiveDisclosureBundle(
        createSelectiveDisclosureBundle({ label: "Dup Check", receipts: [receipts[0], receipts[0]] }),
        { ledger },
      );
      const mintSummary = Object.entries(vOk.totalsByMint)
        .map(([mint, tot]) => {
          const matched = assetOptions.find((a) => (a.isNativeSol ? "11111111111111111111111111111111" : a.mint) === mint);
          return matched ? `${formatCompactBalance(tot, matched.decimals, 6)} ${tokenLabel(matched)}` : `${tot.toString()} units`;
        })
        .join(" + ");
      const skipSuffix =
        skippedUnknownMints > 0
          ? ` (${skippedUnknownMints} note${skippedUnknownMints === 1 ? "" : "s"} skipped until mint is added above)`
          : "";
      setReceiptResult({
        ok: vOk.ok && !vDup.ok,
        detail: vOk.ok
          ? `Live Vault Selective Disclosure Bundle verified ${vOk.verifiedCount} note${vOk.verifiedCount === 1 ? "" : "s"} (${mintSummary}) against on-chain LeafPages in 0 Solana txs (0 viewing keys shared; duplicate-note inflation rejected)${skipSuffix}.`
          : `Live bundle verification failed: ${vOk.reason ?? "mismatch"}`,
      });
      return;
    }

    // Offline synthetic 3-invoice vendor audit sample (safe even for 17–18 decimal tokens: stays strictly <= u64::MAX)
    const demoW = AudrenWallet.fromSeed(randomBytes(32));
    const asset = activeAsset ?? { mint: WSOL_MINT, symbol: "SOL", decimals: 9, isNativeSol: true };
    const aid = assetIdForToken(asset.mint, asset.isNativeSol);
    const mintStr = asset.isNativeSol ? "11111111111111111111111111111111" : asset.mint;
    const safeUnit = 10n ** BigInt(Math.min(asset.decimals, 12));
    const amounts = [125n * safeUnit, 240n * safeUnit, 85n * safeUnit];
    const f = new RedundantForestClient();
    const leaves: DigestKb[] = [];
    const receipts = amounts.map((amt, i) => {
      const rho = digestFromSeed(`AUDR-DEMO-BUNDLE-${i}|`, randomBytes(32));
      const cm = hashNoteU64(demoW.ownerPk, rho, amt, aid);
      const pos = f.append(cm);
      leaves.push(cm);
      return createPaymentReceipt({
        cluster,
        programId: AUDREN.programId,
        epoch: 0,
        globalPos: pos,
        ownerPk: demoW.ownerPk,
        rho,
        amount: amt,
        mint: mintStr,
      });
    });
    const synthLedger = { epoch: 0, leaves, memos: [], mails: [] } as unknown as AudrenLedgerState;
    const bundle = createSelectiveDisclosureBundle({ label: "Q4 Vendor Invoices (Sample)", receipts });
    const vOk = verifySelectiveDisclosureBundle(bundle, { ledger: synthLedger });
    const vDup = verifySelectiveDisclosureBundle(
      createSelectiveDisclosureBundle({ label: "Dup Attack", receipts: [receipts[0], receipts[0]] }),
      { ledger: synthLedger },
    );
    const total = vOk.totalsByMint[mintStr] ?? 0n;
    setReceiptResult({
      ok: vOk.ok && !vDup.ok,
      detail: vOk.ok && !vDup.ok
        ? `Offline synthetic sample: Multi-TX Selective Disclosure Bundle verified 3 invoices totaling ${formatCompactBalance(total, asset.decimals, 6)} ${tokenLabel(asset)} (0 viewing keys shared, 0 Solana txs; duplicate-receipt inflation rejected).`
        : `Bundle verification failed: ${vOk.reason ?? "mismatch"}`,
    });
  }

  async function runDualAssetSample() {
    setBusy(true);
    setError(null);
    setReceiptResult(null);
    await yieldToPaint();
    try {
      const prover = await loadVerifiedProver();
      const demoW = AudrenWallet.fromSeed(randomBytes(32));
      const solAid = assetIdForToken(WSOL_MINT, true);
      const usdcAid = assetIdForToken(USDC_MINT, false);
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
      const nfSol = digestToBytes(hashNullifier(inSol.nk, inSol.rho, posSol));
      const nfUsdc = digestToBytes(hashNullifier(inUsdc.nk, inUsdc.rho, posUsdc));
      const shardIds = Array.from(new Set([nfSol[0], nfUsdc[0]]));
      const snapshot: PermissionSnapshot = {
        slot: 1n,
        epoch: 0,
        forestSeq: f.nextSeq,
        forestHash: computeForestSnapshotHash(forestRoots, forestBasePos),
        imtShards: shardIds.map((s) => ({ shardId: s, nextIdx: imt.shards[s].nextIdx(), root: imt.shards[s].root() })),
      };
      const nowSec = Math.floor(Date.now() / 1000);
      const sessionChallenge = randomBytes(32);
      const solNonce = sha256Slices(sessionChallenge, new TextEncoder().encode("|sol"));
      const usdcNonce = sha256Slices(sessionChallenge, new TextEncoder().encode("|usdc"));
      const rec = recipient.trim() || "Prime Venue";
      const solPurp = `${purpose.trim() || "Dual-asset reserve eligibility"} (SOL leg)`;
      const usdcPurp = `${purpose.trim() || "Dual-asset reserve eligibility"} (USDC leg)`;
      const controller = new WalletPermissionController();
      const verifier = new PermissionProofVerifier();
      const grantSol = controller.approveGrant({
        cluster,
        programId: AUDREN.programId,
        epoch: 0,
        recipient: rec,
        purpose: solPurp,
        mint: "11111111111111111111111111111111",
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
        mint: USDC_MINT,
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
        mint: "11111111111111111111111111111111",
        minAmount: 20_000_000_000n,
        purpose: solPurp,
      });
      verifier.registerGrant(grantUsdc, { ...dualTerms, mint: USDC_MINT, minAmount: 10_000_000_000n, purpose: usdcPurp });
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
        trustedSnapshot: snapshot, latestSlot: snapshot.slot, nowSec,
      });
      const vUsdc = verifier.verifyPresentation({
        prover, presentation: ansUsdc.presentation, forestRoots, forestBasePos,
        expectedRecipient: rec, expectedPurpose: usdcPurp,
        trustedSnapshot: snapshot, latestSlot: snapshot.slot, nowSec,
      });
      const totalBytes = ansSol.presentation.proof.proofBytes.length + ansUsdc.presentation.proof.proofBytes.length;
      const totalMs = (ansSol.presentation.proof.proveMs ?? 0) + (ansUsdc.presentation.proof.proveMs ?? 0);
      setReceiptResult({
        ok: vSol.ok && vUsdc.ok,
        detail:
          vSol.ok && vUsdc.ok
            ? `Offline synthetic dual-asset sample verified (2 independent proofs sharing 1 verifier challenge, 0 Solana txs): >= 20 SOL (from 42.8 SOL sealed) AND >= 10,000 USDC (from 18,400 USDC sealed) · ${totalBytes.toLocaleString()} B total · ${totalMs.toFixed(1)} ms locally.`
            : `Dual-asset verification failed: SOL=${vSol.ok ? "ok" : vSol.reason}, USDC=${vUsdc.ok ? "ok" : vUsdc.reason}`,
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (balancePreview) {
    const example = BALANCE_EXAMPLES[balancePreview];
    const verified = activeResult?.sourceLabel === "synthetic_fixture" && activeResult.verifiedOk;
    return (
      <section className={previewStyles.preview} aria-labelledby="balance-question">
        <div>
          <h2 id="balance-question">Do I meet the <span>{example.minimum}</span> minimum?</h2>
          <dl>
            <div><dt>Sample balance</dt><dd>{example.balance}</dd></div>
            <div><dt>Example verifier</dt><dd>{example.audience}</dd></div>
            <div><dt>Allowed checks</dt><dd>{balancePreview === "vip-sol" ? "Once" : "Daily for 30 days"}</dd></div>
          </dl>
          <button ref={sampleAction} type="button" className="btn-primary" disabled={busy} onClick={trySample} aria-describedby="sample-download">
            {busy ? "Checking sample…" : verified ? "Run again" : activeResult || error ? "Try again" : "Try sample proof"}
          </button>
          {error && <p ref={sampleError} role="alert">{error}</p>}
          <p id="sample-download" className={previewStyles.note}>The first check downloads a proof tool. It runs on this device.</p>
        </div>
        <div className={previewStyles.outcome} ref={sampleReport} tabIndex={-1} role="status" aria-atomic="true">
          <strong>{verified ? "Sample verified locally" : "What the verifier sees"}</strong>
          <h3>{verified ? <>At least <span>{example.minimum}</span></> : activeResult ? "Proof check failed" : "Just the minimum."}</h3>
          <p>
            {verified
              ? "The proof confirms eligibility without revealing the exact balance. Only sample funds were used. Nothing was sent."
              : "The proof can confirm you meet the minimum. Your exact balance, address and payment history stay private."}
          </p>
          {activeResult && (
            <details>
              <summary>Local proof checks</summary>
              <ul>
                {activeResult.checks.map((check) => (
                  <li key={check.label}>{check.label} · {check.passed ? "Passed" : "Failed"}</li>
                ))}
              </ul>
            </details>
          )}
          <Link href={balanceHref(balancePreview)} prefetch={false}>Set up a proof with my vault</Link>
        </div>
      </section>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Clean 3-tab disclosure workbench switcher */}
      <div
        role="tablist"
        aria-label="Selective disclosure & auditor verification tools"
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: 8,
          padding: 6,
          borderRadius: 6,
          border: "1px solid var(--rule)",
          background: "var(--sheet)",
        }}
      >
        {(
          [
            {
              id: "share" as const,
              label: "Share TX / Audit",
              hint: "1-TX view key (audtx1…) & bundles",
              icon: <KeyRound size={14} aria-hidden="true" />,
            },
            {
              id: "verify" as const,
              label: "Verify (Auditor)",
              hint: "Check any key directly on Solana",
              icon: <SearchCheck size={14} aria-hidden="true" />,
            },
            {
              id: "balance" as const,
              label: "Prove Balance",
              hint: "Zero-TX threshold permissions",
              icon: <ShieldCheck size={14} aria-hidden="true" />,
            },
          ]
        ).map((tab, idx, arr) => {
          const active = subView === tab.id;
          return (
            <button
              key={tab.id}
              id={`perm-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={active}
              aria-controls="perm-active-panel"
              tabIndex={active ? 0 : -1}
              onClick={() => onSubViewChange(tab.id)}
              onKeyDown={(e) => {
                if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "Home" && e.key !== "End") return;
                e.preventDefault();
                const nextIdx =
                  e.key === "ArrowRight"
                    ? (idx + 1) % arr.length
                    : e.key === "ArrowLeft"
                      ? (idx - 1 + arr.length) % arr.length
                      : e.key === "Home"
                        ? 0
                        : arr.length - 1;
                const nextId = arr[nextIdx].id;
                onSubViewChange(nextId);
                document.getElementById(`perm-tab-${nextId}`)?.focus();
              }}
              className={active ? "btn-primary" : "btn-secondary"}
              style={{
                flex: "1 1 200px",
                justifyContent: "flex-start",
                padding: "10px 14px",
                gap: 10,
                textAlign: "left",
              }}
            >
              {tab.icon}
              <span style={{ display: "flex", flexDirection: "column", gap: 1 }}>
                <span style={{ fontSize: 13.5, fontWeight: 600 }}>{tab.label}</span>
                <span style={{ fontSize: 11.5, opacity: active ? 0.85 : 0.72, fontWeight: 400 }}>{tab.hint}</span>
              </span>
            </button>
          );
        })}
      </div>

      {initialSample === "receipt" && subView === "verify" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ padding: "10px 14px", borderRadius: 5, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "var(--ink)" }}>
              <strong>Mode 1 Payment Receipt sample:</strong> Verify a single payment&apos;s exact amount without exposing the rest of your Vault.
            </span>
            <button type="button" className="btn-primary" style={{ padding: "6px 11px", fontSize: 12 }} disabled={busy} onClick={() => void runMode1ReceiptDemo()}>
              Verify Mode 1 receipt sample
            </button>
          </div>
          {receiptResult && (
            <div
              role="status"
              style={{
                padding: "9px 12px",
                borderRadius: 4,
                border: receiptResult.ok ? "1px solid var(--vault-rule)" : "1px solid var(--vermilion)",
                background: receiptResult.ok ? "var(--vault-tint)" : "var(--vermilion-tint)",
                fontSize: 12.5,
                color: receiptResult.ok ? "var(--ink)" : "var(--vermilion)",
              }}
            >
              {receiptResult.detail}
            </div>
          )}
        </div>
      )}

      <div id="perm-active-panel" role="tabpanel" aria-labelledby={`perm-tab-${subView}`}>
      {subView === "share" ? (
        <ShareTxAuditPanel
          cluster={cluster}
          rpc={rpc}
          wallet={wallet}
          ledger={ledger}
          allVaultNotes={allVaultNotes}
          outgoingReceipts={outgoingReceipts}
          contactBook={contactBook}
          discoveredAssets={discoveredAssets}
          onSaveRecoveredOutgoing={onSaveRecoveredOutgoing}
          onInspectInVerifier={onInspectInVerifier}
        />
      ) : subView === "verify" ? (
        <AuditorVerifierPanel
          cluster={cluster}
          rpc={rpc}
          wallet={wallet}
          discoveredAssets={discoveredAssets}
          draftInput={auditorDraftInput}
          onDraftInputChange={onAuditorDraftInputChange}
          draftRecipient={auditorDraftRecipient}
          onDraftRecipientChange={onAuditorDraftRecipientChange}
          autoVerifyNonce={auditorAutoVerifyNonce}
          onSwitchCluster={onSwitchCluster}
        />
      ) : (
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
          <strong>
            {isLiveBacked ? "Live Vault:" : needsNoteConsolidation ? "Combine notes first:" : "Sample mode:"}
          </strong>{" "}
          {isLiveBacked
            ? `Backed by your shielded ${tokenLabel(activeAsset!)} (${formatCompactBalance(liveEligibleSelection!.totalSelected, activeAsset!.decimals, 6)} available across ${liveEligibleSelection!.selected.length} note${liveEligibleSelection!.selected.length === 1 ? "" : "s"} — exact balance stays hidden).`
            : !activeAsset && sampleSymbol
              ? `Use sample ${sampleSymbol} while wallet data is unavailable. This check does not use a live balance.`
            : needsNoteConsolidation && activeAsset
              ? `Your ${formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)} ${tokenLabel(activeAsset)} spans 3+ notes (max 2-note proof right now: ${formatCompactBalance(maxProvableLive, activeAsset.decimals, 6)} ${tokenLabel(activeAsset)}). Lower the threshold to ${formatCompactBalance(maxProvableLive, activeAsset.decimals, 6)}, combine notes in Private Send, or try an offline sample.`
              : activeAsset && activeAsset.shieldedBalance > 0n
                ? `Threshold exceeds your provable ${tokenLabel(activeAsset)} (${formatCompactBalance(maxProvableLive, activeAsset.decimals, 6)} max right now). Lower it to prove live holdings, or try a clearly labeled offline sample.`
                : `No shielded ${activeAsset ? tokenLabel(activeAsset) : "asset"} balance yet — you can try a clearly labeled offline sample now, or shield funds in Wallet to prove live holdings.`}
        </div>

        {initialSample === "receipt" && (
          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "var(--ink)" }}>
              <strong>Mode 1 Payment Receipt sample:</strong> Prove a single payment&apos;s exact amount without exposing the rest of your Vault.
            </span>
            <button type="button" className="btn-primary" style={{ padding: "6px 11px", fontSize: 12 }} disabled={busy} onClick={() => void runMode1ReceiptDemo()}>
              Verify Mode 1 receipt sample
            </button>
          </div>
        )}

        {initialSample === "portfolio-sol-usdc" && (
          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "var(--ink)" }}>
              <strong>Dual-asset reserve sample:</strong> Prove SOL and USDC reserve thresholds independently in 0 Solana transactions.
            </span>
            <button
              type="button"
              className="btn-primary"
              style={{ padding: "6px 11px", fontSize: 12 }}
              disabled={busy}
              onClick={() => void runDualAssetSample()}
            >
              Run dual-asset sample (20 SOL + 10k USDC)
            </button>
          </div>
        )}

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
              disabled={assetOptions.length === 0}
              onChange={(e) => {
                setSelectedAssetKey(e.target.value);
                setThresholdDirty(false);
              }}
              style={{ ...INPUT_STYLE, flex: "1 1 200px", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
            >
              {!activeAsset && (
                <option value="">{sampleSymbol ? `${sampleSymbol} · sample only` : "Loading wallet & cluster assets…"}</option>
              )}
              {ownedAssets.length > 0 && (
                <optgroup label="Your Wallet & Shielded Vault">
                  {ownedAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {tokenLabel(a)} {!a.isNativeSol ? `(${a.shortMint})` : "— Native Solana"}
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
                      {tokenLabel(a)} {!a.isNativeSol ? `(${a.shortMint})` : "— Native Solana"}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            {activeAsset && maxProvableLive > 0n && (
              <button
                type="button"
                className="btn-secondary"
                style={{ whiteSpace: "nowrap", fontSize: 12, padding: "8px 11px" }}
                onClick={() => {
                  setMinThresholdInput(formatTokenAmount(maxProvableLive, activeAsset.decimals, activeAsset.decimals));
                  setThresholdDirty(true);
                }}
              >
                Use live max ({formatCompactBalance(maxProvableLive, activeAsset.decimals, 6)} {tokenLabel(activeAsset)})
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
              Minimum {activeAsset ? tokenLabel(activeAsset) : sampleSymbol ?? "asset"} threshold (exact balance hidden)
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
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
              Verification cadence{durationPreset === "once" ? " (locked to Once for one-time access)" : ""}
            </span>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 6 }}>
              {(
                [
                  ["once", "Once"],
                  ["daily", "Once daily"],
                  ["max3", "Max 3 checks"],
                ] as const
              ).map(([id, label]) => {
                const disabled = durationPreset === "once" && id !== "once";
                return (
                  <button
                    key={id}
                    type="button"
                    disabled={disabled}
                    title={disabled ? "Select a multi-use permission duration above to enable recurring checks" : undefined}
                    className={effectiveCadencePreset === id ? "btn-primary" : "btn-secondary"}
                    style={{ padding: "8px 8px", fontSize: 12.5, opacity: disabled ? 0.45 : 1 }}
                    onClick={() => setCadencePreset(id)}
                  >
                    {label}
                  </button>
                );
              })}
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

        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {isLiveBacked ? (
            <>
              <button
                type="button"
                className="btn-primary"
                disabled={busy}
                onClick={() => void runApproveAndVerify()}
                style={{ flex: "1 1 200px", justifyContent: "center", padding: "12px 16px", fontSize: 14 }}
              >
                {busy ? (
                  <>
                    <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying…
                  </>
                ) : (
                  <>
                    <ShieldCheck size={15} /> Prove my live balance
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={busy}
                ref={sampleAction}
                onClick={trySample}
                style={{ padding: "12px 14px", fontSize: 13 }}
              >
                Try sample
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn-primary"
              disabled={busy}
              ref={sampleAction}
              onClick={trySample}
              style={{ width: "100%", justifyContent: "center", padding: "12px 16px", fontSize: 14 }}
            >
              {busy ? (
                <>
                  <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying sample…
                </>
              ) : (
                <>
                  <ShieldCheck size={15} /> Try sample proof (offline fixture)
                </>
              )}
            </button>
          )}
        </div>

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
            Click <strong style={{ color: "var(--ink)" }}>Prove my live balance</strong> (or{" "}
            <strong style={{ color: "var(--ink)" }}>Try sample proof</strong>) to generate a real zero-knowledge proof
            in your browser bound to your exact recipient, purpose, cadence, and validity window—then test replay,
            expiration, wrong recipient, post-spend invalidation, and revocation live.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div
              ref={sampleReport}
              tabIndex={-1}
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
                Threshold: &ge; {formatThresholdDisplay(activeResult.grant.minAmount, activeResult.decimals, activeResult.assetSymbol)} ·{" "}
                {activeResult.proofBytesLen.toLocaleString()} B proof · {activeResult.proveMs.toFixed(1)} ms locally
              </div>
              <div
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: 11.5,
                  marginTop: 3,
                  color: "var(--muted)",
                  overflowWrap: "anywhere",
                }}
              >
                Token mint:{" "}
                {activeResult.grant.mint === "11111111111111111111111111111111" ? "Native SOL" : activeResult.grant.mint} ·
                Addressed to: {activeResult.grant.recipient} · Purpose: {activeResult.grant.purpose} · Accepted until{" "}
                {new Date(activeResult.presentation.request.expiresAtSec * 1000).toISOString().replace(".000Z", "Z")}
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
          by cooperating verifiers. Once you revoke, this wallet stops answering new requests; a verifier stops accepting
          proofs once it records the revocation. Already-copied proofs remain mathematically verifiable against their
          historical snapshot, which is why Audren never shares your permanent viewing key for temporary checks.
        </p>

        {receiptResult && (
          <div
            style={{
              padding: "11px 13px",
              borderRadius: 4,
              border: receiptResult.ok ? "1px solid var(--vault-rule)" : "1px solid var(--vermilion)",
              background: receiptResult.ok ? "var(--vault-tint)" : "var(--vermilion-tint)",
              color: receiptResult.ok ? "var(--ink)" : "var(--vermilion)",
              fontSize: 12.5,
              lineHeight: 1.5,
            }}
          >
            {receiptResult.detail}
          </div>
        )}

        {wallet && ledger && shieldedNotes.length > 0 && (
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8, padding: "10px 12px", borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5 }}>
            <span>
              <strong>Multi-TX Selective Disclosure Bundle:</strong> Prove your live Vault notes against on-chain LeafPages in 0 txs without sharing any viewing key.
            </span>
            <button type="button" className="btn-secondary" disabled={busy} style={{ fontSize: 12, padding: "6px 11px" }} onClick={runMultiTxBundleDemo}>
              <ShieldCheck size={12} /> Verify live bundle ({Math.min(5, shieldedNotes.length)} note{Math.min(5, shieldedNotes.length) === 1 ? "" : "s"})
            </button>
          </div>
        )}

        <details style={{ borderTop: "1px solid var(--rule)", paddingTop: 14 }}>
          <summary style={{ cursor: "pointer", fontSize: 13, fontWeight: 600, color: "var(--ink)" }}>
            Try offline sample claims (synthetic)
          </summary>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
            {(() => {
              const sampleDec = activeAsset?.decimals ?? 9;
              const sampleSym = activeAsset ? tokenLabel(activeAsset) : "SOL";
              const sampleAtomic = safeSampleAtomic(20n, sampleDec);
              const sampleLabel = formatTokenAmount(sampleAtomic, sampleDec, Math.min(sampleDec, 6));
              return (
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={busy}
                  style={{ fontSize: 12.5, padding: "8px 12px" }}
                  onClick={() =>
                    runApproveAndVerify({
                      mint: activeAsset?.mint ?? WSOL_MINT,
                      symbol: sampleSym,
                      decimals: sampleDec,
                      isNativeSol: activeAsset?.isNativeSol ?? true,
                      thresholdAtomic: sampleAtomic,
                      recipientLabel: "Venue Eligibility Desk",
                      purposeLabel: "Minimum reserve check (sample fixture)",
                      forceSynthetic: true,
                    })
                  }
                >
                  {busy ? "Proving…" : `Sample ≥ ${sampleLabel} ${sampleSym} (fixture)`}
                </button>
              );
            })()}
            <button
              type="button"
              className="btn-secondary"
              disabled={busy}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={runMode1ReceiptDemo}
            >
              <Check size={12} /> Mode 1 Payment Receipt (fixture)
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={busy}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={runMultiTxBundleDemo}
            >
              <ShieldCheck size={12} /> {wallet && ledger && shieldedNotes.length > 0 ? "Multi-TX Disclosure Bundle (live)" : "Multi-TX Disclosure Bundle (fixture)"}
            </button>
          </div>
        </details>
      </div>
    </div>
      )}
      </div>
    </div>
  );
}
