"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  SAMPLE_PRESETS, U64_MAX, fitPurpose, formatThresholdDisplay, sampleMinimumInput, suggestedProofMinimum, createPermissionSample, createLivePermission,
  type PermissionSampleRequest, type LivePermissionRequest, type PermissionReport, type PortfolioRequest, type PortfolioReport,
  type CadencePreset, type DurationPreset, type ProofTtlPreset,
} from "@/lib/permission-checks";
import { useProofWorker } from "./useProofWorker";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  KeyRound,
  Loader2,
  SearchCheck,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  AudrenLedgerState,
  AudrenWallet,
  ContactChannelBook,
  MAX_PERMISSION_PURPOSE_BYTES,
  RedundantForestClient,
  SolanaRpcClient,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  digestFromSeed,
  bytesToHex,
  digestToBytes,
  formatTokenAmount,
  hashNoteU64,
  hashPk,
  lookupWellKnownToken,
  readAssetVaults,
  selectSpendableNotes,
  shortMintLabel,
  verifyPaymentReceipt,
  verifySelectiveDisclosureBundle,
  type AudrenInputWitness,
  type DigestKb,
  type RecoveredNote,
} from "@audren-xyz/sdk";
import { NATIVE_SOL_ASSET_KEY, assetsByNoteId, proofAssetChoice, sampleAssetVaults, tokenLabel, vaultMint, type DiscoveredAsset } from "@/lib/asset-discovery";
import { syncLedgerAboveFloor } from "@/lib/ledger-floor";
import { AUDREN } from "@/lib/protocol";
import { readVaultNotes, unfinishedScanHint, type VaultNotes } from "@/lib/vault-scan";
import { getVaultStorage } from "@/lib/vault-storage";
import { largestTwoTotal } from "@/lib/note-quotes";
import { parseStrictWebAmount } from "@/lib/withdrawal-plan";
import { checkAmount, formatBalance } from "@/lib/wallet-input";
import { scopeOf } from "@/lib/operation-scope";
import { fieldFeedback, FieldError, MintField, useScopedState } from "./WalletField";
import {
  assetIdForToken,
  isDisplayableBalance,
  randomBytes,
  sortAssetsForDisplay,
  yieldToPaint,
  type ClusterId,
  type SavedOutgoingReceiptRecord,
  type VaultReadStatus,
} from "./demo-types";
import { AuditorVerifierPanel, ShareTxAuditPanel, useShareDraft } from "./DemoDisclosureViews";

export type PermissionsSubView = "share" | "verify" | "balance";

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

function safeSampleAtomic(preferredWhole: bigint, decimals: number): bigint {
  const safeMax = U64_MAX / 2n;
  const scale = 10n ** BigInt(Math.max(0, Math.min(decimals, 18)));
  const wanted = preferredWhole * scale;
  if (wanted > 0n && wanted <= safeMax) return wanted;
  // For high-decimal (17–18 dec) mints, pick the largest clean whole unit (or 10^12 atomic) <= safeMax
  if (scale <= safeMax) return scale;
  return 10n ** 12n;
}

function createPermissionWorker() {
  return new Worker(new URL("./permission.worker.ts", import.meta.url));
}

function createLivePermissionWorker() {
  return new Worker(new URL("./live-permission.worker.ts", import.meta.url));
}

export function DemoPermissionsView(props: {
  cluster: ClusterId;
  rpc: SolanaRpcClient;
  wallet: AudrenWallet | null;
  /** Why this Vault's address and viewing keys are not handed out yet, or `null` (see `lib/seed-gate.ts`). */
  keysRefusal: string | null;
  ledger: AudrenLedgerState | null;
  publicBalanceReady: boolean;
  vaultStatus: VaultReadStatus;
  onVaultRead: (state: AudrenLedgerState, recovered: VaultNotes) => void;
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
  onAddCustomMint: (mint: string, onReady: (key: string) => void) => Promise<boolean>;
  onSaveRecoveredOutgoing: (recs: SavedOutgoingReceiptRecord[]) => { persisted: boolean; error?: string; leftOut: number };
  onSwitchCluster?: (next: ClusterId) => void;
  initialSample?: string | null;
}) {
  const {
    cluster,
    rpc,
    wallet,
    keysRefusal,
    ledger: lastLedger,
    publicBalanceReady,
    vaultStatus,
    onVaultRead,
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
  } = props;
  // A failed refresh shouldn't discard receipt history or present an old
  // balance as live. Only the Share panel may use the last available snapshot.
  const ledger = vaultStatus === "ready" ? lastLedger : null;
  const shareDraft = useShareDraft();
  const preset = initialSample && Object.hasOwn(SAMPLE_PRESETS, initialSample) ? SAMPLE_PRESETS[initialSample] : null;

  // The vaults of every listed token, also when one is checked: the list is public, the token this Vault holds is not.
  const readListedVaults = () => readAssetVaults(rpc, { programId: AUDREN.programId, mints: discoveredAssets.map(vaultMint) });

  // Dynamic asset list: NEVER hardcode SOL/USDC — derive from connected wallet, shielded notes, and cluster catalog!
  const assetOptions = useMemo(() => {
    const out: Array<DiscoveredAsset & { shieldedBalance: bigint }> = [];
    const noteAssets = assetsByNoteId(discoveredAssets);
    for (const a of discoveredAssets) {
      let shieldedBalance = 0n;
      for (const n of shieldedNotes) {
        if (n.amount > 0n && noteAssets.get(n.assetId) === a) shieldedBalance += n.amount;
      }
      out.push({ ...a, shieldedBalance });
    }
    return sortAssetsForDisplay(out);
  }, [discoveredAssets, shieldedNotes]);

  const [selectedAssetKey, setSelectedAssetKey] = useState<string | null>(null);
  const usdcMint = cluster === "devnet" ? USDC_MINT_DEVNET : USDC_MINT;
  const presetKey = !preset ? null : preset.preferAsset === "usdc" ? usdcMint : NATIVE_SOL_ASSET_KEY;
  const { key: proofAssetKey, asset: activeAsset } = proofAssetChoice(assetOptions, selectedAssetKey, presetKey);

  // Only the currency the user picked can back a sample. A missing custom
  // token must never turn a typed minimum into the same number of SOL.
  const offlineToken = !activeAsset && proofAssetKey === usdcMint ? lookupWellKnownToken(usdcMint, cluster) : undefined;
  const sampleAsset = activeAsset ?? (offlineToken
    ? { ...offlineToken, isNativeSol: false }
    : proofAssetKey === NATIVE_SOL_ASSET_KEY ? { mint: WSOL_MINT, symbol: "SOL", decimals: 9, isNativeSol: true } : null);
  const sampleSymbol = sampleAsset?.symbol;
  const missingAsset = !sampleAsset;
  const proofLedger = activeAsset?.detailsUnavailable ? null : ledger;
  const vaultNotice = missingAsset
    ? `${shortMintLabel(proofAssetKey)} is unavailable. Add the mint again or choose another token to continue.`
    : activeAsset?.detailsUnavailable && vaultStatus === "ready"
      ? "Retry token sync before proving your live balance. Offline samples are still available."
    : {
        unavailable: "Your live balance is unavailable. Retry sync or try an offline sample.",
        locked: "Open your Vault to prove a live balance, or try an offline sample.",
        syncing: "Checking your Vault balance… You can try an offline sample while you wait.",
        ready: null,
      }[vaultStatus];
  function trySample() {
    void runApproveAndVerify({ forceSynthetic: true });
  }

  // Choosing a token for a sample says nothing about who owns it.
  const { ownedAssets, otherAssets } = useMemo(() => {
    const ownedAssets: typeof assetOptions = [];
    const otherAssets: typeof assetOptions = [];
    for (const asset of assetOptions) {
      const inVault = vaultStatus === "ready" && asset.shieldedBalance > 0n;
      const inWallet = publicBalanceReady && !asset.balanceUnavailable && isDisplayableBalance(asset.publicBalance, asset.decimals);
      (inVault || inWallet ? ownedAssets : otherAssets).push(asset);
    }
    return { ownedAssets, otherAssets };
  }, [assetOptions, vaultStatus, publicBalanceReady]);

  const [recipient, setRecipient] = useState(() => preset?.recipient ?? "Institutional Desk");
  const [purpose, setPurpose] = useState(() => preset?.purpose ?? "Trading eligibility");
  const [purposeCut, setPurposeCut] = useState(false);
  const [typedMinimum, setTypedMinimum] = useScopedState<string | null>(proofAssetKey, null);
  const [snapshotKind, setSnapshotKind] = useState<"live" | "historical">("live");
  const [durationPreset, setDurationPreset] = useState<DurationPreset>(() => preset?.duration ?? "30d");
  const [cadencePreset, setCadencePreset] = useState<CadencePreset>(() => preset?.cadence ?? "daily");
  const [ttlPreset, setTtlPreset] = useState<ProofTtlPreset>("5m");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<(PermissionReport & { terms: string; trigger?: "lower" }) | null>(null);
  const requestSeq = useRef(0);
  const sampleFallback = useMemo(() => createPermissionSample(), []);
  const liveFallback = useMemo(() => createLivePermission(), []);
  type SampleReport = PermissionReport | PortfolioReport | null;
  const { run: runSample } = useProofWorker<PermissionSampleRequest | PortfolioRequest, SampleReport>(
    createPermissionWorker, sampleFallback, () => null, false,
  );
  const { run: runLive, retire: retireLive } = useProofWorker<LivePermissionRequest, PermissionReport | null>(
    createLivePermissionWorker, liveFallback.evaluate, () => null, false,
  );
  const [sampleBusy, setSampleBusy] = useState(false);
  const [portfolioBusy, setPortfolioBusy] = useState(false);
  const [portfolioResult, setPortfolioResult] = useState<(PortfolioReport & { terms: string }) | null>(null);
  const [revoking, setRevoking] = useState(false);

  // A previous Add request may finish after the user edits the terms or
  // completes a proof. Discovery can update the list, never the newer draft.
  const mintChoiceSeq = useRef(0);
  useLayoutEffect(() => {
    mintChoiceSeq.current++;
  }, [subView, selectedAssetKey, typedMinimum, recipient, purpose, snapshotKind, durationPreset, cadencePreset, ttlPreset, busy, revoking]);

  function chooseProofAsset(key: string) {
    mintChoiceSeq.current++;
    setSelectedAssetKey(key);
    setError(null);
  }

  // Only the open live result can be revoked. Release its witnesses as soon
  // as it is replaced, dismissed or revoked. Unmount also terminates the worker.
  useEffect(() => {
    if (busy || revoking || (activeResult?.sourceLabel === "live_vault" && !activeResult.revoked)) return;
    retireLive();
    liveFallback.clear();
  }, [activeResult, busy, revoking, retireLive, liveFallback]);

  async function checkSample(request: PermissionSampleRequest) {
    const report = await new Promise<SampleReport>((resolve) => runSample(request, resolve));
    if (!report || !("requestId" in report) || report.requestId !== request.id || report.sourceLabel !== "synthetic_fixture") {
      throw new Error("The local example could not finish. Run the sample again. No funds moved.");
    }
    return report;
  }

  async function checkLive(request: LivePermissionRequest) {
    const report = await new Promise<PermissionReport | null>((resolve) => runLive(request, resolve));
    if (!report || report.requestId !== request.id || report.sourceLabel !== "live_vault") {
      throw new Error("The live check could not finish on this device. Refresh your Vault and try again. No funds moved.");
    }
    return report;
  }
  const [receiptResult, setReceiptResult] = useState<{ ok: boolean; detail: string } | null>(null);

  const sampleAction = useRef<HTMLButtonElement>(null);
  const lowerSampleAction = useRef<HTMLButtonElement>(null);
  const liveAction = useRef<HTMLButtonElement>(null);
  const sampleReport = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!activeResult || activeResult.revoked) return;
    const report = sampleReport.current;
    const button = activeResult.sourceLabel === "live_vault" ? liveAction.current
      : activeResult.trigger === "lower" ? lowerSampleAction.current : sampleAction.current;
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

  // A failed refresh leaves the suggested minimum intact. Only a current
  // read can enable Use live max or a proof from the Vault.
  const hasVaultRead = !!lastLedger && (vaultStatus === "ready" || vaultStatus === "unavailable");
  const lastProvable = useMemo(() => {
    if (!activeAsset || !hasVaultRead) return 0n;
    const noteAssets = assetsByNoteId(assetOptions);
    const matching = shieldedNotes.filter((n) => noteAssets.get(n.assetId)?.assetKey === activeAsset.assetKey);
    return matching.length > 0 ? largestTwoTotal(matching) : 0n;
  }, [activeAsset, assetOptions, shieldedNotes, hasVaultRead]);
  const maxProvableLive = proofLedger ? lastProvable : 0n;

  const thresholdDecimals = sampleAsset?.decimals ?? 9;
  const { suggestedMinimum, defaultMinimumInput } = useMemo(() => {
    const amount = suggestedProofMinimum(lastProvable);
    return {
      suggestedMinimum: amount,
      defaultMinimumInput: amount > 0n ? formatTokenAmount(amount, thresholdDecimals) : sampleMinimumInput(thresholdDecimals),
    };
  }, [lastProvable, thresholdDecimals]);
  const effectiveThresholdInput = typedMinimum ?? (preset && proofAssetKey === presetKey
    ? preset.threshold : defaultMinimumInput);
  const threshold = useMemo(
    () => checkAmount(missingAsset ? "" : effectiveThresholdInput, thresholdDecimals),
    [missingAsset, effectiveThresholdInput, thresholdDecimals],
  );
  const parsedThreshold = activeAsset ? threshold.amount : 0n;

  function pinMinimum(value?: string) {
    // Editing the recipient or duration before the first Vault read does
    // not choose the sample's currency or amount. Explicit inputs always win.
    if (value === undefined && !hasVaultRead) return;
    chooseProofAsset(proofAssetKey);
    setTypedMinimum(value ?? effectiveThresholdInput);
  }

  const liveSelectionResult = useMemo(() => {
    if (!activeAsset || !wallet || !proofLedger || parsedThreshold <= 0n || activeAsset.shieldedBalance <= 0n) return null;
    const aid = assetIdForToken(activeAsset.mint, activeAsset.isNativeSol);
    return selectSpendableNotes(shieldedNotes, aid, parsedThreshold);
  }, [activeAsset, wallet, proofLedger, parsedThreshold, shieldedNotes]);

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
  const fullBalanceMinimum = isLiveBacked && parsedThreshold === activeAsset?.shieldedBalance;
  const effectiveCadencePreset: CadencePreset = durationPreset === "once" ? "once" : cadencePreset;

  // Never present a completed proof as the answer to another request. This
  // also covers changes during a run and automatic asset or balance refreshes.
  const terms = JSON.stringify([
    cluster, proofAssetKey, effectiveThresholdInput, recipient, purpose,
    snapshotKind, durationPreset, effectiveCadencePreset, ttlPreset,
  ]);
  // A live proof is also about one wallet: it does not stand for the balance of the next one.
  const liveTerms = scopeOf(terms, wallet && bytesToHex(digestToBytes(wallet.ownerPk)));
  if (activeResult && activeResult.terms !== (activeResult.sourceLabel === "live_vault" ? liveTerms : terms)) setActiveResult(null);
  const portfolioTerms = JSON.stringify([cluster, recipient, purpose]);
  if (portfolioResult && portfolioResult.terms !== portfolioTerms) setPortfolioResult(null);

  async function runApproveAndVerify(overrideOpts?: {
    mint?: string;
    symbol?: string;
    decimals?: number;
    isNativeSol?: boolean;
    thresholdAtomic?: bigint;
    recipientLabel?: string;
    purposeLabel?: string;
    forceSynthetic?: boolean;
    trigger?: "lower";
  }) {
    if (busy || revoking || !sampleAsset) return;
    // Discovery can finish while the worker is proving. From this click onward,
    // these are the user's chosen terms, even if the suggested minimum changes.
    pinMinimum(effectiveThresholdInput);
    setBusy(true);
    setSampleBusy(Boolean(overrideOpts?.forceSynthetic));
    setError(null);
    setActiveResult(null);
    setReceiptResult(null);
    setPortfolioResult(null);
    retireLive();
    liveFallback.clear();
    await yieldToPaint();
    try {
      const targetAsset = overrideOpts?.mint
        ? {
            mint: overrideOpts.mint,
            symbol: overrideOpts.symbol ?? shortMintLabel(overrideOpts.mint),
            decimals: overrideOpts.decimals ?? 6,
            isNativeSol: overrideOpts.isNativeSol ?? false,
          }
        : {
            mint: sampleAsset.mint, symbol: activeAsset ? tokenLabel(activeAsset) : sampleAsset.symbol,
            decimals: sampleAsset.decimals, isNativeSol: Boolean(sampleAsset.isNativeSol),
          };

      const minAmount =
        overrideOpts?.thresholdAtomic ??
        parseStrictWebAmount(effectiveThresholdInput, targetAsset.decimals);
      if (minAmount <= 0n) throw new Error("Minimum threshold must be greater than 0.");

      const rec = (overrideOpts?.recipientLabel ?? recipient).trim() || "Authorized Verifier";
      const purp = (overrideOpts?.purposeLabel ?? purpose).trim() || "Balance verification";

      const nowSec = Math.floor(Date.now() / 1000);

      const options = {
        cluster, targetAsset, minAmount, rec, purp, nowSec,
        durationPreset, effectiveCadencePreset, ttlPreset, snapshotKind,
      };
      if (overrideOpts?.forceSynthetic) {
        const checked = await checkSample({ kind: "prove", id: ++requestSeq.current, options });
        setActiveResult({ ...checked, terms, trigger: overrideOpts.trigger });
        return;
      }

      if (!wallet || !proofLedger) throw new Error("Refresh your Vault before proving a live balance.");
      // When proving live holdings, refresh ledger state and chain slot together so roots,
      // IMT shards, and slot come from one consistent live snapshot.
      const aid = assetIdForToken(targetAsset.mint, targetAsset.isNativeSol);
      const [freshLedger, liveSlot, assetVaults] = await Promise.all([
        syncLedgerAboveFloor(rpc, { storage: getVaultStorage(), cluster, programId: AUDREN.programId }),
        rpc.getSlot("confirmed"),
        readListedVaults(),
      ]);
      const freshRec = readVaultNotes(wallet, freshLedger);
      onVaultRead(freshLedger, freshRec);
      const liveSel = selectSpendableNotes(freshRec.unspent, aid, minAmount);
      if (!liveSel.ok) {
        throw new Error(
          liveSel.needsConsolidation
            ? `Your live ${targetAsset.symbol} balance spans 3+ notes. Lower the threshold to at most the top 2 notes, or combine notes in Private Send first.`
            : `Your live Vault holds less than ${formatThresholdDisplay(minAmount, targetAsset.decimals, targetAsset.symbol)}. Lower the threshold or click "Try sample proof" instead.${unfinishedScanHint(freshRec)}`,
        );
      }
      const slot = BigInt(liveSlot);
      const sourceDetail = `Verified against your Vault at Solana slot #${slot.toString()}. The verifier sees the minimum you set. Any amount above it stays private.`;
      const forestRoots = freshLedger.forest.forestRoots();
      const forestBasePos = freshLedger.forest.forestBasePos();
      const forestSeq = freshLedger.forest.nextSeq;
      const n1 = liveSel.selected[0];
      const in1 = freshLedger.forest.witnessFor(
        n1.ephemSpendSk ?? wallet.spendSk,
        n1.ephemNk ?? wallet.nk,
        n1.rho,
        n1.amount,
        n1.assetId,
        n1.globalPos,
      );
      let in2: AudrenInputWitness | undefined;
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
      const checked = await checkLive({
        kind: "prove", id: ++requestSeq.current, options,
        source: { sourceDetail, forestRoots, forestBasePos, forestSeq, spentNullifiers: freshLedger.spentNullifiers, in1, in2, slot, assetVaults },
      });
      setActiveResult({ ...checked, terms: liveTerms });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setSampleBusy(false);
    }
  }

  async function handleRevokeActiveGrant() {
    if (busy || revoking || !activeResult || activeResult.revoked) return;
    setRevoking(true);
    setError(null);
    try {
      const request = { kind: "revoke" as const, id: activeResult.requestId };
      const next = activeResult.sourceLabel === "live_vault" ? await checkLive(request) : await checkSample(request);
      setActiveResult((prev) => prev === activeResult ? { ...activeResult, ...next } : prev);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Revocation could not be verified.");
    } finally {
      setRevoking(false);
    }
  }

  function runMode1ReceiptDemo() {
    setError(null);
    const demoW = AudrenWallet.fromSeed(randomBytes(32));
    if (!sampleAsset) return;
    const asset = sampleAsset;
    const aid = assetIdForToken(asset.mint, asset.isNativeSol);
    const amt = safeSampleAtomic(420n, asset.decimals);
    const amtDisplay = formatTokenAmount(amt, asset.decimals);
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
      mint: vaultMint(asset),
    });
    const ok = verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(cm), assetVaults: sampleAssetVaults([receipt.mint]) });
    setReceiptResult({
      ok: ok.ok,
      detail: ok.ok
        ? `Offline synthetic sample: Mode 1 Payment Receipt verified for ${amtDisplay} ${tokenLabel(asset)} at forest pos #${pos}. The receipt shows no balance and no other note.`
        : `Verification failed: ${ok.reason ?? "mismatch"}`,
    });
  }

  async function runMultiTxBundleDemo() {
    if (busy || revoking) return;
    setError(null);
    // If user has live synced Vault notes + ledger, verify a real multi-note Selective Disclosure Bundle against live LeafPages!
    if (wallet && ledger && shieldedNotes.length > 0) {
      const resolvedEntries: Array<{ note: RecoveredNote; mint: string }> = [];
      let skippedUnknownMints = 0;
      const noteAssets = assetsByNoteId(assetOptions);
      for (const n of shieldedNotes) {
        const matched = noteAssets.get(n.assetId);
        if (!matched) {
          skippedUnknownMints += 1;
          continue;
        }
        resolvedEntries.push({
          note: n,
          mint: vaultMint(matched),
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
      setBusy(true);
      setReceiptResult(null);
      let assetVaults: Awaited<ReturnType<typeof readListedVaults>>;
      try {
        assetVaults = await readListedVaults();
      } catch {
        setError("The token accounts of the pool could not be read from Solana, so these receipts were not checked. No funds moved. Try again.");
        return;
      } finally {
        setBusy(false);
      }
      const trust = { ledger, assetVaults, expectedCluster: cluster, expectedProgramId: AUDREN.programId };
      const vOk = verifySelectiveDisclosureBundle(bundle, trust);
      const vDup = verifySelectiveDisclosureBundle(
        createSelectiveDisclosureBundle({ label: "Dup Check", receipts: [receipts[0], receipts[0]] }),
        trust,
      );
      const mintSummary = Object.entries(vOk.totalsByMint)
        .map(([mint, tot]) => {
          const matched = assetOptions.find((a) => vaultMint(a) === mint);
          return matched ? `${formatBalance(tot, matched.decimals)} ${tokenLabel(matched)}` : `${tot.toString()} units`;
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
    if (!sampleAsset) return;
    const asset = sampleAsset;
    const aid = assetIdForToken(asset.mint, asset.isNativeSol);
    const mintStr = vaultMint(asset);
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
    const trust = { ledger: synthLedger, assetVaults: sampleAssetVaults([mintStr]) };
    const vOk = verifySelectiveDisclosureBundle(bundle, trust);
    const vDup = verifySelectiveDisclosureBundle(
      createSelectiveDisclosureBundle({ label: "Dup Attack", receipts: [receipts[0], receipts[0]] }),
      trust,
    );
    const total = vOk.totalsByMint[mintStr] ?? 0n;
    setReceiptResult({
      ok: vOk.ok && !vDup.ok,
      detail: vOk.ok && !vDup.ok
        ? `Offline synthetic sample: Multi-TX Selective Disclosure Bundle verified 3 invoices totaling ${formatBalance(total, asset.decimals)} ${tokenLabel(asset)} (0 viewing keys shared, 0 Solana txs; duplicate-receipt inflation rejected).`
        : `Bundle verification failed: ${vOk.reason ?? "mismatch"}`,
    });
  }

  async function runDualAssetSample() {
    if (busy || revoking) return;
    setBusy(true);
    setPortfolioBusy(true);
    setError(null);
    setActiveResult(null);
    setReceiptResult(null);
    setPortfolioResult(null);
    retireLive();
    liveFallback.clear();
    try {
      const report = await new Promise<SampleReport>((resolve) => {
        runSample({ kind: "portfolio", cluster, recipient, purpose }, resolve);
      });
      if (!report || !("detail" in report)) throw new Error("The offline check could not finish. Run the sample again.");
      setPortfolioResult({ ...report, terms: portfolioTerms });
    } catch (e) {
      setPortfolioResult({ ok: false, detail: e instanceof Error ? e.message : String(e), terms: portfolioTerms });
    } finally {
      setBusy(false);
      setPortfolioBusy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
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
              label: "Share receipts",
              hint: "Choose one payment or several",
              icon: <KeyRound size={14} aria-hidden="true" />,
            },
            {
              id: "verify" as const,
              label: "Check a receipt",
              hint: "Try a sample or check a view key",
              icon: <SearchCheck size={14} aria-hidden="true" />,
            },
            {
              id: "balance" as const,
              label: "Prove a balance",
              hint: "Show you meet a minimum",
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
              <strong>Single-payment receipt sample:</strong> Verify a single payment&apos;s exact amount without showing your balance or private payments.
            </span>
            <button type="button" className="btn-primary" style={{ padding: "6px 11px", fontSize: 12 }} disabled={busy || missingAsset} onClick={() => void runMode1ReceiptDemo()}>
              Verify receipt sample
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
          draft={shareDraft}
          cluster={cluster}
          rpc={rpc}
          wallet={wallet}
          keysRefusal={keysRefusal}
          ledger={lastLedger}
          vaultStatus={vaultStatus}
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
          keysRefusal={keysRefusal}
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
      <fieldset className="proof-settings" disabled={busy || revoking} aria-busy={busy || revoking} aria-label="Balance proof settings"
        onChangeCapture={() => setError(null)}
        style={{
          margin: 0,
          minWidth: 0,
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
          <strong style={{ fontSize: 15, fontWeight: 600 }}>Test a proof-of-funds permission</strong>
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
          {!vaultNotice && <strong>
            {isLiveBacked
              ? "Live Vault:"
              : parsedThreshold <= 0n && activeAsset && activeAsset.shieldedBalance > 0n
                ? "Enter a positive amount:"
                : needsNoteConsolidation
                  ? "Combine notes first:"
                  : "Sample mode:"}
          </strong>}{" "}
          {isLiveBacked
            ? `Backed by ${formatBalance(liveEligibleSelection!.totalSelected, activeAsset!.decimals)} ${tokenLabel(activeAsset!)} across ${liveEligibleSelection!.selected.length} note${liveEligibleSelection!.selected.length === 1 ? "" : "s"}${activeAsset!.shieldedBalance > liveEligibleSelection!.totalSelected ? ` (of ${formatBalance(activeAsset!.shieldedBalance, activeAsset!.decimals)} total in your Vault; up to 2 largest notes = ${formatBalance(maxProvableLive, activeAsset!.decimals)} provable in one proof)` : ""}. The verifier sees the minimum you set. Any amount above it stays private.`
            : vaultNotice
              ? vaultNotice
            : !activeAsset && sampleSymbol
              ? `Use sample ${sampleSymbol} while wallet data is unavailable. This check does not use a live balance.`
            : parsedThreshold <= 0n && activeAsset && activeAsset.shieldedBalance > 0n
              ? `Enter a threshold greater than 0 (up to ${formatBalance(maxProvableLive, activeAsset.decimals)} ${tokenLabel(activeAsset)} provable right now; pick a round number below your full balance so your exact total stays hidden).`
            : needsNoteConsolidation && activeAsset
              ? `Your ${formatBalance(activeAsset.shieldedBalance, activeAsset.decimals)} ${tokenLabel(activeAsset)} spans 3+ notes (max 2-note proof right now: ${formatBalance(maxProvableLive, activeAsset.decimals)} ${tokenLabel(activeAsset)}). Lower the threshold to ${formatBalance(maxProvableLive, activeAsset.decimals)}, combine notes in Private Send, or try an offline sample.`
              : activeAsset && activeAsset.shieldedBalance > 0n
                ? `Threshold exceeds your provable ${tokenLabel(activeAsset)} (${formatBalance(maxProvableLive, activeAsset.decimals)} max right now${activeAsset.shieldedBalance > maxProvableLive ? ` of ${formatBalance(activeAsset.shieldedBalance, activeAsset.decimals)} total across 3+ notes` : ""}). Lower it to prove live holdings, or try a clearly labeled offline sample.`
                : `No shielded ${activeAsset ? tokenLabel(activeAsset) : "asset"} balance yet — you can try a clearly labeled offline sample now, or shield funds in Wallet to prove live holdings.`}
        </div>

        {initialSample === "receipt" && (
          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span style={{ color: "var(--ink)" }}>
              <strong>Single-payment receipt sample:</strong> Prove a single payment&apos;s exact amount without showing your balance or private payments.
            </span>
            <button type="button" className="btn-primary" style={{ padding: "6px 11px", fontSize: 12 }} disabled={busy || missingAsset} onClick={() => void runMode1ReceiptDemo()}>
              Verify receipt sample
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
              {portfolioBusy ? "Checking both sample balances…" : "Run dual-asset sample (20 SOL + 10k USDC)"}
            </button>
            {portfolioResult && (
              <div role={portfolioResult.ok ? "status" : "alert"} style={{ flexBasis: "100%", color: portfolioResult.ok ? "var(--vault)" : "var(--vermilion)" }}>
                {portfolioResult.detail}
              </div>
            )}
          </div>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 12 }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Recipient</span>
            <input name="permissionRecipient" type="text" value={recipient} onChange={(e) => { pinMinimum(); setRecipient(e.target.value); }} style={INPUT_STYLE} />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Purpose</span>
            <input name="permissionPurpose" type="text" value={purpose} onChange={(e) => {
              pinMinimum();
              const fits = fitPurpose(e.target.value);
              setPurpose(fits);
              setPurposeCut(fits !== e.target.value);
            }} aria-describedby={purposeCut ? "permission-purpose-limit" : undefined} style={INPUT_STYLE} />
            {purposeCut && (
              <span id="permission-purpose-limit" role="status" style={{ color: "var(--vermilion)" }}>
                The purpose is full: it holds up to {MAX_PERMISSION_PURPOSE_BYTES.toLocaleString("en-US")} bytes, about as many letters. The rest was left out.
              </span>
            )}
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
              onChange={(e) => chooseProofAsset(e.target.value)}
              style={{ ...INPUT_STYLE, flex: "1 1 200px", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
            >
              {!activeAsset && (
                <option value="" disabled>{sampleSymbol ? `${sampleSymbol} · sample only` : `${shortMintLabel(proofAssetKey)} · unavailable`}</option>
              )}
              {ownedAssets.length > 0 && (
                <optgroup label="Your Wallet & Shielded Vault">
                  {ownedAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {tokenLabel(a)} {!a.isNativeSol ? `(${a.shortMint})` : "— Native Solana"}
                      {vaultStatus === "ready" && a.shieldedBalance > 0n
                        ? ` · Vault ${formatBalance(a.shieldedBalance, a.decimals)}`
                        : ` · Wallet ${formatBalance(a.publicBalance, a.decimals)}`}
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
                style={{ maxWidth: "100%", overflowWrap: "anywhere", minHeight: 44, fontSize: 12, padding: "8px 11px" }}
                onClick={() => pinMinimum(formatTokenAmount(maxProvableLive, activeAsset.decimals, activeAsset.decimals))}
              >
                Use live max ({formatBalance(maxProvableLive, activeAsset.decimals)} {tokenLabel(activeAsset)})
              </button>
            )}
          </div>
          <MintField name="permissionCustomMint" add={(mint) => {
            const seq = ++mintChoiceSeq.current;
            return onAddCustomMint(mint, (key) => {
              if (seq === mintChoiceSeq.current) chooseProofAsset(key);
            });
          }} />
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12, alignItems: "end" }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>
              Minimum {activeAsset ? tokenLabel(activeAsset) : sampleSymbol ?? "asset"} threshold (verifier learns &ge; this minimum; excess stays hidden)
            </span>
            <input
              name="permissionMinThreshold"
              {...fieldFeedback("permissionMinThreshold", threshold.error)}
              {...(fullBalanceMinimum ? { "aria-describedby": "permission-minimum-notice" } : {})}
              type="text"
              inputMode="decimal"
              value={effectiveThresholdInput}
              disabled={missingAsset}
              onChange={(e) => {
                pinMinimum(e.target.value);
                setActiveResult(null);
              }}
              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
            />
            <FieldError name="permissionMinThreshold" error={threshold.error} />
          </label>
          <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
            <span style={{ color: "var(--muted)" }}>Snapshot</span>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
              {(["live", "historical"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={snapshotKind === k}
                  className={snapshotKind === k ? "btn-primary" : "btn-secondary"}
                  style={{ padding: "8px 11px", fontSize: 12.5 }}
                  onClick={() => { pinMinimum(); setSnapshotKind(k); }}
                >
                  {k === "live" ? "Live" : "Historical"}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <span style={{ fontSize: 12.5, color: "var(--muted)" }}>Permission duration</span>
          <div className="proof-duration-options">
            {(
              [
                ["once", "Once"],
                ["24h", "24 hours"],
                ["7d", "7 days"],
                ["30d", "30 days"],
                ["scheduled", "Starts tomorrow (simulated)"],
                ["until_revoked", "Until revoked"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={durationPreset === id}
                className={durationPreset === id ? "btn-primary" : "btn-secondary"}
                style={{ padding: "8px 8px", fontSize: 12.5 }}
                onClick={() => { pinMinimum(); setDurationPreset(id); }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
              How often can they check?{durationPreset === "once" ? " (One-time access)" : ""}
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
                    aria-pressed={effectiveCadencePreset === id}
                    className={effectiveCadencePreset === id ? "btn-primary" : "btn-secondary"}
                    style={{ padding: "8px 8px", fontSize: 12.5, opacity: disabled ? 0.45 : 1 }}
                    onClick={() => { pinMinimum(); setCadencePreset(id); }}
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
                  aria-pressed={ttlPreset === id}
                  className={ttlPreset === id ? "btn-primary" : "btn-secondary"}
                  style={{ padding: "8px 8px", fontSize: 12.5 }}
                  onClick={() => { pinMinimum(); setTtlPreset(id); }}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {fullBalanceMinimum && activeAsset && (
          <div id="permission-full-minimum" className="proof-minimum-note">
            <span role="status" id="permission-minimum-notice">
              The verifier sees this minimum. It equals your full {tokenLabel(activeAsset)} balance in this Vault.
            </span>
            {suggestedMinimum > 0n && suggestedMinimum < parsedThreshold && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  pinMinimum(defaultMinimumInput);
                  liveAction.current?.focus({ preventScroll: true });
                }}
              >
                Use {formatThresholdDisplay(suggestedMinimum, activeAsset.decimals, tokenLabel(activeAsset))} instead
              </button>
            )}
          </div>
        )}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {isLiveBacked ? (
            <>
              <button
                type="button"
                className="btn-primary"
                ref={liveAction}
                aria-describedby={fullBalanceMinimum ? "permission-minimum-notice" : undefined}
                disabled={busy || missingAsset || !threshold.amount}
                onClick={() => void runApproveAndVerify()}
                style={{ flex: "1 1 200px", justifyContent: "center", padding: "12px 16px", fontSize: 14 }}
              >
                {busy && !portfolioBusy && !sampleBusy ? (
                  <>
                    <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying…
                  </>
                ) : (
                  <>
                    <ShieldCheck size={15} />
                    <span style={{ overflowWrap: "anywhere" }}>
                      Prove my live balance{" "}
                      {activeAsset && (
                        <span style={{ display: "inline-block", maxWidth: "100%" }}>
                          ≥&nbsp;{formatThresholdDisplay(parsedThreshold, activeAsset.decimals, tokenLabel(activeAsset))}
                        </span>
                      )}
                    </span>
                  </>
                )}
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={busy || missingAsset || !threshold.amount}
                ref={sampleAction}
                onClick={trySample}
                style={{ padding: "12px 14px", fontSize: 13 }}
              >
                {sampleBusy ? "Proving sample…" : "Try sample"}
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn-primary"
              disabled={busy || missingAsset || !threshold.amount}
              ref={sampleAction}
              onClick={trySample}
              style={{ width: "100%", justifyContent: "center", padding: "12px 16px", fontSize: 14 }}
            >
              {sampleBusy ? (
                <>
                  <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying sample…
                </>
              ) : (
                <>
                  <ShieldCheck size={15} /> Try sample proof (offline)
                </>
              )}
            </button>
          )}
        </div>

        {error && (
          <div
            role="alert"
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
      </fieldset>

      {/* Local verification report */}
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
          <strong style={{ fontSize: 15, fontWeight: 600 }}>Proof result and local checks</strong>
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
            Click <strong style={{ color: "var(--ink)" }}>{isLiveBacked ? "Prove my live balance" : "Try sample proof"}</strong> to generate a real zero-knowledge proof
            in your browser bound to your chosen recipient, purpose, cadence, and validity window—then test replay,
            expiration, wrong recipient, post-spend invalidation, and revocation against a local verifier simulation
            (nothing is sent to an external party).
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div
              ref={sampleReport}
              role="status"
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
                    style={{ fontSize: 12.5, padding: "7px 10px" }}
                    disabled={busy || revoking}
                    onClick={() => void handleRevokeActiveGrant()}
                  >
                    {revoking ? "Checking…" : activeResult.sourceLabel === "synthetic_fixture" ? "Revoke sample permission" : "Revoke permission now"}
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
                {new Date(activeResult.expiresAtSec * 1000).toISOString().replace(".000Z", "Z")}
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
            <button type="button" className="btn-secondary" disabled={busy} style={{ fontSize: 12, padding: "6px 11px" }} onClick={() => void runMultiTxBundleDemo()}>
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
              if (!sampleAsset) return null;
              const sampleDec = sampleAsset.decimals;
              const sampleSym = activeAsset ? tokenLabel(activeAsset) : sampleAsset.symbol;
              const sampleAtomic = safeSampleAtomic(20n, sampleDec);
              const sampleLabel = formatTokenAmount(sampleAtomic, sampleDec);
              return (
                <button ref={lowerSampleAction}
                  type="button"
                  className="btn-secondary"
                  disabled={busy}
                  style={{ fontSize: 12.5, padding: "8px 12px" }}
                  onClick={() =>
                    runApproveAndVerify({
                      mint: sampleAsset.mint,
                      symbol: sampleSym,
                      decimals: sampleDec,
                      isNativeSol: Boolean(sampleAsset.isNativeSol),
                      thresholdAtomic: sampleAtomic,
                      recipientLabel: "Venue Eligibility Desk",
                      purposeLabel: "Minimum reserve check (sample fixture)",
                      trigger: "lower",
                      forceSynthetic: true,
                    })
                  }
                >
                  {sampleBusy ? "Proving…" : `Sample ≥ ${sampleLabel} ${sampleSym} (offline)`}
                </button>
              );
            })()}
            <button
              type="button"
              className="btn-secondary"
              disabled={busy || missingAsset}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={runMode1ReceiptDemo}
            >
              <Check size={12} /> Single-Payment Receipt (offline sample)
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={busy || (missingAsset && !(wallet && ledger && shieldedNotes.length))}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={() => void runMultiTxBundleDemo()}
            >
              <ShieldCheck size={12} /> {wallet && ledger && shieldedNotes.length > 0 ? "Multi-TX Disclosure Bundle (live)" : "Multi-TX Disclosure Bundle (offline sample)"}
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
