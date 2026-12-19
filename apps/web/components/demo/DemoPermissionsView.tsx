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
import {
  assetIdForToken,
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
  sourceLabel: "live_vault" | "synthetic_fixture";
  sourceDetail: string;
  assetSymbol: string;
  decimals: number;
  proveMs: number;
  proofBytesLen: number;
  checks: EnforcementCheck[];
  revoked: boolean;
}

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
}) {
  const { cluster, rpc, wallet, ledger, shieldedNotes, discoveredAssets, onAddCustomMint } = props;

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
    return found ?? assetOptions[0] ?? null;
  }, [assetOptions, selectedAssetKey]);

  const ownedAssets = useMemo(
    () => assetOptions.filter((a) => a.shieldedBalance > 0n || a.publicBalance > 0n),
    [assetOptions],
  );
  const otherAssets = useMemo(
    () => assetOptions.filter((a) => a.shieldedBalance === 0n && a.publicBalance === 0n),
    [assetOptions],
  );

  const [recipient, setRecipient] = useState("Institutional Desk");
  const [purpose, setPurpose] = useState("Trading eligibility");
  const [minThresholdInput, setMinThresholdInput] = useState("100");
  const [snapshotKind, setSnapshotKind] = useState<"live" | "historical">("live");
  const [durationPreset, setDurationPreset] = useState<DurationPreset>("30d");
  const [cadencePreset, setCadencePreset] = useState<CadencePreset>("daily");
  const [ttlPreset, setTtlPreset] = useState<ProofTtlPreset>("5m");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<ActivePermissionDemo | null>(null);
  const [receiptResult, setReceiptResult] = useState<{ ok: boolean; detail: string } | null>(null);

  // Determine whether the user's LIVE shielded Vault covers the requested threshold!
  const parsedThreshold = useMemo(() => {
    if (!activeAsset) return 0n;
    try {
      const v = parseTokenAmount(minThresholdInput.trim() || "0", activeAsset.decimals);
      return v > 0n ? v : 0n;
    } catch {
      return 0n;
    }
  }, [activeAsset, minThresholdInput]);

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
        parseTokenAmount(minThresholdInput.trim() || "1", targetAsset.decimals);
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
        in1 = ledger.forest.witnessFor(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.amount, n1.assetId, n1.globalPos);
        if (liveSel.selected.length === 2) {
          const n2 = liveSel.selected[1];
          in2 = ledger.forest.witnessFor(n2.ephemSpendSk ?? wallet.spendSk, n2.rho, n2.amount, n2.assetId, n2.globalPos);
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
        in1 = f.witnessFor(syntheticWallet.spendSk, rho, syntheticAmt, aid, pos);
        slot = 1n; // Offline synthetic fixture slot
        sourceLabel = "synthetic_fixture";
        sourceDetail = `Offline synthetic fixture (${formatTokenAmount(syntheticAmt, targetAsset.decimals, 4)} ${targetAsset.symbol} sample note — NOT your live wallet balance). Shield funds in Wallet to prove live holdings.`;
      }

      const nf1Pos = in1.basePos + in1.localPath;
      const nf1 = digestToBytes(hashNullifier(in1.spendSk, in1.rho, nf1Pos));
      const shardIds = new Set<number>([nf1[0]]);
      if (in2) {
        const nf2Pos = in2.basePos + in2.localPath;
        shardIds.add(digestToBytes(hashNullifier(in2.spendSk, in2.rho, nf2Pos))[0]);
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
        label: "Valid permissioned SmallWood+GKR proof accepted",
        passed: okVerdict.ok,
        detail: okVerdict.ok ? "Proof, threshold, IMT unspent witness, recipient & purpose verified." : `${okVerdict.code}: ${okVerdict.reason}`,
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
          label: "Post-spend replay against updated IMT rejected",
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

      // 6. Instant revocation blocks future requests
      controller.revokeGrant(grant.grantId, evalNowSec + 1);
      const afterRevoke = controller.answerRequest({
        grantId: grant.grantId,
        request: verifier.issueRequest({ grantId: grant.grantId, nowSec: evalNowSec + 2, snapshot }),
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
        label: "Revoked permission immediately stops future proofs",
        passed: !afterRevoke.ok && afterRevoke.code === "revoked",
        detail: !afterRevoke.ok ? `Rejected (${afterRevoke.code}): ${afterRevoke.reason}` : "Unexpectedly issued",
      });

      setActiveResult({
        grant,
        presentation: pres,
        sourceLabel,
        sourceDetail,
        assetSymbol: targetAsset.symbol,
        decimals: targetAsset.decimals,
        proveMs: pres.proof.proveMs ?? 0,
        proofBytesLen: pres.proof.proofBytes.length,
        checks,
        revoked: false,
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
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
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: 20, alignItems: "start" }}>
      {/* LEFT: Share proof of funds builder */}
      <div
        style={{
          background: "var(--paper)",
          border: "1px solid var(--rule)",
          borderRadius: 8,
          padding: 22,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
          <strong style={{ fontSize: 15 }}>Share proof of funds</strong>
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 11.5,
              padding: "3px 8px",
              borderRadius: 4,
              background: "var(--paper-alt, #f3f1eb)",
              border: "1px solid var(--rule)",
            }}
          >
            0 Solana txs
          </span>
        </div>

        <p style={{ fontSize: 13, color: "var(--ink-muted)", margin: 0, lineHeight: 1.55 }}>
          Separates <strong>snapshot time</strong>, <strong>proof expiration</strong>, and <strong>permission duration</strong> —
          without ever sharing your spending key or permanent viewing key.
        </p>

        {/* Explicit Data Source Indicator */}
        <div
          style={{
            padding: "8px 11px",
            borderRadius: 6,
            border: isLiveBacked ? "1px solid #1a7f4b" : "1px solid var(--rule)",
            background: isLiveBacked ? "rgba(26, 127, 75, 0.06)" : "var(--paper-alt, #f7f5f0)",
            fontSize: 12.5,
            color: "var(--ink)",
          }}
        >
          <strong>Data source:</strong>{" "}
          {isLiveBacked
            ? `Live Shielded Vault (${formatTokenAmount(liveEligibleSelection!.totalSelected, activeAsset!.decimals, 4)} ${activeAsset!.symbol} available — exact balance stays hidden)`
            : "Offline Synthetic Fixture (your live Vault does not hold this threshold yet — clearly marked on output)"}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
            <span style={{ color: "var(--ink-muted)" }}>Recipient</span>
            <input type="text" value={recipient} onChange={(e) => setRecipient(e.target.value)} style={INPUT_STYLE} />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
            <span style={{ color: "var(--ink-muted)" }}>Purpose</span>
            <input type="text" value={purpose} onChange={(e) => setPurpose(e.target.value)} style={INPUT_STYLE} />
          </label>
        </div>

        {/* Dynamic Asset Selector (Zero Hardcoded SOL/USDC Buttons!) */}
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <span style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>
            Asset (discovered dynamically from your connected wallet &amp; Vault, or paste any SPL / Token-2022 mint)
          </span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <select
              aria-label="Select asset for Proof Permission"
              value={activeAsset?.assetKey ?? ""}
              onChange={(e) => setSelectedAssetKey(e.target.value)}
              style={{ ...INPUT_STYLE, flex: "1 1 200px", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
            >
              {ownedAssets.length > 0 && (
                <optgroup label="Your Wallet &amp; Shielded Vault">
                  {ownedAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {a.symbol} — {a.name}
                      {a.shieldedBalance > 0n
                        ? ` (Vault: ${formatTokenAmount(a.shieldedBalance, a.decimals, 4)})`
                        : ` (Wallet: ${formatTokenAmount(a.publicBalance, a.decimals, 4)})`}
                    </option>
                  ))}
                </optgroup>
              )}
              {otherAssets.length > 0 && (
                <optgroup label={ownedAssets.length > 0 ? "Other Cluster Assets" : "Cluster Assets"}>
                  {otherAssets.map((a) => (
                    <option key={a.assetKey} value={a.assetKey}>
                      {a.symbol} — {a.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            {activeAsset && activeAsset.shieldedBalance > 0n && (
              <button
                type="button"
                className="btn-secondary"
                style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 10px" }}
                onClick={() => setMinThresholdInput(formatTokenAmount(activeAsset.shieldedBalance, activeAsset.decimals, 6))}
              >
                Use live Vault ({formatTokenAmount(activeAsset.shieldedBalance, activeAsset.decimals, 4)} {activeAsset.symbol})
              </button>
            )}
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <input
              type="text"
              value={customMintInput}
              onChange={(e) => setCustomMintInput(e.target.value)}
              placeholder="Or add any SPL / Token-2022 mint address…"
              style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontFamily: "var(--font-mono)", fontSize: 12 }}
            />
            <button
              type="button"
              className="btn-secondary"
              disabled={addingMint || !customMintInput.trim()}
              onClick={handleAddCustomPermissionMint}
              style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74 }}
            >
              {addingMint ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />} Add
            </button>
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 10, alignItems: "end" }}>
          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
            <span style={{ color: "var(--ink-muted)" }}>
              Minimum {activeAsset?.symbol ?? "asset"} threshold (exact balance stays hidden)
            </span>
            <input
              type="text"
              inputMode="decimal"
              value={minThresholdInput}
              onChange={(e) => setMinThresholdInput(e.target.value)}
              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
            />
          </label>
          <div style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
            <span style={{ color: "var(--ink-muted)" }}>Snapshot</span>
            <div style={{ display: "flex", gap: 4 }}>
              {(["live", "historical"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className={snapshotKind === k ? "btn-ink" : "btn-secondary"}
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
          <span style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>Permission duration</span>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            {(
              [
                ["once", "Once"],
                ["24h", "24 hours"],
                ["7d", "7 days"],
                ["30d", "30 days"],
                ["scheduled", "Scheduled tomorrow"],
                ["until_revoked", "Until revoked"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={durationPreset === id ? "btn-ink" : "btn-secondary"}
                style={{ padding: "6px 10px", fontSize: 12.5 }}
                onClick={() => setDurationPreset(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>Verification cadence</span>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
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
                  className={cadencePreset === id ? "btn-ink" : "btn-secondary"}
                  style={{ padding: "6px 10px", fontSize: 12 }}
                  onClick={() => setCadencePreset(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>Proof validity</span>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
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
                  className={ttlPreset === id ? "btn-ink" : "btn-secondary"}
                  style={{ padding: "6px 10px", fontSize: 12 }}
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
          className="btn-ink"
          disabled={busy}
          onClick={() => runApproveAndVerify()}
          style={{ width: "100%", justifyContent: "center", padding: "11px 16px" }}
        >
          {busy ? (
            <>
              <Loader2 size={15} className="animate-spin" /> Proving &amp; verifying in WASM…
            </>
          ) : (
            <>
              <ShieldCheck size={15} /> Approve permission &amp; issue proof
            </>
          )}
        </button>

        {error && (
          <div style={{ display: "flex", gap: 8, padding: 10, borderRadius: 6, border: "1px solid #c0392b", color: "#9c2b28", fontSize: 12.5 }}>
            <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* RIGHT: Live verification & enforcement output */}
      <div
        style={{
          background: "var(--paper)",
          border: "1px solid var(--rule)",
          borderRadius: 8,
          padding: 22,
          display: "flex",
          flexDirection: "column",
          gap: 14,
        }}
      >
        <strong style={{ fontSize: 15 }}>Live verification &amp; enforcement</strong>

        {!activeResult ? (
          <div
            style={{
              padding: 16,
              borderRadius: 6,
              background: "var(--paper-alt, #f6f4ef)",
              border: "1px solid var(--rule)",
              fontSize: 13.5,
              lineHeight: 1.55,
              color: "var(--ink-secondary)",
            }}
          >
            Click <strong>Approve permission &amp; issue proof</strong> to generate a real zero-setup SmallWood+GKR
            proof in your browser bound to your chosen asset, recipient, purpose, cadence, and validity window — then
            verify replay, expiration, wrong recipient, post-spend IMT update, and instant revocation live.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div
              style={{
                padding: "10px 12px",
                borderRadius: 6,
                border: activeResult.sourceLabel === "live_vault" ? "1.5px solid #1a7f4b" : "1px solid var(--rule)",
                background: activeResult.sourceLabel === "live_vault" ? "rgba(26, 127, 75, 0.08)" : "var(--paper-alt, #f6f4ef)",
                fontSize: 12.5,
                lineHeight: 1.5,
              }}
            >
              <div style={{ fontWeight: 600 }}>
                {activeResult.sourceLabel === "live_vault"
                  ? "Verified Live Shielded Vault Proof"
                  : "Verified Offline Synthetic Fixture Proof (not live balance)"}
              </div>
              <div style={{ color: "var(--ink-muted)", marginTop: 2 }}>{activeResult.sourceDetail}</div>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, marginTop: 6 }}>
                Threshold: &ge; {formatTokenAmount(activeResult.grant.minAmount, activeResult.decimals, 4)} {activeResult.assetSymbol} ·{" "}
                {activeResult.proofBytesLen.toLocaleString()} B SmallWood+GKR · {activeResult.proveMs.toFixed(1)} ms WASM · 0 B setup
              </div>
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
              {activeResult.checks.map((c) => (
                <div
                  key={c.label}
                  style={{
                    display: "flex",
                    gap: 9,
                    alignItems: "flex-start",
                    padding: "8px 10px",
                    borderRadius: 6,
                    border: "1px solid var(--rule)",
                    fontSize: 12.5,
                  }}
                >
                  {c.passed ? (
                    <CheckCircle2 size={15} color="#1a7f4b" style={{ flexShrink: 0, marginTop: 2 }} />
                  ) : (
                    <XCircle size={15} color="#c0392b" style={{ flexShrink: 0, marginTop: 2 }} />
                  )}
                  <div>
                    <div style={{ fontWeight: 600 }}>{c.label}</div>
                    <div style={{ color: "var(--ink-muted)", marginTop: 2 }}>{c.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <p style={{ fontSize: 12.5, color: "var(--ink-muted)", margin: 0, lineHeight: 1.55 }}>
          <strong>Cryptographic boundary:</strong> Expiration and single-use are enforced by cooperating verifiers;
          revocation stops all future proofs immediately. Already-copied proofs remain mathematically verifiable
          against their historical snapshot, which is why Audren never shares your permanent viewing key for temporary checks.
        </p>

        <details style={{ borderTop: "1px solid var(--rule)", paddingTop: 12 }}>
          <summary style={{ cursor: "pointer", fontSize: 13, fontWeight: 600 }}>
            Quick verify offline fixture samples (clearly synthetic)
          </summary>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
            <button
              type="button"
              className="btn-secondary"
              disabled={busy}
              style={{ fontSize: 12 }}
              onClick={() =>
                runApproveAndVerify({
                  mint: activeAsset?.mint ?? WSOL_MINT,
                  symbol: activeAsset?.symbol ?? "SOL",
                  decimals: activeAsset?.decimals ?? 9,
                  isNativeSol: activeAsset?.isNativeSol ?? true,
                  thresholdAtomic: parseTokenAmount("20", activeAsset?.decimals ?? 9),
                  recipientLabel: "Venue Eligibility Desk",
                  purposeLabel: "Minimum reserve check (synthetic fixture)",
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
              style={{ fontSize: 12 }}
              onClick={runMode1ReceiptDemo}
            >
              <Check size={12} /> Mode 1 Payment Receipt (fixture)
            </button>
          </div>
          {receiptResult && (
            <div style={{ marginTop: 10, padding: 10, borderRadius: 6, border: "1px solid var(--rule)", fontSize: 12.5 }}>
              {receiptResult.detail}
            </div>
          )}
        </details>
      </div>
    </div>
  );
}
