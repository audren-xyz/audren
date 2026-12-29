"use client";

import { receiptSelection } from "@/lib/receipt-selection";
import { formatBalance } from "@/lib/wallet-input";
import { WalletCopyButton } from "./WalletCopyButton";

import { Fragment, useCallback, useEffect, useEffectEvent, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { appHref } from "@/lib/payment-example";
import { BALANCE_EXAMPLES, balanceHref } from "@/lib/balance-example";
import { SamplePaymentLinks } from "./SandboxPayment";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Download,
  Loader2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  AudrenLedgerState,
  AudrenWallet,
  ContactChannelBook,
  MAX_DISCLOSURE_BUNDLE_RECEIPTS,
  RedundantForestClient,
  SolanaRpcClient,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  bytesToHex,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  decodeCompactAddress,
  decodeFullAddress,
  decodeTxViewKey,
  digestFromBytes,
  digestFromSeed,
  digestToBytes,
  encodeTxViewKey,
  extractTxViewKeyFromUrl,
  formatTokenAmount,
  hashNoteU64,
  hashPk,
  hexToBytes,
  parseStealthDir,
  parseTokenAmount,
  recoverOutgoingContactChannel,
  stealthDirPda,
  verifyAudrenDisclosure,
  verifyPaymentReceipt,
  verifySelectiveDisclosureBundle,
  type AudrenDisclosureVerification,
  type DigestKb,
  type PaymentReceiptEnvelope,
  type PortfolioKnownAsset,
  type RecoveredNote,
} from "@audren-xyz/sdk";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import { CopyableId } from "@/components/CopyableId";
import { assetsByNoteId, sampleAssetVaults, tokenLabel, type DiscoveredAsset } from "@/lib/asset-discovery";
import { checkDisclosureParty, claimedText, viewingKeyCautions, type DisclosureParty } from "@/lib/disclosure-check";
import { explainOperationError } from "@/lib/gateway-url";
import { networkStatement } from "@/lib/network-label";
import { MAX_OUTGOING_RECEIPTS, outgoingFromScan, recipientCouldHaveMade, unfinishedScanNote } from "@/lib/outgoing-records";
import { RECEIPT_LINK_NOTE } from "@/lib/receipt-scope";
import { solscanAccountUrl, solscanTxUrl } from "@/lib/explorer";
import { AUDREN } from "@/lib/protocol";
import { SAMPLES } from "@/lib/sandbox-examples";
import {
  assetIdForToken,
  buildAuditorVerifyUrl,
  randomBytes,
  type ClusterId,
  type SavedOutgoingReceiptRecord,
  type VaultReadStatus,
} from "./demo-types";

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

const utf8ByteLength = (s: string) => new TextEncoder().encode(s).length;

function shortMiddle(value: string, head = 10, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

function sourceLabel(source: RecoveredNote["source"]): string {
  if (source === "xwing") return "Received (first contact)";
  if (source === "contact_channel") return "Received (contact)";
  if (source === "defi_dst") return "Swap output or Token-2022 deposit";
  if (source === "defi_refund") return "Swap refund";
  return "Vault deposit / change";
}

function formatAuditMintBadge(info: {
  mint: string;
  symbol?: string;
  isNativeSol?: boolean;
  isWrappedSol?: boolean;
  verifiedToken?: boolean;
}): string {
  if (info.isNativeSol) return "SOL (Native)";
  if (info.isWrappedSol) return "WSOL (Wrapped SOL)";
  if (info.verifiedToken) return info.symbol ?? shortMiddle(info.mint, 6, 4);
  const label = info.symbol ?? shortMiddle(info.mint, 6, 4);
  return `${label} (unverified)`;
}

interface ShareableTxItem {
  id: string;
  direction: "vault" | "sent";
  label: string;
  statusLabel: string;
  spent: boolean;
  globalPos: number;
  epoch: number;
  amountAtomic: bigint;
  symbol: string;
  decimals: number;
  mint: string;
  invRefText?: string;
  recipientLabel?: string;
  txSignature?: string;
  receipt: PaymentReceiptEnvelope;
}

// Keep only the selection and options when the user checks their bundle and
// comes back. Receipt details and copy fallbacks unmount with the share panel.
export function useShareDraft() {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bundleLabel, setBundleLabel] = useState("Audren Payment Audit");
  const [includeTxSig, setIncludeTxSig] = useState(false);
  return { selectedIds, setSelectedIds, bundleLabel, setBundleLabel, includeTxSig, setIncludeTxSig };
}

export function ShareTxAuditPanel(props: {
  draft: ReturnType<typeof useShareDraft>;
  cluster: ClusterId;
  rpc: SolanaRpcClient;
  wallet: AudrenWallet | null;
  keysRefusal: string | null;
  ledger: AudrenLedgerState | null;
  vaultStatus: VaultReadStatus;
  allVaultNotes: readonly RecoveredNote[];
  outgoingReceipts: readonly SavedOutgoingReceiptRecord[];
  contactBook: ContactChannelBook;
  discoveredAssets: readonly DiscoveredAsset[];
  onSaveRecoveredOutgoing: (recs: SavedOutgoingReceiptRecord[]) => { persisted: boolean; error?: string; leftOut: number };
  onInspectInVerifier: (payload: string) => void;
}) {
  const {
    cluster,
    rpc,
    wallet,
    keysRefusal,
    ledger,
    vaultStatus,
    allVaultNotes,
    outgoingReceipts,
    contactBook,
    discoveredAssets,
    onSaveRecoveredOutgoing,
    onInspectInVerifier,
  } = props;

  const { selectedIds, setSelectedIds, bundleLabel, setBundleLabel, includeTxSig, setIncludeTxSig } = props.draft;
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [recoveringOut, setRecoveringOut] = useState(false);
  const [recoverOutMsg, setRecoverOutMsg] = useState<string | null>(null);

  const noteAssets = useMemo(() => assetsByNoteId(discoveredAssets), [discoveredAssets]);

  const { shareableItems, unresolvedVaultNotes } = useMemo(() => {
    const out: ShareableTxItem[] = [];
    const unresolved: Array<{ globalPos: number; amount: bigint; assetIdHex: string }> = [];
    const seenKey = new Set<string>();

    // 1. Saved / recovered outgoing payments (payments this user sent to someone else)
    const walletPkHex = wallet ? bytesToHex(digestToBytes(wallet.ownerPk)) : null;
    for (const rec of outgoingReceipts) {
      if (rec.cluster !== cluster) continue;
      if (walletPkHex && rec.walletOwnerPkHex !== walletPkHex) continue;
      if (rec.direction !== "sent") continue;
      const dedup = `${rec.receipt.epoch}:${rec.receipt.globalPos}:${rec.receipt.commitmentHex}`;
      if (seenKey.has(dedup)) continue;
      seenKey.add(dedup);
      let invRefText: string | undefined;
      if (rec.receipt.invRefHex) {
        try {
          invRefText = claimedText(hexToBytes(rec.receipt.invRefHex)) || undefined;
        } catch {
          invRefText = undefined;
        }
      }
      out.push({
        id: `sent:${dedup}`,
        direction: "sent",
        label: `${recipientCouldHaveMade(rec) ? "Payment" : "Sent"}${rec.recipientLabel ? ` to ${shortMiddle(rec.recipientLabel, 8, 6)}` : recipientCouldHaveMade(rec) ? "" : " private payment"}`,
        statusLabel: recipientCouldHaveMade(rec) ? "Sent by you or made by the recipient" : "Sent",
        spent: false,
        globalPos: rec.receipt.globalPos,
        epoch: rec.receipt.epoch,
        amountAtomic: BigInt(rec.receipt.amountAtomic),
        symbol: rec.symbol,
        decimals: rec.decimals,
        mint: rec.receipt.mint,
        invRefText,
        recipientLabel: rec.recipientLabel,
        txSignature: rec.receipt.txSignature,
        receipt: rec.receipt,
      });
    }

    // 2. ALL Vault notes (Deposits, Received, Change, DeFi — BOTH Unspent and Spent!)
    if (wallet && ledger) {
      for (const n of allVaultNotes) {
        if (n.amount <= 0n) continue;
        const asset = noteAssets.get(n.assetId);
        if (!asset) {
          unresolved.push({
            globalPos: n.globalPos,
            amount: n.amount,
            assetIdHex: `${n.assetId[0].toString(16).padStart(8, "0")}${n.assetId[1].toString(16).padStart(8, "0")}`,
          });
          continue;
        }
        const mint = asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
        const noteOwnerPk = n.ephemSpendSk && n.ephemNk ? hashPk(n.ephemSpendSk, n.ephemNk) : wallet.ownerPk;
        const cmHex = bytesToHex(digestToBytes(n.cm));
        const dedup = `${ledger.epoch}:${n.globalPos}:${cmHex}`;
        if (seenKey.has(dedup)) continue;
        seenKey.add(dedup);
        const matchingLocal = outgoingReceipts.find(
          (r) =>
            r.cluster === cluster &&
            r.receipt.epoch === ledger.epoch &&
            r.receipt.globalPos === n.globalPos &&
            r.receipt.commitmentHex === cmHex,
        );
        const spent = Boolean(n.nullifierBytes && ledger.imt.contains(n.nullifierBytes));
        const receipt = createPaymentReceipt({
          cluster,
          programId: AUDREN.programId,
          epoch: ledger.epoch,
          globalPos: n.globalPos,
          ownerPk: noteOwnerPk,
          rho: n.rho,
          amount: n.amount,
          mint,
          invRef: n.invRef,
          txSignature: matchingLocal?.receipt.txSignature,
        });
        const invRefText = claimedText(n.invRef) || undefined;
        out.push({
          id: `vault:${dedup}`,
          direction: "vault",
          label: matchingLocal?.direction === "deposit" ? "Vault deposit" : sourceLabel(n.source),
          statusLabel: spent ? "Spent (receipt still valid)" : "Unspent",
          spent,
          globalPos: n.globalPos,
          epoch: ledger.epoch,
          amountAtomic: n.amount,
          symbol: tokenLabel(asset),
          decimals: asset.decimals,
          mint,
          invRefText,
          txSignature: matchingLocal?.receipt.txSignature,
          receipt,
        });
      }
    }

    return {
      shareableItems: out.sort((a, b) => b.globalPos - a.globalPos),
      unresolvedVaultNotes: unresolved,
    };
  }, [allVaultNotes, outgoingReceipts, wallet, ledger, cluster, noteAssets]);

  const { validSelectedSet, selectedItems, missingReceipts, copyScope } = useMemo(
    () => receiptSelection(shareableItems, selectedIds, cluster, bundleLabel, includeTxSig),
    [shareableItems, selectedIds, cluster, bundleLabel, includeTxSig],
  );
  const bundleLabelBytes = utf8ByteLength(bundleLabel.trim());
  const bundleValidationError = useMemo(() => {
    if (missingReceipts > 0) return "Some selected receipts are unavailable. Retry sync or clear the selection before sharing.";
    if (selectedItems.length === 0) return null;
    if (selectedItems.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS) {
      return `An Audit Bundle can include at most ${MAX_DISCLOSURE_BUNDLE_RECEIPTS} transactions (currently ${selectedItems.length} selected).`;
    }
    if (bundleLabelBytes === 0) {
      return "Enter an Audit Bundle label (1–64 UTF-8 bytes).";
    }
    if (bundleLabelBytes > 64) {
      return `Audit Bundle label must be 64 UTF-8 bytes or fewer (currently ${bundleLabelBytes} bytes).`;
    }
    return null;
  }, [selectedItems.length, bundleLabelBytes, missingReceipts]);

  function receiptWithOptions(item: ShareableTxItem): PaymentReceiptEnvelope {
    if (includeTxSig) return item.receipt;
    const { txSignature: _omit, ...withoutSig } = item.receipt;
    return withoutSig;
  }

  function toggleItem(id: string) {
    setBundleError(null);
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function tryBuildSelectedBundleJson(): string | null {
    if (bundleValidationError) {
      setBundleError(bundleValidationError);
      return null;
    }
    try {
      const receipts = selectedItems.map(receiptWithOptions);
      const bundle = createSelectiveDisclosureBundle({ label: bundleLabel.trim(), receipts });
      setBundleError(null);
      return JSON.stringify(bundle, null, 2);
    } catch (e) {
      setBundleError(e instanceof Error ? e.message : String(e));
      return null;
    }
  }

  function handleDownloadBundle() {
    const json = tryBuildSelectedBundleJson();
    if (!json) return;
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audren-audit-bundle-${selectedItems.length}tx-${cluster}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleRecoverOutgoingFromSeed() {
    if (!wallet || !ledger || recoveringOut) return;
    setRecoveringOut(true);
    setRecoverOutMsg(null);
    try {
      const contacts = contactBook.toJSON();
      if (contacts.length === 0) {
        setRecoverOutMsg("No saved contacts on this cluster yet. Send a private payment first or import a backup.");
        return;
      }
      const walletPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
      const discovered: SavedOutgoingReceiptRecord[] = [];
      let unresolvedCount = 0;
      let cutShort = 0;
      for (const entry of contacts) {
        const addr = entry.address?.trim();
        if (!addr) continue;
        let recOwnerPk: DigestKb | null = null;
        let recXwingPk: Uint8Array | null = null;
        const full = decodeFullAddress(addr);
        if (full) {
          recOwnerPk = digestFromBytes(full.spendPk);
          recXwingPk = full.xwingPk;
        } else {
          const compact = decodeCompactAddress(addr);
          if (compact) {
            recOwnerPk = digestFromBytes(compact.spendPk);
            const dirAcc = await rpc.getAccountInfo(
              stealthDirPda(AUDREN.programId, base58Encode(compact.kemId)).address,
              "confirmed",
            );
            if (dirAcc && dirAcc.owner === AUDREN.programId) {
              try {
                recXwingPk = parseStealthDir(dirAcc.data).xwingPk;
              } catch {
                recXwingPk = null;
              }
            }
          } else {
            // Also support registered raw 32-byte Base58 Solana addresses (matching handlePrivateSend!)
            try {
              const rawPk = base58Decode(addr);
              if (rawPk.length === 32) {
                const dirAcc = await rpc.getAccountInfo(
                  stealthDirPda(AUDREN.programId, addr).address,
                  "confirmed",
                );
                if (dirAcc && dirAcc.owner === AUDREN.programId) {
                  const parsed = parseStealthDir(dirAcc.data);
                  recOwnerPk = parsed.ownerPk;
                  recXwingPk = parsed.xwingPk;
                }
              }
            } catch {
              // ignore non-base58 label
            }
          }
        }
        if (!recOwnerPk || !recXwingPk) continue;
        const rec = recoverOutgoingContactChannel(wallet.masterSeed, recOwnerPk, recXwingPk, ledger, {
          cluster,
          programId: AUDREN.programId,
          epoch: ledger.epoch,
        });
        if (!rec) continue;
        if (!rec.complete) cutShort += 1;
        for (const { globalPos, note, sharedChannel } of outgoingFromScan(rec)) {
          const asset = noteAssets.get(note.assetId);
          if (!asset) {
            unresolvedCount += 1;
            continue;
          }
          const mint = asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
          const receipt = createPaymentReceipt({
            cluster,
            programId: AUDREN.programId,
            epoch: ledger.epoch,
            globalPos,
            ownerPk: recOwnerPk,
            rho: note.rho,
            amount: note.amount,
            mint,
            invRef: note.invRef,
          });
          discovered.push({
            id: `out-seed:${ledger.epoch}:${globalPos}:${receipt.commitmentHex}`,
            walletOwnerPkHex: walletPkHex,
            cluster,
            receipt,
            symbol: tokenLabel(asset),
            decimals: asset.decimals,
            recipientLabel: addr,
            direction: "sent",
            createdAtMs: Date.now(),
            sharedChannel,
          });
        }
      }
      if (discovered.length > 0) {
        const persistRes = onSaveRecoveredOutgoing(discovered);
        const persistWarn = !persistRes.persisted
          ? ` Warning: browser storage blocked saving (${persistRes.error ?? "storage unavailable"}) — export or copy keys now.`
          : "";
        const leftOutWarn = persistRes.leftOut > 0
          ? ` This browser keeps ${MAX_OUTGOING_RECEIPTS} payment records, so ${persistRes.leftOut === 1 ? "one older payment is" : `${persistRes.leftOut} older payments are`} not in the list.`
          : "";
        const unresolvedWarn =
          unresolvedCount > 0 ? ` (${unresolvedCount} outgoing payment(s) use a custom mint not yet added in Wallet.)` : "";
        const sharedWarn = discovered.some((r) => r.sharedChannel)
          ? " After a first payment, the recipient can also create payments that look like yours. Those are marked: check them against your own records before you rely on them."
          : "";
        setRecoverOutMsg(
          `Found ${discovered.length} payment receipt${discovered.length === 1 ? "" : "s"} to your contacts on Solana with your recovery seed.${sharedWarn}${unresolvedWarn}${unfinishedScanNote(cutShort)}${leftOutWarn}${persistWarn}`,
        );
      } else if (unresolvedCount > 0) {
        setRecoverOutMsg(
          `Found ${unresolvedCount} outgoing contact payment(s) for a custom mint not yet loaded — add that mint in Wallet and scan again.${unfinishedScanNote(cutShort)}`,
        );
      } else {
        setRecoverOutMsg(`No additional seed-recoverable outgoing contact payments found on this epoch.${unfinishedScanNote(cutShort)}`);
      }
    } catch (e) {
      setRecoverOutMsg(explainOperationError(e));
    } finally {
      setRecoveringOut(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Least-privilege overview banner */}
      <div
        style={{
          padding: "14px 18px",
          borderRadius: 6,
          border: "1px solid var(--vault-rule)",
          background: "var(--vault-tint)",
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
        }}
      >
        <div style={{ flex: "1 1 320px", fontSize: 13.5, lineHeight: 1.55, color: "var(--ink)" }}>
          <strong style={{ color: "var(--vault)" }}>Share only the exact transaction(s) an auditor needs.</strong>{" "}
          A Scoped Transaction View Key (<code>audtx1…</code>) proves one payment directly against Solana via direct RPC reads (no full-pool
          sync and no Gateway). It does not show your Vault balance, your private payments or when funds are spent next, and it works even after the
          note is spent. {RECEIPT_LINK_NOTE}
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--ink-secondary)", cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={includeTxSig}
              onChange={(e) => { setIncludeTxSig(e.target.checked); setBundleError(null); }}
            />
            Include claimed Solana TX signature (unverified metadata)
          </label>
          {wallet && ledger && contactBook.toJSON().length > 0 && (
            <button
              type="button"
              className="btn-secondary"
              disabled={recoveringOut}
              style={{ fontSize: 12, padding: "6px 11px" }}
              onClick={() => void handleRecoverOutgoingFromSeed()}
            >
              {recoveringOut ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />} Scan sent contact receipts
            </button>
          )}
        </div>
      </div>

      {recoverOutMsg && (
        <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, color: "var(--ink-secondary)" }}>
          {recoverOutMsg}
        </div>
      )}

      {vaultStatus !== "ready" && (
        <div role="status" style={{ fontSize: 13, lineHeight: 1.5, color: "var(--ink-secondary)" }}>
          {vaultStatus === "locked" ? "Open your Vault to see its receipts."
            : vaultStatus === "syncing" ? "Checking your Vault for receipts…"
            : ledger ? "Showing receipts from the last successful sync. Retry sync to check for newer payments."
            : "Vault receipts are unavailable. Retry sync to load them."}
        </div>
      )}

      {unresolvedVaultNotes.length > 0 && (
        <div
          style={{
            padding: "10px 12px",
            borderRadius: 4,
            border: "1px solid #c97a16",
            background: "rgba(201, 122, 22, 0.08)",
            fontSize: 12.5,
            color: "var(--ink)",
          }}
        >
          <strong>
            {unresolvedVaultNotes.length} recovered Vault transaction{unresolvedVaultNotes.length === 1 ? "" : "s"}
          </strong>{" "}
          use a custom SPL/Token-2022 mint that is not loaded yet (positions{" "}
          <code>{unresolvedVaultNotes.slice(0, 4).map((n) => `#${n.globalPos}`).join(", ")}</code>
          {unresolvedVaultNotes.length > 4 ? ", …" : ""}). Add that mint address in Wallet or Prove a balance to generate their{" "}
          <code>audtx1…</code> receipts.
        </div>
      )}

      {/* Selected subset Multi-TX Audit Bundle bar */}
      {selectedIds.length > 0 && (
        <div
          style={{
            padding: "14px 16px",
            borderRadius: 6,
            border: "1.5px solid var(--vault)",
            background: "var(--sheet)",
            display: "flex",
            flexDirection: "column",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <div style={{ fontSize: 13.5 }}>
              <strong>{selectedIds.length} transaction{selectedIds.length === 1 ? "" : "s"} selected</strong>{" "}
              <span style={{ color: "var(--muted)", fontSize: 12.5 }}>
                {missingReceipts > 0
                  ? `(${missingReceipts} unavailable)`
                  : `Only ${selectedItems.length === 1 ? "this payment is" : "these payments are"} included. Up to ${MAX_DISCLOSURE_BUNDLE_RECEIPTS} per bundle.`}
              </span>
            </div>
            <button
              type="button"
              className="btn-secondary"
              style={{ fontSize: 12, padding: "5px 10px" }}
              onClick={() => {
                setSelectedIds([]);
                setBundleError(null);
              }}
            >
              Clear selection
            </button>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
            <input
              aria-label="Audit bundle label"
              type="text"
              value={bundleLabel}
              onChange={(e) => {
                setBundleLabel(e.target.value);
                setBundleError(null);
              }}
              placeholder="Audit label (1–64 UTF-8 bytes, e.g., Q4 Vendor Invoices)"
              style={{ ...INPUT_STYLE, flex: "1 1 200px", maxWidth: 320, fontSize: 12.5 }}
            />
            <WalletCopyButton
              key={copyScope}
              scope={bundleValidationError ? "" : copyScope}
              sensitive
              label="Copy Audit Bundle JSON"
              read={() => tryBuildSelectedBundleJson() ?? ""}
              className="btn-primary"
              style={{ fontSize: 12.5, padding: "8px 12px" }}
            />
            <button
              type="button"
              className="btn-secondary"
              disabled={Boolean(bundleValidationError)}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={handleDownloadBundle}
            >
              <Download size={13} /> Download .json
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={Boolean(bundleValidationError)}
              style={{ fontSize: 12.5, padding: "8px 12px" }}
              onClick={() => {
                const json = tryBuildSelectedBundleJson();
                if (json) onInspectInVerifier(json);
              }}
            >
              <ShieldCheck size={13} /> Verify live on Solana →
            </button>
          </div>
          {(bundleValidationError || bundleError) && (
            <div role="alert" style={{ fontSize: 12, color: "var(--vermilion)", display: "flex", alignItems: "center", gap: 6 }}>
              <AlertCircle size={13} /> {bundleValidationError ?? bundleError}
            </div>
          )}
        </div>
      )}

      {/* Transaction list */}
      <div
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: 20,
          display: "flex",
          flexDirection: "column",
          gap: 12,
        }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8, paddingBottom: 10, borderBottom: "1px solid var(--rule)" }}>
          <div>
            <strong style={{ fontSize: 15 }}>Your Vault &amp; Sent Transactions{(shareableItems.length > 0 || vaultStatus === "ready") && ` (${shareableItems.length})`}</strong>
            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 2 }}>
              Includes both unspent and spent notes—single-transaction view keys keep verifying even after you spend the funds.
            </div>
          </div>
          {shareableItems.length > 0 && (
            <button
              type="button"
              className="btn-secondary"
              style={{ fontSize: 12, padding: "6px 10px" }}
              onClick={() => {
                setBundleError(null);
                setSelectedIds(
                  validSelectedSet.size > 0
                    ? []
                    : shareableItems.slice(0, MAX_DISCLOSURE_BUNDLE_RECEIPTS).map((i) => i.id),
                );
              }}
            >
              {validSelectedSet.size > 0
                ? "Deselect all"
                : shareableItems.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS
                  ? `Select latest ${MAX_DISCLOSURE_BUNDLE_RECEIPTS} for Audit Bundle`
                  : "Select all for Audit Bundle"}
            </button>
          )}
        </div>

        {shareableItems.length === 0 && vaultStatus !== "ready" ? null : shareableItems.length === 0 ? (
          <div style={{ padding: 20, borderRadius: 4, background: "var(--bone)", fontSize: 13.5, color: "var(--ink-secondary)", lineHeight: 1.6 }}>
            <strong style={{ color: "var(--ink)" }}>No synced Vault transactions on {cluster === "devnet" ? "Devnet" : "Mainnet"} yet.</strong>{" "}
            Shield funds or send a private payment in the <strong>Wallet</strong> tab (or restore an existing recovery seed) to generate
            real <code>audtx1…</code> transaction view keys and Audit Bundles. To try a sample, choose <strong>Check a receipt</strong>.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {shareableItems.map((item) => {
              const checked = validSelectedSet.has(item.id);
              const rcpt = receiptWithOptions(item);
              const txKey = encodeTxViewKey(rcpt);
              const verifyUrl = buildAuditorVerifyUrl(txKey, cluster);
              return (
                <div
                  key={item.id}
                  style={{
                    padding: "12px 14px",
                    borderRadius: 5,
                    border: checked ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                    background: checked ? "var(--vault-tint)" : "var(--paper)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                  }}
                >
                  <label style={{ display: "flex", alignItems: "flex-start", gap: 10, cursor: "pointer", flex: "1 1 240px" }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(item.id)}
                      style={{ marginTop: 3 }}
                    />
                    <div>
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                        <strong style={{ fontSize: 14.5, fontFamily: "var(--font-mono)" }}>
                          {formatBalance(item.amountAtomic, item.decimals)} {item.symbol}
                        </strong>
                        <span style={{ fontSize: 12, color: "var(--ink-secondary)", fontWeight: 500 }}>
                          {item.label}
                        </span>
                        <span
                          style={{
                            fontSize: 11,
                            fontFamily: "var(--font-mono)",
                            padding: "2px 7px",
                            borderRadius: 999,
                            background: item.direction === "sent" ? "var(--bone)" : item.spent ? "var(--bone)" : "var(--vault-tint)",
                            color: item.spent ? "var(--muted)" : "var(--vault)",
                            border: "1px solid var(--rule)",
                          }}
                        >
                          {item.statusLabel}
                        </span>
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--muted)", fontFamily: "var(--font-mono)", marginTop: 3 }}>
                        Pos #{item.globalPos} · Epoch {item.epoch}
                        {item.invRefText ? ` · Ref (not verified): ${item.invRefText}` : ""}
                      </div>
                    </div>
                  </label>
                  <div key={`${includeTxSig}:${checked}`} style={{ display: "flex", flexWrap: "wrap", gap: 6, minWidth: 0 }}>
                    <WalletCopyButton label="Copy audtx1…" value={txKey} sensitive style={{ fontSize: 12, padding: "6px 10px" }} />
                    <WalletCopyButton label="Copy Auditor Link" value={verifyUrl} sensitive style={{ fontSize: 12, padding: "6px 10px" }} />
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ fontSize: 12, padding: "6px 10px" }}
                      onClick={() => onInspectInVerifier(txKey)}
                    >
                      <ShieldCheck size={12} /> Verify
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Collapsible continuous watch-only keys (explicitly secondary & least-privilege warned) */}
      <details
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: "14px 18px",
        }}
      >
        <summary style={{ cursor: "pointer", fontSize: 13.5, fontWeight: 600, color: "var(--ink)" }}>
          Need continuous read-only access instead? (Merchant audivk1… &amp; Full Watch-Only audfvk1…)
        </summary>
        <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 10, fontSize: 12.5, color: "var(--muted)", lineHeight: 1.55 }}>
          <p style={{ margin: 0 }}>
            <strong style={{ color: "var(--ink)" }}>Use sparingly:</strong> Only share a continuous viewing key if a merchant checkout
            or dedicated accountant genuinely needs to see <em>all</em> transactions rather than individual receipts above. Neither key can ever spend funds.
          </p>
          {wallet && keysRefusal && <p role="status" style={{ margin: 0, color: "var(--ink)" }}>{keysRefusal}</p>}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 10 }}>
            <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)" }}>
              <div style={{ fontWeight: 600, color: "var(--ink)" }}>Incoming Viewing Key (<code>audivk1…</code>)</div>
              <div style={{ marginTop: 4 }}>
                Sees incoming payments and invoice references only. Cannot see your deposits, change, balance, or when funds are spent.
              </div>
              {wallet && !keysRefusal && (
                <WalletCopyButton label="Copy audivk1…" scope={bytesToHex(digestToBytes(wallet.ownerPk))}
                  read={() => wallet.exportIvk().toBech32()} sensitive
                  style={{ marginTop: 8, fontSize: 12, padding: "6px 10px" }} />
              )}
            </div>
            <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)" }}>
              <div style={{ fontWeight: 600, color: "var(--ink)" }}>Full Watch-Only Key (<code>audfvk1…</code>)</div>
              <div style={{ marginTop: 4 }}>
                Sees your deposits, change, incoming payments, and live spent status. Swap outputs, refunds and Token-2022 deposits appear as hints and are not counted in the balance. Cannot spend funds or access Spending Cards.
              </div>
              {wallet && !keysRefusal && (
                <WalletCopyButton label="Copy audfvk1…" scope={bytesToHex(digestToBytes(wallet.ownerPk))}
                  read={() => wallet.exportFvk().toBech32()} sensitive
                  style={{ marginTop: 8, fontSize: 12, padding: "6px 10px" }} />
              )}
            </div>
          </div>
        </div>
      </details>
    </div>
  );
}

interface ActiveVerificationReport {
  verification: AudrenDisclosureVerification;
  /** Whose vault the disclosure is about, against the recipient the user entered. Absent for samples. */
  party?: DisclosureParty;
  offlineSample?: string;
  fromSandbox?: boolean;
  elapsedMs?: number;
  submittedInput: string;
  submittedRecipient: string;
  submittedCluster: ClusterId;
}

const receiptCount = (n: number) => `${n} receipt${n === 1 ? "" : "s"}`;

/** "Verified" stands only next to a recipient that was compared. */
function VerdictTitle(props: { confirmed: boolean; title: string; unconfirmedTitle: string }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, color: props.confirmed ? "var(--vault)" : "#9a5b0c", fontWeight: 600, fontSize: 14 }}>
      {props.confirmed ? <CheckCircle2 size={17} /> : <AlertTriangle size={17} />} {props.confirmed ? props.title : props.unconfirmedTitle}
    </div>
  );
}

function DisclosureOwner(props: { party?: DisclosureParty; expected?: string }) {
  if (!props.party || props.party.ownerPkHexes.length === 0) return null;
  const { ownerPkHexes, check } = props.party;
  return (
    <div style={{ fontSize: 12, marginTop: 6, color: "var(--ink-secondary)", overflowWrap: "anywhere" }}>
      Vault owner key{ownerPkHexes.length === 1 ? "" : "s"}:{" "}
      {ownerPkHexes.slice(0, 3).map((hex) => (
        <span key={hex} style={{ marginRight: 8 }}>
          <CopyableId value={hex} display={shortMiddle(hex, 10, 8)} copyLabel="Copy vault owner key" />
        </span>
      ))}
      {ownerPkHexes.length > 3 && `and ${ownerPkHexes.length - 3} more `}
      {check === "matches" && props.expected ? `· the vault of ${shortMiddle(props.expected, 14, 8)}` : "· not compared with a recipient"}
    </div>
  );
}

export function AuditorVerifierPanel(props: {
  cluster: ClusterId;
  rpc: SolanaRpcClient;
  wallet: AudrenWallet | null;
  keysRefusal: string | null;
  discoveredAssets: readonly DiscoveredAsset[];
  draftInput: string;
  onDraftInputChange: (next: string) => void;
  draftRecipient: string;
  onDraftRecipientChange: (next: string) => void;
  autoVerifyNonce?: number;
  onSwitchCluster?: (next: ClusterId) => void;
}) {
  const {
    cluster,
    rpc,
    wallet,
    keysRefusal,
    discoveredAssets,
    draftInput,
    onDraftInputChange,
    draftRecipient,
    onDraftRecipientChange,
    autoVerifyNonce,
    onSwitchCluster,
  } = props;

  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<ActiveVerificationReport | null>(null);
  const reportPanel = useRef<HTMLDivElement>(null);
  const sampleButton = useRef<HTMLButtonElement>(null);
  const paymentButton = useRef<HTMLButtonElement>(null);
  const verifySeqRef = useRef(0);
  const lastAutoNonceRef = useRef<number>(0);

  const knownAssets = useMemo<PortfolioKnownAsset[]>(
    () =>
      // A name that is not from the curated registry carries its "unverified" marker into every amount shown.
      discoveredAssets.map((a) => ({
        mint: a.mint,
        symbol: tokenLabel(a),
        decimals: a.decimals,
        isNativeSol: a.isNativeSol,
      })),
    [discoveredAssets],
  );

  const noteAssets = useMemo(() => assetsByNoteId(discoveredAssets), [discoveredAssets]);

  // Detect cluster mismatch immediately on paste before even clicking Verify!
  const detectedKeyCluster = useMemo<ClusterId | null>(() => {
    const trimmed = draftInput.trim();
    if (!trimmed) return null;
    const txKey = extractTxViewKeyFromUrl(trimmed);
    if (txKey) {
      const dec = decodeTxViewKey(txKey);
      if (dec && (dec.cluster === "mainnet-beta" || dec.cluster === "devnet")) return dec.cluster;
    }
    if (trimmed.startsWith("{")) {
      try {
        const obj = JSON.parse(trimmed) as { cluster?: string; receipts?: Array<{ cluster?: string }> };
        const c = obj.cluster ?? obj.receipts?.[0]?.cluster;
        if (c === "mainnet-beta" || c === "devnet") return c;
      } catch {
        // ignore partial JSON
      }
    }
    return null;
  }, [draftInput]);

  // Invalidate any displayed report whenever draftInput, draftRecipient, or cluster no longer matches!
  const activeReport = useMemo(() => {
    if (!report) return null;
    if (
      report.submittedInput !== draftInput.trim() ||
      report.submittedRecipient !== draftRecipient.trim() ||
      report.submittedCluster !== cluster
    ) {
      return null;
    }
    return report;
  }, [report, draftInput, draftRecipient, cluster]);

  const runVerifyOnChain = useCallback(
    async (overrideInput?: string, overrideRecipient?: string) => {
      const text = (overrideInput ?? draftInput).trim();
      const recAddr = (overrideRecipient ?? draftRecipient).trim();
      const seq = ++verifySeqRef.current;
      // Clear previous report immediately so pending requests NEVER show stale/offline badges as live!
      setReport(null);
      if (!text) {
        setVerifying(false);
        setReport({
          verification: {
            kind: "unknown",
            ok: false,
            reason: "Paste an audtx1… TX view key, #verify= link, receipt/bundle JSON, or audivk1…/audfvk1… viewing key.",
          },
          elapsedMs: 0,
          submittedInput: text,
          submittedRecipient: recAddr,
          submittedCluster: cluster,
        });
        return;
      }
      setVerifying(true);
      const t0 = performance.now();
      try {
        const res = await verifyAudrenDisclosure(text, rpc, {
          cluster,
          expectedCluster: cluster,
          expectedProgramId: AUDREN.programId,
          expectedRecipientAddress: recAddr || undefined,
          knownAssets,
        });
        const party = await checkDisclosureParty(res, { text, expected: recAddr, rpc, programId: AUDREN.programId });
        if (seq !== verifySeqRef.current) return;
        setReport({
          verification: res,
          party,
          elapsedMs: performance.now() - t0,
          submittedInput: text,
          submittedRecipient: recAddr,
          submittedCluster: cluster,
        });
      } catch (e) {
        if (seq !== verifySeqRef.current) return;
        setReport({
          verification: {
            kind: "unknown",
            ok: false,
            reason: explainOperationError(e),
          },
          elapsedMs: performance.now() - t0,
          submittedInput: text,
          submittedRecipient: recAddr,
          submittedCluster: cluster,
        });
      } finally {
        if (seq === verifySeqRef.current) {
          setVerifying(false);
        }
      }
    },
    [draftInput, draftRecipient, rpc, cluster, knownAssets],
  );

  // Trigger auto-verify ONCE per autoVerifyNonce bump (e.g. clicking "Verify" from Share TX or opening a #verify= link)
  useEffect(() => {
    if (!autoVerifyNonce || window.location.hash === "#sample-receipt") {
      lastAutoNonceRef.current = 0;
      return;
    }
    if (autoVerifyNonce === lastAutoNonceRef.current) return;
    const trimmed = draftInput.trim();
    if (!trimmed) return;
    const txKey = extractTxViewKeyFromUrl(trimmed);
    const dec = txKey ? decodeTxViewKey(txKey) : null;
    if (dec && dec.cluster !== cluster) return;
    const timer = window.setTimeout(() => {
      lastAutoNonceRef.current = autoVerifyNonce;
      void runVerifyOnChain(trimmed, draftRecipient.trim());
    }, 0);
    return () => window.clearTimeout(timer);
  }, [autoVerifyNonce, draftInput, draftRecipient, cluster, runVerifyOnChain]);

  function handleInputChange(next: string) {
    verifySeqRef.current += 1;
    setVerifying(false);
    setReport(null);
    onDraftInputChange(next);
  }

  function handleRecipientChange(next: string) {
    verifySeqRef.current += 1;
    setVerifying(false);
    setReport(null);
    onDraftRecipientChange(next);
  }

  // Keep simulated data out of the live form and preserve any in-progress draft.
  function runOfflineSingleTxSample(button: HTMLButtonElement, symbol: "USDC" | "SOL", fromSandbox = false) {
    sampleButton.current = button;
    verifySeqRef.current += 1;
    setVerifying(false);
    const sampleW = AudrenWallet.fromSeed(randomBytes(32));
    const isNativeSol = symbol === "SOL";
    const mint = isNativeSol ? SYSTEM_PROGRAM_ID : cluster === "devnet" ? USDC_MINT_DEVNET : USDC_MINT;
    const decimals = isNativeSol ? 9 : 6;
    const aid = assetIdForToken(mint, isNativeSol);
    const amt = parseTokenAmount(isNativeSol ? "1.25" : SAMPLES[0].amount, decimals);
    const rho = digestFromSeed("AUDR-SAMPLE-TX-VIEW|", randomBytes(32));
    const cm = hashNoteU64(sampleW.ownerPk, rho, amt, aid);
    const f = new RedundantForestClient();
    const pos = f.append(cm);
    const receipt = createPaymentReceipt({
      cluster,
      programId: AUDREN.programId,
      epoch: 0,
      globalPos: pos,
      ownerPk: sampleW.ownerPk,
      rho,
      amount: amt,
      mint,
      invRef: isNativeSol ? "INV-2026-42" : undefined,
    });
    const key = encodeTxViewKey(receipt);
    const check = verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(cm), assetVaults: sampleAssetVaults([mint]) });
    setReport({
      verification: {
        kind: "single_tx",
        ok: check.ok,
        survivedSpend: true,
        recipientChecked: false,
        receipt,
        txViewKey: key,
        leafPageId: 0,
        localSlot: pos,
        isNativeSol,
        isWrappedSol: false,
        verifiedToken: true,
        metadataAvailable: true,
        symbol,
        decimals,
        formattedAmount: formatTokenAmount(amt, decimals, decimals),
        invRefUtf8: isNativeSol ? "INV-2026-42" : undefined,
      },
      offlineSample: key,
      fromSandbox,
      submittedInput: draftInput.trim(),
      submittedRecipient: draftRecipient.trim(),
      submittedCluster: cluster,
    });
  }

  function runOfflineBundleSample(button: HTMLButtonElement) {
    sampleButton.current = button;
    verifySeqRef.current += 1;
    setVerifying(false);
    const sampleW = AudrenWallet.fromSeed(randomBytes(32));
    const aid = assetIdForToken(WSOL_MINT, true);
    const amts = [parseTokenAmount("0.5", 9), parseTokenAmount("1.25", 9), parseTokenAmount("0.75", 9)];
    const refs = ["INV-Q4-01", "INV-Q4-02", "INV-Q4-03"];
    const f = new RedundantForestClient();
    const leaves: DigestKb[] = [];
    const receipts = amts.map((amt, i) => {
      const rho = digestFromSeed(`AUDR-SAMPLE-B-${i}|`, randomBytes(32));
      const cm = hashNoteU64(sampleW.ownerPk, rho, amt, aid);
      const pos = f.append(cm);
      leaves.push(cm);
      return createPaymentReceipt({
        cluster,
        programId: AUDREN.programId,
        epoch: 0,
        globalPos: pos,
        ownerPk: sampleW.ownerPk,
        rho,
        amount: amt,
        mint: SYSTEM_PROGRAM_ID,
        invRef: refs[i],
      });
    });
    const bundle = createSelectiveDisclosureBundle({ label: "Q4 Sample Audit (3 Invoices)", receipts });
    const synthLedger = { epoch: 0, leaves, memos: [], mails: [] } as unknown as AudrenLedgerState;
    const verified = verifySelectiveDisclosureBundle(bundle, { ledger: synthLedger, assetVaults: sampleAssetVaults([SYSTEM_PROGRAM_ID]) });
    const json = JSON.stringify(bundle, null, 2);
    setReport({
      verification: {
        kind: "bundle",
        ok: verified.ok,
        verifiedCount: verified.verifiedCount,
        totalsByMint: verified.totalsByMint,
        totalsByMintAtomic: verified.totalsByMintAtomic,
        label: bundle.label,
        cluster,
        programId: AUDREN.programId,
        items: receipts.map((r, i) => ({
          receipt: r,
          txViewKey: encodeTxViewKey(r),
          isNativeSol: true,
          isWrappedSol: false,
          verifiedToken: true,
          metadataAvailable: true,
          symbol: "SOL",
          decimals: 9,
          formattedAmount: formatTokenAmount(BigInt(r.amountAtomic), 9, 9),
          invRefUtf8: refs[i],
        })),
        totalsSummary: [
          {
            mint: SYSTEM_PROGRAM_ID,
            isNativeSol: true,
            isWrappedSol: false,
            verifiedToken: true,
            metadataAvailable: true,
            symbol: "SOL",
            decimals: 9,
            totalAtomic: verified.totalsByMint[SYSTEM_PROGRAM_ID] ?? 0n,
            formattedTotal: formatTokenAmount(verified.totalsByMint[SYSTEM_PROGRAM_ID] ?? 0n, 9, 9),
          },
        ],
      },
      offlineSample: json,
      submittedInput: draftInput.trim(),
      submittedRecipient: draftRecipient.trim(),
      submittedCluster: cluster,
    });
  }

  const result = activeReport?.verification ?? null;
  const party = activeReport?.party;
  const offline = activeReport?.offlineSample !== undefined;
  const fromSandbox = offline && activeReport?.fromSandbox;
  const ReceiptDetails = offline ? "details" : Fragment;

  // The fragment names a built-in illustration only. Construct and check a
  // fresh sample here without importing any data or verdict from the URL.
  const openSampleReceipt = useEffectEvent(() => {
    const button = paymentButton.current;
    if (!button || verifying || report) return;
    runOfflineSingleTxSample(button, "USDC", true);
  });

  useEffect(() => {
    // The verification form mounts after the initial fragment navigation.
    if (window.location.hash === "#sample-receipt") {
      const frame = requestAnimationFrame(() => openSampleReceipt());
      return () => cancelAnimationFrame(frame);
    }
    if (window.location.hash !== "#receipt-check" || document.querySelector('main [role="alert"]')) return;
    const form = document.getElementById("receipt-check");
    form?.focus({ preventScroll: true });
    form?.scrollIntoView({ block: "start" });
  }, []);

  useEffect(() => {
    const panel = reportPanel.current;
    if (!panel || !activeReport) return;
    // An automatic check can finish while the user is editing a different field.
    // Announce it, but leave their keyboard and reading position alone.
    const focused = document.activeElement;
    if (focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement || focused instanceof HTMLSelectElement) return;
    const { top, bottom } = panel.getBoundingClientRect();
    if (fromSandbox || top < 68 || bottom > window.innerHeight) panel.scrollIntoView({ block: "start" });
    panel.focus({ preventScroll: true });
    return keepVisibleOnRotation([panel]);
  }, [activeReport, fromSandbox]);

  const sampleControls = activeReport?.offlineSample && (
    <div style={{ padding: "10px 12px", borderRadius: 4, background: "var(--bone)", fontSize: 14, lineHeight: 1.5 }}>
      <div role="status">
        <strong>{fromSandbox ? "Each visit creates a new sample." : "Offline sample."}</strong>{" "}
        {!fromSandbox && (result?.kind === "single_tx" && result.symbol === "USDC"
            ? "In this example, Alice pays Bob and shares one receipt with her accountant."
            : "Your browser checked simulated data.")}{" "}
        No real payment or recipient was verified on Solana.
      </div>
      <details key={result?.kind}>
        <summary>Inspect sample {result?.kind === "bundle" ? "JSON" : "view key"}</summary>
        <textarea
          aria-label="Simulated sample data"
          readOnly
          rows={4}
          value={activeReport.offlineSample}
          style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12, resize: "vertical" }}
        />
      </details>
      <button
        className="btn-secondary"
        type="button"
        onClick={() => {
          setReport(null);
          if (fromSandbox) {
            window.history.replaceState(window.history.state, "", "#receipt-check");
            requestAnimationFrame(() => {
              sampleButton.current?.focus({ preventScroll: true });
              document.getElementById("receipt-check")?.scrollIntoView({ block: "start" });
            });
          } else sampleButton.current?.focus();
        }}
        style={{ fontSize: 13, minHeight: 36, padding: "5px 10px" }}
      >
        {fromSandbox ? "Check another receipt" : "Clear sample"}
      </button>
      {fromSandbox && (
        <Link
          href={appHref(balanceHref("vip-sol", true), cluster)}
          prefetch={false}
          style={{ display: "inline-block", padding: "10px 12px", color: "var(--vault)", textDecoration: "underline", textUnderlineOffset: 3 }}
        >
          Try a {BALANCE_EXAMPLES["vip-sol"].minimum} balance proof
        </Link>
      )}
    </div>
  );

  return (
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 360px), 1fr))", gap: 20, alignItems: "start", maxWidth: fromSandbox ? 600 : undefined, marginInline: fromSandbox ? "auto" : undefined }}>
      {/* LEFT: Universal Verifier Input */}
      <div
        id="receipt-check"
        tabIndex={-1}
        role="region"
        aria-labelledby="receipt-check-title"
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: 24,
          display: fromSandbox ? "none" : "flex",
          flexDirection: "column",
          gap: 14,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, paddingBottom: 12, borderBottom: "1px solid var(--rule)" }}>
          <strong id="receipt-check-title" style={{ fontSize: 15 }}>Verify a receipt or viewing key</strong>
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 11.5,
              padding: "4px 9px",
              borderRadius: 4,
              background: "var(--vault-tint)",
              color: "var(--vault)",
              border: "1px solid var(--vault-rule)",
              whiteSpace: "nowrap",
            }}
          >
            No wallet needed
          </span>
        </div>

        <div style={{ borderBottom: "1px solid var(--rule)", paddingBottom: 14 }}>
          <strong style={{ fontSize: 14 }}>Try an offline sample</strong>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
            <button ref={paymentButton} type="button" className="btn-secondary" style={{ fontSize: 13, minHeight: 42, padding: "8px 11px" }} onClick={(e) => runOfflineSingleTxSample(e.currentTarget, "USDC")}>
              Alice pays Bob · {SAMPLES[0].amount} USDC
            </button>
            <button type="button" className="btn-secondary" style={{ fontSize: 13, minHeight: 42, padding: "8px 11px" }} onClick={(e) => runOfflineSingleTxSample(e.currentTarget, "SOL")}>
              1 payment · 1.25 SOL
            </button>
            <button type="button" className="btn-secondary" style={{ fontSize: 13, minHeight: 42, padding: "8px 11px" }} onClick={(e) => runOfflineBundleSample(e.currentTarget)}>
              3 invoices · 2.5 SOL
            </button>
          </div>
        </div>

        <p style={{ margin: 0, fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
          For a live check, paste a view key, verification link, payment receipt or Audit Bundle. Your browser reads Solana
          directly. The RPC provider sees which pages and tokens you check. No spending key is needed.
        </p>

        <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 12.5 }}>
          <span style={{ color: "var(--muted)" }}>View key, auditor link, or JSON bundle</span>
          <textarea
            name="auditorDisclosureInput"
            rows={5}
            value={draftInput}
            onChange={(e) => handleInputChange(e.target.value)}
            placeholder="Paste audtx1…, https://audren.xyz/demo/?mode=permissions#verify=audtx1…, Audit Bundle JSON, or audivk1…/audfvk1…"
            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12, resize: "vertical", minHeight: 110 }}
          />
        </label>

        <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ color: "var(--muted)" }}>
              Optional: confirm recipient matches (<code>aud1…</code>, <code>audpq1…</code>, or Solana address)
            </span>
            {wallet && !keysRefusal && (
              <button
                type="button"
                className="btn-secondary"
                style={{ fontSize: 13, minHeight: 36, padding: "5px 10px" }}
                onClick={() => handleRecipientChange(wallet.fullAddress())}
              >
                Use my Vault address
              </button>
            )}
          </div>
          <input
            name="auditorExpectedRecipient"
            aria-label="Optional recipient address to verify"
            type="text"
            value={draftRecipient}
            onChange={(e) => handleRecipientChange(e.target.value)}
            placeholder="Recipient address"
            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
          />
        </div>

        {detectedKeyCluster && detectedKeyCluster !== cluster && (
          <div
            role="alert"
            style={{
              padding: "10px 12px",
              borderRadius: 4,
              border: "1px solid #c97a16",
              background: "rgba(201, 122, 22, 0.08)",
              fontSize: 12.5,
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 8,
            }}
          >
            <span>
              This disclosure is for <strong>Solana {detectedKeyCluster === "devnet" ? "Devnet" : "Mainnet"}</strong>, while the workspace is currently on{" "}
              <strong>{cluster === "devnet" ? "Devnet" : "Mainnet"}</strong>.
            </span>
            {onSwitchCluster && (
              <button
                type="button"
                className="btn-primary"
                style={{ fontSize: 12, padding: "6px 10px" }}
                onClick={() => onSwitchCluster(detectedKeyCluster)}
              >
                Switch to {detectedKeyCluster === "devnet" ? "Devnet" : "Mainnet"}
              </button>
            )}
          </div>
        )}

        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          <button
            type="button"
            className="btn-primary"
            disabled={verifying || !draftInput.trim()}
            onClick={() => void runVerifyOnChain()}
            style={{ flex: "1 1 180px", justifyContent: "center", padding: "11px 16px", fontSize: 14 }}
          >
            {verifying ? (
              <>
                <Loader2 size={15} className="animate-spin" /> Checking Solana…
              </>
            ) : (
              <>
                <ShieldCheck size={15} /> Verify directly on Solana
              </>
            )}
          </button>
          {(draftInput.trim() || draftRecipient.trim()) && (
            <button
              type="button"
              className="btn-secondary"
              disabled={verifying}
              style={{ padding: "11px 13px", fontSize: 13 }}
              onClick={() => {
                verifySeqRef.current += 1;
                setVerifying(false);
                setReport(null);
                onDraftInputChange("");
                onDraftRecipientChange("");
              }}
            >
              Clear
            </button>
          )}
        </div>
      </div>

      {/* RIGHT: Verified Disclosure Result */}
      <div
        id="sample-receipt"
        ref={reportPanel}
        tabIndex={-1}
        role="region"
        aria-labelledby="verification-report-title"
        aria-live="polite"
        aria-busy={verifying}
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: fromSandbox ? "clamp(12px, 3.5vw, 24px)" : 24,
          display: "flex",
          flexDirection: "column",
          gap: fromSandbox ? 10 : 14,
        }}
      >
        {fromSandbox && <SamplePaymentLinks />}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, paddingBottom: fromSandbox ? 0 : 12, borderBottom: fromSandbox ? undefined : "1px solid var(--rule)" }}>
          <strong id="verification-report-title" style={{ fontSize: 15 }}>
            {fromSandbox ? "Sample receipt · Alice pays Bob" : "Verification report"}
          </strong>
          {activeReport?.elapsedMs !== undefined && !verifying && (
            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
              {activeReport.elapsedMs.toFixed(0)} ms
            </span>
          )}
        </div>

        {!fromSandbox && sampleControls}

        {verifying ? (
          <div style={{ padding: 20, borderRadius: 4, background: "var(--bone)", fontSize: 13.5, color: "var(--ink-secondary)", display: "flex", alignItems: "center", gap: 8 }}>
            <Loader2 size={16} className="animate-spin" /> Fetching on-chain LeafPage &amp; token metadata from Solana {cluster === "devnet" ? "Devnet" : "Mainnet"}…
          </div>
        ) : !result ? (
          <div style={{ padding: 16, borderRadius: 4, background: "var(--bone)", fontSize: 13.5, color: "var(--ink-secondary)", lineHeight: 1.6 }}>
            Choose a sample to see what a shared receipt reveals. For a real payment, paste a view key or Audit Bundle and select <strong>Verify directly on Solana</strong>.
            <details style={{ marginTop: 8 }}>
              <summary style={{ cursor: "pointer", paddingBlock: 8 }}>What can I check?</summary>
              <ul style={{ paddingLeft: 18, display: "flex", flexDirection: "column", gap: 6 }}>
                <li>A receipt (<code>audtx1…</code>) shows one payment. The check reads one Solana page and token details.</li>
                <li>An Audit Bundle covers selected payments. The check rejects duplicate receipts.</li>
                <li>Continuous view keys show incoming payments (<code>audivk1…</code>) or vault history (<code>audfvk1…</code>). Neither lets you spend funds.</li>
              </ul>
            </details>
          </div>
        ) : !result.ok || party?.check === "differs" || party?.check === "unresolved" ? (
          <div
            role="alert"
            style={{
              padding: 14,
              borderRadius: 4,
              border: "1px solid var(--vermilion)",
              background: "var(--vermilion-tint)",
              color: "var(--vermilion)",
              display: "flex",
              gap: 10,
              fontSize: 13,
              lineHeight: 1.5,
            }}
          >
            <XCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              <strong>Verification failed</strong>
              <div style={{ marginTop: 4 }}>{(party?.check === "differs" || party?.check === "unresolved" ? party.reason : result.reason) ?? (offline ? "The local sample check failed." : "Disclosure did not match on-chain Solana state.")}</div>
            </div>
          </div>
        ) : result.kind === "single_tx" && result.receipt ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ padding: "12px 14px", borderRadius: 5, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)" }}>
              <VerdictTitle
                confirmed={offline || party?.check === "matches"}
                title={offline ? "Sample receipt checked locally" : "Single Transaction Verified on Solana"}
                unconfirmedTitle="Transaction found on Solana · recipient not checked"
              />
              {!offline && <div style={{ fontSize: 12.5, marginTop: 4 }}>{networkStatement(cluster)}</div>}
              <DisclosureOwner party={party} expected={activeReport?.submittedRecipient} />
              <div style={{ fontSize: 21, fontWeight: 700, fontFamily: "var(--font-mono)", marginTop: 8, color: "var(--ink)", wordBreak: "break-word" }}>
                {result.formattedAmount}{" "}
                {result.metadataAvailable !== false
                  ? formatAuditMintBadge({
                      mint: result.receipt.mint,
                      symbol: result.symbol,
                      isNativeSol: result.isNativeSol,
                      isWrappedSol: result.isWrappedSol,
                      verifiedToken: result.verifiedToken,
                    })
                  : ""}
              </div>
              {result.invRefUtf8 && (
                <div style={{ fontSize: 12.5, marginTop: 4, color: "var(--ink-secondary)" }}>
                  Invoice / Reference <span style={{ color: "var(--muted)" }}>(not verified)</span>:{" "}
                  <code style={{ fontWeight: 600 }}>{claimedText(result.invRefUtf8)}</code>
                </div>
              )}
              <div style={{ fontSize: 12, color: "var(--vault)", marginTop: 6 }}>
                {fromSandbox ? (
                  <>
                    <strong>Alice can share this receipt with her accountant.</strong>{" "}
                    It shows this payment. Her balance stays private and the receipt can’t be used to spend funds. {RECEIPT_LINK_NOTE}
                  </>
                ) : (
                  <>
                    <strong>This key shows one payment, not a vault balance or private payments.</strong>{" "}
                    {RECEIPT_LINK_NOTE} It does not say who paid, and it cannot spend funds.
                  </>
                )}
              </div>
            </div>

            {result.metadataWarning && (
              <div
                role="alert"
                style={{
                  padding: "9px 12px",
                  borderRadius: 4,
                  border: "1px solid #c97a16",
                  background: "rgba(201, 122, 22, 0.08)",
                  fontSize: 12,
                  color: "var(--ink)",
                  display: "flex",
                  gap: 8,
                  lineHeight: 1.5,
                }}
              >
                <AlertTriangle size={15} color="#c97a16" style={{ flexShrink: 0, marginTop: 1 }} />
                <span>{result.metadataWarning}</span>
              </div>
            )}

            {!offline && party?.check !== "matches" && (
              <div
                style={{
                  padding: "9px 12px",
                  borderRadius: 4,
                  border: "1px solid #c97a16",
                  background: "rgba(201, 122, 22, 0.08)",
                  fontSize: 12,
                  color: "var(--ink)",
                  display: "flex",
                  gap: 8,
                  lineHeight: 1.5,
                }}
              >
                <AlertTriangle size={15} color="#c97a16" style={{ flexShrink: 0, marginTop: 1 }} />
                <span>
                  <strong>Recipient NOT checked:</strong> This proves the shielded note exists on Solana, not who received it. Enter a
                  recipient address (<code>aud1…</code> / <code>audpq1…</code>) above to confirm who was paid.
                </span>
              </div>
            )}

            <ReceiptDetails>
              {offline && <summary style={{ fontSize: 14 }}>Receipt details</summary>}
              <dl style={{ margin: 0, display: "grid", gridTemplateColumns: "min(135px, 38%) minmax(0, 1fr)", gap: "8px 12px", fontSize: 12.5 }}>
                {!offline && (
                  <>
                    <dt style={{ color: "var(--muted)" }}>Cluster / Epoch</dt>
                    <dd style={{ margin: 0, fontFamily: "var(--font-mono)" }}>{result.receipt.cluster} · Epoch {result.receipt.epoch}</dd>
                    <dt style={{ color: "var(--muted)" }}>Forest Position</dt>
                    <dd style={{ margin: 0, fontFamily: "var(--font-mono)" }}>#{result.receipt.globalPos} (LeafPage #{result.leafPageId ?? 0}, slot #{result.localSlot ?? 0})</dd>
                  </>
                )}
                <dt style={{ color: "var(--muted)" }}>Commitment</dt>
                <dd style={{ margin: 0 }}>
                  <CopyableId
                    value={result.receipt.commitmentHex}
                    display={shortMiddle(result.receipt.commitmentHex, 14, 10)}
                    copyLabel="Copy note commitment hex"
                  />
                </dd>
                <dt style={{ color: "var(--muted)" }}>Asset Mint</dt>
                <dd style={{ margin: 0 }}>
                  {result.isNativeSol ? (
                    <CopyableId
                      value={SYSTEM_PROGRAM_ID}
                      display="Native SOL (11111111…11111111)"
                      copyLabel="Copy Native SOL system program ID"
                    />
                  ) : (
                    <CopyableId
                      value={result.receipt.mint}
                      display={shortMiddle(result.receipt.mint, 12, 8)}
                      href={solscanAccountUrl(result.receipt.mint, result.receipt.cluster === "devnet" ? "devnet" : "mainnet-beta") ?? undefined}
                      copyLabel="Copy asset mint address"
                      linkTitle={`Inspect ${result.receipt.mint} on Solscan`}
                    />
                  )}
                </dd>
                <dt style={{ color: "var(--muted)" }}>Recipient check</dt>
                <dd
                  style={{
                    margin: 0,
                    color: party?.check === "matches" ? "var(--vault)" : "#9a5b0c",
                    fontWeight: 600,
                  }}
                >
                  {party?.check === "matches"
                    ? "Matched expected recipient"
                    : offline ? "Offline example" : "Not checked (enter recipient above)"}
                </dd>
                {!offline && (
                  <>
                    <dt style={{ color: "var(--muted)" }}>Survives spending</dt>
                    <dd style={{ margin: 0 }}>Yes — LeafPage commitment is permanent even after the note is spent.</dd>
                  </>
                )}
                {result.leafPageAddress && !offline && (
                  <>
                    <dt style={{ color: "var(--muted)" }}>Verified PDA</dt>
                    <dd style={{ margin: 0 }}>
                      <CopyableId
                        value={result.leafPageAddress}
                        display={shortMiddle(result.leafPageAddress, 10, 8)}
                        href={solscanAccountUrl(result.leafPageAddress, result.receipt.cluster === "devnet" ? "devnet" : "mainnet-beta") ?? undefined}
                        copyLabel="Copy verified LeafPage PDA"
                        linkTitle={`Inspect LeafPage ${result.leafPageAddress} on Solscan`}
                      />
                    </dd>
                  </>
                )}
                {typeof result.receipt.txSignature === "string" && result.receipt.txSignature !== "" && !offline && (
                  <>
                    <dt style={{ color: "var(--muted)" }}>Claimed TX (unverified)</dt>
                    <dd style={{ margin: 0 }}>
                      <CopyableId
                        value={result.receipt.txSignature}
                        display={shortMiddle(result.receipt.txSignature, 10, 8)}
                        href={solscanTxUrl(result.receipt.txSignature, result.receipt.cluster === "devnet" ? "devnet" : "mainnet-beta") ?? undefined}
                        copyLabel="Copy claimed transaction signature"
                        linkTitle={`Inspect transaction ${result.receipt.txSignature} on Solscan`}
                      />
                      <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 2 }}>
                        Sender-supplied reference; not cryptographically tied to the verified LeafPage commitment above.
                      </div>
                    </dd>
                  </>
                )}
              </dl>
            </ReceiptDetails>
          </div>
        ) : result.kind === "bundle" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ padding: "12px 14px", borderRadius: 5, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)" }}>
              <VerdictTitle
                confirmed={offline || party?.check === "matches"}
                title={`${offline ? "Sample bundle checked locally" : "Audit Bundle Verified on Solana"} (${receiptCount(result.verifiedCount)})`}
                unconfirmedTitle={`Payments found on Solana · recipient not checked (${receiptCount(result.verifiedCount)})`}
              />
              {!offline && <div style={{ fontSize: 12.5, marginTop: 4 }}>{networkStatement(cluster)}</div>}
              <DisclosureOwner party={party} expected={activeReport?.submittedRecipient} />
              <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
                {result.totalsSummary.map((t) => (
                  <div
                    key={t.mint}
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12.5,
                      padding: "6px 9px",
                      borderRadius: 4,
                      background: "var(--sheet)",
                      border: t.verifiedToken ? "1px solid var(--vault-rule)" : "1px solid #c97a16",
                    }}
                  >
                    <strong>
                      Total: {t.formattedTotal}{" "}
                      {t.metadataAvailable ? formatAuditMintBadge(t) : ""}
                    </strong>
                    {!t.isNativeSol && (
                      <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 2, display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span>Mint:</span>
                        <CopyableId
                          value={t.mint}
                          display={shortMiddle(t.mint, 10, 8)}
                          href={solscanAccountUrl(t.mint, result.cluster === "devnet" ? "devnet" : "mainnet-beta") ?? undefined}
                          copyLabel={`Copy ${t.symbol} mint address`}
                          linkTitle={`Inspect ${t.mint} on Solscan`}
                        />
                      </div>
                    )}
                    {t.metadataWarning && (
                      <div style={{ fontSize: 11, color: "#9a5b0c", marginTop: 2 }}>{t.metadataWarning}</div>
                    )}
                  </div>
                ))}
              </div>
              <div style={{ fontSize: 12, color: "var(--vault)", marginTop: 6 }}>
                <strong>Only the selected payments are visible.</strong> This bundle cannot spend funds. Duplicate receipts are rejected.
              </div>
            </div>

            {result.label && (
              <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>
                Sender-supplied label <span style={{ color: "var(--muted)" }}>(not verified)</span>:{" "}
                <code style={{ fontWeight: 600 }}>{claimedText(result.label)}</code>
              </div>
            )}

            {!offline && party?.check !== "matches" && (
              <div
                style={{
                  padding: "9px 12px",
                  borderRadius: 4,
                  border: "1px solid #c97a16",
                  background: "rgba(201, 122, 22, 0.08)",
                  fontSize: 12,
                  color: "var(--ink)",
                  display: "flex",
                  gap: 8,
                  lineHeight: 1.5,
                }}
              >
                <AlertTriangle size={15} color="#c97a16" style={{ flexShrink: 0, marginTop: 1 }} />
                <span>
                  <strong>Recipient NOT checked:</strong> This proves the shielded notes exist on Solana, not who received them. Enter a
                  recipient address (<code>aud1…</code> / <code>audpq1…</code>) above to confirm who was paid.
                </span>
              </div>
            )}
            <dl style={{ margin: 0, display: "grid", gridTemplateColumns: "min(135px, 38%) minmax(0, 1fr)", gap: "8px 12px", fontSize: 12.5 }}>
              <dt style={{ color: "var(--muted)" }}>Recipient check</dt>
              <dd
                style={{
                  margin: 0,
                  color: party?.check === "matches" ? "var(--vault)" : "#9a5b0c",
                  fontWeight: 600,
                }}
              >
                {party?.check === "matches"
                  ? "Every receipt matched the expected recipient"
                  : offline ? "Offline example" : "Not checked (enter recipient above)"}
              </dd>
            </dl>

            <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 300, overflowY: "auto" }}>
              {result.items.map((item, idx) => (
                <div
                  key={`${item.receipt.globalPos}:${item.receipt.commitmentHex}`}
                  style={{
                    padding: "8px 11px",
                    borderRadius: 4,
                    border: "1px solid var(--rule)",
                    background: "var(--paper)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 12.5,
                  }}
                >
                  <div>
                    <strong style={{ fontFamily: "var(--font-mono)" }}>
                      #{idx + 1}: {item.formattedAmount}{" "}
                      {item.metadataAvailable
                        ? formatAuditMintBadge({
                            mint: item.receipt.mint,
                            symbol: item.symbol,
                            isNativeSol: item.isNativeSol,
                            isWrappedSol: item.isWrappedSol,
                            verifiedToken: item.verifiedToken,
                          })
                        : ""}
                    </strong>
                    {item.invRefUtf8 && (
                      <span style={{ marginLeft: 8, color: "var(--muted)" }}>
                        Ref (not verified): <code>{claimedText(item.invRefUtf8)}</code>
                      </span>
                    )}
                  </div>
                  {!offline && (
                    <span style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: "var(--muted)" }}>
                      Pos #{item.receipt.globalPos}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        ) : result.kind === "viewing_key" ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ padding: "12px 14px", borderRadius: 5, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)" }}>
              <VerdictTitle
                confirmed={party?.check === "matches"}
                title={result.keyKind === "ivk" ? "Incoming Viewing Key (audivk1…) Verified" : "Full Watch-Only Viewing Key (audfvk1…) Verified"}
                unconfirmedTitle={`${result.keyKind === "ivk" ? "Incoming viewing key (audivk1…)" : "Full viewing key (audfvk1…)"} read · owner not checked`}
              />
              {!offline && <div style={{ fontSize: 12.5, marginTop: 4 }}>{networkStatement(cluster)}</div>}
              <DisclosureOwner party={party} expected={activeReport?.submittedRecipient} />
              <div style={{ fontSize: 12.5, marginTop: 4, color: "var(--ink-secondary)" }}>
                Scope:{" "}
                <strong>
                  {result.keyKind === "ivk"
                    ? "Incoming payments only (spent status unavailable)"
                    : "Vault history (this key cannot verify the amounts of swap outputs, refunds and Token-2022 deposits, so the balance leaves them out)"}
                </strong>{" "}
                · <strong>Read-only (cannot spend)</strong> · {result.notes.length} note{result.notes.length === 1 ? "" : "s"} found
              </div>
              {result.balancesByAsset.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
                  {result.balancesByAsset.map((b) => (
                    <span
                      key={`${b.assetId[0]}:${b.assetId[1]}`}
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: 12.5,
                        fontWeight: 700,
                        padding: "4px 9px",
                        borderRadius: 4,
                        background: "var(--sheet)",
                        border: "1px solid var(--vault-rule)",
                      }}
                    >
                      {result.spentStatusAvailable ? "Unspent, as the key claims" : "Total received"}:{" "}
                      {b.decimals !== undefined
                        ? `${formatTokenAmount(b.totalAtomic, b.decimals, b.decimals)} ${b.symbol ?? "(unknown token)"}`
                        : `${b.totalAtomic.toString()} atomic units`}
                      {!b.isNativeSol && (
                        <span style={{ display: "block", fontSize: 11, fontWeight: 400, color: "var(--muted)", marginTop: 2 }}>
                          Mint:{" "}
                          {b.mint ? (
                            <CopyableId
                              value={b.mint}
                              display={shortMiddle(b.mint, 10, 8)}
                              href={solscanAccountUrl(b.mint, result.cluster === "devnet" ? "devnet" : "mainnet-beta") ?? undefined}
                              copyLabel="Copy token mint address"
                              linkTitle={`Inspect ${b.mint} on Solscan`}
                            />
                          ) : (
                            "not known to this browser"
                          )}
                        </span>
                      )}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {party?.check !== "matches" && (
              <div
                style={{
                  padding: "9px 12px",
                  borderRadius: 4,
                  border: "1px solid #c97a16",
                  background: "rgba(201, 122, 22, 0.08)",
                  fontSize: 12,
                  color: "var(--ink)",
                  display: "flex",
                  gap: 8,
                  lineHeight: 1.5,
                }}
              >
                <AlertTriangle size={15} color="#c97a16" style={{ flexShrink: 0, marginTop: 1 }} />
                <span>
                  <strong>Owner NOT checked:</strong> Anyone can make a viewing key for a vault of their own. This shows what the vault behind this key
                  received, not whose vault it is. Enter the recipient address (<code>aud1…</code> / <code>audpq1…</code>) above to confirm it.
                </span>
              </div>
            )}

            {viewingKeyCautions(result).map((caution) => (
              <div key={caution} role="status" className="empty-vault-notice" style={{ fontSize: 12 }}>{caution}</div>
            ))}

            {result.notes.length === 0 ? (
              <div style={{ fontSize: 12.5, color: "var(--muted)" }}>
                No matching notes found on {result.cluster} Epoch {result.epoch}.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 280, overflowY: "auto" }}>
                {result.notes.map((n) => {
                  const asset = noteAssets.get(n.assetId);
                  const inv = claimedText(n.invRef);
                  return (
                    <div
                      key={`${n.globalPos}:${bytesToHex(digestToBytes(n.cm))}`}
                      style={{
                        padding: "8px 11px",
                        borderRadius: 4,
                        border: "1px solid var(--rule)",
                        background: "var(--paper)",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 8,
                        fontSize: 12.5,
                      }}
                    >
                      <div>
                        <strong style={{ fontFamily: "var(--font-mono)" }}>
                          {asset ? `${formatTokenAmount(n.amount, asset.decimals, asset.decimals)} ${tokenLabel(asset)}` : `${n.amount.toString()} atomic units`}
                        </strong>
                        <span style={{ marginLeft: 8, color: "var(--muted)" }}>{sourceLabel(n.source)}</span>
                        {inv && <span style={{ marginLeft: 8, fontFamily: "var(--font-mono)", fontSize: 11.5 }}>Ref (not verified): {inv}</span>}
                      </div>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: n.spent || !n.commitmentAuthenticated ? "var(--muted)" : "var(--vault)" }}>
                        Pos #{n.globalPos}
                        {n.spent
                          ? " · Spent (claimed)"
                          : !n.commitmentAuthenticated
                            ? " · Amount not verified"
                            : result.spentStatusAvailable
                              ? " · Unspent (claimed)"
                              : ""}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ) : (
          <div style={{ display: "flex", gap: 8, fontSize: 13, color: "var(--muted)" }}>
            <AlertCircle size={16} /> Unable to display verification result.
          </div>
        )}
        {fromSandbox && sampleControls}
      </div>
    </div>
  );
}
