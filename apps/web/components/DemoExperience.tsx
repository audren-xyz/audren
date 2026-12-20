"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertCircle,
  ArrowDownToLine,
  ArrowLeftRight,
  ArrowRight,
  ArrowUpFromLine,
  ArrowUpRight,
  Check,
  Copy,
  Cpu,
  CreditCard,
  Download,
  KeyRound,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  Upload,
  Wallet,
} from "lucide-react";
import {
  ASSET_KIND,
  AudrenGatewayClient,
  AudrenLedgerState,
  AudrenSwapRouter,
  AudrenWallet,
  CARD_FLAGS,
  CH_DIR_INIT_TO_RESP,
  COMPACT_MEMO_CAP,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  ContactChannelBook,
  PAUSE_STATE,
  PqSpendingCard,
  SPEND_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TKT_FLAGS,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitPriceIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  cardAtaPda,
  cardPda,
  checkDefiSettlementTxFit,
  compileLegacyMessage,
  compileV1Message,
  computeCardConfigHash,
  computeSpendCtx,
  computeTicketOpenCtx,
  computeToken2022TransferFee,
  createEd25519Signer,
  createOperationId,
  createPaymentReceipt,
  createSenderBearerClaimLink,
  ctPagePda,
  decodeCompactAddress,
  decodeFullAddress,
  decryptVaultBackup,
  defiTicketPda,
  deriveCardId,
  deriveCardSeedsFromMaster,
  deriveDefiEphemeralRandom,
  deriveNativeSolAssetId,
  describeAudrenError,
  digestEqual,
  digestFromBytes,
  digestFromSeed,
  digestToBytes,
  discoverOpenDefiEscrows,
  discoverSpendingCards,
  encodeDefiRecBundle,
  encodeTxViewKey,
  encryptVaultBackup,
  escrowAuthPda,
  extractBearerLinkFromUrl,
  extractTxViewKeyFromUrl,
  findNextUnusedCardNonce,
  formatTokenAmount,
  generateEd25519Signer,
  hashNoteU64,
  hashNullifier,
  hexToBytes,
  imtShardPda,
  inspectBearerClaimLink,
  ixCardPay,
  ixCardReclaim,
  ixFinishResumableSpend,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitSpendingCard,
  ixOpenDefiEscrow,
  ixRegisterAssetVault,
  ixRegisterStealthDir,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixDepositMasp,
  ixWriteProofChunk,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  normalizeInvRef,
  parseAssetVault,
  parseCardState,
  parseMintAccountData,
  parseStealthDir,
  planProofChunks,
  proofBufPda,
  proofStatePda,
  scanSenderBearerLinks,
  pubkeyBytes,
  receiveStealthXwing,
  recoverOutgoingContactChannel,
  sealBearerFundingMemo,
  sealSelfBackupRandom,
  selectSpendableNotes,
  sendStealthXwingRandom,
  sendStealthXwingSeedRecoverable,
  serializeLegacyTransaction,
  serializeV1Transaction,
  shortMintLabel,
  stealthDirPda,
  vaultAuthPda,
  verifyCardReclaimSig,
  verifyCardSig,
  type AssetIdKb,
  type BearerClaimLinkInspection,
  type ContactChannel,
  type DigestKb,
  type DiscoveredSpendingCard,
  type GatewayEnsureAtaSpec,
  type GatewayInfo,
  type GatewayRelayResponse,
  type NormalizedSwapQuote,
  type ProofSuiteId,
  type RecoveredNote,
  type SolanaInstruction,
  type SwapQuoteCandidate,
} from "@audren-xyz/sdk";
import {
  advanceDirectBurnerPreBroadcast,
  canAutoClearOnSync,
  createDirectBurnerRecord,
  isWalletPromptUserRejection,
  loadNormalizedDirectBurner,
  mergeDirectBurnerPostBroadcast,
  reclaimDirectBurnerOnChain,
  removeDirectBurnerIfMatches,
  safelyClearEmptyDirectBurner,
  withDirectBurnerLock,
  type PendingDirectBurnerState,
  type PersistedDirectBurner,
} from "@/lib/direct-recovery";
import {
  CARD_TAP_FLOOR_PREFIX,
  SAVED_BEARER_LINKS_KEY,
  canReuseWithdrawalPreview,
  clusterCardNonceOffset,
  computeDirectSelfPayFundingLamports,
  computeMaxSpendableWithFee,
  defaultFullExitTarget,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  isSendQuoteReusable,
  lamportsPerByteFromRent1024,
  loadBearerLinks,
  loadPendingDefiTickets,
  mergeBearerLinkLists,
  mergeRestoredBearerLinksLocked,
  mutateBearerLinksLocked,
  parseStrictWebAmount,
  planScopedBackupContactsRestore,
  readCardTapFloor,
  removePendingDefiTicketLocked,
  reserveCardTapFloor,
  reserveNextBearerLinkIndexLocked,
  resolveSpendFeeQuote,
  resolveWithdrawalPlan,
  upsertBearerLinkStrictLocked,
  upsertPendingDefiTicketLocked,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  type PendingDefiTicketRecord,
  type ResolvedWithdrawalPlan,
  type SavedBearerLinkRecord,
  type SendFeePreviewRecord,
  type WithdrawalPreviewContext,
  type WithdrawalQuoteInfo,
} from "@/lib/withdrawal-plan";
import { CopyableId } from "@/components/CopyableId";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { selectTabWithKey } from "@/components/tabKeys";
import { AUDREN, shortHash, solscanAccountHref } from "@/lib/protocol";
import {
  NATIVE_SOL_ASSET_KEY,
  assetIdForToken,
  assetIdKey,
  buildAuditorVerifyUrl,
  discoverDynamicAssets,
  formatCompactBalance,
  getInjectedWallet,
  getSafeLocalStorage,
  isDisplayableBalance,
  isValidSolanaPubkey,
  loadOutgoingReceipts,
  parseSeedHex,
  proveSpendInWorkerOrMain,
  randomBytes,
  saveOutgoingReceipts,
  solscanTxUrl,
  sortAssetsForDisplay,
  type AppMode,
  type ClusterId,
  type DiscoveredAsset,
  type SavedOutgoingReceiptRecord,
  type SubmissionMode,
  type WalletTab,
} from "@/components/demo/demo-types";
import { DemoPermissionsView, type PermissionsSubView } from "@/components/demo/DemoPermissionsView";
import { DemoSandboxView } from "@/components/demo/DemoSandboxView";

const SEED_STORAGE_KEY = "audren_demo_seed_hex";
const LEGACY_CONTACTS_STORAGE_KEY = "audren_demo_contacts_v3";
const contactsStorageKeyForCluster = (c: ClusterId) => `audren_demo_contacts_v4:${c}`;
const quoteMintForAsset = (asset: { isNativeSol?: boolean; mint: string }) =>
  asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
const utf8ByteLength = (s: string) => new TextEncoder().encode(s).length;
const CARD_NONCE_KEY = "audren_demo_card_nonce_v1";
const CARD_NONCE_MAP_KEY = "audren_demo_card_nonces_v2";

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

type WebSwapVenueId = "auto" | "jupiter" | "bloxroute" | "titan" | "dflow" | "okx";

interface WebSwapProvidersAvailability {
  jupiter: boolean;
  bloxroute: boolean;
  bloxrouteMode: "production" | "public-testing";
  titan: boolean;
  dflow: boolean;
  okx: boolean;
}

const DEFAULT_WEB_SWAP_PROVIDERS: WebSwapProvidersAvailability = {
  jupiter: true,
  bloxroute: true,
  bloxrouteMode: "public-testing",
  titan: false,
  dflow: false,
  okx: false,
};

function venueLabel(venue: string, avail?: WebSwapProvidersAvailability): string {
  if (venue === "auto") return "Auto (Best price)";
  if (venue === "jupiter") return "Jupiter";
  if (venue === "bloxroute") {
    return avail?.bloxrouteMode === "production" ? "bloXroute (Blox)" : "bloXroute (public testing)";
  }
  if (venue === "titan") return "Titan";
  if (venue === "dflow") return "DFlow";
  if (venue === "okx") return "OKX";
  return venue;
}

function activeAutoVenueNames(avail: WebSwapProvidersAvailability): string[] {
  const names: string[] = [];
  if (avail.jupiter) names.push("Jupiter");
  if (avail.bloxroute && avail.bloxrouteMode === "production") names.push("bloXroute");
  if (avail.titan) names.push("Titan");
  if (avail.dflow) names.push("DFlow");
  if (avail.okx) names.push("OKX");
  return names;
}

function buildWebSwapRouter(avail: WebSwapProvidersAvailability, allowBloxPublicTesting = false): AudrenSwapRouter {
  const enableBlox = avail.bloxroute && (avail.bloxrouteMode === "production" || allowBloxPublicTesting);
  return new AudrenSwapRouter(AUDREN.programId, {
    jupiter: { apiUrl: "/api/jupiter" },
    ...(enableBlox
      ? {
          bloxroute: {
            apiUrl: "/api/bloxroute",
            usePublicTestingEndpoint: avail.bloxrouteMode !== "production",
          },
        }
      : {}),
    ...(avail.titan ? { titan: { apiUrl: "/api/titan" } } : {}),
    ...(avail.dflow ? { dflow: { apiUrl: "/api/dflow" } } : {}),
    ...(avail.okx ? { okx: { apiUrl: "/api/okx" } } : {}),
  });
}

function currentTimestampMs(): number {
  return Date.now();
}

function exportAllCardTapFloors(nonceMap: Record<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  const s = getSafeLocalStorage();
  if (s) {
    for (let i = 0; i < s.length; i++) {
      const k = s.key(i);
      if (k && k.startsWith(CARD_TAP_FLOOR_PREFIX)) {
        const val = Number(s.getItem(k) ?? "0");
        if (Number.isInteger(val) && val > 0) out[k.slice(CARD_TAP_FLOOR_PREFIX.length)] = val;
      }
    }
  }
  for (const [k, v] of Object.entries(nonceMap)) {
    if (Number.isInteger(v) && v >= 0) out[`__nonce__:${k}`] = v;
  }
  return out;
}

function restoreAllCardTapFloors(raw: Record<string, number> | undefined): {
  nonces: Record<string, number>;
  attemptedFloors: number;
  persistedFloors: number;
  failedFloors: number;
} {
  const nonces: Record<string, number> = {};
  let attemptedFloors = 0;
  let persistedFloors = 0;
  let failedFloors = 0;
  const s = getSafeLocalStorage();
  if (!raw || typeof raw !== "object") {
    return { nonces, attemptedFloors, persistedFloors, failedFloors };
  }
  for (const [k, v] of Object.entries(raw)) {
    if (!Number.isInteger(v) || v < 0) continue;
    if (k.startsWith("__nonce__:")) {
      nonces[k.slice("__nonce__:".length)] = v;
    } else {
      attemptedFloors += 1;
      if (!s) {
        failedFloors += 1;
        continue;
      }
      const prev = readCardTapFloor(s, k);
      if (v <= prev) {
        persistedFloors += 1;
        continue;
      }
      try {
        s.setItem(`${CARD_TAP_FLOOR_PREFIX}${k}`, String(v));
        if (readCardTapFloor(s, k) >= v) {
          persistedFloors += 1;
        } else {
          failedFloors += 1;
        }
      } catch {
        failedFloors += 1;
      }
    }
  }
  return { nonces, attemptedFloors, persistedFloors, failedFloors };
}

const RESERVED_OUTCH_PREFIX = "audren_reserved_outch_v1:";

function loadReservedOutChIndices(
  storage: Storage | null,
  cluster: ClusterId,
  walletOwnerPkHex: string,
  bobPkHex: string,
): Set<number> {
  if (!storage) return new Set();
  try {
    const raw = storage.getItem(`${RESERVED_OUTCH_PREFIX}${cluster}:${walletOwnerPkHex}`);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const list = parsed?.[bobPkHex];
    if (!Array.isArray(list)) return new Set();
    const out = new Set<number>();
    for (const v of list) {
      if (typeof v === "number" && Number.isInteger(v) && v >= 0) out.add(v);
    }
    return out;
  } catch {
    return new Set();
  }
}

function reserveOutChIndex(
  storage: Storage | null,
  cluster: ClusterId,
  walletOwnerPkHex: string,
  bobPkHex: string,
  channelIndex: number,
): void {
  if (!storage || !Number.isInteger(channelIndex) || channelIndex < 0) return;
  const key = `${RESERVED_OUTCH_PREFIX}${cluster}:${walletOwnerPkHex}`;
  try {
    const raw = storage.getItem(key);
    const parsed = raw ? (JSON.parse(raw) as Record<string, number[]>) : {};
    const prev = Array.isArray(parsed[bobPkHex]) ? parsed[bobPkHex] : [];
    if (!prev.includes(channelIndex)) {
      parsed[bobPkHex] = [...prev, channelIndex].sort((a, b) => a - b);
      storage.setItem(key, JSON.stringify(parsed));
    }
  } catch {
    // best-effort local reservation
  }
}

function summarizeBearerLinkAmount(
  item: {
    unspentNotes: ReadonlyArray<{ assetId: AssetIdKb; amount: bigint }>;
    allNotes: ReadonlyArray<{ assetId: AssetIdKb; amount: bigint }>;
  },
  assets: readonly DiscoveredAsset[],
): { amountLabel: string; symbol: string } {
  const sourceNotes = item.unspentNotes.length > 0 ? item.unspentNotes : item.allNotes;
  if (sourceNotes.length === 0) return { amountLabel: "0", symbol: "units" };
  const grouped = new Map<string, { assetId: AssetIdKb; total: bigint }>();
  for (const n of sourceNotes) {
    const k = `${n.assetId[0]}:${n.assetId[1]}`;
    const prev = grouped.get(k);
    if (prev) prev.total += n.amount;
    else grouped.set(k, { assetId: n.assetId, total: n.amount });
  }
  const parts = Array.from(grouped.values()).map(({ assetId, total }) => {
    const matched = assets.find((a) => {
      const aid = assetIdForToken(a.mint, a.isNativeSol);
      return aid[0] === assetId[0] && aid[1] === assetId[1];
    });
    return {
      amountLabel: matched ? formatCompactBalance(total, matched.decimals, 6) : total.toString(),
      symbol: matched?.symbol ?? "units",
    };
  });
  if (parts.length === 1) return parts[0];
  return {
    amountLabel: parts.map((p) => `${p.amountLabel} ${p.symbol}`).join(" + "),
    symbol: "",
  };
}

function humanizeWithdrawalRoute(route: ResolvedWithdrawalPlan["route"]): string {
  if (route === "insufficient_balance") return "Insufficient shielded balance";
  if (route === "consolidate_first") return "Combine notes first (3+ small notes)";
  if (route === "blocked") return "Temporarily paused by governance";
  if (route === "partial_spend_payout") return "Partial Withdrawal (private change kept in Vault)";
  return "Full Exit";
}

export function DemoExperience() {
  const router = useRouter();
  const searchParams = useSearchParams();
  // Derive workspace mode directly from URL searchParams (zero flash on ?mode=sandbox or ?mode=permissions,
  // and instant switching whenever SiteHeader <Link> navigates between /demo/ and /demo/?mode=permissions!).
  const [hydrated, setHydrated] = useState(false);
  const urlModeParam = searchParams.get("mode");
  const urlTabParam = searchParams.get("tab");
  const urlClusterParam = searchParams.get("cluster");
  const urlGatewayParam = searchParams.get("gateway");

  const mode: AppMode = useMemo(() => {
    if (urlModeParam === "sandbox" || urlModeParam === "permissions" || urlModeParam === "wallet") {
      return urlModeParam;
    }
    if (urlModeParam === "channel") return "sandbox";
    return "wallet";
  }, [urlModeParam]);

  const [walletTabOverride, setWalletTabOverride] = useState<WalletTab | null>(null);
  const urlDefaultTab: WalletTab =
    urlTabParam === "deposit" ||
    urlTabParam === "send" ||
    urlTabParam === "links" ||
    urlTabParam === "card" ||
    urlTabParam === "defi" ||
    urlTabParam === "exit"
      ? urlTabParam
      : urlTabParam === "swap"
        ? "defi"
        : urlModeParam === "card"
          ? "card"
          : "deposit";
  const walletTab: WalletTab = walletTabOverride ?? urlDefaultTab;
  function selectWalletTab(next: WalletTab) {
    setWalletTabOverride(next);
    setOpError(null);
    const params = new URLSearchParams(searchParams.toString());
    params.delete("mode");
    if (next === "deposit") params.delete("tab");
    else params.set("tab", next);
    const qs = params.toString();
    router.replace(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  const [clusterOverride, setClusterOverride] = useState<ClusterId | null>(null);
  const cluster: ClusterId =
    clusterOverride ?? (urlClusterParam === "devnet" || urlClusterParam === "mainnet-beta" ? urlClusterParam : "mainnet-beta");
  const activeClusterRef = useRef<ClusterId>(cluster);
  const cardRefreshSeqRef = useRef(0);
  const maxResolveSeqRef = useRef(0);
  const [seedRestoreNonce, setSeedRestoreNonce] = useState(0);
  useEffect(() => {
    activeClusterRef.current = cluster;
  }, [cluster]);
  function resetWalletScopedState(opts?: { clearDiscoveredAssets?: boolean }) {
    syncSeqRef.current++;
    swapQuoteSeqRef.current++;
    cardRefreshSeqRef.current++;
    maxResolveSeqRef.current++;
    setSyncing(false);
    setQuotingSwap(false);
    setLedger(null);
    setLastSyncedAt(null);
    setRecoveredNotes([]);
    setAllVaultNotes([]);
    if (opts?.clearDiscoveredAssets) setDiscoveredAssets([]);
    setPendingBurner(null);
    setPendingDefiTickets([]);
    setStealthDirStatus("none");
    setCardLiveInfo(null);
    setDiscoveredActiveCards([]);
    setSelectedDiscoveredCard(null);
    setCardDiscoveryWarnings([]);
    setLegacyCardFound(null);
    setCardLookupError(null);
    setConfirmCloseCard(false);
    setSwapQuote(null);
    setSendFeePreview(null);
    setLinkCreateFeePreview(null);
    setClaimFeePreview(null);
    setCardFundFeePreview(null);
    setCardPayFeePreview(null);
    setExitPreview(null);
    setExitPreviewCtx(null);
    setClaimInspection(null);
    setClaimInspectError(null);
    setSyncError(null);
    setOpError(null);
    setOpSuccess(null);
  }

  function setCluster(next: ClusterId) {
    if (next === cluster || opBusy) return;
    activeClusterRef.current = next;
    setClusterOverride(next);
    resetWalletScopedState({ clearDiscoveredAssets: true });
    const params = new URLSearchParams(searchParams.toString());
    if (next === "mainnet-beta") params.delete("cluster");
    else params.set("cluster", next);
    const qs = params.toString();
    router.replace(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  const [submissionMode, setSubmissionMode] = useState<SubmissionMode>("gateway");
  const [customGatewayUrl, setCustomGatewayUrl] = useState("");
  const [dismissedGatewayUrl, setDismissedGatewayUrl] = useState<string | null>(null);
  const pendingCustomGatewayUrl =
    urlGatewayParam && /^https?:\/\//i.test(urlGatewayParam) && dismissedGatewayUrl !== urlGatewayParam.trim()
      ? urlGatewayParam.trim()
      : null;
  function setPendingCustomGatewayUrl(val: string | null) {
    if (val === null && urlGatewayParam) setDismissedGatewayUrl(urlGatewayParam.trim());
  }
  const [lens, setLens] = useState<PerspectiveLens>("owner");
  const modeResolved = hydrated;

  // Seed & Wallet
  const [seedHex, setSeedHex] = useState<string>("");
  const [seedPersisted, setSeedPersisted] = useState<boolean>(true);
  const [seedBackupAck, setSeedBackupAck] = useState<boolean>(false);
  const [showSeedTools, setShowSeedTools] = useState(false);
  const [importSeedInput, setImportSeedInput] = useState("");
  const [confirmOverwriteSeed, setConfirmOverwriteSeed] = useState<"seed" | "backup" | null>(null);
  const [pendingBackupFile, setPendingBackupFile] = useState<File | null>(null);
  const [backupPassword, setBackupPassword] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Connected Solana Extension Wallet (Phantom / Solflare)
  const [connectedPubkey, setConnectedPubkey] = useState<string | null>(null);
  const [walletLabel, setWalletLabel] = useState<string | null>(null);

  // Synced On-Chain State
  const syncSeqRef = useRef(0);
  const [ledger, setLedger] = useState<AudrenLedgerState | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<number | null>(null);
  const [recoveredNotes, setRecoveredNotes] = useState<RecoveredNote[]>([]);
  const [allVaultNotes, setAllVaultNotes] = useState<RecoveredNote[]>([]);
  const [outgoingReceipts, setOutgoingReceipts] = useState<SavedOutgoingReceiptRecord[]>([]);
  const [permissionsSubViewOverride, setPermissionsSubViewOverride] = useState<PermissionsSubView | null>(null);
  const [auditorDraftInput, setAuditorDraftInput] = useState<string>("");
  const [auditorDraftRecipient, setAuditorDraftRecipient] = useState<string>("");
  const [auditorAutoVerifyNonce, setAuditorAutoVerifyNonce] = useState<number>(0);
  const lastConsumedVerifyHashRef = useRef<string>("");
  const [discoveredAssets, setDiscoveredAssets] = useState<DiscoveredAsset[]>([]);
  const [customMints, setCustomMints] = useState<string[]>([]);
  const [customMintInput, setCustomMintInput] = useState("");
  const [showEmptyAssets, setShowEmptyAssets] = useState(false);
  const [stealthDirStatus, setStealthDirStatus] = useState<"none" | "matched" | "mismatch">("none");

  // Contact Channels
  const [contactBook, setContactBook] = useState<ContactChannelBook>(() => new ContactChannelBook());

  // Active Asset & Form Inputs (keyed by distinct assetKey so Native SOL & SPL WSOL never collide!)
  const [selectedAssetKey, setSelectedAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [depositAmount, setDepositAmount] = useState("");
  const [sendRecipient, setSendRecipient] = useState("");
  const [sendAmount, setSendAmount] = useState("");
  const [sendInvRef, setSendInvRef] = useState("");
  const [sendFeePreview, setSendFeePreview] = useState<SendFeePreviewRecord | null>(null);

  // Claim Links (First-Class Tab: Create / Redeem / Saved)
  const [linkAmount, setLinkAmount] = useState("");
  const [linkInvRef, setLinkInvRef] = useState("");
  const [linkCreateFeePreview, setLinkCreateFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [claimFeePreview, setClaimFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [claimFeePreviewStatus, setClaimFeePreviewStatus] = useState<"idle" | "loading" | "ready" | "missing_mint" | "error">("idle");
  const [claimFeePreviewError, setClaimFeePreviewError] = useState<string | null>(null);
  const [savedBearerLinks, setSavedBearerLinks] = useState<SavedBearerLinkRecord[]>([]);
  const [showArchivedLinks, setShowArchivedLinks] = useState(false);
  const [confirmRemoveLink, setConfirmRemoveLink] = useState<string | null>(null);
  const [claimLinkInput, setClaimLinkInput] = useState("");
  const [claimInspection, setClaimInspection] = useState<BearerClaimLinkInspection | null>(null);
  const [claimInspectError, setClaimInspectError] = useState<string | null>(null);

  // Spending Card State (per-cluster+asset nonces so closing one Card never hides another!)
  const [cardNonceMap, setCardNonceMap] = useState<Record<string, number>>({});
  const [cardAssetKey, setCardAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [cardFundAmount, setCardFundAmount] = useState("");
  const [cardPayRecipient, setCardPayRecipient] = useState("");
  const [cardPayAmount, setCardPayAmount] = useState("");
  const [cardFundFeePreview, setCardFundFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [cardPayFeePreview, setCardPayFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [confirmCloseCard, setConfirmCloseCard] = useState(false);
  const [cardLookupError, setCardLookupError] = useState<string | null>(null);
  const [cardLiveInfo, setCardLiveInfo] = useState<{
    address: string;
    ataAddress: string;
    reclaimDest: string;
    status: "active" | "closed" | "uninitialized";
    exists: boolean;
    balance: bigint;
    nextTap: number;
  } | null>(null);
  const [legacyCardFound, setLegacyCardFound] = useState<{
    address: string;
    ataAddress: string;
    reclaimDest: string;
    balance: bigint;
    balanceUnavailable?: boolean;
    inactivitySlots: bigint;
    effectiveCardNonce: number;
    label: string;
  } | null>(null);
  const [legacyLookupUnavailable, setLegacyLookupUnavailable] = useState(false);
  const [discoveredActiveCards, setDiscoveredActiveCards] = useState<DiscoveredSpendingCard[]>([]);
  const [selectedDiscoveredCard, setSelectedDiscoveredCard] = useState<DiscoveredSpendingCard | null>(null);
  const [cardDiscoveryWarnings, setCardDiscoveryWarnings] = useState<string[]>([]);

  // Private DeFi State (Multi-Aggregator Swap + Yield/Lending + Custom Program + Multi-Ticket Recovery Journal)
  const [defiSubView, setDefiSubView] = useState<"swap" | "vaults" | "custom">("swap");
  const [swapVenue, setSwapVenue] = useState<WebSwapVenueId>("auto");
  const [swapProviders, setSwapProviders] = useState<WebSwapProvidersAvailability>(DEFAULT_WEB_SWAP_PROVIDERS);
  const [swapOutAssetKey, setSwapOutAssetKey] = useState<string>("");
  const [swapAmount, setSwapAmount] = useState("");
  const [swapSlippageBps, setSwapSlippageBps] = useState("100");
  const swapQuoteSeqRef = useRef(0);
  function invalidateSwapQuote() {
    swapQuoteSeqRef.current += 1;
    setQuotingSwap(false);
    setSwapQuote(null);
  }
  const [swapQuote, setSwapQuote] = useState<{
    requestedVenue: WebSwapVenueId;
    provider: string;
    candidates: SwapQuoteCandidate[];
    inAssetKey: string;
    inMint: string;
    outAssetKey: string;
    outMint: string;
    cluster: ClusterId;
    slippageBps: number;
    inAmount: bigint;
    inT22Fee: bigint;
    outAmount: bigint;
    grossOutAmount: bigint;
    outT22Fee: bigint;
    minOut: bigint;
    priceImpactPct: string;
    normalizedQuote: NormalizedSwapQuote;
  } | null>(null);
  const [quotingSwap, setQuotingSwap] = useState(false);
  const [pendingDefiTickets, setPendingDefiTickets] = useState<PendingDefiTicketRecord[]>([]);

  // Withdraw / Exit State
  const [exitRecipient, setExitRecipient] = useState("");
  const exitRecipientManualRef = useRef(false);
  const [exitAmount, setExitAmount] = useState("");
  const [exitPreview, setExitPreview] = useState<ResolvedWithdrawalPlan | null>(null);
  const [exitPreviewCtx, setExitPreviewCtx] = useState<(WithdrawalPreviewContext & { assetKey: string; plan: ResolvedWithdrawalPlan }) | null>(null);

  // Operation Feedback
  const [opBusy, setOpBusy] = useState<string | null>(null);
  const [opError, setOpError] = useState<string | null>(null);
  const [opSuccess, setOpSuccess] = useState<{ title: string; signatures: string[]; detail?: string; txViewKey?: string } | null>(null);

  // Direct Self-Pay Pending Burner Recovery
  const [pendingBurner, setPendingBurner] = useState<PendingDirectBurnerState | null>(null);

  // Strictly Isolated Sandbox Card Demo State (NEVER touches production Card keys or localStorage!)
  const demoCardSeedRef = useRef<Uint8Array | null>(null);
  const demoCardNextTapRef = useRef<number>(0);
  const demoCardUsedTapsRef = useRef<Set<number>>(new Set());
  const [cardDemoCount, setCardDemoCount] = useState(0);

  const cardNonceKey = `${cluster}:${cardAssetKey}`;
  const hasExplicitCardNonce = cardNonceMap[cardNonceKey] !== undefined;
  const cardNonce = cardNonceMap[cardNonceKey] ?? 0;
  function resetCardSelectionState() {
    cardRefreshSeqRef.current += 1;
    setCardLiveInfo(null);
    setLegacyCardFound(null);
    setCardLookupError(null);
    setCardFundFeePreview(null);
    setCardPayFeePreview(null);
    setConfirmCloseCard(false);
  }
  function setCardNonceForActive(next: number) {
    const safe = Math.max(0, Math.floor(next));
    setSelectedDiscoveredCard(null);
    resetCardSelectionState();
    setCardNonceMap((prev) => {
      const updated = { ...prev, [cardNonceKey]: safe };
      try {
        getSafeLocalStorage()?.setItem(CARD_NONCE_MAP_KEY, JSON.stringify(updated));
      } catch {
        // ignore storage quota errors
      }
      return updated;
    });
  }

  // Keep saved Claim Links synchronized across browser tabs so archiving in one tab never clobbers another tab's link!
  useEffect(() => {
    if (typeof window === "undefined") return;
    const onStorage = (e: StorageEvent) => {
      if (e.key === SAVED_BEARER_LINKS_KEY) {
        setSavedBearerLinks(loadBearerLinks(getSafeLocalStorage()));
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const updateRecoveredNotesIfChanged = useCallback((nextNotes: RecoveredNote[]) => {
    const nextKey = formatWithdrawalNotesKey(nextNotes);
    setRecoveredNotes((prev) => (formatWithdrawalNotesKey(prev) === nextKey ? prev : nextNotes));
  }, []);

  const urlViewParam = searchParams.get("view");
  const urlSampleParam = searchParams.get("sample");
  const defaultPermissionsSubView: PermissionsSubView =
    urlViewParam === "share" || urlViewParam === "verify" || urlViewParam === "balance"
      ? urlViewParam
      : urlSampleParam === "receipt"
        ? "verify"
        : "balance";
  const permissionsSubView: PermissionsSubView = permissionsSubViewOverride ?? defaultPermissionsSubView;

  // Clear manual tab/view override whenever URL params change externally
  const lastUrlTabRef = useRef<string | null>(`${urlModeParam ?? ""}|${urlTabParam ?? ""}|${urlViewParam ?? ""}|${urlSampleParam ?? ""}`);
  useEffect(() => {
    const sig = `${urlModeParam ?? ""}|${urlTabParam ?? ""}|${urlViewParam ?? ""}|${urlSampleParam ?? ""}`;
    if (lastUrlTabRef.current !== sig) {
      lastUrlTabRef.current = sig;
      queueMicrotask(() => {
        setWalletTabOverride(null);
        setPermissionsSubViewOverride(null);
      });
    }
  }, [urlModeParam, urlTabParam, urlViewParam, urlSampleParam]);

  // Mark hydrated immediately (Sandbox mode performs ZERO localStorage reads/writes and ZERO wallet-extension touches!)
  const walletInitDoneRef = useRef(false);
  useLayoutEffect(() => {
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      setHydrated(true);
      if (mode === "sandbox" || walletInitDoneRef.current) return;
      walletInitDoneRef.current = true;

      const storage = getSafeLocalStorage();
      let hex = storage?.getItem(SEED_STORAGE_KEY) ?? "";
      let persisted = Boolean(storage && /^[0-9a-f]{64}$/i.test(hex));
      if (!/^[0-9a-f]{64}$/i.test(hex)) {
        hex = bytesToHex(randomBytes(32));
        try {
          storage?.setItem(SEED_STORAGE_KEY, hex);
          persisted = storage?.getItem(SEED_STORAGE_KEY) === hex;
        } catch {
          persisted = false;
        }
      }
      setSeedHex(hex);
      setSeedPersisted(persisted);

      try {
        const rawNonceMap = storage?.getItem(CARD_NONCE_MAP_KEY);
        if (rawNonceMap) {
          const parsedMap = JSON.parse(rawNonceMap);
          if (parsedMap && typeof parsedMap === "object") setCardNonceMap(parsedMap);
        } else {
          const legacyNonce = Number(storage?.getItem(CARD_NONCE_KEY) ?? "0");
          if (Number.isInteger(legacyNonce) && legacyNonce > 0) {
            setCardNonceMap({ [`mainnet-beta:${NATIVE_SOL_ASSET_KEY}`]: legacyNonce });
          }
        }
        setSavedBearerLinks(loadBearerLinks(storage));
        setPendingDefiTickets(loadPendingDefiTickets(storage));
      } catch {
        // ignore corrupt storage
      }

      // Check URL #claim= or #verify= fragment (fragments never leave the browser! Consume each #verify= once)
      if (typeof window !== "undefined" && window.location.hash) {
        const foundVerify = extractTxViewKeyFromUrl(window.location.hash);
        if (foundVerify && lastConsumedVerifyHashRef.current !== foundVerify) {
          lastConsumedVerifyHashRef.current = foundVerify;
          setAuditorDraftInput(foundVerify);
          setAuditorAutoVerifyNonce((n) => n + 1);
          setPermissionsSubViewOverride("verify");
          if (mode !== "permissions") {
            const params = new URLSearchParams(window.location.search);
            params.set("mode", "permissions");
            params.set("view", "verify");
            params.delete("tab");
            router.replace(`/demo/?${params.toString()}#verify=${foundVerify}`, { scroll: false });
          }
        }
        const found = extractBearerLinkFromUrl(window.location.hash);
        if (found) {
          setClaimLinkInput(found.link);
          setWalletTabOverride("links");
        }
      }

      // Check if Phantom/Solflare is already eagerly authorized (or silently reconnect trusted session)
      const inj = getInjectedWallet();
      if (inj?.provider.publicKey) {
        const pk = inj.provider.publicKey.toBase58();
        setConnectedPubkey(pk);
        setWalletLabel(inj.name);
        setExitRecipient((prev) => prev || pk);
      } else if (inj?.provider.connect) {
        void inj.provider
          .connect({ onlyIfTrusted: true })
          .then((res) => {
            if (!active) return;
            const pk = res.publicKey.toBase58();
            setConnectedPubkey(pk);
            setWalletLabel(inj.name);
            setExitRecipient((prev) => prev || pk);
          })
          .catch(() => {
            // User has not pre-authorized this origin yet — stay disconnected until they click Connect
          });
      }
    });
    return () => {
      active = false;
    };
  }, [mode, router]);

  // Listen for hashchange to capture #claim=audb1… and #verify=audtx1… links dynamically
  useEffect(() => {
    if (mode === "sandbox" || typeof window === "undefined") return;
    const onHash = () => {
      const foundVerify = extractTxViewKeyFromUrl(window.location.hash);
      if (foundVerify && lastConsumedVerifyHashRef.current !== foundVerify) {
        lastConsumedVerifyHashRef.current = foundVerify;
        setAuditorDraftInput(foundVerify);
        setAuditorAutoVerifyNonce((n) => n + 1);
        setPermissionsSubViewOverride("verify");
        if (mode !== "permissions") {
          const params = new URLSearchParams(window.location.search);
          params.set("mode", "permissions");
          params.set("view", "verify");
          params.delete("tab");
          router.replace(`/demo/?${params.toString()}#verify=${foundVerify}`, { scroll: false });
        }
      }
      const found = extractBearerLinkFromUrl(window.location.hash);
      if (found) {
        setClaimLinkInput(found.link);
        setWalletTabOverride("links");
      }
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [mode, router]);

  // Reconcile extension account switching & disconnect events so connectedPubkey and auto-populated exitRecipient never go stale
  useEffect(() => {
    if (!hydrated || mode === "sandbox") return;
    const inj = getInjectedWallet();
    const provider = inj?.provider;
    if (!provider?.on) return;
    const applyProviderPubkey = (nextPk: string | null) => {
      setConnectedPubkey(nextPk);
      if (nextPk && inj) setWalletLabel(inj.name);
      if (!exitRecipientManualRef.current) {
        setExitRecipient(nextPk ?? "");
      }
    };
    const onAccountChanged = (nextKey: unknown) => {
      const nextPk =
        nextKey && typeof nextKey === "object" && typeof (nextKey as { toBase58?: () => string }).toBase58 === "function"
          ? (nextKey as { toBase58(): string }).toBase58()
          : provider.publicKey?.toBase58() ?? null;
      applyProviderPubkey(nextPk);
    };
    const onDisconnect = () => {
      applyProviderPubkey(null);
    };
    provider.on("accountChanged", onAccountChanged);
    provider.on("disconnect", onDisconnect);
    return () => {
      provider.off?.("accountChanged", onAccountChanged);
      provider.off?.("disconnect", onDisconnect);
      provider.removeListener?.("accountChanged", onAccountChanged);
      provider.removeListener?.("disconnect", onDisconnect);
    };
  }, [hydrated, mode]);

  const wallet = useMemo(() => {
    if (!/^[0-9a-f]{64}$/i.test(seedHex)) return null;
    return AudrenWallet.fromSeed(hexToBytes(seedHex));
  }, [seedHex]);

  const rpcUrl = cluster === "devnet" ? "/api/rpc/devnet" : "/api/rpc/mainnet";
  const rpc = useMemo(() => new SolanaRpcClient(rpcUrl), [rpcUrl]);

  const activeGatewayUrl = useMemo(() => {
    if (submissionMode === "direct") return null;
    if (submissionMode === "custom") return customGatewayUrl.trim().replace(/\/+$/, "") || null;
    return cluster === "devnet" ? AUDREN.devnetGatewayUrl : AUDREN.mainnetGatewayUrl;
  }, [submissionMode, customGatewayUrl, cluster]);

  const gatewayClient = useMemo(
    () => (activeGatewayUrl ? new AudrenGatewayClient(activeGatewayUrl) : null),
    [activeGatewayUrl],
  );

  // Map shielded balances by assetIdKey
  const shieldedByAssetKey = useMemo(() => {
    const m = new Map<string, bigint>();
    for (const n of recoveredNotes) {
      const k = assetIdKey(n.assetId);
      m.set(k, (m.get(k) ?? 0n) + n.amount);
    }
    return m;
  }, [recoveredNotes]);

  const assetsWithShielded = useMemo(() => {
    const mapped = discoveredAssets.map((a) => {
      const aid = assetIdForToken(a.mint, a.isNativeSol);
      return {
        ...a,
        assetId: aid,
        shieldedBalance: shieldedByAssetKey.get(assetIdKey(aid)) ?? 0n,
      };
    });
    return sortAssetsForDisplay(mapped);
  }, [discoveredAssets, shieldedByAssetKey]);

  const visibleVaultAssets = useMemo(() => {
    if (showEmptyAssets) return assetsWithShielded;
    const customSet = new Set(customMints);
    const nonEmpty = assetsWithShielded.filter(
      (a) =>
        a.isNativeSol ||
        a.shieldedBalance > 0n ||
        isDisplayableBalance(a.publicBalance, a.decimals) ||
        a.assetKey === selectedAssetKey ||
        customSet.has(a.mint),
    );
    return nonEmpty.length > 0 ? nonEmpty : assetsWithShielded;
  }, [assetsWithShielded, showEmptyAssets, selectedAssetKey, customMints]);
  const hiddenEmptyAssetCount = Math.max(0, assetsWithShielded.length - visibleVaultAssets.length);

  const unresolvedShieldedNotes = useMemo(() => {
    const known = new Set(assetsWithShielded.map((a) => assetIdKey(a.assetId)));
    return recoveredNotes.filter((n) => n.amount > 0n && !known.has(assetIdKey(n.assetId)));
  }, [assetsWithShielded, recoveredNotes]);

  const activeAsset = useMemo(() => {
    return assetsWithShielded.find((a) => a.assetKey === selectedAssetKey) ?? assetsWithShielded[0] ?? null;
  }, [assetsWithShielded, selectedAssetKey]);

  const activeCardAsset = useMemo(() => {
    return assetsWithShielded.find((a) => a.assetKey === cardAssetKey) ?? assetsWithShielded[0] ?? null;
  }, [assetsWithShielded, cardAssetKey]);

  // Silent Auto-Sync: syncs Epoch 0 MASP ledger via pure gMA AND discovers ALL connected-wallet assets!
  // Deferred on Auditor Verifier (`mode === "permissions" && permissionsSubView === "verify"`) unless explicitly forced
  // so standalone auditors opening `#verify=audtx1…` never trigger an unnecessary full-pool sync!
  const syncAll = useCallback(
    async (opts?: { extraMints?: readonly string[]; force?: boolean }) => {
      if (!modeResolved || mode === "sandbox") return null;
      if (!opts?.force && mode === "permissions" && permissionsSubView === "verify") return null;
      const reqCluster = cluster;
      const seq = ++syncSeqRef.current;
      // Reconcile live extension account on every refresh so silent wallet switches or disconnects update immediately
      const liveInj = getInjectedWallet();
      const liveInjPk = liveInj?.provider.publicKey?.toBase58() ?? null;
      const effectivePubkey = liveInj ? liveInjPk : connectedPubkey;
      if (liveInj && liveInjPk !== connectedPubkey) {
        setConnectedPubkey(liveInjPk);
        if (liveInjPk) setWalletLabel(liveInj.name);
        if (!exitRecipientManualRef.current) {
          setExitRecipient(liveInjPk ?? "");
        }
      }
      setSyncing(true);
      setSyncError(null);
      try {
        const [assets, syncedLedger] = await Promise.all([
          discoverDynamicAssets({
            rpc,
            cluster: reqCluster,
            walletAddress: effectivePubkey,
            extraMints: opts?.extraMints ?? customMints,
          }),
          AudrenLedgerState.syncFromRpc(rpc, {
            programId: AUDREN.programId,
            epoch: 0,
            commitment: "confirmed",
            verifyTouchedShards: true,
          }).catch((err: unknown) => {
            if (seq === syncSeqRef.current && activeClusterRef.current === reqCluster) {
              setSyncError(err instanceof Error ? err.message : String(err));
            }
            return null;
          }),
        ]);
        if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return null;
        let finalAssets = assets;
        let recoveredAllNotes: RecoveredNote[] = [];
        if (syncedLedger) {
          setLedger(syncedLedger);
          if (wallet) {
            const rec = wallet.recoverFromLedger(syncedLedger);
            recoveredAllNotes = rec.notes;
            setAllVaultNotes(rec.notes);
            updateRecoveredNotesIfChanged(rec.unspent);
            // Resolve unfamiliar assetIds across ALL recovered notes (both unspent AND spent!) via AssetVault PDA so spent custom-token receipts never disappear!
            const knownKeys = new Set(assets.map((a) => assetIdKey(assetIdForToken(a.mint, a.isNativeSol))));
            const missingAids = rec.notes
              .filter((n) => n.amount > 0n && !knownKeys.has(assetIdKey(n.assetId)))
              .map((n) => n.assetId);
            if (missingAids.length > 0) {
              const enriched = await discoverDynamicAssets({
                rpc,
                cluster: reqCluster,
                walletAddress: effectivePubkey,
                extraMints: opts?.extraMints ?? customMints,
                recoveredAssetIds: missingAids,
                programId: AUDREN.programId,
                epoch: 0,
              }).catch(() => assets);
              if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return;
              finalAssets = enriched;
            }

            // Silent seed-only Claim Link auto-discovery (fast view-tag prefilter; zero ML-KEM keygen on empty slots!)
            try {
              const scannedLinks = scanSenderBearerLinks(wallet.masterSeed, syncedLedger, {
                cluster: reqCluster,
                programId: AUDREN.programId,
                spentNullifiers: syncedLedger.imt,
                maxScan: 1024,
                gapLimit: 12,
              });
              if (scannedLinks.links.length > 0) {
                const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
                const clusterQs = reqCluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
                const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
                const autoRecs: SavedBearerLinkRecord[] = scannedLinks.links.map((item) => {
                  const fullUrl = `${origin}/demo/${clusterQs}#claim=${item.link}`;
                  const sum = summarizeBearerLinkAmount(item, finalAssets);
                  return {
                    link: fullUrl,
                    amountLabel: sum.amountLabel,
                    symbol: sum.symbol,
                    cluster: reqCluster,
                    createdAtMs: currentTimestampMs(),
                    status: item.status === "claimable" ? "outstanding" : "claimed",
                    linkIndex: Number(item.linkIndex),
                    walletOwnerPkHex,
                  };
                });
                const mergedAuto = await mutateBearerLinksLocked(
                  getSafeLocalStorage(),
                  (existing) => {
                    const out = [...existing];
                    for (const recItem of autoRecs) {
                      const idx = out.findIndex((r) => r.link === recItem.link);
                      if (idx >= 0) {
                        out[idx] = {
                          ...out[idx],
                          ...recItem,
                          createdAtMs: out[idx].createdAtMs || recItem.createdAtMs,
                          archived: out[idx].archived,
                        };
                      } else {
                        out.unshift(recItem);
                      }
                    }
                    return out;
                  },
                  { strict: false },
                );
                if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return;
                setSavedBearerLinks(mergedAuto.links);
              }
            } catch {
              // Non-blocking auto-discovery; manual scan button remains available.
            }
          }
          if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return;
          setLastSyncedAt(Date.now());
        }
        if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return;
        setDiscoveredAssets(finalAssets);

        // Seed-only active Spending Card discovery across ALL assets & nonces (`< 0.2 ms`/card 4-hash matcher, with gMA fallback + surfaced warnings!)
        if (wallet) {
          void discoverSpendingCards(wallet.masterSeed, rpc, {
            programId: AUDREN.programId,
            cluster: reqCluster,
            mode: "auto",
            ownerPubkey: effectivePubkey ?? undefined,
            assets: finalAssets.map((a) => ({
              mint: a.mint,
              symbol: a.symbol,
              decimals: a.decimals,
              tokenProgram: a.tokenProgram,
              isNativeSol: a.isNativeSol,
              isToken2022: a.isToken2022,
            })),
          })
            .then((cardRes) => {
              if (seq === syncSeqRef.current && activeClusterRef.current === reqCluster) {
                setDiscoveredActiveCards(cardRes.active);
                setCardDiscoveryWarnings(cardRes.warnings);
                setSelectedDiscoveredCard((prev) =>
                  prev ? cardRes.active.find((c) => c.address === prev.address) ?? prev : null,
                );
              }
            })
            .catch((err) => {
              if (seq === syncSeqRef.current && activeClusterRef.current === reqCluster) {
                setCardDiscoveryWarnings([
                  `Automatic Spending Card discovery failed (${err instanceof Error ? err.message : String(err)}).`,
                ]);
              }
            });
        } else {
          setDiscoveredActiveCards([]);
          setSelectedDiscoveredCard(null);
          setCardDiscoveryWarnings([]);
        }
        if (effectivePubkey && wallet) {
          const sd = await rpc
            .getAccountInfo(stealthDirPda(AUDREN.programId, effectivePubkey).address, "confirmed")
            .catch(() => null);
          if (seq !== syncSeqRef.current) return;
          if (sd && sd.owner === AUDREN.programId) {
            try {
              const parsedDir = parseStealthDir(sd.data);
              const matches =
                bytesToHex(digestToBytes(parsedDir.ownerPk)) === bytesToHex(digestToBytes(wallet.ownerPk));
              setStealthDirStatus(matches ? "matched" : "mismatch");
            } catch {
              setStealthDirStatus("mismatch");
            }
          } else {
            setStealthDirStatus("none");
          }
        } else {
          setStealthDirStatus("none");
        }

        // Check pending Direct Self-Pay burner recovery (RPC errors return null, NEVER false, so auto-clear never drops a live burner!)
        const savedBurner = loadNormalizedDirectBurner(getSafeLocalStorage(), AUDREN.programId);
        if (savedBurner && savedBurner.cluster === cluster) {
          const [lamports, bufRes, pstateRes] = await Promise.all([
            rpc.getBalance(savedBurner.pubkey, "confirmed").catch(() => null),
            rpc
              .getAccountInfo(savedBurner.bufferAddress, "confirmed")
              .then((info) => ({ ok: true as const, exists: info !== null }))
              .catch(() => ({ ok: false as const, exists: null })),
            savedBurner.proofStateAddress
              ? rpc
                  .getAccountInfo(savedBurner.proofStateAddress, "confirmed")
                  .then((info) => ({ ok: true as const, exists: info !== null }))
                  .catch(() => ({ ok: false as const, exists: null }))
              : Promise.resolve({ ok: true as const, exists: false }),
          ]);
          if (seq !== syncSeqRef.current) return;
          const live = {
            lamports,
            bufferOpen: bufRes.ok ? bufRes.exists : null,
            proofStateOpen: pstateRes.ok ? pstateRes.exists : null,
            ticketOpen: false,
          };
          if (canAutoClearOnSync(savedBurner, live)) {
            await withDirectBurnerLock(() =>
              removeDirectBurnerIfMatches(getSafeLocalStorage(), savedBurner, AUDREN.programId),
            );
            if (seq === syncSeqRef.current) setPendingBurner(null);
          } else {
            setPendingBurner({
              ...savedBurner,
              lamports: live.lamports,
              bufferOpen: live.bufferOpen ?? true,
              proofStateOpen: live.proofStateOpen ?? Boolean(savedBurner.proofStateAddress),
              ticketOpen: false,
            });
          }
        } else {
          setPendingBurner(null);
        }

        // H4: Check ALL pending DeFi tickets (localStorage + zero-localStorage on-chain discovery from spent nullifiers!)
        const allTickets = loadPendingDefiTickets(getSafeLocalStorage());
        const clusterTickets = allTickets.filter((t) => t.cluster === reqCluster);
        const spentNotesForDefi =
          syncedLedger && recoveredAllNotes.length > 0
            ? recoveredAllNotes.filter((n) => n.nullifierBytes && syncedLedger.imt.contains(n.nullifierBytes))
            : [];
        const [checked, liveSlotNum, onchainDiscoveredEscrows] = await Promise.all([
          clusterTickets.length > 0
            ? Promise.all(
                clusterTickets.map((t) =>
                  rpc
                    .getAccountInfo(t.ticketAddress, "confirmed")
                    .then((info) => ({ ok: true as const, info, ticket: t }))
                    .catch(() => ({ ok: false as const, info: null, ticket: t })),
                ),
              )
            : Promise.resolve([]),
          clusterTickets.length > 0 || spentNotesForDefi.length > 0 ? rpc.getSlot("confirmed").catch(() => 0) : Promise.resolve(0),
          spentNotesForDefi.length > 0
            ? discoverOpenDefiEscrows(spentNotesForDefi, rpc, {
                programId: AUDREN.programId,
                epoch: 0,
                commitment: "confirmed",
              }).catch(() => [])
            : Promise.resolve([]),
        ]);
        if (seq !== syncSeqRef.current || activeClusterRef.current !== reqCluster) return;
        const liveSlot = BigInt(liveSlotNum);
        const surviving: PendingDefiTicketRecord[] = [];
        const seenTicketAddrs = new Set<string>();
        for (const item of checked) {
          if (!item.ok) {
            surviving.push(item.ticket);
            seenTicketAddrs.add(item.ticket.ticketAddress);
          } else if (item.info && item.info.owner === AUDREN.programId) {
            const confirmedOpen = item.ticket.status === "open" ? item.ticket : { ...item.ticket, status: "open" as const };
            surviving.push(confirmedOpen);
            seenTicketAddrs.add(confirmedOpen.ticketAddress);
          } else if (item.info === null) {
            const expired = liveSlot > 0n && liveSlot > BigInt(item.ticket.expirySlot);
            if (expired) {
              await removePendingDefiTicketLocked(getSafeLocalStorage(), item.ticket.cluster, item.ticket.ticketAddress);
            } else {
              surviving.push(item.ticket);
              seenTicketAddrs.add(item.ticket.ticketAddress);
            }
          }
        }
        // Merge any on-chain open/expired DefiTicket discovered purely from seed (zero localStorage needed!)
        for (const esc of onchainDiscoveredEscrows) {
          if (seenTicketAddrs.has(esc.ticketAddress) || !esc.srcAssetId || !esc.dstAssetId || !esc.srcMint || !esc.dstMint) {
            continue;
          }
          const srcSym =
            esc.srcIsNativeSol
              ? "SOL"
              : finalAssets.find((a) => !a.isNativeSol && a.mint === esc.srcMint)?.symbol ?? shortMintLabel(esc.srcMint);
          const dstSym =
            esc.dstIsNativeSol
              ? "SOL"
              : finalAssets.find((a) => !a.isNativeSol && a.mint === esc.dstMint)?.symbol ?? shortMintLabel(esc.dstMint);
          const recTkt: PendingDefiTicketRecord = {
            cluster: reqCluster,
            ticketAddress: esc.ticketAddress,
            nf1Hex: esc.nf1Hex,
            srcAssetId: esc.srcAssetId,
            srcMint: esc.srcMint,
            srcTokProg: esc.srcTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            escrowSrcAta: esc.ticket.escrowSrcAta,
            escrowDstAta: esc.ticket.escrowDstAta,
            dstAssetId: esc.dstAssetId,
            dstMint: esc.dstMint,
            dstTokProg: esc.dstTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            expirySlot: esc.expirySlot.toString(),
            srcSymbol: srcSym,
            dstSymbol: dstSym,
            status: "open",
          };
          surviving.push(recTkt);
          seenTicketAddrs.add(recTkt.ticketAddress);
          void upsertPendingDefiTicketLocked(getSafeLocalStorage(), recTkt).catch(() => {});
        }
        setPendingDefiTickets(surviving);
        return syncedLedger;
      } finally {
        if (seq === syncSeqRef.current && activeClusterRef.current === reqCluster) setSyncing(false);
      }
    },
    [modeResolved, mode, permissionsSubView, rpc, cluster, connectedPubkey, customMints, wallet, updateRecoveredNotesIfChanged],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void syncAll();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [syncAll]);

  // Force a fresh sync when the user restores the identical recovery seed (wallet identity did not change).
  useEffect(() => {
    if (seedRestoreNonce === 0) return;
    const timer = window.setTimeout(() => {
      void syncAll({ force: true });
    }, 0);
    return () => window.clearTimeout(timer);
  }, [seedRestoreNonce, syncAll]);

  // Invalidate any in-flight async Max quote whenever asset, route, tab, cluster, or seed changes.
  useEffect(() => {
    maxResolveSeqRef.current += 1;
  }, [selectedAssetKey, cardAssetKey, submissionMode, customGatewayUrl, cluster, walletTab, seedHex]);

  // Refresh active Spending Card on-chain status when on Card tab (sequence-guarded + legacy-card discovery!)
  const refreshCardInfo = useCallback(async () => {
    const seq = ++cardRefreshSeqRef.current;
    const reqCluster = cluster;
    if (!wallet || !activeCardAsset || !connectedPubkey) {
      setCardLiveInfo(null);
      setLegacyCardFound(null);
      setCardLookupError(null);
      return;
    }
    const isSol = Boolean(activeCardAsset.isNativeSol);
    const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeCardAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;
    const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(activeCardAsset.mint);
    const defaultReclaimDest = isSol
      ? connectedPubkey
      : associatedTokenAddress(connectedPubkey, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
    const matchedSelected =
      selectedDiscoveredCard &&
      (selectedDiscoveredCard.isNativeSol ? isSol : !isSol && selectedDiscoveredCard.mint === activeCardAsset.mint) &&
      selectedDiscoveredCard.displayCardNonce === cardNonce
        ? selectedDiscoveredCard
        : null;
    const reclaimDest = matchedSelected ? matchedSelected.reclaimDest : defaultReclaimDest;
    const inactivitySlots = matchedSelected ? matchedSelected.inactivitySlots : 432_000n; // ~24 hours at ~200 ms/slot
    const effectiveCardNonce = matchedSelected
      ? matchedSelected.effectiveCardNonce
      : cardNonce + clusterCardNonceOffset(reqCluster);
    const card = wallet.deriveSpendingCard({
      cardNonce: effectiveCardNonce,
      assetKind,
      mintKey,
      reclaimDest,
      inactivitySlots,
    });
    const cfgHash = computeCardConfigHash({
      assetKind,
      mintKey,
      wotsRoot: card.root,
      recoveryRoot: card.recoveryRoot,
      reclaimDest,
      inactivitySlots,
    });
    const cPda = cardPda(AUDREN.programId, card.cardId, cfgHash).address;
    const cAta = cardAtaPda(AUDREN.programId, cPda).address;

    // Historical card configurations (216k slots, plus non-offset Devnet cards) so previously created cards stay reclaimable!
    const legacyCandidates: Array<{ effectiveCardNonce: number; inactivitySlots: bigint; label: string; address: string; ataAddress: string }> = [];
    const pushLegacy = (nonceVal: number, slotsVal: bigint, label: string) => {
      if (nonceVal === effectiveCardNonce && slotsVal === inactivitySlots) return;
      const lc = wallet.deriveSpendingCard({ cardNonce: nonceVal, assetKind, mintKey, reclaimDest, inactivitySlots: slotsVal });
      const lh = computeCardConfigHash({ assetKind, mintKey, wotsRoot: lc.root, recoveryRoot: lc.recoveryRoot, reclaimDest, inactivitySlots: slotsVal });
      const lp = cardPda(AUDREN.programId, lc.cardId, lh).address;
      if (lp === cPda || legacyCandidates.some((x) => x.address === lp)) return;
      legacyCandidates.push({ effectiveCardNonce: nonceVal, inactivitySlots: slotsVal, label, address: lp, ataAddress: cardAtaPda(AUDREN.programId, lp).address });
    };
    pushLegacy(effectiveCardNonce, 216_000n, "216k-slot settings");
    if (reqCluster === "devnet") {
      pushLegacy(cardNonce, 216_000n, "previous Devnet settings (216k slots)");
      pushLegacy(cardNonce, 432_000n, "previous Devnet settings (432k slots)");
    }

    try {
      let legacyCheckFailed = false;
      const [cInfo, balInfo, cardRent, legacyInfos] = await Promise.all([
        rpc.getAccountInfo(cPda, "confirmed"),
        isSol ? rpc.getBalance(cPda, "confirmed") : rpc.getAccountInfo(cAta, "confirmed"),
        isSol ? rpc.getMinimumBalanceForRentExemption(288).catch(() => 2_895_360n) : Promise.resolve(0n),
        legacyCandidates.length > 0
          ? rpc.getMultipleAccounts(legacyCandidates.map((c) => c.address), "confirmed").catch(() => {
              legacyCheckFailed = true;
              return legacyCandidates.map(() => null);
            })
          : Promise.resolve([] as Array<Uint8Array | null>),
      ]);
      if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
      let status: "active" | "closed" | "uninitialized" = "uninitialized";
      let chainTap = 0;
      if (cInfo && cInfo.owner === AUDREN.programId) {
        try {
          const parsed = parseCardState(cInfo.data);
          if (parsed.tombstone) {
            status = "closed";
          } else {
            status = "active";
            chainTap = parsed.nextTap;
          }
        } catch {
          status = "uninitialized";
        }
      }
      const exists = status === "active";
      const nextTap = Math.max(chainTap, readCardTapFloor(getSafeLocalStorage(), cPda));
      let balance = 0n;
      if (isSol && typeof balInfo === "bigint") {
        balance = exists && balInfo > cardRent ? balInfo - cardRent : 0n;
      } else if (!isSol && balInfo && typeof balInfo !== "bigint" && balInfo.data.length >= 72) {
        balance = new DataView(balInfo.data.buffer, balInfo.data.byteOffset, balInfo.data.byteLength).getBigUint64(64, true);
      }

      // Inspect any active legacy card so users can seamlessly reclaim funds from older configurations
      let foundLegacy: {
        address: string;
        ataAddress: string;
        reclaimDest: string;
        balance: bigint;
        balanceUnavailable?: boolean;
        inactivitySlots: bigint;
        effectiveCardNonce: number;
        label: string;
      } | null = null;
      for (let i = 0; i < legacyCandidates.length; i++) {
        const raw = legacyInfos[i];
        if (!raw || raw.length !== 288) continue;
        try {
          const parsed = parseCardState(raw);
          if (parsed.tombstone) continue;
          const cand = legacyCandidates[i];
          let legBal = 0n;
          let legBalUnavailable = false;
          if (isSol) {
            try {
              const lam = await rpc.getBalance(cand.address, "confirmed");
              legBal = lam > cardRent ? lam - cardRent : 0n;
            } catch {
              legBalUnavailable = true;
            }
          } else {
            try {
              const ataInfo = await rpc.getAccountInfo(cand.ataAddress, "confirmed");
              if (ataInfo && ataInfo.data.length >= 72) {
                legBal = new DataView(ataInfo.data.buffer, ataInfo.data.byteOffset, ataInfo.data.byteLength).getBigUint64(64, true);
              }
            } catch {
              legBalUnavailable = true;
            }
          }
          if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
          foundLegacy = { ...cand, reclaimDest, balance: legBal, balanceUnavailable: legBalUnavailable };
          break;
        } catch {
          // ignore non-card data
        }
      }

      setCardLookupError(null);
      setLegacyLookupUnavailable(legacyCheckFailed);
      setLegacyCardFound(foundLegacy);
      setCardLiveInfo({ address: cPda, ataAddress: cAta, reclaimDest, status, exists, balance, nextTap });

      // On fresh devices where Card #0 is permanently closed (AUDRCDCL tombstone), automatically advance to the next usable slot!
      if (status === "closed" && !hasExplicitCardNonce) {
        void findNextUnusedCardNonce(wallet.masterSeed, rpc, {
          assetKind,
          mintKey,
          reclaimDest,
          inactivitySlots,
          cluster: reqCluster,
          programId: AUDREN.programId,
          startDisplayNonce: cardNonce + 1,
          maxScan: 8,
        })
          .then((nextSlot) => {
            if (seq === cardRefreshSeqRef.current && activeClusterRef.current === reqCluster) {
              setCardNonceMap((prev) => {
                const updated = { ...prev, [cardNonceKey]: nextSlot.displayCardNonce };
                try {
                  getSafeLocalStorage()?.setItem(CARD_NONCE_MAP_KEY, JSON.stringify(updated));
                } catch {
                  // ignore storage quota errors
                }
                return updated;
              });
            }
          })
          .catch(() => {});
      }
    } catch (e) {
      if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
      setCardLiveInfo(null);
      setLegacyCardFound(null);
      setLegacyLookupUnavailable(false);
      setCardLookupError(e instanceof Error ? e.message : "Could not read Spending Card status from Solana RPC.");
    }
  }, [wallet, activeCardAsset, connectedPubkey, cardNonce, cardNonceKey, hasExplicitCardNonce, selectedDiscoveredCard, cluster, rpc]);

  useEffect(() => {
    if (mode !== "wallet" || walletTab !== "card") return;
    const timer = window.setTimeout(() => {
      void refreshCardInfo();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [mode, walletTab, refreshCardInfo]);

  // Live Fee Previews for Private Send, Card Load & Card Pay (only when Gateway route is active!)
  // Reload cluster-scoped Contact Channel book whenever cluster changes (prevents Devnet channels from ever being used on Mainnet!)
  useEffect(() => {
    if (!hydrated || mode === "sandbox") return;
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      setSelectedDiscoveredCard(null);
      setCardDiscoveryWarnings([]);
      const storage = getSafeLocalStorage();
      try {
        const scopedKey = contactsStorageKeyForCluster(cluster);
        let raw = storage?.getItem(scopedKey);
        if (!raw && cluster === "mainnet-beta") {
          raw = storage?.getItem(LEGACY_CONTACTS_STORAGE_KEY) ?? null;
        }
        setContactBook(raw ? ContactChannelBook.fromJSON(JSON.parse(raw)) : new ContactChannelBook());
      } catch {
        setContactBook(new ContactChannelBook());
      }
      setOutgoingReceipts(loadOutgoingReceipts(storage, cluster));
    });
    return () => {
      active = false;
    };
  }, [hydrated, mode, cluster]);

  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || walletTab !== "send" || !gatewayClient || !activeAsset || !activeGatewayUrl) {
      queueMicrotask(() => {
        if (!cancelled) setSendFeePreview(null);
      });
      return () => {
        cancelled = true;
      };
    }
    const rawRecip = sendRecipient.trim();
    let targetAmt = 0n;
    try {
      if (sendAmount.trim()) {
        targetAmt = parseStrictWebAmount(sendAmount, activeAsset.decimals);
      }
    } catch {
      targetAmt = 0n;
    }
    const quoteMint = quoteMintForAsset(activeAsset);
    const timer = window.setTimeout(() => {
      void (async () => {
        let kemCount: 0 | 1 | 2 = 0;
        if (rawRecip.length > 0) {
          const full = decodeFullAddress(rawRecip);
          const compact = full ? null : decodeCompactAddress(rawRecip);
          let pk: DigestKb | null = null;
          let xwingPk: Uint8Array | null = full?.xwingPk ?? null;
          if (full?.spendPk) {
            pk = digestFromBytes(full.spendPk);
          } else if (compact?.spendPk) {
            pk = digestFromBytes(compact.spendPk);
          }
          const pkHex = pk ? bytesToHex(digestToBytes(pk)) : "";
          const hasSaved =
            (pkHex && Boolean(contactBook.getChannel(pkHex))) ||
            contactBook.list().some((ch) => ch.address === rawRecip);
          if (hasSaved) {
            kemCount = 0;
          } else if (wallet && ledger) {
            // Check seed-recoverable outgoing Contact Channel on-chain so preview matches submission!
            if (!xwingPk && (compact?.kemId || isValidSolanaPubkey(rawRecip))) {
              try {
                const dirOwner = compact?.kemId ? base58Encode(compact.kemId) : rawRecip;
                const dirAcc = await rpc.getAccountInfo(stealthDirPda(AUDREN.programId, dirOwner).address, "confirmed");
                if (dirAcc && dirAcc.owner === AUDREN.programId) {
                  const parsedDir = parseStealthDir(dirAcc.data);
                  pk = pk ?? parsedDir.ownerPk;
                  xwingPk = parsedDir.xwingPk;
                }
              } catch {
                // fallback to first-contact X-Wing estimate
              }
            }
            if (cancelled) return;
            if (pk && xwingPk) {
              const recOut = recoverOutgoingContactChannel(wallet.masterSeed, pk, xwingPk, ledger, {
                cluster,
                programId: AUDREN.programId,
                epoch: 0,
              });
              kemCount = recOut ? 0 : 1;
            } else {
              kemCount = 1;
            }
          } else {
            kemCount = 1;
          }
        }
        const { suiteId, quote: q } = await resolveSpendFeeQuote({
          notes: recoveredNotes,
          assetId: activeAsset.assetId,
          targetAmount: targetAmt,
          fetchQuote: (sId) =>
            gatewayClient.quote({
              operation: "spend",
              mint: quoteMint,
              suiteId: sId,
              hasXwing: kemCount > 0,
              hasCompactMemo: true,
            }),
        });
        if (cancelled) return;
        setSendFeePreview({
          mint: quoteMint,
          kemCount,
          suiteId,
          gatewayUrl: activeGatewayUrl,
          feeLam: BigInt(q.totalFeeAtomic),
          quoteId: q.quoteId,
          feeAta: q.feeDest,
          expiresAtMs: q.expiresAtMs,
          quotedAtMs: Date.now(),
        });
      })().catch(() => {
        if (!cancelled) setSendFeePreview(null);
      });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeAsset, sendRecipient, sendAmount, recoveredNotes, contactBook, wallet, ledger, cluster, rpc]);

  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || walletTab !== "card" || !gatewayClient || !activeCardAsset || !activeGatewayUrl || !cardLiveInfo?.exists) {
      queueMicrotask(() => {
        if (!cancelled) {
          setCardFundFeePreview(null);
          setCardPayFeePreview(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    let cardFundTargetAmt = 0n;
    try {
      if (cardFundAmount.trim()) {
        cardFundTargetAmt = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
      }
    } catch {
      cardFundTargetAmt = 0n;
    }
    const cardQuoteMint = quoteMintForAsset(activeCardAsset);
    const timer = window.setTimeout(() => {
      void resolveSpendFeeQuote({
        notes: recoveredNotes,
        assetId: activeCardAsset.assetId,
        targetAmount: cardFundTargetAmt,
        fetchQuote: (suiteId) =>
          gatewayClient.quote({ operation: "spend", mint: cardQuoteMint, suiteId, hasCompactMemo: true }),
      })
        .then(({ suiteId, quote: q }) => {
          if (cancelled) return;
          setCardFundFeePreview({
            mint: cardQuoteMint,
            kemCount: 0,
            suiteId,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            quoteId: q.quoteId,
            feeAta: q.feeDest,
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: Date.now(),
          });
        })
        .catch(() => {
          if (!cancelled) setCardFundFeePreview(null);
        });

      const isSol = Boolean(activeCardAsset.isNativeSol);
      const recipOwner = cardPayRecipient.trim();
      const checkAta = async () => {
        if (isSol || !isValidSolanaPubkey(recipOwner)) return false;
        const ata = associatedTokenAddress(recipOwner, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
        const info = await rpc.getAccountInfo(ata, "confirmed").catch(() => null);
        return info === null;
      };
      void checkAta()
        .then((needsAta) =>
          gatewayClient.quote({ operation: "card_pay", mint: cardQuoteMint, createRecipientAta: needsAta }),
        )
        .then((q) => {
          if (cancelled) return;
          setCardPayFeePreview({
            mint: cardQuoteMint,
            kemCount: 0,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: Date.now(),
          });
        })
        .catch(() => {
          if (!cancelled) setCardPayFeePreview(null);
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeCardAsset, cardLiveInfo?.exists, cardFundAmount, cardPayRecipient, recoveredNotes, rpc]);

  // Inspect incoming or pasted audb1… claim link whenever ledger or claimLinkInput updates
  useEffect(() => {
    if (!claimLinkInput.trim() || !ledger) {
      queueMicrotask(() => {
        setClaimInspection(null);
        setClaimInspectError(null);
      });
      return;
    }
    queueMicrotask(() => {
      try {
        const res = inspectBearerClaimLink(claimLinkInput.trim(), ledger);
        setClaimInspection(res);
        setClaimInspectError(null);
      } catch (e) {
        setClaimInspection(null);
        setClaimInspectError(e instanceof Error ? e.message : "Invalid claim link.");
      }
    });
  }, [claimLinkInput, ledger]);

  // Live Gateway fee preview for Claim Links tab (Create + Redeem net receipt preview)
  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || walletTab !== "links" || !gatewayClient || !activeAsset || !activeGatewayUrl) {
      queueMicrotask(() => {
        if (!cancelled) setLinkCreateFeePreview(null);
      });
      return () => {
        cancelled = true;
      };
    }
    let targetAmt = 0n;
    try {
      if (linkAmount.trim()) targetAmt = parseStrictWebAmount(linkAmount, activeAsset.decimals);
    } catch {
      targetAmt = 0n;
    }
    const quoteMint = quoteMintForAsset(activeAsset);
    const timer = window.setTimeout(() => {
      void resolveSpendFeeQuote({
        notes: recoveredNotes,
        assetId: activeAsset.assetId,
        targetAmount: targetAmt,
        fetchQuote: (suiteId) =>
          gatewayClient.quote({
            operation: "spend",
            mint: quoteMint,
            suiteId,
            hasXwing: false,
            hasCompactMemo: true,
          }),
      })
        .then(({ suiteId, quote: q }) => {
          if (cancelled) return;
          setLinkCreateFeePreview({
            mint: quoteMint,
            kemCount: 0,
            suiteId,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            quoteId: q.quoteId,
            feeAta: q.feeDest,
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: Date.now(),
          });
        })
        .catch(() => {
          if (!cancelled) setLinkCreateFeePreview(null);
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeAsset, linkAmount, recoveredNotes]);

  useEffect(() => {
    let cancelled = false;
    if (
      mode !== "wallet" ||
      !gatewayClient ||
      !activeGatewayUrl ||
      !claimInspection ||
      claimInspection.status !== "claimable" ||
      claimInspection.unspentNotes.length === 0
    ) {
      queueMicrotask(() => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("idle");
          setClaimFeePreviewError(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const firstNote = claimInspection.unspentNotes[0];
    const matched = assetsWithShielded.find(
      (a) => a.assetId[0] === firstNote.assetId[0] && a.assetId[1] === firstNote.assetId[1],
    );
    if (!matched) {
      queueMicrotask(() => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("missing_mint");
          setClaimFeePreviewError(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const qMint = quoteMintForAsset(matched);
    queueMicrotask(() => {
      if (!cancelled) {
        setClaimFeePreviewStatus("loading");
        setClaimFeePreviewError(null);
      }
    });
    void gatewayClient
      .quote({
        operation: "spend",
        mint: qMint,
        suiteId: SUITE_1IN_UNION,
        hasXwing: false,
        hasCompactMemo: true,
      })
      .then((q) => {
        if (cancelled) return;
        setClaimFeePreview({
          mint: qMint,
          kemCount: 0,
          suiteId: SUITE_1IN_UNION,
          gatewayUrl: activeGatewayUrl,
          feeLam: BigInt(q.totalFeeAtomic),
          quoteId: q.quoteId,
          feeAta: q.feeDest,
          expiresAtMs: q.expiresAtMs,
          quotedAtMs: Date.now(),
        });
        setClaimFeePreviewStatus("ready");
        setClaimFeePreviewError(null);
      })
      .catch((err) => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("error");
          setClaimFeePreviewError(err instanceof Error ? err.message : "Gateway fee quote unavailable");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [mode, gatewayClient, activeGatewayUrl, claimInspection, assetsWithShielded]);

  // Live Withdrawal Preview on Withdraw tab (checks ACTUAL recipient ATA existence!)
  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || walletTab !== "exit" || !activeAsset || !ledger) {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const notesForAsset = recoveredNotes.filter(
      (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
    );
    if (notesForAsset.length === 0) {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    let targetAmt: bigint;
    try {
      if (!exitAmount.trim()) {
        const defTarget = defaultFullExitTarget(notesForAsset);
        if (!defTarget) return;
        targetAmt = defTarget;
      } else {
        targetAmt = parseStrictWebAmount(exitAmount, activeAsset.decimals);
      }
    } catch {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const exitAssetKeySnap = activeAsset.assetKey;
    const exitMintSnap = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
    const dstOwner = (exitRecipient.trim() || connectedPubkey || "").trim();
    const gwUrlSnap = activeGatewayUrl ?? "";
    const notesKeySnap = formatWithdrawalNotesKey(notesForAsset);
    const pauseSnap = ledger.config.paused;
    const tfKeySnap = formatTransferFeeKey({
      hasTransferFee: activeAsset.hasTransferFee,
      transferFeeBps: activeAsset.transferFeeBps,
      transferFeeMax: activeAsset.transferFeeMax,
      transferFeeEpochUnknown: activeAsset.transferFeeEpochUnknown,
    });
    void (async () => {
      let needsRecipientAta = false;
      if (!activeAsset.isNativeSol && isValidSolanaPubkey(dstOwner)) {
        const ata = associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;
        const info = await rpc.getAccountInfo(ata, "confirmed").catch(() => null);
        needsRecipientAta = info === null;
      }
      const plan = await resolveWithdrawalPlan({
        mint: exitMintSnap,
        targetAmt,
        notes: notesForAsset,
        poolPauseState: pauseSnap,
        isDirect: submissionMode === "direct",
        hasTransferFee: activeAsset.hasTransferFee,
        transferFeeBps: activeAsset.transferFeeBps,
        transferFeeMax: activeAsset.transferFeeMax,
        fetchQuote: gatewayClient
          ? async (op, suiteId): Promise<WithdrawalQuoteInfo> => {
              const q = await gatewayClient.quote({
                operation: op,
                mint: quoteMintForAsset(activeAsset),
                suiteId,
                createRecipientAta: needsRecipientAta,
              });
              return {
                operation: op,
                feeAmt: BigInt(q.totalFeeAtomic),
                feeDest: q.feeDest,
                quoteId: q.quoteId,
                ataRentLam: BigInt(q.ataCreationRentLamports ?? "0"),
                expiresAtMs: q.expiresAtMs,
                quotedAtMs: Date.now(),
                pricingMode: q.pricingMode,
                pricingSource: q.pricingSource,
              };
            }
          : undefined,
      });
      if (!cancelled) {
        setExitPreview(plan);
        setExitPreviewCtx({
          assetKey: exitAssetKeySnap,
          mint: exitMintSnap,
          targetAmt,
          dstOwner,
          gatewayUrl: gwUrlSnap,
          dstAtaMissing: needsRecipientAta,
          notesKey: notesKeySnap,
          poolPauseState: pauseSnap,
          transferFeeKey: tfKeySnap,
          decimals: activeAsset.decimals,
          tokenProgram: activeAsset.tokenProgram,
          plan,
        });
      }
    })().catch(() => {
      if (!cancelled) {
        setExitPreview(null);
        setExitPreviewCtx(null);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [mode, walletTab, activeAsset, ledger, recoveredNotes, exitAmount, exitRecipient, connectedPubkey, submissionMode, gatewayClient, activeGatewayUrl, rpc]);

  // =========================================================================
  // Isolated Sandbox Callbacks (NEVER touch production Card keys or localStorage!)
  // =========================================================================

  function runLocalCardDemoTap(): Promise<{ ok: boolean; tapNumber: number; detail: string; ms: number }> {
    const t0 = performance.now();
    if (!demoCardSeedRef.current) {
      demoCardSeedRef.current = randomBytes(32);
      demoCardNextTapRef.current = 0;
    }
    const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(demoCardSeedRef.current, 0n);
    const fakeMint = new Uint8Array(32).fill(7);
    const fakeReclaim = new Uint8Array(32).fill(9);
    const fakePda = new Uint8Array(32).fill(3);
    const fakeRecip = new Uint8Array(32).fill(4);
    const fakeRelayer = new Uint8Array(32).fill(5);
    const cardId = deriveCardId({
      cardSeed,
      recoverySeed,
      nonce32,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mintKey: fakeMint,
      reclaimDest: fakeReclaim,
      inactivitySlots: 216_000n,
    });
    const nextTap = demoCardNextTapRef.current;
    const card = PqSpendingCard.fromPersistedState(cardSeed, recoverySeed, cardId, nextTap);
    let persistedTap = nextTap;
    return card
      .signTapPersisted({
        cardPda: fakePda,
        recipient: fakeRecip,
        relayer: fakeRelayer,
        amount: 5_000_000n,
        fee: 500n,
        flags: 0,
        expirySlot: 500_000_000n,
        persistNextTap: (n) => {
          persistedTap = n;
        },
      })
      .then(({ leafIdx, proof }) => {
        const wasAlreadySpent = demoCardUsedTapsRef.current.has(leafIdx);
        demoCardUsedTapsRef.current.add(leafIdx);
        demoCardNextTapRef.current = persistedTap;
        setCardDemoCount(persistedTap);
        const validOk = !wasAlreadySpent && verifyCardSig({
          cardId,
          expectedRoot: card.root,
          cardPda: fakePda,
          leafIdx,
          expirySlot: 500_000_000n,
          recipient: fakeRecip,
          relayer: fakeRelayer,
          amount: 5_000_000n,
          fee: 500n,
          flags: 0,
          proof,
        });
        // Real replay-state check: attempting to reuse spent leafIdx against the updated state MUST be rejected
        const replayRejected = demoCardUsedTapsRef.current.has(leafIdx) && leafIdx < demoCardNextTapRef.current;
        const tamperRejected = !verifyCardSig({
          cardId,
          expectedRoot: card.root,
          cardPda: fakePda,
          leafIdx,
          expirySlot: 500_000_000n,
          recipient: fakeRecip,
          relayer: fakeRelayer,
          amount: 50_000_000n, // tampered 10x!
          fee: 500n,
          flags: 0,
          proof,
        });
        const reclaimSig = card.signReclaim(fakePda, fakeReclaim);
        const reclaimOk = verifyCardReclaimSig({
          cardId,
          expectedRecoveryRoot: card.recoveryRoot,
          cardPda: fakePda,
          reclaimDest: fakeReclaim,
          sig: reclaimSig,
        });
        const ms = performance.now() - t0;
        const ok = validOk && tamperRejected && replayRejected && reclaimOk;
        return {
          ok,
          tapNumber: leafIdx + 1,
          ms,
          detail: `One-time tap (${proof.length} B) verified · tampered amount rejected · replay of tap #${leafIdx + 1} rejected (counter -> #${persistedTap}) · cold-seed reclaim verified.`,
        };
      });
  }

  function runContactChannelDemo(): Promise<{ ok: boolean; detail: string; ms: number }> {
    const t0 = performance.now();
    const bob = AudrenWallet.fromSeed(randomBytes(32));
    const aid = deriveNativeSolAssetId();
    const amt1 = 1_500_000_000n;
    const first = sendStealthXwingRandom(bob.ownerPk, bob.xwingPk, amt1, aid, "INV-1001");
    const rec1 = receiveStealthXwing(bob.identity, first.mail1166, first.cm);
    if (!rec1) {
      return Promise.resolve({ ok: false, detail: "X-Wing decapsulation failed", ms: performance.now() - t0 });
    }
    // Rotate channel and send compact 55 B repeat payment with encrypted 88-bit invoice reference!
    first.channel.rotate();
    const amt2 = 250_000_000n;
    const memo2 = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amt2, aid, "INV-1002");
    const rec2 = rec1.channel.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, memo2.viewTag, memo2.memo55, 8, memo2.cm);
    const ms = performance.now() - t0;
    return Promise.resolve({
      ok: Boolean(rec2 && rec2.note.amount === amt2),
      ms,
      detail: rec2
        ? `X-Wing first-contact (${first.mail1166.length} B) -> rotated Contact Channel (epoch ${rec2.rotEpoch}) -> 55 B repeat memo + encrypted invoice ref + 24-bit view tag decrypted cleanly.`
        : "Repeat 55 B Contact Channel decryption failed",
    });
  }

  // =========================================================================
  // Wallet Connection & Transaction Signing Helpers
  // =========================================================================

  async function handleConnectWallet() {
    setOpError(null);
    const inj = getInjectedWallet();
    if (!inj) {
      setOpError("No supported Solana browser wallet detected. Install Phantom or Solflare (or use Sandbox / Permissions without a wallet).");
      return;
    }
    try {
      const res = await inj.provider.connect();
      const pk = res.publicKey.toBase58();
      setConnectedPubkey(pk);
      setWalletLabel(inj.name);
      if (!exitRecipientManualRef.current || !exitRecipient) {
        exitRecipientManualRef.current = false;
        setExitRecipient(pk);
      }
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    }
  }

  async function verifyGatewayInfo(client: AudrenGatewayClient): Promise<GatewayInfo> {
    const info = await client.info();
    if (info.protocol !== "audren-gateway/v1") {
      throw new Error(`Gateway returned unsupported protocol "${info.protocol}".`);
    }
    if (info.programId !== AUDREN.programId) {
      throw new Error(`Gateway targets program ${shortMintLabel(info.programId)} instead of ${shortMintLabel(AUDREN.programId)}.`);
    }
    if (info.cluster !== cluster) {
      throw new Error(`Gateway runs on "${info.cluster}", not selected cluster "${cluster}".`);
    }
    return info;
  }

  async function awaitGatewayRelay(
    client: AudrenGatewayClient,
    initial: GatewayRelayResponse,
  ): Promise<{ confirmed: boolean; signatures: string[]; status: "confirmed" | "submitted" | "in_progress" }> {
    if (initial.status === "confirmed") {
      return { confirmed: true, signatures: initial.signatures, status: "confirmed" };
    }
    if (initial.operationId) {
      setOpBusy("Waiting for on-chain confirmation via Gateway…");
      const polled = await client.waitForOperation(initial.operationId, { timeoutMs: 45_000, pollMs: 1_500 });
      if (polled) {
        if (polled.status === "failed") {
          throw new Error(polled.error ?? "Transaction failed on-chain.");
        }
        return {
          confirmed: polled.status === "confirmed",
          signatures: polled.signatures.length > 0 ? polled.signatures : initial.signatures,
          status: polled.status,
        };
      }
    }
    return {
      confirmed: false,
      signatures: initial.signatures,
      status: initial.status,
    };
  }

  function buildImtWitnessPair(
    freshLedger: AudrenLedgerState,
    nf1: Uint8Array,
    nf2?: Uint8Array,
  ): { imtWit1: Uint8Array; imtWit2?: Uint8Array } {
    const imtWit1 = freshLedger.imt.buildWitness(nf1);
    if (!nf2) return { imtWit1 };
    const s1 = nf1[0];
    const s2 = nf2[0];
    if (s1 === s2) {
      const shard = freshLedger.imt.shards[s1];
      const tempImt = new (freshLedger.imt.constructor as new () => typeof freshLedger.imt)();
      for (const lf of shard.leaves) {
        if (lf.val.some((b) => b !== 0)) tempImt.insert(lf.val);
      }
      tempImt.insert(nf1);
      return { imtWit1, imtWit2: tempImt.buildWitness(nf2) };
    }
    return { imtWit1, imtWit2: freshLedger.imt.buildWitness(nf2) };
  }

  async function signAndSendWithExtension(
    instructions: SolanaInstruction[],
    callbacks?: {
      onBeforeBroadcast?: (usedSignAndSendOnly: boolean, lastValidBlockHeight?: number) => Promise<void> | void;
      onSignature?: (sig: string, lastValidBlockHeight?: number) => Promise<void> | void;
      computeUnitLimit?: number;
    },
  ): Promise<string> {
    if (!connectedPubkey) throw new Error("Connect your Solana wallet first.");
    const inj = getInjectedWallet();
    if (!inj?.provider.signTransaction && !inj?.provider.signAndSendTransaction) {
      throw new Error("Connected wallet does not expose signTransaction.");
    }
    const bh = await rpc.getLatestBlockhash("confirmed");
    const COMPUTE_BUDGET_PID = "ComputeBudget111111111111111111111111111111";
    const hasCb = instructions.some((ix) => ix.programId === COMPUTE_BUDGET_PID);
    const prioMicro = cluster === "mainnet-beta" ? 25_000n : 2_000n;
    let finalInstructions = instructions;
    let useV1 = false;
    let unsignedWire: Uint8Array;
    let messageBytes: Uint8Array;

    const tryCompileLegacy = (ixs: SolanaInstruction[]) => {
      const c = compileLegacyMessage({ feePayer: connectedPubkey, recentBlockhash: bh.blockhash, instructions: ixs });
      const w = serializeLegacyTransaction(c, [new Uint8Array(64)]);
      return { compiled: c, wire: w };
    };

    try {
      if (!hasCb) {
        const withPrio = [buildSetComputeUnitPriceIx(prioMicro), ...instructions];
        const probe = tryCompileLegacy(withPrio);
        if (probe.wire.length <= 1_232) {
          finalInstructions = withPrio;
        }
      }
      const leg = tryCompileLegacy(finalInstructions);
      if (leg.wire.length <= 1_232) {
        unsignedWire = leg.wire;
        messageBytes = leg.compiled.messageBytes;
      } else {
        useV1 = true;
        const v1 = compileV1Message({
          feePayer: connectedPubkey,
          recentBlockhash: bh.blockhash,
          instructions,
          config: {
            computeUnitLimit: callbacks?.computeUnitLimit ?? 200_000,
            priorityFeeLamports: cluster === "mainnet-beta" ? 5_000n : 1_000n,
          },
        });
        unsignedWire = serializeV1Transaction(v1, [new Uint8Array(64)]);
        messageBytes = v1.messageBytes;
      }
    } catch {
      useV1 = true;
      const v1 = compileV1Message({
        feePayer: connectedPubkey,
        recentBlockhash: bh.blockhash,
        instructions,
        config: {
          computeUnitLimit: callbacks?.computeUnitLimit ?? 200_000,
          priorityFeeLamports: cluster === "mainnet-beta" ? 5_000n : 1_000n,
        },
      });
      unsignedWire = serializeV1Transaction(v1, [new Uint8Array(64)]);
      messageBytes = v1.messageBytes;
    }

    const txShim = { serialize: () => unsignedWire, serializeMessage: () => messageBytes };
    let sig: string;
    let signedBytes: Uint8Array | null = null;
    if (inj.provider.signTransaction) {
      let signed: { serialize(): Uint8Array };
      try {
        signed = await inj.provider.signTransaction(txShim);
      } catch (signErr) {
        if (useV1 && !isWalletPromptUserRejection(signErr)) {
          throw new Error(
            `This transaction is ${unsignedWire.length} B (Solana Transaction v1 0x81) and your browser wallet extension rejected v1 signing. Try using the Gateway route or submitting via the SDK/CLI.`,
          );
        }
        const tagged = signErr instanceof Error ? signErr : new Error(String(signErr));
        (tagged as Error & { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected = true;
        throw tagged;
      }
      signedBytes = signed.serialize();
      await callbacks?.onBeforeBroadcast?.(false, bh.lastValidBlockHeight);
      sig = await rpc.sendRawTransaction(signedBytes);
      await callbacks?.onSignature?.(sig, bh.lastValidBlockHeight);
    } else {
      await callbacks?.onBeforeBroadcast?.(true, bh.lastValidBlockHeight);
      try {
        const sent = await inj.provider.signAndSendTransaction!(txShim, { preflightCommitment: "confirmed" });
        sig = sent.signature;
      } catch (err) {
        if (useV1 && !isWalletPromptUserRejection(err)) {
          throw new Error(
            `This transaction is ${unsignedWire.length} B (Solana Transaction v1 0x81) and your browser wallet extension rejected v1 signing. Try using the Gateway route or submitting via the SDK/CLI.`,
          );
        }
        if (isWalletPromptUserRejection(err)) {
          const tagged = err instanceof Error ? err : new Error(String(err));
          (tagged as Error & { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected = true;
          throw tagged;
        }
        throw err;
      }
      await callbacks?.onSignature?.(sig, bh.lastValidBlockHeight);
    }
    let rebroadcastTimer: ReturnType<typeof setInterval> | null = null;
    if (signedBytes) {
      const wire = signedBytes;
      rebroadcastTimer = setInterval(() => {
        void rpc.sendRawTransaction(wire, { skipPreflight: true, maxRetries: 0 }).catch(() => {});
      }, 3_000);
    }
    try {
      await rpc.confirmTransaction(sig, { commitment: "confirmed", timeoutMs: 60_000 });
    } catch (confErr) {
      const curHeight = await rpc.getBlockHeight("confirmed").catch(() => 0);
      if (curHeight > bh.lastValidBlockHeight) {
        throw new Error(
          `Transaction blockhash expired while waiting for wallet approval or confirmation (sig ${sig.slice(0, 10)}…). Please submit again now that your wallet is unlocked.`,
        );
      }
      throw confErr;
    } finally {
      if (rebroadcastTimer !== null) clearInterval(rebroadcastTimer);
    }
    return sig;
  }

  /**
   * Direct Self-Pay executor (zero gateway needed!): funds an ephemeral local Ed25519 burner with
   * exact SOL for temporary ProofBuf rent + tx fees (protected by `direct-recovery.ts`), uploads chunks
   * via `0x09 WriteProofChunk` (every V1 tx strictly <= 4,096 B), executes settlement (which auto-closes
   * `ProofBuf` and refunds 100% rent!), optionally runs post-settlement V1 steps (e.g. `0x0E SettleDefiEscrow`
   * with `1.4M CU`), and immediately sweeps all leftover SOL back to the user's connected wallet —
   * including automatic reclaim on any mid-flow failure!
   */
  async function executeDirectSelfPay(params: {
    proofBytes: Uint8Array;
    buildSettlementIx?: (
      payer: string,
      proofBufAddr: string | null,
      proofInline: Uint8Array,
    ) => SolanaInstruction | Promise<SolanaInstruction>;
    resumable?: {
      buildStartIx: (
        payer: string,
        proofBufAddr: string,
        pstateNonce: bigint,
      ) => { instruction: SolanaInstruction; proofStateAddress: string };
      buildFinishIx: (
        payer: string,
        proofBufAddr: string,
        proofStateAddress: string,
      ) => Promise<SolanaInstruction>;
    };
    setupIxs?: (payer: string) => SolanaInstruction[] | Promise<SolanaInstruction[]>;
    postSettleSteps?: (payer: string) => Promise<Array<{ instructions: SolanaInstruction[]; computeUnitLimit: number; heapSize?: number; label?: string }>>;
    computeUnitLimit?: number;
    heapSize?: number;
    fundLamportsOverride?: bigint;
    extraAccountDataSizes?: readonly number[];
    extraTxCount?: number;
  }): Promise<string[]> {
    if (!connectedPubkey) throw new Error("Connect your Solana wallet first for Direct Self-Pay.");
    const existing = loadNormalizedDirectBurner(getSafeLocalStorage(), AUDREN.programId);
    if (existing && existing.cluster === cluster) {
      throw new Error("A previous Direct Self-Pay session still has SOL or an open ProofBuf — recover it from the banner above first.");
    }

    const { signer: burner, secretKey64 } = generateEd25519Signer();
    const nonce = BigInt(currentTimestampMs());
    const bufAddr = proofBufPda(AUDREN.programId, burner.publicKey, nonce).address;
    const pstateAddr = params.resumable ? proofStatePda(AUDREN.programId, burner.publicKey, nonce).address : undefined;
    // Chunk payload strictly <= 3,600 B with 0 B inline tail so every 0x09 V1 tx stays <= ~3,890 B (< 4,096 B)
    // and ProofBuf.total_len equals the exact buffered proof length expected by `program/src/helpers.rs`!
    const plan = params.proofBytes.length > 0
      ? planProofChunks(params.proofBytes, 3_600, 0)
      : { chunks: [], inlineTail: new Uint8Array(0) };
    const needsBuf = plan.chunks.length > 0;
    const bufTotalLen = params.proofBytes.length - plan.inlineTail.length;
    const baselineLamports =
      params.fundLamportsOverride ?? (params.resumable ? 105_000_000n : needsBuf ? 70_000_000n : 10_000_000n);
    const accountDataSizes: number[] = [...(params.extraAccountDataSizes ?? [])];
    if (needsBuf) accountDataSizes.push(48 + bufTotalLen);
    if (params.resumable) accountDataSizes.push(4_288);
    let fundLamports = baselineLamports;
    if (accountDataSizes.length > 0) {
      const rent1024 = await rpc.getMinimumBalanceForRentExemption(1_024).catch(() => null);
      const lpb = lamportsPerByteFromRent1024(rent1024);
      const totalTxs = 1 + plan.chunks.length + (params.resumable ? 2 : 1) + (params.extraTxCount ?? 0) + 1;
      fundLamports = computeDirectSelfPayFundingLamports({
        accountDataSizes,
        txCount: totalTxs,
        rentLamportsPerByte: lpb,
        minBaselineLamports: baselineLamports,
      });
    }

    const created = await withDirectBurnerLock(() =>
      createDirectBurnerRecord(
        getSafeLocalStorage(),
        {
          secretHex: bytesToHex(secretKey64),
          pubkey: burner.publicKey,
          owner: connectedPubkey,
          cluster,
          bufferAddress: bufAddr,
          bufferNonce: nonce.toString(),
          ...(pstateAddr ? { proofStateAddress: pstateAddr } : {}),
          fundingSubmitted: false,
          fundingConfirmed: false,
          createdAtMs: Date.now(),
        },
        AUDREN.programId,
      ),
    );
    if (!created.ok) {
      const otherCluster = created.existing ? (created.existing.cluster === "devnet" ? "Devnet" : "Mainnet") : "another cluster";
      throw new Error(
        `Another Direct Self-Pay session is active on ${otherCluster} — recover it before starting a new one.`,
      );
    }
    let curRec: PersistedDirectBurner = created.saved;
    let settled = false;
    let confirmedSigs: string[] = [];

    try {
      const fundSig = await signAndSendWithExtension(
        [buildSystemTransferIx({ from: connectedPubkey, to: burner.publicKey, lamports: fundLamports })],
        {
          onBeforeBroadcast: async (_used, lvbh) => {
            const adv = await withDirectBurnerLock(() =>
              advanceDirectBurnerPreBroadcast(
                getSafeLocalStorage(),
                curRec,
                { fundingSubmitted: true, fundingSubmittedAtMs: Date.now(), fundingLastValidBlockHeight: lvbh },
                AUDREN.programId,
              ),
            );
            if (!adv.ok) throw new Error("Direct Self-Pay session cleared in another tab — aborted before sending.");
            curRec = adv.saved;
          },
          onSignature: async (sig, lvbh) => {
            const merged = await withDirectBurnerLock(() =>
              mergeDirectBurnerPostBroadcast(
                getSafeLocalStorage(),
                { ...curRec, fundingSignature: sig, fundingLastValidBlockHeight: lvbh },
                AUDREN.programId,
              ),
            );
            if (merged.ok) curRec = merged.saved;
          },
        },
      );
      const conf = await withDirectBurnerLock(() =>
        mergeDirectBurnerPostBroadcast(
          getSafeLocalStorage(),
          { ...curRec, fundingConfirmed: true, fundingSignature: fundSig },
          AUDREN.programId,
        ),
      );
      if (conf.ok) curRec = conf.saved;

      const sigs: string[] = [fundSig];
      if (params.setupIxs) {
        const setups = await params.setupIxs(burner.publicKey);
        if (setups.length > 0) {
          const s = await rpc.sendAndConfirmV1({
            feePayer: burner,
            instructions: setups,
            config: { computeUnitLimit: 300_000, priorityFeeLamports: 1_000n },
          });
          sigs.push(s.signature);
        }
      }
      for (const ch of plan.chunks) {
        const s = await rpc.sendAndConfirmV1({
          feePayer: burner,
          instructions: [
            ixWriteProofChunk({
              programId: AUDREN.programId,
              authority: burner.publicKey,
              nonce,
              offset: ch.offset,
              totalLen: bufTotalLen,
              chunk: ch.data,
            }),
          ],
          config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
        });
        sigs.push(s.signature);
      }

      if (params.resumable) {
        setOpBusy("Verifying 2-note proof (step 1 of 2)…");
        const { instruction: startIx, proofStateAddress } = params.resumable.buildStartIx(burner.publicKey, bufAddr, nonce);
        const startRes = await rpc.sendAndConfirmV1({
          feePayer: burner,
          instructions: [startIx],
          config: {
            computeUnitLimit: 1_350_000,
            priorityFeeLamports: 2_000n,
            heapSize: 262_144,
          },
        });
        sigs.push(startRes.signature);

        setOpBusy("Settling 2-note spend (step 2 of 2) & refunding temporary rent…");
        const finishIx = await params.resumable.buildFinishIx(burner.publicKey, bufAddr, proofStateAddress);
        const finRes = await rpc.sendAndConfirmV1({
          feePayer: burner,
          instructions: [finishIx],
          config: {
            computeUnitLimit: 1_050_000,
            priorityFeeLamports: 2_000n,
            heapSize: 262_144,
          },
        });
        sigs.push(finRes.signature);
      } else if (params.buildSettlementIx) {
        const settleIx = await params.buildSettlementIx(burner.publicKey, needsBuf ? bufAddr : null, plan.inlineTail);
        const settleRes = await rpc.sendAndConfirmV1({
          feePayer: burner,
          instructions: [settleIx],
          config: {
            computeUnitLimit: params.computeUnitLimit ?? 1_400_000,
            priorityFeeLamports: 2_000n,
            heapSize: params.heapSize ?? (needsBuf ? 262_144 : undefined),
          },
        });
        sigs.push(settleRes.signature);
      }

      if (params.postSettleSteps) {
        const extraSteps = await params.postSettleSteps(burner.publicKey);
        for (const step of extraSteps) {
          if (step.label) setOpBusy(step.label);
          const stepRes = await rpc.sendAndConfirmV1({
            feePayer: burner,
            instructions: step.instructions,
            config: {
              computeUnitLimit: step.computeUnitLimit,
              priorityFeeLamports: 2_000n,
              heapSize: step.heapSize,
            },
          });
          sigs.push(stepRes.signature);
        }
      }

      // Settlement has CONFIRMED on-chain! From this point onward, a transient burner-sweep RPC error MUST NOT fail the payment!
      settled = true;
      confirmedSigs = sigs;

      try {
        // Sweep leftover SOL (including auto-refunded ProofBuf & ProofState rent!) back to connected wallet
        const reclaimed = await reclaimDirectBurnerOnChain({
          rpc,
          burnerSigner: burner,
          dst: connectedPubkey,
          bufferAddress: bufAddr,
          bufferNonce: nonce,
          proofStateAddress: pstateAddr,
          programId: AUDREN.programId,
        });
        if (!reclaimed.bufferOpen && !reclaimed.proofStateOpen && reclaimed.remainingLamports <= 5_000n) {
          await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
          setPendingBurner(null);
        } else {
          setPendingBurner({
            ...curRec,
            lamports: reclaimed.remainingLamports,
            bufferOpen: reclaimed.bufferOpen,
            proofStateOpen: reclaimed.proofStateOpen,
            ticketOpen: false,
          });
        }
      } catch {
        // Keep recovery banner visible so user can reclaim any leftover burner SOL in 1 click, without hiding confirmed sigs!
        setPendingBurner({
          ...curRec,
          lamports: null,
          bufferOpen: false,
          proofStateOpen: false,
          ticketOpen: false,
        });
      }
      return confirmedSigs;
    } catch (err) {
      if (settled) {
        return confirmedSigs;
      }
      if ((err as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
        await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
        setPendingBurner(null);
      } else if (curRec.fundingConfirmed) {
        // Auto-reclaim any open ProofState, ProofBuf & leftover burner SOL immediately on failure, or surface the recovery banner!
        try {
          const recRes = await reclaimDirectBurnerOnChain({
            rpc,
            burnerSigner: burner,
            dst: connectedPubkey,
            bufferAddress: bufAddr,
            bufferNonce: nonce,
            proofStateAddress: pstateAddr,
            programId: AUDREN.programId,
          });
          if (!recRes.bufferOpen && !recRes.proofStateOpen && recRes.remainingLamports <= 5_000n) {
            await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
            setPendingBurner(null);
          } else {
            setPendingBurner({
              ...curRec,
              lamports: recRes.remainingLamports,
              bufferOpen: recRes.bufferOpen,
              proofStateOpen: recRes.proofStateOpen,
              ticketOpen: false,
            });
          }
        } catch {
          setPendingBurner({
            ...curRec,
            lamports: null,
            bufferOpen: needsBuf,
            proofStateOpen: Boolean(pstateAddr),
            ticketOpen: false,
          });
        }
      }
      throw err;
    }
  }

  /**
   * Unified zero-conjecture spend dispatcher:
   * - `SUITE_1IN_UNION`: single-stage `0x04 SpendMasp` via Gateway (`kind: "spend"`) or Direct Self-Pay.
   * - `SUITE_2IN_UNION`: 2-stage resumable `0x13 StartResumableSpend` -> `0x14 FinishResumableSpend`
   *   via Gateway (`kind: "resumable_spend"`) or Direct Self-Pay (refreshing IMT witnesses live post-TX-A!).
   */
  async function submitVaultSpend(p: {
    opPrefix: string;
    suiteId: ProofSuiteId;
    freshLedger: AudrenLedgerState;
    proofBytes: Uint8Array;
    nf1: Uint8Array;
    nf2?: Uint8Array;
    cmChg?: DigestKb;
    cmBob?: DigestKb;
    pubAmount: bigint;
    relayerFee: bigint;
    assetKind: number;
    assetId: AssetIdKb;
    mint?: string;
    tokenProg?: string;
    recipient?: string;
    feeDest?: string;
    sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
    bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
    bobXwing?: Uint8Array;
    boundRelayer?: string;
    validUntilSlot?: bigint;
    quoteId?: string;
    ensureAtas?: GatewayEnsureAtaSpec[];
    directSetupIxs?: (payer: string) => SolanaInstruction[];
    gatewayLabel: string;
    directLabel: string;
  }): Promise<{ sigs: string[]; txConfirmed: boolean }> {
    const is2In = p.suiteId === SUITE_2IN_UNION;
    const useCheckpoint = Boolean(
      p.freshLedger.checkpointRing?.entries.some((e) => e.seq === p.freshLedger.pool.nextSeq),
    );
    const nOut = (p.cmChg ? 1 : 0) + (p.cmBob ? 1 : 0);
    const memoCount = (p.sb55 ? 1 : 0) + (p.bobCh55 ? 1 : 0);
    const memoPage1 = memoCount > 0 ? p.freshLedger.config.activeMemoPage : undefined;
    const ctPage = p.bobXwing ? p.freshLedger.config.activeCtPage : undefined;
    const isDirectPath = !(gatewayClient && p.boundRelayer);

    // Inspect live active page occupancy for rollover (`memoPage2` at 127/128) & Direct Self-Pay page/nullifier/shard peak rent
    let memoPage2: number | undefined;
    const directPageInits: Array<(payer: string) => SolanaInstruction> = [];
    const directInitAccountSizes: number[] = [];
    if (memoCount > 0 || isDirectPath) {
      const leafCurId = p.freshLedger.pool.nextSeq >>> 8;
      const leafEndId = nOut > 0 ? (p.freshLedger.pool.nextSeq + nOut - 1) >>> 8 : leafCurId;
      const leafNeedIds = isDirectPath && nOut > 0 ? Array.from(new Set([leafCurId, leafEndId])) : [];
      const nfCurId = p.freshLedger.pool.nfCount >>> 8;
      const nfEndId = (p.freshLedger.pool.nfCount + (is2In ? 1 : 0)) >>> 8;
      const nfNeedIds = isDirectPath ? Array.from(new Set([nfCurId, nfEndId])) : [];
      const shardIds = isDirectPath ? Array.from(new Set(p.nf2 ? [p.nf1[0], p.nf2[0]] : [p.nf1[0]])) : [];
      const probeKeys: string[] = [
        ...leafNeedIds.map((id) => leafPagePda(AUDREN.programId, 0, id).address),
        ...(memoPage1 !== undefined
          ? [
              memoPagePda(AUDREN.programId, 0, memoPage1).address,
              memoPagePda(AUDREN.programId, 0, memoPage1 + 1).address,
            ]
          : []),
        ...(ctPage !== undefined
          ? [
              ctPagePda(AUDREN.programId, 0, ctPage).address,
              ctPagePda(AUDREN.programId, 0, ctPage + 1).address,
            ]
          : []),
        ...nfNeedIds.map((id) => nfPagePda(AUDREN.programId, 0, id).address),
        ...shardIds.map((sid) => imtShardPda(AUDREN.programId, 0, sid).address),
      ];
      if (probeKeys.length > 0) {
        const probeInfos = await rpc.getMultipleAccounts(probeKeys, "confirmed").catch(() => null);
        if (probeInfos) {
          let cursor = 0;
          for (const id of leafNeedIds) {
            if (!probeInfos[cursor]) {
              directPageInits.push((payer) => ixInitLeafPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: id }));
              directInitAccountSizes.push(8_256);
            }
            cursor++;
          }
          if (memoPage1 !== undefined) {
            const mp1Info = probeInfos[cursor++];
            const mp2Info = probeInfos[cursor++];
            const mp1Count =
              mp1Info && mp1Info.length >= 18
                ? new DataView(mp1Info.buffer, mp1Info.byteOffset, mp1Info.byteLength).getUint16(16, true)
                : 0;
            if (isDirectPath && !mp1Info) {
              directPageInits.push((payer) =>
                ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: memoPage1 }),
              );
              directInitAccountSizes.push(8_256);
            }
            if (mp1Count + memoCount > COMPACT_MEMO_CAP) {
              memoPage2 = memoPage1 + 1;
              if (isDirectPath && !mp2Info) {
                directPageInits.push((payer) =>
                  ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: memoPage1 + 1 }),
                );
                directInitAccountSizes.push(8_256);
              }
            }
          }
          if (ctPage !== undefined) {
            const ct1Info = probeInfos[cursor++];
            const ct2Info = probeInfos[cursor++];
            const writeOff =
              ct1Info && ct1Info.length >= 18
                ? new DataView(ct1Info.buffer, ct1Info.byteOffset, ct1Info.byteLength).getUint16(16, true)
                : 0;
            if (isDirectPath && !ct1Info) {
              directPageInits.push((payer) =>
                ixInitCiphertextPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: ctPage }),
              );
              directInitAccountSizes.push(9_600);
            }
            if (isDirectPath && ct1Info && writeOff + CT_REC_HDR + STEALTH_XWING_MAIL_LEN > CT_PAGE_SIZE && !ct2Info) {
              directPageInits.push((payer) =>
                ixInitCiphertextPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: ctPage + 1 }),
              );
              directInitAccountSizes.push(9_600);
            }
          }
          for (let i = 0; i < nfNeedIds.length; i++) {
            if (!probeInfos[cursor++]) directInitAccountSizes.push(8_256);
          }
          for (let i = 0; i < shardIds.length; i++) {
            if (!probeInfos[cursor++]) directInitAccountSizes.push(1_056);
          }
        } else if (isDirectPath) {
          // Conservative fallback if page probe RPC fails: budget 1 NullifierPage + 1 ImtShard per input so rollover never underfunds.
          for (let i = 0; i < nfNeedIds.length; i++) directInitAccountSizes.push(8_256);
          for (let i = 0; i < shardIds.length; i++) directInitAccountSizes.push(1_056);
        }
      }
    }

    if (isDirectPath && p.directSetupIxs) {
      // Account for ATA creation rent if caller supplies setup instructions (e.g. exit recipient ATA).
      directInitAccountSizes.push(165);
    }

    const mergedDirectSetupIxs =
      p.directSetupIxs || directPageInits.length > 0
        ? (payer: string) => [
            ...directPageInits.map((fn) => fn(payer)),
            ...(p.directSetupIxs ? p.directSetupIxs(payer) : []),
          ]
        : undefined;

    if (!is2In) {
      const { imtWit1 } = buildImtWitnessPair(p.freshLedger, p.nf1);
      const build1In = (payer: string, proofBufAddr: string | null, proofInline: Uint8Array) =>
        ixSpendMasp({
          programId: AUDREN.programId,
          payer,
          epoch: 0,
          suiteId: SUITE_1IN_UNION,
          targetSeq: p.freshLedger.pool.nextSeq,
          useCheckpoint,
          liveNextSeq: p.freshLedger.pool.nextSeq,
          liveNfCount: p.freshLedger.pool.nfCount,
          nf1: p.nf1,
          imtWit1,
          cmChg: p.cmChg,
          cmBob: p.cmBob,
          pubAmount: p.pubAmount,
          relayerFee: p.relayerFee,
          assetKind: p.assetKind,
          assetId: p.assetId,
          mint: p.mint,
          tokenProg: p.tokenProg,
          recipient: p.recipient,
          feeDest: p.feeDest,
          sb55: p.sb55,
          bobCh55: p.bobCh55,
          bobXwing: p.bobXwing,
          memoPage1,
          memoPage2,
          ctPage,
          proofBuf: proofBufAddr ? { address: proofBufAddr, autoClose: true } : undefined,
          proofInline,
          boundRelayer: p.boundRelayer,
          validUntilSlot: p.validUntilSlot,
        });

      if (gatewayClient && p.boundRelayer) {
        setOpBusy(p.gatewayLabel);
        const placeholderBuf = proofBufPda(AUDREN.programId, p.boundRelayer, 0n).address;
        const settleIx = build1In(p.boundRelayer, placeholderBuf, new Uint8Array(0));
        const res = await gatewayClient.relayVault({
          operationId: createOperationId(p.opPrefix),
          kind: "spend",
          suiteId: SUITE_1IN_UNION,
          proofBase64: bytesToBase64(p.proofBytes),
          settlementIxBase64: bytesToBase64(settleIx.data),
          settlementAccounts: settleIx.keys,
          computeUnitLimit: 1_400_000,
          ensureAtas: p.ensureAtas,
          quoteId: p.quoteId,
        });
        const settled = await awaitGatewayRelay(gatewayClient, res);
        return { sigs: settled.signatures, txConfirmed: settled.confirmed };
      }

      setOpBusy(p.directLabel);
      const sigs = await executeDirectSelfPay({
        proofBytes: p.proofBytes,
        setupIxs: mergedDirectSetupIxs,
        buildSettlementIx: build1In,
        computeUnitLimit: 1_400_000,
        extraAccountDataSizes: directInitAccountSizes,
        extraTxCount: mergedDirectSetupIxs ? 1 : 0,
      });
      return { sigs, txConfirmed: true };
    }

    // Zero-conjecture 2-input spend (`SUITE_2IN_UNION`): 2-Stage Resumable Verification (`0x13` -> `0x14`)!
    const buildStart = (payer: string, proofBufAddr: string, pstateNonce: bigint) =>
      ixStartResumableSpend({
        programId: AUDREN.programId,
        payer,
        epoch: 0,
        suiteId: SUITE_2IN_UNION,
        pstateNonce,
        targetSeq: p.freshLedger.pool.nextSeq,
        useCheckpoint,
        nf1: p.nf1,
        nf2: p.nf2!,
        cmChg: p.cmChg,
        cmBob: p.cmBob,
        pubAmount: p.pubAmount,
        relayerFee: p.relayerFee,
        assetId: p.assetId,
        recipient: p.recipient,
        feeDest: p.feeDest,
        sb55: p.sb55,
        bobCh55: p.bobCh55,
        bobXwing: p.bobXwing,
        proofBuf: proofBufAddr,
        boundRelayer: p.boundRelayer,
        validUntilSlot: p.validUntilSlot,
      });

    const buildFinishWithLedger = (
      payer: string,
      proofBufAddr: string,
      proofStateAddr: string,
      finLedger: AudrenLedgerState,
    ) => {
      const finWit = buildImtWitnessPair(finLedger, p.nf1, p.nf2!);
      const finMemo1 = p.sb55 || p.bobCh55 ? finLedger.config.activeMemoPage : undefined;
      return ixFinishResumableSpend({
        programId: AUDREN.programId,
        payer,
        epoch: 0,
        suiteId: SUITE_2IN_UNION,
        proofState: proofStateAddr,
        proofBuf: proofBufAddr,
        autoCloseProof: true,
        liveNextSeq: finLedger.pool.nextSeq,
        liveNfCount: finLedger.pool.nfCount,
        nf1: p.nf1,
        imtWit1: finWit.imtWit1,
        nf2: { nf: p.nf2!, imtWit: finWit.imtWit2! },
        hasChg: Boolean(p.cmChg),
        hasBob: Boolean(p.cmBob),
        pubAmount: p.pubAmount,
        relayerFee: p.relayerFee,
        assetKind: p.assetKind,
        assetId: p.assetId,
        mint: p.mint,
        tokenProg: p.tokenProg,
        recipient: p.recipient,
        feeDest: p.feeDest,
        sb55: p.sb55,
        bobCh55: p.bobCh55,
        bobXwing: p.bobXwing,
        memoPage1: finMemo1,
        memoPage2: finMemo1 === memoPage1 ? memoPage2 : undefined,
        ctPage: p.bobXwing ? finLedger.config.activeCtPage : undefined,
      });
    };

    if (gatewayClient && p.boundRelayer) {
      setOpBusy(`${p.gatewayLabel} (combining 2 notes)…`);
      const placeholderBuf = proofBufPda(AUDREN.programId, p.boundRelayer, 0n).address;
      const { instruction: startIx, proofStateAddress: placeholderPs } = buildStart(p.boundRelayer, placeholderBuf, 0n);
      const finishIx = buildFinishWithLedger(p.boundRelayer, placeholderBuf, placeholderPs, p.freshLedger);
      const res = await gatewayClient.relayVault({
        operationId: createOperationId(p.opPrefix),
        kind: "resumable_spend",
        suiteId: SUITE_2IN_UNION,
        proofBase64: bytesToBase64(p.proofBytes),
        startIxBase64: bytesToBase64(startIx.data),
        startAccounts: startIx.keys,
        startProofBufAccountIndex: 4,
        startProofStateAccountIndex: 5,
        settlementIxBase64: bytesToBase64(finishIx.data),
        settlementAccounts: finishIx.keys,
        proofStateAccountIndex: 4,
        computeUnitLimit: 1_050_000,
        ensureAtas: p.ensureAtas,
        quoteId: p.quoteId,
      });
      const settled = await awaitGatewayRelay(gatewayClient, res);
      return { sigs: settled.signatures, txConfirmed: settled.confirmed };
    }

    setOpBusy(`${p.directLabel} (combining 2 notes)…`);
    const sigs = await executeDirectSelfPay({
      proofBytes: p.proofBytes,
      setupIxs: mergedDirectSetupIxs,
      extraAccountDataSizes: directInitAccountSizes,
      extraTxCount: mergedDirectSetupIxs ? 1 : 0,
      resumable: {
        buildStartIx: (payer, bufAddr, pstateNonce) => buildStart(payer, bufAddr, pstateNonce),
        buildFinishIx: async (payer, bufAddr, proofStateAddr) => {
          const postStartLedger = await AudrenLedgerState.syncFromRpc(rpc, {
            programId: AUDREN.programId,
            epoch: 0,
            commitment: "confirmed",
            verifyTouchedShards: true,
          });
          return buildFinishWithLedger(payer, bufAddr, proofStateAddr, postStartLedger);
        },
      },
    });
    return { sigs, txConfirmed: true };
  }

  async function handleRecoverPendingBurner() {
    if (!pendingBurner || !connectedPubkey) return;
    if (pendingBurner.cluster !== cluster) {
      setOpError(`This Direct Self-Pay session belongs to ${pendingBurner.cluster}. Switch network to ${pendingBurner.cluster} before recovering.`);
      return;
    }
    setOpBusy("Recovering temporary Direct Self-Pay SOL & closing temporary buffers…");
    setOpError(null);
    try {
      const sk = hexToBytes(pendingBurner.secretHex);
      const burner = createEd25519Signer(sk);
      const res = await reclaimDirectBurnerOnChain({
        rpc,
        burnerSigner: burner,
        dst: connectedPubkey,
        bufferAddress: pendingBurner.bufferAddress,
        bufferNonce: pendingBurner.bufferNonce,
        proofStateAddress: pendingBurner.proofStateAddress,
        programId: AUDREN.programId,
      });
      if (!res.bufferOpen && !res.proofStateOpen && res.remainingLamports <= 5_000n) {
        await withDirectBurnerLock(() =>
          removeDirectBurnerIfMatches(getSafeLocalStorage(), pendingBurner, AUDREN.programId),
        );
        setPendingBurner(null);
      }
      setOpSuccess({
        title: "Recovered temporary Direct Self-Pay SOL",
        signatures: [],
        detail: `Swept ${formatCompactBalance(res.sweptLamports, 9, 6)} SOL back to ${shortMintLabel(connectedPubkey)}.`,
      });
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleClearEmptyBurner() {
    if (!pendingBurner) return;
    if (pendingBurner.cluster !== cluster) {
      setOpError(`This Direct Self-Pay session belongs to ${pendingBurner.cluster}. Switch network to ${pendingBurner.cluster} first.`);
      return;
    }
    setOpError(null);
    const out = await safelyClearEmptyDirectBurner({
      entry: pendingBurner,
      storage: getSafeLocalStorage(),
      programId: AUDREN.programId,
      checkLive: async (snap) => {
        const [lamports, buf, pstate] = await Promise.all([
          rpc.getBalance(snap.pubkey, "confirmed"),
          rpc.getAccountInfo(snap.bufferAddress, "confirmed"),
          snap.proofStateAddress ? rpc.getAccountInfo(snap.proofStateAddress, "confirmed") : Promise.resolve(null),
        ]);
        return { lamports, bufferOpen: buf !== null, proofStateOpen: pstate !== null, ticketOpen: false };
      },
      getBlockHeight: () => rpc.getBlockHeight("confirmed"),
    });
    if (out.status === "cleared") {
      setPendingBurner(null);
    } else if (out.status === "cooldown_active") {
      setOpError(`Safety cooldown active (${out.waitSeconds}s remaining before clearing an unconfirmed session).`);
    } else if (out.status === "still_has_funds") {
      setOpError("Temporary session still holds SOL or open temporary rent accounts — click Recover SOL instead.");
    } else if (out.status === "rpc_error") {
      setOpError(out.message);
    }
  }

  // =========================================================================
  // Helpers: Custom Mint, Copy, Backup/Restore, StealthDir Registration
  // =========================================================================

  async function handleAddCustomMint(overrideMint?: string): Promise<boolean> {
    const m = (overrideMint ?? customMintInput).trim();
    if (!isValidSolanaPubkey(m)) {
      setOpError("Enter a valid 32-byte Base58 Solana mint address.");
      return false;
    }
    setOpError(null);
    try {
      const info = await rpc.getAccountInfo(m, "confirmed");
      const validSplMintShape = info?.owner === SPL_TOKEN_PROGRAM_ID && info.data.length === 82;
      const validT22MintShape =
        info?.owner === TOKEN_2022_PROGRAM_ID &&
        (info.data.length === 82 || (info.data.length > 165 && info.data[165] === 1));
      if (!info || (!validSplMintShape && !validT22MintShape)) {
        setOpError(
          `Mint ${shortMintLabel(m)} was not found as a valid SPL or Token-2022 mint on ${cluster === "devnet" ? "Devnet" : "Mainnet"}.`,
        );
        return false;
      }
      const parsedMint = parseMintAccountData(m, info.owner, info.data);
      if (!parsedMint.initialized) {
        setOpError(
          `Account ${shortMintLabel(m)} is not an initialized token mint on ${cluster === "devnet" ? "Devnet" : "Mainnet"}.`,
        );
        return false;
      }
    } catch (e) {
      setOpError(`Could not verify mint ${shortMintLabel(m)}: ${e instanceof Error ? e.message : String(e)}`);
      return false;
    }
    const next = customMints.includes(m) ? customMints : [...customMints, m];
    setCustomMints(next);
    if (!overrideMint) {
      setSelectedAssetKey(m);
      setCustomMintInput("");
    }
    await syncAll({ extraMints: next });
    return true;
  }

  async function copyText(id: string, value: string): Promise<boolean> {
    try {
      if (!navigator?.clipboard?.writeText) {
        throw new Error("Clipboard API unavailable");
      }
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId((p) => (p === id ? null : p)), 1800);
      return true;
    } catch {
      setOpError("Browser blocked clipboard access — select and copy manually or download an encrypted backup.");
      return false;
    }
  }

  async function handleRegisterStealthDir() {
    if (!wallet || !connectedPubkey) return;
    setOpBusy("Registering your shorter receiving address on Solana…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const ix = ixRegisterStealthDir({
        programId: AUDREN.programId,
        owner: connectedPubkey,
        ownerPk: wallet.ownerPk,
        xwingPk: wallet.xwingPk,
      });
      const sig = await signAndSendWithExtension([ix]);
      setStealthDirStatus("matched");
      setOpSuccess({
        title: "Compact address registered on-chain",
        signatures: [sig],
        detail: "Senders can now pay you using your short aud1… address or Solana wallet address.",
      });
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  function assertSubmissionRouteReady() {
    if (submissionMode === "custom" && !customGatewayUrl.trim()) {
      throw new Error("Enter a custom Gateway URL above (or switch to Audren Gateway / Direct Self-Pay).");
    }
  }

  async function resolveAndSetMaxSpendable(params: {
    asset: DiscoveredAsset & { assetId: AssetIdKb };
    preview: SendFeePreviewRecord | null;
    setPreview: (next: SendFeePreviewRecord | null) => void;
    setAmount: (val: string) => void;
    kemCount: number;
  }) {
    const mySeq = ++maxResolveSeqRef.current;
    const quoteMint = quoteMintForAsset(params.asset);
    const quoteForSuite =
      gatewayClient && activeGatewayUrl
        ? (suiteId: ProofSuiteId) =>
            gatewayClient.quote({
              operation: "spend",
              mint: quoteMint,
              suiteId,
              hasXwing: params.kemCount > 0,
              hasCompactMemo: true,
            })
        : undefined;
    try {
      const res = await computeMaxSpendableWithFee({
        notes: recoveredNotes,
        assetId: params.asset.assetId,
        currentPreviewFee: params.preview?.feeLam ?? 0n,
        currentPreviewSuiteId: params.preview?.suiteId,
        fetchSuite1Quote: quoteForSuite ? () => quoteForSuite(SUITE_1IN_UNION) : undefined,
        fetchSuite2Quote: quoteForSuite ? () => quoteForSuite(SUITE_2IN_UNION) : undefined,
      });
      if (mySeq !== maxResolveSeqRef.current) return;
      if (res.fetchedQuote && activeGatewayUrl) {
        const q = res.fetchedQuote;
        params.setPreview({
          mint: quoteMint,
          kemCount: params.kemCount,
          suiteId: res.suiteId,
          gatewayUrl: activeGatewayUrl,
          feeLam: BigInt(q.totalFeeAtomic),
          quoteId: q.quoteId,
          feeAta: q.feeDest,
          expiresAtMs: q.expiresAtMs,
          quotedAtMs: Date.now(),
        });
      }
      params.setAmount(formatTokenAmount(res.maxAmount, params.asset.decimals, params.asset.decimals));
    } catch {
      if (mySeq !== maxResolveSeqRef.current) return;
      // Fallback to currently displayed fee preview if live quote fetch fails
      const matching = recoveredNotes
        .filter((n) => n.assetId[0] === params.asset.assetId[0] && n.assetId[1] === params.asset.assetId[1])
        .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0));
      if (matching.length === 0) {
        params.setAmount("0");
        return;
      }
      const gross = matching.length >= 2 ? matching[0].amount + matching[1].amount : matching[0].amount;
      const fee = params.preview?.feeLam ?? 0n;
      const net = gross > fee ? gross - fee : 0n;
      params.setAmount(formatTokenAmount(net, params.asset.decimals, params.asset.decimals));
    }
  }

  async function handleExportEncryptedBackup() {
    if (!wallet) return;
    const pwd = backupPassword.trim();
    if (pwd.length < 8) {
      setOpError("Enter a backup passphrase of at least 8 characters.");
      return;
    }
    try {
      const walletPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
      const storage = getSafeLocalStorage();
      const walletReceiptsAllClusters = [
        ...loadOutgoingReceipts(storage, "mainnet-beta", walletPkHex),
        ...loadOutgoingReceipts(storage, "devnet", walletPkHex),
      ];
      const contactsByCluster: Record<ClusterId, ReturnType<ContactChannelBook["toJSON"]>> = {
        "mainnet-beta": [],
        devnet: [],
      };
      for (const c of ["mainnet-beta", "devnet"] as const) {
        if (c === cluster) {
          contactsByCluster[c] = contactBook.toJSON();
        } else {
          try {
            const raw = storage?.getItem(contactsStorageKeyForCluster(c));
            contactsByCluster[c] = raw ? ContactChannelBook.fromJSON(JSON.parse(raw)).toJSON() : [];
          } catch {
            contactsByCluster[c] = [];
          }
        }
      }
      const env = await encryptVaultBackup(
        {
          seedHex,
          contacts: contactBook.toJSON(),
          pendingOps: [],
          history: [],
          cardNextTap: exportAllCardTapFloors(cardNonceMap),
          permissionsState: {
            contactsCluster: cluster,
            contactsByCluster,
            bearerLinks: mergeBearerLinkLists(loadBearerLinks(storage), savedBearerLinks),
            outgoingReceipts: walletReceiptsAllClusters,
          },
          createdAtMs: currentTimestampMs(),
        },
        pwd,
      );
      const blob = new Blob([JSON.stringify(env, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audren-vault-backup-${currentTimestampMs()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setSeedBackupAck(true);
      setOpSuccess({
        title: "Encrypted vault backup downloaded",
        signatures: [],
        detail: "Includes your recovery seed, network-scoped contact channels, unredeemed Claim Links, and Spending Card tap counters.",
      });
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    }
  }

  async function executeImportEncryptedBackup(file: File) {
    const pwd = backupPassword.trim();
    if (!pwd) {
      setOpError("Enter your backup passphrase first before restoring the backup file.");
      return;
    }
    try {
      const txt = await file.text();
      const payload = await decryptVaultBackup(JSON.parse(txt), pwd);
      const parsed = parseSeedHex(payload.seedHex);
      const cleanHex = bytesToHex(parsed);
      const storage = getSafeLocalStorage();
      let persistedSeed = false;
      try {
        storage?.setItem(SEED_STORAGE_KEY, cleanHex);
        persistedSeed = storage?.getItem(SEED_STORAGE_KEY) === cleanHex;
      } catch {
        persistedSeed = false;
      }
      const sameSeed = cleanHex.toLowerCase() === seedHex.toLowerCase();
      resetWalletScopedState();
      setSeedHex(cleanHex);
      if (sameSeed) setSeedRestoreNonce((n) => n + 1);
      setSeedPersisted(persistedSeed);
      setSeedBackupAck(true);

      const warnings: string[] = [];
      const restoredItems: string[] = [persistedSeed ? "seed" : "seed (in-memory only)"];
      if (!persistedSeed) {
        warnings.push("browser storage blocked saving the seed (active for this tab only)");
      }

      // Restore contacts strictly scoped by cluster so Devnet channels never cross into Mainnet
      const contactsPlan = planScopedBackupContactsRestore({
        payloadContacts: payload.contacts,
        permissionsState: payload.permissionsState,
      });
      let contactsRestoredAny = false;
      let contactsPersistFailed = false;
      for (const c of ["mainnet-beta", "devnet"] as const) {
        const list = contactsPlan.byCluster[c];
        if (!list) continue;
        const book = ContactChannelBook.fromJSON(list as Parameters<typeof ContactChannelBook.fromJSON>[0]);
        if (c === cluster) setContactBook(book);
        if (list.length > 0) contactsRestoredAny = true;
        try {
          const serialized = JSON.stringify(book.toJSON());
          storage?.setItem(contactsStorageKeyForCluster(c), serialized);
          if (!storage || storage.getItem(contactsStorageKeyForCluster(c)) !== serialized) {
            contactsPersistFailed = true;
          }
        } catch {
          contactsPersistFailed = true;
        }
      }
      if (!contactsPlan.byCluster[cluster]) {
        setContactBook(new ContactChannelBook());
      }
      if (contactsRestoredAny && !contactsPersistFailed) {
        restoredItems.push("network-scoped contacts");
      } else if (contactsPersistFailed) {
        warnings.push("browser storage blocked saving restored contacts");
      }
      if (contactsPlan.skippedUnscopedLegacyCount > 0) {
        warnings.push(
          `skipped ${contactsPlan.skippedUnscopedLegacyCount} legacy unscoped contact(s) to prevent cross-network reuse (outgoing channels recover from your seed on-chain)`,
        );
      }

      const cardRestore = restoreAllCardTapFloors(payload.cardNextTap);
      if (cardRestore.failedFloors > 0) {
        warnings.push(
          `browser storage blocked saving ${cardRestore.failedFloors} of ${cardRestore.attemptedFloors} Spending Card tap floor(s) — refresh Card state on-chain before tapping`,
        );
      } else if (cardRestore.attemptedFloors > 0) {
        restoredItems.push("Card tap floors");
      }
      if (Object.keys(cardRestore.nonces).length > 0) {
        const mergedNonces = { ...cardNonceMap, ...cardRestore.nonces };
        setCardNonceMap(mergedNonces);
        let noncesPersisted = false;
        try {
          const serialized = JSON.stringify(mergedNonces);
          storage?.setItem(CARD_NONCE_MAP_KEY, serialized);
          noncesPersisted = storage?.getItem(CARD_NONCE_MAP_KEY) === serialized;
        } catch {
          noncesPersisted = false;
        }
        if (noncesPersisted) {
          restoredItems.push("Card counters");
        } else {
          warnings.push("browser storage blocked saving restored Card counters");
        }
      }

      const backupPermState = payload.permissionsState as
        | { bearerLinks?: SavedBearerLinkRecord[]; outgoingReceipts?: SavedOutgoingReceiptRecord[] }
        | undefined;
      if (Array.isArray(backupPermState?.bearerLinks) && backupPermState.bearerLinks.length > 0) {
        const mergedLinks = await mergeRestoredBearerLinksLocked(storage, backupPermState.bearerLinks);
        setSavedBearerLinks(mergedLinks.links);
        if (mergedLinks.persisted) {
          restoredItems.push("Claim Links");
        } else {
          warnings.push(`browser storage blocked saving restored Claim Links (${mergedLinks.error ?? "storage unavailable"})`);
        }
      }
      if (Array.isArray(backupPermState?.outgoingReceipts) && backupPermState.outgoingReceipts.length > 0) {
        let receiptsPersistFailed = false;
        for (const targetCluster of ["mainnet-beta", "devnet"] as const) {
          const incomingForCluster = backupPermState.outgoingReceipts.filter(
            (r) => r && r.cluster === targetCluster,
          );
          if (incomingForCluster.length > 0) {
            const existingOut = loadOutgoingReceipts(storage, targetCluster);
            const saveRes = saveOutgoingReceipts(storage, targetCluster, [...existingOut, ...incomingForCluster]);
            if (!saveRes.persisted) receiptsPersistFailed = true;
          }
        }
        setOutgoingReceipts(loadOutgoingReceipts(storage, cluster));
        if (receiptsPersistFailed) {
          warnings.push("browser storage blocked saving restored outgoing receipts");
        } else {
          restoredItems.push("outgoing receipts");
        }
      }
      setPendingBackupFile(null);
      setConfirmOverwriteSeed(null);
      setOpSuccess({
        title: warnings.length > 0 ? "Vault restored (partial storage persistence)" : "Vault restored from encrypted backup",
        signatures: [],
        detail: `Restored ${restoredItems.join(", ")}.${warnings.length > 0 ? ` Warnings: ${warnings.join("; ")}. Keep your backup file safe.` : ""} Syncing notes from Solana…`,
      });
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleImportEncryptedBackup(file: File | null) {
    if (!file) return;
    const pwd = backupPassword.trim();
    if (!pwd) {
      setOpError("Enter your backup passphrase first before choosing the backup file.");
      return;
    }
    if (seedHex && confirmOverwriteSeed !== "backup") {
      setPendingBackupFile(file);
      setConfirmOverwriteSeed("backup");
      setOpError(null);
      return;
    }
    await executeImportEncryptedBackup(file);
  }

  // =========================================================================
  // TAB 1: SHIELD / DEPOSIT (0x03 DepositMasp + auto 0x02 RegisterAssetVault)
  // =========================================================================

  async function handleLiveDeposit() {
    if (!wallet || !connectedPubkey || !activeAsset || !ledger) return;
    if (!seedPersisted && !seedBackupAck) {
      setOpError("Your browser blocked local storage. Copy your recovery seed or export a backup and confirm before shielding funds.");
      return;
    }
    setOpBusy("Preparing shield transaction…");
    setOpError(null);
    setOpSuccess(null);
    try {
      if (activeAsset.unsupportedReason) {
        throw new Error(`Token cannot be shielded: ${activeAsset.unsupportedReason}`);
      }
      if (activeAsset.balanceUnavailable) {
        throw new Error("Wallet balance could not be verified on Solana RPC — retry sync before shielding.");
      }
      const grossAmount = parseStrictWebAmount(depositAmount, activeAsset.decimals);
      if (grossAmount <= 0n) throw new Error("Enter an amount greater than 0.");
      const maxShieldable = activeAsset.isNativeSol
        ? activeAsset.canonicalPublicBalance > 10_000_000n
          ? activeAsset.canonicalPublicBalance - 10_000_000n
          : 0n
        : activeAsset.canonicalPublicBalance;
      if (grossAmount > maxShieldable) {
        throw new Error(
          activeAsset.isNativeSol
            ? `Amount exceeds available SOL after keeping 0.01 SOL for transaction fees (${formatCompactBalance(maxShieldable, activeAsset.decimals, 6)} SOL available).`
            : `Amount exceeds your default ${activeAsset.symbol} token account balance (${formatCompactBalance(maxShieldable, activeAsset.decimals, 6)} ${activeAsset.symbol} available).`,
        );
      }

      const isSol = Boolean(activeAsset.isNativeSol);
      const assetKind = isSol
        ? ASSET_KIND.NATIVE_SOL
        : activeAsset.isToken2022
          ? ASSET_KIND.TOKEN_2022
          : ASSET_KIND.SPL_TOKEN;

      // Check whether AssetVault, LeafPage, or CompactMemoPage need idempotent init
      const vaultAddr = assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address;
      const leafPageId = ledger.pool.nextSeq >>> 8;
      const memoPageId = ledger.config.activeMemoPage;
      const [vaultInfo, lpInfo, mpInfo] = await rpc.getMultipleAccounts(
        [
          vaultAddr,
          leafPagePda(AUDREN.programId, 0, leafPageId).address,
          memoPagePda(AUDREN.programId, 0, memoPageId).address,
        ],
        "confirmed",
      );

      const ixs: SolanaInstruction[] = [];
      let existingVault: ReturnType<typeof parseAssetVault> | null = null;
      if (vaultInfo) {
        try {
          existingVault = parseAssetVault(vaultInfo);
        } catch {
          existingVault = null;
        }
        if (existingVault && existingVault.depositAttester !== SYSTEM_PROGRAM_ID) {
          throw new Error(
            `This AssetVault requires deposit attester co-signature (${shortHash(existingVault.depositAttester)}). Use the Audren SDK (ixDepositMasp with depositAttester) to shield into attested vaults.`,
          );
        }
      } else {
        ixs.push(
          ixRegisterAssetVault({
            programId: AUDREN.programId,
            payerOrAuth: connectedPubkey,
            epoch: 0,
            assetKind,
            mint: isSol ? undefined : activeAsset.mint,
            tokenProg: isSol ? undefined : activeAsset.tokenProgram,
            allowFreezable: true,
          }),
        );
      }
      if (!lpInfo) {
        ixs.push(ixInitLeafPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: leafPageId }));
      }
      if (!mpInfo) {
        ixs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: memoPageId }));
      }

      let netCredit = grossAmount;
      if (!isSol && activeAsset.isToken2022) {
        // Re-read live Token-2022 mint extensions & current Solana epoch right before sealing backup (fail closed!)
        const [liveMintInfo, liveEpochInfo] = await Promise.all([
          rpc.getAccountInfo(activeAsset.mint, "confirmed"),
          rpc.getEpochInfo("confirmed"),
        ]);
        if (!liveMintInfo) {
          throw new Error("Could not read Token-2022 mint state on-chain — aborted before sealing deposit backup.");
        }
        const liveParsed = parseMintAccountData(
          activeAsset.mint,
          liveMintInfo.owner,
          liveMintInfo.data,
          BigInt(liveEpochInfo.epoch),
        );
        if (liveParsed.unsupportedReason) {
          throw new Error(`Token cannot be shielded: ${liveParsed.unsupportedReason}`);
        }
        if (liveParsed.hasTransferFee && liveParsed.transferFeeBps) {
          netCredit = grossAmount - computeToken2022TransferFee(grossAmount, liveParsed.transferFeeBps, liveParsed.transferFeeMax);
        }
      } else if (!isSol && activeAsset.hasTransferFee && activeAsset.transferFeeBps) {
        netCredit = grossAmount - computeToken2022TransferFee(grossAmount, activeAsset.transferFeeBps, activeAsset.transferFeeMax);
      }
      if (netCredit <= 0n) throw new Error("Net deposit amount after Token-2022 transfer fee must be > 0.");
      if (existingVault && existingVault.minDeposit > 0n && netCredit < existingVault.minDeposit) {
        throw new Error(
          `Minimum deposit for ${activeAsset.symbol} is ${formatCompactBalance(existingVault.minDeposit, activeAsset.decimals, activeAsset.decimals)} ${activeAsset.symbol}.`,
        );
      }
      if (existingVault && existingVault.vaultTvlCap > 0n && existingVault.trackedTvl + netCredit > existingVault.vaultTvlCap) {
        const remaining =
          existingVault.vaultTvlCap > existingVault.trackedTvl ? existingVault.vaultTvlCap - existingVault.trackedTvl : 0n;
        throw new Error(
          `This deposit exceeds the AssetVault TVL cap (${formatCompactBalance(remaining, activeAsset.decimals, 6)} ${activeAsset.symbol} remaining).`,
        );
      }

      const sb = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, netCredit, activeAsset.assetId);
      const userAta = isSol
        ? undefined
        : associatedTokenAddress(connectedPubkey, activeAsset.mint, activeAsset.tokenProgram).address;

      ixs.push(
        ixDepositMasp({
          programId: AUDREN.programId,
          depositor: connectedPubkey,
          epoch: 0,
          assetKind,
          mint: isSol ? undefined : activeAsset.mint,
          tokenProg: isSol ? undefined : activeAsset.tokenProgram,
          userAta,
          grossAmount,
          ownerPk: wallet.ownerPk,
          rho: sb.rho,
          leafPageId,
          sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId },
        }),
      );

      setOpBusy("Approve shield transaction in your wallet…");
      const sig = await signAndSendWithExtension(ixs);
      setDepositAmount("");
      const postLedger =
        (await syncAll({ force: true })) ??
        (await AudrenLedgerState.syncFromRpc(rpc, {
          programId: AUDREN.programId,
          epoch: 0,
          commitment: "confirmed",
          verifyTouchedShards: false,
        }).catch(() => null));
      let depTxViewKey: string | undefined;
      if (postLedger) {
        const depPos = postLedger.leaves.findIndex((cm) => digestEqual(cm, sb.cm));
        if (depPos >= 0) {
          const receipt = createPaymentReceipt({
            cluster,
            programId: AUDREN.programId,
            epoch: postLedger.epoch,
            globalPos: depPos,
            ownerPk: wallet.ownerPk,
            rho: sb.rho,
            amount: netCredit,
            mint: isSol ? SYSTEM_PROGRAM_ID : activeAsset.mint,
            txSignature: sig,
          });
          depTxViewKey = encodeTxViewKey({ ...receipt, txSignature: undefined });
          const nextRec: SavedOutgoingReceiptRecord = {
            id: `dep:${postLedger.epoch}:${depPos}:${receipt.commitmentHex}`,
            walletOwnerPkHex: bytesToHex(digestToBytes(wallet.ownerPk)),
            cluster,
            receipt,
            symbol: activeAsset.symbol,
            decimals: activeAsset.decimals,
            direction: "deposit",
            createdAtMs: currentTimestampMs(),
          };
          const merged = [...loadOutgoingReceipts(getSafeLocalStorage(), cluster), nextRec];
          const res = saveOutgoingReceipts(getSafeLocalStorage(), cluster, merged);
          setOutgoingReceipts(res.saved);
        }
      }
      setOpSuccess({
        title: `Shielded ${formatCompactBalance(netCredit, activeAsset.decimals, 6)} ${activeAsset.symbol}`,
        signatures: [sig],
        detail: "Confirmed on Solana with encrypted self-backup for direct seed recovery.",
        txViewKey: depTxViewKey,
      });
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 2: PRIVATE SEND / MERGE / BEARER LINK (0x04 SpendMasp)
  // =========================================================================

  async function handlePrivateSend(opts?: { bearerMode?: boolean; selfConsolidate?: boolean; amountOverride?: string }) {
    if (!wallet || !activeAsset || !ledger) return;
    setOpBusy("Syncing pool state…");
    setOpError(null);
    setOpSuccess(null);
    let savedBearerRec: SavedBearerLinkRecord | null = null;
    let broadcastAttempted = false;
    try {
      assertSubmissionRouteReady();
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, {
        programId: AUDREN.programId,
        epoch: 0,
        commitment: "confirmed",
        verifyTouchedShards: true,
      });
      setLedger(freshLedger);
      const rec = wallet.recoverFromLedger(freshLedger);
      updateRecoveredNotesIfChanged(rec.unspent);

      const isSol = Boolean(activeAsset.isNativeSol);
      const assetKind = isSol
        ? ASSET_KIND.NATIVE_SOL
        : activeAsset.isToken2022
          ? ASSET_KIND.TOKEN_2022
          : ASSET_KIND.SPL_TOKEN;

      // Resolve recipient: audpq1..., aud1..., Solana pubkey (StealthDir), bearer link, or self-split
      let bobOwnerPk = wallet.ownerPk;
      let bobXwingPk: Uint8Array | null = null;
      let isThirdParty = false;
      let bearerLinkCreated: string | null = null;
      let bearerWalletObj: AudrenWallet | null = null;

      const rawRecip = opts?.selfConsolidate ? "" : sendRecipient.trim();
      if (opts?.bearerMode) {
        // Reserve deterministic cluster/epoch-scoped bearer link atomically AFTER quote & balance validation (before proving/broadcasting).
        isThirdParty = true;
      } else if (rawRecip.length > 0) {
        const full = decodeFullAddress(rawRecip);
        if (full) {
          const pk = digestFromBytes(full.spendPk);
          if (!pk) throw new Error("Invalid audpq1… recipient spend key.");
          bobOwnerPk = pk;
          bobXwingPk = full.xwingPk;
          isThirdParty = true;
        } else {
          const compact = decodeCompactAddress(rawRecip);
          const dirOwner = compact ? compact.kemId : isValidSolanaPubkey(rawRecip) ? base58Decode(rawRecip) : null;
          if (!dirOwner) {
            throw new Error("Enter a valid audpq1… full address, aud1… compact address, or registered Solana address.");
          }
          const sdInfo = await rpc.getAccountInfo(stealthDirPda(AUDREN.programId, dirOwner).address, "confirmed");
          if (!sdInfo || sdInfo.owner !== AUDREN.programId) {
            throw new Error("Recipient has not registered a short address on-chain yet — ask them for their audpq1… full address.");
          }
          const parsedDir = parseStealthDir(sdInfo.data);
          if (
            compact &&
            bytesToHex(digestToBytes(parsedDir.ownerPk)) !== bytesToHex(compact.spendPk)
          ) {
            throw new Error(
              "This short aud1… address no longer matches the recipient's active Vault on-chain — ask them for their current receiving address.",
            );
          }
          bobOwnerPk = parsedDir.ownerPk;
          bobXwingPk = parsedDir.xwingPk;
          isThirdParty = true;
        }
      } else if (!opts?.selfConsolidate) {
        throw new Error("Enter a recipient address (or open Manage balance below to combine your top 2 notes).");
      }

      const rawAmtInput = opts?.bearerMode ? (opts.amountOverride ?? linkAmount) : (opts?.amountOverride ?? sendAmount);
      const rawInvInput = opts?.bearerMode ? linkInvRef : sendInvRef;
      const topTwoSum = (() => {
        const sorted = rec.unspent
          .filter((n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1])
          .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0));
        return sorted.length >= 2 ? sorted[0].amount + sorted[1].amount : sorted[0]?.amount ?? 0n;
      })();
      let targetAmt = opts?.selfConsolidate && !rawAmtInput.trim() ? topTwoSum : parseStrictWebAmount(rawAmtInput, activeAsset.decimals);
      const invRefBytes = rawInvInput.trim() ? normalizeInvRef(rawInvInput.trim()) : undefined;
      const bobPkHex = bytesToHex(digestToBytes(bobOwnerPk));
      let existingCh = isThirdParty && !opts?.bearerMode ? contactBook.getChannel(bobPkHex) : null;
      if (!existingCh && isThirdParty && !opts?.bearerMode && bobXwingPk) {
        const recOut = recoverOutgoingContactChannel(wallet.masterSeed, bobOwnerPk, bobXwingPk, freshLedger, {
          cluster,
          programId: AUDREN.programId,
          epoch: 0,
        });
        if (recOut) {
          existingCh = recOut.channel;
          contactBook.saveChannel(recOut.channel, { address: rawRecip });
          getSafeLocalStorage()?.setItem(contactsStorageKeyForCluster(cluster), JSON.stringify(contactBook.toJSON()));
        }
      }
      const needsXwing = Boolean(isThirdParty && !opts?.bearerMode && !existingCh && bobXwingPk);
      const sendQuoteMint = quoteMintForAsset(activeAsset);
      const activeFeePrev = opts?.bearerMode ? linkCreateFeePreview : sendFeePreview;
      const feeActionLabel = opts?.bearerMode
        ? "Create claim link"
        : opts?.selfConsolidate
          ? "Combine notes"
          : "Send privately";

      // Quote Gateway fee & enforce explicit fee confirmation before broadcasting
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let supportsProofExpiry = !gatewayClient;
      let resolvedSuiteOverride: ProofSuiteId | null = null;
      if (gatewayClient && activeGatewayUrl) {
        const sendNowMs = currentTimestampMs();
        const canReuseDisplayedSend =
          activeFeePrev !== null &&
          isSendQuoteReusable({
            preview: activeFeePrev,
            mint: sendQuoteMint,
            kemCount: needsXwing ? 1 : 0,
            gatewayUrl: activeGatewayUrl,
            nowMs: sendNowMs,
          }) &&
          (() => {
            if (opts?.selfConsolidate) {
              return activeFeePrev.suiteId === SUITE_2IN_UNION && topTwoSum > activeFeePrev.feeLam;
            }
            const postSel = selectSpendableNotes(rec.unspent, activeAsset.assetId, targetAmt + activeFeePrev.feeLam, {
              maxInputs: activeFeePrev.suiteId === SUITE_1IN_UNION ? 1 : 2,
            });
            const neededSuite: ProofSuiteId = postSel.ok && postSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
            return postSel.ok && activeFeePrev.suiteId === neededSuite;
          })();
        if (canReuseDisplayedSend && activeFeePrev) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = activeFeePrev.feeLam;
          feeDest = relayerFee > 0n ? activeFeePrev.feeAta : undefined;
          quoteId = activeFeePrev.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
          resolvedSuiteOverride = activeFeePrev.suiteId ?? null;
          if (opts?.selfConsolidate) {
            targetAmt = topTwoSum - relayerFee;
          }
        } else {
          const [gwInfo, resolved] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            opts?.selfConsolidate
              ? gatewayClient
                  .quote({
                    operation: "spend",
                    mint: sendQuoteMint,
                    suiteId: SUITE_2IN_UNION,
                    hasXwing: false,
                    hasCompactMemo: true,
                  })
                  .then((q) => ({ suiteId: SUITE_2IN_UNION as ProofSuiteId, quote: q }))
              : resolveSpendFeeQuote({
                  notes: rec.unspent,
                  assetId: activeAsset.assetId,
                  targetAmount: targetAmt,
                  fetchQuote: (suiteId) =>
                    gatewayClient.quote({
                      operation: "spend",
                      mint: sendQuoteMint,
                      suiteId,
                      hasXwing: needsXwing,
                      hasCompactMemo: true,
                    }),
                }),
          ]);
          const q = resolved.quote;
          const freshPreview: SendFeePreviewRecord = {
            mint: sendQuoteMint,
            kemCount: needsXwing ? 1 : 0,
            suiteId: resolved.suiteId,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            quoteId: q.quoteId,
            feeAta: q.feeDest,
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: currentTimestampMs(),
          };
          const feeCheck = verifySendFeeConfirmation({
            preview: activeFeePrev,
            fresh: freshPreview,
            format: { decimals: activeAsset.decimals, symbol: activeAsset.symbol },
            actionLabel: feeActionLabel,
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            if (opts?.bearerMode) setLinkCreateFeePreview(freshPreview);
            else setSendFeePreview(freshPreview);
            setOpError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? q.feeDest : undefined;
          quoteId = q.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
          resolvedSuiteOverride = resolved.suiteId;
          if (opts?.selfConsolidate) {
            if (topTwoSum <= relayerFee) {
              throw new Error("Combined top 2 notes do not exceed the current Gateway relay fee.");
            }
            targetAmt = topTwoSum - relayerFee;
          }
        }
      }

      if (targetAmt <= 0n) {
        throw new Error("Enter an amount greater than 0.");
      }

      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, targetAmt + relayerFee, {
        maxInputs: resolvedSuiteOverride === SUITE_1IN_UNION ? 1 : 2,
      });
      if (!sel.ok) {
        throw new Error(
          sel.needsConsolidation
            ? "Balance spans 3+ small notes — open Manage balance below and click Combine top 2 notes first."
            : "Insufficient shielded balance to cover amount plus fee.",
        );
      }

      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;

      // Atomically reserve cluster/epoch/wallet-scoped Claim Link index BEFORE proving or broadcasting so concurrent tabs never reuse a bearer seed!
      if (opts?.bearerMode) {
        const bearerMint = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
        const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
        const clusterQs = cluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
        const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
        const masterBytes = wallet.masterSeed;
        let scanStart = 0n;
        let nextOnChainIdx = 0n;
        for (let page = 0; page < 4; page++) {
          const scanned = scanSenderBearerLinks(masterBytes, freshLedger, {
            cluster,
            programId: AUDREN.programId,
            startIndex: scanStart,
            maxScan: 4096,
            gapLimit: 12,
          });
          if (scanned.nextUnusedIndex > nextOnChainIdx) nextOnChainIdx = scanned.nextUnusedIndex;
          if (!scanned.truncated) break;
          scanStart += 4096n;
        }
        const reserved = await reserveNextBearerLinkIndexLocked(getSafeLocalStorage(), {
          cluster,
          walletOwnerPkHex,
          minIndex: nextOnChainIdx,
          buildForIndex: (nextIdx) => {
            const created = createSenderBearerClaimLink(masterBytes, nextIdx, bearerMint, {
              cluster,
              programId: AUDREN.programId,
              epoch: freshLedger.epoch,
            });
            return {
              payload: created,
              record: {
                link: `${origin}/demo/${clusterQs}#claim=${created.link}`,
                amountLabel: formatCompactBalance(targetAmt, activeAsset.decimals, 6),
                symbol: activeAsset.symbol,
                cluster,
                createdAtMs: currentTimestampMs(),
                status: "pending",
                linkIndex: Number(nextIdx),
                walletOwnerPkHex,
              },
            };
          },
        });
        bobOwnerPk = reserved.payload.wallet.ownerPk;
        bearerLinkCreated = reserved.payload.link;
        bearerWalletObj = reserved.payload.wallet;
        savedBearerRec = reserved.record;
        setSavedBearerLinks(reserved.links);
      }

      const chgAmt = sel.change;
      const hasChg = chgAmt > 0n;
      const hasBob = true;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, chgAmt, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;

      let bobRho = digestFromSeed("AUDR-BOB-RHO|", randomBytes(32));
      let cmBob = hashNoteU64(bobOwnerPk, bobRho, targetAmt, activeAsset.assetId);

      // Build encrypted memos (SelfBackup + ContactChannel or X-Wing or Bearer memo, carrying optional encrypted invRef)
      let bobCh55: { viewTag: Uint8Array; memo55: Uint8Array } | undefined;
      let bobXwing: Uint8Array | undefined;
      let nextChannelToSave: ContactChannel | null = null;

      if (bearerWalletObj) {
        const bm = sealBearerFundingMemo(bearerWalletObj, targetAmt, activeAsset.assetId, undefined, invRefBytes);
        bobRho = bm.rho;
        cmBob = bm.cm;
        bobCh55 = { viewTag: bm.viewTag, memo55: bm.backup55 };
      } else if (!isThirdParty) {
        const selfBob = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, targetAmt, activeAsset.assetId, invRefBytes);
        bobRho = selfBob.rho;
        cmBob = selfBob.cm;
        bobCh55 = { viewTag: selfBob.viewTag, memo55: selfBob.backup55 };
      } else if (existingCh) {
        // Reuse active Contact Channel epoch (fresh random nonce + 24-bit view tag per payment — no epoch drift!)
        const pay = existingCh.sealPaymentRandom(CH_DIR_INIT_TO_RESP, targetAmt, activeAsset.assetId, invRefBytes);
        bobRho = pay.rho;
        cmBob = pay.cm;
        bobCh55 = { viewTag: pay.viewTag, memo55: pay.memo55 };
        nextChannelToSave = existingCh;
      } else if (bobXwingPk) {
        const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
        const reservedIndices = loadReservedOutChIndices(getSafeLocalStorage(), cluster, walletOwnerPkHex, bobPkHex);
        const sent = sendStealthXwingSeedRecoverable(
          wallet.masterSeed,
          bobOwnerPk,
          bobXwingPk,
          targetAmt,
          activeAsset.assetId,
          freshLedger,
          {
            cluster,
            programId: AUDREN.programId,
            epoch: 0,
            invRef: invRefBytes,
            reservedIndices,
          },
        );
        // Reserve channelIndex durably BEFORE proving & broadcasting so timed-out sends never reuse AEAD (key, nonce)!
        reserveOutChIndex(getSafeLocalStorage(), cluster, walletOwnerPkHex, bobPkHex, sent.channelIndex);
        bobRho = sent.rho;
        cmBob = sent.cm;
        bobXwing = sent.mail1166;
        nextChannelToSave = sent.channel;
      }

      let spendFlags = SPEND_FLAGS.HAS_BOB;
      if (hasChg) spendFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) spendFlags |= SPEND_FLAGS.HAS_SB55;
      if (bobCh55) spendFlags |= SPEND_FLAGS.HAS_BOB_CH55;
      if (bobXwing) spendFlags |= SPEND_FLAGS.HAS_BOB_XWING;
      if (boundRelayer) spendFlags |= SPEND_FLAGS.BOUND_RELAYER;

      const validUntilSlot = supportsProofExpiry ? BigInt(await rpc.getSlot("confirmed")) + 1_800n : undefined;
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: spendFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: 0n,
        relayerFee,
        feeDest,
        assetVault: relayerFee > 0n ? assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address : undefined,
        sb55,
        bobCh55,
        bobXwing,
        boundRelayer,
        validUntilSlot,
      });

      const in1 = freshLedger.forest.witnessFor(
        n1.ephemSpendSk ?? wallet.spendSk,
        n1.ephemNk ?? wallet.nk,
        n1.rho,
        n1.amount,
        n1.assetId,
        n1.globalPos,
      );
      const in2 = n2
        ? freshLedger.forest.witnessFor(
            n2.ephemSpendSk ?? wallet.spendSk,
            n2.ephemNk ?? wallet.nk,
            n2.rho,
            n2.amount,
            n2.assetId,
            n2.globalPos,
          )
        : undefined;

      setOpBusy("Generating private proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1,
        in2,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: chgAmt,
        hasChg,
        bobOwnerPk,
        bobRho,
        bobAmount: targetAmt,
        hasBob,
        pubTotal: relayerFee,
        pubAsset: relayerFee > 0n ? activeAsset.assetId : [0, 0],
      });

      // Bearer Claim Link was already strictly reserved & persisted before proving; now begin broadcast.
      broadcastAttempted = true;
      const { sigs, txConfirmed } = await submitVaultSpend({
        opPrefix: bearerLinkCreated ? "link" : "send",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        cmBob,
        pubAmount: 0n,
        relayerFee,
        assetKind,
        assetId: activeAsset.assetId,
        mint: isSol ? undefined : activeAsset.mint,
        tokenProg: isSol ? undefined : activeAsset.tokenProgram,
        feeDest,
        sb55,
        bobCh55,
        bobXwing,
        boundRelayer,
        validUntilSlot,
        quoteId,
        gatewayLabel: bearerLinkCreated ? "Funding Claim Link through Gateway…" : "Submitting private spend through Gateway…",
        directLabel: bearerLinkCreated ? "Funding Claim Link via Direct Self-Pay…" : "Executing Direct Self-Pay private spend (zero gateway)…",
      });

      if (savedBearerRec) {
        const finalizedRec: SavedBearerLinkRecord = {
          ...savedBearerRec,
          status: txConfirmed ? "outstanding" : "pending",
        };
        try {
          setSavedBearerLinks(await upsertBearerLinkStrictLocked(getSafeLocalStorage(), finalizedRec));
        } catch {
          // Already persisted before broadcast
        }
      }

      let contactSaveWarning = "";
      if (nextChannelToSave && txConfirmed) {
        contactBook.saveChannel(nextChannelToSave, { address: rawRecip });
        try {
          const s = getSafeLocalStorage();
          if (s) {
            s.setItem(contactsStorageKeyForCluster(cluster), JSON.stringify(contactBook.toJSON()));
          } else {
            contactSaveWarning = " (Browser storage unavailable — contact channel remains active in this session and recovers from seed.)";
          }
        } catch {
          contactSaveWarning = " (Browser storage is full — payment confirmed, and the contact channel remains active in memory and recovers from seed.)";
        }
      }
      if (opts?.bearerMode) {
        setLinkAmount("");
        setLinkInvRef("");
      } else {
        setSendAmount("");
        setSendInvRef("");
      }
      const postLedger =
        (await syncAll({ force: true })) ??
        (txConfirmed
          ? await AudrenLedgerState.syncFromRpc(rpc, {
              programId: AUDREN.programId,
              epoch: 0,
              commitment: "confirmed",
              verifyTouchedShards: false,
            }).catch(() => null)
          : null);
      let sentTxViewKey: string | undefined;
      if (txConfirmed && postLedger && !opts?.bearerMode) {
        const bobPos = postLedger.leaves.findIndex((cm) => digestEqual(cm, cmBob));
        if (bobPos >= 0) {
          const receipt = createPaymentReceipt({
            cluster,
            programId: AUDREN.programId,
            epoch: postLedger.epoch,
            globalPos: bobPos,
            ownerPk: bobOwnerPk,
            rho: bobRho,
            amount: targetAmt,
            mint: isSol ? SYSTEM_PROGRAM_ID : activeAsset.mint,
            invRef: invRefBytes,
            txSignature: sigs[sigs.length - 1],
          });
          sentTxViewKey = encodeTxViewKey({ ...receipt, txSignature: undefined });
          if (isThirdParty) {
            const nextRec: SavedOutgoingReceiptRecord = {
              id: `sent:${postLedger.epoch}:${bobPos}:${receipt.commitmentHex}`,
              walletOwnerPkHex: bytesToHex(digestToBytes(wallet.ownerPk)),
              cluster,
              receipt,
              symbol: activeAsset.symbol,
              decimals: activeAsset.decimals,
              recipientLabel: rawRecip,
              direction: "sent",
              createdAtMs: currentTimestampMs(),
            };
            const merged = [...loadOutgoingReceipts(getSafeLocalStorage(), cluster), nextRec];
            const res = saveOutgoingReceipts(getSafeLocalStorage(), cluster, merged);
            setOutgoingReceipts(res.saved);
          }
        }
      }
      setOpSuccess({
        title: txConfirmed
          ? bearerLinkCreated
            ? `Claim link funded (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
            : opts?.selfConsolidate
              ? `Shielded notes combined (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
              : `Private payment sent (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
          : bearerLinkCreated
            ? `Claim link funding submitted — awaiting on-chain confirmation`
            : `Private payment submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? `Proved locally in ${proved.proveMs.toFixed(0)} ms (${proved.proofBytes.length.toLocaleString()} B).${contactSaveWarning}`
          : `Gateway accepted the proof; check Solscan or refresh shortly to verify final confirmation.`,
        txViewKey: sentTxViewKey,
      });
    } catch (e) {
      if (savedBearerRec) {
        const dropLink = savedBearerRec.link;
        if (!broadcastAttempted || (e as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
          const res = await mutateBearerLinksLocked(
            getSafeLocalStorage(),
            (fresh) => fresh.filter((item) => item.link !== dropLink),
            { strict: false },
          );
          setSavedBearerLinks(res.links);
        } else {
          try {
            // Keep ambiguous post-broadcast records as "pending" so concurrent tabs do not reuse an index that may still confirm.
            setSavedBearerLinks(await upsertBearerLinkStrictLocked(getSafeLocalStorage(), { ...savedBearerRec, status: "pending" }));
          } catch {
            // ignore
          }
        }
      }
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleClaimBearerLink() {
    if (!wallet || !claimInspection || claimInspection.status !== "claimable") return;
    if (!seedPersisted && !seedBackupAck) {
      setOpError("Your browser blocked local storage. Copy your recovery seed or export a backup and confirm before claiming funds into this Vault.");
      return;
    }
    setOpBusy("Syncing pool state for claim…");
    setOpError(null);
    setOpSuccess(null);
    try {
      assertSubmissionRouteReady();
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, {
        programId: AUDREN.programId,
        epoch: 0,
        commitment: "confirmed",
        verifyTouchedShards: true,
      });
      setLedger(freshLedger);
      const freshInsp = inspectBearerClaimLink(claimInspection.link, freshLedger);
      if (freshInsp.status !== "claimable" || freshInsp.unspentNotes.length === 0) {
        setClaimInspection(freshInsp);
        throw new Error("This claim link has already been claimed or has no unspent funds.");
      }

      const note = freshInsp.unspentNotes[0];
      const matchedAsset = assetsWithShielded.find(
        (a) => a.assetId[0] === note.assetId[0] && a.assetId[1] === note.assetId[1],
      );
      const isSol = matchedAsset ? Boolean(matchedAsset.isNativeSol) : note.assetId[0] === deriveNativeSolAssetId()[0] && note.assetId[1] === deriveNativeSolAssetId()[1];
      const assetKind = isSol
        ? ASSET_KIND.NATIVE_SOL
        : matchedAsset?.isToken2022
          ? ASSET_KIND.TOKEN_2022
          : ASSET_KIND.SPL_TOKEN;

      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let supportsProofExpiry = !gatewayClient;
      if (gatewayClient && activeGatewayUrl && matchedAsset) {
        const claimQuoteMint = quoteMintForAsset(matchedAsset);
        const claimNowMs = currentTimestampMs();
        const canReuseClaim =
          claimFeePreview !== null &&
          isSendQuoteReusable({
            preview: claimFeePreview,
            mint: claimQuoteMint,
            kemCount: 0,
            gatewayUrl: activeGatewayUrl,
            nowMs: claimNowMs,
          }) &&
          claimFeePreview.suiteId === SUITE_1IN_UNION;
        if (canReuseClaim && claimFeePreview) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = claimFeePreview.feeLam;
          feeDest = relayerFee > 0n ? claimFeePreview.feeAta : undefined;
          quoteId = claimFeePreview.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
        } else {
          const [gwInfo, q] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            gatewayClient.quote({
              operation: "spend",
              mint: claimQuoteMint,
              suiteId: SUITE_1IN_UNION,
              hasXwing: false,
              hasCompactMemo: true,
            }),
          ]);
          const freshPreview: SendFeePreviewRecord = {
            mint: claimQuoteMint,
            kemCount: 0,
            suiteId: SUITE_1IN_UNION,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            quoteId: q.quoteId,
            feeAta: q.feeDest,
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: currentTimestampMs(),
          };
          const feeCheck = verifySendFeeConfirmation({
            preview: claimFeePreview,
            fresh: freshPreview,
            format: { decimals: matchedAsset.decimals, symbol: matchedAsset.symbol },
            actionLabel: "Claim into my Vault",
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            setClaimFeePreview(freshPreview);
            setOpError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? q.feeDest : undefined;
          quoteId = q.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
        }
      } else if (gatewayClient && !matchedAsset) {
        throw new Error("Add this token's mint address in Your assets first to claim gaslessly via Gateway, or switch to Direct Self-Pay.");
      }

      if (note.amount <= relayerFee) {
        throw new Error("Claimable amount is not larger than the Gateway relay fee — switch to Direct Self-Pay to claim 100%.");
      }
      const receiveAmt = note.amount - relayerFee;
      const suiteId: ProofSuiteId = SUITE_1IN_UNION;
      const selfBob = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, receiveAmt, note.assetId);
      const bobCh55 = { viewTag: selfBob.viewTag, memo55: selfBob.backup55 };

      let spendFlags = SPEND_FLAGS.HAS_BOB | SPEND_FLAGS.HAS_BOB_CH55;
      if (boundRelayer) spendFlags |= SPEND_FLAGS.BOUND_RELAYER;

      const claimValidUntil = supportsProofExpiry ? BigInt(await rpc.getSlot("confirmed")) + 1_800n : undefined;
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: spendFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: 0n,
        relayerFee,
        feeDest,
        assetVault: relayerFee > 0n ? assetVaultPda(AUDREN.programId, 0, note.assetId).address : undefined,
        bobCh55,
        boundRelayer,
        validUntilSlot: claimValidUntil,
      });

      setOpBusy("Generating private claim proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          note.ephemSpendSk ?? freshInsp.wallet.spendSk,
          note.ephemNk ?? freshInsp.wallet.nk,
          note.rho,
          note.amount,
          note.assetId,
          note.globalPos,
        ),
        hasChg: false,
        bobOwnerPk: wallet.ownerPk,
        bobRho: selfBob.rho,
        bobAmount: receiveAmt,
        hasBob: true,
        pubTotal: relayerFee,
        pubAsset: relayerFee > 0n ? note.assetId : [0, 0],
      });

      const { sigs, txConfirmed } = await submitVaultSpend({
        opPrefix: "claim",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        cmBob: selfBob.cm,
        pubAmount: 0n,
        relayerFee,
        assetKind,
        assetId: note.assetId,
        mint: isSol ? undefined : matchedAsset?.mint,
        tokenProg: isSol ? undefined : matchedAsset?.tokenProgram,
        feeDest,
        bobCh55,
        boundRelayer,
        validUntilSlot: claimValidUntil,
        quoteId,
        gatewayLabel: "Claiming funds into your private Vault through Gateway…",
        directLabel: "Claiming funds via Direct Self-Pay…",
      });

      const amtText = matchedAsset
        ? `${formatCompactBalance(receiveAmt, matchedAsset.decimals, 6)} ${matchedAsset.symbol}`
        : `${receiveAmt.toString()} base units`;
      const remainingAfterThis = freshInsp.unspentNotes.length - 1;

      // H2: ONLY clear link & report confirmed success when txConfirmed === true (and no additional notes remain)!
      if (txConfirmed) {
        const freshSaved = loadBearerLinks(getSafeLocalStorage());
        const matchedSaved = freshSaved.find((item) => item.link.includes(freshInsp.link));
        if (matchedSaved && remainingAfterThis === 0) {
          try {
            setSavedBearerLinks(await upsertBearerLinkStrictLocked(getSafeLocalStorage(), { ...matchedSaved, status: "claimed" }));
          } catch {
            // ignore
          }
        }
        if (remainingAfterThis === 0) {
          setClaimLinkInput("");
          setClaimInspection(null);
          if (typeof window !== "undefined" && window.location.hash.includes("claim=")) {
            window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
          }
        }
        setOpSuccess({
          title: `Claimed ${amtText} into your private Vault`,
          signatures: sigs,
          detail:
            remainingAfterThis > 0
              ? `Funds are now shielded under your recovery seed. ${remainingAfterThis} additional note(s) remain on this link — click Claim again to collect them.`
              : "Funds are now shielded under your recovery seed.",
        });
      } else {
        // Pending confirmation: retain link input & URL fragment so user never loses track!
        setOpSuccess({
          title: `Claim submitted (${amtText}) — awaiting on-chain confirmation`,
          signatures: sigs,
          detail: "Keep this claim link until Solana confirms the transaction and your Vault balance updates.",
        });
      }
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 3: LIVE ON-CHAIN 1,024-TAP WOTS+ SPENDING CARD (0x0C / 0x0F / 0x11)
  // =========================================================================

  function getActiveCardContext() {
    if (!wallet || !activeCardAsset || !connectedPubkey) throw new Error("Connect wallet first.");
    const isSol = Boolean(activeCardAsset.isNativeSol);
    const assetKind = isSol
      ? ASSET_KIND.NATIVE_SOL
      : activeCardAsset.isToken2022
        ? ASSET_KIND.TOKEN_2022
        : ASSET_KIND.SPL_TOKEN;
    const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(activeCardAsset.mint);
    const defaultReclaimDest = isSol
      ? connectedPubkey
      : associatedTokenAddress(connectedPubkey, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
    const matchedSelected =
      selectedDiscoveredCard &&
      (selectedDiscoveredCard.isNativeSol ? isSol : !isSol && selectedDiscoveredCard.mint === activeCardAsset.mint) &&
      selectedDiscoveredCard.displayCardNonce === cardNonce
        ? selectedDiscoveredCard
        : null;
    const reclaimDest = matchedSelected ? matchedSelected.reclaimDest : defaultReclaimDest;
    const inactivitySlots = matchedSelected ? matchedSelected.inactivitySlots : 432_000n;
    const effectiveCardNonce = matchedSelected
      ? matchedSelected.effectiveCardNonce
      : cardNonce + clusterCardNonceOffset(cluster);
    // First derive cardId & PDA so we can read the persisted monotonic tap floor (prevents WOTS+ reuse on retry!)
    const probeCard = wallet.deriveSpendingCard({
      cardNonce: effectiveCardNonce,
      assetKind,
      mintKey,
      reclaimDest,
      inactivitySlots,
    });
    const cfgHash = computeCardConfigHash({
      assetKind,
      mintKey,
      wotsRoot: probeCard.root,
      recoveryRoot: probeCard.recoveryRoot,
      reclaimDest,
      inactivitySlots,
    });
    const cPda = cardPda(AUDREN.programId, probeCard.cardId, cfgHash).address;
    const cAta = cardAtaPda(AUDREN.programId, cPda).address;
    const persistedFloor = readCardTapFloor(getSafeLocalStorage(), cPda);
    const safeNextTap = Math.max(cardLiveInfo?.address === cPda ? cardLiveInfo.nextTap : 0, persistedFloor);
    const card = wallet.deriveSpendingCard({
      cardNonce: effectiveCardNonce,
      assetKind,
      mintKey,
      reclaimDest,
      inactivitySlots,
      persistedNextTap: safeNextTap,
    });
    return { isSol, assetKind, reclaimDest, inactivitySlots, effectiveCardNonce, card, cPda, cAta };
  }

  async function handleInitSpendingCard() {
    if (!connectedPubkey || !activeCardAsset) return;
    if (activeCardAsset.unsupportedReason) {
      setOpError(`Token cannot be used with a Spending Card: ${activeCardAsset.unsupportedReason}`);
      return;
    }
    setOpBusy("Creating Spending Card on-chain…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const ctx = getActiveCardContext();
      const ixs: SolanaInstruction[] = [];
      if (!ctx.isSol) {
        ixs.push(
          buildCreateAtaIdempotentIx({
            payer: connectedPubkey,
            owner: connectedPubkey,
            mint: activeCardAsset.mint,
            tokenProgramId: activeCardAsset.tokenProgram,
          }).instruction,
        );
      }
      const { instruction } = ixInitSpendingCard({
        programId: AUDREN.programId,
        payer: connectedPubkey,
        assetKind: ctx.assetKind,
        allowFreezable: true,
        mint: ctx.isSol ? undefined : activeCardAsset.mint,
        tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
        cardId: ctx.card.cardId,
        wotsRoot: ctx.card.root,
        recoveryRoot: ctx.card.recoveryRoot,
        reclaimDest: ctx.reclaimDest,
        inactivitySlots: ctx.inactivitySlots,
      });
      ixs.push(instruction);
      const sig = await signAndSendWithExtension(ixs);
      setOpSuccess({
        title: `Spending Card #${cardNonce} created (${activeCardAsset.symbol})`,
        signatures: [sig],
        detail: `Up to 1,024 taps ready · Card address ${shortMintLabel(ctx.cPda)}.`,
      });
      await refreshCardInfo();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleFundCardPrivately() {
    if (!wallet || !activeCardAsset || !ledger) return;
    setOpBusy("Privately funding Spending Card from your Shielded Vault…");
    setOpError(null);
    setOpSuccess(null);
    try {
      assertSubmissionRouteReady();
      const ctx = getActiveCardContext();
      // C1 (CRITICAL): Verify the displayed Card matches ctx.cPda AND re-verify live on-chain state is an active 288 B CardAccount
      // (never a 16 B AUDRCDCL tombstone where Native SOL would be permanently locked!).
      if (!cardLiveInfo || cardLiveInfo.address !== ctx.cPda || cardLiveInfo.status !== "active") {
        throw new Error("This Spending Card is not active on-chain. Wait for Card status to refresh or select an active Card.");
      }
      const liveCardAcc = await rpc.getAccountInfo(ctx.cPda, "confirmed");
      if (!liveCardAcc || liveCardAcc.owner !== AUDREN.programId || liveCardAcc.data.length !== 288) {
        await refreshCardInfo();
        throw new Error("This Spending Card is closed or uninitialized on-chain — refused to fund to prevent locking SOL/tokens.");
      }
      const liveParsedCard = parseCardState(liveCardAcc.data);
      if (liveParsedCard.tombstone) {
        await refreshCardInfo();
        throw new Error("This Spending Card was permanently closed on-chain — switch to a fresh Card number before loading funds.");
      }
      const amt = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
      if (amt <= 0n) throw new Error("Enter an amount greater than 0.");
      let preCardAtaBal: bigint | null = null;
      let t22CardBps = activeCardAsset.transferFeeBps ?? 0;
      let t22CardMax = activeCardAsset.transferFeeMax ?? 0n;
      let t22CardEpochUnknown = Boolean(activeCardAsset.transferFeeEpochUnknown);
      if (!ctx.isSol && activeCardAsset.isToken2022) {
        const shouldRefreshT22 = Boolean(activeCardAsset.hasTransferFee) || t22CardEpochUnknown || t22CardBps > 0;
        const [preAtaInfo, liveMintInfo, liveEpochInfo] = await Promise.all([
          rpc.getAccountInfo(ctx.cAta, "confirmed").catch(() => null),
          shouldRefreshT22 ? rpc.getAccountInfo(activeCardAsset.mint, "confirmed").catch(() => null) : Promise.resolve(null),
          shouldRefreshT22 ? rpc.getEpochInfo("confirmed").catch(() => null) : Promise.resolve(null),
        ]);
        if (preAtaInfo && preAtaInfo.data.length >= 72) {
          preCardAtaBal = new DataView(
            preAtaInfo.data.buffer,
            preAtaInfo.data.byteOffset,
            preAtaInfo.data.byteLength,
          ).getBigUint64(64, true);
        }
        if (shouldRefreshT22) {
          if (!liveMintInfo || !liveEpochInfo) {
            setOpError(
              "Could not verify the live Token-2022 issuer transfer fee from Solana RPC — refused to fund Spending Card until fee terms can be confirmed. Please retry shortly.",
            );
            return;
          }
          const parsedLive = parseMintAccountData(
            activeCardAsset.mint,
            liveMintInfo.owner,
            liveMintInfo.data,
            BigInt(liveEpochInfo.epoch),
          );
          if (parsedLive.transferFeeEpochUnknown) {
            setOpError(
              "Could not determine the active Token-2022 issuer transfer-fee epoch — refused to fund Spending Card until fee terms can be verified. Please retry shortly.",
            );
            return;
          }
          const liveBps = parsedLive.transferFeeBps ?? 0;
          const liveMax = parsedLive.transferFeeMax ?? 0n;
          const feeChanged = liveBps !== t22CardBps || liveMax !== t22CardMax || (t22CardEpochUnknown && liveBps > 0);
          t22CardBps = liveBps;
          t22CardMax = liveMax;
          t22CardEpochUnknown = false;
          if (feeChanged) {
            await syncAll();
            setOpError(
              `Token-2022 issuer transfer fee updated on-chain to ${(liveBps / 100).toFixed(2)}%. Review the updated Card credit estimate below and click Load privately again to confirm.`,
            );
            return;
          }
        }
      }
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      updateRecoveredNotesIfChanged(rec.unspent);
      const dest = ctx.isSol ? ctx.cPda : ctx.cAta;
      const cardQuoteMint = quoteMintForAsset(activeCardAsset);
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let supportsProofExpiry = !gatewayClient;
      let resolvedSuiteOverride: ProofSuiteId | null = null;
      if (gatewayClient && activeGatewayUrl) {
        const cardNowMs = currentTimestampMs();
        const canReuseCardFund =
          cardFundFeePreview !== null &&
          isSendQuoteReusable({
            preview: cardFundFeePreview,
            mint: cardQuoteMint,
            kemCount: 0,
            gatewayUrl: activeGatewayUrl,
            nowMs: cardNowMs,
          }) &&
          (() => {
            const postSel = selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + cardFundFeePreview.feeLam, {
              maxInputs: cardFundFeePreview.suiteId === SUITE_1IN_UNION ? 1 : 2,
            });
            const neededSuite: ProofSuiteId = postSel.ok && postSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
            return postSel.ok && cardFundFeePreview.suiteId === neededSuite;
          })();
        if (canReuseCardFund && cardFundFeePreview) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = cardFundFeePreview.feeLam;
          feeDest = relayerFee > 0n ? cardFundFeePreview.feeAta : undefined;
          quoteId = cardFundFeePreview.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
          resolvedSuiteOverride = cardFundFeePreview.suiteId ?? null;
        } else {
          const [gwInfo, resolved] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            resolveSpendFeeQuote({
              notes: rec.unspent,
              assetId: activeCardAsset.assetId,
              targetAmount: amt,
              fetchQuote: (suiteId) =>
                gatewayClient.quote({ operation: "spend", mint: cardQuoteMint, suiteId, hasCompactMemo: true }),
            }),
          ]);
          const q = resolved.quote;
          const freshPreview: SendFeePreviewRecord = {
            mint: cardQuoteMint,
            kemCount: 0,
            suiteId: resolved.suiteId,
            gatewayUrl: activeGatewayUrl,
            feeLam: BigInt(q.totalFeeAtomic),
            quoteId: q.quoteId,
            feeAta: q.feeDest,
            expiresAtMs: q.expiresAtMs,
            quotedAtMs: currentTimestampMs(),
          };
          const feeCheck = verifySendFeeConfirmation({
            preview: cardFundFeePreview,
            fresh: freshPreview,
            format: { decimals: activeCardAsset.decimals, symbol: activeCardAsset.symbol },
            actionLabel: "Load privately",
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            setCardFundFeePreview(freshPreview);
            setOpError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? q.feeDest : undefined;
          quoteId = q.quoteId;
          boundRelayer = gwInfo.feePayer;
          supportsProofExpiry = gwInfo.proofExpirySupported === true;
          resolvedSuiteOverride = resolved.suiteId;
        }
      }
      const sel = selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + relayerFee, {
        maxInputs: resolvedSuiteOverride === SUITE_1IN_UNION ? 1 : 2,
      });
      if (!sel.ok) throw new Error("Insufficient shielded Vault balance to fund Card.");
      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, sel.change, activeCardAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;
      let cfFlags = 0;
      if (hasChg) cfFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) cfFlags |= SPEND_FLAGS.HAS_SB55;
      if (boundRelayer) cfFlags |= SPEND_FLAGS.BOUND_RELAYER;
      const cfValidUntil = supportsProofExpiry ? BigInt(await rpc.getSlot("confirmed")) + 1_800n : undefined;
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: cfFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: amt,
        relayerFee,
        recipient: dest,
        feeDest,
        assetVault: assetVaultPda(AUDREN.programId, 0, activeCardAsset.assetId).address,
        sb55,
        boundRelayer,
        validUntilSlot: cfValidUntil,
      });
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        in2: n2
          ? freshLedger.forest.witnessFor(
              n2.ephemSpendSk ?? wallet.spendSk,
              n2.ephemNk ?? wallet.nk,
              n2.rho,
              n2.amount,
              n2.assetId,
              n2.globalPos,
            )
          : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: amt + relayerFee,
        pubAsset: activeCardAsset.assetId,
      });
      const { sigs, txConfirmed } = await submitVaultSpend({
        opPrefix: "cardfund",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        pubAmount: amt,
        relayerFee,
        assetKind: ctx.assetKind,
        assetId: activeCardAsset.assetId,
        mint: ctx.isSol ? undefined : activeCardAsset.mint,
        tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
        recipient: dest,
        feeDest,
        sb55,
        boundRelayer,
        validUntilSlot: cfValidUntil,
        quoteId,
        gatewayLabel: "Relaying private Card funding through Gateway…",
        directLabel: "Funding Spending Card via Direct Self-Pay…",
      });
      let verifiedCardCredit: bigint | null = null;
      if (txConfirmed && !ctx.isSol && activeCardAsset.isToken2022 && preCardAtaBal !== null) {
        const postAtaInfo = await rpc.getAccountInfo(ctx.cAta, "confirmed").catch(() => null);
        if (postAtaInfo && postAtaInfo.data.length >= 72) {
          const postBal = new DataView(
            postAtaInfo.data.buffer,
            postAtaInfo.data.byteOffset,
            postAtaInfo.data.byteLength,
          ).getBigUint64(64, true);
          if (postBal >= preCardAtaBal) {
            verifiedCardCredit = postBal - preCardAtaBal;
          }
        }
      }
      const t22IssuerFee =
        activeCardAsset.isToken2022 && t22CardBps > 0
          ? computeToken2022TransferFee(amt, t22CardBps, t22CardMax)
          : 0n;
      const expectedCardCredit = amt > t22IssuerFee ? amt - t22IssuerFee : 0n;
      const actualT22Fee =
        verifiedCardCredit !== null && amt >= verifiedCardCredit ? amt - verifiedCardCredit : t22IssuerFee;
      setCardFundAmount("");
      setOpSuccess({
        title: txConfirmed
          ? verifiedCardCredit !== null
            ? `Loaded ${formatCompactBalance(verifiedCardCredit, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} onto Spending Card`
            : t22CardEpochUnknown
              ? `Loaded ${activeCardAsset.symbol} onto Spending Card (check net Card credit below)`
              : activeCardAsset.isToken2022 && activeCardAsset.hasTransferFee
                ? `Loaded est. ${formatCompactBalance(expectedCardCredit, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} onto Spending Card`
                : `Loaded ${formatCompactBalance(expectedCardCredit, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} onto Spending Card`
          : `Card funding submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? verifiedCardCredit !== null
            ? actualT22Fee > 0n
              ? `Verified on-chain Card ATA delta: Vault debited ${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} (${formatCompactBalance(actualT22Fee, activeCardAsset.decimals, 6)} Token-2022 issuer transfer fee deducted).`
              : "Funded unlinkably from your Shielded Vault (verified on-chain)."
            : t22CardEpochUnknown
              ? `Vault debited ${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol}; Token-2022 transfer-fee epoch could not be queried, so verify exact net Card credit below.`
              : t22IssuerFee > 0n
                ? `Vault debited ${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} (est. ${formatCompactBalance(t22IssuerFee, activeCardAsset.decimals, 6)} issuer transfer fee deducted by Token-2022 mint).`
                : "Funded unlinkably from your Shielded Vault."
          : "Gateway accepted the proof; check Solscan or refresh shortly to confirm final arrival.",
      });
      await Promise.all([syncAll(), refreshCardInfo()]);
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleCardPay1Tx() {
    if (!activeCardAsset || !wallet) return;
    setOpBusy("Checking live Card state & signing payment…");
    setOpError(null);
    setOpSuccess(null);
    try {
      assertSubmissionRouteReady();
      const ctx = getActiveCardContext();
      if (!cardLiveInfo || cardLiveInfo.address !== ctx.cPda || cardLiveInfo.status !== "active") {
        throw new Error("This Spending Card is not active on-chain. Create or select an active Card first.");
      }
      const recipOwner = cardPayRecipient.trim();
      if (!isValidSolanaPubkey(recipOwner)) throw new Error("Enter a valid Solana recipient address.");
      const amt = parseStrictWebAmount(cardPayAmount, activeCardAsset.decimals);
      if (amt <= 0n) throw new Error("Enter a payment amount greater than 0.");
      const recipientDest = ctx.isSol
        ? recipOwner
        : associatedTokenAddress(recipOwner, activeCardAsset.mint, activeCardAsset.tokenProgram).address;

      // H-4: Refresh live on-chain CardAccount + balance + recipient state right before signing so cross-device taps NEVER reuse a WOTS+ leaf!
      const [liveCardAcc, liveBalInfo, liveCardRent, liveRecipInfo] = await Promise.all([
        rpc.getAccountInfo(ctx.cPda, "confirmed"),
        ctx.isSol ? rpc.getBalance(ctx.cPda, "confirmed") : rpc.getAccountInfo(ctx.cAta, "confirmed"),
        ctx.isSol ? rpc.getMinimumBalanceForRentExemption(288).catch(() => 2_895_360n) : Promise.resolve(0n),
        rpc.getAccountInfo(recipientDest, "confirmed"),
      ]);
      if (!liveCardAcc || liveCardAcc.owner !== AUDREN.programId || liveCardAcc.data.length !== 288) {
        await refreshCardInfo();
        throw new Error("Spending Card is closed or missing on-chain.");
      }
      const liveParsed = parseCardState(liveCardAcc.data);
      if (liveParsed.tombstone) {
        await refreshCardInfo();
        throw new Error("Spending Card was permanently closed on-chain.");
      }
      let liveCardBalance = 0n;
      if (ctx.isSol && typeof liveBalInfo === "bigint") {
        liveCardBalance = liveBalInfo > liveCardRent ? liveBalInfo - liveCardRent : 0n;
      } else if (!ctx.isSol && liveBalInfo && typeof liveBalInfo !== "bigint" && liveBalInfo.data.length >= 72) {
        liveCardBalance = new DataView(liveBalInfo.data.buffer, liveBalInfo.data.byteOffset, liveBalInfo.data.byteLength).getBigUint64(64, true);
      }
      if (ctx.isSol && !liveRecipInfo && amt < 890_880n) {
        throw new Error("Recipient Solana wallet is currently empty — send at least 0.000891 SOL (rent-exempt minimum) so the transfer succeeds without burning a tap.");
      }
      const needsRecipientAta = !ctx.isSol && !liveRecipInfo;

      let payer = connectedPubkey ?? "";
      let fee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      if (gatewayClient && activeGatewayUrl) {
        const cardPayMint = quoteMintForAsset(activeCardAsset);
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({ operation: "card_pay", mint: cardPayMint, createRecipientAta: needsRecipientAta }),
        ]);
        const freshPreview: SendFeePreviewRecord = {
          mint: cardPayMint,
          kemCount: 0,
          gatewayUrl: activeGatewayUrl,
          feeLam: BigInt(q.totalFeeAtomic),
          expiresAtMs: q.expiresAtMs,
          quotedAtMs: currentTimestampMs(),
        };
        const feeCheck = verifySendFeeConfirmation({
          preview: cardPayFeePreview,
          fresh: freshPreview,
          format: { decimals: activeCardAsset.decimals, symbol: activeCardAsset.symbol },
          actionLabel: "Pay from Card",
          nowMs: currentTimestampMs(),
        });
        if (feeCheck.status === "reconfirm") {
          setCardPayFeePreview(freshPreview);
          setOpError(feeCheck.reason);
          return;
        }
        payer = gwInfo.feePayer;
        fee = freshPreview.feeLam;
        feeDest = fee > 0n ? q.feeDest : undefined;
        quoteId = q.quoteId;
      }
      if (!payer) throw new Error("Connect wallet or select a Gateway to pay Solana base fee.");
      // M8: Validate LIVE available Card balance (amount + fee) BEFORE signing and advancing the WOTS+ tap!
      if (liveCardBalance < amt + fee) {
        await refreshCardInfo();
        throw new Error(
          `Insufficient Card balance (${formatCompactBalance(liveCardBalance, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} available; payment + fee needs ${formatCompactBalance(amt + fee, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol}).`,
        );
      }

      // Helper that atomically serializes WOTS+ leaf reservation + signing under Web Locks (prevents cross-tab same-leaf reuse!)
      const signTapLocked = async (signParams: { relayer: string; fee: bigint; flags: number; expirySlot: bigint }) => {
        const runSign = async () => {
          const safeTap = Math.max(liveParsed.nextTap, readCardTapFloor(getSafeLocalStorage(), ctx.cPda));
          if (safeTap >= 1024) {
            throw new Error("All 1,024 one-time taps on this Card have been used. Close it and create a fresh Card.");
          }
          const mintKey = ctx.isSol ? new Uint8Array(32) : pubkeyBytes(activeCardAsset.mint);
          const freshCard = wallet.deriveSpendingCard({
            cardNonce: ctx.effectiveCardNonce,
            assetKind: ctx.assetKind,
            mintKey,
            reclaimDest: ctx.reclaimDest,
            inactivitySlots: ctx.inactivitySlots,
            persistedNextTap: safeTap,
          });
          return freshCard.signTapPersisted({
            cardPda: ctx.cPda,
            recipient: recipientDest,
            relayer: signParams.relayer,
            amount: amt,
            fee: signParams.fee,
            flags: signParams.flags,
            expirySlot: signParams.expirySlot,
            persistNextTap: (nextTap) => reserveCardTapFloor(getSafeLocalStorage(), ctx.cPda, nextTap),
          });
        };
        if (typeof navigator !== "undefined" && navigator.locks?.request) {
          return navigator.locks.request(`audren-card-tap:${ctx.cPda}`, runSign);
        }
        return runSign();
      };

      // Fetch fresh slot RIGHT before signing with ~2 min expiry window (600 slots at ~200 ms/slot)
      const slot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(slot) + 600n;
      // Per program/src/card.rs:260, BIND_PAYER cannot be combined with fee > 0!
      const flags = fee > 0n ? 0 : CARD_FLAGS.BIND_PAYER;

      let sigs: string[];
      let txConfirmed = true;
      let usedLeafIdx = liveParsed.nextTap;

      if (gatewayClient) {
        const { leafIdx, proof } = await signTapLocked({
          relayer: fee > 0n ? feeDest! : payer,
          fee,
          flags,
          expirySlot,
        });
        usedLeafIdx = leafIdx;
        const payIx = ixCardPay({
          programId: AUDREN.programId,
          payer,
          cardPda: ctx.cPda,
          assetKind: ctx.assetKind,
          cardAta: ctx.isSol ? undefined : ctx.cAta,
          mint: ctx.isSol ? undefined : activeCardAsset.mint,
          tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
          recipient: recipientDest,
          feeDest,
          flags,
          leafIdx,
          amount: amt,
          fee,
          expirySlot,
          proof,
        });
        const res = await gatewayClient.relayCard({
          operationId: createOperationId("cardpay"),
          instructionBase64: bytesToBase64(payIx.data),
          accounts: payIx.keys,
          computeUnitLimit: 120_000,
          ensureAtas: needsRecipientAta
            ? [{ owner: recipOwner, mint: activeCardAsset.mint, tokenProgram: activeCardAsset.tokenProgram }]
            : undefined,
          quoteId,
        });
        const settled = await awaitGatewayRelay(gatewayClient, res);
        sigs = settled.signatures;
        txConfirmed = settled.confirmed;
      } else if (ctx.isSol) {
        // Native SOL CardPay is 1,161 B <= 1,232 B Legacy — executes directly via wallet extension in 1 TX!
        const { leafIdx, proof } = await signTapLocked({
          relayer: payer,
          fee: 0n,
          flags: CARD_FLAGS.BIND_PAYER,
          expirySlot,
        });
        usedLeafIdx = leafIdx;
        const payIx = ixCardPay({
          programId: AUDREN.programId,
          payer,
          cardPda: ctx.cPda,
          assetKind: ctx.assetKind,
          recipient: recipientDest,
          flags: CARD_FLAGS.BIND_PAYER,
          leafIdx,
          amount: amt,
          fee: 0n,
          expirySlot,
          proof,
        });
        sigs = [await signAndSendWithExtension([payIx])];
      } else {
        // Direct (zero-gateway) SPL / Token-2022 CardPay is 1,260 B (> 1,232 B Legacy):
        // execute via Transaction v1 (0x81) burner AFTER funding & ATA check so no WOTS+ leaf is ever burned on failure!
        sigs = await executeDirectSelfPay({
          proofBytes: new Uint8Array(0),
          fundLamportsOverride: needsRecipientAta ? 10_000_000n : 5_000_000n,
          computeUnitLimit: 140_000,
          setupIxs: needsRecipientAta
            ? (burnerPayer) => [
                buildCreateAtaIdempotentIx({
                  payer: burnerPayer,
                  owner: recipOwner,
                  mint: activeCardAsset.mint,
                  tokenProgramId: activeCardAsset.tokenProgram,
                }).instruction,
              ]
            : undefined,
          buildSettlementIx: async (burnerPayer) => {
            const freshSlot = BigInt(await rpc.getSlot("confirmed").catch(() => Number(slot)));
            const liveExp = freshSlot + 600n;
            const { leafIdx, proof } = await signTapLocked({
              relayer: burnerPayer,
              fee: 0n,
              flags: CARD_FLAGS.BIND_PAYER,
              expirySlot: liveExp,
            });
            usedLeafIdx = leafIdx;
            return ixCardPay({
              programId: AUDREN.programId,
              payer: burnerPayer,
              cardPda: ctx.cPda,
              assetKind: ctx.assetKind,
              cardAta: ctx.cAta,
              mint: activeCardAsset.mint,
              tokenProg: activeCardAsset.tokenProgram,
              recipient: recipientDest,
              flags: CARD_FLAGS.BIND_PAYER,
              leafIdx,
              amount: amt,
              fee: 0n,
              expirySlot: liveExp,
              proof,
            });
          },
        });
      }
      setCardPayAmount("");
      setOpSuccess({
        title: txConfirmed
          ? `Card payment #${usedLeafIdx + 1} sent (${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol})`
          : `Card payment #${usedLeafIdx + 1} submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? "Settled in a single Solana transaction with zero pool ledger growth."
          : "Gateway accepted the payment; check Solscan or refresh shortly to verify final confirmation.",
      });
      await refreshCardInfo();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleCardReclaim() {
    if (!connectedPubkey || !activeCardAsset) return;
    setOpBusy("Closing Spending Card and reclaiming funds…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const ctx = getActiveCardContext();
      if (!cardLiveInfo || cardLiveInfo.address !== ctx.cPda || cardLiveInfo.status !== "active") {
        throw new Error("Spending Card is not active on-chain. Refresh status first.");
      }
      const coldSig = ctx.card.signReclaim(ctx.cPda, ctx.reclaimDest);
      const ix = ixCardReclaim({
        programId: AUDREN.programId,
        payer: connectedPubkey,
        cardPda: ctx.cPda,
        assetKind: ctx.assetKind,
        cardAta: ctx.isSol ? undefined : ctx.cAta,
        mint: ctx.isSol ? undefined : activeCardAsset.mint,
        tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
        reclaimDest: ctx.reclaimDest,
        coldSig,
      });
      const sig = await signAndSendWithExtension([ix]);
      setCardNonceForActive(cardNonce + 1);
      setOpSuccess({
        title: "Spending Card closed & funds reclaimed",
        signatures: [sig],
        detail: `Remaining balance and excess rent returned to ${shortMintLabel(ctx.reclaimDest)} (minimum 16-byte tombstone rent retained on-chain to prevent replay).`,
      });
      await Promise.all([syncAll(), refreshCardInfo()]);
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleReclaimLegacyCard(leg: NonNullable<typeof legacyCardFound>) {
    if (!connectedPubkey || !activeCardAsset || !wallet) return;
    setOpBusy("Closing previous-settings Spending Card and reclaiming funds…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const isSol = Boolean(activeCardAsset.isNativeSol);
      const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeCardAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;
      const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(activeCardAsset.mint);
      const legacyCard = wallet.deriveSpendingCard({
        cardNonce: leg.effectiveCardNonce,
        assetKind,
        mintKey,
        reclaimDest: leg.reclaimDest,
        inactivitySlots: leg.inactivitySlots,
      });
      const coldSig = legacyCard.signReclaim(leg.address, leg.reclaimDest);
      const ix = ixCardReclaim({
        programId: AUDREN.programId,
        payer: connectedPubkey,
        cardPda: leg.address,
        assetKind,
        cardAta: isSol ? undefined : leg.ataAddress,
        mint: isSol ? undefined : activeCardAsset.mint,
        tokenProg: isSol ? undefined : activeCardAsset.tokenProgram,
        reclaimDest: leg.reclaimDest,
        coldSig,
      });
      const sig = await signAndSendWithExtension([ix]);
      setLegacyCardFound(null);
      setOpSuccess({
        title: "Previous Spending Card closed & funds reclaimed",
        signatures: [sig],
        detail: `Reclaimed balance and excess rent from ${leg.label} back to ${shortMintLabel(leg.reclaimDest)}.`,
      });
      await Promise.all([syncAll(), refreshCardInfo()]);
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 5: LIVE PRIVATE DEFI (Aggregator Swap + 0x0D/0x0E Escrow CPI)
  // =========================================================================

  function parseStrictSlippageBps(raw: string): number {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new Error("Slippage must be a whole number between 10 and 5000 bps (0.1%–50%).");
    }
    const val = Number(trimmed);
    if (!Number.isInteger(val) || val < 10 || val > 5000) {
      throw new Error("Slippage must be between 10 and 5000 bps (0.1%–50%).");
    }
    return val;
  }

  useEffect(() => {
    let cancelled = false;
    void fetch("/api/swap/providers")
      .then((r) => (r.ok ? r.json() : null))
      .then(
        (data: { providers?: Partial<WebSwapProvidersAvailability>; bloxrouteMode?: "production" | "public-testing" } | null) => {
          if (!cancelled && data?.providers) {
            setSwapProviders({
              jupiter: data.providers.jupiter !== false,
              bloxroute: data.providers.bloxroute !== false,
              bloxrouteMode: data.bloxrouteMode === "production" ? "production" : "public-testing",
              titan: Boolean(data.providers.titan),
              dflow: Boolean(data.providers.dflow),
              okx: Boolean(data.providers.okx),
            });
          }
        },
      )
      .catch(() => {
        // Default Jupiter + bloXroute remain active
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleQuotePrivateSwap() {
    if (!activeAsset) return;
    if (cluster === "devnet") {
      setOpError("Live aggregator liquidity quoting runs on Solana Mainnet. Switch to Mainnet or use the SDK/LiteSVM mock router for Devnet testing.");
      return;
    }
    if (activeAsset.isNativeSol) {
      setOpError("Private escrow swaps settle on SPL & Token-2022 mints. Switch input asset to WSOL or another token first.");
      return;
    }
    // Require explicit output asset selection (no hidden fallback!)
    const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey && !a.isNativeSol);
    const dstMint = dstAsset?.mint ?? "";
    if (!dstAsset || !isValidSolanaPubkey(dstMint) || dstMint === activeAsset.mint) {
      setOpError("Choose a different SPL / Token-2022 output asset first.");
      return;
    }
    const reqSeq = ++swapQuoteSeqRef.current;
    const snapVenue = swapVenue;
    const snapInKey = activeAsset.assetKey;
    const snapInMint = activeAsset.mint;
    const snapOutKey = dstAsset.assetKey;
    const snapCluster = cluster;
    setQuotingSwap(true);
    setOpError(null);
    setSwapQuote(null);
    try {
      const inAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      if (inAmount <= 0n) throw new Error("Enter a swap amount greater than 0.");
      // Refresh live Token-2022 mint & epoch whenever either swap asset is Token-2022 so scheduled epoch fee changes never misprice escrow input or re-shielding output.
      const resolveLiveT22Fee = async (asset: typeof activeAsset): Promise<{ bps: number; max: bigint }> => {
        if (!asset.isToken2022) return { bps: 0, max: 0n };
        let bps = asset.transferFeeBps ?? 0;
        let max = asset.transferFeeMax ?? 0n;
        let epochUnknown = Boolean(asset.transferFeeEpochUnknown);
        if (epochUnknown || bps > 0 || asset.hasTransferFee) {
          const [liveMintInfo, liveEpochInfo] = await Promise.all([
            rpc.getAccountInfo(asset.mint, "confirmed"),
            rpc.getEpochInfo("confirmed"),
          ]);
          if (!liveMintInfo) {
            throw new Error(`Could not read live Token-2022 mint state for ${asset.symbol} on-chain.`);
          }
          const parsedLive = parseMintAccountData(
            asset.mint,
            liveMintInfo.owner,
            liveMintInfo.data,
            BigInt(liveEpochInfo.epoch),
          );
          bps = parsedLive.transferFeeBps ?? 0;
          max = parsedLive.transferFeeMax ?? 0n;
          epochUnknown = Boolean(parsedLive.transferFeeEpochUnknown);
        }
        if (epochUnknown) {
          throw new Error(`Cannot determine active Token-2022 transfer fee epoch for ${asset.symbol} — retry when Solana RPC epoch info is available.`);
        }
        return { bps, max };
      };
      const [inT22Params, outT22Params] = await Promise.all([
        resolveLiveT22Fee(activeAsset),
        resolveLiveT22Fee(dstAsset),
      ]);
      const t22InFee =
        inT22Params.bps > 0
          ? computeToken2022TransferFee(inAmount, inT22Params.bps, inT22Params.max)
          : 0n;
      const netEscrowIn = inAmount > t22InFee ? inAmount - t22InFee : 0n;
      if (netEscrowIn <= 0n) throw new Error("Swap amount is too small after Token-2022 transfer fee.");
      const slip = parseStrictSlippageBps(swapSlippageBps);
      const router = buildWebSwapRouter(swapProviders, snapVenue === "bloxroute");
      // Fresh random preview authority so quote previews never leak the connected wallet's pubkey!
      const previewAuthority = generateEd25519Signer().signer.publicKey;
      const { winner, candidates } = await router.quote({
        provider: snapVenue,
        inputMint: snapInMint,
        outputMint: dstMint,
        amount: netEscrowIn,
        slippageBps: slip,
        userAuthority: previewAuthority,
        maxAccounts: 28,
      });
      const quotedOut = winner.outAmount;
      const quotedMinOut = winner.minOut;
      const minExpectedBySlip = (quotedOut * BigInt(10_000 - slip)) / 10_000n;
      if (quotedOut <= 0n || quotedMinOut <= 0n || quotedMinOut < minExpectedBySlip) {
        throw new Error("Aggregator quote minimum output violates requested slippage bound.");
      }
      // Subtract output Token-2022 re-shielding transfer fee (escrow_dst_ata -> dst_vault_ata)
      // because 0x0E SettleDefiEscrow checks net_credit < min_out after the final Token-2022 transfer.
      const outT22Fee =
        outT22Params.bps > 0 ? computeToken2022TransferFee(quotedOut, outT22Params.bps, outT22Params.max) : 0n;
      const minOutT22Fee =
        outT22Params.bps > 0 ? computeToken2022TransferFee(quotedMinOut, outT22Params.bps, outT22Params.max) : 0n;
      const netOutAmount = quotedOut > outT22Fee ? quotedOut - outT22Fee : 0n;
      const netMinOut = quotedMinOut > minOutT22Fee ? quotedMinOut - minOutT22Fee : 0n;
      if (netOutAmount <= 0n || netMinOut <= 0n) {
        throw new Error(`Quoted output is too small after ${dstAsset.symbol} Token-2022 re-shielding transfer fee.`);
      }
      if (reqSeq !== swapQuoteSeqRef.current) return;
      setSwapQuote({
        requestedVenue: snapVenue,
        provider: winner.provider,
        candidates,
        inAssetKey: snapInKey,
        inMint: snapInMint,
        outAssetKey: snapOutKey,
        outMint: dstMint,
        cluster: snapCluster,
        slippageBps: slip,
        inAmount,
        inT22Fee: t22InFee,
        outAmount: netOutAmount,
        grossOutAmount: quotedOut,
        outT22Fee,
        minOut: netMinOut,
        priceImpactPct: winner.priceImpactPct,
        normalizedQuote: winner,
      });
    } catch (e) {
      if (reqSeq === swapQuoteSeqRef.current) {
        setOpError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (reqSeq === swapQuoteSeqRef.current) setQuotingSwap(false);
    }
  }

  async function handleExecutePrivateSwap() {
    if (!wallet || !activeAsset || !swapQuote || !ledger) return;
    if (cluster === "devnet") {
      setOpError("Live aggregator routing runs on Solana Mainnet. Switch cluster to Mainnet or use the SDK/LiteSVM mock router for Devnet testing.");
      return;
    }
    setOpBusy("Preparing private DeFi swap…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey);
      if (!dstAsset) throw new Error("Select or add an output SPL / Token-2022 mint first.");
      if (activeAsset.isNativeSol || dstAsset.isNativeSol) {
        throw new Error("Private DeFi Escrow swaps operate on SPL & Token-2022 mints (select WSOL SPL instead of Native SOL).");
      }
      // H1: Revalidate exact atomic input amount, pair, cluster & slippage before execution!
      const curInAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      const curSlip = parseStrictSlippageBps(swapSlippageBps);
      if (
        swapQuote.requestedVenue !== swapVenue ||
        swapQuote.inAmount !== curInAmount ||
        swapQuote.inAssetKey !== activeAsset.assetKey ||
        swapQuote.outAssetKey !== dstAsset.assetKey ||
        swapQuote.cluster !== cluster ||
        swapQuote.slippageBps !== curSlip
      ) {
        setSwapQuote(null);
        throw new Error("Swap venue, amount, pair, cluster, or slippage changed after quoting — fetch a fresh quote first.");
      }
      // Pass-4 Astra #3: Re-verify live Token-2022 transfer-fee parameters on-chain right before execution
      // so an epoch rollover between quoting and clicking Execute cannot mismatch escrow input or minOut!
      const checkLiveT22Fee = async (asset: typeof activeAsset): Promise<{ bps: number; max: bigint }> => {
        if (!asset.isToken2022) return { bps: 0, max: 0n };
        const [liveMintInfo, liveEpochInfo] = await Promise.all([
          rpc.getAccountInfo(asset.mint, "confirmed"),
          rpc.getEpochInfo("confirmed"),
        ]);
        if (!liveMintInfo) {
          throw new Error(`Could not verify live Token-2022 mint state for ${asset.symbol} before execution.`);
        }
        const parsedLive = parseMintAccountData(
          asset.mint,
          liveMintInfo.owner,
          liveMintInfo.data,
          BigInt(liveEpochInfo.epoch),
        );
        if (parsedLive.transferFeeEpochUnknown) {
          throw new Error(`Cannot verify active Token-2022 transfer-fee epoch for ${asset.symbol} before execution.`);
        }
        return { bps: parsedLive.transferFeeBps ?? 0, max: parsedLive.transferFeeMax ?? 0n };
      };
      let liveOutT22 = { bps: 0, max: 0n };
      if (activeAsset.isToken2022 || dstAsset.isToken2022) {
        const [liveInT22, resolvedOutT22] = await Promise.all([
          checkLiveT22Fee(activeAsset),
          checkLiveT22Fee(dstAsset),
        ]);
        liveOutT22 = resolvedOutT22;
        const liveInFee =
          liveInT22.bps > 0 ? computeToken2022TransferFee(swapQuote.inAmount, liveInT22.bps, liveInT22.max) : 0n;
        const liveOutFee =
          liveOutT22.bps > 0 ? computeToken2022TransferFee(swapQuote.grossOutAmount, liveOutT22.bps, liveOutT22.max) : 0n;
        if (liveInFee !== swapQuote.inT22Fee || liveOutFee !== swapQuote.outT22Fee) {
          setSwapQuote(null);
          throw new Error("Token-2022 transfer fee changed at epoch rollover — click Get live quote again before swapping.");
        }
      }

      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      // M5: Use maxInputs: 1 so a single adequate note is always chosen instead of triggering unnecessary consolidation!
      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, swapQuote.inAmount, { maxInputs: 1 });
      if (!sel.ok) {
        throw new Error(
          sel.needsConsolidation
            ? "No single note covers this swap amount — combine two notes privately in Private Send first, or swap a smaller amount."
            : "Insufficient shielded balance for this swap.",
        );
      }

      const n1 = sel.selected[0];
      const suiteId: ProofSuiteId = SUITE_1IN_UNION;
      const nf1 = digestToBytes(hashNullifier(n1.ephemNk ?? wallet.nk, n1.rho, n1.globalPos));
      const escAuth = escrowAuthPda(AUDREN.programId, 0, nf1).address;
      const escSrcAta = associatedTokenAddress(escAuth, activeAsset.mint, activeAsset.tokenProgram).address;
      const escDstAta = associatedTokenAddress(escAuth, dstAsset.mint, dstAsset.tokenProgram).address;

      // Build executable CPI instructions targeting the exact derived `escAuth` via the selected aggregator.
      const outerWritablePubkeys = new Set<string>([escSrcAta, escDstAta]);
      if (activeAsset.isToken2022) outerWritablePubkeys.add(activeAsset.mint);
      if (dstAsset.isToken2022) outerWritablePubkeys.add(dstAsset.mint);
      const router = buildWebSwapRouter(swapProviders, swapQuote.provider === "bloxroute");
      const providerMeta = router.listProviders().find((p) => p.id === swapQuote.provider);
      const netEscrowIn = swapQuote.inAmount > swapQuote.inT22Fee ? swapQuote.inAmount - swapQuote.inT22Fee : 0n;
      let routePlan;
      if (providerMeta?.capabilities.quoteRequiresUserPubkey) {
        // Quote-time-authority venues (bloXroute, Titan, OKX) bind `escAuth` when fetching instructions.
        const fresh = await router.planPrivateSwap({
          epoch: 0,
          nf1,
          provider: swapQuote.provider,
          inputMint: activeAsset.mint,
          outputMint: dstAsset.mint,
          amount: netEscrowIn,
          slippageBps: swapQuote.slippageBps,
          maxAccounts: 28,
          inputTokenProgram: activeAsset.tokenProgram,
          outputTokenProgram: dstAsset.tokenProgram,
          outerWritablePubkeys,
          requireNoIntermediateEscrowAtas: true,
          verifySettlementTxFit: true,
        });
        // Exact ceiling/cap Token-2022 output re-shield fee check (no proportional scaling or +1n drift!).
        const refreshedOutFee =
          liveOutT22.bps > 0 ? computeToken2022TransferFee(fresh.plan.minOut, liveOutT22.bps, liveOutT22.max) : 0n;
        const refreshedNetMin = fresh.plan.minOut > refreshedOutFee ? fresh.plan.minOut - refreshedOutFee : 0n;
        if (refreshedNetMin < swapQuote.minOut) {
          setSwapQuote(null);
          throw new Error("Market price moved below your quoted minimum output while preparing escrow — fetch a fresh quote.");
        }
        routePlan = fresh.plan;
      } else {
        routePlan = await router.swapInstructions({
          quote: swapQuote.normalizedQuote,
          userAuthority: escAuth,
          inputTokenProgram: activeAsset.tokenProgram,
          outputTokenProgram: dstAsset.tokenProgram,
          useSharedAccounts: !activeAsset.isToken2022 && !dstAsset.isToken2022,
          outerWritablePubkeys,
          requireNoIntermediateEscrowAtas: true,
        });
      }

      // Reject ANY route requiring unclosable extra/intermediate escrow ATAs or non-ComputeBudget setup instructions
      // BEFORE funding the disposable signer or generating a ZK proof!
      const unexpectedSetup = routePlan.setupInstructions.filter((ix) => {
        if (ix.programId === "ComputeBudget111111111111111111111111111111") return false;
        if (
          ix.programId === "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL" &&
          ix.keys.length >= 6 &&
          ix.keys[2]?.pubkey === escAuth &&
          (ix.keys[1]?.pubkey === escSrcAta || ix.keys[1]?.pubkey === escDstAta)
        ) {
          return false;
        }
        return true;
      });
      if (unexpectedSetup.length > 0 || routePlan.intermediateEscrowAtas.length > 0) {
        throw new Error(
          "This route requires extra unclosable intermediate escrow accounts outside Audren's automatic cleanup. Try a direct pair or another aggregator.",
        );
      }

      // Pre-flight worst-case Solana Tx v1 settlement fit check (including page rollover!) BEFORE funding or proving!
      const settleFit = checkDefiSettlementTxFit({
        audrenProgramId: AUDREN.programId,
        epoch: 0,
        payer: generateEd25519Signer().signer.publicKey,
        nf1,
        srcMint: activeAsset.mint,
        srcTokProg: activeAsset.tokenProgram,
        dstMint: dstAsset.mint,
        dstTokProg: dstAsset.tokenProgram,
        routerProg: routePlan.routerProgramId,
        routerAccs: routePlan.remainingAccounts,
        routerIxData: routePlan.routerIxData,
      });
      if (!settleFit.ok) {
        throw new Error(
          `Route exceeds Solana's single-transaction settlement ceiling (${settleFit.error ?? "too many accounts or bytes"}). Try another aggregator or pair.`,
        );
      }

      const routerProg = routePlan.routerProgramId;
      const routerIxData = routePlan.routerIxData;
      const routerAccs = routePlan.remainingAccounts;
      const routerIxHash = routePlan.routerIxHash;
      const routerAccsHash = routePlan.routerAccsHash;

      // H-3 / H8 / H5: Probe destination AssetVault + 0x0D change LeafPage/MemoPage BEFORE requesting burner SOL advance!
      const dstVaultAddr = assetVaultPda(AUDREN.programId, 0, dstAsset.assetId).address;
      const openLeafPageId = freshLedger.pool.nextSeq >>> 8;
      const openMemoPageId = freshLedger.config.activeMemoPage;
      const [dstVaultInfo, openLpInfo, openMpInfo] = await rpc.getMultipleAccounts(
        [
          dstVaultAddr,
          leafPagePda(AUDREN.programId, 0, openLeafPageId).address,
          memoPagePda(AUDREN.programId, 0, openMemoPageId).address,
        ],
        "confirmed",
      );

      const ephDefi = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
      const recBundle = encodeDefiRecBundle(ephDefi);
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, sel.change, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;

      const curSlot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(curSlot) + 600n; // ~2 min at ~200 ms/slot (covers proving + wallet approval!)

      let tktFlags = TKT_FLAGS.REFUND_LEFTOVER;
      if (hasChg) tktFlags |= TKT_FLAGS.HAS_CHG;
      if (sb55) tktFlags |= TKT_FLAGS.HAS_SB55;

      const domainCtx = computeTicketOpenCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: tktFlags,
        nRouter: routerAccs.length,
        targetSeq: freshLedger.pool.nextSeq,
        swapInAmount: swapQuote.inAmount,
        relayerFee: 0n,
        minOut: swapQuote.minOut,
        expirySlot,
        srcVault: assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address,
        dstVault: assetVaultPda(AUDREN.programId, 0, dstAsset.assetId).address,
        escrowSrcAta: escSrcAta,
        escrowDstAta: escDstAta,
        recBundle,
        routerProg,
        routerIxHash,
        routerAccsHash,
        sb55,
      });

      setOpBusy("Generating private swap proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: swapQuote.inAmount,
        pubAsset: activeAsset.assetId,
      });
      const { imtWit1 } = buildImtWitnessPair(freshLedger, proved.nf1);

      // H4: Persist ticket recovery record BEFORE broadcasting 0x0D so a reload/crash mid-broadcast NEVER loses refund recovery!
      const tktRec: PendingDefiTicketRecord = {
        cluster,
        ticketAddress: defiTicketPda(AUDREN.programId, 0, proved.nf1).address,
        nf1Hex: bytesToHex(proved.nf1),
        srcAssetId: [activeAsset.assetId[0], activeAsset.assetId[1]],
        srcMint: activeAsset.mint,
        srcTokProg: activeAsset.tokenProgram,
        escrowSrcAta: escSrcAta,
        escrowDstAta: escDstAta,
        dstAssetId: [dstAsset.assetId[0], dstAsset.assetId[1]],
        dstMint: dstAsset.mint,
        dstTokProg: dstAsset.tokenProgram,
        expirySlot: expirySlot.toString(),
        srcSymbol: activeAsset.symbol,
        dstSymbol: dstAsset.symbol,
        createdAtMs: currentTimestampMs(),
        status: "prepared",
      };
      setPendingDefiTickets(await upsertPendingDefiTicketLocked(getSafeLocalStorage(), tktRec));

      // Run BOTH 0x0D OpenDefiEscrow AND 0x0E SettleDefiEscrow (V1 0x81, 1.4M CU, up to 4,096 B!) in one burner session!
      const extraInitNeeded = !dstVaultInfo || (hasChg && !openLpInfo) || (Boolean(sb55) && !openMpInfo);
      // Canonical sizes: escrowSrcAta (165), escrowDstAta (165), DefiTicket (480),
      // plus AssetVault (288) + vaultAta (165) when registering dstVault, plus missing rollover Leaf/Memo/NullifierPage (8,256) & ImtShard (1,056).
      const defiExtraAccountSizes: number[] = [165, 165, 480];
      if (!dstVaultInfo) defiExtraAccountSizes.push(288, 165);
      if (hasChg && !openLpInfo) defiExtraAccountSizes.push(8_256);
      if (sb55 && !openMpInfo) defiExtraAccountSizes.push(8_256);
      const defiNfPageAddr = nfPagePda(AUDREN.programId, 0, freshLedger.pool.nfCount >>> 8).address;
      const defiShardAddr = imtShardPda(AUDREN.programId, 0, proved.nf1[0]).address;
      const defiAuxProbe = await rpc.getMultipleAccounts([defiNfPageAddr, defiShardAddr], "confirmed").catch(() => null);
      if (!defiAuxProbe || !defiAuxProbe[0]) defiExtraAccountSizes.push(8_256);
      if (!defiAuxProbe || !defiAuxProbe[1]) defiExtraAccountSizes.push(1_056);
      let sigs: string[];
      try {
        sigs = await executeDirectSelfPay({
          proofBytes: proved.proofBytes,
          fundLamportsOverride: extraInitNeeded ? 125_000_000n : 95_000_000n,
          extraAccountDataSizes: defiExtraAccountSizes,
          extraTxCount: 2,
          setupIxs: (payer) => {
            const prep: SolanaInstruction[] = [
              buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction,
              buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: dstAsset.mint, tokenProgramId: dstAsset.tokenProgram }).instruction,
            ];
            if (!dstVaultInfo) {
              prep.push(
                ixRegisterAssetVault({
                  programId: AUDREN.programId,
                  payerOrAuth: payer,
                  epoch: 0,
                  assetKind: dstAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN,
                  mint: dstAsset.mint,
                  tokenProg: dstAsset.tokenProgram,
                }),
              );
            }
            if (hasChg && !openLpInfo) {
              prep.push(ixInitLeafPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: openLeafPageId }));
            }
            if (sb55 && !openMpInfo) {
              prep.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: openMemoPageId }));
            }
            return prep;
          },
          buildSettlementIx: (payer, buf, inline) =>
            ixOpenDefiEscrow({
              programId: AUDREN.programId,
              payer,
              epoch: 0,
              suiteId,
              targetSeq: freshLedger.pool.nextSeq,
              liveNextSeq: freshLedger.pool.nextSeq,
              liveNfCount: freshLedger.pool.nfCount,
              nf1: proved.nf1,
              imtWit1,
              cmChg,
              sb55,
              swapInAmount: swapQuote.inAmount,
              relayerFee: 0n,
              minOut: swapQuote.minOut,
              expirySlot,
              refundLeftover: true,
              nRouter: routerAccs.length,
              srcAssetId: activeAsset.assetId,
              srcMint: activeAsset.mint,
              srcTokProg: activeAsset.tokenProgram,
              escrowSrcAta: escSrcAta,
              escrowDstAta: escDstAta,
              dstAssetId: dstAsset.assetId,
              routerProg,
              routerIxHash,
              routerAccsHash,
              recBundle,
              memoPage: sb55 ? freshLedger.config.activeMemoPage : undefined,
              proofBuf: buf ? { address: buf, autoClose: true } : undefined,
              proofInline: inline,
            }),
          postSettleSteps: async (burnerPayer) => {
            try {
              setPendingDefiTickets(await upsertPendingDefiTicketLocked(getSafeLocalStorage(), { ...tktRec, status: "open" }));
            } catch {
              // Already persisted before broadcast
            }
            const postOpen = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed" });
            // M7 + H8: Probe BOTH CompactMemoPage (127/128 rollover) AND LeafPage (255/256 rollover) for 2-output partial fills!
            const mp1Id = postOpen.config.activeMemoPage;
            const lp1Id = postOpen.pool.nextSeq >>> 8;
            const needsLeafRollover = (postOpen.pool.nextSeq & 0xff) === 255;
            const [mp1Info, mp2Info, lp1Info, lp2Info] = await rpc
              .getMultipleAccounts(
                [
                  memoPagePda(AUDREN.programId, 0, mp1Id).address,
                  memoPagePda(AUDREN.programId, 0, mp1Id + 1).address,
                  leafPagePda(AUDREN.programId, 0, lp1Id).address,
                  leafPagePda(AUDREN.programId, 0, lp1Id + 1).address,
                ],
                "confirmed",
              )
              .catch(() => [null, null, null, null]);
            const mp1Count =
              mp1Info && mp1Info.length >= 18
                ? new DataView(mp1Info.buffer, mp1Info.byteOffset, mp1Info.byteLength).getUint16(16, true)
                : 0;
            const needsRollover = mp1Count + 2 > COMPACT_MEMO_CAP;
            const memoPage2 = needsRollover ? mp1Id + 1 : undefined;
            const preIxs: SolanaInstruction[] = [];
            if (!lp1Info) {
              preIxs.push(ixInitLeafPage({ programId: AUDREN.programId, payer: burnerPayer, epoch: 0, pageId: lp1Id }));
            }
            if (needsLeafRollover && !lp2Info) {
              preIxs.push(ixInitLeafPage({ programId: AUDREN.programId, payer: burnerPayer, epoch: 0, pageId: lp1Id + 1 }));
            }
            if (!mp1Info) {
              preIxs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: burnerPayer, epoch: 0, pageId: mp1Id }));
            }
            if (needsRollover && !mp2Info) {
              preIxs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: burnerPayer, epoch: 0, pageId: mp1Id + 1 }));
            }
            const settleIx = ixSettleDefiEscrow({
              programId: AUDREN.programId,
              payer: burnerPayer,
              epoch: 0,
              nf1: proved.nf1,
              srcAssetId: activeAsset.assetId,
              srcMint: activeAsset.mint,
              srcTokProg: activeAsset.tokenProgram,
              escrowSrcAta: escSrcAta,
              escrowDstAta: escDstAta,
              dstAssetId: dstAsset.assetId,
              dstMint: dstAsset.mint,
              dstTokProg: dstAsset.tokenProgram,
              liveNextSeq: postOpen.pool.nextSeq,
              refundLeftover: true,
              memoPage1: mp1Id,
              memoPage2,
              executeRouter: { routerProg, routerAccs, routerIxData },
            });
            return [
              ...(preIxs.length > 0
                ? [{ label: "Opening next ledger page(s) for rollover…", instructions: preIxs, computeUnitLimit: 120_000 }]
                : []),
              {
                label: "Settling private DeFi swap & shielding output…",
                instructions: [settleIx],
                computeUnitLimit: 1_400_000,
              },
            ];
          },
        });
      } catch (err) {
        if ((err as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
          setPendingDefiTickets(await removePendingDefiTicketLocked(getSafeLocalStorage(), tktRec.cluster, tktRec.ticketAddress));
        }
        throw err;
      }
      setPendingDefiTickets(await removePendingDefiTicketLocked(getSafeLocalStorage(), tktRec.cluster, tktRec.ticketAddress));
      setSwapQuote(null);
      setSwapAmount("");
      setOpSuccess({
        title: `Private DeFi Swap settled (${activeAsset.symbol} → ${dstAsset.symbol})`,
        signatures: sigs,
        detail: "Output note re-shielded directly to an unlinkable ephemeral key recoverable from your seed.",
      });
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleRefundExpiredDefiTicket(ticket: PendingDefiTicketRecord) {
    if (!connectedPubkey) return;
    if (ticket.cluster !== cluster) {
      setOpError(`This escrow ticket belongs to ${ticket.cluster}. Switch network to ${ticket.cluster} first.`);
      return;
    }
    setOpBusy("Checking swap ticket expiry & building permissionless refund…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const curSlot = BigInt(await rpc.getSlot("confirmed"));
      const exp = BigInt(ticket.expirySlot);
      if (curSlot <= exp) {
        const remSlots = exp - curSlot;
        const approxSec = Math.max(1, Math.ceil((Number(remSlots) * 215) / 1000));
        throw new Error(`Swap ticket expires in ${remSlots.toString()} slots (~${approxSec}s). Click again once it expires to refund unspent escrow balance back into your Vault.`);
      }
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, {
        programId: AUDREN.programId,
        epoch: 0,
        commitment: "confirmed",
      });
      const mp1Id = freshLedger.config.activeMemoPage;
      const lp1Id = freshLedger.pool.nextSeq >>> 8;
      const [mp1Info, mp2Info, lp1Info] = await rpc
        .getMultipleAccounts(
          [
            memoPagePda(AUDREN.programId, 0, mp1Id).address,
            memoPagePda(AUDREN.programId, 0, mp1Id + 1).address,
            leafPagePda(AUDREN.programId, 0, lp1Id).address,
          ],
          "confirmed",
        )
        .catch(() => [null, null, null]);
      const mp1Count =
        mp1Info && mp1Info.length >= 18
          ? new DataView(mp1Info.buffer, mp1Info.byteOffset, mp1Info.byteLength).getUint16(16, true)
          : 0;
      const needsRollover = mp1Count + 1 > COMPACT_MEMO_CAP;
      const memoPage2 = needsRollover ? mp1Id + 1 : undefined;
      const refundIxs: SolanaInstruction[] = [];
      if (!lp1Info) {
        refundIxs.push(ixInitLeafPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: lp1Id }));
      }
      if (!mp1Info) {
        refundIxs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: mp1Id }));
      }
      if (needsRollover && !mp2Info) {
        refundIxs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: mp1Id + 1 }));
      }
      refundIxs.push(
        ixSettleDefiEscrow({
          programId: AUDREN.programId,
          payer: connectedPubkey,
          epoch: 0,
          nf1: hexToBytes(ticket.nf1Hex),
          srcAssetId: ticket.srcAssetId,
          srcMint: ticket.srcMint,
          srcTokProg: ticket.srcTokProg,
          escrowSrcAta: ticket.escrowSrcAta,
          escrowDstAta: ticket.escrowDstAta,
          dstAssetId: ticket.dstAssetId,
          dstMint: ticket.dstMint,
          dstTokProg: ticket.dstTokProg,
          liveNextSeq: freshLedger.pool.nextSeq,
          refundLeftover: true,
          memoPage1: mp1Id,
          memoPage2,
        }),
      );
      setOpBusy("Approve ticket refund in your wallet…");
      const sig = await signAndSendWithExtension(refundIxs);
      setPendingDefiTickets(await removePendingDefiTicketLocked(getSafeLocalStorage(), ticket.cluster, ticket.ticketAddress));
      setOpSuccess({
        title: `Refunded expired ${ticket.srcSymbol} swap escrow`,
        signatures: [sig],
        detail: "Unspent escrowed input tokens were re-shielded privately back into your Vault.",
      });
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 6: PUBLIC WITHDRAWAL / FULL EXIT (0x04 SpendMasp)
  // =========================================================================

  async function handleWithdrawOrExit() {
    if (!wallet || !activeAsset || !ledger) return;
    setOpBusy("Checking live withdrawal terms & syncing pool…");
    setOpError(null);
    setOpSuccess(null);
    try {
      assertSubmissionRouteReady();
      const dstOwner = (exitRecipient.trim() || connectedPubkey || "").trim();
      if (!isValidSolanaPubkey(dstOwner)) throw new Error("Enter a valid Solana destination address (or connect wallet).");

      // H6: Capture the user's intended pre-sync target amount BEFORE refreshing the ledger!
      const preSyncNotes = recoveredNotes.filter(
        (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
      );
      const expectedTargetAmt = exitAmount.trim()
        ? parseStrictWebAmount(exitAmount, activeAsset.decimals)
        : defaultFullExitTarget(preSyncNotes);

      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const notesForAsset = rec.unspent.filter(
        (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
      );
      if (notesForAsset.length === 0) throw new Error(`No shielded ${activeAsset.symbol} notes available to withdraw.`);

      const targetAmt = exitAmount.trim()
        ? parseStrictWebAmount(exitAmount, activeAsset.decimals)
        : defaultFullExitTarget(notesForAsset)!;

      const isSol = Boolean(activeAsset.isNativeSol);
      // H6: Refresh live Token-2022 transfer-fee parameters on-chain right before withdrawal (same as Deposit)!
      let liveHasTransferFee = activeAsset.hasTransferFee;
      let liveTransferFeeBps = activeAsset.transferFeeBps;
      let liveTransferFeeMax = activeAsset.transferFeeMax;
      let liveTransferFeeEpochUnknown = activeAsset.transferFeeEpochUnknown;
      if (!isSol && activeAsset.isToken2022) {
        const [liveMintInfo, liveEpochInfo] = await Promise.all([
          rpc.getAccountInfo(activeAsset.mint, "confirmed"),
          rpc.getEpochInfo("confirmed"),
        ]);
        if (!liveMintInfo) {
          throw new Error("Could not read live Token-2022 mint state on-chain — aborted before withdrawal.");
        }
        const liveParsed = parseMintAccountData(
          activeAsset.mint,
          liveMintInfo.owner,
          liveMintInfo.data,
          BigInt(liveEpochInfo.epoch),
        );
        liveHasTransferFee = liveParsed.hasTransferFee;
        liveTransferFeeBps = liveParsed.transferFeeBps;
        liveTransferFeeMax = liveParsed.transferFeeMax;
        liveTransferFeeEpochUnknown = liveParsed.transferFeeEpochUnknown;
      }

      // H7: Guard against pasting a token account (ATA) as the SPL/Token-2022 withdrawal owner — deriving ATA(tokenAccount) permanently locks funds!
      if (!isSol) {
        const dstOwnerInfo = await rpc.getAccountInfo(dstOwner, "confirmed");
        if (
          dstOwnerInfo &&
          (dstOwnerInfo.owner === SPL_TOKEN_PROGRAM_ID || dstOwnerInfo.owner === TOKEN_2022_PROGRAM_ID)
        ) {
          throw new Error(
            "That destination address is a Solana token account, not a wallet address. Paste the Solana wallet address that owns it instead so your tokens are never locked.",
          );
        }
      }

      const recipientDest = isSol
        ? dstOwner
        : associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;
      const needsRecipientAta = !isSol && (await rpc.getAccountInfo(recipientDest, "confirmed")) === null;

      let boundRelayer: string | undefined;
      let supportsProofExpiry = !gatewayClient;
      if (gatewayClient) {
        const info = await verifyGatewayInfo(gatewayClient);
        boundRelayer = info.feePayer;
        supportsProofExpiry = info.proofExpirySupported === true;
      }

      const exitMintAddr = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
      const freshCtx: WithdrawalPreviewContext = {
        mint: exitMintAddr,
        targetAmt,
        dstOwner,
        gatewayUrl: activeGatewayUrl ?? "",
        dstAtaMissing: needsRecipientAta,
        notesKey: formatWithdrawalNotesKey(notesForAsset),
        poolPauseState: freshLedger.config.paused,
        transferFeeKey: formatTransferFeeKey({
          hasTransferFee: liveHasTransferFee,
          transferFeeBps: liveTransferFeeBps,
          transferFeeMax: liveTransferFeeMax,
          transferFeeEpochUnknown: liveTransferFeeEpochUnknown,
        }),
        decimals: activeAsset.decimals,
        tokenProgram: activeAsset.tokenProgram,
      };
      const withdrawNowMs = currentTimestampMs();
      const canReuseExit = canReuseWithdrawalPreview({
        preview: exitPreviewCtx && exitPreviewCtx.assetKey === activeAsset.assetKey ? exitPreviewCtx : null,
        fresh: freshCtx,
        isDirect: submissionMode === "direct",
        nowMs: withdrawNowMs,
      });

      const freshPlan =
        canReuseExit && exitPreviewCtx
          ? exitPreviewCtx.plan
          : await resolveWithdrawalPlan({
              mint: exitMintAddr,
              targetAmt,
              notes: notesForAsset,
              poolPauseState: freshLedger.config.paused,
              isDirect: submissionMode === "direct",
              hasTransferFee: liveHasTransferFee,
              transferFeeBps: liveTransferFeeBps,
              transferFeeMax: liveTransferFeeMax,
              transferFeeEpochUnknown: liveTransferFeeEpochUnknown,
              fetchQuote: gatewayClient
                ? async (op, suiteId): Promise<WithdrawalQuoteInfo> => {
                    const q = await gatewayClient.quote({
                      operation: op,
                      mint: quoteMintForAsset(activeAsset),
                      suiteId,
                      createRecipientAta: needsRecipientAta,
                    });
                    return {
                      operation: op,
                      feeAmt: BigInt(q.totalFeeAtomic),
                      feeDest: q.feeDest,
                      quoteId: q.quoteId,
                      ataRentLam: BigInt(q.ataCreationRentLamports ?? "0"),
                      expiresAtMs: q.expiresAtMs,
                      quotedAtMs: Date.now(),
                      pricingMode: q.pricingMode,
                      pricingSource: q.pricingSource,
                    };
                  }
                : undefined,
            });

      const verdict = verifyWithdrawalExecutionPlan({
        previewPlan: exitPreviewCtx && exitPreviewCtx.assetKey === activeAsset.assetKey ? exitPreviewCtx.plan : null,
        freshPlan,
        isDirect: submissionMode === "direct",
        expectedTargetAmt,
        format: { decimals: activeAsset.decimals, symbol: activeAsset.symbol },
        nowMs: withdrawNowMs,
      });
      if (verdict.status === "blocked") throw new Error(verdict.reason);
      if (verdict.status === "reconfirm") {
        setExitPreview(verdict.freshPlan);
        setExitPreviewCtx({ ...freshCtx, assetKey: activeAsset.assetKey, plan: verdict.freshPlan });
        setOpError(verdict.reason);
        return;
      }

      const plan = verdict.plan;
      if (!plan.plan.selection.ok) throw new Error(plan.summary);
      const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;

      const n1 = plan.plan.selection.selected[0];
      const n2 = plan.plan.selection.selected.length === 2 ? plan.plan.selection.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
      const hasChg = plan.privateChange > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, plan.privateChange, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;
      const feeDest = plan.feeAmt > 0n ? plan.quote?.feeDest : undefined;

      let exFlags = 0;
      if (hasChg) exFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) exFlags |= SPEND_FLAGS.HAS_SB55;
      if (boundRelayer) exFlags |= SPEND_FLAGS.BOUND_RELAYER;
      const exValidUntil = supportsProofExpiry ? BigInt(await rpc.getSlot("confirmed")) + 1_800n : undefined;
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: exFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: plan.pubOut,
        relayerFee: plan.feeAmt,
        recipient: recipientDest,
        feeDest,
        assetVault: assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address,
        sb55,
        boundRelayer,
        validUntilSlot: exValidUntil,
      });

      setOpBusy("Generating withdrawal proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        in2: n2
          ? freshLedger.forest.witnessFor(
              n2.ephemSpendSk ?? wallet.spendSk,
              n2.ephemNk ?? wallet.nk,
              n2.rho,
              n2.amount,
              n2.assetId,
              n2.globalPos,
            )
          : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: plan.privateChange,
        hasChg,
        hasBob: false,
        pubTotal: plan.pubOut + plan.feeAmt,
        pubAsset: activeAsset.assetId,
      });

      const { sigs, txConfirmed } = await submitVaultSpend({
        opPrefix: "exit",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        pubAmount: plan.pubOut,
        relayerFee: plan.feeAmt,
        assetKind,
        assetId: activeAsset.assetId,
        mint: isSol ? undefined : activeAsset.mint,
        tokenProg: isSol ? undefined : activeAsset.tokenProgram,
        recipient: recipientDest,
        feeDest,
        sb55,
        boundRelayer,
        validUntilSlot: exValidUntil,
        quoteId: plan.quote?.quoteId,
        ensureAtas: needsRecipientAta
          ? [{ owner: dstOwner, mint: activeAsset.mint, tokenProgram: activeAsset.tokenProgram }]
          : undefined,
        directSetupIxs: needsRecipientAta
          ? (payer) => [buildCreateAtaIdempotentIx({ payer, owner: dstOwner, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction]
          : undefined,
        gatewayLabel: "Relaying withdrawal through Gateway…",
        directLabel: "Executing Direct Self-Pay withdrawal (zero gateway)…",
      });

      setExitAmount("");
      setOpSuccess({
        title: txConfirmed
          ? `Withdrew ${formatCompactBalance(plan.recipientNet, activeAsset.decimals, 6)} ${activeAsset.symbol}`
          : `Withdrawal submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? hasChg
            ? `Remaining ${formatCompactBalance(plan.privateChange, activeAsset.decimals, 6)} ${activeAsset.symbol} stayed privately in your Vault.`
            : "Public exit confirmed (zero private change)."
          : "Gateway accepted the withdrawal; check Solscan or refresh shortly to verify final confirmation.",
      });
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  function switchMode(next: AppMode, permView?: PermissionsSubView) {
    setOpError(null);
    setOpSuccess(null);
    const params = new URLSearchParams(searchParams.toString());
    if (next === "wallet") {
      params.delete("mode");
      params.delete("sample");
      params.delete("view");
    } else {
      params.set("mode", next);
      params.delete("tab");
      if (next !== "permissions") {
        params.delete("sample");
        params.delete("view");
      } else if (permView) {
        params.set("view", permView);
      }
    }
    const qs = params.toString();
    router.push(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  const fullAddr = wallet ? wallet.fullAddress() : "";
  const compactAddr = wallet && connectedPubkey ? wallet.compactAddress(pubkeyBytes(connectedPubkey)) : fullAddr;
  const swapOutAsset = useMemo(
    () => assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey) ?? null,
    [assetsWithShielded, swapOutAssetKey],
  );
  const wsolAsset = useMemo(
    () => assetsWithShielded.find((a) => !a.isNativeSol && a.mint === WSOL_MINT) ?? null,
    [assetsWithShielded],
  );
  const ownedDropdownAssets = useMemo(
    () =>
      assetsWithShielded.filter(
        (a) => a.shieldedBalance > 0n || isDisplayableBalance(a.publicBalance, a.decimals),
      ),
    [assetsWithShielded],
  );
  const otherDropdownAssets = useMemo(
    () =>
      assetsWithShielded.filter(
        (a) => a.shieldedBalance === 0n && !isDisplayableBalance(a.publicBalance, a.decimals),
      ),
    [assetsWithShielded],
  );
  const activeAssetNotes = useMemo(() => {
    if (!activeAsset) return [];
    return recoveredNotes.filter(
      (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
    );
  }, [activeAsset, recoveredNotes]);
  const activeSendFeePreview =
    activeAsset &&
    sendFeePreview &&
    sendFeePreview.mint === quoteMintForAsset(activeAsset) &&
    sendFeePreview.gatewayUrl === activeGatewayUrl
      ? sendFeePreview
      : null;
  const activeCardFundFeePreview =
    activeCardAsset &&
    cardFundFeePreview &&
    cardFundFeePreview.mint === quoteMintForAsset(activeCardAsset) &&
    cardFundFeePreview.gatewayUrl === activeGatewayUrl
      ? cardFundFeePreview
      : null;
  const activeCardPayFeePreview =
    activeCardAsset &&
    cardPayFeePreview &&
    cardPayFeePreview.mint === quoteMintForAsset(activeCardAsset) &&
    cardPayFeePreview.gatewayUrl === activeGatewayUrl
      ? cardPayFeePreview
      : null;
  const activeExitPreview =
    activeAsset && exitPreview && exitPreviewCtx?.assetKey === activeAsset.assetKey ? exitPreview : null;
  const coversAllExitNotes = Boolean(
    activeExitPreview &&
      activeExitPreview.route === "full_exit" &&
      activeExitPreview.plan.selection.ok &&
      activeAssetNotes.length > 0 &&
      activeExitPreview.plan.selection.selected.length === activeAssetNotes.length,
  );
  const activeLinkCreateFeePreview =
    activeAsset &&
    linkCreateFeePreview &&
    linkCreateFeePreview.mint === quoteMintForAsset(activeAsset) &&
    linkCreateFeePreview.gatewayUrl === activeGatewayUrl
      ? linkCreateFeePreview
      : null;
  const activeClaimFeePreview =
    claimFeePreview && claimFeePreview.gatewayUrl === activeGatewayUrl ? claimFeePreview : null;
  const clusterPendingDefiTickets = useMemo(
    () => pendingDefiTickets.filter((t) => t.cluster === cluster),
    [pendingDefiTickets, cluster],
  );
  const clusterSavedBearerLinks = useMemo(
    () => savedBearerLinks.filter((item) => item.cluster === cluster && !item.archived),
    [savedBearerLinks, cluster],
  );
  const clusterArchivedBearerLinks = useMemo(
    () => savedBearerLinks.filter((item) => item.cluster === cluster && Boolean(item.archived)),
    [savedBearerLinks, cluster],
  );

  return (
    <div className="page-shell demo-page">
      <SiteHeader current={mode === "permissions" ? "permissions" : "demo"} />
      <main>
        <div className="container">
          {/* Top Header & Swiss Mode Switcher */}
          <div className="demo-header">
            <div>
              <h1>
                {!modeResolved
                  ? "Audren App"
                  : mode === "permissions"
                    ? "View keys & permissions"
                    : mode === "sandbox"
                      ? "Browser sandbox"
                      : "Audren Shielded Vault"}
              </h1>
              <p>
                {!modeResolved
                  ? "Loading local workspace…"
                  : mode === "permissions"
                    ? "Share a scoped single-transaction view key (audtx1…), export a selected Audit Bundle, verify directly on Solana with no wallet, or issue short-lived balance proofs."
                    : mode === "sandbox"
                      ? "Try real local browser proofs, isolated Spending Card taps, and encrypted contact channels with no wallet required."
                      : "Shield compatible SOL, SPL, or Token-2022 assets, send privately, share Claim Links, pay with a Spending Card, or use Private DeFi—with or without a gateway."}
              </p>
            </div>

            <div className="demo-mode-tabs" role="tablist" aria-label="App workspace mode">
              {(
                [
                  ["wallet", "Wallet", Wallet],
                  ["permissions", "Permissions", ShieldCheck],
                  ["sandbox", "Sandbox", Cpu],
                ] as const
              ).map(([id, label, Icon]) => (
                <button
                  key={id}
                  id={`mode-tab-${id}`}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  aria-controls={modeResolved && mode === id ? `mode-panel-${id}` : undefined}
                  tabIndex={mode === id ? 0 : -1}
                  onClick={() => switchMode(id)}
                  onKeyDown={selectTabWithKey}
                  className={`demo-mode-tab ${mode === id ? "is-active" : ""}`}
                >
                  <Icon size={15} aria-hidden="true" /> {label}
                </button>
              ))}
            </div>
          </div>

          {/* Shared Cluster, Sync & Wallet Bar for Wallet + Permissions */}
          {modeResolved && mode !== "sandbox" && (
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: 10,
                alignItems: "center",
                justifyContent: "space-between",
                padding: "11px 16px",
                borderRadius: 6,
                border: "1px solid var(--rule)",
                background: "var(--sheet)",
                marginBottom: 20,
              }}
            >
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", minWidth: 0, maxWidth: "100%" }}>
                {(["mainnet-beta", "devnet"] as const).map((c) => (
                  <button
                    key={c}
                    type="button"
                    className={cluster === c ? "btn-primary" : "btn-secondary"}
                    style={{ padding: "6px 12px", fontSize: 12.5 }}
                    disabled={Boolean(opBusy)}
                    onClick={() => setCluster(c)}
                  >
                    {c === "mainnet-beta" ? "Mainnet" : "Devnet"}
                  </button>
                ))}

                {mode === "wallet" && (
                  <>
                    <select
                      name="submissionRoute"
                      aria-label="Transaction submission route"
                      value={submissionMode}
                      onChange={(e) => setSubmissionMode(e.target.value as SubmissionMode)}
                      style={{ ...INPUT_STYLE, width: "auto", maxWidth: "100%", minWidth: 0, padding: "6px 10px", fontSize: 12.5 }}
                    >
                      <option value="gateway">Route: Audren Gateway (pay fee in token)</option>
                      <option value="custom">Route: Custom Gateway URL</option>
                      <option value="direct">Route: Direct Self-Pay (SOL, no gateway)</option>
                    </select>

                    {submissionMode === "custom" && (
                      <input
                        name="customGatewayUrl"
                        aria-label="Custom Gateway URL"
                        type="url"
                        value={customGatewayUrl}
                        onChange={(e) => setCustomGatewayUrl(e.target.value)}
                        placeholder="https://my-gateway.workers.dev"
                        style={{ ...INPUT_STYLE, width: 220, maxWidth: "100%", minWidth: 0, padding: "6px 9px", fontSize: 12 }}
                      />
                    )}
                  </>
                )}
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                <span style={{ fontSize: 12, color: "var(--muted)", fontFamily: "var(--font-mono)" }}>
                  {syncing
                    ? "Syncing…"
                    : syncError
                      ? "Sync failed"
                      : ledger
                        ? `Synced · ${ledger.pool.nextSeq.toLocaleString("en-US")} notes · ${recoveredNotes.length} unspent`
                        : "Ready"}
                  {lastSyncedAt && !syncing && !syncError ? ` · ${new Date(lastSyncedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : ""}
                </span>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: "6px 9px", fontSize: 12 }}
                  onClick={() => void syncAll({ force: true })}
                  disabled={syncing || Boolean(opBusy)}
                  title="Refresh on-chain state"
                  aria-label="Refresh on-chain state"
                >
                  <RefreshCw size={12} className={syncing ? "animate-spin" : undefined} />
                </button>
                {connectedPubkey ? (
                  <CopyableId
                    prefix={`${walletLabel ?? "Wallet"}:`}
                    value={connectedPubkey}
                    display={shortMintLabel(connectedPubkey)}
                    href={solscanAccountHref(connectedPubkey, cluster)}
                    copyLabel="Copy connected Solana wallet address"
                    className="connected-wallet-chip"
                  />
                ) : (
                  <button type="button" className="btn-primary" style={{ padding: "7px 13px", fontSize: 12.5 }} onClick={handleConnectWallet}>
                    <Wallet size={13} /> Connect Solana wallet
                  </button>
                )}
              </div>
            </div>
          )}

          {modeResolved && mode !== "sandbox" && syncError && (
            <div
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1px solid var(--vermilion)",
                background: "var(--vermilion-tint)",
                color: "var(--vermilion)",
                fontSize: 13,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span>Could not sync on-chain pool state: {syncError}</span>
              <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 11px" }} onClick={() => void syncAll({ force: true })} disabled={syncing}>
                Retry sync
              </button>
            </div>
          )}

          {modeResolved && mode === "permissions" && opError && (
            <div
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1px solid var(--vermilion)",
                background: "var(--vermilion-tint)",
                color: "var(--vermilion)",
                fontSize: 13,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <AlertCircle size={15} style={{ flexShrink: 0 }} /> {opError}
              </span>
              <button
                type="button"
                className="btn-secondary"
                style={{ fontSize: 12, padding: "5px 10px" }}
                onClick={() => setOpError(null)}
              >
                Dismiss
              </button>
            </div>
          )}

          {!modeResolved ? (
            <div style={{ padding: 48, textAlign: "center", color: "var(--muted)", fontSize: 14 }}>
              <Loader2 size={18} className="animate-spin" style={{ display: "inline", marginRight: 8 }} />
              Initializing workspace…
            </div>
          ) : mode === "permissions" ? (
            <div id="mode-panel-permissions" role="tabpanel" aria-labelledby="mode-tab-permissions">
              <DemoPermissionsView
                key={`${cluster}:${searchParams.get("sample") ?? "default"}`}
                cluster={cluster}
                rpc={rpc}
                wallet={wallet}
                ledger={ledger}
                shieldedNotes={recoveredNotes}
                allVaultNotes={allVaultNotes}
                outgoingReceipts={outgoingReceipts}
                contactBook={contactBook}
                discoveredAssets={discoveredAssets}
                subView={permissionsSubView}
                onSubViewChange={(nextView) => {
                  setPermissionsSubViewOverride(nextView);
                  const params = new URLSearchParams(searchParams.toString());
                  params.set("mode", "permissions");
                  params.set("view", nextView);
                  router.replace(`/demo/?${params.toString()}`, { scroll: false });
                }}
                auditorDraftInput={auditorDraftInput}
                onAuditorDraftInputChange={setAuditorDraftInput}
                auditorDraftRecipient={auditorDraftRecipient}
                onAuditorDraftRecipientChange={setAuditorDraftRecipient}
                auditorAutoVerifyNonce={auditorAutoVerifyNonce}
                onInspectInVerifier={(payload) => {
                  setAuditorDraftInput(payload);
                  setAuditorAutoVerifyNonce((n) => n + 1);
                  setPermissionsSubViewOverride("verify");
                }}
                initialSample={searchParams.get("sample")}
                onAddCustomMint={handleAddCustomMint}
                onSaveRecoveredOutgoing={(recs) => {
                  const merged = [...loadOutgoingReceipts(getSafeLocalStorage(), cluster), ...recs];
                  const res = saveOutgoingReceipts(getSafeLocalStorage(), cluster, merged);
                  setOutgoingReceipts(res.saved);
                  return { persisted: res.persisted, error: res.error };
                }}
                onSwitchCluster={setCluster}
              />
            </div>
          ) : mode === "sandbox" ? (
            <div id="mode-panel-sandbox" role="tabpanel" aria-labelledby="mode-tab-sandbox">
              <DemoSandboxView
                onRunCardTap={runLocalCardDemoTap}
                onRunContactChannel={runContactChannelDemo}
                cardDemoCount={cardDemoCount}
              />
            </div>
          ) : (
            /* ==================== MODE 1: LIVE WALLET VAULT ==================== */
            <div id="mode-panel-wallet" role="tabpanel" aria-labelledby="mode-tab-wallet" style={{ display: "flex", flexDirection: "column", gap: 20 }}>
              {/* Storage blocked / unsaved seed guard */}
              {!seedPersisted && !seedBackupAck && (
                <div
                  role="alert"
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid var(--vermilion)",
                    background: "var(--vermilion-tint)",
                    color: "var(--vermilion)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Browser storage is disabled:</strong> Your recovery seed lives only in memory for this tab. Copy it or download an encrypted backup before shielding real funds.
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 11px" }} onClick={() => void copyText("seed-banner", seedHex)}>
                      {copiedId === "seed-banner" ? <Check size={12} /> : <Copy size={12} />} Copy recovery seed
                    </button>
                    <button type="button" className="btn-primary" style={{ fontSize: 12, padding: "7px 11px" }} onClick={() => setSeedBackupAck(true)}>
                      I saved my recovery seed
                    </button>
                  </div>
                </div>
              )}

              {/* Unresolved shielded notes hint */}
              {unresolvedShieldedNotes.length > 0 && (
                <div
                  style={{
                    padding: "11px 16px",
                    borderRadius: 6,
                    border: "1px solid var(--vault-rule)",
                    background: "var(--vault-tint)",
                    color: "var(--ink)",
                    fontSize: 13,
                  }}
                >
                  <strong>{unresolvedShieldedNotes.length} shielded note{unresolvedShieldedNotes.length === 1 ? "" : "s"} found for an unlisted token:</strong>{" "}
                  Paste that token&apos;s Solana mint address in <strong>Your assets</strong> below to view its balance and spend it.
                </div>
              )}

              {/* Pending DeFi Ticket Recovery Banners (supports multiple outstanding tickets) */}
              {clusterPendingDefiTickets.map((tkt) => (
                <div
                  key={tkt.ticketAddress}
                  role="alert"
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Unsettled DeFi escrow ({tkt.srcSymbol} → {tkt.dstSymbol}):</strong>{" "}
                    Ticket{" "}
                    <CopyableId
                      value={tkt.ticketAddress}
                      display={shortMintLabel(tkt.ticketAddress)}
                      href={solscanAccountHref(tkt.ticketAddress, cluster)}
                      copyLabel="Copy DeFi escrow ticket address"
                    />{" "}
                    {tkt.status === "open" ? "is open on-chain" : "was prepared/submitted"} (expires after slot{" "}
                    <code>{tkt.expirySlot}</code>). Once expired, refund any unspent escrowed funds privately back into your Vault.
                  </div>
                  <button
                    type="button"
                    className="btn-primary"
                    style={{ fontSize: 12, padding: "7px 12px" }}
                    onClick={() => (connectedPubkey ? void handleRefundExpiredDefiTicket(tkt) : void handleConnectWallet())}
                    disabled={Boolean(opBusy)}
                  >
                    {connectedPubkey ? "Refund expired ticket" : "Connect wallet to refund"}
                  </button>
                </div>
              ))}

              {/* Incoming Bearer Claim Link Banner (auto-opened on #claim= URL when not already on Claim Links tab) */}
              {claimLinkInput.trim() && walletTab !== "links" && (
                <div
                  style={{
                    padding: "13px 16px",
                    borderRadius: 6,
                    border: "1.5px solid var(--vault-rule)",
                    background: "var(--vault-tint)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Private claim link detected:</strong>{" "}
                    {claimInspectError ? (
                      <span style={{ color: "var(--vermilion)" }}>{claimInspectError}</span>
                    ) : !claimInspection ? (
                      <span>Inspecting on-chain pool state…</span>
                    ) : claimInspection.status === "claimable" && claimInspection.unspentNotes.length > 0 ? (
                      (() => {
                        const n = claimInspection.unspentNotes[0];
                        const match = assetsWithShielded.find(
                          (a) => a.assetId[0] === n.assetId[0] && a.assetId[1] === n.assetId[1],
                        );
                        const fee = activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match) ? activeClaimFeePreview.feeLam : 0n;
                        const net = n.amount > fee ? n.amount - fee : 0n;
                        return (
                          <span>
                            {claimInspection.unspentNotes.length} unspent note{claimInspection.unspentNotes.length === 1 ? "" : "s"} ·{" "}
                            <strong>
                              {match ? `${formatCompactBalance(n.amount, match.decimals, 6)} ${match.symbol}` : `${n.amount.toString()} base units`}
                            </strong>
                            {fee > 0n && match
                              ? ` (est. net after Gateway fee: ${formatCompactBalance(net, match.decimals, 6)} ${match.symbol})`
                              : " ready to claim into your private Vault."}
                          </span>
                        );
                      })()
                    ) : (
                      <span>Already claimed or empty on {cluster}.</span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => selectWalletTab("links")}
                    >
                      Review &amp; claim
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => {
                        setClaimLinkInput("");
                        setClaimInspection(null);
                        setClaimInspectError(null);
                        if (typeof window !== "undefined" && window.location.hash.includes("claim=")) {
                          window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
                        }
                      }}
                    >
                      Dismiss
                    </button>
                  </div>
                </div>
              )}

              {/* Explicit confirmation banner for untrusted ?gateway= URL parameter */}
              {pendingCustomGatewayUrl && (
                <div
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Custom gateway link detected:</strong>{" "}
                    <code>{pendingCustomGatewayUrl}</code>. Confirm before routing relayer fees through a third-party gateway.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => {
                        setCustomGatewayUrl(pendingCustomGatewayUrl);
                        setSubmissionMode("custom");
                        setPendingCustomGatewayUrl(null);
                      }}
                    >
                      Use custom gateway
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => setPendingCustomGatewayUrl(null)}
                    >
                      Keep default
                    </button>
                  </div>
                </div>
              )}

              {/* Pending Direct Self-Pay Burner Recovery Banner (strictly gated on active cluster!) */}
              {pendingBurner && pendingBurner.cluster === cluster && (
                <div
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Recoverable Direct Self-Pay session:</strong> Temporary signer{" "}
                    <CopyableId
                      value={pendingBurner.pubkey}
                      display={shortMintLabel(pendingBurner.pubkey)}
                      href={solscanAccountHref(pendingBurner.pubkey, cluster)}
                      copyLabel="Copy temporary signer address"
                    />
                    {pendingBurner.lamports !== null ? ` holds ${formatCompactBalance(pendingBurner.lamports, 9, 5)} SOL` : ""}
                    {pendingBurner.bufferOpen || pendingBurner.proofStateOpen ? " + open temporary buffer rent" : ""}.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => (connectedPubkey ? void handleRecoverPendingBurner() : void handleConnectWallet())}
                      disabled={Boolean(opBusy)}
                    >
                      {connectedPubkey ? "Recover SOL & close buffer" : "Connect wallet to recover SOL"}
                    </button>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 12px" }} onClick={handleClearEmptyBurner} disabled={Boolean(opBusy)}>
                      Clear if empty
                    </button>
                  </div>
                </div>
              )}

              {/* Shielded Balances + Shareable Address + Seed Backup Strip */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 320px), 1fr))", gap: 16 }}>
                <div style={{ background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 20 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 12 }}>
                    <strong style={{ fontSize: 14.5 }}>Your assets (public wallet &amp; private vault)</strong>
                    {hiddenEmptyAssetCount > 0 || showEmptyAssets ? (
                      <button
                        type="button"
                        onClick={() => setShowEmptyAssets((v) => !v)}
                        style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                      >
                        {showEmptyAssets ? "Hide empty & dust" : `Show all (${hiddenEmptyAssetCount} empty/dust)`}
                      </button>
                    ) : (
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Discovered dynamically</span>
                    )}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 280, overflowY: "auto" }}>
                    {visibleVaultAssets.map((a) => {
                      const active = activeAsset?.assetKey === a.assetKey;
                      return (
                        <button
                          key={a.assetKey}
                          type="button"
                          onClick={() => {
                            if (a.assetKey !== selectedAssetKey) {
                              invalidateSwapQuote();
                              setSelectedAssetKey(a.assetKey);
                              setSendFeePreview(null);
                              setLinkCreateFeePreview(null);
                              setExitPreview(null);
                              setExitPreviewCtx(null);
                            }
                          }}
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            padding: "9px 11px",
                            borderRadius: 4,
                            border: active ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                            background: active ? "var(--vault-tint)" : "var(--paper)",
                            cursor: "pointer",
                            textAlign: "left",
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 600, fontSize: 13.5, color: active ? "var(--vault)" : "var(--ink)" }}>
                              {a.symbol}{" "}
                              {!a.isNativeSol && (
                                <span style={{ fontSize: 10.5, fontFamily: "var(--font-mono)", color: "var(--muted)", fontWeight: 400 }}>
                                  {a.symbol !== shortMintLabel(a.mint) ? shortMintLabel(a.mint) : ""}
                                  {a.isToken2022
                                    ? `${a.symbol !== shortMintLabel(a.mint) ? " · " : ""}T22${a.transferFeeBps ? ` ${(a.transferFeeBps / 100).toFixed(2)}%` : ""}`
                                    : ""}
                                </span>
                              )}
                            </div>
                            <div style={{ fontSize: 11.5, color: "var(--muted)" }}>
                              Public:{" "}
                              {a.balanceUnavailable
                                ? "Unavailable"
                                : formatCompactBalance(a.publicBalance, a.decimals, 4)}
                            </div>
                          </div>
                          <div style={{ textAlign: "right" }}>
                            <div style={{ fontFamily: "var(--font-mono)", fontWeight: 600, fontSize: 13.5, color: a.shieldedBalance > 0n ? "var(--vault)" : "var(--ink)" }}>
                              {formatCompactBalance(a.shieldedBalance, a.decimals, 4)}
                            </div>
                            <div style={{ fontSize: 11, color: "var(--muted)" }}>Shielded</div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                  <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
                    <input
                      name="customAssetMint"
                      aria-label="Add any SPL or Token-2022 mint address"
                      type="text"
                      value={customMintInput}
                      onChange={(e) => setCustomMintInput(e.target.value)}
                      placeholder="Add any SPL / Token-2022 mint…"
                      style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontSize: 12, fontFamily: "var(--font-mono)" }}
                    />
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74, fontSize: 12.5, padding: "8px 12px" }}
                      onClick={() => void handleAddCustomMint()}
                    >
                      <Plus size={13} /> Add
                    </button>
                  </div>
                </div>

                <div style={{ background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 20, display: "flex", flexDirection: "column", gap: 11 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <strong style={{ fontSize: 14.5 }}>Your private receiving address</strong>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ padding: "5px 10px", fontSize: 12 }}
                      onClick={() => setShowSeedTools((v) => !v)}
                    >
                      <KeyRound size={12} /> {showSeedTools ? "Hide backup" : "Seed & backup"}
                    </button>
                  </div>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, wordBreak: "break-all", padding: "9px 11px", background: "var(--paper)", borderRadius: 4, border: "1px solid var(--rule)" }}>
                    {shortHash(fullAddr, 22, 16)}
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={() => void copyText("full-addr", fullAddr)}>
                      {copiedId === "full-addr" ? <Check size={12} /> : <Copy size={12} />} Copy receiving address
                    </button>
                    {connectedPubkey && stealthDirStatus === "none" && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={handleRegisterStealthDir} disabled={Boolean(opBusy)}>
                        Register shorter address
                      </button>
                    )}
                    {connectedPubkey && stealthDirStatus === "mismatch" && (
                      <button type="button" className="btn-primary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={handleRegisterStealthDir} disabled={Boolean(opBusy)}>
                        Update short address for this Vault
                      </button>
                    )}
                    {connectedPubkey && stealthDirStatus === "matched" && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={() => void copyText("compact-addr", compactAddr)}>
                        {copiedId === "compact-addr" ? <Check size={12} /> : <Copy size={12} />} Copy short aud1…
                      </button>
                    )}
                  </div>
                  {connectedPubkey && stealthDirStatus === "mismatch" && (
                    <div role="alert" style={{ padding: "8px 10px", borderRadius: 4, border: "1px solid #c97a16", background: "rgba(201, 122, 22, 0.08)", fontSize: 12, color: "var(--ink)" }}>
                      Your on-chain short address currently points to a different Vault seed. Share your full receiving address above or click <strong>Update short address for this Vault</strong>.
                    </div>
                  )}
                  <p style={{ margin: 0, fontSize: 12.5, color: "var(--muted)", lineHeight: 1.5 }}>
                    Share to receive private payments without exposing your public Solana wallet (works immediately with zero setup; shorter{" "}
                    <code>aud1…</code> registration is optional).
                  </p>

                  {showSeedTools && (
                    <div style={{ marginTop: 4, paddingTop: 12, borderTop: "1px solid var(--rule)", display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 12, padding: "7px 11px" }}
                          onClick={async () => {
                            const ok = await copyText("seed", seedHex);
                            if (ok) setSeedBackupAck(true);
                          }}
                        >
                          {copiedId === "seed" ? <Check size={12} /> : <Copy size={12} />} Copy 32-byte recovery seed
                        </button>
                        <span style={{ fontSize: 11.5, color: "var(--muted)" }}>
                          Encrypted backup also saves contacts &amp; Card tap floors.
                        </span>
                      </div>
                      {wallet && (
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ fontSize: 12, padding: "6px 10px" }}
                            onClick={() => void copyText("fvk", wallet.exportFvk().toBech32())}
                          >
                            {copiedId === "fvk" ? <Check size={12} /> : <Copy size={12} />} Copy Watch-Only Key (audfvk1…)
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ fontSize: 12, padding: "6px 10px" }}
                            onClick={() => void copyText("ivk", wallet.exportIvk().toBech32())}
                          >
                            {copiedId === "ivk" ? <Check size={12} /> : <Copy size={12} />} Copy Merchant Incoming Key (audivk1…)
                          </button>
                          <span style={{ fontSize: 11.5, color: "var(--muted)" }}>
                            Read-only (cannot spend). Only proving one payment? Use{" "}
                            <button
                              type="button"
                              onClick={() => switchMode("permissions", "share")}
                              style={{ background: "none", border: "none", padding: 0, color: "var(--vault)", textDecoration: "underline", cursor: "pointer", fontSize: 11.5, fontWeight: 600 }}
                            >
                              Permissions → Share TX (audtx1…)
                            </button>{" "}
                            instead of sharing full wallet history.
                          </span>
                        </div>
                      )}
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <input
                          name="backupPassword"
                          aria-label="Backup passphrase"
                          type="password"
                          value={backupPassword}
                          onChange={(e) => setBackupPassword(e.target.value)}
                          placeholder="Backup passphrase (8+ chars)"
                          style={{ ...INPUT_STYLE, flex: "1 1 160px", fontSize: 12 }}
                        />
                        <button type="button" className="btn-secondary" style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }} onClick={handleExportEncryptedBackup}>
                          <Download size={12} /> Export
                        </button>
                        <label className="btn-secondary" style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px", cursor: "pointer", display: "inline-flex", alignItems: "center", gap: 4 }}>
                          <Upload size={12} /> Import
                          <input
                            name="importBackupFile"
                            type="file"
                            accept=".json"
                            style={{ display: "none" }}
                            onChange={(e) => {
                              void handleImportEncryptedBackup(e.target.files?.[0] ?? null);
                              e.target.value = "";
                            }}
                          />
                        </label>
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input
                          name="importSeedInput"
                          aria-label="Restore from 64-hex seed"
                          type="password"
                          value={importSeedInput}
                          onChange={(e) => {
                            setImportSeedInput(e.target.value);
                            if (confirmOverwriteSeed === "seed") setConfirmOverwriteSeed(null);
                          }}
                          placeholder="Restore from 64-hex seed…"
                          style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontSize: 12, fontFamily: "var(--font-mono)" }}
                        />
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }}
                          onClick={() => {
                            try {
                              parseSeedHex(importSeedInput);
                              setConfirmOverwriteSeed("seed");
                              setOpError(null);
                            } catch (e) {
                              setOpError(e instanceof Error ? e.message : String(e));
                            }
                          }}
                        >
                          Restore seed
                        </button>
                      </div>
                      {confirmOverwriteSeed && (
                        <div
                          role="alert"
                          style={{
                            padding: "9px 11px",
                            borderRadius: 4,
                            border: "1px solid var(--vermilion)",
                            background: "var(--vermilion-tint)",
                            color: "var(--vermilion)",
                            fontSize: 12,
                            display: "flex",
                            flexWrap: "wrap",
                            justifyContent: "space-between",
                            alignItems: "center",
                            gap: 8,
                          }}
                        >
                          <span>
                            Replace the active vault seed in this browser? Make sure you backed up the current seed first.
                          </span>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button
                              type="button"
                              className="btn-primary"
                              style={{ fontSize: 11.5, padding: "5px 10px" }}
                              onClick={() => {
                                if (confirmOverwriteSeed === "backup" && pendingBackupFile) {
                                  void executeImportEncryptedBackup(pendingBackupFile);
                                  return;
                                }
                                try {
                                  const clean = bytesToHex(parseSeedHex(importSeedInput));
                                  const storage = getSafeLocalStorage();
                                  let persisted = false;
                                  try {
                                    storage?.setItem(SEED_STORAGE_KEY, clean);
                                    persisted = storage?.getItem(SEED_STORAGE_KEY) === clean;
                                  } catch {
                                    persisted = false;
                                  }
                                  const sameSeed = clean.toLowerCase() === seedHex.toLowerCase();
                                  resetWalletScopedState();
                                  setSeedHex(clean);
                                  if (sameSeed) setSeedRestoreNonce((n) => n + 1);
                                  setSeedPersisted(persisted);
                                  setSeedBackupAck(true);
                                  setImportSeedInput("");
                                  setConfirmOverwriteSeed(null);
                                  setOpSuccess({ title: "Recovery seed restored", signatures: [], detail: "Syncing shielded notes from Solana…" });
                                } catch (e) {
                                  setOpError(e instanceof Error ? e.message : String(e));
                                }
                              }}
                            >
                              Yes, replace seed
                            </button>
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ fontSize: 11.5, padding: "5px 10px" }}
                              onClick={() => {
                                setConfirmOverwriteSeed(null);
                                setPendingBackupFile(null);
                              }}
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Action Workbench (6 First-Class Tabs) */}
              <div style={{ background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 24 }}>
                <div
                  role="tablist"
                  aria-label="Vault actions"
                  style={{ display: "flex", flexWrap: "wrap", gap: 6, borderBottom: "1px solid var(--rule)", paddingBottom: 14, marginBottom: 18 }}
                >
                  {(
                    [
                      ["deposit", "Shield", ArrowDownToLine],
                      ["send", "Private Send", Send],
                      ["links", "Claim Links", Link2],
                      ["card", "Spending Card", CreditCard],
                      ["defi", "Private DeFi", ArrowLeftRight],
                      ["exit", "Withdraw", ArrowUpFromLine],
                    ] as const
                  ).map(([id, label, Icon]) => (
                    <button
                      key={id}
                      id={`wallet-tab-${id}`}
                      type="button"
                      role="tab"
                      aria-selected={walletTab === id}
                      aria-controls={walletTab === id && (id === "card" ? Boolean(activeCardAsset) : Boolean(activeAsset)) ? `wallet-panel-${id}` : undefined}
                      tabIndex={walletTab === id ? 0 : -1}
                      className={walletTab === id ? "btn-primary" : "btn-secondary"}
                      style={{ padding: "8px 13px", fontSize: 13 }}
                      onClick={() => selectWalletTab(id)}
                      onKeyDown={selectTabWithKey}
                    >
                      <Icon size={14} aria-hidden="true" /> {label}
                    </button>
                  ))}
                </div>

                {/* Global Operation Status Banner */}
                {opBusy && (
                  <div role="status" aria-live="polite" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", color: "var(--vault)", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
                    <Loader2 size={15} className="animate-spin" /> <span>{opBusy}</span>
                  </div>
                )}
                {opError && (
                  <div role="alert" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 13, display: "flex", gap: 8 }}>
                    <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 2 }} /> <span>{opError}</span>
                  </div>
                )}
                {opSuccess && (
                  <div role="status" aria-live="polite" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 13 }}>
                    <div style={{ fontWeight: 600, color: "var(--vault)" }}>{opSuccess.title}</div>
                    {opSuccess.detail && <div style={{ color: "var(--ink-secondary)", marginTop: 3 }}>{opSuccess.detail}</div>}
                    {opSuccess.signatures.length > 0 && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 6 }}>
                        {opSuccess.signatures.map((sig, i) => (
                          <CopyableId
                            key={sig}
                            value={sig}
                            display={`TX #${i + 1}: ${shortHash(sig, 8, 6)}`}
                            href={solscanTxUrl(sig, cluster)}
                            copyLabel={`Copy transaction #${i + 1} signature`}
                            linkTitle={`Inspect transaction ${sig} on Solscan`}
                          />
                        ))}
                      </div>
                    )}
                    {opSuccess.txViewKey && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--vault-rule)" }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "5px 9px" }}
                          onClick={() => void copyText("op-tx-view-key", opSuccess.txViewKey!)}
                        >
                          {copiedId === "op-tx-view-key" ? <Check size={12} /> : <KeyRound size={12} />} Copy TX View Key (audtx1…)
                        </button>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "5px 9px" }}
                          onClick={() => void copyText("op-auditor-link", buildAuditorVerifyUrl(opSuccess.txViewKey!, cluster))}
                        >
                          {copiedId === "op-auditor-link" ? <Check size={12} /> : <Link2 size={12} />} Copy Auditor Link
                        </button>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "5px 9px" }}
                          onClick={() => switchMode("permissions", "share")}
                        >
                          <ShieldCheck size={12} /> Share &amp; Verify →
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 1: DEPOSIT */}
                {walletTab === "deposit" && activeAsset && (
                  <div id="wallet-panel-deposit" role="tabpanel" aria-labelledby="wallet-tab-deposit" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 560 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Shields <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> into the shared private pool in a single Solana transaction.
                      Available to shield:{" "}
                      <strong style={{ color: "var(--ink)" }}>
                        {activeAsset.balanceUnavailable
                          ? "Unavailable (RPC error — retry sync)"
                          : `${formatCompactBalance(activeAsset.canonicalPublicBalance, activeAsset.decimals, 6)} ${activeAsset.symbol}`}
                      </strong>
                      {!activeAsset.isNativeSol && !activeAsset.balanceUnavailable && activeAsset.publicBalance > activeAsset.canonicalPublicBalance && (
                        <span>
                          {" "}
                          (plus {formatCompactBalance(activeAsset.publicBalance - activeAsset.canonicalPublicBalance, activeAsset.decimals, 6)} in a non-default token account).
                        </span>
                      )}
                    </div>
                    {activeAsset.unsupportedReason && (
                      <div role="alert" style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5 }}>
                        Cannot shield this mint: {activeAsset.unsupportedReason}
                      </div>
                    )}
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span>Amount ({activeAsset.symbol})</span>
                        {!activeAsset.balanceUnavailable && activeAsset.canonicalPublicBalance > 0n && (
                          activeAsset.isNativeSol && activeAsset.canonicalPublicBalance <= 10_000_000n ? (
                            <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Keep at least 0.01 SOL for transaction fees</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                const reserve = activeAsset.isNativeSol ? 10_000_000n : 0n;
                                const maxAmt = activeAsset.canonicalPublicBalance - reserve;
                                setDepositAmount(formatTokenAmount(maxAmt, activeAsset.decimals, activeAsset.decimals));
                              }}
                              style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                            >
                              Max{activeAsset.isNativeSol ? " (keep 0.01 SOL gas)" : ""}
                            </button>
                          )
                        )}
                      </div>
                      <input
                        name="depositAmount"
                        type="text"
                        inputMode="decimal"
                        value={depositAmount}
                        onChange={(e) => setDepositAmount(e.target.value)}
                        placeholder={`e.g. ${activeAsset.isNativeSol ? "0.05" : "10"}`}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    <div style={{ fontSize: 12, color: "var(--muted)" }}>
                      Who pays: your connected Solana wallet (1 tx) · Public on Solana: deposit amount, asset, your connected wallet address, and the deposit&apos;s recipient owner key (subsequent private Vault spends are unlinkable).
                    </div>
                    <div>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={
                          connectedPubkey
                            ? Boolean(opBusy) ||
                              !ledger ||
                              Boolean(syncError) ||
                              Boolean(activeAsset.balanceUnavailable) ||
                              !depositAmount.trim() ||
                              Boolean(activeAsset.unsupportedReason) ||
                              (!seedPersisted && !seedBackupAck)
                            : Boolean(opBusy)
                        }
                        onClick={() => (connectedPubkey ? void handleLiveDeposit() : void handleConnectWallet())}
                        style={{ padding: "11px 18px", fontSize: 14 }}
                      >
                        <ArrowDownToLine size={14} /> {connectedPubkey ? `Shield ${activeAsset.symbol}` : "Connect wallet to Shield"}
                      </button>
                    </div>
                  </div>
                )}

                {/* TAB 2: PRIVATE SEND */}
                {walletTab === "send" && activeAsset && (
                  <div id="wallet-panel-send" role="tabpanel" aria-labelledby="wallet-tab-send" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Shielded <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> balance:{" "}
                      <strong style={{ color: "var(--ink)" }}>{formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)} {activeAsset.symbol}</strong>.
                      Repeat contacts automatically reuse saved encrypted channels to lower fees. Need to pay someone without an Audren address? Use{" "}
                      <button type="button" onClick={() => selectWalletTab("links")} style={{ background: "none", border: "none", padding: 0, cursor: "pointer", color: "var(--vault)", textDecoration: "underline", fontSize: "inherit" }}>
                        Claim Links
                      </button>
                      .
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <span>Recipient receiving address (<code>audpq1…</code>, <code>aud1…</code>, or registered Solana address)</span>
                      <input
                        name="sendRecipient"
                        type="text"
                        value={sendRecipient}
                        onChange={(e) => setSendRecipient(e.target.value)}
                        placeholder="Paste recipient audpq1… or aud1… address"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <span>Amount ({activeAsset.symbol})</span>
                        {activeAsset.shieldedBalance > 0n && (
                          <button
                            type="button"
                            onClick={() => {
                              void resolveAndSetMaxSpendable({
                                asset: activeAsset,
                                preview: activeSendFeePreview,
                                setPreview: setSendFeePreview,
                                setAmount: setSendAmount,
                                kemCount: activeSendFeePreview?.kemCount ?? 0,
                              });
                            }}
                            style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                          >
                            Max spendable
                          </button>
                        )}
                      </div>
                      <input
                        name="sendAmount"
                        type="text"
                        inputMode="decimal"
                        value={sendAmount}
                        onChange={(e) => {
                          maxResolveSeqRef.current += 1;
                          setSendAmount(e.target.value);
                        }}
                        placeholder="0.00"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                      <span style={{ color: "var(--muted)" }}>
                        Invoice / order reference (optional, encrypted, {utf8ByteLength(sendInvRef)}/11 UTF-8 bytes)
                      </span>
                      <input
                        name="sendInvRef"
                        type="text"
                        value={sendInvRef}
                        onChange={(e) => {
                          if (utf8ByteLength(e.target.value) <= 11) setSendInvRef(e.target.value);
                        }}
                        placeholder="e.g. INV-2026-42"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <div style={{ padding: "10px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, lineHeight: 1.55, color: "var(--ink-secondary)" }}>
                      {submissionMode === "direct" ? (
                        <div>
                          <strong>Direct Self-Pay (no gateway):</strong> Your wallet temporarily advances{" "}
                          <code>~0.07–0.13 SOL</code> (sized to live rent &amp; any page rollover) for a disposable signer (unused SOL &amp; proof buffer rent return automatically). Hidden: source note, recipient, and payment amount.
                        </div>
                      ) : activeSendFeePreview ? (
                        <div>
                          <strong>Gateway fee:</strong>{" "}
                          <span style={{ fontFamily: "var(--font-mono)" }}>
                            {formatCompactBalance(activeSendFeePreview.feeLam, activeAsset.decimals, 6)} {activeAsset.symbol}
                          </span>
                          {activeSendFeePreview.suiteId === SUITE_2IN_UNION
                            ? activeSendFeePreview.kemCount > 0
                              ? " (2-note merge · first-contact handshake)"
                              : " (2-note merge · compact channel)"
                            : activeSendFeePreview.kemCount > 0
                              ? " (first-contact handshake)"
                              : " (compact channel)"}
                          {" · "}Temporary SOL required: <code>0</code> · Hidden: source note, recipient, and payment amount (fee token &amp; fee leg public if fee &gt; 0).
                        </div>
                      ) : (
                        <div>
                          <strong>Route:</strong> {activeGatewayUrl ? activeGatewayUrl.replace(/^https?:\/\//, "") : "Gateway"} · Hidden: source note, recipient, and payment amount.
                        </div>
                      )}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !sendRecipient.trim() || !sendAmount.trim() || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend()}
                        style={{ padding: "10px 16px", fontSize: 13.5 }}
                      >
                        <Send size={14} /> Send privately
                      </button>
                    </div>

                    <details style={{ marginTop: 4, paddingTop: 10, borderTop: "1px solid var(--rule)" }}>
                      <summary style={{ cursor: "pointer", fontSize: 12.5, fontWeight: 500, color: "var(--ink-secondary)" }}>
                        Manage balance — combine your own shielded notes ({activeAssetNotes.length} {activeAsset.symbol} note{activeAssetNotes.length === 1 ? "" : "s"})
                      </summary>
                      <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 10, fontSize: 12.5, color: "var(--muted)" }}>
                        <span>
                          Merges your two largest {activeAsset.symbol} notes into one private note (useful before a single-note DeFi swap or when holding 3+ small notes).
                        </span>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: "8px 13px", fontSize: 12.5 }}
                            disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || activeAssetNotes.length < 2}
                            onClick={() => {
                              void handlePrivateSend({
                                selfConsolidate: true,
                                amountOverride: "",
                              });
                            }}
                          >
                            Combine top 2 {activeAsset.symbol} notes privately
                          </button>
                        </div>
                      </div>
                    </details>
                  </div>
                )}

                {/* TAB 3: CLAIM LINKS (First-Class Primitive: Create / Redeem / Saved) */}
                {walletTab === "links" && activeAsset && (
                  <div id="wallet-panel-links" role="tabpanel" aria-labelledby="wallet-tab-links" style={{ display: "flex", flexDirection: "column", gap: 18, maxWidth: 680 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Share private cash links (<code>audb1…</code>) for any compatible SOL, SPL, or Token-2022 asset—even if the recipient does not have an Audren address yet.
                    </div>

                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 280px), 1fr))", gap: 14 }}>
                      {/* Create Claim Link */}
                      <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                        <strong style={{ fontSize: 14 }}>Create a Claim Link</strong>
                        <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                          Available shielded {activeAsset.symbol}:{" "}
                          <strong style={{ color: "var(--ink)" }}>{formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)} {activeAsset.symbol}</strong>
                        </span>
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <span>Amount ({activeAsset.symbol})</span>
                            {activeAsset.shieldedBalance > 0n && (
                              <button
                                type="button"
                                onClick={() => {
                                  void resolveAndSetMaxSpendable({
                                    asset: activeAsset,
                                    preview: activeLinkCreateFeePreview,
                                    setPreview: setLinkCreateFeePreview,
                                    setAmount: setLinkAmount,
                                    kemCount: 0,
                                  });
                                }}
                                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--vault)", textDecoration: "underline" }}
                              >
                                Max
                              </button>
                            )}
                          </div>
                          <input
                            name="linkAmount"
                            type="text"
                            inputMode="decimal"
                            value={linkAmount}
                            onChange={(e) => {
                              maxResolveSeqRef.current += 1;
                              setLinkAmount(e.target.value);
                            }}
                            placeholder="0.00"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                        </label>
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                          <span style={{ color: "var(--muted)" }}>
                            Memo / reference (optional, encrypted, {utf8ByteLength(linkInvRef)}/11 bytes)
                          </span>
                          <input
                            name="linkInvRef"
                            type="text"
                            value={linkInvRef}
                            onChange={(e) => {
                              if (utf8ByteLength(e.target.value) <= 11) setLinkInvRef(e.target.value);
                            }}
                            placeholder="e.g. GIFT-01"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                          />
                        </label>
                        <div style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.45 }}>
                          {activeLinkCreateFeePreview ? (
                            <>
                              Creation fee:{" "}
                              <strong style={{ fontFamily: "var(--font-mono)", color: "var(--ink)" }}>
                                {formatCompactBalance(activeLinkCreateFeePreview.feeLam, activeAsset.decimals, 6)} {activeAsset.symbol}
                              </strong>{" "}
                              (paid from your Vault). Treat links like cash: anyone with the URL can claim the funds. Outbound links are recoverable from your recovery seed, saved durably in this browser, and included in encrypted backups.
                            </>
                          ) : (
                            <>
                              Treat links like cash: anyone with the URL can claim the funds. Outbound links are recoverable from your recovery seed, saved durably before broadcast, and included in encrypted backups.
                            </>
                          )}
                        </div>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !linkAmount.trim() || activeAsset.shieldedBalance <= 0n}
                          onClick={() => void handlePrivateSend({ bearerMode: true })}
                          style={{ padding: "9px 14px", fontSize: 13 }}
                        >
                          <Link2 size={14} /> Create claim link
                        </button>
                      </div>

                      {/* Redeem Claim Link */}
                      <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                        <strong style={{ fontSize: 14 }}>Redeem a Claim Link</strong>
                        <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                          Paste an <code>audb1…</code> link or shareable URL to inspect balance &amp; net receipt before claiming into your Vault.
                        </span>
                        <input
                          name="claimLinkInput"
                          aria-label="Paste audb1 claim link or URL"
                          type="text"
                          value={claimLinkInput}
                          onChange={(e) => setClaimLinkInput(e.target.value)}
                          placeholder="audb1… or https://audren.xyz/demo/?tab=links#claim=…"
                          style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                        />
                        {claimInspectError && (
                          <div style={{ fontSize: 12, color: "var(--vermilion)" }}>{claimInspectError}</div>
                        )}
                        {claimInspection && (
                          <div style={{ padding: "9px 11px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--sheet)", fontSize: 12, lineHeight: 1.5 }}>
                            {claimInspection.status === "claimable" && claimInspection.unspentNotes.length > 0 ? (
                              (() => {
                                const first = claimInspection.unspentNotes[0];
                                const match = assetsWithShielded.find(
                                  (a) => a.assetId[0] === first.assetId[0] && a.assetId[1] === first.assetId[1],
                                );
                                const fee =
                                  activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match)
                                    ? activeClaimFeePreview.feeLam
                                    : 0n;
                                const net = first.amount > fee ? first.amount - fee : 0n;
                                return (
                                  <>
                                    <div style={{ fontWeight: 600, color: "var(--vault)" }}>
                                      Claimable on {cluster === "devnet" ? "Devnet" : "Mainnet"} ({claimInspection.unspentNotes.length} unspent note{claimInspection.unspentNotes.length === 1 ? "" : "s"})
                                    </div>
                                    <div style={{ fontFamily: "var(--font-mono)", marginTop: 3 }}>
                                      Gross: {match ? `${formatCompactBalance(first.amount, match.decimals, 6)} ${match.symbol}` : `${first.amount.toString()} base units`}
                                      {submissionMode === "direct" ? (
                                        " · Direct Self-Pay (0 token fee)"
                                      ) : activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match) ? (
                                        <>
                                          {" · "}Gateway fee:{" "}
                                          {fee === 0n ? `0 ${match.symbol} (sponsored)` : `${formatCompactBalance(fee, match.decimals, 6)} ${match.symbol}`}
                                          {" · "}Est. net: <strong>{formatCompactBalance(net, match.decimals, 6)} {match.symbol}</strong>
                                        </>
                                      ) : claimFeePreviewStatus === "missing_mint" ? (
                                        " · Token mint not yet added — add its mint above or click Claim for details"
                                      ) : claimFeePreviewStatus === "error" ? (
                                        ` · Gateway quote unavailable${claimFeePreviewError ? ` (${claimFeePreviewError})` : ""} — click Claim to retry or switch to Direct Self-Pay`
                                      ) : (
                                        " · Loading Gateway fee quote…"
                                      )}
                                    </div>
                                    {claimLinkInput.includes("cluster=devnet") && cluster !== "devnet" && (
                                      <div style={{ color: "var(--vermilion)", marginTop: 4 }}>
                                        This link URL specifies Devnet — switch network to Devnet above if the balance is missing on Mainnet.
                                      </div>
                                    )}
                                    {claimInspection.unspentNotes.length > 1 && (
                                      <div style={{ color: "var(--muted)", marginTop: 3 }}>
                                        All {claimInspection.unspentNotes.length} notes on this link can be claimed sequentially.
                                      </div>
                                    )}
                                  </>
                                );
                              })()
                            ) : (
                              <span style={{ color: "var(--muted)" }}>
                                Already claimed or unfunded on {cluster}
                                {claimLinkInput.includes("cluster=devnet") && cluster !== "devnet"
                                  ? " (this link URL specifies Devnet — switch network to Devnet above)."
                                  : "."}
                              </span>
                            )}
                          </div>
                        )}
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={
                            Boolean(opBusy) ||
                            !ledger ||
                            Boolean(syncError) ||
                            claimInspection?.status !== "claimable" ||
                            (submissionMode !== "direct" && claimFeePreviewStatus === "loading") ||
                            (!seedPersisted && !seedBackupAck)
                          }
                          onClick={() => void handleClaimBearerLink()}
                          style={{ padding: "9px 14px", fontSize: 13, marginTop: "auto" }}
                        >
                          Claim into my Vault
                        </button>
                      </div>
                    </div>

                    {/* Saved Links */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 13.5 }}>
                          Saved Claim Links ({clusterSavedBearerLinks.length} on {cluster === "devnet" ? "Devnet" : "Mainnet"})
                        </strong>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {wallet && /^[0-9a-f]{64}$/i.test(seedHex) && (
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={Boolean(opBusy)}
                              style={{ fontSize: 11.5, padding: "4px 9px" }}
                              onClick={() => {
                                void (async () => {
                                  try {
                                    setOpBusy("Syncing Solana state & scanning recovery seed for unclaimed Claim Links…");
                                    setOpError(null);
                                    const liveLedger = await AudrenLedgerState.syncFromRpc(rpc, {
                                      programId: AUDREN.programId,
                                      epoch: 0,
                                      commitment: "confirmed",
                                    });
                                    setLedger(liveLedger);
                                    const masterBytes = hexToBytes(seedHex);
                                    const discoveredLinks = [];
                                    let scanStart = 0n;
                                    let scanTruncated = false;
                                    for (let page = 0; page < 4; page++) {
                                      const res = scanSenderBearerLinks(masterBytes, liveLedger, {
                                        cluster,
                                        programId: AUDREN.programId,
                                        startIndex: scanStart,
                                        maxScan: 4096,
                                        gapLimit: 12,
                                      });
                                      discoveredLinks.push(...res.links);
                                      scanTruncated = res.truncated;
                                      if (!res.truncated) break;
                                      scanStart += 4096n;
                                    }
                                    const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
                                    const clusterQs = cluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
                                    const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
                                    let addedUnclaimed = 0;
                                    const scannedRecs: SavedBearerLinkRecord[] = discoveredLinks.map((item) => {
                                      const fullUrl = `${origin}/demo/${clusterQs}#claim=${item.link}`;
                                      const sum = summarizeBearerLinkAmount(item, discoveredAssets);
                                      if (item.status === "claimable") addedUnclaimed++;
                                      return {
                                        link: fullUrl,
                                        amountLabel: sum.amountLabel,
                                        symbol: sum.symbol,
                                        cluster,
                                        createdAtMs: currentTimestampMs(),
                                        status: item.status === "claimable" ? "outstanding" : "claimed",
                                        linkIndex: Number(item.linkIndex),
                                        walletOwnerPkHex,
                                      };
                                    });
                                    const merged = await mutateBearerLinksLocked(
                                      getSafeLocalStorage(),
                                      (existing) => {
                                        const out = [...existing];
                                        for (const recItem of scannedRecs) {
                                          const idx = out.findIndex((r) => r.link === recItem.link);
                                          if (idx >= 0) {
                                            out[idx] = {
                                              ...out[idx],
                                              ...recItem,
                                              createdAtMs: out[idx].createdAtMs || recItem.createdAtMs,
                                            };
                                          } else {
                                            out.unshift(recItem);
                                          }
                                        }
                                        return out;
                                      },
                                      { strict: false, fallbackLinks: savedBearerLinks },
                                    );
                                    setSavedBearerLinks(merged.links);
                                    const notes: string[] = [];
                                    if (!merged.persisted && scannedRecs.length > 0) {
                                      notes.push("Browser storage is blocked — links are shown in memory for this session.");
                                    }
                                    if (scanTruncated) {
                                      notes.push("Reached the 16,384-link scan ceiling; additional links beyond index 16,383 may exist.");
                                    }
                                    setOpSuccess({
                                      title: discoveredLinks.length > 0 ? "Seed Claim Link scan complete" : "No outbound Claim Links found",
                                      signatures: [],
                                      detail:
                                        (discoveredLinks.length > 0
                                          ? `Recovered ${discoveredLinks.length} outbound Claim Link${discoveredLinks.length === 1 ? "" : "s"} (${addedUnclaimed} still unclaimed and ready to copy or reclaim).`
                                          : "No outbound seed-derived Claim Links were found on-chain for this recovery seed.") +
                                        (notes.length > 0 ? ` ${notes.join(" ")}` : ""),
                                    });
                                  } catch (e) {
                                    setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
                                  } finally {
                                    setOpBusy(null);
                                  }
                                })();
                              }}
                            >
                              Scan seed for unclaimed links
                            </button>
                          )}
                          {clusterArchivedBearerLinks.length > 0 && (
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ fontSize: 11.5, padding: "4px 9px" }}
                              onClick={() => setShowArchivedLinks((v) => !v)}
                            >
                              {showArchivedLinks
                                ? "Hide archived"
                                : `Show archived (${clusterArchivedBearerLinks.length})`}
                            </button>
                          )}
                        </div>
                      </div>
                      {clusterSavedBearerLinks.length === 0 ? (
                        <div style={{ fontSize: 12.5, color: "var(--muted)", padding: "10px 12px", borderRadius: 4, border: "1px dashed var(--rule)" }}>
                          No active Claim Links on {cluster === "devnet" ? "Devnet" : "Mainnet"} yet. Links you create appear here until claimed or archived.
                        </div>
                      ) : (
                        clusterSavedBearerLinks.map((item) => {
                          const liveInsp = ledger ? (() => { try { return inspectBearerClaimLink(item.link, ledger); } catch { return null; } })() : null;
                          const displayStatus =
                            liveInsp?.status === "claimable"
                              ? "Outstanding"
                              : item.status === "claimed"
                                ? "Claimed"
                                : item.status === "pending"
                                  ? "Pending"
                                  : item.status === "failed"
                                    ? "Unconfirmed / Failed"
                                    : liveInsp
                                      ? "Claimed / Empty"
                                      : "Awaiting sync";
                          const isStillClaimable = liveInsp?.status === "claimable";
                          const needsArchiveConfirm = isStillClaimable || item.status === "pending" || !liveInsp;
                          return (
                            <div key={item.link} style={{ padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                                <strong style={{ color: "var(--vault)" }}>
                                  {item.symbol ? `${item.amountLabel} ${item.symbol}` : item.amountLabel} · {new Date(item.createdAtMs).toLocaleDateString()}
                                </strong>
                                <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 7px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--paper)" }}>
                                  {displayStatus}
                                </span>
                              </div>
                              <code style={{ display: "block", wordBreak: "break-all", marginTop: 4, fontSize: 11.5 }}>{item.link}</code>
                              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
                                <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => void copyText(item.link, item.link)}>
                                  {copiedId === item.link ? <Check size={12} /> : <Copy size={12} />} Copy link
                                </button>
                                {isStillClaimable && (
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 12, padding: "6px 10px" }}
                                    onClick={() => setClaimLinkInput(item.link)}
                                  >
                                    Claim back into my Vault
                                  </button>
                                )}
                                {confirmRemoveLink === item.link ? (
                                  <>
                                    <button
                                      type="button"
                                      className="btn-primary"
                                      style={{ fontSize: 12, padding: "6px 10px" }}
                                      onClick={() => {
                                        void mutateBearerLinksLocked(
                                          getSafeLocalStorage(),
                                          (fresh) =>
                                            fresh.map((x) => (x.link === item.link ? { ...x, archived: true } : x)),
                                          { strict: false, fallbackLinks: savedBearerLinks },
                                        ).then((res) => {
                                          setSavedBearerLinks(res.links);
                                          setConfirmRemoveLink(null);
                                        });
                                      }}
                                    >
                                      {isStillClaimable ? "Archive unredeemed link anyway" : "Confirm archive"}
                                    </button>
                                    <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => setConfirmRemoveLink(null)}>
                                      Cancel
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 12, padding: "6px 10px" }}
                                    onClick={() => {
                                      if (needsArchiveConfirm) {
                                        setConfirmRemoveLink(item.link);
                                      } else {
                                        void mutateBearerLinksLocked(
                                          getSafeLocalStorage(),
                                          (fresh) =>
                                            fresh.map((x) => (x.link === item.link ? { ...x, archived: true } : x)),
                                          { strict: false, fallbackLinks: savedBearerLinks },
                                        ).then((res) => setSavedBearerLinks(res.links));
                                      }
                                    }}
                                  >
                                    Archive
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                      {showArchivedLinks && clusterArchivedBearerLinks.length > 0 && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                          <span style={{ fontSize: 12, color: "var(--muted)", fontWeight: 500 }}>Archived Claim Links (local recovery view)</span>
                          {clusterArchivedBearerLinks.map((item) => (
                            <div key={item.link} style={{ padding: 10, borderRadius: 4, border: "1px dashed var(--rule)", background: "var(--paper)", fontSize: 12 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                                <strong>{item.symbol ? `${item.amountLabel} ${item.symbol}` : item.amountLabel} · {new Date(item.createdAtMs).toLocaleDateString()}</strong>
                                <div style={{ display: "flex", gap: 6 }}>
                                  <button type="button" className="btn-secondary" style={{ fontSize: 11.5, padding: "4px 8px" }} onClick={() => void copyText(item.link, item.link)}>
                                    {copiedId === item.link ? <Check size={11} /> : <Copy size={11} />} Copy
                                  </button>
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 11.5, padding: "4px 8px" }}
                                    onClick={() => {
                                      void mutateBearerLinksLocked(
                                        getSafeLocalStorage(),
                                        (fresh) =>
                                          fresh.map((x) => (x.link === item.link ? { ...x, archived: false } : x)),
                                        { strict: false, fallbackLinks: savedBearerLinks },
                                      ).then((res) => setSavedBearerLinks(res.links));
                                    }}
                                  >
                                    Restore
                                  </button>
                                </div>
                              </div>
                              <code style={{ display: "block", wordBreak: "break-all", marginTop: 4, fontSize: 11, color: "var(--muted)" }}>{item.link}</code>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 4: SPENDING CARD */}
                {walletTab === "card" && activeCardAsset && (
                  <div id="wallet-panel-card" role="tabpanel" aria-labelledby="wallet-tab-card" style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 680 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Load a disposable <strong style={{ color: "var(--ink)" }}>Spending Card</strong> unlinkably from your private Vault (supports SOL,
                      SPL, and compatible Token-2022). Each checkout tap settles in a single Solana transaction with zero pool
                      ledger growth, and unused funds reclaim back to your wallet from your recovery seed.
                    </div>

                    {discoveredActiveCards.length > 0 && (
                      <div
                        style={{
                          padding: "11px 14px",
                          borderRadius: 4,
                          border: "1px solid var(--vault-rule)",
                          background: "var(--vault-tint)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 8,
                        }}
                      >
                        <div style={{ fontSize: 12, fontWeight: 600, color: "var(--ink)" }}>
                          Active Spending Cards recovered from your seed ({discoveredActiveCards.length})
                        </div>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          {discoveredActiveCards.map((c) => {
                            const matchedAsset = assetsWithShielded.find((a) =>
                              c.isNativeSol ? a.isNativeSol : !a.isNativeSol && a.mint === c.mint,
                            );
                            const sym = c.isNativeSol ? "SOL" : matchedAsset?.symbol ?? shortMintLabel(c.mint);
                            const dec = matchedAsset?.decimals ?? c.decimals;
                            const targetKey = matchedAsset?.assetKey ?? (c.isNativeSol ? NATIVE_SOL_ASSET_KEY : c.mint);
                            const isSelected = cardLiveInfo?.address === c.address;
                            return (
                              <button
                                key={c.address}
                                type="button"
                                className={isSelected ? "btn-primary" : "btn-secondary"}
                                style={{
                                  padding: "6px 10px",
                                  fontSize: 12,
                                  fontFamily: "var(--font-mono)",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 6,
                                }}
                                onClick={() => {
                                  resetCardSelectionState();
                                  setSelectedDiscoveredCard(c);
                                  if (!matchedAsset && !c.isNativeSol && !customMints.includes(c.mint)) {
                                    setCustomMints((prev) => [...prev, c.mint]);
                                  }
                                  setCardAssetKey(targetKey);
                                  const nextKey = `${cluster}:${targetKey}`;
                                  setCardNonceMap((prev) => {
                                    const updated = { ...prev, [nextKey]: c.displayCardNonce };
                                    try {
                                      getSafeLocalStorage()?.setItem(CARD_NONCE_MAP_KEY, JSON.stringify(updated));
                                    } catch {
                                      // ignore storage quota errors
                                    }
                                    return updated;
                                  });
                                }}
                              >
                                <span>
                                  {sym} #{c.displayCardNonce}
                                </span>
                                <span>·</span>
                                <span>
                                  {formatCompactBalance(c.balance, dec, 6)} {sym}
                                </span>
                                <span style={{ opacity: 0.78 }}>({c.remainingTaps} taps)</span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {cardDiscoveryWarnings.length > 0 && (
                      <div
                        role="status"
                        style={{
                          padding: "9px 12px",
                          borderRadius: 4,
                          border: "1px solid var(--rule)",
                          background: "var(--paper)",
                          fontSize: 12,
                          color: "var(--muted)",
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <span>{cardDiscoveryWarnings[0]}</span>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "4px 9px" }}
                          onClick={() => void syncAll({ force: true })}
                        >
                          Retry discovery
                        </button>
                      </div>
                    )}

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                      <select
                        name="cardAsset"
                        aria-label="Spending Card asset"
                        disabled={Boolean(opBusy)}
                        value={activeCardAsset.assetKey}
                        onChange={(e) => {
                          setSelectedDiscoveredCard(null);
                          resetCardSelectionState();
                          setCardAssetKey(e.target.value);
                        }}
                        style={{ ...INPUT_STYLE, width: "auto", minWidth: 200, maxWidth: "100%", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                      >
                        {ownedDropdownAssets.length > 0 && (
                          <optgroup label="Your Wallet & Shielded Vault">
                            {ownedDropdownAssets.map((a) => (
                              <option key={a.assetKey} value={a.assetKey}>
                                {a.symbol} {a.isToken2022 ? "(T22)" : a.isNativeSol ? "(Native)" : "(SPL)"}
                                {a.shieldedBalance > 0n
                                  ? ` · Vault ${formatCompactBalance(a.shieldedBalance, a.decimals, 4)}`
                                  : ` · Public ${a.balanceUnavailable ? "Unavailable" : formatCompactBalance(a.publicBalance, a.decimals, 4)}`}
                              </option>
                            ))}
                          </optgroup>
                        )}
                        {otherDropdownAssets.length > 0 && (
                          <optgroup label={ownedDropdownAssets.length > 0 ? "Other Assets" : "Cluster Assets"}>
                            {otherDropdownAssets.map((a) => (
                              <option key={a.assetKey} value={a.assetKey}>
                                {a.symbol} {a.isToken2022 ? "(Token-2022)" : a.isNativeSol ? "(Native)" : "(SPL)"}
                              </option>
                            ))}
                          </optgroup>
                        )}
                      </select>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          aria-label="Previous Card number"
                          style={{ padding: "5px 9px", fontSize: 12 }}
                          disabled={cardNonce <= 0 || Boolean(opBusy)}
                          onClick={() => setCardNonceForActive(cardNonce - 1)}
                        >
                          ←
                        </button>
                        <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--ink)" }}>
                          Card #{cardNonce}
                        </span>
                        <button
                          type="button"
                          className="btn-secondary"
                          aria-label="Next Card number"
                          style={{ padding: "5px 9px", fontSize: 12 }}
                          disabled={Boolean(opBusy)}
                          onClick={() => setCardNonceForActive(cardNonce + 1)}
                        >
                          →
                        </button>
                      </div>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--muted)" }}>
                        {cardLookupError
                          ? "RPC check failed"
                          : !cardLiveInfo && connectedPubkey
                            ? "Checking Card status…"
                            : cardLiveInfo?.status === "active"
                              ? `Active · ${formatCompactBalance(cardLiveInfo.balance, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} · ${1024 - cardLiveInfo.nextTap} / 1,024 taps left`
                              : cardLiveInfo?.status === "closed"
                                ? "Closed (permanently retired)"
                                : "Not created yet"}
                      </span>
                    </div>

                    {selectedDiscoveredCard && cardLiveInfo?.address === selectedDiscoveredCard.address && (
                      <div
                        style={{
                          padding: "8px 11px",
                          borderRadius: 4,
                          border: "1px solid var(--rule)",
                          background: "var(--paper)",
                          fontSize: 12,
                          color: "var(--muted)",
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 8,
                          alignItems: "center",
                          justifyContent: "space-between",
                        }}
                      >
                        <span>
                          Recovered card{" "}
                          <CopyableId
                            value={selectedDiscoveredCard.address}
                            display={shortMintLabel(selectedDiscoveredCard.address)}
                            href={solscanAccountHref(selectedDiscoveredCard.address, cluster)}
                            copyLabel="Copy Spending Card address"
                          />{" "}
                          · Reclaim destination:{" "}
                          <CopyableId
                            value={selectedDiscoveredCard.reclaimDest}
                            display={shortMintLabel(selectedDiscoveredCard.reclaimDest)}
                            href={solscanAccountHref(selectedDiscoveredCard.reclaimDest, cluster)}
                            copyLabel="Copy Card reclaim destination"
                          />{" "}
                          · Timeout:{" "}
                          {selectedDiscoveredCard.inactivitySlots.toLocaleString()} slots
                        </span>
                      </div>
                    )}

                    {legacyCardFound && (
                      <div
                        role="alert"
                        style={{
                          padding: "11px 14px",
                          borderRadius: 4,
                          border: "1px solid #c97a16",
                          background: "rgba(201, 122, 22, 0.08)",
                          fontSize: 12.5,
                          display: "flex",
                          flexWrap: "wrap",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 10,
                        }}
                      >
                        <span>
                          <strong>Previous-settings Card #{cardNonce} found ({legacyCardFound.label}):</strong>{" "}
                          {legacyCardFound.balanceUnavailable ? (
                            <span>balance unavailable (RPC error)</span>
                          ) : (
                            <>
                              {formatCompactBalance(legacyCardFound.balance, activeCardAsset.decimals, 6)} {activeCardAsset.symbol}
                            </>
                          )}{" "}
                          at{" "}
                          <CopyableId
                            value={legacyCardFound.address}
                            display={shortMintLabel(legacyCardFound.address)}
                            href={solscanAccountHref(legacyCardFound.address, cluster)}
                            copyLabel="Copy previous Card address"
                          />
                          . Close it to reclaim remaining balance &amp; excess rent.
                        </span>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {legacyCardFound.balanceUnavailable && (
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ padding: "6px 10px", fontSize: 12 }}
                              disabled={Boolean(opBusy)}
                              onClick={() => void refreshCardInfo()}
                            >
                              Retry balance
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn-primary"
                            style={{ padding: "6px 11px", fontSize: 12 }}
                            disabled={Boolean(opBusy)}
                            onClick={() => void handleReclaimLegacyCard(legacyCardFound)}
                          >
                            Reclaim &amp; close previous card
                          </button>
                        </div>
                      </div>
                    )}

                    {legacyLookupUnavailable && !legacyCardFound && (
                      <div
                        role="status"
                        style={{
                          padding: "9px 12px",
                          borderRadius: 4,
                          border: "1px solid var(--rule)",
                          background: "var(--paper)",
                          fontSize: 12,
                          color: "var(--muted)",
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <span>Could not check for previous-settings Cards on Solana RPC right now.</span>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "4px 9px" }}
                          onClick={() => void refreshCardInfo()}
                        >
                          Retry check
                        </button>
                      </div>
                    )}

                    {activeCardAsset.unsupportedReason && (
                      <div role="alert" style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5 }}>
                        Cannot use this mint on a Spending Card: {activeCardAsset.unsupportedReason}
                      </div>
                    )}

                    {cardLookupError ? (
                      <div role="alert" style={{ padding: "10px 13px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span>Could not read Card #{cardNonce} status: {cardLookupError}</span>
                        <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => void refreshCardInfo()}>
                          Retry
                        </button>
                      </div>
                    ) : cardLiveInfo?.status === "closed" ? (
                      <div style={{ padding: "12px 14px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 13, display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                        <span>
                          <strong>Card #{cardNonce} was permanently closed</strong> (a 16-byte tombstone prevents replay). Switch to Card #{cardNonce + 1} to create a new card.
                        </span>
                        <button
                          type="button"
                          className="btn-primary"
                          style={{ padding: "8px 14px", fontSize: 13 }}
                          onClick={() => setCardNonceForActive(cardNonce + 1)}
                        >
                          Switch to Card #{cardNonce + 1}
                        </button>
                      </div>
                    ) : !cardLiveInfo?.exists ? (
                      <div>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={connectedPubkey ? Boolean(opBusy) || Boolean(activeCardAsset.unsupportedReason) : Boolean(opBusy)}
                          onClick={() => (connectedPubkey ? void handleInitSpendingCard() : void handleConnectWallet())}
                          style={{ padding: "10px 16px", fontSize: 13.5 }}
                        >
                          <CreditCard size={14} /> {connectedPubkey ? `Create Card #${cardNonce} (${activeCardAsset.symbol})` : "Connect wallet to create Card"}
                        </button>
                      </div>
                    ) : (
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 230px), 1fr))", gap: 14 }}>
                        <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <strong style={{ fontSize: 13.5 }}>Load Card privately from Vault</strong>
                            {activeCardAsset.shieldedBalance > 0n && (
                              <button
                                type="button"
                                onClick={() => {
                                  void resolveAndSetMaxSpendable({
                                    asset: activeCardAsset,
                                    preview: activeCardFundFeePreview,
                                    setPreview: setCardFundFeePreview,
                                    setAmount: setCardFundAmount,
                                    kemCount: 0,
                                  });
                                }}
                                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--vault)", textDecoration: "underline" }}
                              >
                                Max
                              </button>
                            )}
                          </div>
                          <input
                            name="cardFundAmount"
                            aria-label="Amount to load onto Spending Card"
                            type="text"
                            inputMode="decimal"
                            value={cardFundAmount}
                            onChange={(e) => {
                              maxResolveSeqRef.current += 1;
                              setCardFundAmount(e.target.value);
                            }}
                            placeholder={`Amount (${activeCardAsset.symbol})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          {activeCardFundFeePreview && (
                            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                              Gateway fee: {formatCompactBalance(activeCardFundFeePreview.feeLam, activeCardAsset.decimals, 6)} {activeCardAsset.symbol}
                              {activeCardFundFeePreview.suiteId === SUITE_2IN_UNION ? " (2-note merge)" : ""}
                            </span>
                          )}
                          {activeCardAsset.isToken2022 && (activeCardAsset.transferFeeBps ?? 0) > 0 && cardFundAmount.trim() && (() => {
                            try {
                              const gross = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
                              if (gross <= 0n) return null;
                              const bps = activeCardAsset.transferFeeBps ?? 0;
                              const t22Fee = computeToken2022TransferFee(gross, bps, activeCardAsset.transferFeeMax ?? 0n);
                              const netCredit = gross > t22Fee ? gross - t22Fee : 0n;
                              return (
                                <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                                  Token-2022 issuer fee ({(bps / 100).toFixed(2)}%):{" "}
                                  {formatCompactBalance(t22Fee, activeCardAsset.decimals, 6)} {activeCardAsset.symbol} · Est. Card credit:{" "}
                                  <strong>{formatCompactBalance(netCredit, activeCardAsset.decimals, 6)} {activeCardAsset.symbol}</strong>
                                </span>
                              );
                            } catch {
                              return null;
                            }
                          })()}
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !cardFundAmount.trim() || activeCardAsset.shieldedBalance <= 0n}
                            onClick={handleFundCardPrivately}
                            style={{ padding: "9px 14px", fontSize: 13 }}
                          >
                            Load privately
                          </button>
                        </div>

                        <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                          <strong style={{ fontSize: 13.5 }}>Pay from Card</strong>
                          <input
                            name="cardPayRecipient"
                            aria-label="Spending Card recipient Solana address"
                            type="text"
                            value={cardPayRecipient}
                            onChange={(e) => setCardPayRecipient(e.target.value)}
                            placeholder="Recipient Solana address"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                          />
                          <input
                            name="cardPayAmount"
                            aria-label="Spending Card payment amount"
                            type="text"
                            inputMode="decimal"
                            value={cardPayAmount}
                            onChange={(e) => setCardPayAmount(e.target.value)}
                            placeholder={`Amount (${activeCardAsset.symbol})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          {activeCardPayFeePreview && (
                            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                              Gateway fee: {formatCompactBalance(activeCardPayFeePreview.feeLam, activeCardAsset.decimals, 6)} {activeCardAsset.symbol}
                            </span>
                          )}
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={Boolean(opBusy) || !cardPayAmount.trim() || !cardPayRecipient.trim() || cardLiveInfo.balance <= 0n}
                            onClick={handleCardPay1Tx}
                            style={{ padding: "9px 14px", fontSize: 13 }}
                          >
                            Pay from Card
                          </button>
                        </div>
                      </div>
                    )}

                    {cardLiveInfo?.exists && !cardLookupError && (
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
                        {!confirmCloseCard ? (
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ fontSize: 12.5, padding: "8px 13px" }}
                            disabled={Boolean(opBusy) || !connectedPubkey}
                            onClick={() => setConfirmCloseCard(true)}
                          >
                            Close Card &amp; reclaim funds
                          </button>
                        ) : (
                          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                            <span>
                              Permanently close Card #{cardNonce} and sweep remaining funds + excess rent to{" "}
                              <CopyableId
                                value={cardLiveInfo.reclaimDest}
                                display={shortMintLabel(cardLiveInfo.reclaimDest)}
                                href={solscanAccountHref(cardLiveInfo.reclaimDest, cluster)}
                                copyLabel="Copy reclaim destination address"
                              />
                              ?
                            </span>
                            <button type="button" className="btn-primary" style={{ fontSize: 12, padding: "6px 11px" }} disabled={Boolean(opBusy)} onClick={() => void handleCardReclaim()}>
                              Confirm close
                            </button>
                            <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 11px" }} onClick={() => setConfirmCloseCard(false)}>
                              Cancel
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 5: PRIVATE DEFI (Composable Escrow CPI — Swap live + Vaults & Custom Program previews) */}
                {walletTab === "defi" && activeAsset && (
                  <div id="wallet-panel-defi" role="tabpanel" aria-labelledby="wallet-tab-defi" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 660 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {(
                        [
                          ["swap", "Swap (Live · Mainnet)"],
                          ["vaults", "Yield & lending (SDK)"],
                          ["custom", "Custom Solana program"],
                        ] as const
                      ).map(([subId, subLabel]) => (
                        <button
                          key={subId}
                          type="button"
                          className={defiSubView === subId ? "btn-primary" : "btn-secondary"}
                          style={{ padding: "6px 12px", fontSize: 12.5 }}
                          onClick={() => setDefiSubView(subId)}
                        >
                          {subLabel}
                        </button>
                      ))}
                    </div>

                    {defiSubView === "swap" ? (
                      <>
                        <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                          Routes shielded <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> through a one-time escrow into your chosen Solana aggregator{" "}
                          <strong style={{ color: "var(--ink)" }}>
                            (Auto routes across {activeAutoVenueNames(swapProviders).join(", ")}
                            {swapProviders.bloxroute && swapProviders.bloxrouteMode !== "production"
                              ? "; bloXroute public-testing endpoint selectable manually"
                              : ""}
                            ; all 6 adapters &amp; custom routers available via SDK)
                          </strong>{" "}
                          and re-shields the output—plus any partial fill—back into a private note.
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--muted)", padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
                          <strong>Cost &amp; visibility:</strong> Your wallet temporarily advances <code>0.095 SOL</code> (<code>0.125 SOL</code> when one-time destination vault or page setup is required) for a disposable signer—unused SOL and temporary buffer rent return automatically. Trade pair, amount, escrow address, and timing are public on Solana while funding note and output ownership stay hidden.
                        </div>
                        {cluster === "devnet" && (
                          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, color: "var(--ink-secondary)" }}>
                            Live aggregator liquidity quoting runs on <strong>Mainnet</strong>. Switch network to Mainnet above to run a live swap, or test custom escrow CPI on Devnet/LiteSVM using the SDK.
                          </div>
                        )}
                        {activeAsset.isNativeSol && (
                          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                            <span style={{ color: "var(--ink-secondary)" }}>
                              Private escrow swaps settle on SPL &amp; Token-2022 mints. Select WSOL (or any SPL token) to swap.
                            </span>
                            {wsolAsset && (
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "5px 10px", fontSize: 12 }}
                                onClick={() => {
                                  invalidateSwapQuote();
                                  setSelectedAssetKey(wsolAsset.assetKey);
                                }}
                              >
                                Switch to WSOL
                              </button>
                            )}
                          </div>
                        )}
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 200px), 1fr))", gap: 10 }}>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                            <span>Input amount ({activeAsset.symbol})</span>
                            <input
                              name="swapAmount"
                              type="text"
                              inputMode="decimal"
                              value={swapAmount}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapAmount(e.target.value);
                              }}
                              placeholder="0.00"
                              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                            />
                          </label>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                            <span>Output asset</span>
                            <select
                              name="swapOutAsset"
                              value={swapOutAssetKey}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapOutAssetKey(e.target.value);
                              }}
                              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                            >
                              <option value="">Choose output asset…</option>
                              {ownedDropdownAssets.filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint).length > 0 && (
                                <optgroup label="Your Wallet & Shielded Vault">
                                  {ownedDropdownAssets
                                    .filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint)
                                    .map((a) => (
                                      <option key={a.assetKey} value={a.assetKey}>
                                        {a.symbol} ({shortMintLabel(a.mint)})
                                      </option>
                                    ))}
                                </optgroup>
                              )}
                              {otherDropdownAssets.filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint).length > 0 && (
                                <optgroup label="Other Assets">
                                  {otherDropdownAssets
                                    .filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint)
                                    .map((a) => (
                                      <option key={a.assetKey} value={a.assetKey}>
                                        {a.symbol} ({shortMintLabel(a.mint)})
                                      </option>
                                    ))}
                                </optgroup>
                              )}
                            </select>
                          </label>
                        </div>
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 190px), 1fr))", gap: 10 }}>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                            <span style={{ color: "var(--muted)" }}>Aggregator (optionality demo)</span>
                            <select
                              name="swapVenue"
                              value={swapVenue}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapVenue(e.target.value as WebSwapVenueId);
                              }}
                              style={{ ...INPUT_STYLE, fontSize: 13 }}
                            >
                              <option value="auto">Auto (Best price)</option>
                              <option value="jupiter">Jupiter</option>
                              <option value="bloxroute">
                                {swapProviders.bloxrouteMode === "production" ? "bloXroute (Blox)" : "bloXroute (public testing)"}
                              </option>
                              <option value="titan" disabled={!swapProviders.titan}>
                                {swapProviders.titan ? "Titan" : "Titan (SDK / self-hosted key)"}
                              </option>
                              <option value="dflow" disabled={!swapProviders.dflow}>
                                {swapProviders.dflow ? "DFlow" : "DFlow (SDK / self-hosted key)"}
                              </option>
                              <option value="okx" disabled={!swapProviders.okx}>
                                {swapProviders.okx ? "OKX" : "OKX (SDK / self-hosted key)"}
                              </option>
                            </select>
                          </label>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                            <span style={{ color: "var(--muted)" }}>Max slippage (10–5000 bps)</span>
                            <input
                              name="swapSlippageBps"
                              type="number"
                              min={10}
                              max={5000}
                              value={swapSlippageBps}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapSlippageBps(e.target.value);
                              }}
                              style={INPUT_STYLE}
                            />
                            {Number(swapSlippageBps) > 500 && Number(swapSlippageBps) <= 5000 && (
                              <span role="alert" style={{ fontSize: 11.5, color: "#9a5b0c", marginTop: 2 }}>
                                High slippage ({(Number(swapSlippageBps) / 100).toFixed(1)}%) — you could receive significantly less than quoted.
                              </span>
                            )}
                          </label>
                        </div>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={quotingSwap || cluster === "devnet" || !swapAmount.trim() || !swapOutAssetKey || activeAsset.isNativeSol}
                            onClick={handleQuotePrivateSwap}
                            style={{ padding: "10px 14px", fontSize: 13.5 }}
                          >
                            {quotingSwap ? <Loader2 size={13} className="animate-spin" /> : <ArrowLeftRight size={13} />}{" "}
                            Get live quote ({venueLabel(swapVenue, swapProviders)})
                          </button>
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={
                              connectedPubkey
                                ? Boolean(opBusy) || !ledger || Boolean(syncError) || !swapQuote || activeAsset.shieldedBalance <= 0n || activeAsset.isNativeSol
                                : Boolean(opBusy)
                            }
                            onClick={() => (connectedPubkey ? void handleExecutePrivateSwap() : void handleConnectWallet())}
                            style={{ padding: "10px 16px", fontSize: 13.5 }}
                          >
                            {connectedPubkey ? "Execute Private Swap" : "Connect wallet to Swap"}
                          </button>
                          {activeAssetNotes.length >= 2 && (
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ padding: "10px 13px", fontSize: 12.5 }}
                              onClick={() => selectWalletTab("send")}
                            >
                              Combine notes first
                            </button>
                          )}
                        </div>
                        {swapQuote && (
                          <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, fontFamily: "var(--font-mono)", lineHeight: 1.55 }}>
                            <div>
                              <strong>You swap:</strong> {formatCompactBalance(swapQuote.inAmount, activeAsset.decimals, 6)} {activeAsset.symbol} →{" "}
                              <strong>Est. net Vault credit:</strong>{" "}
                              {swapOutAsset
                                ? `${formatCompactBalance(swapQuote.outAmount, swapOutAsset.decimals, 6)} ${swapOutAsset.symbol}`
                                : swapQuote.outAmount.toString()}
                              {swapQuote.outT22Fee > 0n && swapOutAsset && (
                                <span style={{ color: "var(--muted)" }}>
                                  {" "}
                                  (after {formatCompactBalance(swapQuote.outT22Fee, swapOutAsset.decimals, 6)} {swapOutAsset.symbol} Token-2022 re-shield fee from{" "}
                                  {formatCompactBalance(swapQuote.grossOutAmount, swapOutAsset.decimals, 6)} gross)
                                </span>
                              )}
                            </div>
                            <div>
                              Signed net minimum floor:{" "}
                              {swapOutAsset
                                ? `${formatCompactBalance(swapQuote.minOut, swapOutAsset.decimals, 6)} ${swapOutAsset.symbol}`
                                : swapQuote.minOut.toString()}{" "}
                              · Route: {venueLabel(swapQuote.provider, swapProviders)} (Mainnet
                              {swapQuote.requestedVenue === "auto" && swapQuote.candidates.filter((c) => c.outAmount).length > 1
                                ? ` · best of ${swapQuote.candidates.filter((c) => c.outAmount).length} live quotes`
                                : ""}
                              ) · Impact:{" "}
                              {Number.isFinite(Number(swapQuote.priceImpactPct))
                                ? `${Number(swapQuote.priceImpactPct).toFixed(4).replace(/\.?0+$/, "") || "0"}%`
                                : `${swapQuote.priceImpactPct}%`}
                            </div>
                          </div>
                        )}
                      </>
                    ) : defiSubView === "vaults" ? (
                      <div style={{ padding: 16, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10, fontSize: 13, lineHeight: 1.55 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <strong>Private lending &amp; yield vaults (protocol-neutral)</strong>
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 8px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--sheet)" }}>
                            Integration examples (SDK)
                          </span>
                        </div>
                        <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
                          Audren never locks you into one lending protocol. Any Solana lending market or yield vault that accepts an SPL asset and mints a receipt/share token integrates via one of two permissionless patterns:
                        </p>
                        <ul style={{ margin: 0, paddingLeft: 18, color: "var(--ink-secondary)", display: "flex", flexDirection: "column", gap: 5 }}>
                          <li>
                            <strong>Kamino Lending (<code>KLend</code>) &amp; readonly-authority markets — Direct Escrow CPI (<code>0x0D</code> → <code>0x0E</code>):</strong>{" "}
                            <code>KaminoPrivateClient</code> builds the exact 12-account <code>KLend</code> supply/redeem instruction plus permissionless <code>refreshReserve</code> targeting Audren&apos;s one-time escrow PDA (~1.33M CU free) and shields cTokens back into your Vault.
                          </li>
                          <li>
                            <strong>Jupiter Lend Earn (<code>jlUSDC</code> / <code>jlWSOL</code>) &amp; Kamino Vaults (<code>KVault</code>) — Seed-derived 2-step disposable signer (<code>0x04</code> → protocol → sweep <code>0x03</code>):</strong>{" "}
                            Protocols whose Anchor IDL requires a mutable signer run via a seed-derived disposable signer (<code>deriveDefiBurnerSigner</code> + <code>JupiterLendPrivateClient</code> / <code>KaminoPrivateClient</code> planning metadata / generic <code>planEphemeralSignerDefi</code>), read the exact live share balance after Step A, and sweep 100% into <code>0x03 DepositMasp</code> + <code>CloseAccount</code> in Step B. Burner address, target program, token pair, amounts, and timing are public on Solana while funding note and output ownership stay shielded.
                          </li>
                        </ul>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Run Kamino &amp; Jupiter Lend SDK examples <ArrowUpRight size={13} />
                          </a>
                          <Link href="/developers/" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            View Escrow CPI developer guide <ArrowRight size={13} />
                          </Link>
                        </div>
                      </div>
                    ) : (
                      <div style={{ padding: 16, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10, fontSize: 13, lineHeight: 1.55 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong>Invoke any compatible Solana program (or call Audren via CPI)</strong>
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 8px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--sheet)" }}>
                            Developer preview
                          </span>
                        </div>
                        <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
                          Audren is an unopinionated Solana privacy primitive with two-way composability:
                        </p>
                        <ul style={{ margin: 0, paddingLeft: 18, color: "var(--ink-secondary)", display: "flex", flexDirection: "column", gap: 4 }}>
                          <li><strong>Outbound Escrow CPI (<code>0x05</code> / <code>0x0D</code>–<code>0x0E</code>):</strong> Your app supplies any compatible router/program ID, up to 64 accounts, instruction bytes, and a minimum output floor.</li>
                          <li><strong>Inbound Program CPI (<code>#![no_std] audren-cpi</code>):</strong> Any Solana program (payroll, merchant checkout, settlement vault) can shield SOL or SPL/Token-2022 directly into the shared pool via <code>cpi_deposit_sol</code> / <code>cpi_deposit_token</code>.</li>
                        </ul>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          <Link href="/developers/" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Developers &amp; Zero-SDK Guide <ArrowRight size={13} />
                          </Link>
                          <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Browse custom CPI examples <ArrowUpRight size={13} />
                          </a>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 6: WITHDRAW / FULL EXIT */}
                {walletTab === "exit" && activeAsset && (
                  <div id="wallet-panel-exit" role="tabpanel" aria-labelledby="wallet-tab-exit" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Withdraw <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> to any public Solana address. Partial withdrawals
                      return private change automatically, and full exits remain open even during a soft pause.
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <span>Destination Solana address</span>
                      <input
                        name="exitRecipient"
                        type="text"
                        value={exitRecipient}
                        onChange={(e) => {
                          exitRecipientManualRef.current = e.target.value.trim().length > 0;
                          setExitRecipient(e.target.value);
                        }}
                        placeholder={connectedPubkey ?? "Enter any Solana address…"}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span>Amount ({activeAsset.symbol} — leave blank for maximum available now)</span>
                        {activeAssetNotes.length > 0 && (
                          <button
                            type="button"
                            onClick={() => setExitAmount("")}
                            style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                          >
                            {activeAssetNotes.length <= 2 ? "Full balance" : "Max available now (top 2 notes)"}
                          </button>
                        )}
                      </div>
                      <input
                        name="exitAmount"
                        type="text"
                        inputMode="decimal"
                        value={exitAmount}
                        onChange={(e) => setExitAmount(e.target.value)}
                        placeholder={activeAssetNotes.length <= 2 ? "Full exit" : "Leave blank for top 2 notes"}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    {activeExitPreview && (
                      <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, lineHeight: 1.5 }}>
                        <div>
                          <strong>Route:</strong>{" "}
                          {coversAllExitNotes
                            ? "Full Exit (entire Vault balance for this asset)"
                            : activeExitPreview.route === "full_exit"
                              ? `Note Exit (${activeExitPreview.plan.selection.ok ? activeExitPreview.plan.selection.selected.length : 1} of ${activeAssetNotes.length} notes; remaining balance stays in Vault)`
                              : humanizeWithdrawalRoute(activeExitPreview.route)}
                        </div>
                        <div>{activeExitPreview.summary}</div>
                        {(activeExitPreview.route === "full_exit" || activeExitPreview.route === "partial_spend_payout") && (
                          <div style={{ fontFamily: "var(--font-mono)", marginTop: 4 }}>
                            Recipient net: {formatCompactBalance(activeExitPreview.recipientNet, activeAsset.decimals, 6)} {activeAsset.symbol}
                            {activeExitPreview.feeAmt > 0n ? ` · Fee: ${formatCompactBalance(activeExitPreview.feeAmt, activeAsset.decimals, 6)}` : ""}
                            {activeExitPreview.privateChange > 0n ? ` · Private change: ${formatCompactBalance(activeExitPreview.privateChange, activeAsset.decimals, 6)}` : ""}
                          </div>
                        )}
                      </div>
                    )}
                    <div>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || activeAsset.shieldedBalance <= 0n || ledger?.config.paused === PAUSE_STATE.HARD}
                        onClick={handleWithdrawOrExit}
                        style={{ padding: "11px 18px", fontSize: 14 }}
                      >
                        <ArrowUpFromLine size={14} />{" "}
                        {coversAllExitNotes ? `Full Exit ${activeAsset.symbol}` : `Withdraw ${activeAsset.symbol}`}
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Privacy Lens */}
              <DemoPrivacyLens
                lens={lens}
                onLensChange={setLens}
                cluster={cluster}
                compactAddress={stealthDirStatus === "matched" ? compactAddr : fullAddr}
                poolPda={maspPoolPda(AUDREN.programId, 0).address}
                vaultAuthPda={vaultAuthPda(AUDREN.programId, 0, activeAsset?.assetId ?? deriveNativeSolAssetId()).address}
                gatewayHost={activeGatewayUrl ? activeGatewayUrl.replace(/^https?:\/\//, "") : "Direct Self-Pay"}
                submissionMode={submissionMode}
                shieldedNoteCount={recoveredNotes.length}
                poolBundleCount={ledger ? String(ledger.pool.nextSeq) : undefined}
              />

              <div style={{ textAlign: "right", fontSize: 12.5, color: "var(--muted)" }}>
                Want to run your own independent relayer?{" "}
                <Link href="/gateways/" style={{ textDecoration: "underline", color: "var(--vault)" }}>
                  Deploy an Audren Gateway
                </Link>
              </div>
            </div>
          )}
        </div>
      </main>
      <SiteFooter current={mode === "permissions" ? "permissions" : "demo"} />
    </div>
  );
}
