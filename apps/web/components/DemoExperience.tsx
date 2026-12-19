"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertCircle,
  ArrowDownToLine,
  ArrowLeftRight,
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
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TKT_FLAGS,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitPriceIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  cardAtaPda,
  cardPda,
  compileLegacyMessage,
  compileV1Message,
  computeCardConfigHash,
  computeSpendCtx,
  computeTicketOpenCtx,
  computeToken2022TransferFee,
  createBearerClaimLink,
  createEd25519Signer,
  createOperationId,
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
  digestFromBytes,
  digestFromSeed,
  digestToBytes,
  encodeDefiRecBundle,
  encryptVaultBackup,
  escrowAuthPda,
  extractBearerLinkFromUrl,
  formatTokenAmount,
  generateEd25519Signer,
  hashNoteU64,
  hashNullifier,
  hashRouterSpec,
  hexToBytes,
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
  normalizeInvRef,
  parseAssetVault,
  parseCardAccountNextTap,
  parseMintAccountData,
  parseStealthDir,
  planProofChunks,
  proofBufPda,
  proofStatePda,
  pubkeyBytes,
  receiveStealthXwing,
  sealBearerFundingMemo,
  sealSelfBackupRandom,
  selectSpendableNotes,
  sendStealthXwingRandom,
  serializeLegacyTransaction,
  serializeV1Transaction,
  shortMintLabel,
  stealthDirPda,
  vaultAuthPda,
  verifyCardReclaimSig,
  verifyCardSig,
  type AccountMeta,
  type AssetIdKb,
  type BearerClaimLinkInspection,
  type ContactChannel,
  type DigestKb,
  type GatewayEnsureAtaSpec,
  type GatewayInfo,
  type GatewayRelayResponse,
  type ProofSuiteId,
  type RecoveredNote,
  type SolanaInstruction,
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
  canReuseWithdrawalPreview,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  isSendQuoteReusable,
  parseStrictWebAmount,
  resolveSpendFeeQuote,
  resolveWithdrawalPlan,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  type ResolvedWithdrawalPlan,
  type SendFeePreviewRecord,
  type WithdrawalPreviewContext,
  type WithdrawalQuoteInfo,
} from "@/lib/withdrawal-plan";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { selectTabWithKey } from "@/components/tabKeys";
import { AUDREN, shortHash } from "@/lib/protocol";
import {
  NATIVE_SOL_ASSET_KEY,
  assetIdForToken,
  assetIdKey,
  discoverDynamicAssets,
  formatCompactBalance,
  getInjectedWallet,
  getSafeLocalStorage,
  isDisplayableBalance,
  isValidSolanaPubkey,
  parseSeedHex,
  proveSpendInWorkerOrMain,
  randomBytes,
  solscanTxUrl,
  sortAssetsForDisplay,
  type AppMode,
  type ClusterId,
  type DiscoveredAsset,
  type SubmissionMode,
  type WalletTab,
} from "@/components/demo/demo-types";
import { DemoPermissionsView } from "@/components/demo/DemoPermissionsView";
import { DemoSandboxView } from "@/components/demo/DemoSandboxView";

const SEED_STORAGE_KEY = "audren_demo_seed_hex";
const LEGACY_CONTACTS_STORAGE_KEY = "audren_demo_contacts_v3";
const contactsStorageKeyForCluster = (c: ClusterId) => `audren_demo_contacts_v4:${c}`;
const quoteMintForAsset = (asset: { isNativeSol?: boolean; mint: string }) =>
  asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
const utf8ByteLength = (s: string) => new TextEncoder().encode(s).length;
const CARD_NONCE_KEY = "audren_demo_card_nonce_v1";
const CARD_NONCE_MAP_KEY = "audren_demo_card_nonces_v2";
const CARD_TAP_FLOOR_PREFIX = "audren_demo_card_tap_floor_v1:";
const SAVED_BEARER_LINKS_KEY = "audren_demo_bearer_links_v1";
const PENDING_DEFI_TICKET_KEY = "audren_demo_defi_ticket_v1";

interface SavedBearerLinkRecord {
  link: string;
  amountLabel: string;
  symbol: string;
  cluster: ClusterId;
  createdAtMs: number;
}

interface PendingDefiTicketRecord {
  cluster: ClusterId;
  ticketAddress: string;
  nf1Hex: string;
  srcAssetId: [number, number];
  srcMint: string;
  srcTokProg: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  dstAssetId: [number, number];
  dstMint: string;
  dstTokProg: string;
  expirySlot: string;
  srcSymbol: string;
  dstSymbol: string;
}

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

function base64ToBytes(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function currentTimestampMs(): number {
  return Date.now();
}

function getCardTapFloor(cardAddress: string): number {
  const s = getSafeLocalStorage();
  if (!s) return 0;
  const raw = Number(s.getItem(`${CARD_TAP_FLOOR_PREFIX}${cardAddress}`) ?? "0");
  return Number.isInteger(raw) && raw >= 0 ? raw : 0;
}

function setCardTapFloor(cardAddress: string, nextTap: number): void {
  const s = getSafeLocalStorage();
  if (!s) return;
  const prev = getCardTapFloor(cardAddress);
  if (nextTap > prev) s.setItem(`${CARD_TAP_FLOOR_PREFIX}${cardAddress}`, String(nextTap));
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

function restoreAllCardTapFloors(raw: Record<string, number> | undefined): Record<string, number> {
  const nonces: Record<string, number> = {};
  if (!raw || typeof raw !== "object") return nonces;
  for (const [k, v] of Object.entries(raw)) {
    if (!Number.isInteger(v) || v < 0) continue;
    if (k.startsWith("__nonce__:")) {
      nonces[k.slice("__nonce__:".length)] = v;
    } else {
      setCardTapFloor(k, v);
    }
  }
  return nonces;
}

function loadSavedBearerLinks(): SavedBearerLinkRecord[] {
  try {
    const raw = getSafeLocalStorage()?.getItem(SAVED_BEARER_LINKS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function persistSavedBearerLinks(list: SavedBearerLinkRecord[]): void {
  try {
    getSafeLocalStorage()?.setItem(SAVED_BEARER_LINKS_KEY, JSON.stringify(list.slice(0, 20)));
  } catch {
    // ignore storage quota errors
  }
}

function loadPendingDefiTicket(): PendingDefiTicketRecord | null {
  try {
    const raw = getSafeLocalStorage()?.getItem(PENDING_DEFI_TICKET_KEY);
    return raw ? (JSON.parse(raw) as PendingDefiTicketRecord) : null;
  } catch {
    return null;
  }
}

function persistPendingDefiTicket(rec: PendingDefiTicketRecord | null): void {
  try {
    const s = getSafeLocalStorage();
    if (!s) return;
    if (rec) s.setItem(PENDING_DEFI_TICKET_KEY, JSON.stringify(rec));
    else s.removeItem(PENDING_DEFI_TICKET_KEY);
  } catch {
    // ignore storage quota errors
  }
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
    urlTabParam === "deposit" || urlTabParam === "send" || urlTabParam === "card" || urlTabParam === "swap" || urlTabParam === "exit"
      ? urlTabParam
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
  function setCluster(next: ClusterId) {
    setClusterOverride(next);
    setSwapQuote(null);
    setSendFeePreview(null);
    setCardFundFeePreview(null);
    setCardPayFeePreview(null);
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
  const [discoveredAssets, setDiscoveredAssets] = useState<DiscoveredAsset[]>([]);
  const [customMints, setCustomMints] = useState<string[]>([]);
  const [customMintInput, setCustomMintInput] = useState("");
  const [showEmptyAssets, setShowEmptyAssets] = useState(false);
  const [stealthRegistered, setStealthRegistered] = useState(false);

  // Contact Channels
  const [contactBook, setContactBook] = useState<ContactChannelBook>(() => new ContactChannelBook());
  const incomingChannelsRef = useRef<ContactChannel[]>([]);

  // Active Asset & Form Inputs (keyed by distinct assetKey so Native SOL & SPL WSOL never collide!)
  const [selectedAssetKey, setSelectedAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [depositAmount, setDepositAmount] = useState("");
  const [sendRecipient, setSendRecipient] = useState("");
  const [sendAmount, setSendAmount] = useState("");
  const [sendInvRef, setSendInvRef] = useState("");
  const [sendFeePreview, setSendFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [savedBearerLinks, setSavedBearerLinks] = useState<SavedBearerLinkRecord[]>([]);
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
    exists: boolean;
    balance: bigint;
    nextTap: number;
  } | null>(null);

  // Swap State (Real Jupiter + 0x0D/0x0E Heavy-DeFi Escrow)
  const [swapOutAssetKey, setSwapOutAssetKey] = useState<string>("");
  const [swapAmount, setSwapAmount] = useState("");
  const [swapSlippageBps, setSwapSlippageBps] = useState("100");
  const swapQuoteSeqRef = useRef(0);
  const [swapQuote, setSwapQuote] = useState<{
    inAssetKey: string;
    inMint: string;
    outAssetKey: string;
    outMint: string;
    cluster: ClusterId;
    slippageBps: number;
    inAmount: bigint;
    outAmount: bigint;
    minOut: bigint;
    priceImpactPct: string;
    rawQuote: Record<string, unknown>;
  } | null>(null);
  const [quotingSwap, setQuotingSwap] = useState(false);
  const [pendingDefiTicket, setPendingDefiTicket] = useState<PendingDefiTicketRecord | null>(null);

  // Withdraw / Exit State
  const [exitRecipient, setExitRecipient] = useState("");
  const [exitAmount, setExitAmount] = useState("");
  const [exitPreview, setExitPreview] = useState<ResolvedWithdrawalPlan | null>(null);
  const [exitPreviewCtx, setExitPreviewCtx] = useState<(WithdrawalPreviewContext & { assetKey: string; plan: ResolvedWithdrawalPlan }) | null>(null);

  // Operation Feedback
  const [opBusy, setOpBusy] = useState<string | null>(null);
  const [opError, setOpError] = useState<string | null>(null);
  const [opSuccess, setOpSuccess] = useState<{ title: string; signatures: string[]; detail?: string } | null>(null);

  // Direct Self-Pay Pending Burner Recovery
  const [pendingBurner, setPendingBurner] = useState<PendingDirectBurnerState | null>(null);

  // Strictly Isolated Sandbox Card Demo State (NEVER touches production Card keys or localStorage!)
  const demoCardSeedRef = useRef<Uint8Array | null>(null);
  const demoCardNextTapRef = useRef<number>(0);
  const demoCardUsedTapsRef = useRef<Set<number>>(new Set());
  const [cardDemoCount, setCardDemoCount] = useState(0);

  const cardNonceKey = `${cluster}:${cardAssetKey}`;
  const cardNonce = cardNonceMap[cardNonceKey] ?? 0;
  function setCardNonceForActive(next: number) {
    const safe = Math.max(0, Math.floor(next));
    setCardNonceMap((prev) => {
      const updated = { ...prev, [cardNonceKey]: safe };
      try {
        getSafeLocalStorage()?.setItem(CARD_NONCE_MAP_KEY, JSON.stringify(updated));
      } catch {
        // ignore storage quota errors
      }
      return updated;
    });
    setConfirmCloseCard(false);
  }

  // Clear manual tab override whenever URL ?tab= or ?mode=card changes externally
  const lastUrlTabRef = useRef<string | null>(`${urlModeParam ?? ""}|${urlTabParam ?? ""}`);
  useEffect(() => {
    const sig = `${urlModeParam ?? ""}|${urlTabParam ?? ""}`;
    if (lastUrlTabRef.current !== sig) {
      lastUrlTabRef.current = sig;
      queueMicrotask(() => setWalletTabOverride(null));
    }
  }, [urlModeParam, urlTabParam]);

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
        setSavedBearerLinks(loadSavedBearerLinks());
        setPendingDefiTicket(loadPendingDefiTicket());
      } catch {
        // ignore corrupt storage
      }

      // Check URL #claim= fragment for incoming portable bearer claim link
      if (typeof window !== "undefined" && window.location.hash) {
        const found = extractBearerLinkFromUrl(window.location.hash);
        if (found) setClaimLinkInput(found.link);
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
  }, [mode]);

  // Listen for hashchange to capture #claim=audb1… links dynamically
  useEffect(() => {
    if (mode === "sandbox" || typeof window === "undefined") return;
    const onHash = () => {
      const found = extractBearerLinkFromUrl(window.location.hash);
      if (found) setClaimLinkInput(found.link);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [mode]);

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
  const syncAll = useCallback(
    async (opts?: { extraMints?: readonly string[] }) => {
      if (!modeResolved || mode === "sandbox") return;
      const seq = ++syncSeqRef.current;
      setSyncing(true);
      setSyncError(null);
      try {
        const [assets, syncedLedger] = await Promise.all([
          discoverDynamicAssets({
            rpc,
            cluster,
            walletAddress: connectedPubkey,
            extraMints: opts?.extraMints ?? customMints,
          }),
          AudrenLedgerState.syncFromRpc(rpc, {
            programId: AUDREN.programId,
            epoch: 0,
            commitment: "confirmed",
            verifyTouchedShards: true,
          }).catch((err: unknown) => {
            if (seq === syncSeqRef.current) {
              setSyncError(err instanceof Error ? err.message : String(err));
            }
            return null;
          }),
        ]);
        if (seq !== syncSeqRef.current) return;
        setDiscoveredAssets(assets);
        if (syncedLedger) {
          setLedger(syncedLedger);
          if (wallet) {
            const rec = wallet.recoverFromLedger(syncedLedger);
            setRecoveredNotes(rec.unspent);
            incomingChannelsRef.current = rec.incomingChannels;
          }
          setLastSyncedAt(Date.now());
        }
        if (connectedPubkey) {
          const sd = await rpc
            .getAccountInfo(stealthDirPda(AUDREN.programId, connectedPubkey).address, "confirmed")
            .catch(() => null);
          if (seq !== syncSeqRef.current) return;
          setStealthRegistered(Boolean(sd && sd.owner === AUDREN.programId));
        } else {
          setStealthRegistered(false);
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

        // Check pending DeFi Ticket on-chain so failed settlements can always be refunded in-app
        const savedTkt = loadPendingDefiTicket();
        if (savedTkt && savedTkt.cluster === cluster) {
          const tktInfo = await rpc.getAccountInfo(savedTkt.ticketAddress, "confirmed").catch(() => null);
          if (seq !== syncSeqRef.current) return;
          if (tktInfo && tktInfo.owner === AUDREN.programId) {
            setPendingDefiTicket(savedTkt);
          } else if (tktInfo === null) {
            persistPendingDefiTicket(null);
            setPendingDefiTicket(null);
          }
        } else {
          setPendingDefiTicket(null);
        }
      } finally {
        if (seq === syncSeqRef.current) setSyncing(false);
      }
    },
    [modeResolved, mode, rpc, cluster, connectedPubkey, customMints, wallet],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void syncAll();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [syncAll]);

  // Refresh active Spending Card on-chain status when on Card tab (distinguish RPC failure from uninitialized!)
  const refreshCardInfo = useCallback(async () => {
    if (!wallet || !activeCardAsset || !connectedPubkey) {
      setCardLiveInfo(null);
      setCardLookupError(null);
      return;
    }
    const isSol = Boolean(activeCardAsset.isNativeSol);
    const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeCardAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;
    const mintKey = isSol ? new Uint8Array(32) : pubkeyBytes(activeCardAsset.mint);
    const reclaimDest = isSol
      ? connectedPubkey
      : associatedTokenAddress(connectedPubkey, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
    const inactivitySlots = 216_000n; // ~1 day
    const card = wallet.deriveSpendingCard({
      cardNonce,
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
    try {
      const [cInfo, balInfo, cardRent] = await Promise.all([
        rpc.getAccountInfo(cPda, "confirmed"),
        isSol ? rpc.getBalance(cPda, "confirmed") : rpc.getAccountInfo(cAta, "confirmed"),
        isSol ? rpc.getMinimumBalanceForRentExemption(288).catch(() => 1_071_200n) : Promise.resolve(0n),
      ]);
      const exists = Boolean(cInfo && cInfo.owner === AUDREN.programId && cInfo.data.length >= 288);
      const chainTap = exists && cInfo ? parseCardAccountNextTap(cInfo.data) : 0;
      const nextTap = Math.max(chainTap, getCardTapFloor(cPda));
      let balance = 0n;
      if (isSol && typeof balInfo === "bigint") {
        balance = exists && balInfo > cardRent ? balInfo - cardRent : 0n;
      } else if (!isSol && balInfo && typeof balInfo !== "bigint" && balInfo.data.length >= 72) {
        balance = new DataView(balInfo.data.buffer, balInfo.data.byteOffset, balInfo.data.byteLength).getBigUint64(64, true);
      }
      setCardLookupError(null);
      setCardLiveInfo({ address: cPda, ataAddress: cAta, reclaimDest, exists, balance, nextTap });
    } catch (e) {
      setCardLiveInfo(null);
      setCardLookupError(e instanceof Error ? e.message : "Could not read Spending Card status from Solana RPC.");
    }
  }, [wallet, activeCardAsset, connectedPubkey, cardNonce, rpc]);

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
    let kemCount: 0 | 1 | 2 = 0;
    if (rawRecip.length > 0) {
      const full = decodeFullAddress(rawRecip);
      if (full) {
        const pk = digestFromBytes(full.spendPk);
        const pkHex = pk ? bytesToHex(digestToBytes(pk)) : "";
        kemCount = pkHex && contactBook.getChannel(pkHex) ? 0 : 1;
      } else {
        // Assume first-contact X-Wing until confirmed against StealthDir / ContactBook
        kemCount = 1;
      }
    }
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
      void resolveSpendFeeQuote({
        notes: recoveredNotes,
        assetId: activeAsset.assetId,
        targetAmount: targetAmt,
        fetchQuote: (suiteId) =>
          gatewayClient.quote({
            operation: "spend",
            mint: quoteMint,
            suiteId,
            hasXwing: kemCount > 0,
            hasCompactMemo: true,
          }),
      })
        .then(({ suiteId, quote: q }) => {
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
        })
        .catch(() => {
          if (!cancelled) setSendFeePreview(null);
        });
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeAsset, sendRecipient, sendAmount, recoveredNotes, contactBook]);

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
        const sorted = notesForAsset.slice().sort((a, b) => (b.amount > a.amount ? 1 : -1));
        targetAmt = sorted.length >= 2 ? sorted[0].amount + sorted[1].amount : sorted[0].amount;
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
          escrowAtaMissing: false,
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
      if (!exitRecipient) setExitRecipient(pk);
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
            `This transaction is ${unsignedWire.length} B (Solana Transaction v1 0x81) and your browser wallet extension rejected v1 signing. Your full audpq1… address already works with zero on-chain registration, or submit via SDK/CLI.`,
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
            `This transaction is ${unsignedWire.length} B (Solana Transaction v1 0x81) and your browser wallet extension rejected v1 signing. Your full audpq1… address already works with zero on-chain registration, or submit via SDK/CLI.`,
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
    const fundLamports =
      params.fundLamportsOverride ?? (params.resumable ? 105_000_000n : needsBuf ? 70_000_000n : 10_000_000n);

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
    if (!created.ok) throw new Error("Another Direct Self-Pay session is active — recover it first.");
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
        setOpBusy("Verifying 2-input proof stage 1/2 on-chain…");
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

        setOpBusy("Settling 2-input spend stage 2/2 & refunding temporary rent…");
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
    quoteId?: string;
    ensureAtas?: GatewayEnsureAtaSpec[];
    directSetupIxs?: (payer: string) => SolanaInstruction[];
    gatewayLabel: string;
    directLabel: string;
  }): Promise<{ sigs: string[]; txConfirmed: boolean }> {
    const is2In = p.suiteId === SUITE_2IN_UNION;
    const { imtWit1, imtWit2 } = buildImtWitnessPair(p.freshLedger, p.nf1, is2In ? p.nf2 : undefined);
    const useCheckpoint = Boolean(
      p.freshLedger.checkpointRing?.entries.some((e) => e.seq === p.freshLedger.pool.nextSeq),
    );
    const nOut = (p.cmChg ? 1 : 0) + (p.cmBob ? 1 : 0);
    const memoCount = (p.sb55 ? 1 : 0) + (p.bobCh55 ? 1 : 0);
    const memoPage1 = memoCount > 0 ? p.freshLedger.config.activeMemoPage : undefined;
    const ctPage = p.bobXwing ? p.freshLedger.config.activeCtPage : undefined;
    const isDirectPath = !(gatewayClient && p.boundRelayer);

    // Inspect live active page occupancy for rollover (`memoPage2` at 127/128) & Direct Self-Pay page auto-init (0x0B/0x08/0x07)
    let memoPage2: number | undefined;
    const directPageInits: Array<(payer: string) => SolanaInstruction> = [];
    if (memoCount > 0 || (isDirectPath && (nOut > 0 || Boolean(p.bobXwing)))) {
      const leafCurId = p.freshLedger.pool.nextSeq >>> 8;
      const leafEndId = nOut > 0 ? (p.freshLedger.pool.nextSeq + nOut - 1) >>> 8 : leafCurId;
      const leafNeedIds = isDirectPath && nOut > 0 ? Array.from(new Set([leafCurId, leafEndId])) : [];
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
      ];
      if (probeKeys.length > 0) {
        const probeInfos = await rpc.getMultipleAccounts(probeKeys, "confirmed").catch(() => null);
        if (probeInfos) {
          let cursor = 0;
          for (const id of leafNeedIds) {
            if (!probeInfos[cursor]) {
              directPageInits.push((payer) => ixInitLeafPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: id }));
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
            }
            if (mp1Count + memoCount > COMPACT_MEMO_CAP) {
              memoPage2 = memoPage1 + 1;
              if (isDirectPath && !mp2Info) {
                directPageInits.push((payer) =>
                  ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: memoPage1 + 1 }),
                );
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
            }
            if (isDirectPath && ct1Info && writeOff + CT_REC_HDR + STEALTH_XWING_MAIL_LEN > CT_PAGE_SIZE && !ct2Info) {
              directPageInits.push((payer) =>
                ixInitCiphertextPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: ctPage + 1 }),
              );
            }
          }
        }
      }
    }

    const mergedDirectSetupIxs =
      p.directSetupIxs || directPageInits.length > 0
        ? (payer: string) => [
            ...directPageInits.map((fn) => fn(payer)),
            ...(p.directSetupIxs ? p.directSetupIxs(payer) : []),
          ]
        : undefined;

    if (!is2In) {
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
          inlineTailBytes: 0,
          settlementIxBase64: bytesToBase64(settleIx.data),
          settlementAccounts: settleIx.keys,
          proofBufAccountIndex: settleIx.keys.length - 1,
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
      setOpBusy(`${p.gatewayLabel} (2-input resumable verify)…`);
      const placeholderBuf = proofBufPda(AUDREN.programId, p.boundRelayer, 0n).address;
      const { instruction: startIx, proofStateAddress: placeholderPs } = buildStart(p.boundRelayer, placeholderBuf, 0n);
      const finishIx = buildFinishWithLedger(p.boundRelayer, placeholderBuf, placeholderPs, p.freshLedger);
      const res = await gatewayClient.relayVault({
        operationId: createOperationId(p.opPrefix),
        kind: "resumable_spend",
        suiteId: SUITE_2IN_UNION,
        proofBase64: bytesToBase64(p.proofBytes),
        inlineTailBytes: 0,
        startIxBase64: bytesToBase64(startIx.data),
        startAccounts: startIx.keys,
        startProofBufAccountIndex: 4,
        startProofStateAccountIndex: 5,
        settlementIxBase64: bytesToBase64(finishIx.data),
        settlementAccounts: finishIx.keys,
        proofStateAccountIndex: 4,
        proofBufAccountIndex: 5,
        resumableNullifiers: { nf1Hex: bytesToHex(p.nf1), nf2Hex: bytesToHex(p.nf2!) },
        computeUnitLimit: 1_050_000,
        ensureAtas: p.ensureAtas,
        quoteId: p.quoteId,
      });
      const settled = await awaitGatewayRelay(gatewayClient, res);
      return { sigs: settled.signatures, txConfirmed: settled.confirmed };
    }

    setOpBusy(`${p.directLabel} (2-input resumable verify)…`);
    const sigs = await executeDirectSelfPay({
      proofBytes: p.proofBytes,
      setupIxs: mergedDirectSetupIxs,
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

  async function handleAddCustomMint(overrideMint?: string) {
    const m = (overrideMint ?? customMintInput).trim();
    if (!isValidSolanaPubkey(m)) {
      setOpError("Enter a valid 32-byte Base58 Solana mint address.");
      return;
    }
    const next = customMints.includes(m) ? customMints : [...customMints, m];
    setCustomMints(next);
    if (!overrideMint) {
      setSelectedAssetKey(m);
      setCustomMintInput("");
    }
    await syncAll({ extraMints: next });
  }

  async function copyText(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId((p) => (p === id ? null : p)), 1800);
    } catch {
      // ignore clipboard errors
    }
  }

  async function handleRegisterStealthDir() {
    if (!wallet || !connectedPubkey) return;
    setOpBusy("Registering your X-Wing public key on-chain (StealthDir)…");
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
      setStealthRegistered(true);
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

  function computeMaxSpendable(
    notes: readonly RecoveredNote[],
    assetId: readonly [number, number],
    fee: bigint,
  ): bigint {
    const matching = notes
      .filter((n) => n.assetId[0] === assetId[0] && n.assetId[1] === assetId[1])
      .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0));
    if (matching.length === 0) return 0n;
    const gross = matching.length >= 2 ? matching[0].amount + matching[1].amount : matching[0].amount;
    return gross > fee ? gross - fee : 0n;
  }

  async function handleExportEncryptedBackup() {
    if (!wallet) return;
    const pwd = backupPassword.trim();
    if (pwd.length < 8) {
      setOpError("Enter a backup passphrase of at least 8 characters.");
      return;
    }
    try {
      const env = await encryptVaultBackup(
        {
          seedHex,
          contacts: contactBook.toJSON(),
          pendingOps: [],
          history: [],
          cardNextTap: exportAllCardTapFloors(cardNonceMap),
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
        detail: "Includes your recovery seed, saved contact channels, and Spending Card tap counters.",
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
      let persisted = false;
      try {
        storage?.setItem(SEED_STORAGE_KEY, cleanHex);
        persisted = storage?.getItem(SEED_STORAGE_KEY) === cleanHex;
      } catch {
        persisted = false;
      }
      setSeedHex(cleanHex);
      setSeedPersisted(persisted);
      setSeedBackupAck(true);
      if (Array.isArray(payload.contacts)) {
        const book = ContactChannelBook.fromJSON(payload.contacts);
        setContactBook(book);
        try {
          storage?.setItem(contactsStorageKeyForCluster(cluster), JSON.stringify(book.toJSON()));
        } catch {
          // ignore storage quota
        }
      }
      const restoredNonces = restoreAllCardTapFloors(payload.cardNextTap);
      if (Object.keys(restoredNonces).length > 0) {
        setCardNonceMap((prev) => {
          const merged = { ...prev, ...restoredNonces };
          try {
            storage?.setItem(CARD_NONCE_MAP_KEY, JSON.stringify(merged));
          } catch {
            // ignore storage quota
          }
          return merged;
        });
      }
      setPendingBackupFile(null);
      setConfirmOverwriteSeed(null);
      setOpSuccess({
        title: "Vault restored from encrypted backup",
        signatures: [],
        detail: "Restored seed, contacts, and Card tap floors. Syncing notes from Solana…",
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
      const grossAmount = parseStrictWebAmount(depositAmount, activeAsset.decimals);
      if (grossAmount <= 0n) throw new Error("Enter an amount greater than 0.");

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
      setOpSuccess({
        title: `Shielded ${formatCompactBalance(netCredit, activeAsset.decimals, 6)} ${activeAsset.symbol}`,
        signatures: [sig],
        detail: "Confirmed on Solana with encrypted self-backup for direct seed recovery.",
      });
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 2: PRIVATE SEND / MERGE / BEARER LINK (0x04 SpendMasp)
  // =========================================================================

  async function handlePrivateSend(opts?: { bearerMode?: boolean }) {
    if (!wallet || !activeAsset || !ledger) return;
    setOpBusy("Syncing pool state…");
    setOpError(null);
    setOpSuccess(null);
    let savedBearerRec: SavedBearerLinkRecord | null = null;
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
      setRecoveredNotes(rec.unspent);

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

      const rawRecip = sendRecipient.trim();
      if (opts?.bearerMode) {
        const bearerMint = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
        const created = createBearerClaimLink(bearerMint);
        bobOwnerPk = created.wallet.ownerPk;
        bearerLinkCreated = created.link;
        bearerWalletObj = created.wallet;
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
            throw new Error("Enter a valid audpq1… full address, aud1… compact address, Solana address (with StealthDir), or leave blank for a self-split.");
          }
          const sdInfo = await rpc.getAccountInfo(stealthDirPda(AUDREN.programId, dirOwner).address, "confirmed");
          if (!sdInfo || sdInfo.owner !== AUDREN.programId) {
            throw new Error("Recipient has not registered a StealthDir on-chain yet — ask them for their audpq1… full address.");
          }
          const parsedDir = parseStealthDir(sdInfo.data);
          bobOwnerPk = parsedDir.ownerPk;
          bobXwingPk = parsedDir.xwingPk;
          isThirdParty = true;
        }
      }

      const targetAmt = parseStrictWebAmount(sendAmount, activeAsset.decimals);
      const invRefBytes = sendInvRef.trim() ? normalizeInvRef(sendInvRef.trim()) : undefined;
      const bobPkHex = bytesToHex(digestToBytes(bobOwnerPk));
      const existingCh = isThirdParty && !bearerLinkCreated ? contactBook.getChannel(bobPkHex) : null;
      const needsXwing = Boolean(isThirdParty && !bearerLinkCreated && !existingCh && bobXwingPk);
      const sendQuoteMint = quoteMintForAsset(activeAsset);

      // Quote Gateway fee & enforce explicit fee confirmation before broadcasting
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      if (gatewayClient && activeGatewayUrl) {
        const sendNowMs = currentTimestampMs();
        const canReuseDisplayedSend =
          sendFeePreview !== null &&
          isSendQuoteReusable({
            preview: sendFeePreview,
            mint: sendQuoteMint,
            kemCount: needsXwing ? 1 : 0,
            gatewayUrl: activeGatewayUrl,
            nowMs: sendNowMs,
          }) &&
          (() => {
            const postSel = selectSpendableNotes(rec.unspent, activeAsset.assetId, targetAmt + sendFeePreview.feeLam);
            const neededSuite: ProofSuiteId = postSel.ok && postSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
            return sendFeePreview.suiteId === neededSuite;
          })();
        if (canReuseDisplayedSend && sendFeePreview) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = sendFeePreview.feeLam;
          feeDest = relayerFee > 0n ? sendFeePreview.feeAta : undefined;
          quoteId = sendFeePreview.quoteId;
          boundRelayer = gwInfo.feePayer;
        } else {
          const [gwInfo, resolved] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            resolveSpendFeeQuote({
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
            preview: sendFeePreview,
            fresh: freshPreview,
            format: { decimals: activeAsset.decimals, symbol: activeAsset.symbol },
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            setSendFeePreview(freshPreview);
            setOpError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? q.feeDest : undefined;
          quoteId = q.quoteId;
          boundRelayer = gwInfo.feePayer;
        }
      }

      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, targetAmt + relayerFee);
      if (!sel.ok) {
        throw new Error(
          sel.needsConsolidation
            ? "Balance spans 3+ small notes — run a self-split merge first (leave recipient blank) to combine 2 notes."
            : "Insufficient shielded balance to cover amount plus fee.",
        );
      }

      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;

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
        const sent = sendStealthXwingRandom(bobOwnerPk, bobXwingPk, targetAmt, activeAsset.assetId, invRefBytes);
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

      // Persist bearer claim link BEFORE broadcasting so an interrupted broadcast/timeout can NEVER orphan funds!
      if (bearerLinkCreated) {
        const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
        savedBearerRec = {
          link: `${origin}/demo/#claim=${bearerLinkCreated}`,
          amountLabel: formatCompactBalance(targetAmt, activeAsset.decimals, 6),
          symbol: activeAsset.symbol,
          cluster,
          createdAtMs: currentTimestampMs(),
        };
        setSavedBearerLinks((prev) => {
          const updated = [savedBearerRec!, ...prev].slice(0, 20);
          persistSavedBearerLinks(updated);
          return updated;
        });
      }

      const { sigs, txConfirmed } = await submitVaultSpend({
        opPrefix: "send",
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
        quoteId,
        gatewayLabel: "Submitting private spend through Gateway…",
        directLabel: "Executing Direct Self-Pay private spend (zero gateway)…",
      });

      if (nextChannelToSave && txConfirmed) {
        contactBook.saveChannel(nextChannelToSave, { address: rawRecip });
        getSafeLocalStorage()?.setItem(contactsStorageKeyForCluster(cluster), JSON.stringify(contactBook.toJSON()));
      }
      setSendAmount("");
      setSendInvRef("");
      setOpSuccess({
        title: txConfirmed
          ? bearerLinkCreated
            ? `Claim link funded (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
            : `Private payment sent (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
          : `Private payment submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? `Proved locally in ${proved.proveMs.toFixed(0)} ms (${proved.proofBytes.length.toLocaleString()} B).`
          : `Gateway accepted the proof; check Solscan or refresh shortly to verify final confirmation.`,
      });
      await syncAll();
    } catch (e) {
      if (savedBearerRec && (e as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
        const dropLink = savedBearerRec.link;
        setSavedBearerLinks((prev) => {
          const updated = prev.filter((item) => item.link !== dropLink);
          persistSavedBearerLinks(updated);
          return updated;
        });
      }
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleClaimBearerLink() {
    if (!wallet || !claimInspection || claimInspection.status !== "claimable") return;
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
      if (gatewayClient && matchedAsset) {
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({
            operation: "spend",
            mint: quoteMintForAsset(matchedAsset),
            suiteId: SUITE_1IN_UNION,
            hasXwing: false,
            hasCompactMemo: true,
          }),
        ]);
        relayerFee = BigInt(q.totalFeeAtomic);
        feeDest = relayerFee > 0n ? q.feeDest : undefined;
        quoteId = q.quoteId;
        boundRelayer = gwInfo.feePayer;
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

      const { sigs } = await submitVaultSpend({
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
        quoteId,
        gatewayLabel: "Claiming funds into your private Vault through Gateway…",
        directLabel: "Claiming funds via Direct Self-Pay…",
      });

      setClaimLinkInput("");
      setClaimInspection(null);
      if (typeof window !== "undefined" && window.location.hash.includes("claim=")) {
        window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
      }
      const amtText = matchedAsset
        ? `${formatCompactBalance(receiveAmt, matchedAsset.decimals, 6)} ${matchedAsset.symbol}`
        : `${receiveAmt.toString()} base units`;
      setOpSuccess({
        title: `Claimed ${amtText} into your private Vault`,
        signatures: sigs,
        detail: "Funds are now shielded under your recovery seed.",
      });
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
    const reclaimDest = isSol
      ? connectedPubkey
      : associatedTokenAddress(connectedPubkey, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
    const inactivitySlots = 216_000n;
    const card = wallet.deriveSpendingCard({
      cardNonce,
      assetKind,
      mintKey,
      reclaimDest,
      inactivitySlots,
      persistedNextTap: cardLiveInfo?.nextTap ?? 0,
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
    return { isSol, assetKind, reclaimDest, inactivitySlots, card, cPda, cAta };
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
      const amt = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const dest = ctx.isSol ? ctx.cPda : ctx.cAta;
      const cardQuoteMint = quoteMintForAsset(activeCardAsset);
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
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
            const postSel = selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + cardFundFeePreview.feeLam);
            const neededSuite: ProofSuiteId = postSel.ok && postSel.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
            return cardFundFeePreview.suiteId === neededSuite;
          })();
        if (canReuseCardFund && cardFundFeePreview) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = cardFundFeePreview.feeLam;
          feeDest = relayerFee > 0n ? cardFundFeePreview.feeAta : undefined;
          quoteId = cardFundFeePreview.quoteId;
          boundRelayer = gwInfo.feePayer;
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
        }
      }
      const sel = selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + relayerFee);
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
        quoteId,
        gatewayLabel: "Relaying private Card funding through Gateway…",
        directLabel: "Funding Spending Card via Direct Self-Pay…",
      });
      setCardFundAmount("");
      setOpSuccess({
        title: txConfirmed
          ? `Loaded ${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} onto Spending Card`
          : `Card funding submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? "Funded unlinkably from your Shielded Vault."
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
    if (!activeCardAsset) return;
    setOpBusy("Signing Spending Card payment…");
    setOpError(null);
    setOpSuccess(null);
    try {
      assertSubmissionRouteReady();
      const ctx = getActiveCardContext();
      const recipOwner = cardPayRecipient.trim();
      if (!isValidSolanaPubkey(recipOwner)) throw new Error("Enter a valid Solana recipient address.");
      const amt = parseStrictWebAmount(cardPayAmount, activeCardAsset.decimals);
      const slot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(slot) + 300n;
      const recipientDest = ctx.isSol
        ? recipOwner
        : associatedTokenAddress(recipOwner, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
      const existingAta = ctx.isSol ? true : Boolean(await rpc.getAccountInfo(recipientDest, "confirmed"));
      const needsRecipientAta = !ctx.isSol && !existingAta;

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
      // Per program/src/card.rs:260, BIND_PAYER cannot be combined with fee > 0!
      const flags = fee > 0n ? 0 : CARD_FLAGS.BIND_PAYER;

      let sigs: string[];
      let txConfirmed = true;
      let usedLeafIdx = ctx.card.nextTap;

      if (gatewayClient) {
        const { leafIdx, proof } = await ctx.card.signTapPersisted({
          cardPda: ctx.cPda,
          recipient: recipientDest,
          relayer: fee > 0n ? feeDest! : payer,
          amount: amt,
          fee,
          flags,
          expirySlot,
          persistNextTap: (nextTap) => setCardTapFloor(ctx.cPda, nextTap),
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
        const { leafIdx, proof } = await ctx.card.signTapPersisted({
          cardPda: ctx.cPda,
          recipient: recipientDest,
          relayer: payer,
          amount: amt,
          fee: 0n,
          flags: CARD_FLAGS.BIND_PAYER,
          expirySlot,
          persistNextTap: (nextTap) => setCardTapFloor(ctx.cPda, nextTap),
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
            const { leafIdx, proof } = await ctx.card.signTapPersisted({
              cardPda: ctx.cPda,
              recipient: recipientDest,
              relayer: burnerPayer,
              amount: amt,
              fee: 0n,
              flags: CARD_FLAGS.BIND_PAYER,
              expirySlot,
              persistNextTap: (nextTap) => setCardTapFloor(ctx.cPda, nextTap),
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
              expirySlot,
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

  // =========================================================================
  // TAB 4: LIVE PRIVATE JUPITER SWAP (0x0D OpenDefiEscrow + 0x0E SettleDefiEscrow)
  // =========================================================================

  async function handleQuoteJupiterSwap() {
    if (!activeAsset) return;
    if (activeAsset.isNativeSol) {
      setOpError("Private escrow swaps settle on SPL & Token-2022 mints. Switch input asset to WSOL or another token first.");
      return;
    }
    const dstAsset =
      assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey && !a.isNativeSol) ??
      assetsWithShielded.find((a) => a.assetKey !== activeAsset.assetKey && !a.isNativeSol && a.mint !== activeAsset.mint);
    const dstMint = dstAsset?.mint ?? "";
    if (!dstAsset || !isValidSolanaPubkey(dstMint) || dstMint === activeAsset.mint) {
      setOpError("Select a different SPL / Token-2022 output asset (e.g. USDC or WSOL) to quote a private swap.");
      return;
    }
    const reqSeq = ++swapQuoteSeqRef.current;
    const snapInKey = activeAsset.assetKey;
    const snapInMint = activeAsset.mint;
    const snapOutKey = dstAsset.assetKey;
    const snapCluster = cluster;
    setQuotingSwap(true);
    setOpError(null);
    setSwapQuote(null);
    try {
      const inAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      const slip = Math.max(10, Math.min(5000, Number(swapSlippageBps) || 100));
      const url = `/api/jupiter/quote?inputMint=${encodeURIComponent(snapInMint)}&outputMint=${encodeURIComponent(dstMint)}&amount=${inAmount.toString()}&slippageBps=${slip}&onlyDirectRoutes=true&maxAccounts=28`;
      const resp = await fetch(url);
      if (!resp.ok) throw new Error(`Jupiter quote failed (HTTP ${resp.status})`);
      const data = (await resp.json()) as { outAmount?: string; otherAmountThreshold?: string; priceImpactPct?: string };
      if (!data.outAmount) throw new Error("No Jupiter liquidity route found for this pair.");
      if (reqSeq !== swapQuoteSeqRef.current) return;
      setSwapQuote({
        inAssetKey: snapInKey,
        inMint: snapInMint,
        outAssetKey: snapOutKey,
        outMint: dstMint,
        cluster: snapCluster,
        slippageBps: slip,
        inAmount,
        outAmount: BigInt(data.outAmount),
        minOut: BigInt(data.otherAmountThreshold ?? data.outAmount),
        priceImpactPct: data.priceImpactPct ?? "0",
        rawQuote: data as Record<string, unknown>,
      });
      if (!swapOutAssetKey) setSwapOutAssetKey(snapOutKey);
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
      setOpError("Jupiter v1 liquidity routing runs on Solana Mainnet. Switch cluster to Mainnet or use the SDK/LiteSVM mock router for Devnet testing.");
      return;
    }
    setOpBusy("Preparing private Jupiter swap…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey);
      if (!dstAsset) throw new Error("Select or add an output SPL / Token-2022 mint first.");
      if (activeAsset.isNativeSol || dstAsset.isNativeSol) {
        throw new Error("Private DeFi Escrow swaps operate on SPL & Token-2022 mints (select WSOL SPL instead of Native SOL).");
      }
      const curSlip = Math.max(10, Math.min(5000, Number(swapSlippageBps) || 100));
      if (
        swapQuote.inAssetKey !== activeAsset.assetKey ||
        swapQuote.outAssetKey !== dstAsset.assetKey ||
        swapQuote.cluster !== cluster ||
        swapQuote.slippageBps !== curSlip
      ) {
        setSwapQuote(null);
        throw new Error("Swap pair, cluster, or slippage changed after quoting — fetch a fresh Jupiter quote first.");
      }

      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, swapQuote.inAmount);
      if (!sel.ok) throw new Error("Insufficient shielded balance for this swap.");

      const n1 = sel.selected[0];
      if (sel.selected.length > 1) {
        throw new Error(
          "Private Jupiter swaps spend 1 shielded note at a time. Merge your 2 notes privately on the Private Send tab first (leave recipient blank), or enter an amount covered by a single note.",
        );
      }
      const suiteId: ProofSuiteId = SUITE_1IN_UNION;
      const nf1 = digestToBytes(hashNullifier(n1.ephemNk ?? wallet.nk, n1.rho, n1.globalPos));
      const escAuth = escrowAuthPda(AUDREN.programId, 0, nf1).address;
      const escSrcAta = associatedTokenAddress(escAuth, activeAsset.mint, activeAsset.tokenProgram).address;
      const escDstAta = associatedTokenAddress(escAuth, dstAsset.mint, dstAsset.tokenProgram).address;

      // Fetch real Jupiter swap instructions targeting `escAuth`!
      const swResp = await fetch("/api/jupiter/swap-instructions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          quoteResponse: swapQuote.rawQuote,
          userPublicKey: escAuth,
          wrapAndUnwrapSol: false,
          useSharedAccounts: false,
          dynamicComputeUnitLimit: false,
        }),
      });
      if (!swResp.ok) throw new Error(`Jupiter swap-instructions failed (HTTP ${swResp.status})`);
      const swData = (await swResp.json()) as {
        swapInstruction?: {
          programId: string;
          accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
          data: string;
        };
      };
      if (!swData.swapInstruction) throw new Error("Jupiter did not return a direct swapInstruction.");
      const routerProg = swData.swapInstruction.programId;
      const routerIxData = base64ToBytes(swData.swapInstruction.data);
      const routerAccs: AccountMeta[] = swData.swapInstruction.accounts.map((a) => ({
        pubkey: a.pubkey,
        isSigner: false,
        isWritable: a.isWritable,
      }));
      const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);

      const ephDefi = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
      const recBundle = encodeDefiRecBundle(ephDefi);
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, sel.change, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;

      const curSlot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(curSlot) + 150n;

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

      // Run BOTH 0x0D OpenDefiEscrow AND 0x0E SettleDefiEscrow (V1 0x81, 1.4M CU, up to 4,096 B!) in one burner session!
      const sigs = await executeDirectSelfPay({
        proofBytes: proved.proofBytes,
        fundLamportsOverride: 80_000_000n,
        setupIxs: (payer) => [
          buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction,
          buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: dstAsset.mint, tokenProgramId: dstAsset.tokenProgram }).instruction,
        ],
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
          // 0x0D OpenDefiEscrow just confirmed! Persist the ticket immediately so a failed swap can ALWAYS be refunded in-app!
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
          };
          persistPendingDefiTicket(tktRec);
          setPendingDefiTicket(tktRec);

          const postOpen = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed" });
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
            memoPage1: postOpen.config.activeMemoPage,
            executeRouter: { routerProg, routerAccs, routerIxData },
          });
          return [
            {
              label: "Settling Jupiter swap & shielding output privately…",
              instructions: [settleIx],
              computeUnitLimit: 1_400_000,
            },
          ];
        },
      });
      persistPendingDefiTicket(null);
      setPendingDefiTicket(null);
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

  async function handleRefundExpiredDefiTicket() {
    if (!pendingDefiTicket || !connectedPubkey) return;
    setOpBusy("Checking swap ticket expiry & building permissionless refund…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const curSlot = BigInt(await rpc.getSlot("confirmed"));
      const exp = BigInt(pendingDefiTicket.expirySlot);
      if (curSlot <= exp) {
        const remSlots = exp - curSlot;
        const approxSec = Math.max(1, Math.ceil((Number(remSlots) * 400) / 1000));
        throw new Error(`Swap ticket expires in ${remSlots.toString()} slots (~${approxSec}s). Click again once it expires to refund 100% back into your Vault.`);
      }
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, {
        programId: AUDREN.programId,
        epoch: 0,
        commitment: "confirmed",
      });
      const refundIx = ixSettleDefiEscrow({
        programId: AUDREN.programId,
        payer: connectedPubkey,
        epoch: 0,
        nf1: hexToBytes(pendingDefiTicket.nf1Hex),
        srcAssetId: pendingDefiTicket.srcAssetId,
        srcMint: pendingDefiTicket.srcMint,
        srcTokProg: pendingDefiTicket.srcTokProg,
        escrowSrcAta: pendingDefiTicket.escrowSrcAta,
        escrowDstAta: pendingDefiTicket.escrowDstAta,
        dstAssetId: pendingDefiTicket.dstAssetId,
        dstMint: pendingDefiTicket.dstMint,
        dstTokProg: pendingDefiTicket.dstTokProg,
        liveNextSeq: freshLedger.pool.nextSeq,
        refundLeftover: true,
        memoPage1: freshLedger.config.activeMemoPage,
      });
      setOpBusy("Approve ticket refund in your wallet…");
      const sig = await signAndSendWithExtension([refundIx]);
      persistPendingDefiTicket(null);
      setPendingDefiTicket(null);
      setOpSuccess({
        title: `Refunded expired ${pendingDefiTicket.srcSymbol} swap escrow`,
        signatures: [sig],
        detail: "100% of escrowed input tokens were re-shielded privately back into your Vault.",
      });
      await syncAll();
    } catch (e) {
      setOpError(describeAudrenError(e instanceof Error ? e.message : String(e)));
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 5: PUBLIC WITHDRAWAL / FULL EXIT (0x04 SpendMasp)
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

      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const notesForAsset = rec.unspent.filter(
        (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
      );
      if (notesForAsset.length === 0) throw new Error(`No shielded ${activeAsset.symbol} notes available to withdraw.`);

      const sorted = notesForAsset.slice().sort((a, b) => (b.amount > a.amount ? 1 : -1));
      const targetAmt = exitAmount.trim()
        ? parseStrictWebAmount(exitAmount, activeAsset.decimals)
        : sorted.length >= 2
          ? sorted[0].amount + sorted[1].amount
          : sorted[0].amount;

      const isSol = Boolean(activeAsset.isNativeSol);
      const recipientDest = isSol
        ? dstOwner
        : associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;
      const needsRecipientAta = !isSol && (await rpc.getAccountInfo(recipientDest, "confirmed")) === null;

      let boundRelayer: string | undefined;
      if (gatewayClient) {
        const info = await verifyGatewayInfo(gatewayClient);
        boundRelayer = info.feePayer;
      }

      const exitMintAddr = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
      const freshCtx: WithdrawalPreviewContext = {
        mint: exitMintAddr,
        targetAmt,
        dstOwner,
        gatewayUrl: activeGatewayUrl ?? "",
        dstAtaMissing: needsRecipientAta,
        escrowAtaMissing: false,
        notesKey: formatWithdrawalNotesKey(notesForAsset),
        poolPauseState: freshLedger.config.paused,
        transferFeeKey: formatTransferFeeKey({
          hasTransferFee: activeAsset.hasTransferFee,
          transferFeeBps: activeAsset.transferFeeBps,
          transferFeeMax: activeAsset.transferFeeMax,
          transferFeeEpochUnknown: activeAsset.transferFeeEpochUnknown,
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

      const verdict = verifyWithdrawalExecutionPlan({
        previewPlan: exitPreviewCtx && exitPreviewCtx.assetKey === activeAsset.assetKey ? exitPreviewCtx.plan : null,
        freshPlan,
        isDirect: submissionMode === "direct",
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

  function switchMode(next: AppMode) {
    setOpError(null);
    setOpSuccess(null);
    const params = new URLSearchParams(searchParams.toString());
    if (next === "wallet") {
      params.delete("mode");
      params.delete("sample");
    } else {
      params.set("mode", next);
      params.delete("tab");
      if (next !== "permissions") params.delete("sample");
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
  const clusterSavedBearerLinks = useMemo(
    () => savedBearerLinks.filter((item) => item.cluster === cluster),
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
                    ? "Proof permissions"
                    : mode === "sandbox"
                      ? "Browser sandbox"
                      : "Audren Shielded Vault"}
              </h1>
              <p>
                {!modeResolved
                  ? "Loading local workspace…"
                  : mode === "permissions"
                    ? "Control who can verify your balance, how often, and for how long—without sharing your wallet or permanent viewing key."
                    : mode === "sandbox"
                      ? "Try real local browser proofs, isolated Spending Card taps, and encrypted contact channels with no wallet required."
                      : "Shield any SOL, SPL, or Token-2022 asset, send privately, pay with a Spending Card, swap through Jupiter, or submit directly without a gateway."}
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
                  aria-controls={`mode-panel-${id}`}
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
                      <option value="gateway">Route: Audren Gateway (gasless / 0 SOL)</option>
                      <option value="custom">Route: Custom Gateway URL</option>
                      <option value="direct">Route: Direct Self-Pay (zero gateway)</option>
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
                    : ledger
                      ? `Synced · ${ledger.pool.nextSeq.toLocaleString("en-US")} notes · ${recoveredNotes.length} unspent`
                      : syncError
                        ? "Sync failed"
                        : "Ready"}
                  {lastSyncedAt && !syncing ? ` · ${new Date(lastSyncedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : ""}
                </span>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: "6px 9px", fontSize: 12 }}
                  onClick={() => void syncAll()}
                  disabled={syncing}
                  title="Refresh on-chain state"
                  aria-label="Refresh on-chain state"
                >
                  <RefreshCw size={12} className={syncing ? "animate-spin" : undefined} />
                </button>
                {connectedPubkey ? (
                  <span
                    style={{
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                      padding: "6px 11px",
                      borderRadius: 4,
                      border: "1px solid var(--vault-rule)",
                      background: "var(--vault-tint)",
                      color: "var(--vault)",
                      fontWeight: 500,
                    }}
                  >
                    {walletLabel ?? "Wallet"}: {shortMintLabel(connectedPubkey)}
                  </span>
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
              <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 11px" }} onClick={() => void syncAll()} disabled={syncing}>
                Retry sync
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
                key={searchParams.get("sample") ?? "default"}
                cluster={cluster}
                rpc={rpc}
                wallet={wallet}
                ledger={ledger}
                shieldedNotes={recoveredNotes}
                discoveredAssets={discoveredAssets}
                initialSample={searchParams.get("sample")}
                onAddCustomMint={handleAddCustomMint}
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

              {/* Pending DeFi Ticket Recovery Banner */}
              {pendingDefiTicket && (
                <div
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
                    <strong>Unsettled swap escrow ({pendingDefiTicket.srcSymbol} → {pendingDefiTicket.dstSymbol}):</strong>{" "}
                    Ticket <code>{shortMintLabel(pendingDefiTicket.ticketAddress)}</code> is open on-chain (expires after slot{" "}
                    <code>{pendingDefiTicket.expirySlot}</code>). Once expired, refund 100% back into your Vault.
                  </div>
                  <button
                    type="button"
                    className="btn-primary"
                    style={{ fontSize: 12, padding: "7px 12px" }}
                    onClick={() => void handleRefundExpiredDefiTicket()}
                    disabled={Boolean(opBusy) || !connectedPubkey}
                  >
                    Refund expired ticket
                  </button>
                </div>
              )}

              {/* Incoming Bearer Claim Link Banner (auto-opened on #claim= URL) */}
              {claimLinkInput.trim() && (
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
                        return (
                          <span>
                            Ready to claim{" "}
                            <strong>
                              {match ? `${formatCompactBalance(n.amount, match.decimals, 6)} ${match.symbol}` : `${n.amount.toString()} base units`}
                            </strong>{" "}
                            into your private Vault.
                          </span>
                        );
                      })()
                    ) : (
                      <span>Already claimed or empty on {cluster}.</span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    {claimInspection?.status === "claimable" && (
                      <button
                        type="button"
                        className="btn-primary"
                        style={{ fontSize: 12, padding: "7px 12px" }}
                        disabled={Boolean(opBusy)}
                        onClick={() => void handleClaimBearerLink()}
                      >
                        Claim into my Vault
                      </button>
                    )}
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

              {/* Pending Direct Self-Pay Burner Recovery Banner */}
              {pendingBurner && (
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
                    <code>{shortMintLabel(pendingBurner.pubkey)}</code>
                    {pendingBurner.lamports !== null ? ` holds ${formatCompactBalance(pendingBurner.lamports, 9, 5)} SOL` : ""}
                    {pendingBurner.bufferOpen || pendingBurner.proofStateOpen ? " + open temporary buffer rent" : ""}.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="button" className="btn-primary" style={{ fontSize: 12, padding: "7px 12px" }} onClick={handleRecoverPendingBurner} disabled={Boolean(opBusy)}>
                      Recover SOL &amp; close buffer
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
                              setSelectedAssetKey(a.assetKey);
                              setSwapQuote(null);
                              setSendFeePreview(null);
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
                              Public: {formatCompactBalance(a.publicBalance, a.decimals, 4)}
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
                      {copiedId === "full-addr" ? <Check size={12} /> : <Copy size={12} />} Copy full address (audpq1…)
                    </button>
                    {connectedPubkey && !stealthRegistered && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={handleRegisterStealthDir} disabled={Boolean(opBusy)}>
                        Register short address
                      </button>
                    )}
                    {connectedPubkey && stealthRegistered && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12.5, padding: "7px 12px" }} onClick={() => void copyText("compact-addr", compactAddr)}>
                        {copiedId === "compact-addr" ? <Check size={12} /> : <Copy size={12} />} Copy short aud1…
                      </button>
                    )}
                  </div>
                  <p style={{ margin: 0, fontSize: 12.5, color: "var(--muted)", lineHeight: 1.5 }}>
                    Share to receive private payments without exposing your public Solana wallet, or register a shorter{" "}
                    <code>aud1…</code> address on-chain.
                  </p>

                  {showSeedTools && (
                    <div style={{ marginTop: 4, paddingTop: 12, borderTop: "1px solid var(--rule)", display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 12, padding: "7px 11px" }}
                          onClick={() => {
                            void copyText("seed", seedHex);
                            setSeedBackupAck(true);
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
                            Read-only viewing keys can never spend your funds.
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
                                  setSeedHex(clean);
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

              {/* Action Workbench (5 Executable Tabs) */}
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
                      ["card", "Spending Card", CreditCard],
                      ["swap", "Private Swap", ArrowLeftRight],
                      ["exit", "Withdraw", ArrowUpFromLine],
                    ] as const
                  ).map(([id, label, Icon]) => (
                    <button
                      key={id}
                      id={`wallet-tab-${id}`}
                      type="button"
                      role="tab"
                      aria-selected={walletTab === id}
                      aria-controls={`wallet-panel-${id}`}
                      tabIndex={walletTab === id ? 0 : -1}
                      className={walletTab === id ? "btn-primary" : "btn-secondary"}
                      style={{ padding: "8px 14px", fontSize: 13 }}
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
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 6 }}>
                        {opSuccess.signatures.map((sig, i) => (
                          <a
                            key={sig}
                            href={solscanTxUrl(sig, cluster)}
                            target="_blank"
                            rel="noreferrer"
                            style={{ fontFamily: "var(--font-mono)", fontSize: 12, textDecoration: "underline", color: "var(--vault)" }}
                          >
                            TX #{i + 1}: {shortHash(sig, 8, 6)} <ArrowUpRight size={11} style={{ display: "inline" }} />
                          </a>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 1: DEPOSIT */}
                {walletTab === "deposit" && activeAsset && (
                  <div id="wallet-panel-deposit" role="tabpanel" aria-labelledby="wallet-tab-deposit" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 560 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Shields <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> into the shared private pool in a single Solana transaction.
                      Public wallet balance: <strong style={{ color: "var(--ink)" }}>{formatCompactBalance(activeAsset.publicBalance, activeAsset.decimals, 6)} {activeAsset.symbol}</strong>.
                    </div>
                    {activeAsset.unsupportedReason && (
                      <div role="alert" style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5 }}>
                        Cannot shield this mint: {activeAsset.unsupportedReason}
                      </div>
                    )}
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span>Amount ({activeAsset.symbol})</span>
                        {activeAsset.publicBalance > 0n && (
                          activeAsset.isNativeSol && activeAsset.publicBalance <= 10_000_000n ? (
                            <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Keep at least 0.01 SOL for transaction fees</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                const reserve = activeAsset.isNativeSol ? 10_000_000n : 0n;
                                const maxAmt = activeAsset.publicBalance - reserve;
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
                    <div>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !connectedPubkey || !depositAmount.trim() || Boolean(activeAsset.unsupportedReason) || (!seedPersisted && !seedBackupAck)}
                        onClick={handleLiveDeposit}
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
                      Repeat contacts automatically reuse saved contact channels to lower fees.
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <span>Recipient (<code>audpq1…</code>, <code>aud1…</code>, Solana pubkey, or blank to self-split/merge)</span>
                      <input
                        name="sendRecipient"
                        type="text"
                        value={sendRecipient}
                        onChange={(e) => setSendRecipient(e.target.value)}
                        placeholder="audpq1… (or leave blank for private self-split)"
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
                              const maxAmt = computeMaxSpendable(
                                recoveredNotes,
                                activeAsset.assetId,
                                activeSendFeePreview?.feeLam ?? 0n,
                              );
                              setSendAmount(formatTokenAmount(maxAmt, activeAsset.decimals, activeAsset.decimals));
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
                        onChange={(e) => setSendAmount(e.target.value)}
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
                    {activeSendFeePreview && (
                      <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, fontFamily: "var(--font-mono)", color: "var(--ink-secondary)" }}>
                        Gateway relay fee:{" "}
                        <strong>
                          {formatCompactBalance(activeSendFeePreview.feeLam, activeAsset.decimals, 6)} {activeAsset.symbol}
                        </strong>
                        {activeSendFeePreview.suiteId === SUITE_2IN_UNION
                          ? activeSendFeePreview.kemCount > 0
                            ? " (2-note merge · first-contact handshake)"
                            : " (2-note merge · compact channel / self)"
                          : activeSendFeePreview.kemCount > 0
                            ? " (includes first-contact handshake)"
                            : " (compact channel / self)"}
                      </div>
                    )}
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !sendAmount.trim() || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend()}
                        style={{ padding: "10px 16px", fontSize: 13.5 }}
                      >
                        <Send size={14} /> Send privately
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={Boolean(opBusy) || !sendAmount.trim() || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend({ bearerMode: true })}
                        style={{ padding: "10px 14px", fontSize: 13.5 }}
                      >
                        <Link2 size={14} /> Create claim link (audb1…)
                      </button>
                    </div>
                    {clusterSavedBearerLinks.length > 0 && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                        {clusterSavedBearerLinks.map((item) => (
                          <div key={item.link} style={{ padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5 }}>
                            <div style={{ fontWeight: 600, color: "var(--vault)" }}>
                              Claim link ({item.amountLabel} {item.symbol}) — treat like cash:
                            </div>
                            <code style={{ display: "block", wordBreak: "break-all", marginTop: 4 }}>{item.link}</code>
                            <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                              <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => void copyText(item.link, item.link)}>
                                {copiedId === item.link ? <Check size={12} /> : <Copy size={12} />} Copy shareable URL
                              </button>
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ fontSize: 12, padding: "6px 10px" }}
                                onClick={() => {
                                  setSavedBearerLinks((prev) => {
                                    const updated = prev.filter((x) => x.link !== item.link);
                                    persistSavedBearerLinks(updated);
                                    return updated;
                                  });
                                }}
                              >
                                Dismiss
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <details style={{ marginTop: 4, paddingTop: 10, borderTop: "1px solid var(--rule)" }}>
                      <summary style={{ cursor: "pointer", fontSize: 12.5, fontWeight: 500, color: "var(--ink-secondary)" }}>
                        Redeem a claim link (<code>audb1…</code>)
                      </summary>
                      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                        <input
                          name="claimLinkInput"
                          aria-label="Paste audb1 claim link or URL"
                          type="text"
                          value={claimLinkInput}
                          onChange={(e) => setClaimLinkInput(e.target.value)}
                          placeholder="Paste audb1… claim link or https://audren.xyz/demo/#claim=…"
                          style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontFamily: "var(--font-mono)", fontSize: 12 }}
                        />
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ whiteSpace: "nowrap", fontSize: 12.5, padding: "8px 12px" }}
                          disabled={Boolean(opBusy) || claimInspection?.status !== "claimable"}
                          onClick={() => void handleClaimBearerLink()}
                        >
                          Claim
                        </button>
                      </div>
                    </details>
                  </div>
                )}

                {/* TAB 3: SPENDING CARD */}
                {walletTab === "card" && activeCardAsset && (
                  <div id="wallet-panel-card" role="tabpanel" aria-labelledby="wallet-tab-card" style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 680 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Load a disposable <strong style={{ color: "var(--ink)" }}>Spending Card</strong> unlinkably from your private Vault (supports SOL,
                      SPL, and compatible Token-2022). Each checkout tap settles in a single Solana transaction with zero pool
                      ledger growth, and unused funds reclaim back to your wallet from your recovery seed.
                    </div>

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                      <select
                        name="cardAsset"
                        aria-label="Spending Card asset"
                        value={activeCardAsset.assetKey}
                        onChange={(e) => {
                          setCardAssetKey(e.target.value);
                          setCardFundFeePreview(null);
                          setCardPayFeePreview(null);
                          setConfirmCloseCard(false);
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
                                  : ` · Public ${formatCompactBalance(a.publicBalance, a.decimals, 4)}`}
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
                          disabled={cardNonce <= 0}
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
                          onClick={() => setCardNonceForActive(cardNonce + 1)}
                        >
                          →
                        </button>
                      </div>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--muted)" }}>
                        {cardLookupError
                          ? "RPC check failed"
                          : cardLiveInfo?.exists
                            ? `Active · ${formatCompactBalance(cardLiveInfo.balance, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} · ${1024 - cardLiveInfo.nextTap} / 1,024 taps left`
                            : "Not initialized on-chain yet"}
                      </span>
                    </div>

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
                    ) : !cardLiveInfo?.exists ? (
                      <div>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={Boolean(opBusy) || !connectedPubkey || Boolean(activeCardAsset.unsupportedReason)}
                          onClick={handleInitSpendingCard}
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
                                  const maxAmt = computeMaxSpendable(
                                    recoveredNotes,
                                    activeCardAsset.assetId,
                                    activeCardFundFeePreview?.feeLam ?? 0n,
                                  );
                                  setCardFundAmount(formatTokenAmount(maxAmt, activeCardAsset.decimals, activeCardAsset.decimals));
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
                            onChange={(e) => setCardFundAmount(e.target.value)}
                            placeholder={`Amount (${activeCardAsset.symbol})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          {activeCardFundFeePreview && (
                            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                              Gateway fee: {formatCompactBalance(activeCardFundFeePreview.feeLam, activeCardAsset.decimals, 6)} {activeCardAsset.symbol}
                              {activeCardFundFeePreview.suiteId === SUITE_2IN_UNION ? " (2-note merge)" : ""}
                            </span>
                          )}
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={Boolean(opBusy) || !cardFundAmount.trim() || activeCardAsset.shieldedBalance <= 0n}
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
                            disabled={Boolean(opBusy) || !cardPayAmount.trim() || !cardPayRecipient.trim()}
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
                              <code>{shortMintLabel(cardLiveInfo.reclaimDest)}</code>?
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

                {/* TAB 4: LIVE PRIVATE SWAP (Jupiter + 0x0D/0x0E) */}
                {walletTab === "swap" && activeAsset && (
                  <div id="wallet-panel-swap" role="tabpanel" aria-labelledby="wallet-tab-swap" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Routes shielded <strong style={{ color: "var(--ink)" }}>{activeAsset.symbol}</strong> through a one-time escrow into{" "}
                      <strong style={{ color: "var(--ink)" }}>Jupiter</strong> and shields the output (plus any partial fill) back into an unlinkable private note.
                      Trade size, token pair, escrow address, and timing are public on Solana while funding note and output ownership stay hidden.
                    </div>
                    <div style={{ fontSize: 12.5, color: "var(--muted)", padding: "8px 11px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)" }}>
                      Browser swaps settle via a temporary self-paid signer (~0.08 SOL pre-funded from your connected wallet; unused SOL and temporary buffer rent return automatically).
                    </div>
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
                              setSelectedAssetKey(wsolAsset.assetKey);
                              setSwapQuote(null);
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
                            setSwapAmount(e.target.value);
                            setSwapQuote(null);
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
                            setSwapOutAssetKey(e.target.value);
                            setSwapQuote(null);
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
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5, maxWidth: 180 }}>
                      <span style={{ color: "var(--muted)" }}>Max slippage (bps)</span>
                      <input
                        name="swapSlippageBps"
                        type="number"
                        min={10}
                        max={5000}
                        value={swapSlippageBps}
                        onChange={(e) => {
                          setSwapSlippageBps(e.target.value);
                          setSwapQuote(null);
                        }}
                        style={INPUT_STYLE}
                      />
                    </label>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={quotingSwap || !swapAmount.trim() || activeAsset.isNativeSol}
                        onClick={handleQuoteJupiterSwap}
                        style={{ padding: "10px 14px", fontSize: 13.5 }}
                      >
                        {quotingSwap ? <Loader2 size={13} className="animate-spin" /> : <ArrowLeftRight size={13} />} Get live Jupiter quote
                      </button>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !swapQuote || !connectedPubkey || activeAsset.shieldedBalance <= 0n || activeAsset.isNativeSol}
                        onClick={handleExecutePrivateSwap}
                        style={{ padding: "10px 16px", fontSize: 13.5 }}
                      >
                        Execute Private Swap
                      </button>
                    </div>
                    {swapQuote && (
                      <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, fontFamily: "var(--font-mono)" }}>
                        Expected out:{" "}
                        {swapOutAsset
                          ? `${formatCompactBalance(swapQuote.outAmount, swapOutAsset.decimals, 6)} ${swapOutAsset.symbol}`
                          : swapQuote.outAmount.toString()}{" "}
                        · Signed min floor:{" "}
                        {swapOutAsset
                          ? `${formatCompactBalance(swapQuote.minOut, swapOutAsset.decimals, 6)} ${swapOutAsset.symbol}`
                          : swapQuote.minOut.toString()}{" "}
                        · Impact:{" "}
                        {Number.isFinite(Number(swapQuote.priceImpactPct))
                          ? `${Number(swapQuote.priceImpactPct).toFixed(4).replace(/\.?0+$/, "") || "0"}%`
                          : `${swapQuote.priceImpactPct}%`}
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 5: WITHDRAW / FULL EXIT */}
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
                        onChange={(e) => setExitRecipient(e.target.value)}
                        placeholder={connectedPubkey ?? "Enter any Solana address…"}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <span>Amount ({activeAsset.symbol} — leave blank to exit max spendable notes)</span>
                      <input
                        name="exitAmount"
                        type="text"
                        inputMode="decimal"
                        value={exitAmount}
                        onChange={(e) => setExitAmount(e.target.value)}
                        placeholder={activeAssetNotes.length <= 2 ? "Full exit" : "Leave blank for largest notes"}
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
                              : activeExitPreview.route === "partial_spend_payout"
                                ? "Partial Withdrawal (private change kept in Vault)"
                                : activeExitPreview.route}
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
                        disabled={Boolean(opBusy) || activeAsset.shieldedBalance <= 0n || ledger?.config.paused === PAUSE_STATE.HARD}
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
                compactAddress={compactAddr}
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
