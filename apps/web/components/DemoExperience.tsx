"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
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
  ContactChannelBook,
  PAUSE_STATE,
  PqSpendingCard,
  SPEND_FLAGS,
  SUITE_1IN_COMPACT,
  SUITE_1IN_UNION,
  SUITE_2IN_COMPACT,
  SolanaRpcClient,
  TKT_FLAGS,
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
  decodeCompactAddress,
  decodeFullAddress,
  decryptVaultBackup,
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
  generateEd25519Signer,
  hashNoteU64,
  hashNullifier,
  hashRouterSpec,
  hexToBytes,
  ixCardPay,
  ixCardReclaim,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitSpendingCard,
  ixOpenDefiEscrow,
  ixRegisterAssetVault,
  ixRegisterStealthDir,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixDepositMasp,
  ixWriteProofChunk,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  parseCardAccountNextTap,
  parseMintAccountData,
  parseStealthDir,
  planProofChunks,
  proofBufPda,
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
  type ContactChannel,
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
  parseStrictWebAmount,
  resolveWithdrawalPlan,
  verifyWithdrawalExecutionPlan,
  type ResolvedWithdrawalPlan,
  type WithdrawalQuoteInfo,
} from "@/lib/withdrawal-plan";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { AUDREN, shortHash } from "@/lib/protocol";
import {
  NATIVE_SOL_ASSET_KEY,
  assetIdForToken,
  assetIdKey,
  discoverDynamicAssets,
  formatCompactBalance,
  getInjectedWallet,
  getSafeLocalStorage,
  isValidSolanaPubkey,
  parseSeedHex,
  proveSpendInWorkerOrMain,
  randomBytes,
  solscanTxUrl,
  type AppMode,
  type ClusterId,
  type DiscoveredAsset,
  type SubmissionMode,
  type WalletTab,
} from "@/components/demo/demo-types";
import { DemoPermissionsView } from "@/components/demo/DemoPermissionsView";
import { DemoSandboxView } from "@/components/demo/DemoSandboxView";

const SEED_STORAGE_KEY = "audren_demo_seed_hex";
const CONTACTS_STORAGE_KEY = "audren_demo_contacts_v3";
const CARD_NONCE_KEY = "audren_demo_card_nonce_v1";
const CARD_TAP_FLOOR_PREFIX = "audren_demo_card_tap_floor_v1:";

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

export function DemoExperience() {
  // Hydration-safe mode gate: NEVER flashes live Wallet controls when visiting /demo?mode=sandbox or ?mode=permissions!
  const [modeResolved, setModeResolved] = useState(false);
  const [mode, setMode] = useState<AppMode>("wallet");
  const [walletTab, setWalletTab] = useState<WalletTab>("deposit");
  const [cluster, setCluster] = useState<ClusterId>("mainnet-beta");
  const [submissionMode, setSubmissionMode] = useState<SubmissionMode>("gateway");
  const [customGatewayUrl, setCustomGatewayUrl] = useState("");
  const [pendingCustomGatewayUrl, setPendingCustomGatewayUrl] = useState<string | null>(null);
  const [lens, setLens] = useState<PerspectiveLens>("owner");

  // Seed & Wallet
  const [seedHex, setSeedHex] = useState<string>("");
  const [showSeedTools, setShowSeedTools] = useState(false);
  const [importSeedInput, setImportSeedInput] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Connected Solana Extension Wallet (Phantom / Solflare / Backpack)
  const [connectedPubkey, setConnectedPubkey] = useState<string | null>(null);
  const [walletLabel, setWalletLabel] = useState<string | null>(null);

  // Synced On-Chain State (Silent Auto-Sync via pure gMA)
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
  const [generatedBearerLink, setGeneratedBearerLink] = useState<string | null>(null);

  // Spending Card State
  const [cardNonce, setCardNonce] = useState<number>(0);
  const [cardAssetKey, setCardAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [cardFundAmount, setCardFundAmount] = useState("");
  const [cardPayRecipient, setCardPayRecipient] = useState("");
  const [cardPayAmount, setCardPayAmount] = useState("");
  const [cardLiveInfo, setCardLiveInfo] = useState<{
    address: string;
    ataAddress: string;
    exists: boolean;
    balance: bigint;
    nextTap: number;
  } | null>(null);

  // Swap State (Real Jupiter + 0x0D/0x0E Heavy-DeFi Escrow)
  const [swapOutAssetKey, setSwapOutAssetKey] = useState<string>("");
  const [swapAmount, setSwapAmount] = useState("");
  const [swapSlippageBps, setSwapSlippageBps] = useState("100");
  const [swapQuote, setSwapQuote] = useState<{
    inAmount: bigint;
    outAmount: bigint;
    minOut: bigint;
    priceImpactPct: string;
    rawQuote: Record<string, unknown>;
  } | null>(null);
  const [quotingSwap, setQuotingSwap] = useState(false);

  // Withdraw / Exit State
  const [exitRecipient, setExitRecipient] = useState("");
  const [exitAmount, setExitAmount] = useState("");
  const [exitPreview, setExitPreview] = useState<ResolvedWithdrawalPlan | null>(null);

  // Operation Feedback
  const [opBusy, setOpBusy] = useState<string | null>(null);
  const [opError, setOpError] = useState<string | null>(null);
  const [opSuccess, setOpSuccess] = useState<{ title: string; signatures: string[]; detail?: string } | null>(null);

  // Direct Self-Pay Pending Burner Recovery
  const [pendingBurner, setPendingBurner] = useState<PendingDirectBurnerState | null>(null);

  // Strictly Isolated Sandbox Card Demo State (NEVER touches production Card keys or localStorage!)
  const demoCardSeedRef = useRef<Uint8Array | null>(null);
  const demoCardNextTapRef = useRef<number>(0);
  const [cardDemoCount, setCardDemoCount] = useState(0);

  // Hydrate URL params before paint (prevents any live-controls flash on ?mode=sandbox!)
  useLayoutEffect(() => {
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      const params = new URLSearchParams(window.location.search);
      const m = params.get("mode");
      if (m === "sandbox" || m === "permissions" || m === "wallet") setMode(m);
      const c = params.get("cluster");
      if (c === "devnet" || c === "mainnet-beta") setCluster(c);
      const gw = params.get("gateway");
      if (gw && /^https?:\/\//i.test(gw)) {
        // Never silently hijack relayer fees from an untrusted query parameter — require explicit confirmation!
        setPendingCustomGatewayUrl(gw.trim());
      }

      const storage = getSafeLocalStorage();
      let hex = storage?.getItem(SEED_STORAGE_KEY) ?? "";
      if (!/^[0-9a-f]{64}$/i.test(hex)) {
        hex = bytesToHex(randomBytes(32));
        try {
          storage?.setItem(SEED_STORAGE_KEY, hex);
        } catch {
          // ignore storage quota errors
        }
      }
      setSeedHex(hex);

      try {
        const rawContacts = storage?.getItem(CONTACTS_STORAGE_KEY);
        if (rawContacts) setContactBook(ContactChannelBook.fromJSON(JSON.parse(rawContacts)));
        const savedCardNonce = Number(storage?.getItem(CARD_NONCE_KEY) ?? "0");
        if (Number.isInteger(savedCardNonce) && savedCardNonce >= 0) setCardNonce(savedCardNonce);
      } catch {
        // ignore corrupt storage
      }

      // Check if Phantom/Solflare is already eagerly authorized
      const inj = getInjectedWallet();
      if (inj?.provider.publicKey) {
        setConnectedPubkey(inj.provider.publicKey.toBase58());
        setWalletLabel(inj.name);
      }
      setModeResolved(true);
    });
    return () => {
      active = false;
    };
  }, []);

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
    const symbolRank = (a: (typeof mapped)[number]) => {
      if (a.isNativeSol) return 0;
      if (a.symbol.includes("…")) return 3;
      if (!/^[A-Za-z]/.test(a.symbol)) return 2;
      return 1;
    };
    return mapped.sort((a, b) => {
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
  }, [discoveredAssets, shieldedByAssetKey]);

  const visibleVaultAssets = useMemo(() => {
    if (showEmptyAssets) return assetsWithShielded;
    const customSet = new Set(customMints);
    const nonEmpty = assetsWithShielded.filter(
      (a) =>
        a.isNativeSol ||
        a.shieldedBalance > 0n ||
        a.publicBalance > 0n ||
        a.assetKey === selectedAssetKey ||
        customSet.has(a.mint),
    );
    return nonEmpty.length > 0 ? nonEmpty : assetsWithShielded;
  }, [assetsWithShielded, showEmptyAssets, selectedAssetKey, customMints]);
  const hiddenEmptyAssetCount = Math.max(0, assetsWithShielded.length - visibleVaultAssets.length);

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
            setSyncError(err instanceof Error ? err.message : String(err));
            return null;
          }),
        ]);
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
          setStealthRegistered(Boolean(sd && sd.owner === AUDREN.programId));
        } else {
          setStealthRegistered(false);
        }

        // Check pending Direct Self-Pay burner recovery
        const savedBurner = loadNormalizedDirectBurner(getSafeLocalStorage(), AUDREN.programId);
        if (savedBurner && savedBurner.cluster === cluster) {
          const [lamports, bufInfo] = await Promise.all([
            rpc.getBalance(savedBurner.pubkey, "confirmed").catch(() => null),
            rpc.getAccountInfo(savedBurner.bufferAddress, "confirmed").catch(() => null),
          ]);
          const live = { lamports, bufferOpen: bufInfo !== null, ticketOpen: false };
          if (canAutoClearOnSync(savedBurner, live)) {
            await withDirectBurnerLock(() =>
              removeDirectBurnerIfMatches(getSafeLocalStorage(), savedBurner, AUDREN.programId),
            );
            setPendingBurner(null);
          } else {
            setPendingBurner({ ...savedBurner, ...live });
          }
        } else {
          setPendingBurner(null);
        }
      } finally {
        setSyncing(false);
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

  // Refresh active Spending Card on-chain status when on Card tab
  const refreshCardInfo = useCallback(async () => {
    if (!wallet || !activeCardAsset || !connectedPubkey) {
      setCardLiveInfo(null);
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
      setCardLiveInfo({ address: cPda, ataAddress: cAta, exists, balance, nextTap });
    } catch {
      setCardLiveInfo({ address: cPda, ataAddress: cAta, exists: false, balance: 0n, nextTap: getCardTapFloor(cPda) });
    }
  }, [wallet, activeCardAsset, connectedPubkey, cardNonce, rpc]);

  useEffect(() => {
    if (mode !== "wallet" || walletTab !== "card") return;
    const timer = window.setTimeout(() => {
      void refreshCardInfo();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [mode, walletTab, refreshCardInfo]);

  // Live Withdrawal Preview on Withdraw tab
  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || walletTab !== "exit" || !activeAsset || !ledger) {
      queueMicrotask(() => {
        if (!cancelled) setExitPreview(null);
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
        if (!cancelled) setExitPreview(null);
      });
      return () => {
        cancelled = true;
      };
    }
    let targetAmt: bigint;
    try {
      if (!exitAmount.trim()) {
        const sorted = notesForAsset.slice().sort((a, b) => (b.amount > a.amount ? 1 : -1));
        targetAmt = sorted.length >= 2 && ledger.config.allowCompactSuite ? sorted[0].amount + sorted[1].amount : sorted[0].amount;
      } else {
        targetAmt = parseStrictWebAmount(exitAmount, activeAsset.decimals);
      }
    } catch {
      queueMicrotask(() => {
        if (!cancelled) setExitPreview(null);
      });
      return () => {
        cancelled = true;
      };
    }
    void resolveWithdrawalPlan({
      mint: activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint,
      targetAmt,
      notes: notesForAsset,
      poolPauseState: ledger.config.paused,
      isDirect: submissionMode === "direct",
      hasTransferFee: activeAsset.hasTransferFee,
      transferFeeBps: activeAsset.transferFeeBps,
      transferFeeMax: activeAsset.transferFeeMax,
      fetchQuote: gatewayClient
        ? async (op): Promise<WithdrawalQuoteInfo> => {
            const q = await gatewayClient.quote({
              operation: op,
              mint: activeAsset.mint,
              createRecipientAta: !activeAsset.isNativeSol,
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
    }).then((plan) => {
      if (!cancelled) setExitPreview(plan);
    }).catch(() => {
      if (!cancelled) setExitPreview(null);
    });
    return () => {
      cancelled = true;
    };
  }, [mode, walletTab, activeAsset, ledger, recoveredNotes, exitAmount, submissionMode, gatewayClient]);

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
        demoCardNextTapRef.current = persistedTap;
        setCardDemoCount(persistedTap);
        const validOk = verifyCardSig({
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
        const ok = validOk && tamperRejected && reclaimOk;
        return {
          ok,
          tapNumber: leafIdx + 1,
          ms,
          detail: `WOTS+ tap (${proof.length} B) verified · tampered amount rejected · replay index advanced to #${persistedTap} · stateless 576 B cold reclaim verified.`,
        };
      });
  }

  function runContactChannelDemo(): Promise<{ ok: boolean; detail: string; ms: number }> {
    const t0 = performance.now();
    const bob = AudrenWallet.fromSeed(randomBytes(32));
    const aid = deriveNativeSolAssetId();
    const amt1 = 1_500_000_000n;
    const first = sendStealthXwingRandom(bob.ownerPk, bob.xwingPk, amt1, aid);
    const rec1 = receiveStealthXwing(bob.identity, first.mail1155, first.cm);
    if (!rec1) {
      return Promise.resolve({ ok: false, detail: "X-Wing decapsulation failed", ms: performance.now() - t0 });
    }
    // Rotate channel and send compact 44 B repeat payment!
    first.channel.rotate();
    const amt2 = 250_000_000n;
    const memo2 = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amt2, aid);
    const rec2 = rec1.channel.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, memo2.viewTag, memo2.memo44, 8, memo2.cm);
    const ms = performance.now() - t0;
    return Promise.resolve({
      ok: Boolean(rec2 && rec2.note.amount === amt2),
      ms,
      detail: rec2
        ? `X-Wing first-contact (${first.mail1155.length} B) -> rotated Contact Channel (epoch ${rec2.rotEpoch}) -> 44 B repeat memo + 24-bit view tag decrypted cleanly.`
        : "Repeat 44 B Contact Channel decryption failed",
    });
  }

  // =========================================================================
  // Wallet Connection & Transaction Signing Helpers
  // =========================================================================

  async function handleConnectWallet() {
    setOpError(null);
    const inj = getInjectedWallet();
    if (!inj) {
      setOpError("No Solana browser wallet detected. Install Phantom, Solflare, or Backpack (or use Sandbox / Permissions without a wallet).");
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
    buildSettlementIx: (
      payer: string,
      proofBufAddr: string | null,
      proofInline: Uint8Array,
    ) => SolanaInstruction | Promise<SolanaInstruction>;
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
    const nonce = BigInt(Date.now());
    const bufAddr = proofBufPda(AUDREN.programId, burner.publicKey, nonce).address;
    // Chunk payload strictly <= 3,600 B with 0 B inline tail so every 0x09 V1 tx stays <= ~3,890 B (< 4,096 B)
    // and ProofBuf.total_len equals the exact buffered proof length expected by `program/src/helpers.rs:1633`!
    const plan = params.proofBytes.length > 0
      ? planProofChunks(params.proofBytes, 3_600, 0)
      : { chunks: [], inlineTail: new Uint8Array(0) };
    const needsBuf = plan.chunks.length > 0;
    const bufTotalLen = params.proofBytes.length - plan.inlineTail.length;
    const fundLamports = params.fundLamportsOverride ?? (needsBuf ? 70_000_000n : 10_000_000n);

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
          fundingSubmitted: false,
          fundingConfirmed: false,
          createdAtMs: Date.now(),
        },
        AUDREN.programId,
      ),
    );
    if (!created.ok) throw new Error("Another Direct Self-Pay session is active — recover it first.");
    let curRec: PersistedDirectBurner = created.saved;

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

      // Sweep leftover SOL (including auto-refunded ProofBuf rent!) back to connected wallet
      const reclaimed = await reclaimDirectBurnerOnChain({
        rpc,
        burnerSigner: burner,
        dst: connectedPubkey,
        bufferAddress: bufAddr,
        bufferNonce: nonce,
        programId: AUDREN.programId,
      });
      if (!reclaimed.bufferOpen && reclaimed.remainingLamports <= 5_000n) {
        await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
        setPendingBurner(null);
      }
      return sigs;
    } catch (err) {
      if ((err as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
        await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
        setPendingBurner(null);
      } else if (curRec.fundingConfirmed) {
        // Auto-reclaim any open ProofBuf & leftover burner SOL immediately on failure, or surface the recovery banner!
        try {
          const recRes = await reclaimDirectBurnerOnChain({
            rpc,
            burnerSigner: burner,
            dst: connectedPubkey,
            bufferAddress: bufAddr,
            bufferNonce: nonce,
            programId: AUDREN.programId,
          });
          if (!recRes.bufferOpen && recRes.remainingLamports <= 5_000n) {
            await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getSafeLocalStorage(), curRec, AUDREN.programId));
            setPendingBurner(null);
          } else {
            setPendingBurner({
              ...curRec,
              lamports: recRes.remainingLamports,
              bufferOpen: recRes.bufferOpen,
              ticketOpen: false,
            });
          }
        } catch {
          setPendingBurner({ ...curRec, lamports: null, bufferOpen: needsBuf, ticketOpen: false });
        }
      }
      throw err;
    }
  }

  async function handleRecoverPendingBurner() {
    if (!pendingBurner || !connectedPubkey) return;
    setOpBusy("Recovering temporary Direct Self-Pay SOL & closing ProofBuf…");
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
        programId: AUDREN.programId,
      });
      if (!res.bufferOpen && res.remainingLamports <= 5_000n) {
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
        const [lamports, buf] = await Promise.all([
          rpc.getBalance(snap.pubkey, "confirmed"),
          rpc.getAccountInfo(snap.bufferAddress, "confirmed"),
        ]);
        return { lamports, bufferOpen: buf !== null, ticketOpen: false };
      },
      getBlockHeight: () => rpc.getBlockHeight("confirmed"),
    });
    if (out.status === "cleared") {
      setPendingBurner(null);
    } else if (out.status === "cooldown_active") {
      setOpError(`Safety cooldown active (${out.waitSeconds}s remaining before clearing an unconfirmed session).`);
    } else if (out.status === "still_has_funds") {
      setOpError("Temporary session still holds SOL or an open ProofBuf — click Recover SOL instead.");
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
          cardNextTap: {},
          createdAtMs: Date.now(),
        },
        pwd,
      );
      const blob = new Blob([JSON.stringify(env, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audren-vault-backup-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setOpSuccess({ title: "Encrypted vault backup downloaded", signatures: [], detail: "Keep this file and passphrase safe." });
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
    try {
      const txt = await file.text();
      const payload = await decryptVaultBackup(JSON.parse(txt), pwd);
      const parsed = parseSeedHex(payload.seedHex);
      const cleanHex = bytesToHex(parsed);
      getSafeLocalStorage()?.setItem(SEED_STORAGE_KEY, cleanHex);
      setSeedHex(cleanHex);
      if (Array.isArray(payload.contacts)) {
        const book = ContactChannelBook.fromJSON(payload.contacts);
        setContactBook(book);
        getSafeLocalStorage()?.setItem(CONTACTS_STORAGE_KEY, JSON.stringify(book.toJSON()));
      }
      setOpSuccess({ title: "Vault restored from encrypted backup", signatures: [], detail: "Auto-syncing notes from Solana…" });
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    }
  }

  // =========================================================================
  // TAB 1: SHIELD / DEPOSIT (0x03 DepositMasp + auto 0x02 RegisterAssetVault)
  // =========================================================================

  async function handleLiveDeposit() {
    if (!wallet || !connectedPubkey || !activeAsset || !ledger) return;
    setOpBusy("Preparing 1-TX Shield transaction…");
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
      if (!vaultInfo) {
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

      const sb = sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, netCredit, activeAsset.assetId);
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
          sb44: { viewTag: sb.viewTag, backup44: sb.backup44, memoPageId },
        }),
      );

      setOpBusy("Approve 1-TX Shield in your wallet…");
      const sig = await signAndSendWithExtension(ixs);
      setDepositAmount("");
      setOpSuccess({
        title: `Shielded ${formatCompactBalance(netCredit, activeAsset.decimals, 6)} ${activeAsset.symbol}`,
        signatures: [sig],
        detail: "1-TX deposit confirmed with 44 B encrypted self-backup for zero-indexer seed recovery.",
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
    setOpBusy("Syncing fresh Epoch 0 state…");
    setOpError(null);
    setOpSuccess(null);
    setGeneratedBearerLink(null);
    try {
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
      const bobPkHex = bytesToHex(digestToBytes(bobOwnerPk));
      const existingCh = isThirdParty && !bearerLinkCreated ? contactBook.getChannel(bobPkHex) : null;
      const needsXwing = Boolean(isThirdParty && !bearerLinkCreated && !existingCh && bobXwingPk);

      // Quote Gateway fee if relaying via Gateway
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      if (gatewayClient) {
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({
            operation: "spend",
            mint: activeAsset.mint,
            hasXwing: needsXwing,
            hasCompactMemo: true,
          }),
        ]);
        relayerFee = BigInt(q.totalFeeAtomic);
        feeDest = relayerFee > 0n ? q.feeDest : undefined;
        quoteId = q.quoteId;
        boundRelayer = gwInfo.feePayer;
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
      const suiteId: ProofSuiteId = n2
        ? SUITE_2IN_COMPACT
        : freshLedger.config.allowCompactSuite
          ? SUITE_1IN_COMPACT
          : SUITE_1IN_UNION;
      if (n2 && !freshLedger.config.allowCompactSuite) {
        throw new Error("2-in note merge requires compact suite enabled on PoolConfig; send an amount covered by a single note.");
      }

      const chgAmt = sel.change;
      const hasChg = chgAmt > 0n;
      const hasBob = true;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, chgAmt, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb44 = chgSb ? { viewTag: chgSb.viewTag, backup44: chgSb.backup44 } : undefined;

      let bobRho = digestFromSeed("AUDR-BOB-RHO|", randomBytes(32));
      let cmBob = hashNoteU64(bobOwnerPk, bobRho, targetAmt, activeAsset.assetId);

      // Build encrypted memos (SelfBackup + ContactChannel or X-Wing or Bearer memo)
      let bobCh44: { viewTag: Uint8Array; memo44: Uint8Array } | undefined;
      let bobXwing: Uint8Array | undefined;
      let nextChannelToSave: ContactChannel | null = null;

      if (bearerWalletObj) {
        const bm = sealBearerFundingMemo(bearerWalletObj, targetAmt, activeAsset.assetId);
        bobRho = bm.rho;
        cmBob = bm.cm;
        bobCh44 = { viewTag: bm.viewTag, memo44: bm.backup44 };
      } else if (!isThirdParty) {
        const selfBob = sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, targetAmt, activeAsset.assetId);
        bobRho = selfBob.rho;
        cmBob = selfBob.cm;
        bobCh44 = { viewTag: selfBob.viewTag, memo44: selfBob.backup44 };
      } else if (existingCh) {
        // Reuse active Contact Channel epoch (fresh random nonce + 24-bit view tag per payment — no epoch drift!)
        const pay = existingCh.sealPaymentRandom(CH_DIR_INIT_TO_RESP, targetAmt, activeAsset.assetId);
        bobRho = pay.rho;
        cmBob = pay.cm;
        bobCh44 = { viewTag: pay.viewTag, memo44: pay.memo44 };
        nextChannelToSave = existingCh;
      } else if (bobXwingPk) {
        const sent = sendStealthXwingRandom(bobOwnerPk, bobXwingPk, targetAmt, activeAsset.assetId);
        bobRho = sent.rho;
        cmBob = sent.cm;
        bobXwing = sent.mail1155;
        nextChannelToSave = sent.channel;
      }

      let spendFlags = SPEND_FLAGS.HAS_BOB;
      if (hasChg) spendFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb44) spendFlags |= SPEND_FLAGS.HAS_SB44;
      if (bobCh44) spendFlags |= SPEND_FLAGS.HAS_BOB_CH44;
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
        sb44,
        bobCh44,
        bobXwing,
        boundRelayer,
      });

      const in1 = freshLedger.forest.witnessFor(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.amount, n1.assetId, n1.globalPos);
      const in2 = n2
        ? freshLedger.forest.witnessFor(n2.ephemSpendSk ?? wallet.spendSk, n2.rho, n2.amount, n2.assetId, n2.globalPos)
        : undefined;

      setOpBusy(`Generating post-quantum SmallWood+GKR proof in WASM (${suiteId === SUITE_1IN_UNION ? "Union 15 KB" : suiteId === SUITE_1IN_COMPACT ? "Express 11.4 KB" : "2-in Merge 14.1 KB"})…`);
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

      // Build Depth-30 IMT witness(es) from freshLedger
      const { imtWit1, imtWit2 } = buildImtWitnessPair(freshLedger, proved.nf1, n2 ? proved.nf2 : undefined);

      const memoPage1 = freshLedger.config.activeMemoPage;
      const ctPage = freshLedger.config.activeCtPage;

      const buildSpend = (payer: string, proofBufAddr: string | null, proofInline: Uint8Array) =>
        ixSpendMasp({
          programId: AUDREN.programId,
          payer,
          epoch: 0,
          suiteId,
          targetSeq: freshLedger.pool.nextSeq,
          liveNextSeq: freshLedger.pool.nextSeq,
          liveNfCount: freshLedger.pool.nfCount,
          nf1: proved.nf1,
          imtWit1,
          nf2: n2 && imtWit2 ? { nf: proved.nf2, imtWit: imtWit2 } : undefined,
          cmChg,
          cmBob,
          pubAmount: 0n,
          relayerFee,
          assetKind,
          assetId: activeAsset.assetId,
          mint: isSol ? undefined : activeAsset.mint,
          tokenProg: isSol ? undefined : activeAsset.tokenProgram,
          feeDest,
          sb44,
          bobCh44,
          bobXwing,
          memoPage1: sb44 || bobCh44 ? memoPage1 : undefined,
          ctPage: bobXwing ? ctPage : undefined,
          proofBuf: proofBufAddr ? { address: proofBufAddr, autoClose: true } : undefined,
          proofInline,
          boundRelayer,
        });

      let sigs: string[];
      let txConfirmed = true;
      if (gatewayClient && boundRelayer) {
        setOpBusy("Submitting private spend through Gateway…");
        const placeholderBuf = proofBufPda(AUDREN.programId, boundRelayer, 0n).address;
        const settleIx = buildSpend(boundRelayer, placeholderBuf, new Uint8Array(0));
        const proofBufAccountIndex = settleIx.keys.length - 1;
        const relayed = await gatewayClient.relayVault({
          operationId: createOperationId("send"),
          kind: "spend",
          suiteId,
          proofBase64: bytesToBase64(proved.proofBytes),
          inlineTailBytes: 0,
          settlementIxBase64: bytesToBase64(settleIx.data),
          settlementAccounts: settleIx.keys,
          proofBufAccountIndex,
          computeUnitLimit: 1_400_000,
          quoteId,
        });
        const settled = await awaitGatewayRelay(gatewayClient, relayed);
        sigs = settled.signatures;
        txConfirmed = settled.confirmed;
      } else {
        setOpBusy("Executing Direct Self-Pay private spend (zero gateway)…");
        sigs = await executeDirectSelfPay({
          proofBytes: proved.proofBytes,
          buildSettlementIx: buildSpend,
          computeUnitLimit: 1_400_000,
        });
      }

      if (nextChannelToSave) {
        contactBook.saveChannel(nextChannelToSave, { address: rawRecip });
        getSafeLocalStorage()?.setItem(CONTACTS_STORAGE_KEY, JSON.stringify(contactBook.toJSON()));
      }
      if (bearerLinkCreated) setGeneratedBearerLink(bearerLinkCreated);
      setSendAmount("");
      setOpSuccess({
        title: txConfirmed
          ? bearerLinkCreated
            ? `Bearer Claim Link funded (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
            : `Private payment sent (${formatCompactBalance(targetAmt, activeAsset.decimals, 6)} ${activeAsset.symbol})`
          : `Private payment submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? `Proved in ${proved.proveMs.toFixed(0)} ms (${proved.proofBytes.length.toLocaleString()} B SmallWood+GKR · 0 B setup).`
          : `Gateway accepted the proof (${proved.proofBytes.length.toLocaleString()} B); check Solscan or refresh shortly to verify final confirmation.`,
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
    setOpBusy("Creating 1,024-tap WOTS+ Spending Card on-chain (0x0C)…");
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
        detail: `1,024 one-time post-quantum WOTS+ taps ready · Card PDA ${shortMintLabel(ctx.cPda)}.`,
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
      const ctx = getActiveCardContext();
      const amt = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const dest = ctx.isSol ? ctx.cPda : ctx.cAta;
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      if (gatewayClient) {
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({ operation: "spend", mint: activeCardAsset.mint, hasCompactMemo: true }),
        ]);
        relayerFee = BigInt(q.totalFeeAtomic);
        feeDest = relayerFee > 0n ? q.feeDest : undefined;
        quoteId = q.quoteId;
        boundRelayer = gwInfo.feePayer;
      }
      const sel = selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + relayerFee);
      if (!sel.ok) throw new Error("Insufficient shielded Vault balance to fund Card.");
      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      if (n2 && !freshLedger.config.allowCompactSuite) {
        throw new Error("2-in note merge requires compact suite enabled on PoolConfig; fund an amount covered by a single note.");
      }
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_COMPACT : freshLedger.config.allowCompactSuite ? SUITE_1IN_COMPACT : SUITE_1IN_UNION;
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, sel.change, activeCardAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb44 = chgSb ? { viewTag: chgSb.viewTag, backup44: chgSb.backup44 } : undefined;
      let cfFlags = 0;
      if (hasChg) cfFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb44) cfFlags |= SPEND_FLAGS.HAS_SB44;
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
        sb44,
        boundRelayer,
      });
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.amount, n1.assetId, n1.globalPos),
        in2: n2 ? freshLedger.forest.witnessFor(n2.ephemSpendSk ?? wallet.spendSk, n2.rho, n2.amount, n2.assetId, n2.globalPos) : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: amt + relayerFee,
        pubAsset: activeCardAsset.assetId,
      });
      const { imtWit1, imtWit2 } = buildImtWitnessPair(freshLedger, proved.nf1, n2 ? proved.nf2 : undefined);
      const buildIx = (payer: string, buf: string | null, inline: Uint8Array) =>
        ixSpendMasp({
          programId: AUDREN.programId,
          payer,
          epoch: 0,
          suiteId,
          targetSeq: freshLedger.pool.nextSeq,
          liveNextSeq: freshLedger.pool.nextSeq,
          liveNfCount: freshLedger.pool.nfCount,
          nf1: proved.nf1,
          imtWit1,
          nf2: n2 && imtWit2 ? { nf: proved.nf2, imtWit: imtWit2 } : undefined,
          cmChg,
          pubAmount: amt,
          relayerFee,
          assetKind: ctx.assetKind,
          assetId: activeCardAsset.assetId,
          mint: ctx.isSol ? undefined : activeCardAsset.mint,
          tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
          recipient: dest,
          feeDest,
          sb44,
          memoPage1: sb44 ? freshLedger.config.activeMemoPage : undefined,
          proofBuf: buf ? { address: buf, autoClose: true } : undefined,
          proofInline: inline,
          boundRelayer,
        });

      let sigs: string[];
      let txConfirmed = true;
      if (gatewayClient && boundRelayer) {
        const placeholderBuf = proofBufPda(AUDREN.programId, boundRelayer, 0n).address;
        const settleIx = buildIx(boundRelayer, placeholderBuf, new Uint8Array(0));
        const res = await gatewayClient.relayVault({
          operationId: createOperationId("cardfund"),
          kind: "spend",
          suiteId,
          proofBase64: bytesToBase64(proved.proofBytes),
          inlineTailBytes: 0,
          settlementIxBase64: bytesToBase64(settleIx.data),
          settlementAccounts: settleIx.keys,
          proofBufAccountIndex: settleIx.keys.length - 1,
          computeUnitLimit: 1_400_000,
          quoteId,
        });
        const settled = await awaitGatewayRelay(gatewayClient, res);
        sigs = settled.signatures;
        txConfirmed = settled.confirmed;
      } else {
        sigs = await executeDirectSelfPay({ proofBytes: proved.proofBytes, buildSettlementIx: buildIx, computeUnitLimit: 1_400_000 });
      }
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
    setOpBusy("Signing 1-TX WOTS+ Spending Card tap (0x0F CardPay)…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const ctx = getActiveCardContext();
      const recipOwner = cardPayRecipient.trim();
      if (!isValidSolanaPubkey(recipOwner)) throw new Error("Enter a valid Solana recipient address.");
      const amt = parseStrictWebAmount(cardPayAmount, activeCardAsset.decimals);
      const slot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(slot) + 300n;
      const recipientDest = ctx.isSol
        ? recipOwner
        : associatedTokenAddress(recipOwner, activeCardAsset.mint, activeCardAsset.tokenProgram).address;

      let payer = connectedPubkey ?? "";
      let fee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      if (gatewayClient) {
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({ operation: "card_pay", mint: activeCardAsset.mint, createRecipientAta: !ctx.isSol }),
        ]);
        payer = gwInfo.feePayer;
        fee = BigInt(q.totalFeeAtomic);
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
          ensureAtas: ctx.isSol
            ? undefined
            : [{ owner: recipOwner, mint: activeCardAsset.mint, tokenProgram: activeCardAsset.tokenProgram }],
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
        const existingAta = await rpc.getAccountInfo(recipientDest, "confirmed");
        sigs = await executeDirectSelfPay({
          proofBytes: new Uint8Array(0),
          fundLamportsOverride: existingAta ? 5_000_000n : 10_000_000n,
          computeUnitLimit: 140_000,
          setupIxs: existingAta
            ? undefined
            : (burnerPayer) => [
                buildCreateAtaIdempotentIx({
                  payer: burnerPayer,
                  owner: recipOwner,
                  mint: activeCardAsset.mint,
                  tokenProgramId: activeCardAsset.tokenProgram,
                }).instruction,
              ],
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
          ? `1-TX Card Tap #${usedLeafIdx + 1} paid (${formatCompactBalance(amt, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol})`
          : `Card Tap #${usedLeafIdx + 1} submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? "Zero permanent nullifier rent · WOTS+ one-time signature verified on-chain."
          : "Gateway accepted the tap; check Solscan or refresh shortly to verify final confirmation.",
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
    setOpBusy("Closing Card via instant 576 B stateless cold-seed reclaim (0x11 CardReclaim)…");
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
      const nextNonce = cardNonce + 1;
      setCardNonce(nextNonce);
      getSafeLocalStorage()?.setItem(CARD_NONCE_KEY, String(nextNonce));
      setOpSuccess({
        title: "Spending Card closed & funds reclaimed",
        signatures: [sig],
        detail: "Card tombstoned permanently (16 B AUDRCDCL); all remaining funds + ATA rent refunded.",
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
    const dstAsset =
      assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey && !a.isNativeSol) ??
      assetsWithShielded.find((a) => a.assetKey !== activeAsset.assetKey && !a.isNativeSol && a.mint !== activeAsset.mint);
    const dstMint = dstAsset?.mint ?? "";
    if (!isValidSolanaPubkey(dstMint) || dstMint === activeAsset.mint) {
      setOpError("Select a different SPL / Token-2022 output asset (e.g. USDC or WSOL) to quote a private swap.");
      return;
    }
    setQuotingSwap(true);
    setOpError(null);
    setSwapQuote(null);
    try {
      const inAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      const slip = Math.max(10, Math.min(5000, Number(swapSlippageBps) || 100));
      const url = `/api/jupiter/quote?inputMint=${encodeURIComponent(activeAsset.mint)}&outputMint=${encodeURIComponent(dstMint)}&amount=${inAmount.toString()}&slippageBps=${slip}&onlyDirectRoutes=true&maxAccounts=28`;
      const resp = await fetch(url);
      if (!resp.ok) throw new Error(`Jupiter quote failed (HTTP ${resp.status})`);
      const data = (await resp.json()) as { outAmount?: string; otherAmountThreshold?: string; priceImpactPct?: string };
      if (!data.outAmount) throw new Error("No Jupiter liquidity route found for this pair.");
      setSwapQuote({
        inAmount,
        outAmount: BigInt(data.outAmount),
        minOut: BigInt(data.otherAmountThreshold ?? data.outAmount),
        priceImpactPct: data.priceImpactPct ?? "0",
        rawQuote: data as Record<string, unknown>,
      });
      if (!swapOutAssetKey && dstAsset) setSwapOutAssetKey(dstAsset.assetKey);
    } catch (e) {
      setOpError(e instanceof Error ? e.message : String(e));
    } finally {
      setQuotingSwap(false);
    }
  }

  async function handleExecutePrivateSwap() {
    if (!wallet || !activeAsset || !swapQuote || !ledger) return;
    if (cluster === "devnet") {
      setOpError("Jupiter v1 liquidity routing runs on Solana Mainnet. Switch cluster to Mainnet or use the SDK/LiteSVM mock router for Devnet testing.");
      return;
    }
    setOpBusy("Building 2-TX Private DeFi Escrow Swap (0x0D Open + 0x0E Settle, ~1.33M CU free for Jupiter)…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey);
      if (!dstAsset) throw new Error("Select or add an output SPL / Token-2022 mint first.");
      if (activeAsset.isNativeSol || dstAsset.isNativeSol) {
        throw new Error("Private DeFi Escrow swaps operate on SPL & Token-2022 mints (select WSOL SPL instead of Native SOL).");
      }

      const freshLedger = await AudrenLedgerState.syncFromRpc(rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed", verifyTouchedShards: true });
      const rec = wallet.recoverFromLedger(freshLedger);
      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, swapQuote.inAmount);
      if (!sel.ok) throw new Error("Insufficient shielded balance for this swap.");

      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      if (n2 && !freshLedger.config.allowCompactSuite) {
        throw new Error("2-in note merge requires compact suite enabled on PoolConfig.");
      }
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_COMPACT : freshLedger.config.allowCompactSuite ? SUITE_1IN_COMPACT : SUITE_1IN_UNION;
      const nf1 = digestToBytes(hashNullifier(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.globalPos));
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

      const ephDefi = deriveDefiEphemeralRandom(wallet.spendSk);
      const recBundle = encodeDefiRecBundle(ephDefi);
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, sel.change, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb44 = chgSb ? { viewTag: chgSb.viewTag, backup44: chgSb.backup44 } : undefined;

      const curSlot = await rpc.getSlot("confirmed");
      const expirySlot = BigInt(curSlot) + 150n;

      let tktFlags = TKT_FLAGS.REFUND_LEFTOVER;
      if (hasChg) tktFlags |= TKT_FLAGS.HAS_CHG;
      if (sb44) tktFlags |= TKT_FLAGS.HAS_SB44;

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
        sb44,
      });

      setOpBusy("Generating post-quantum SmallWood+GKR swap proof in WASM…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.amount, n1.assetId, n1.globalPos),
        in2: n2 ? freshLedger.forest.witnessFor(n2.ephemSpendSk ?? wallet.spendSk, n2.rho, n2.amount, n2.assetId, n2.globalPos) : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: swapQuote.inAmount,
        pubAsset: activeAsset.assetId,
      });
      const { imtWit1, imtWit2 } = buildImtWitnessPair(freshLedger, proved.nf1, n2 ? proved.nf2 : undefined);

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
            nf2: n2 && imtWit2 ? { nf: proved.nf2, imtWit: imtWit2 } : undefined,
            cmChg,
            sb44,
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
            memoPage: sb44 ? freshLedger.config.activeMemoPage : undefined,
            proofBuf: buf ? { address: buf, autoClose: true } : undefined,
            proofInline: inline,
          }),
        postSettleSteps: async (burnerPayer) => {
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
              label: "Settling Jupiter swap & re-shielding output privately (0x0E SettleDefiEscrow, 1.4M CU V1)…",
              instructions: [settleIx],
              computeUnitLimit: 1_400_000,
            },
          ];
        },
      });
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

  // =========================================================================
  // TAB 5: PUBLIC WITHDRAWAL / FULL EXIT (0x04 SpendMasp)
  // =========================================================================

  async function handleWithdrawOrExit() {
    if (!wallet || !activeAsset || !ledger) return;
    setOpBusy("Checking live withdrawal terms & syncing Epoch 0…");
    setOpError(null);
    setOpSuccess(null);
    try {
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
        : sorted.length >= 2 && freshLedger.config.allowCompactSuite
          ? sorted[0].amount + sorted[1].amount
          : sorted[0].amount;

      let boundRelayer: string | undefined;
      if (gatewayClient) {
        const info = await verifyGatewayInfo(gatewayClient);
        boundRelayer = info.feePayer;
      }

      const freshPlan = await resolveWithdrawalPlan({
        mint: activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint,
        targetAmt,
        notes: notesForAsset,
        poolPauseState: freshLedger.config.paused,
        isDirect: submissionMode === "direct",
        hasTransferFee: activeAsset.hasTransferFee,
        transferFeeBps: activeAsset.transferFeeBps,
        transferFeeMax: activeAsset.transferFeeMax,
        fetchQuote: gatewayClient
          ? async (op): Promise<WithdrawalQuoteInfo> => {
              const q = await gatewayClient.quote({ operation: op, mint: activeAsset.mint, createRecipientAta: !activeAsset.isNativeSol });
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
        previewPlan: exitPreview,
        freshPlan,
        isDirect: submissionMode === "direct",
        format: { decimals: activeAsset.decimals, symbol: activeAsset.symbol },
        nowMs: Date.now(),
      });
      if (verdict.status === "blocked") throw new Error(verdict.reason);
      if (verdict.status === "reconfirm") {
        setExitPreview(verdict.freshPlan);
        setOpError(verdict.reason);
        return;
      }

      const plan = verdict.plan;
      if (!plan.plan.selection.ok) throw new Error(plan.summary);
      const isSol = Boolean(activeAsset.isNativeSol);
      const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;
      const recipientDest = isSol
        ? dstOwner
        : associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;

      const n1 = plan.plan.selection.selected[0];
      const n2 = plan.plan.selection.selected.length === 2 ? plan.plan.selection.selected[1] : undefined;
      if (n2 && !freshLedger.config.allowCompactSuite) {
        throw new Error("2-in note merge requires compact suite enabled on PoolConfig.");
      }
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_COMPACT : freshLedger.config.allowCompactSuite ? SUITE_1IN_COMPACT : SUITE_1IN_UNION;
      const hasChg = plan.privateChange > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.spendSk, wallet.ownerPk, plan.privateChange, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb44 = chgSb ? { viewTag: chgSb.viewTag, backup44: chgSb.backup44 } : undefined;
      const feeDest = plan.feeAmt > 0n ? plan.quote?.feeDest : undefined;

      let exFlags = 0;
      if (hasChg) exFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb44) exFlags |= SPEND_FLAGS.HAS_SB44;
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
        sb44,
        boundRelayer,
      });

      setOpBusy("Generating post-quantum SmallWood+GKR withdrawal proof in WASM…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(n1.ephemSpendSk ?? wallet.spendSk, n1.rho, n1.amount, n1.assetId, n1.globalPos),
        in2: n2 ? freshLedger.forest.witnessFor(n2.ephemSpendSk ?? wallet.spendSk, n2.rho, n2.amount, n2.assetId, n2.globalPos) : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: plan.privateChange,
        hasChg,
        hasBob: false,
        pubTotal: plan.pubOut + plan.feeAmt,
        pubAsset: activeAsset.assetId,
      });

      const { imtWit1, imtWit2 } = buildImtWitnessPair(freshLedger, proved.nf1, n2 ? proved.nf2 : undefined);
      const buildIx = (payer: string, buf: string | null, inline: Uint8Array) =>
        ixSpendMasp({
          programId: AUDREN.programId,
          payer,
          epoch: 0,
          suiteId,
          targetSeq: freshLedger.pool.nextSeq,
          liveNextSeq: freshLedger.pool.nextSeq,
          liveNfCount: freshLedger.pool.nfCount,
          nf1: proved.nf1,
          imtWit1,
          nf2: n2 && imtWit2 ? { nf: proved.nf2, imtWit: imtWit2 } : undefined,
          cmChg,
          pubAmount: plan.pubOut,
          relayerFee: plan.feeAmt,
          assetKind,
          assetId: activeAsset.assetId,
          mint: isSol ? undefined : activeAsset.mint,
          tokenProg: isSol ? undefined : activeAsset.tokenProgram,
          recipient: recipientDest,
          feeDest,
          sb44,
          memoPage1: sb44 ? freshLedger.config.activeMemoPage : undefined,
          proofBuf: buf ? { address: buf, autoClose: true } : undefined,
          proofInline: inline,
          boundRelayer,
        });

      let sigs: string[];
      let txConfirmed = true;
      if (gatewayClient && boundRelayer) {
        setOpBusy("Relaying withdrawal through Gateway…");
        const placeholderBuf = proofBufPda(AUDREN.programId, boundRelayer, 0n).address;
        const settleIx = buildIx(boundRelayer, placeholderBuf, new Uint8Array(0));
        const res = await gatewayClient.relayVault({
          operationId: createOperationId("exit"),
          kind: "spend",
          suiteId,
          proofBase64: bytesToBase64(proved.proofBytes),
          inlineTailBytes: 0,
          settlementIxBase64: bytesToBase64(settleIx.data),
          settlementAccounts: settleIx.keys,
          proofBufAccountIndex: settleIx.keys.length - 1,
          computeUnitLimit: 1_400_000,
          ensureAtas: isSol ? undefined : [{ owner: dstOwner, mint: activeAsset.mint, tokenProgram: activeAsset.tokenProgram }],
          quoteId: plan.quote?.quoteId,
        });
        const settled = await awaitGatewayRelay(gatewayClient, res);
        sigs = settled.signatures;
        txConfirmed = settled.confirmed;
      } else {
        setOpBusy("Executing Direct Self-Pay withdrawal (zero gateway)…");
        sigs = await executeDirectSelfPay({
          proofBytes: proved.proofBytes,
          setupIxs: isSol
            ? undefined
            : (payer) => [buildCreateAtaIdempotentIx({ payer, owner: dstOwner, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction],
          buildSettlementIx: buildIx,
          computeUnitLimit: 1_400_000,
        });
      }

      setExitAmount("");
      setOpSuccess({
        title: txConfirmed
          ? `Withdrew ${formatCompactBalance(plan.recipientNet, activeAsset.decimals, 6)} ${activeAsset.symbol}`
          : `Withdrawal submitted — awaiting on-chain confirmation`,
        signatures: sigs,
        detail: txConfirmed
          ? hasChg
            ? `Remaining ${formatCompactBalance(plan.privateChange, activeAsset.decimals, 6)} ${activeAsset.symbol} stayed privately in your Vault.`
            : "Full public exit confirmed (zero private change)."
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
    setMode(next);
    setOpError(null);
    setOpSuccess(null);
    const u = new URL(window.location.href);
    if (next === "wallet") u.searchParams.delete("mode");
    else u.searchParams.set("mode", next);
    window.history.replaceState({}, "", u.toString());
  }

  const fullAddr = wallet ? wallet.fullAddress() : "";
  const compactAddr = wallet && connectedPubkey ? wallet.compactAddress(pubkeyBytes(connectedPubkey)) : fullAddr;

  return (
    <div className="page-shell">
      <SiteHeader current="demo" />
      <main style={{ padding: "36px 0 72px" }}>
        <div className="container" style={{ maxWidth: 1120 }}>
          {/* Top Header & Mode Switcher */}
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "flex-end",
              gap: 16,
              paddingBottom: 20,
              borderBottom: "1px solid var(--rule)",
              marginBottom: 24,
            }}
          >
            <div>
              <h1 style={{ fontSize: "clamp(1.7rem, 3vw, 2.3rem)", margin: 0, letterSpacing: "-0.02em" }}>
                {!modeResolved
                  ? "Audren App"
                  : mode === "permissions"
                    ? "Proof permissions"
                    : mode === "sandbox"
                      ? "Post-quantum browser sandbox"
                      : "Audren Shielded Vault"}
              </h1>
              <p style={{ color: "var(--ink-muted)", margin: "6px 0 0", fontSize: 14.5, maxWidth: 640 }}>
                {!modeResolved
                  ? "Loading local post-quantum workspace…"
                  : mode === "permissions"
                    ? "Control who can verify your balance, how often, and for how long — without sharing your wallet or permanent viewing key."
                    : mode === "sandbox"
                      ? "Run real zero-setup SmallWood+GKR proofs, isolated 1-TX WOTS+ Spending Card taps, and hybrid X-Wing channels with zero wallet required."
                      : "Shield any SPL or Token-2022 asset, pay privately, tap a 1-TX Spending Card, swap privately via Jupiter, or submit directly without a gateway."}
              </p>
            </div>

            <div
              role="tablist"
              aria-label="App workspace mode"
              style={{
                display: "inline-flex",
                background: "var(--paper-alt, #efede7)",
                padding: 4,
                borderRadius: 6,
                border: "1px solid var(--rule)",
                gap: 4,
              }}
            >
              {(
                [
                  ["wallet", "Wallet", Wallet],
                  ["permissions", "Permissions", ShieldCheck],
                  ["sandbox", "Sandbox", Cpu],
                ] as const
              ).map(([id, label, Icon]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  onClick={() => switchMode(id)}
                  className={mode === id ? "btn-ink" : "btn-secondary"}
                  style={{
                    padding: "7px 14px",
                    fontSize: 13,
                    border: mode === id ? undefined : "1px solid transparent",
                    background: mode === id ? undefined : "transparent",
                  }}
                >
                  <Icon size={14} aria-hidden="true" /> {label}
                </button>
              ))}
            </div>
          </div>

          {!modeResolved ? (
            <div style={{ padding: 48, textAlign: "center", color: "var(--ink-muted)", fontSize: 14 }}>
              <Loader2 size={18} className="animate-spin" style={{ display: "inline", marginRight: 8 }} />
              Initializing workspace…
            </div>
          ) : mode === "permissions" ? (
            <DemoPermissionsView
              cluster={cluster}
              rpc={rpc}
              wallet={wallet}
              ledger={ledger}
              shieldedNotes={recoveredNotes}
              discoveredAssets={discoveredAssets}
              onAddCustomMint={handleAddCustomMint}
            />
          ) : mode === "sandbox" ? (
            <DemoSandboxView
              onRunCardTap={runLocalCardDemoTap}
              onRunContactChannel={runContactChannelDemo}
              cardDemoCount={cardDemoCount}
            />
          ) : (
            /* ==================== MODE 1: LIVE WALLET VAULT ==================== */
            <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
              {/* Control Bar: Cluster, Route, Connected Wallet, Silent Sync Status */}
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: 10,
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "12px 16px",
                  borderRadius: 8,
                  border: "1px solid var(--rule)",
                  background: "var(--paper)",
                }}
              >
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                  {(["mainnet-beta", "devnet"] as const).map((c) => (
                    <button
                      key={c}
                      type="button"
                      className={cluster === c ? "btn-ink" : "btn-secondary"}
                      style={{ padding: "5px 11px", fontSize: 12.5 }}
                      onClick={() => setCluster(c)}
                    >
                      {c === "mainnet-beta" ? "Mainnet" : "Devnet"}
                    </button>
                  ))}

                  <span style={{ color: "var(--rule)" }}>|</span>

                  <select
                    aria-label="Transaction submission route"
                    value={submissionMode}
                    onChange={(e) => setSubmissionMode(e.target.value as SubmissionMode)}
                    style={{ ...INPUT_STYLE, width: "auto", padding: "5px 10px", fontSize: 12.5 }}
                  >
                    <option value="gateway">Route: Audren Gateway (gasless / 0 SOL)</option>
                    <option value="custom">Route: Custom Gateway URL</option>
                    <option value="direct">Route: Direct Self-Pay (zero gateway)</option>
                  </select>

                  {submissionMode === "custom" && (
                    <input
                      type="url"
                      value={customGatewayUrl}
                      onChange={(e) => setCustomGatewayUrl(e.target.value)}
                      placeholder="https://my-gateway.workers.dev"
                      style={{ ...INPUT_STYLE, width: 220, padding: "5px 9px", fontSize: 12 }}
                    />
                  )}
                </div>

                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                  <span style={{ fontSize: 12, color: "var(--ink-muted)", fontFamily: "var(--font-mono)" }}>
                    {syncing
                      ? "Auto-syncing gMA…"
                      : ledger
                        ? `Epoch 0 · ${ledger.pool.nextSeq} notes · ${recoveredNotes.length} unspent`
                        : syncError
                          ? "Epoch sync pending"
                          : "Ready"}
                    {lastSyncedAt && !syncing ? ` · ${new Date(lastSyncedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : ""}
                  </span>
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ padding: "5px 9px", fontSize: 12 }}
                    onClick={() => void syncAll()}
                    disabled={syncing}
                    title="Refresh on-chain state"
                  >
                    <RefreshCw size={12} className={syncing ? "animate-spin" : undefined} />
                  </button>
                  {connectedPubkey ? (
                    <span
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: 12,
                        padding: "5px 10px",
                        borderRadius: 4,
                        border: "1px solid #1a7f4b",
                        background: "rgba(26, 127, 75, 0.06)",
                      }}
                    >
                      {walletLabel ?? "Wallet"}: {shortMintLabel(connectedPubkey)}
                    </span>
                  ) : (
                    <button type="button" className="btn-ink" style={{ padding: "6px 12px", fontSize: 12.5 }} onClick={handleConnectWallet}>
                      <Wallet size={13} /> Connect Solana wallet
                    </button>
                  )}
                </div>
              </div>

              {/* Explicit confirmation banner for untrusted ?gateway= URL parameter */}
              {pendingCustomGatewayUrl && (
                <div
                  style={{
                    padding: "12px 16px",
                    borderRadius: 8,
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
                      className="btn-ink"
                      style={{ fontSize: 12 }}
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
                      style={{ fontSize: 12 }}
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
                    borderRadius: 8,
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
                    {pendingBurner.bufferOpen ? " + open ProofBuf rent" : ""}.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button type="button" className="btn-ink" style={{ fontSize: 12 }} onClick={handleRecoverPendingBurner} disabled={Boolean(opBusy)}>
                      Recover SOL &amp; close buffer
                    </button>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12 }} onClick={handleClearEmptyBurner} disabled={Boolean(opBusy)}>
                      Clear if empty
                    </button>
                  </div>
                </div>
              )}

              {/* Shielded Balances + Shareable Address + Seed Backup Strip */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 16 }}>
                <div style={{ background: "var(--paper)", border: "1px solid var(--rule)", borderRadius: 8, padding: 18 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 10 }}>
                    <strong style={{ fontSize: 14 }}>Your assets (public wallet &amp; private vault)</strong>
                    {hiddenEmptyAssetCount > 0 || showEmptyAssets ? (
                      <button
                        type="button"
                        onClick={() => setShowEmptyAssets((v) => !v)}
                        style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--accent)", textDecoration: "underline" }}
                      >
                        {showEmptyAssets ? "Hide empty" : `Show empty (${hiddenEmptyAssetCount})`}
                      </button>
                    ) : (
                      <span style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>Discovered dynamically</span>
                    )}
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 190, overflowY: "auto" }}>
                    {visibleVaultAssets.map((a) => {
                      const active = activeAsset?.assetKey === a.assetKey;
                      return (
                        <button
                          key={a.assetKey}
                          type="button"
                          onClick={() => setSelectedAssetKey(a.assetKey)}
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            padding: "8px 10px",
                            borderRadius: 6,
                            border: active ? "1.5px solid var(--ink)" : "1px solid var(--rule)",
                            background: active ? "var(--paper-alt, #f5f3ed)" : "transparent",
                            cursor: "pointer",
                            textAlign: "left",
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 600, fontSize: 13 }}>
                              {a.symbol}{" "}
                              {a.isToken2022 && (
                                <span style={{ fontSize: 10.5, fontFamily: "var(--font-mono)", color: "var(--ink-muted)" }}>
                                  T22{a.transferFeeBps ? ` ${(a.transferFeeBps / 100).toFixed(2)}%` : ""}
                                </span>
                              )}
                            </div>
                            <div style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                              Public: {formatCompactBalance(a.publicBalance, a.decimals, 4)}
                            </div>
                          </div>
                          <div style={{ textAlign: "right" }}>
                            <div style={{ fontFamily: "var(--font-mono)", fontWeight: 600, fontSize: 13 }}>
                              {formatCompactBalance(a.shieldedBalance, a.decimals, 4)}
                            </div>
                            <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Shielded</div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                  <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
                    <input
                      type="text"
                      value={customMintInput}
                      onChange={(e) => setCustomMintInput(e.target.value)}
                      placeholder="Add any SPL / Token-2022 mint…"
                      style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontSize: 12, fontFamily: "var(--font-mono)" }}
                    />
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74, fontSize: 12 }}
                      onClick={() => void handleAddCustomMint()}
                    >
                      <Plus size={13} /> Add
                    </button>
                  </div>
                </div>

                <div style={{ background: "var(--paper)", border: "1px solid var(--rule)", borderRadius: 8, padding: 18, display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ fontSize: 14 }}>Your private receiving address</strong>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ padding: "4px 9px", fontSize: 11.5 }}
                      onClick={() => setShowSeedTools((v) => !v)}
                    >
                      <KeyRound size={12} /> {showSeedTools ? "Hide backup" : "Seed & backup"}
                    </button>
                  </div>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, wordBreak: "break-all", padding: "8px 10px", background: "var(--paper-alt, #f6f4ef)", borderRadius: 4, border: "1px solid var(--rule)" }}>
                    {shortHash(fullAddr, 22, 16)}
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12 }} onClick={() => void copyText("full-addr", fullAddr)}>
                      {copiedId === "full-addr" ? <Check size={12} /> : <Copy size={12} />} Copy full address (audpq1…)
                    </button>
                    {connectedPubkey && !stealthRegistered && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12 }} onClick={handleRegisterStealthDir} disabled={Boolean(opBusy)}>
                        Register short address (0x06)
                      </button>
                    )}
                    {connectedPubkey && stealthRegistered && (
                      <button type="button" className="btn-secondary" style={{ fontSize: 12 }} onClick={() => void copyText("compact-addr", compactAddr)}>
                        {copiedId === "compact-addr" ? <Check size={12} /> : <Copy size={12} />} Copy short aud1…
                      </button>
                    )}
                  </div>

                  {showSeedTools && (
                    <div style={{ marginTop: 6, paddingTop: 10, borderTop: "1px solid var(--rule)", display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button type="button" className="btn-secondary" style={{ fontSize: 11.5 }} onClick={() => void copyText("seed", seedHex)}>
                          {copiedId === "seed" ? <Check size={12} /> : <Copy size={12} />} Copy 32-byte recovery seed
                        </button>
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input
                          type="password"
                          value={backupPassword}
                          onChange={(e) => setBackupPassword(e.target.value)}
                          placeholder="Backup passphrase (8+ chars)"
                          style={{ ...INPUT_STYLE, fontSize: 12 }}
                        />
                        <button type="button" className="btn-secondary" style={{ whiteSpace: "nowrap", fontSize: 11.5 }} onClick={handleExportEncryptedBackup}>
                          <Download size={12} /> Export
                        </button>
                        <label className="btn-secondary" style={{ whiteSpace: "nowrap", fontSize: 11.5, cursor: "pointer", display: "inline-flex", alignItems: "center", gap: 4 }}>
                          <Upload size={12} /> Import
                          <input type="file" accept=".json" style={{ display: "none" }} onChange={(e) => void handleImportEncryptedBackup(e.target.files?.[0] ?? null)} />
                        </label>
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input
                          type="password"
                          value={importSeedInput}
                          onChange={(e) => setImportSeedInput(e.target.value)}
                          placeholder="Restore from 64-hex seed…"
                          style={{ ...INPUT_STYLE, fontSize: 12, fontFamily: "var(--font-mono)" }}
                        />
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ whiteSpace: "nowrap", fontSize: 11.5 }}
                          onClick={() => {
                            try {
                              const clean = bytesToHex(parseSeedHex(importSeedInput));
                              getSafeLocalStorage()?.setItem(SEED_STORAGE_KEY, clean);
                              setSeedHex(clean);
                              setImportSeedInput("");
                            } catch (e) {
                              setOpError(e instanceof Error ? e.message : String(e));
                            }
                          }}
                        >
                          Restore seed
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Action Workbench (5 Executable Tabs) */}
              <div style={{ background: "var(--paper)", border: "1px solid var(--rule)", borderRadius: 8, padding: 22 }}>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, borderBottom: "1px solid var(--rule)", paddingBottom: 14, marginBottom: 18 }}>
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
                      type="button"
                      className={walletTab === id ? "btn-ink" : "btn-secondary"}
                      style={{ padding: "7px 13px", fontSize: 13 }}
                      onClick={() => {
                        setWalletTab(id);
                        setOpError(null);
                      }}
                    >
                      <Icon size={14} aria-hidden="true" /> {label}
                    </button>
                  ))}
                </div>

                {/* Global Operation Status Banner */}
                {opBusy && (
                  <div style={{ marginBottom: 14, padding: 12, borderRadius: 6, border: "1px solid var(--ink)", background: "var(--paper-alt, #f6f4ef)", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
                    <Loader2 size={15} className="animate-spin" /> <span>{opBusy}</span>
                  </div>
                )}
                {opError && (
                  <div style={{ marginBottom: 14, padding: 12, borderRadius: 6, border: "1px solid #c0392b", color: "#9c2b28", fontSize: 13, display: "flex", gap: 8 }}>
                    <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 2 }} /> <span>{opError}</span>
                  </div>
                )}
                {opSuccess && (
                  <div style={{ marginBottom: 14, padding: 12, borderRadius: 6, border: "1px solid #1a7f4b", background: "rgba(26, 127, 75, 0.06)", fontSize: 13 }}>
                    <div style={{ fontWeight: 600 }}>{opSuccess.title}</div>
                    {opSuccess.detail && <div style={{ color: "var(--ink-muted)", marginTop: 3 }}>{opSuccess.detail}</div>}
                    {opSuccess.signatures.length > 0 && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 6 }}>
                        {opSuccess.signatures.map((sig, i) => (
                          <a
                            key={sig}
                            href={solscanTxUrl(sig, cluster)}
                            target="_blank"
                            rel="noreferrer"
                            style={{ fontFamily: "var(--font-mono)", fontSize: 12, textDecoration: "underline" }}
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
                  <div style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 560 }}>
                    <div style={{ fontSize: 13, color: "var(--ink-muted)" }}>
                      Shields <strong>{activeAsset.symbol}</strong> into the shared 889M-note Epoch 0 MASP in <strong>1 transaction today</strong> (~44k–76k CU).
                      Public wallet balance: <strong>{formatCompactBalance(activeAsset.publicBalance, activeAsset.decimals, 6)} {activeAsset.symbol}</strong>.
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                      <span>Amount ({activeAsset.symbol})</span>
                      <input
                        type="text"
                        inputMode="decimal"
                        value={depositAmount}
                        onChange={(e) => setDepositAmount(e.target.value)}
                        placeholder={`e.g. ${activeAsset.isNativeSol ? "0.05" : "10"}`}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    <button
                      type="button"
                      className="btn-ink"
                      disabled={Boolean(opBusy) || !connectedPubkey || !depositAmount.trim()}
                      onClick={handleLiveDeposit}
                    >
                      <ArrowDownToLine size={14} /> {connectedPubkey ? `Shield ${activeAsset.symbol} (1 TX)` : "Connect wallet to Shield"}
                    </button>
                  </div>
                )}

                {/* TAB 2: PRIVATE SEND */}
                {walletTab === "send" && activeAsset && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13, color: "var(--ink-muted)" }}>
                      Shielded <strong>{activeAsset.symbol}</strong> balance:{" "}
                      <strong>{formatCompactBalance(activeAsset.shieldedBalance, activeAsset.decimals, 6)} {activeAsset.symbol}</strong>.
                      Repeat contacts automatically reuse 44 B forward-secure Contact Channels.
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                      <span>Recipient (<code>audpq1…</code>, <code>aud1…</code>, Solana pubkey, or blank to self-split/merge)</span>
                      <input
                        type="text"
                        value={sendRecipient}
                        onChange={(e) => setSendRecipient(e.target.value)}
                        placeholder="audpq1… (or leave blank for private self-split)"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                      <span>Amount ({activeAsset.symbol})</span>
                      <input
                        type="text"
                        inputMode="decimal"
                        value={sendAmount}
                        onChange={(e) => setSendAmount(e.target.value)}
                        placeholder="0.00"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      <button
                        type="button"
                        className="btn-ink"
                        disabled={Boolean(opBusy) || !sendAmount.trim() || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend()}
                      >
                        <Send size={14} /> Send privately
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={Boolean(opBusy) || !sendAmount.trim() || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend({ bearerMode: true })}
                      >
                        <Link2 size={14} /> Create Bearer Claim Link (audb1…)
                      </button>
                    </div>
                    {generatedBearerLink && (
                      <div style={{ padding: 12, borderRadius: 6, border: "1px solid var(--ink)", background: "var(--paper-alt, #f6f4ef)", fontSize: 12.5 }}>
                        <div style={{ fontWeight: 600 }}>Portable Bearer Claim Link (treat like cash):</div>
                        <code style={{ display: "block", wordBreak: "break-all", marginTop: 4 }}>{generatedBearerLink}</code>
                        <button type="button" className="btn-secondary" style={{ marginTop: 8, fontSize: 12 }} onClick={() => void copyText("bearer", generatedBearerLink)}>
                          {copiedId === "bearer" ? <Check size={12} /> : <Copy size={12} />} Copy claim link
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 3: SPENDING CARD */}
                {walletTab === "card" && activeCardAsset && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 680 }}>
                    <div style={{ fontSize: 13, color: "var(--ink-muted)", lineHeight: 1.55 }}>
                      Load a disposable <strong>1,024-tap tweaked-SHA-256 WOTS+ Spending Card</strong> unlinkably from your
                      Vault (supports Native SOL, Classic SPL, and Token-2022). Every checkout tap takes{" "}
                      <strong>1 TX today</strong> (~48k–57k CU, $0 per-tap nullifier rent) and unused funds reclaim via a{" "}
                      <strong>576 B stateless cold-seed proof</strong>.
                    </div>

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                      <select
                        aria-label="Spending Card asset"
                        value={activeCardAsset.assetKey}
                        onChange={(e) => setCardAssetKey(e.target.value)}
                        style={{ ...INPUT_STYLE, width: "auto", minWidth: 200, fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                      >
                        {assetsWithShielded.map((a) => (
                          <option key={a.assetKey} value={a.assetKey}>
                            {a.symbol} {a.isToken2022 ? "(Token-2022)" : a.isNativeSol ? "(Native)" : "(SPL)"}
                          </option>
                        ))}
                      </select>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--ink-muted)" }}>
                        Card #{cardNonce} ·{" "}
                        {cardLiveInfo?.exists
                          ? `Active · ${formatCompactBalance(cardLiveInfo.balance, activeCardAsset.decimals, 6)} ${activeCardAsset.symbol} · ${1024 - cardLiveInfo.nextTap} / 1,024 taps left`
                          : "Not initialized on-chain yet"}
                      </span>
                    </div>

                    {!cardLiveInfo?.exists ? (
                      <div>
                        <button type="button" className="btn-ink" disabled={Boolean(opBusy) || !connectedPubkey} onClick={handleInitSpendingCard}>
                          <CreditCard size={14} /> {connectedPubkey ? `Initialize Card #${cardNonce} (${activeCardAsset.symbol})` : "Connect wallet to initialize Card"}
                        </button>
                      </div>
                    ) : (
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 14 }}>
                        <div style={{ padding: 14, border: "1px solid var(--rule)", borderRadius: 6, display: "flex", flexDirection: "column", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>Load Card privately from Vault</strong>
                          <input
                            type="text"
                            inputMode="decimal"
                            value={cardFundAmount}
                            onChange={(e) => setCardFundAmount(e.target.value)}
                            placeholder={`Amount (${activeCardAsset.symbol})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={Boolean(opBusy) || !cardFundAmount.trim() || activeCardAsset.shieldedBalance <= 0n}
                            onClick={handleFundCardPrivately}
                          >
                            Load privately
                          </button>
                        </div>

                        <div style={{ padding: 14, border: "1px solid var(--rule)", borderRadius: 6, display: "flex", flexDirection: "column", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>1-TX Merchant Tap (0x0F CardPay)</strong>
                          <input
                            type="text"
                            value={cardPayRecipient}
                            onChange={(e) => setCardPayRecipient(e.target.value)}
                            placeholder="Recipient Solana address"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                          />
                          <input
                            type="text"
                            inputMode="decimal"
                            value={cardPayAmount}
                            onChange={(e) => setCardPayAmount(e.target.value)}
                            placeholder={`Amount (${activeCardAsset.symbol})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          <button
                            type="button"
                            className="btn-ink"
                            disabled={Boolean(opBusy) || !cardPayAmount.trim() || !cardPayRecipient.trim()}
                            onClick={handleCardPay1Tx}
                          >
                            Pay in 1 TX
                          </button>
                        </div>
                      </div>
                    )}

                    {cardLiveInfo?.exists && (
                      <div>
                        <button type="button" className="btn-secondary" style={{ fontSize: 12.5 }} disabled={Boolean(opBusy) || !connectedPubkey} onClick={handleCardReclaim}>
                          Close &amp; reclaim Card via 576 B cold-seed proof (0x11)
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 4: LIVE PRIVATE SWAP (Jupiter + 0x0D/0x0E) */}
                {walletTab === "swap" && activeAsset && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13, color: "var(--ink-muted)", lineHeight: 1.55 }}>
                      Routes shielded <strong>{activeAsset.symbol}</strong> through a one-time per-nullifier escrow into{" "}
                      <strong>Jupiter</strong> (<code>0x0D OpenDefiEscrow</code> + <code>0x0E SettleDefiEscrow</code>, leaving{" "}
                      <strong>~1.33M CU free</strong>) and re-shields output + any partial fill privately to an unlinkable ephemeral key.
                      Note: trade size, token pair, escrow PDA, and timing are public on Solana while funding note and output ownership remain hidden.
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span>Input amount ({activeAsset.symbol})</span>
                        <input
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
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span>Output asset</span>
                        <select
                          value={swapOutAssetKey}
                          onChange={(e) => {
                            setSwapOutAssetKey(e.target.value);
                            setSwapQuote(null);
                          }}
                          style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                        >
                          <option value="">Choose output mint…</option>
                          {assetsWithShielded
                            .filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint)
                            .map((a) => (
                              <option key={a.assetKey} value={a.assetKey}>
                                {a.symbol} ({shortMintLabel(a.mint)})
                              </option>
                            ))}
                        </select>
                      </label>
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5, maxWidth: 180 }}>
                      <span>Max slippage (bps)</span>
                      <input type="number" min={10} max={5000} value={swapSlippageBps} onChange={(e) => setSwapSlippageBps(e.target.value)} style={INPUT_STYLE} />
                    </label>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={quotingSwap || !swapAmount.trim()}
                        onClick={handleQuoteJupiterSwap}
                      >
                        {quotingSwap ? <Loader2 size={13} className="animate-spin" /> : <ArrowLeftRight size={13} />} Get live Jupiter quote
                      </button>
                      <button
                        type="button"
                        className="btn-ink"
                        disabled={Boolean(opBusy) || !swapQuote || !connectedPubkey || activeAsset.shieldedBalance <= 0n}
                        onClick={handleExecutePrivateSwap}
                      >
                        Execute Private Swap
                      </button>
                    </div>
                    {swapQuote && (
                      <div style={{ padding: 12, borderRadius: 6, border: "1px solid var(--rule)", background: "var(--paper-alt, #f6f4ef)", fontSize: 12.5, fontFamily: "var(--font-mono)" }}>
                        Expected out: {swapQuote.outAmount.toString()} atomic · Signed minOut floor: {swapQuote.minOut.toString()} · Impact: {swapQuote.priceImpactPct}%
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 5: WITHDRAW / FULL EXIT */}
                {walletTab === "exit" && activeAsset && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    <div style={{ fontSize: 13, color: "var(--ink-muted)", lineHeight: 1.55 }}>
                      Withdraw <strong>{activeAsset.symbol}</strong> to any public Solana address via{" "}
                      <code>0x04 SpendMasp</code> (single-hop transfer; partial withdrawals return private change automatically,
                      and full exits stay open even under <code>PAUSE_SOFT</code>).
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                      <span>Destination Solana address</span>
                      <input
                        type="text"
                        value={exitRecipient}
                        onChange={(e) => setExitRecipient(e.target.value)}
                        placeholder={connectedPubkey ?? "Enter any Solana address…"}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                    </label>
                    <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                      <span>Amount ({activeAsset.symbol} — leave blank for full exit)</span>
                      <input
                        type="text"
                        inputMode="decimal"
                        value={exitAmount}
                        onChange={(e) => setExitAmount(e.target.value)}
                        placeholder="Full exit"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                    </label>
                    {exitPreview && (
                      <div style={{ padding: 12, borderRadius: 6, border: "1px solid var(--rule)", background: "var(--paper-alt, #f6f4ef)", fontSize: 12.5, lineHeight: 1.5 }}>
                        <div><strong>Route:</strong> {exitPreview.route === "full_exit" ? "Full Exit (zero private change)" : exitPreview.route === "partial_spend_payout" ? "Partial Withdrawal (private change kept in Vault)" : exitPreview.route}</div>
                        <div>{exitPreview.summary}</div>
                        {(exitPreview.route === "full_exit" || exitPreview.route === "partial_spend_payout") && (
                          <div style={{ fontFamily: "var(--font-mono)", marginTop: 4 }}>
                            Recipient net: {formatCompactBalance(exitPreview.recipientNet, activeAsset.decimals, 6)} {activeAsset.symbol}
                            {exitPreview.feeAmt > 0n ? ` · Fee: ${formatCompactBalance(exitPreview.feeAmt, activeAsset.decimals, 6)}` : ""}
                            {exitPreview.privateChange > 0n ? ` · Private change: ${formatCompactBalance(exitPreview.privateChange, activeAsset.decimals, 6)}` : ""}
                          </div>
                        )}
                      </div>
                    )}
                    <div>
                      <button
                        type="button"
                        className="btn-ink"
                        disabled={Boolean(opBusy) || activeAsset.shieldedBalance <= 0n || ledger?.config.paused === PAUSE_STATE.HARD}
                        onClick={handleWithdrawOrExit}
                      >
                        <ArrowUpFromLine size={14} />{" "}
                        {exitPreview?.route === "partial_spend_payout" ? `Withdraw ${activeAsset.symbol}` : `Full Exit ${activeAsset.symbol}`}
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

              <div style={{ textAlign: "right", fontSize: 12.5, color: "var(--ink-muted)" }}>
                Want to run your own independent relayer?{" "}
                <Link href="/gateways/" style={{ textDecoration: "underline", color: "var(--ink)" }}>
                  Deploy an Audren Gateway
                </Link>
              </div>
            </div>
          )}
        </div>
      </main>
      <SiteFooter current="demo" />
    </div>
  );
}
