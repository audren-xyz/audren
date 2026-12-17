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
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  Send,
  ShieldCheck,
  Wallet,
  X,
} from "lucide-react";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  AudrenGatewayClient,
  AudrenWallet,
  CommitmentTree,
  ContactChannelBook,
  ContactChannelTable,
  DEP_FLAGS,
  EXIT_FLAGS,
  GmaLedgerState,
  GatewayClientError,
  IndexedNullifierTree,
  POOL_OFF,
  PermissionProofVerifier,
  SPL_TOKEN_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  SW_MODE,
  SolanaRpcClient,
  TX_FLAGS,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  WalletPermissionController,
  associatedTokenAddress,
  base58Decode,
  blind4ToBytes,
  buildCardPayMessage,
  buildCreateAtaIdempotentIx,
  buildSetComputeUnitLimitIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  cardPda,
  compileLegacyMessage,
  computeExitCtxHash,
  computeNoteCmKb,
  computeNullifierKb,
  computePermissionChallenge,
  computeToken2022TransferFee,
  computeTxCtxHash,
  createDepositIx,
  createEd25519Signer,
  createExitIx,
  createOperationId,
  createTransactIx,
  decodeCompactAddress,
  decodeDepositMemo,
  decodeFullAddress,
  decryptVaultBackup,
  deriveAddressWithSeed,
  deriveAssetIdKb,
  deriveChannelSs,
  digestFromBytes,
  digestToBytes,
  encodeDepositMemo,
  encodeTxMemo,
  encryptVaultBackup,
  escrowPda,
  executeDirectSelfPayVault,
  explainAudrenError,
  fetchFinalizedPoolSnapshot,
  formatTokenAmount,
  generateEd25519Signer,
  generateMode3ThresholdProof,
  getWellKnownTokens,
  hexToBytes,
  planPaymentRoute,
  poolPda,
  prepareNextOutgoingContactChannel,
  prepareOneWayEscrowPayout,
  randomDummyInput,
  reconcilePendingOperations,
  recoverOutgoingContactChannel,
  selectSpendableNotes,
  serializeLegacyTransaction,
  serializePermissionPresentation,
  shortMintLabel,
  vaultAuthPda,
  verifyLmsH10,
  verifyMode3ThresholdProof,
  verifyPermissionEnvelopeAgainstRpc,
  xwingDecapsulate,
  xwingEncapsulate,
  zeroDigestAt,
  type DiscoveredWalletAssets,
  type Ed25519Signer,
  type GatewayEnsureAtaSpec,
  type GmaSyncResult,
  type PendingOpKind,
  type PendingOperationRecord,
  type PermissionedHoldingsProof,
  type RecoveredNote,
  type TokenDescriptor,
} from "@audren-xyz/sdk";
import { AudrenWasmProver, serializeWitnessWire, type WasmJoinSplitRequest } from "@audren-xyz/sdk/prover";
import {
  DIRECT_BURNER_BASE_PREFIX,
  DIRECT_BURNER_FUND_PREFIX,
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
  acquireContactCounterClaim,
  advanceContactChannelFloor,
  appendReceiptForEpoch,
  applyContactFloors,
  applyPermissionRevocations,
  buildExitIntentKey,
  buildSendIntentKey,
  canReuseWithdrawalPreview,
  computeDefaultSelfSplitAmount,
  contactFloorKey,
  contactItemKey,
  defaultFullExitTarget,
  filterNotesByMint,
  foldPendingOps,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  hasActiveContactCounterClaim,
  isActiveEpochSeedMatching,
  isDefiniteGatewayPreBroadcastRefusal,
  isSendQuoteReusable,
  kemRegistryAddressFromKemId,
  mergeContactChannels,
  mergePermissionStates,
  parseStrictWebAmount,
  readCardFloor,
  readCardsForEpoch,
  readConsistentActiveWalletSnapshot,
  readContactChannelFloor,
  readContactsForEpoch,
  readPendingOpsFromStorage,
  readPermsForEpoch,
  readReceiptsForEpoch,
  readSeedForEpoch,
  readVerifiedActiveEpochForSeed,
  reconcilePendingOpsJournalState,
  releaseContactCounterClaim,
  repairRecoveredTentativeEpoch,
  replacePendingOpsJournal,
  resolveWithdrawalPlan,
  revertContactChannelFloorIfOwned,
  saveCardsForEpoch,
  saveContactsForEpoch,
  shouldReuseSavedContactChannel,
  shrinkContactCounterClaimForCommit,
  upsertPendingOpsJournalState,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  withContactChannelLock,
  withWalletPublishLock,
  writePermissionRevocation,
  writePermsForEpoch,
  writeSeedForEpoch,
  type ContactChannelLike,
  type ResolvedWithdrawalPlan,
  type WithdrawalPreviewContext,
} from "@/lib/withdrawal-plan";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { AUDREN, shortHash } from "@/lib/protocol";
import { formatUsdcFee, useLiveGatewayPricing } from "@/lib/live-pricing";

type AppMode = "wallet" | "permissions" | "sandbox";
type WalletTab = "deposit" | "send" | "card" | "swap" | "exit";
type ClusterId = "mainnet-beta" | "devnet";
type SubmissionMode = "gateway" | "custom" | "direct";

interface HoldingsSample {
  id: "vip-sol" | "otc-usdc" | "asset-only" | "portfolio-sol-usdc" | "receipt";
  label: string;
  vaultBalance: string;
  claimedMin: string;
  asset: string;
  challenge: string;
  summary: string;
  kind: "threshold-sol" | "threshold-usdc" | "threshold-dual" | "receipt";
  vaultAtomic: bigint;
  thresholdAtomic: bigint;
  vaultAtomic2?: bigint;
  thresholdAtomic2?: bigint;
}

function getSafeLocalStorage(): Storage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

const HOLDINGS_SAMPLES: readonly HoldingsSample[] = [
  {
    id: "vip-sol",
    label: "20 SOL minimum",
    vaultBalance: "42.80 SOL",
    claimedMin: "≥ 20.00 SOL",
    asset: "SOL",
    challenge: "audren-venue-2026-12-vip",
    summary: "Proves unspent SOL notes sum to at least 20 SOL without exposing exact balance or wallet address.",
    kind: "threshold-sol",
    vaultAtomic: 42_800_000_000n,
    thresholdAtomic: 20_000_000_000n,
  },
  {
    id: "otc-usdc",
    label: "10,000 USDC minimum",
    vaultBalance: "18,400.00 USDC",
    claimedMin: "≥ 10,000.00 USDC",
    asset: "USDC",
    challenge: "otc-desk-rfq-4419",
    summary: "Proves liquid USDC reserves at verification time with zero on-chain transaction and zero spend rights.",
    kind: "threshold-usdc",
    vaultAtomic: 18_400_000_000n,
    thresholdAtomic: 10_000_000_000n,
  },
  {
    id: "asset-only",
    label: "Asset ownership",
    vaultBalance: "42.80 SOL",
    claimedMin: "≥ 1 lamport",
    asset: "SOL",
    challenge: "community-gate-sol",
    summary: "Proves positive SOL holdings while hiding the amount completely.",
    kind: "threshold-sol",
    vaultAtomic: 42_800_000_000n,
    thresholdAtomic: 1n,
  },
  {
    id: "portfolio-sol-usdc",
    label: "Two assets",
    vaultBalance: "42.80 SOL + 18,400 USDC",
    claimedMin: "≥ 20 SOL & ≥ 10,000 USDC",
    asset: "SOL + USDC",
    challenge: "prime-broker-dual-2026-12",
    summary: "Two independent post-quantum Mode 3 proofs bound to one shared verifier challenge.",
    kind: "threshold-dual",
    vaultAtomic: 42_800_000_000n,
    thresholdAtomic: 20_000_000_000n,
    vaultAtomic2: 18_400_000_000n,
    thresholdAtomic2: 10_000_000_000n,
  },
  {
    id: "receipt",
    label: "Payment receipt",
    vaultBalance: "420.00 USDC payment note",
    claimedMin: "Exact 420.00 USDC commitment match",
    asset: "USDC",
    challenge: "accountant-receipt-420usdc",
    summary: "Single-payment receipt: proves one specific note equals 420 USDC while keeping the rest of your vault sealed.",
    kind: "receipt",
    vaultAtomic: 420_000_000n,
    thresholdAtomic: 420_000_000n,
  },
];

interface BrowserWalletProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58(): string; toBytes?(): Uint8Array };
  connect(): Promise<{ publicKey: { toBase58(): string } }>;
  signTransaction?(tx: unknown): Promise<{ serialize(): Uint8Array }>;
  signAndSendTransaction?(tx: unknown, opts?: unknown): Promise<{ signature: string }>;
}

function getInjectedWallet(): { name: string; provider: BrowserWalletProvider } | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as {
    phantom?: { solana?: BrowserWalletProvider };
    solana?: BrowserWalletProvider;
    solflare?: BrowserWalletProvider;
    backpack?: BrowserWalletProvider;
  };
  if (w.phantom?.solana) return { name: "Phantom", provider: w.phantom.solana };
  if (w.solana) return { name: w.solana.isPhantom ? "Phantom" : "Solana Wallet", provider: w.solana };
  if (w.solflare) return { name: "Solflare", provider: w.solflare };
  if (w.backpack) return { name: "Backpack", provider: w.backpack };
  return null;
}

function randomBytes(len: number): Uint8Array {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    throw new Error("Secure browser randomness (Web Crypto) is required to generate cryptographic keys.");
  }
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

function solscanTxUrl(sig: string, cluster: ClusterId): string {
  return cluster === "devnet" ? `https://solscan.io/tx/${sig}?cluster=devnet` : `https://solscan.io/tx/${sig}`;
}

function parseSeedHex(hex: string): Uint8Array {
  const bytes = new Uint8Array(32);
  const clean = hex.replace(/[^0-9a-fA-F]/g, "").padEnd(64, "0").slice(0, 64);
  for (let i = 0; i < 32; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  return bytes;
}

/** Formats non-zero dust balances without ever truncating a positive amount to `"0"`. */
function formatCompactBalance(atomic: bigint, decimals: number, maxFrac = 4): string {
  if (atomic <= 0n) return "0";
  const short = formatTokenAmount(atomic, decimals, maxFrac);
  if (short !== "0") return short;
  const widerFrac = Math.min(decimals, Math.max(maxFrac + 2, 6));
  const wider = formatTokenAmount(atomic, decimals, widerFrac);
  if (wider !== "0") return wider;
  if (decimals <= 0) return atomic.toString();
  const displayDec = Math.min(decimals, 6);
  return `<0.${"0".repeat(Math.max(0, displayDec - 1))}1`;
}

let cachedProverPromise: Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> | null = null;
function loadVerifiedProver(): Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> {
  if (!cachedProverPromise) {
    const p = (async () => {
      const resp = await fetch(`/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status} loading WASM prover`);
      const wasmBytes = new Uint8Array(await resp.arrayBuffer());
      const wasmSha = bytesToHex(sha256(wasmBytes));
      if (wasmBytes.length !== AUDREN.wasmBytes || wasmSha !== AUDREN.wasmSha256) {
        throw new Error(`WASM integrity check failed (${wasmBytes.length} B, ${wasmSha.slice(0, 12)})`);
      }
      const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
      return { prover, wasmSha, wasmBytes: wasmBytes.length };
    })().catch((err) => {
      if (cachedProverPromise === p) cachedProverPromise = null;
      throw err;
    });
    cachedProverPromise = p;
  }
  return cachedProverPromise;
}

function yieldToPaint(): Promise<void> {
  if (typeof window === "undefined") return Promise.resolve();
  return new Promise((resolve) => {
    window.requestAnimationFrame(() => {
      window.setTimeout(resolve, 16);
    });
  });
}

let cachedProverWorker: Worker | null = null;
let workerReqId = 0;

async function proveInWorkerOrFallback(
  req: WasmJoinSplitRequest,
): Promise<{ proofBytes: Uint8Array; pubInputsBytes: Uint8Array; proveMs: number; verified: boolean; wasmSha: string; wasmBytes: number }> {
  const mode = req.mode ?? SW_MODE.SW128_DB;
  const seed = req.seed ?? randomBytes(32);
  if (typeof window !== "undefined" && typeof Worker !== "undefined") {
    try {
      if (!cachedProverWorker) {
        cachedProverWorker = new Worker(`/wasm/prover-worker.js?v=${AUDREN.wasmSha256.slice(0, 8)}`);
      }
      const worker = cachedProverWorker;
      const wire = serializeWitnessWire(req);
      const id = ++workerReqId;
      return await new Promise((resolve, reject) => {
        const onMsg = (ev: MessageEvent) => {
          const d = ev.data;
          if (!d || d.id !== id) return;
          worker.removeEventListener("message", onMsg);
          worker.removeEventListener("error", onErr);
          if (!d.ok) {
            reject(new Error(d.error || "Web Worker prover failed"));
            return;
          }
          resolve({
            proofBytes: new Uint8Array(d.proofBytes),
            pubInputsBytes: new Uint8Array(d.pubInputsBytes),
            proveMs: Number(d.proveMs ?? 0),
            verified: Boolean(d.verified),
            wasmSha: AUDREN.wasmSha256,
            wasmBytes: AUDREN.wasmBytes,
          });
        };
        const onErr = (ev: ErrorEvent) => {
          worker.removeEventListener("message", onMsg);
          worker.removeEventListener("error", onErr);
          cachedProverWorker?.terminate();
          cachedProverWorker = null;
          reject(new Error(ev.message || "Web Worker error"));
        };
        worker.addEventListener("message", onMsg);
        worker.addEventListener("error", onErr);
        const wireCopy = wire.slice();
        const seedCopy = seed.slice();
        worker.postMessage({ id, mode, wire: wireCopy.buffer, seed: seedCopy.buffer }, [wireCopy.buffer, seedCopy.buffer]);
      });
    } catch {
      // Fall back cleanly to paint-yielded main-thread WASM prover
    }
  }
  await yieldToPaint();
  const { prover, wasmSha, wasmBytes } = await loadVerifiedProver();
  const t0 = performance.now();
  const res = prover.prove({ ...req, seed });
  const proveMs = performance.now() - t0;
  const verified = prover.verify(res.proofBytes, res.pubInputsBytes, mode);
  return { proofBytes: res.proofBytes, pubInputsBytes: res.pubInputsBytes, proveMs, verified, wasmSha, wasmBytes };
}

const SAMPLE_SEED_HEX = "11".repeat(32);

function isValidAudrenAddress(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("audpq1")) return decodeFullAddress(trimmed) !== null;
  if (lower.startsWith("aud1")) return decodeCompactAddress(trimmed) !== null;
  return false;
}

function isValidSolanaPubkey(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || isValidAudrenAddress(trimmed)) return false;
  try {
    return base58Decode(trimmed).length === 32;
  } catch {
    return false;
  }
}
const DEPOSIT_PRESETS = ["0.01", "0.05", "0.1", "0.5"] as const;
const useIsomorphicLayoutEffect = typeof window !== "undefined" ? useLayoutEffect : useEffect;

export function DemoExperience() {
  const [modeResolved, setModeResolved] = useState(false);
  const [mode, setMode] = useState<AppMode>("wallet");
  const [sandboxFocus, setSandboxFocus] = useState<"proof" | "card" | "channel" | null>(null);
  const [walletTab, setWalletTab] = useState<WalletTab>("deposit");
  const [cluster, setCluster] = useState<ClusterId>("mainnet-beta");
  const [lens, setLens] = useState<PerspectiveLens>("owner");
  const [sandboxPublicView, setSandboxPublicView] = useState(false);
  const sandboxSeedRef = useRef<Uint8Array | null>(null);
  const demoCardSeedRef = useRef<Uint8Array | null>(null);
  const demoCardNextQRef = useRef<number>(0);
  const provingRef = useRef(false);
  const verifyingHoldingsRef = useRef(false);
  const permBusyRef = useRef(false);
  const getEphemeralSandboxSeed = useCallback(() => {
    if (!sandboxSeedRef.current) sandboxSeedRef.current = randomBytes(32);
    return sandboxSeedRef.current;
  }, []);
  const getEphemeralDemoCardSeed = useCallback(() => {
    if (!demoCardSeedRef.current) demoCardSeedRef.current = randomBytes(32);
    return demoCardSeedRef.current;
  }, []);
  const walletHydratedRef = useRef(false);

  // Unique local recovery seed (C4 invariant: auto-generated CSPRNG, never public sample seed!)
  const [seedReady, setSeedReady] = useState(false);
  const [seedHex, setSeedHex] = useState(SAMPLE_SEED_HEX);
  const seedHexRef = useRef<string>(SAMPLE_SEED_HEX);
  const [seedBackedUp, setSeedBackedUp] = useState(false);
  const [seedCopied, setSeedCopied] = useState(false);
  const [addrCopied, setAddrCopied] = useState<"compact" | "full" | null>(null);
  const [restoreSeedInput, setRestoreSeedInput] = useState("");
  const [showFullAddress, setShowFullAddress] = useState(false);

  // Neutral protocol submission route (Gateway optional!)
  const [submissionMode, setSubmissionMode] = useState<SubmissionMode>("gateway");
  const [customGatewayUrl, setCustomGatewayUrl] = useState("");

  const syncGenRef = useRef(0);
  const [syncTriggerTick, setSyncTriggerTick] = useState(0);
  const isSampleSeed = seedHex.toLowerCase() === SAMPLE_SEED_HEX;
  const isWeakRepeatedSeed = /^([0-9a-f]{2})\1{31}$/i.test(seedHex);
  const isUnsafeDepositSeed = isSampleSeed || isWeakRepeatedSeed;

  const wallet = useMemo(() => {
    try {
      return AudrenWallet.fromSeed(parseSeedHex(seedHex));
    } catch {
      return null;
    }
  }, [seedHex]);

  const walletInfo = useMemo(() => {
    if (!wallet) return null;
    const card0 = wallet.deriveSpendingCard(0n);
    const card0Pda = cardPda(AUDREN.programId, card0.lmsRoot, card0.lmsI, card0.recHash).address;
    return {
      compactAddress: wallet.view.compactAddress,
      fullAddress: wallet.view.fullAddress,
      spendPkHex: bytesToHex(digestToBytes(wallet.view.spendPk)),
      card0Pda,
      card0RootHex: bytesToHex(card0.lmsRoot),
    };
  }, [wallet]);

  // Live cluster + signer state
  const [localSigner, setLocalSigner] = useState<Ed25519Signer | null>(null);
  const [connectedPubkey, setConnectedPubkey] = useState<string | null>(null);
  const [walletSource, setWalletSource] = useState<string | null>(null);
  const [publicSolBal, setPublicSolBal] = useState<bigint | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState<string | null>(null);
  const [liveSync, setLiveSync] = useState<{
    cluster: ClusterId;
    programId: string;
    seedHex: string;
    poolPda: string;
    nextBundleIdx: bigint;
    rpcSlot: bigint | null;
    ledgerPageSeq: number;
    kemPageSeq: number;
    cmRootHex: string;
    nfRootHex: string;
    gma: GmaLedgerState;
    notes: RecoveredNote[];
    channels: number;
    unknownMintHintsCount: number;
    allMints: string[];
    classicSplMints: string[];
    poolPauseState: number;
    gatewayOk: boolean;
    gatewayRelayMode?: string;
    gatewayBuffers?: number;
  } | null>(null);

  // Unified dynamic multi-asset state (ZERO hardcoded SOL/USDC walls!)
  const [activeMint, setActiveMint] = useState<string>(WSOL_MINT);
  const [depositSourceKey, setDepositSourceKey] = useState<string>("native-sol");
  const [depositAmountInput, setDepositAmountInput] = useState("0.01");
  const [walletAssetsEntry, setWalletAssetsEntry] = useState<{ cluster: ClusterId; data: DiscoveredWalletAssets } | null>(null);
  const walletAssets = walletAssetsEntry && walletAssetsEntry.cluster === cluster ? walletAssetsEntry.data : null;
  const walletDiscoveryIncomplete = Boolean(walletAssets && (walletAssets.partialTokens || walletAssets.solUnavailable));
  const [mintRegistry, setMintRegistry] = useState<Record<string, TokenDescriptor>>(() => {
    const m: Record<string, TokenDescriptor> = {};
    for (const t of getWellKnownTokens("mainnet-beta")) m[t.mint] = t;
    return m;
  });
  const [customMints, setCustomMints] = useState<string[]>([]);
  const [customMintInput, setCustomMintInput] = useState("");
  const [resolvingMint, setResolvingMint] = useState(false);
  const [showUnverifiedTokens, setShowUnverifiedTokens] = useState(false);
  const [pendingGatewayBanner, setPendingGatewayBanner] = useState<{ url: string; cluster?: ClusterId } | null>(null);
  const [pendingDirectBurner, setPendingDirectBurner] = useState<PendingDirectBurnerState | null>(null);
  const [sweepingBurner, setSweepingBurner] = useState(false);

  function isValidGatewayUrl(raw: string): boolean {
    try {
      const u = new URL(raw);
      if (u.protocol === "https:") return Boolean(u.hostname);
      if (u.protocol === "http:") return u.hostname === "localhost" || u.hostname === "127.0.0.1";
      return false;
    } catch {
      return false;
    }
  }

  const [sendAmountInput, setSendAmountInput] = useState("");
  const [transferRecipientInput, setTransferRecipientInput] = useState("");
  const [exitAmountInput, setExitAmountInput] = useState("");
  const [exitDestInput, setExitDestInput] = useState("");
  const [contactBook, setContactBook] = useState<ContactChannelBook>(() => new ContactChannelBook());
  const contactBookRef = useRef<ContactChannelBook>(contactBook);
  const [pendingOps, setPendingOps] = useState<PendingOperationRecord[]>([]);
  const pendingOpsRef = useRef<PendingOperationRecord[]>([]);
  const journalEpochRef = useRef<string>("");
  const sessionOnlyStorageRef = useRef<boolean>(false);
  const lastSessionOnlyReasonRef = useRef<"unavailable" | "quota" | "wallet_switched">("quota");
  const [cardNextIndexMap, setCardNextIndexMap] = useState<Record<string, number>>({});
  const cardNextIndexMapRef = useRef<Record<string, number>>({});
  const pendingCardPersistRef = useRef<boolean>(false);
  const pendingCatchUpContactRef = useRef<boolean>(false);
  const [savedPermState, setSavedPermState] = useState<{
    controller: ReturnType<WalletPermissionController["exportState"]>;
    verifier: ReturnType<PermissionProofVerifier["exportState"]>;
  } | null>(null);
  const savedPermStateRef = useRef<{
    controller: ReturnType<WalletPermissionController["exportState"]>;
    verifier: ReturnType<PermissionProofVerifier["exportState"]>;
  } | null>(null);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [backupStatus, setBackupStatus] = useState<string | null>(null);
  const [permCopied, setPermCopied] = useState(false);
  const syncCursorRef = useRef<GmaSyncResult | null>(null);
  const syncMetaRef = useRef<{ cluster: ClusterId; programId: string } | null>(null);
  const sendQuoteSeqRef = useRef(0);
  const exitQuoteSeqRef = useRef(0);
  const txBusyRef = useRef(false);
  const [quoteRefreshTick, setQuoteRefreshTick] = useState(0);
  const [quoteNowMs, setQuoteNowMs] = useState<number>(() => Date.now());
  const [feePreview, setFeePreview] = useState<{
    kind: "transact" | "exit" | "escrow";
    grossLam: bigint;
    feeLam: bigint;
    netLam: bigint;
    ataRentLam: bigint;
    kemCount: number;
    quoteId: string;
    feeAta?: string;
    expiresAtMs?: number;
    quotedAtMs?: number;
    pricingMode?: "cost-recovery" | "subsidized";
    pricingSource?: string;
    mint: string;
    decimals: number;
    gatewayUrl: string;
  } | null>(null);
  const [resolvedExitPreview, setResolvedExitPreview] = useState<
    (WithdrawalPreviewContext & { plan: ResolvedWithdrawalPlan }) | null
  >(null);
  const [quoteError, setQuoteError] = useState<{ code: string; message: string } | null>(null);
  const [quotingFee, setQuotingFee] = useState(false);
  const [txBusy, setTxBusy] = useState(false);
  const [txReceipts, setTxReceipts] = useState<
    Array<{
      label: string;
      sig: string;
      cluster: ClusterId;
      status: "confirmed" | "submitted";
      kind?: PendingOpKind;
      mint?: string;
      amountAtomic?: string;
      timestampMs?: number;
    }>
  >([]);
  const txReceiptsRef = useRef<typeof txReceipts>([]);

  // Interactive Sandbox + Card + Channel states
  const [proving, setProving] = useState(false);
  const [proofResult, setProofResult] = useState<{
    proofBytesLen: number;
    proveMs: number;
    verified: boolean;
    wasmSha: string;
    wasmBytes: number;
    cmRootHex: string;
    nf0Hex: string;
  } | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);

  const [demoCardState, setDemoCardState] = useState<{
    cardPda: string;
    lmsRootHex: string;
    q: number;
    sigLen: number;
    sigValid: boolean;
    tamperRejected: boolean;
    replayRejected: boolean;
    coffeeUsdc: string;
  } | null>(null);

  const [channelState, setChannelState] = useState<{
    xwingCtBytes: number;
    sharedMatch: boolean;
    depMemoBytes: number;
    repeatMemoBytes: number;
    viewTagHex: string;
    recoveredAmountSol: string;
  } | null>(null);

  // Proof Permissions + Quick Verify state
  const [sampleIdx, setSampleIdx] = useState(0);
  const [verifyingHoldings, setVerifyingHoldings] = useState(false);
  const [holdingsResult, setHoldingsResult] = useState<{
    sampleId: string;
    ok: boolean;
    spentRejected: boolean;
    proveMs: number;
    proofBytes: number;
    cmRootHex: string;
    nfRootHex: string;
    detail: string;
  } | null>(null);
  const [permRecipient, setPermRecipient] = useState("Goldman Sachs");
  const [permPurpose, setPermPurpose] = useState("Trading eligibility");
  const [permMinInput, setPermMinInput] = useState("100");
  const [permAccess, setPermAccess] = useState<"once" | "24h" | "7d" | "30d" | "scheduled" | "ongoing">("30d");
  const [permCadence, setPermCadence] = useState<"once" | "daily" | "3_total">("daily");
  const [permTtlSec, setPermTtlSec] = useState<60 | 300 | 3600>(300);
  const [permSnapKind, setPermSnapKind] = useState<"live" | "historical">("live");
  const [permBusy, setPermBusy] = useState(false);
  const [permError, setPermError] = useState<string | null>(null);
  const [permCustomMintInput, setPermCustomMintInput] = useState("");
  const [permVerifyInput, setPermVerifyInput] = useState("");
  const [permVerifyRecipient, setPermVerifyRecipient] = useState("Goldman Sachs");
  const [permVerifyPurpose, setPermVerifyPurpose] = useState("Trading eligibility");
  const [permVerifyMint, setPermVerifyMint] = useState("");
  const [permVerifyMinInput, setPermVerifyMinInput] = useState("");
  const [permVerifyBusy, setPermVerifyBusy] = useState(false);
  const [permVerifyResult, setPermVerifyResult] = useState<{
    ok: boolean;
    detail: string;
    chainSlot?: string;
    chainUnixTime?: string;
  } | null>(null);
  const [permSession, setPermSession] = useState<{
    grantIdHex: string;
    challengeHex: string;
    proveMs: number;
    proofBytes: number;
    revoked: boolean;
    isLiveVault: boolean;
    assetSymbol: string;
    checks: Array<{ label: string; outcome: string; ok: boolean }>;
    controller: WalletPermissionController;
    verifier: PermissionProofVerifier;
    grantId: Uint8Array;
    nowSec: number;
    snapshot: { slot: bigint; cmRoot: Uint8Array; nfRoot: Uint8Array };
    spentNf0: Uint8Array;
    imt: IndexedNullifierTree;
    presentation: PermissionedHoldingsProof;
  } | null>(null);
  const permSessionRef = useRef<typeof permSession>(null);

  const activeStorage = useCallback((): Storage | null => {
    if (sessionOnlyStorageRef.current) return null;
    return getSafeLocalStorage();
  }, []);

  /**
   * Single authoritative epoch-adoption SSOT used by `onStorageSync`, `syncLiveCluster`,
   * `adoptLatestJournalEpoch`, `applySeed`, `runSpendingCardTap`, and journal writers:
   * - On a seed change (or `forceReplace === true`): strictly REPLACES contacts & cards from disk
   *   (with permanent non-provisional floors applied), clears `cardState`, and clears retry flags.
   * - On a same-seed epoch change: monotonically MERGES contacts & cards so unsaved local advances
   *   never roll back, while excluding provisional in-flight Gateway floors that may still revert.
   */
  const syncTabStateToEpoch = useCallback(
    (
      nextEpoch: string,
      nextOps?: PendingOperationRecord[],
      overrideContacts?: readonly ContactChannelLike[],
      forceReplace = false,
    ): { seedChanged: boolean } => {
      const storage = activeStorage();
      journalEpochRef.current = nextEpoch;
      if (nextOps) {
        pendingOpsRef.current = nextOps;
        setPendingOps(nextOps);
      } else if (storage) {
        const loaded = readPendingOpsFromStorage<PendingOperationRecord>(storage, nextEpoch).ops.slice(0, 20);
        pendingOpsRef.current = loaded;
        setPendingOps(loaded);
      }
      if (storage) {
        const adoptedReceipts = readReceiptsForEpoch<(typeof txReceiptsRef.current)[number]>(storage, nextEpoch, 25);
        txReceiptsRef.current = adoptedReceipts;
        setTxReceipts(adoptedReceipts);
        const adoptedSeed = readSeedForEpoch(storage, nextEpoch);
        const seedChanged = Boolean(adoptedSeed && adoptedSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase());
        const replaceState = seedChanged || forceReplace;
        const diskContacts =
          overrideContacts ?? readContactsForEpoch(storage, nextEpoch, { includeProvisionalFloors: false });
        const nextContacts = replaceState
          ? applyContactFloors(storage, diskContacts, { includeProvisional: false })
          : applyContactFloors(storage, mergeContactChannels(diskContacts, contactBookRef.current.toJSON()), {
              includeProvisional: false,
            });
        const adoptedBook = ContactChannelBook.fromJSON(nextContacts);
        contactBookRef.current = adoptedBook;
        setContactBook(adoptedBook);
        const diskCards = readCardsForEpoch(storage, nextEpoch);
        if (replaceState) {
          if (seedChanged && adoptedSeed) {
            seedHexRef.current = adoptedSeed.seedHex;
            syncGenRef.current += 1;
            setSyncing(false);
            setSeedHex(adoptedSeed.seedHex);
            setSeedBackedUp(adoptedSeed.backedUp);
            setLiveSync(null);
            setFeePreview(null);
          }
          setPermError(null);
          permSessionRef.current = null;
          setPermSession(null);
          const diskPerms = readPermsForEpoch<{
            controller: ReturnType<WalletPermissionController["exportState"]>;
            verifier: ReturnType<PermissionProofVerifier["exportState"]>;
          }>(storage, nextEpoch);
          const validDiskPerms = diskPerms && diskPerms.controller && diskPerms.verifier ? diskPerms : null;
          savedPermStateRef.current = validDiskPerms;
          setSavedPermState(validDiskPerms);
          cardNextIndexMapRef.current = diskCards;
          setCardNextIndexMap(diskCards);
          pendingCardPersistRef.current = false;
          pendingCatchUpContactRef.current = false;
        } else {
          const mergedCards: Record<string, number> = { ...cardNextIndexMapRef.current };
          for (const [k, v] of Object.entries(diskCards)) {
            mergedCards[k] = Math.max(mergedCards[k] ?? 0, v);
          }
          cardNextIndexMapRef.current = mergedCards;
          setCardNextIndexMap(mergedCards);
          const diskPermsSame = readPermsForEpoch<{
            controller: ReturnType<WalletPermissionController["exportState"]>;
            verifier: ReturnType<PermissionProofVerifier["exportState"]>;
          }>(storage, nextEpoch);
          const mergedPermsSame = mergePermissionStates(savedPermStateRef.current, diskPermsSame);
          if (mergedPermsSame) {
            savedPermStateRef.current = mergedPermsSame;
            setSavedPermState(mergedPermsSame);
          }
        }
        return { seedChanged };
      }
      if (overrideContacts) {
        const adoptedBook = ContactChannelBook.fromJSON(overrideContacts);
        contactBookRef.current = adoptedBook;
        setContactBook(adoptedBook);
      }
      return { seedChanged: false };
    },
    [activeStorage],
  );

  // Resolve URL deep-link mode (?mode=sandbox|channel|card|permissions) BEFORE first paint so
  // non-wallet URLs never flash live-funds Deposit controls or trigger wallet-only network calls.
  useIsomorphicLayoutEffect(() => {
    if (typeof window === "undefined") return;
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      const params = new URLSearchParams(window.location.search);
      const m = params.get("mode");
      const sample = params.get("sample");
      const cl = params.get("cluster");
      const gwParam = params.get("gateway");
      let urlCluster: ClusterId | undefined;
      if (cl === "mainnet" || cl === "mainnet-beta") {
        setCluster("mainnet-beta");
        urlCluster = "mainnet-beta";
      }
      if (cl === "devnet") {
        setCluster("devnet");
        urlCluster = "devnet";
      }
      if (gwParam && isValidGatewayUrl(gwParam.trim())) {
        setPendingGatewayBanner({ url: gwParam.trim().replace(/\/+$/, ""), cluster: urlCluster });
      }
      if (m === "permissions" || m === "verify") {
        setMode("permissions");
        setSandboxFocus(null);
      } else if (m === "channel") {
        setMode("sandbox");
        setSandboxFocus("channel");
      } else if (m === "sandbox") {
        setMode("sandbox");
        setSandboxFocus("proof");
      } else if (m === "card") {
        setMode("wallet");
        setWalletTab("card");
        setSandboxFocus(null);
      } else if (m === "wallet" || m === "live") {
        setMode("wallet");
        setSandboxFocus(null);
      }
      if (sample) {
        const idx = HOLDINGS_SAMPLES.findIndex((x) => x.id === sample);
        if (idx >= 0) setSampleIdx(idx);
      }
      setModeResolved(true);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Scroll & focus the requested Sandbox exercise when deep-linked (e.g. ?mode=channel)
  useEffect(() => {
    if (!modeResolved || mode !== "sandbox" || sandboxFocus !== "channel") return;
    const el = document.getElementById("sandbox-channel");
    if (el) {
      el.scrollIntoView({ behavior: "auto", block: "center" });
    }
  }, [modeResolved, mode, sandboxFocus]);

  // 1-second quote-freshness ticker while Send or Exit displays a live Gateway quote
  useEffect(() => {
    const activeExp =
      walletTab === "send"
        ? feePreview?.expiresAtMs
        : walletTab === "exit"
          ? resolvedExitPreview?.plan.quote?.expiresAtMs
          : undefined;
    if (!activeExp) return;
    const timer = window.setInterval(() => setQuoteNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [walletTab, feePreview?.expiresAtMs, resolvedExitPreview?.plan.quote?.expiresAtMs]);

  // Hydrate unique CSPRNG seed & persistent wallet state ONLY once entering Wallet or Permissions mode
  // (Sandbox & Channel demo URLs perform zero localStorage reads/writes!)
  useEffect(() => {
    if (typeof window === "undefined") return;
    if (!modeResolved || mode === "sandbox") return;
    if (walletHydratedRef.current) return;
    walletHydratedRef.current = true;
    let cancelled = false;
    queueMicrotask(() => {
      void (async () => {
        if (cancelled) return;
        const ls = getSafeLocalStorage();
        type HydratedPermShape = {
          controller: ReturnType<WalletPermissionController["exportState"]>;
          verifier: ReturnType<PermissionProofVerifier["exportState"]>;
        };
        const adoptSnapshot = (
          s: ReturnType<
            typeof readConsistentActiveWalletSnapshot<
              PendingOperationRecord,
              (typeof txReceiptsRef.current)[number],
              ContactChannelLike,
              HydratedPermShape
            >
          >,
        ): boolean => {
          if (!s.consistent || s.recoveredFromTentative || !s.seed || s.seed.seedHex === SAMPLE_SEED_HEX) {
            return false;
          }
          if (ls && readVerifiedActiveEpochForSeed(ls, s.seed.seedHex) !== s.epoch) {
            return false;
          }
          journalEpochRef.current = s.epoch;
          seedHexRef.current = s.seed.seedHex;
          setSeedHex(s.seed.seedHex);
          setSeedBackedUp(s.seed.backedUp);
          return true;
        };
        let snap = readConsistentActiveWalletSnapshot<
          PendingOperationRecord,
          (typeof txReceiptsRef.current)[number],
          ContactChannelLike,
          HydratedPermShape
        >(ls, { receiptsLimit: 25, sampleSeedHex: SAMPLE_SEED_HEX });
        const isLoneTentativeOnDisk = Boolean(
          ls && !snap.recoveredFromTentative && snap.epoch !== "" && ls.getItem(`audren_demo_epoch_committed_v2:${snap.epoch}`) === "t",
        );
        let adoptedExistingWallet = !isLoneTentativeOnDisk && adoptSnapshot(snap);
        if (!adoptedExistingWallet) {
          // Serialize tentative repair & fresh-wallet creation against other tabs' wallet publications via
          // `withWalletPublishLock`. Both repair mutations AND fresh-wallet disk writes are strictly gated on
          // `locked === true`; if Web Locks are unavailable/rejected or repair fails (e.g. QuotaExceededError),
          // never adopt an uncommitted recovered wallet as persisted and never mutate disk without the lock!
          await withWalletPublishLock({
            fn: ({ locked }) => {
              if (cancelled) return;
              if (ls) {
                const repaired = repairRecoveredTentativeEpoch<
                  PendingOperationRecord,
                  (typeof txReceiptsRef.current)[number],
                  ContactChannelLike,
                  HydratedPermShape
                >(ls, { receiptsLimit: 25, sampleSeedHex: SAMPLE_SEED_HEX, allowWrite: locked });
                snap = repaired.snapshot;
                if (adoptSnapshot(repaired.snapshot)) {
                  adoptedExistingWallet = true;
                  return;
                }
                if (repaired.snapshot.recoveredFromTentative) {
                  // Repair could not commit (either `!locked` or `QuotaExceededError`): disk still selects
                  // the interrupted tentative epoch, NOT the recovered candidate — do NOT adopt uncommitted B
                  // as active on disk and do NOT overwrite disk; stay strictly session-only!
                  const fallbackSeed = bytesToHex(randomBytes(32));
                  seedHexRef.current = fallbackSeed;
                  setSeedHex(fallbackSeed);
                  setSeedBackedUp(false);
                  sessionOnlyStorageRef.current = true;
                  journalEpochRef.current = `session_${Date.now()}`;
                  setLiveStatus(
                    "Loaded a temporary session-only seed because browser storage could not finish recovering your saved wallet — your saved wallet remains on disk.",
                  );
                  return;
                }
              }
              const freshSeed = bytesToHex(randomBytes(32));
              if (ls && locked && snap.consistent) {
                const created = replacePendingOpsJournal({
                  storage: ls,
                  ops: [],
                  receipts: [],
                  contacts: [],
                  seed: { seedHex: freshSeed, backedUp: false },
                  perms: null,
                  onlyIfEmptyWallet: true,
                  sampleSeedHex: SAMPLE_SEED_HEX,
                });
                if (created.abortedDueToExistingWallet) {
                  const winnerSnap = readConsistentActiveWalletSnapshot<
                    PendingOperationRecord,
                    (typeof txReceiptsRef.current)[number],
                    ContactChannelLike,
                    HydratedPermShape
                  >(ls, { receiptsLimit: 25, sampleSeedHex: SAMPLE_SEED_HEX });
                  snap = winnerSnap;
                  if (adoptSnapshot(winnerSnap)) {
                    adoptedExistingWallet = true;
                    return;
                  }
                }
                seedHexRef.current = freshSeed;
                setSeedHex(freshSeed);
                setSeedBackedUp(false);
                if (created.persisted && isActiveEpochSeedMatching(ls, freshSeed)) {
                  sessionOnlyStorageRef.current = false;
                  journalEpochRef.current = created.epoch;
                } else {
                  sessionOnlyStorageRef.current = true;
                  journalEpochRef.current = `session_${Date.now()}`;
                }
              } else {
                seedHexRef.current = freshSeed;
                setSeedHex(freshSeed);
                setSeedBackedUp(false);
                sessionOnlyStorageRef.current = true;
                journalEpochRef.current = `session_${Date.now()}`;
              }
            },
          });
          if (cancelled) return;
        }
        setSeedReady(true);

      const savedSk = ls?.getItem("audren_demo_payer_sk_hex") ?? null;
      if (savedSk && /^[0-9a-fA-F]{64}$/.test(savedSk)) {
        try {
          const signer = createEd25519Signer(hexToBytes(savedSk));
          setLocalSigner(signer);
          setConnectedPubkey(signer.publicKey);
          setWalletSource("Browser Keypair");
        } catch {
          // ignore invalid stored key
        }
      }

      if (adoptedExistingWallet) {
        if (snap.pending.present) {
          const sliced = snap.pending.ops.slice(0, 20);
          pendingOpsRef.current = sliced;
          setPendingOps(sliced);
        }
        if (snap.contacts.length > 0) {
          const hydratedBook = ContactChannelBook.fromJSON(snap.contacts);
          contactBookRef.current = hydratedBook;
          setContactBook(hydratedBook);
        }
        if (snap.receipts.length > 0) {
          txReceiptsRef.current = snap.receipts;
          setTxReceipts(snap.receipts);
        }
      }
      const savedCustomMints = ls?.getItem("audren_demo_custom_mints_v1") ?? null;
      if (savedCustomMints) {
        try {
          const parsed = JSON.parse(savedCustomMints);
          if (Array.isArray(parsed)) setCustomMints(parsed.filter((x) => typeof x === "string" && x.length >= 32));
        } catch {
          // ignore
        }
      }
      const savedCustomDescs = ls?.getItem("audren_demo_custom_descriptors_v1") ?? null;
      if (savedCustomDescs) {
        try {
          const parsed = JSON.parse(savedCustomDescs) as Record<string, Record<string, unknown>>;
          if (parsed && typeof parsed === "object") {
            const hydrated: Record<string, TokenDescriptor> = {};
            for (const [m, raw] of Object.entries(parsed)) {
              if (
                raw &&
                typeof raw.mint === "string" &&
                typeof raw.decimals === "number" &&
                !(raw.unsupportedReason && raw.decimals === 0)
              ) {
                hydrated[m] = {
                  ...(raw as unknown as TokenDescriptor),
                  ...(raw.transferFeeMax !== undefined ? { transferFeeMax: BigInt(String(raw.transferFeeMax)) } : {}),
                };
              }
            }
            if (Object.keys(hydrated).length > 0) setMintRegistry((prev) => ({ ...prev, ...hydrated }));
          }
        } catch {
          // ignore
        }
      }
      const savedBurner = ls
        ? loadNormalizedDirectBurner(ls, AUDREN.programId, Date.now(), { readOnly: sessionOnlyStorageRef.current })
        : null;
      if (savedBurner) {
        setPendingDirectBurner({
          ...savedBurner,
          lamports: null,
          bufferOpen: null,
          ticketOpen: savedBurner.ticketAddress ? null : false,
        });
      }
      if (adoptedExistingWallet) {
        if (Object.keys(snap.cards).length > 0) {
          cardNextIndexMapRef.current = snap.cards;
          setCardNextIndexMap(snap.cards);
        }
        if (snap.perms && snap.perms.controller && snap.perms.verifier) {
          savedPermStateRef.current = snap.perms;
          setSavedPermState(snap.perms);
        }
      }

      // Silently pre-warm the 421 KB zero-setup WASM prover so first proof feels instant
      void loadVerifiedProver().catch(() => {});
      })();
    });
    const onStorageSync = (ev: StorageEvent) => {
      if (cancelled || sessionOnlyStorageRef.current || !ev.key) return;
      const ls = getSafeLocalStorage();
      if (!ls) return;
      if (
        ev.key.startsWith("audren_demo_contact_v2:") ||
        ev.key.startsWith("audren_demo_contact_floor_v1:") ||
        ev.key === "audren_demo_pending_op_v2_epoch"
      ) {
        const live = readPendingOpsFromStorage<PendingOperationRecord>(ls);
        const liveSeed = readSeedForEpoch(ls, live.epoch);
        const seedChanged = Boolean(liveSeed && liveSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase());
        if (live.epoch !== journalEpochRef.current || seedChanged) {
          syncTabStateToEpoch(live.epoch, live.ops.slice(0, 20));
        } else {
          const freshContacts = applyContactFloors(
            ls,
            mergeContactChannels(
              readContactsForEpoch(ls, live.epoch, { includeProvisionalFloors: false }),
              contactBookRef.current.toJSON(),
            ),
            { includeProvisional: false },
          );
          const refreshedBook = ContactChannelBook.fromJSON(freshContacts);
          contactBookRef.current = refreshedBook;
          setContactBook(refreshedBook);
        }
      } else if (
        ev.key.startsWith("audren_demo_cards_v2:ep:") ||
        ev.key.startsWith("audren_demo_card_floor_v1:") ||
        ev.key === "audren_demo_card_indices_v1"
      ) {
        const live = readPendingOpsFromStorage<PendingOperationRecord>(ls);
        const liveSeed = readSeedForEpoch(ls, live.epoch);
        const seedChanged = Boolean(liveSeed && liveSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase());
        if (live.epoch !== journalEpochRef.current || seedChanged) {
          syncTabStateToEpoch(live.epoch, live.ops.slice(0, 20));
        } else {
          const diskCards = readCardsForEpoch(ls, live.epoch);
          const mergedCards: Record<string, number> = { ...cardNextIndexMapRef.current };
          for (const [k, v] of Object.entries(diskCards)) {
            mergedCards[k] = Math.max(mergedCards[k] ?? 0, v);
          }
          cardNextIndexMapRef.current = mergedCards;
          setCardNextIndexMap(mergedCards);
        }
      } else if (
        ev.key.startsWith("audren_demo_perm_g_v2:ep:") ||
        ev.key.startsWith("audren_demo_perm_n_v2:ep:") ||
        ev.key.startsWith("audren_demo_perm_rev_v1:") ||
        ev.key.startsWith("audren_demo_perms_v2:ep:") ||
        ev.key === "audren_demo_permissions_v1"
      ) {
        const live = readPendingOpsFromStorage<PendingOperationRecord>(ls);
        const liveSeed = readSeedForEpoch(ls, live.epoch);
        const seedChanged = Boolean(liveSeed && liveSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase());
        if (live.epoch !== journalEpochRef.current || seedChanged) {
          syncTabStateToEpoch(live.epoch, live.ops.slice(0, 20));
        } else {
          const diskPerms = readPermsForEpoch<{
            controller: ReturnType<WalletPermissionController["exportState"]>;
            verifier: ReturnType<PermissionProofVerifier["exportState"]>;
          }>(ls, live.epoch);
          if (diskPerms && diskPerms.controller && diskPerms.verifier) {
            const mergedPerms = mergePermissionStates(savedPermStateRef.current, diskPerms);
            if (mergedPerms) {
              savedPermStateRef.current = mergedPerms;
              setSavedPermState(mergedPerms);
            }
          }
        }
      }
    };
    window.addEventListener("storage", onStorageSync);
    return () => {
      cancelled = true;
      window.removeEventListener("storage", onStorageSync);
    };
  }, [syncTabStateToEpoch, modeResolved, mode]);

  const rpcUrlForCluster = useCallback((cl: ClusterId): string => {
    if (
      typeof window !== "undefined" &&
      !window.location.hostname.includes("localhost") &&
      window.location.hostname !== "127.0.0.1"
    ) {
      return cl === "mainnet-beta" ? "/api/rpc/mainnet" : "/api/rpc/devnet";
    }
    return cl === "mainnet-beta" ? "https://api.mainnet-beta.solana.com" : "https://api.devnet.solana.com";
  }, []);

  const customGatewayUrlValid = useMemo(() => {
    const u = customGatewayUrl.trim();
    if (!u) return false;
    return isValidGatewayUrl(u);
  }, [customGatewayUrl]);

  const activeGatewayUrl = useMemo(() => {
    if (submissionMode === "custom") {
      return customGatewayUrlValid ? customGatewayUrl.trim().replace(/\/+$/, "") : "";
    }
    return cluster === "mainnet-beta" ? AUDREN.mainnetGatewayUrl : AUDREN.devnetGatewayUrl;
  }, [submissionMode, customGatewayUrl, customGatewayUrlValid, cluster]);

  const cardPricing = useLiveGatewayPricing({
    enabled: modeResolved && mode === "wallet" && walletTab === "card" && Boolean(activeGatewayUrl),
    gatewayUrl: activeGatewayUrl || (cluster === "mainnet-beta" ? AUDREN.mainnetGatewayUrl : AUDREN.devnetGatewayUrl),
    cluster,
    mint: cluster === "mainnet-beta" ? USDC_MINT : WSOL_MINT,
  });

  const activeGatewayHost = useMemo(() => {
    if (!activeGatewayUrl) return "invalid URL";
    try {
      return new URL(activeGatewayUrl).host;
    } catch {
      return activeGatewayUrl;
    }
  }, [activeGatewayUrl]);

  const syncLiveCluster = useCallback(
    async (
      targetCluster: ClusterId = cluster,
      opts?: { expectedMinBundleIdx?: bigint; expectedSpentNfHex?: string; preserveError?: boolean },
    ): Promise<boolean> => {
      if (!wallet) return false;
      const boundSeedHex = seedHex;
      if (seedHexRef.current.toLowerCase() !== boundSeedHex.toLowerCase()) return false;
      const gen = ++syncGenRef.current;
      const pid = AUDREN.programId;
      setSyncing(true);
      if (!opts?.preserveError) setLiveError(null);
      try {
        const rpc = new SolanaRpcClient(rpcUrlForCluster(targetCluster));
        const prevCursor =
          syncCursorRef.current &&
          syncMetaRef.current &&
          syncMetaRef.current.cluster === targetCluster &&
          syncMetaRef.current.programId === pid
            ? syncCursorRef.current
            : null;
        const wkTokens = getWellKnownTokens(targetCluster);
        const seedMints = Array.from(new Set([...wkTokens.map((t) => t.mint), ...customMints]));

        // Parallel zero-indexer sync: gMA Pool/Pages + ALL Pool Vault Mints + ALL Connected Wallet SPL/Token-2022 Balances + Live Solana Slot!
        let [synced, poolDisc, wAssets, epochInfo] = await Promise.all([
          GmaLedgerState.syncIncrementalFromRpc(prevCursor, rpc, pid, "confirmed"),
          rpc.discoverPoolMints(pid, seedMints).catch(() => ({
            mints: seedMints,
            poolAccounts: [],
            classicSplMints: seedMints,
          })),
          connectedPubkey
            ? rpc.discoverWalletAssets(connectedPubkey, targetCluster).catch(() => null)
            : Promise.resolve(null),
          rpc.getEpochInfo("confirmed").catch(() => null),
        ]);
        if (gen !== syncGenRef.current) return false;

        // Post-confirmation RPC catch-up: load-balanced Solana RPC nodes can lag 1-2 slots right after
        // `confirmTransaction`. Retry briefly until the newly confirmed bundle or spent nullifier is visible!
        const needsCatchup = (cur: GmaSyncResult) =>
          (opts?.expectedMinBundleIdx !== undefined && cur.nextBundleIdx < opts.expectedMinBundleIdx) ||
          (opts?.expectedSpentNfHex !== undefined && !cur.ledger.spentNfs.has(opts.expectedSpentNfHex));
        if (needsCatchup(synced)) {
          for (const delayMs of [800, 1500, 2200, 3000]) {
            await new Promise((r) => setTimeout(r, delayMs));
            if (gen !== syncGenRef.current) return false;
            const [nextSynced, nextWAssets, nextEpoch] = await Promise.all([
              GmaLedgerState.syncIncrementalFromRpc(synced, rpc, pid, "confirmed"),
              connectedPubkey
                ? rpc.discoverWalletAssets(connectedPubkey, targetCluster).catch(() => wAssets)
                : Promise.resolve(wAssets),
              rpc.getEpochInfo("confirmed").catch(() => epochInfo),
            ]);
            if (gen !== syncGenRef.current) return false;
            synced = nextSynced;
            wAssets = nextWAssets;
            epochInfo = nextEpoch;
            if (!needsCatchup(synced)) break;
          }
          // Refresh pool mints if a brand-new mint ATA was just created in this bundle
          poolDisc = await rpc.discoverPoolMints(pid, seedMints).catch(() => poolDisc);
          if (gen !== syncGenRef.current) return false;
        }
        let rpcSlot: bigint | null =
          typeof epochInfo?.absoluteSlot === "number" && epochInfo.absoluteSlot > 0
            ? BigInt(epochInfo.absoluteSlot)
            : null;
        if (rpcSlot === null) {
          const fallbackSlot = await rpc.call<number>("getSlot", [{ commitment: "confirmed" }]).catch(() => null);
          if (gen !== syncGenRef.current) return false;
          if (typeof fallbackSlot === "number" && fallbackSlot > 0) rpcSlot = BigInt(fallbackSlot);
        }
        syncCursorRef.current = synced;
        syncMetaRef.current = { cluster: targetCluster, programId: pid };

        const gma = synced.ledger;
        const pda = synced.poolPda;
        const nextBundleIdx = synced.nextBundleIdx;
        const ledgerPageSeq = synced.ledgerPageSeq;
        const kemPageSeq = synced.kemPageSeq;
        const poolPauseState = synced.poolData.length > POOL_OFF.PAUSED ? synced.poolData[POOL_OFF.PAUSED] : 0;

        // Build complete candidate mint set (pool mints + connected wallet mints + well-known + custom!)
        const walletMints = wAssets ? wAssets.tokens.map((t) => t.mint) : [];
        const allMints = Array.from(new Set([...poolDisc.mints, ...walletMints, ...seedMints]));
        const classicSplMints = Array.from(
          new Set([
            ...poolDisc.classicSplMints,
            ...(wAssets ? wAssets.tokens.filter((t) => t.tokenProgram === SPL_TOKEN_PROGRAM_ID).map((t) => t.mint) : []),
            ...wkTokens.filter((t) => t.tokenProgram === SPL_TOKEN_PROGRAM_ID).map((t) => t.mint),
          ]),
        );

        const rec = wallet.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);

        // Merge well-known + discovered wallet descriptors, and hydrate on-chain metadata for any unknown shielded mint!
        const nextReg: Record<string, TokenDescriptor> = {};
        for (const t of wkTokens) nextReg[t.mint] = t;
        if (wAssets) {
          for (const [m, desc] of wAssets.mintDescriptors) nextReg[m] = desc;
          setWalletAssetsEntry({ cluster: targetCluster, data: wAssets });
          setPublicSolBal(wAssets.solUnavailable ? null : wAssets.solLamports);
        } else if (connectedPubkey) {
          const bal = await rpc.getBalance(connectedPubkey, "confirmed").catch(() => null);
          if (gen !== syncGenRef.current) return false;
          setPublicSolBal(bal);
        }

        // Map recovered note assetIds -> mints and resolve descriptors for BOTH held notes AND tracked custom mints!
        const assetHexToMint = new Map<string, string>();
        for (const m of allMints) {
          assetHexToMint.set(bytesToHex(digestToBytes(deriveAssetIdKb(m))), m);
        }
        const heldMissingMints = Array.from(
          new Set([
            ...rec.unspent
              .map((n) => assetHexToMint.get(bytesToHex(digestToBytes(n.assetId))))
              .filter((m): m is string => Boolean(m && !nextReg[m])),
            ...customMints.filter((m) => !nextReg[m]),
          ]),
        );
        // Hydrate ALL recovered/tracked unknown mints in parallel batches (no 12-mint truncation!)
        for (let i = 0; i < heldMissingMints.length; i += 8) {
          const batch = heldMissingMints.slice(i, i + 8);
          const descs = await Promise.all(
            batch.map((hm) => rpc.getMintDescriptor(hm, targetCluster).catch(() => null)),
          );
          if (gen !== syncGenRef.current) return false;
          for (let j = 0; j < batch.length; j++) {
            const desc = descs[j];
            if (desc) nextReg[batch[j]] = desc;
          }
        }
        if (gen !== syncGenRef.current) return false;
        setMintRegistry((prev) => ({ ...prev, ...nextReg }));

        // Also check any persisted Direct Self-Pay ephemeral burner (wallet SOL + open 36 KB buffer + open ticket!).
        // NEVER delete on RPC failure (null), while unconfirmed funding may still land, in session-only mode, or if another tab replaced the session!
        const burnerLs = !sessionOnlyStorageRef.current ? getSafeLocalStorage() : null;
        if (burnerLs) {
          const parsed = loadNormalizedDirectBurner(burnerLs, pid);
          if (parsed && parsed.cluster === targetCluster) {
            const [rem, bufOpen, tktOpen] = await Promise.all([
              rpc.getBalance(parsed.pubkey, "confirmed").catch(() => null),
              rpc
                .getAccountInfo(parsed.bufferAddress, "confirmed")
                .then((info) => info !== null)
                .catch(() => null),
              parsed.ticketAddress
                ? rpc
                    .getAccountInfo(parsed.ticketAddress, "confirmed")
                    .then((info) => info !== null)
                    .catch(() => null)
                : Promise.resolve(false),
            ]);
            if (gen !== syncGenRef.current) return false;
            if (canAutoClearOnSync(parsed, { lamports: rem, bufferOpen: bufOpen, ticketOpen: tktOpen })) {
              const cas = await withDirectBurnerLock(() => {
                if (sessionOnlyStorageRef.current || gen !== syncGenRef.current) {
                  return { removed: false, replacement: null };
                }
                return removeDirectBurnerIfMatches(burnerLs, parsed, pid);
              });
              if (sessionOnlyStorageRef.current || gen !== syncGenRef.current) return false;
              if (!cas.removed && cas.replacement) {
                const repl = cas.replacement;
                setPendingDirectBurner((prev) => ({
                  ...repl,
                  lamports: null,
                  bufferOpen: null,
                  ticketOpen: repl.ticketAddress ? null : false,
                  ...(prev && prev.pubkey === repl.pubkey && prev.cleanupWarning
                    ? { cleanupWarning: prev.cleanupWarning }
                    : {}),
                }));
              } else {
                setPendingDirectBurner(null);
              }
            } else {
              const latest = loadNormalizedDirectBurner(burnerLs, pid);
              if (latest && (latest.pubkey !== parsed.pubkey || latest.revision !== parsed.revision)) {
                setPendingDirectBurner((prev) => ({
                  ...latest,
                  lamports: latest.pubkey === parsed.pubkey ? rem : null,
                  bufferOpen: latest.pubkey === parsed.pubkey ? bufOpen : null,
                  ticketOpen:
                    latest.pubkey === parsed.pubkey && latest.ticketAddress === parsed.ticketAddress
                      ? tktOpen
                      : latest.ticketAddress
                        ? null
                        : false,
                  ...(prev && prev.pubkey === latest.pubkey && prev.cleanupWarning
                    ? { cleanupWarning: prev.cleanupWarning }
                    : {}),
                }));
              } else {
                setPendingDirectBurner((prev) => ({
                  ...parsed,
                  lamports: rem,
                  bufferOpen: bufOpen,
                  ticketOpen: tktOpen,
                  ...(prev && prev.pubkey === parsed.pubkey && prev.cleanupWarning
                    ? { cleanupWarning: prev.cleanupWarning }
                    : {}),
                }));
              }
            }
          }
        }

        let gatewayOk = false;
        let gatewayRelayMode: string | undefined;
        let gatewayBuffers: number | undefined;
        let gwClient: AudrenGatewayClient | undefined;
        if (submissionMode !== "direct") {
          const gwUrl =
            submissionMode === "custom"
              ? customGatewayUrlValid
                ? customGatewayUrl.trim().replace(/\/+$/, "")
                : ""
              : targetCluster === "mainnet-beta"
                ? AUDREN.mainnetGatewayUrl
                : AUDREN.devnetGatewayUrl;
          if (gwUrl) {
            try {
              gwClient = new AudrenGatewayClient(gwUrl);
              const [info, health] = await Promise.all([gwClient.info(), gwClient.health()]);
              gatewayOk = Boolean(health.ok);
              gatewayRelayMode = info.relayMode;
              gatewayBuffers = info.pooledBuffersAvailable;
            } catch {
              gatewayOk = false;
            }
          }
        }

        if (gen !== syncGenRef.current) return false;

        // Reconcile any interrupted in-flight operations against authoritative on-chain spentNfs + Gateway.
        // Fold stored + in-memory operations first so a failed storage write (quota full) never hides
        // in-memory cancellations or retries from reconciliation!
        const liveStorage = activeStorage();
        const storedPending = readPendingOpsFromStorage<PendingOperationRecord>(liveStorage);
        const reconcileEpoch = liveStorage ? storedPending.epoch : journalEpochRef.current;
        if (liveStorage) {
          const diskSeed = readSeedForEpoch(liveStorage, reconcileEpoch);
          const seedChanged = Boolean(diskSeed && diskSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase());
          if (journalEpochRef.current !== reconcileEpoch || seedChanged) {
            // Adopt authoritative epoch (ops, receipts, contacts, cards, cardState, seed) via the single SSOT!
            const adopted = syncTabStateToEpoch(reconcileEpoch, storedPending.ops.slice(0, 20));
            if (adopted.seedChanged) return false;
          }
        }
        const opsToReconcile = foldPendingOps([storedPending.ops, pendingOpsRef.current]);
        if (opsToReconcile.length > 0) {
          void reconcilePendingOperations(opsToReconcile, gma, gwClient).then((reconciledOps) => {
            if (gen !== syncGenRef.current) return;
            // Commit synchronously returning `{ ops, epoch }` atomically so we NEVER pair a new epoch
            // with stale operations from an earlier epoch!
            const storage = activeStorage();
            const res = reconcilePendingOpsJournalState({
              storage,
              memoryOps: pendingOpsRef.current,
              reconciledOps,
              expectedEpoch: reconcileEpoch,
            });
            if (storage && res.epoch !== journalEpochRef.current) {
              syncTabStateToEpoch(res.epoch, res.ops);
            } else {
              pendingOpsRef.current = res.ops;
              setPendingOps(res.ops);
            }
          });
        }

        setLiveSync({
          cluster: targetCluster,
          programId: pid,
          seedHex: boundSeedHex,
          poolPda: pda,
          nextBundleIdx,
          rpcSlot,
          ledgerPageSeq,
          kemPageSeq,
          cmRootHex: bytesToHex(gma.cmTree.rootBytes()),
          nfRootHex: bytesToHex(gma.imt.root()),
          gma,
          notes: rec.unspent,
          channels: rec.channels,
          unknownMintHintsCount: rec.unknownMintHints.length,
          allMints,
          classicSplMints,
          poolPauseState,
          gatewayOk,
          gatewayRelayMode,
          gatewayBuffers,
        });
        return !needsCatchup(synced);
      } catch (err) {
        if (gen === syncGenRef.current) {
          const explained = explainAudrenError(err);
          setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
          setLiveSync(null);
        }
        return false;
      } finally {
        if (gen === syncGenRef.current) setSyncing(false);
      }
    },
    [
      cluster,
      wallet,
      seedHex,
      connectedPubkey,
      rpcUrlForCluster,
      submissionMode,
      customGatewayUrl,
      customGatewayUrlValid,
      customMints,
      activeStorage,
      syncTabStateToEpoch,
    ],
  );

  // USEFULNESS-FIRST: Automatically sync live Solana pool state in Wallet/Permissions mode
  // (strictly skipped in Sandbox mode so Sandbox never contacts RPC or any Gateway on load!)
  useEffect(() => {
    if (!modeResolved || mode === "sandbox" || !seedReady || !wallet) return;
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) void syncLiveCluster(cluster);
    });
    return () => {
      cancelled = true;
    };
  }, [modeResolved, mode, seedReady, wallet, cluster, seedHex, syncTriggerTick, syncLiveCluster]);

  // Validated snapshot strictly bound to active cluster + programId + seedHex (C1 invariant!)
  const validLiveSync =
    liveSync && liveSync.cluster === cluster && liveSync.programId === AUDREN.programId && liveSync.seedHex === seedHex
      ? liveSync
      : null;

  const activeUsdcMint = cluster === "mainnet-beta" ? USDC_MINT : USDC_MINT_DEVNET;

  // Dynamic map of assetIdHex -> mint across all known/discovered/recovered pool tokens
  const assetHexToMintMap = useMemo(() => {
    const map = new Map<string, string>();
    const mints = new Set<string>([
      WSOL_MINT,
      activeUsdcMint,
      activeMint,
      ...Object.keys(mintRegistry),
      ...customMints,
      ...(validLiveSync?.allMints ?? []),
    ]);
    if (walletAssets) for (const t of walletAssets.tokens) mints.add(t.mint);
    for (const m of mints) {
      try {
        map.set(bytesToHex(digestToBytes(deriveAssetIdKb(m))), m);
      } catch {
        // ignore invalid custom string
      }
    }
    return map;
  }, [activeUsdcMint, activeMint, mintRegistry, customMints, walletAssets, validLiveSync]);

  // Dynamic shielded balances grouped by ANY mint (zero hardcoded 2-mint slots!)
  const shieldedByMint = useMemo(() => {
    const grouped = new Map<string, { notes: RecoveredNote[]; total: bigint }>();
    for (const n of validLiveSync?.notes ?? []) {
      if (n.amount <= 0n) continue;
      const aidHex = bytesToHex(digestToBytes(n.assetId));
      const mint = assetHexToMintMap.get(aidHex);
      if (!mint) continue;
      const prev = grouped.get(mint);
      if (prev) {
        prev.notes.push(n);
        prev.total += n.amount;
      } else {
        grouped.set(mint, { notes: [n], total: n.amount });
      }
    }
    return grouped;
  }, [validLiveSync, assetHexToMintMap]);

  // Helper returning rich descriptor for ANY mint
  const getDescriptor = useCallback(
    (mint: string): TokenDescriptor => {
      const hit = mintRegistry[mint];
      if (hit) return hit;
      const wk = getWellKnownTokens(cluster).find((t) => t.mint === mint);
      if (wk) return wk;
      return {
        mint,
        symbol: shortMintLabel(mint),
        name: `Token ${shortMintLabel(mint)}`,
        decimals: 6,
        tokenProgram: SPL_TOKEN_PROGRAM_ID,
        verified: false,
        isToken2022: false,
        shortMint: shortMintLabel(mint),
        isCardSupported: true,
      };
    },
    [mintRegistry, cluster],
  );

  // Unified Asset Ledger rows combining Connected Wallet + Private Vault balances (ZERO hardcoded SOL/USDC!)
  const unifiedAssetRows = useMemo(() => {
    const mintSet = new Set<string>();
    for (const [m, entry] of shieldedByMint.entries()) {
      if (entry.total > 0n) mintSet.add(m);
    }
    if (publicSolBal !== null && publicSolBal > 0n) mintSet.add(WSOL_MINT);
    if (walletAssets) {
      for (const t of walletAssets.tokens) {
        if (t.amount > 0n) mintSet.add(t.mint);
      }
    }
    for (const m of customMints) mintSet.add(m);

    const rows = Array.from(mintSet).map((mint) => {
      const desc = getDescriptor(mint);
      const priv = shieldedByMint.get(mint);
      const pubTokensForMint = (walletAssets?.tokens ?? []).filter((t) => t.mint === mint);
      const pubTokenTotal = pubTokensForMint.reduce((a, b) => a + b.amount, 0n);
      const pubTotal = mint === WSOL_MINT ? (publicSolBal ?? 0n) + pubTokenTotal : pubTokenTotal;
      return {
        mint,
        descriptor: desc,
        publicTotal: pubTotal,
        privateTotal: priv?.total ?? 0n,
        privateNoteCount: priv?.notes.length ?? 0,
        walletAccounts: pubTokensForMint,
      };
    });

    rows.sort((a, b) => {
      const score = (r: (typeof rows)[number]) => {
        if (r.privateTotal > 0n) return 0;
        if (r.publicTotal > 0n && !r.descriptor.unsupportedReason && r.descriptor.verified) return 1;
        if (r.publicTotal > 0n && !r.descriptor.unsupportedReason) return 2;
        if (r.descriptor.unsupportedReason) return 4;
        return 3;
      };
      return score(a) - score(b) || a.descriptor.symbol.localeCompare(b.descriptor.symbol);
    });
    return rows;
  }, [shieldedByMint, walletAssets, customMints, getDescriptor, publicSolBal]);

  // All distinct deposit funding sources from connected wallet (ONLY actual wallet holdings, zero hardcoded SOL/USDC!)
  const depositSources = useMemo(() => {
    const list: Array<{
      key: string;
      mint: string;
      isNativeSol: boolean;
      sourceAccount: string;
      balance: bigint;
      descriptor: TokenDescriptor;
      label: string;
    }> = [];
    if (publicSolBal !== null && publicSolBal > 0n) {
      list.push({
        key: "native-sol",
        mint: WSOL_MINT,
        isNativeSol: true,
        sourceAccount: "11111111111111111111111111111111",
        balance: publicSolBal,
        descriptor: getDescriptor(WSOL_MINT),
        label: `Native SOL`,
      });
    }
    for (const t of walletAssets?.tokens ?? []) {
      if (t.amount <= 0n) continue;
      const baseDesc = mintRegistry[t.mint] ?? t.descriptor;
      const acctRestriction =
        t.descriptor.unsupportedReason ??
        (t.state !== "initialized"
          ? `This token account is ${t.state} and cannot transfer.`
          : baseDesc.unsupportedReason);
      const desc = acctRestriction ? { ...baseDesc, unsupportedReason: acctRestriction } : baseDesc;
      const label =
        t.mint === WSOL_MINT
          ? `Wrapped SOL (WSOL · ${shortMintLabel(t.account)})`
          : `${desc.symbol} (${desc.shortMint})`;
      list.push({
        key: t.account,
        mint: t.mint,
        isNativeSol: false,
        sourceAccount: t.account,
        balance: t.amount,
        descriptor: desc,
        label,
      });
    }
    // If the user explicitly selected a custom tracked mint with 0 wallet balance, keep it selectable
    if (activeMint && customMints.includes(activeMint) && !list.some((x) => x.mint === activeMint)) {
      const d = getDescriptor(activeMint);
      list.push({
        key: `empty-${activeMint}`,
        mint: activeMint,
        isNativeSol: false,
        sourceAccount: "",
        balance: 0n,
        descriptor: d,
        label: `${d.symbol} (${d.shortMint} · 0 in wallet)`,
      });
    }
    return list;
  }, [publicSolBal, walletAssets, activeMint, customMints, getDescriptor, mintRegistry]);

  const activeDepositSource = useMemo(() => {
    const exact = depositSources.find((d) => d.key === depositSourceKey);
    if (exact) return exact;
    const byMint = depositSources.find((d) => d.mint === activeMint);
    return (
      byMint ??
      depositSources[0] ?? {
        key: "none",
        mint: activeMint,
        isNativeSol: false,
        sourceAccount: "",
        balance: 0n,
        descriptor: getDescriptor(activeMint),
        label: "No wallet assets detected",
      }
    );
  }, [depositSources, depositSourceKey, activeMint, getDescriptor]);

  const activeDescriptor = useMemo(() => getDescriptor(activeMint), [getDescriptor, activeMint]);
  const activeNotes = useMemo(() => shieldedByMint.get(activeMint)?.notes ?? [], [shieldedByMint, activeMint]);
  const activeShieldedBalance = useMemo(() => shieldedByMint.get(activeMint)?.total ?? 0n, [shieldedByMint, activeMint]);

  // Dynamic list of assets selectable in Send / Exit: ONLY actual shielded Vault assets + user-tracked custom mints (zero hardcoded SOL/USDC!)
  const selectableShieldedMints = useMemo(() => {
    const set = new Set<string>();
    for (const [m, entry] of shieldedByMint.entries()) {
      if (entry.total > 0n) set.add(m);
    }
    for (const m of customMints) set.add(m);
    return Array.from(set).map((mint) => ({
      mint,
      descriptor: getDescriptor(mint),
      balance: shieldedByMint.get(mint)?.total ?? 0n,
    }));
  }, [shieldedByMint, customMints, getDescriptor]);

  // Dynamic list of assets selectable in Proof Permissions: STRICTLY what the user actually holds
  // in their shielded Vault or connected Solana wallet, plus any custom mint they explicitly added.
  // ZERO hardcoded SOL or USDC buttons!
  const selectablePermissionMints = useMemo(() => {
    const set = new Set<string>();
    for (const [m, entry] of shieldedByMint.entries()) {
      if (entry.total > 0n) set.add(m);
    }
    if (publicSolBal !== null && publicSolBal > 0n) set.add(WSOL_MINT);
    for (const t of walletAssets?.tokens ?? []) {
      if (t.amount > 0n && !t.descriptor.unsupportedReason) set.add(t.mint);
    }
    for (const m of customMints) set.add(m);
    return Array.from(set)
      .map((mint) => {
        const walletTokTotal = (walletAssets?.tokens ?? [])
          .filter((t) => t.mint === mint)
          .reduce((acc, t) => acc + t.amount, 0n);
        const publicBal = mint === WSOL_MINT ? (publicSolBal ?? 0n) + walletTokTotal : walletTokTotal;
        return {
          mint,
          descriptor: getDescriptor(mint),
          balance: shieldedByMint.get(mint)?.total ?? 0n,
          publicBalance: publicBal,
        };
      })
      .sort((a, b) => {
        if (a.balance > 0n && b.balance === 0n) return -1;
        if (b.balance > 0n && a.balance === 0n) return 1;
        if (a.publicBalance > 0n && b.publicBalance === 0n) return -1;
        if (b.publicBalance > 0n && a.publicBalance === 0n) return 1;
        return a.descriptor.symbol.localeCompare(b.descriptor.symbol);
      });
  }, [shieldedByMint, publicSolBal, walletAssets, customMints, getDescriptor]);

  // Active asset for Proof Permissions: strictly from the user's real/selected assets (null when empty — never silently defaults to hardcoded SOL/USDC!)
  const effectivePermMint = useMemo(() => {
    if (selectablePermissionMints.some((x) => x.mint === activeMint)) return activeMint;
    return selectablePermissionMints[0]?.mint ?? null;
  }, [selectablePermissionMints, activeMint]);
  const effectivePermDescriptor = useMemo(
    () => (effectivePermMint ? getDescriptor(effectivePermMint) : null),
    [effectivePermMint, getDescriptor],
  );
  const effectivePermShieldedBalance = useMemo(
    () => (effectivePermMint ? (shieldedByMint.get(effectivePermMint)?.total ?? 0n) : 0n),
    [effectivePermMint, shieldedByMint],
  );

  function selectAssetRow(mint: string, preferredSourceKey?: string) {
    const repairDepositSource = () => {
      if (preferredSourceKey) {
        setDepositSourceKey(preferredSourceKey);
      } else if (mint === WSOL_MINT) {
        setDepositSourceKey("native-sol");
      } else {
        const src = depositSources.find((d) => d.mint === mint);
        setDepositSourceKey(src ? src.key : `empty-${mint}`);
      }
    };
    if (mint === activeMint) {
      if (preferredSourceKey || activeDepositSource.mint !== mint) {
        repairDepositSource();
      }
      return;
    }
    setActiveMint(mint);
    setSendAmountInput("");
    setExitAmountInput("");
    setFeePreview(null);
    setResolvedExitPreview(null);
    setQuoteError(null);
    repairDepositSource();
  }

  async function handleAddCustomMint(overrideMint?: string) {
    const m = (overrideMint ?? customMintInput).trim();
    if (m.length < 32 || m.length > 48) {
      const msg = "Enter a valid Base58 Solana mint address (32–44 characters).";
      if (overrideMint !== undefined) setPermError(msg);
      else setLiveError(msg);
      return;
    }
    setResolvingMint(true);
    setLiveError(null);
    setPermError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const desc = await rpc.getMintDescriptor(m, cluster);
      setMintRegistry((prev) => {
        const next = { ...prev, [m]: desc };
        const descLs = getSafeLocalStorage();
        if (descLs) {
          try {
            const serializable: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(next)) {
              if (v.unsupportedReason && v.decimals === 0) continue;
              serializable[k] = {
                ...v,
                ...(v.transferFeeMax !== undefined ? { transferFeeMax: v.transferFeeMax.toString() } : {}),
              };
            }
            descLs.setItem("audren_demo_custom_descriptors_v1", JSON.stringify(serializable));
          } catch {
            // ignore storage quota
          }
        }
        return next;
      });
      setCustomMints((prev) => {
        const next = prev.includes(m) ? prev : [...prev, m];
        try {
          getSafeLocalStorage()?.setItem("audren_demo_custom_mints_v1", JSON.stringify(next));
        } catch {
          // ignore storage quota
        }
        return next;
      });
      if (overrideMint !== undefined) setPermCustomMintInput("");
      else setCustomMintInput("");
      selectAssetRow(m);
      setLiveStatus(`Resolved ${desc.symbol} (${desc.decimals} decimals · ${desc.isToken2022 ? "Token-2022" : "Classic SPL"}) — refreshing Vault notes…`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (overrideMint !== undefined) setPermError(msg);
      else setLiveError(msg);
    } finally {
      setResolvingMint(false);
    }
  }

  const savedSendChannel = useMemo(() => {
    const r = transferRecipientInput.trim();
    if (!r) return null;
    try {
      const lower = r.toLowerCase();
      let entry: ReturnType<ContactChannelBook["get"]> | undefined;
      if (lower.startsWith("audpq1")) {
        const d = decodeFullAddress(r);
        if (d) {
          const spkHex = bytesToHex(d.spendPk);
          entry = contactBook.get(spkHex);
          if (!entry && validLiveSync && /^[0-9a-f]{64}$/i.test(seedHex)) {
            const rec = recoverOutgoingContactChannel({
              senderSeed: hexToBytes(seedHex),
              recipientSpendPk: d.spendPk,
              recipientXwingPk: d.xwingPk,
              kemEntries: validLiveSync.gma.kems,
              ledgerRecords: validLiveSync.gma.records,
            });
            if (rec.established) {
              return {
                spendPkHex: spkHex,
                channelSsHex: bytesToHex(rec.channelSecret),
                nextCounter: rec.nextCounter,
                epoch: rec.activeEpoch,
                seedRecoverable: true,
                address: r,
                createdAtMs: 0,
                updatedAtMs: 0,
              };
            }
          }
        }
      } else if (lower.startsWith("aud1")) {
        const d = decodeCompactAddress(r);
        if (d) entry = contactBook.get(bytesToHex(d.spendPk));
      }
      if (entry && shouldReuseSavedContactChannel(entry as ContactChannelLike)) {
        return entry;
      }
    } catch {
      return null;
    }
    return null;
  }, [transferRecipientInput, contactBook, validLiveSync, seedHex]);

  const currentSendKemCount: 0 | 1 =
    transferRecipientInput.trim().length > 0 && !savedSendChannel ? 1 : 0;

  const activeSendFeePreview = useMemo(() => {
    if (
      submissionMode === "direct" ||
      !feePreview ||
      feePreview.kind !== "transact" ||
      feePreview.mint !== activeMint ||
      feePreview.decimals !== activeDescriptor.decimals ||
      feePreview.kemCount !== currentSendKemCount ||
      feePreview.gatewayUrl !== activeGatewayUrl
    ) {
      return null;
    }
    return feePreview;
  }, [submissionMode, feePreview, activeMint, activeDescriptor.decimals, currentSendKemCount, activeGatewayUrl]);

  const parsedDepositState = useMemo((): { ok: true; amount: bigint } | { ok: false; error: string } | null => {
    if (!depositAmountInput.trim()) return null;
    try {
      const amount = parseStrictWebAmount(depositAmountInput, activeDepositSource.descriptor.decimals);
      if (amount <= 0n) return { ok: false, error: "Enter an amount greater than 0." };
      return { ok: true, amount };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }, [depositAmountInput, activeDepositSource.descriptor.decimals]);

  const parsedSendState = useMemo((): { ok: true; amount: bigint } | { ok: false; error: string } | null => {
    if (!sendAmountInput.trim()) return null;
    try {
      const amount = parseStrictWebAmount(sendAmountInput, activeDescriptor.decimals);
      if (amount <= 0n) return { ok: false, error: "Enter an amount greater than 0." };
      return { ok: true, amount };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }, [sendAmountInput, activeDescriptor.decimals]);

  const parsedExitState = useMemo((): { ok: true; amount: bigint } | { ok: false; error: string } | null => {
    if (!exitAmountInput.trim()) return null;
    try {
      const amount = parseStrictWebAmount(exitAmountInput, activeDescriptor.decimals);
      if (amount <= 0n) return { ok: false, error: "Enter an amount greater than 0." };
      return { ok: true, amount };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }, [exitAmountInput, activeDescriptor.decimals]);

  const parsedPermState = useMemo((): { ok: true; amount: bigint } | { ok: false; error: string } => {
    if (!effectivePermMint || !effectivePermDescriptor) {
      return {
        ok: false,
        error: connectedPubkey
          ? `No assets detected in your Vault or connected wallet on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} — paste any SPL or Token-2022 mint below.`
          : "Connect your Solana wallet to load your assets, or paste any SPL or Token-2022 mint below.",
      };
    }
    if (!permMinInput.trim()) {
      return { ok: false, error: "Enter a minimum threshold greater than 0." };
    }
    try {
      const amount = parseStrictWebAmount(permMinInput, effectivePermDescriptor.decimals);
      if (amount <= 0n) return { ok: false, error: "Minimum threshold must be greater than 0." };
      return { ok: true, amount };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }, [permMinInput, effectivePermMint, effectivePermDescriptor, connectedPubkey, cluster]);

  const sendRoutePlan = useMemo(() => {
    if (!validLiveSync || activeNotes.length === 0) return null;
    if (transferRecipientInput.trim().length > 0 && !sendAmountInput.trim()) return null;
    if (parsedSendState && !parsedSendState.ok) return null;
    const feeAtomic = activeSendFeePreview ? activeSendFeePreview.feeLam : 0n;
    const amt = parsedSendState?.ok
      ? parsedSendState.amount
      : computeDefaultSelfSplitAmount(activeShieldedBalance, feeAtomic);
    if (amt <= 0n) return null;
    return planPaymentRoute({
      intent: "private_recipient",
      mint: activeMint,
      amount: amt,
      feeAtomic,
      notes: validLiveSync.notes,
      hasSavedContactChannel: Boolean(savedSendChannel) || transferRecipientInput.trim().length === 0,
      poolPauseState: validLiveSync.poolPauseState,
    });
  }, [validLiveSync, activeNotes, sendAmountInput, parsedSendState, activeShieldedBalance, activeMint, activeSendFeePreview, savedSendChannel, transferRecipientInput]);

  const currentExitTargetAmt = useMemo(() => {
    if (!validLiveSync || activeNotes.length === 0) return null;
    if (parsedExitState) {
      return parsedExitState.ok ? parsedExitState.amount : null;
    }
    const amt = defaultFullExitTarget(activeNotes);
    return amt !== null && amt > 0n ? amt : null;
  }, [validLiveSync, activeNotes, parsedExitState]);

  const currentExitDstOwner = (exitDestInput.trim() || connectedPubkey || "").trim();
  const currentExitGatewayKey = submissionMode === "direct" ? "direct" : activeGatewayUrl;
  const currentSendIntentKey = useMemo(
    () =>
      buildSendIntentKey({
        mode,
        walletTab,
        cluster,
        seedHex,
        mint: activeMint,
        amountInput: sendAmountInput,
        recipientInput: transferRecipientInput,
        submissionMode,
        gatewayUrl: activeGatewayUrl,
      }),
    [mode, walletTab, cluster, seedHex, activeMint, sendAmountInput, transferRecipientInput, submissionMode, activeGatewayUrl],
  );
  const currentExitIntentKey = useMemo(
    () =>
      buildExitIntentKey({
        mode,
        walletTab,
        cluster,
        seedHex,
        mint: activeMint,
        amountInput: exitAmountInput,
        dstOwner: currentExitDstOwner,
        submissionMode,
        gatewayUrl: currentExitGatewayKey,
      }),
    [mode, walletTab, cluster, seedHex, activeMint, exitAmountInput, currentExitDstOwner, submissionMode, currentExitGatewayKey],
  );
  const sendIntentKeyRef = useRef(currentSendIntentKey);
  const exitIntentKeyRef = useRef(currentExitIntentKey);
  const sendIntentRevRef = useRef(0);
  const exitIntentRevRef = useRef(0);
  useEffect(() => {
    if (sendIntentKeyRef.current !== currentSendIntentKey) {
      sendIntentKeyRef.current = currentSendIntentKey;
      sendIntentRevRef.current += 1;
      queueMicrotask(() => {
        setLiveError((prev) => (prev && /Live send fee/i.test(prev) ? null : prev));
        setLiveStatus((prev) => (prev && /Send fee updated/i.test(prev) ? null : prev));
      });
    }
  }, [currentSendIntentKey]);
  useEffect(() => {
    if (exitIntentKeyRef.current !== currentExitIntentKey) {
      exitIntentKeyRef.current = currentExitIntentKey;
      exitIntentRevRef.current += 1;
      queueMicrotask(() => {
        setLiveError((prev) =>
          prev && /Live withdrawal quote|Live Token-2022 transfer fee|Live shielded notes changed/i.test(prev) ? null : prev,
        );
        setLiveStatus((prev) => (prev && /Withdrawal preview updated/i.test(prev) ? null : prev));
      });
    }
  }, [currentExitIntentKey]);
  const currentExitNotesKey = useMemo(() => formatWithdrawalNotesKey(activeNotes), [activeNotes]);
  const currentExitPauseState = validLiveSync?.poolPauseState ?? 0;
  const currentExitTransferFeeKey = useMemo(
    () =>
      formatTransferFeeKey({
        hasTransferFee: activeDescriptor.hasTransferFee,
        transferFeeBps: activeDescriptor.transferFeeBps,
        transferFeeMax: activeDescriptor.transferFeeMax,
        transferFeeEpochUnknown: activeDescriptor.transferFeeEpochUnknown,
      }),
    [
      activeDescriptor.hasTransferFee,
      activeDescriptor.transferFeeBps,
      activeDescriptor.transferFeeMax,
      activeDescriptor.transferFeeEpochUnknown,
    ],
  );

  const activeExitPreviewRecord = useMemo(() => {
    if (
      resolvedExitPreview &&
      resolvedExitPreview.mint === activeMint &&
      resolvedExitPreview.targetAmt === currentExitTargetAmt &&
      resolvedExitPreview.dstOwner === currentExitDstOwner &&
      resolvedExitPreview.gatewayUrl === currentExitGatewayKey &&
      resolvedExitPreview.notesKey === currentExitNotesKey &&
      resolvedExitPreview.poolPauseState === currentExitPauseState &&
      resolvedExitPreview.transferFeeKey === currentExitTransferFeeKey &&
      (resolvedExitPreview.decimals === undefined || resolvedExitPreview.decimals === activeDescriptor.decimals) &&
      (resolvedExitPreview.tokenProgram === undefined || resolvedExitPreview.tokenProgram === activeDescriptor.tokenProgram)
    ) {
      return resolvedExitPreview;
    }
    return null;
  }, [
    resolvedExitPreview,
    activeMint,
    currentExitTargetAmt,
    currentExitDstOwner,
    currentExitGatewayKey,
    currentExitNotesKey,
    currentExitPauseState,
    currentExitTransferFeeKey,
    activeDescriptor.decimals,
    activeDescriptor.tokenProgram,
  ]);
  const activeExitPlan: ResolvedWithdrawalPlan | null = activeExitPreviewRecord?.plan ?? null;

  const isActiveMintImmutable =
    activeMint === WSOL_MINT || getWellKnownTokens(cluster).some((t) => t.mint === activeMint);

  // USEFULNESS-FIRST: Automatically quote gateway fee & resolve exact withdrawal plan using the SAME SSOT as click execution!
  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || (walletTab !== "send" && walletTab !== "exit")) return;
    if (txBusyRef.current) return;
    if (!validLiveSync || activeNotes.length === 0) {
      const clearSendSeq = ++sendQuoteSeqRef.current;
      const clearExitSeq = ++exitQuoteSeqRef.current;
      queueMicrotask(() => {
        if (cancelled || sendQuoteSeqRef.current !== clearSendSeq || exitQuoteSeqRef.current !== clearExitSeq) return;
        setFeePreview(null);
        setResolvedExitPreview(null);
        setQuoteError(null);
        setQuotingFee(false);
        setLiveError((prev) =>
          prev && /Live send fee|Live withdrawal quote|Live Token-2022 transfer fee|Live shielded notes changed/i.test(prev) ? null : prev,
        );
        setLiveStatus((prev) =>
          prev && /Send fee updated|Withdrawal preview updated/i.test(prev) ? null : prev,
        );
      });
      return () => {
        cancelled = true;
      };
    }

    const mint = activeMint;
    const decimals = activeDescriptor.decimals;

    if (walletTab === "send") {
      if (submissionMode === "direct" || !activeGatewayUrl) {
        const clearSeq = ++sendQuoteSeqRef.current;
        queueMicrotask(() => {
          if (cancelled || sendQuoteSeqRef.current !== clearSeq) return;
          setFeePreview(null);
          setQuoteError(null);
          setQuotingFee(false);
          setLiveError((prev) => (prev && /Live send fee/i.test(prev) ? null : prev));
          setLiveStatus((prev) => (prev && /Send fee updated/i.test(prev) ? null : prev));
        });
        return () => {
          cancelled = true;
        };
      }
      const grossBal = activeShieldedBalance;
      const kemCount: 0 | 1 = currentSendKemCount;
      const reqSeq = ++sendQuoteSeqRef.current;
      const gw = new AudrenGatewayClient(activeGatewayUrl);
      queueMicrotask(() => {
        if (cancelled || sendQuoteSeqRef.current !== reqSeq) return;
        setFeePreview((prev) =>
          prev &&
          prev.kind === "transact" &&
          prev.mint === mint &&
          prev.decimals === decimals &&
          prev.kemCount === kemCount &&
          prev.gatewayUrl === activeGatewayUrl
            ? prev
            : null,
        );
        setQuotingFee(true);
        setQuoteError(null);
        gw.quote({
          operation: "transact",
          mint,
          kemCount,
          nOut: 2,
          createRecipientAta: false,
          createEscrowAta: false,
        })
          .then((quote) => {
            if (cancelled || sendQuoteSeqRef.current !== reqSeq || txBusyRef.current) return;
            const feeLam = BigInt(quote.totalFeeAtomic);
            if (quote.pricingMode === "subsidized" && feeLam > 0n) {
              throw new Error("Gateway returned an invalid subsidized quote with a non-zero fee.");
            }
            const netLam = grossBal > feeLam ? grossBal - feeLam : 0n;
            setFeePreview({
              kind: "transact",
              grossLam: grossBal,
              feeLam,
              netLam,
              ataRentLam: BigInt(quote.ataCreationRentLamports ?? "0"),
              kemCount,
              quoteId: quote.quoteId,
              feeAta: quote.feeAta,
              expiresAtMs: quote.expiresAtMs,
              quotedAtMs: Date.now(),
              pricingMode: feeLam === 0n ? "subsidized" : "cost-recovery",
              pricingSource: quote.pricingSource,
              mint,
              decimals,
              gatewayUrl: activeGatewayUrl,
            });
            setQuoteError(null);
          })
          .catch((err) => {
            if (cancelled || sendQuoteSeqRef.current !== reqSeq || txBusyRef.current) return;
            setFeePreview(null);
            setLiveError((prev) => (prev && /Live send fee/i.test(prev) ? null : prev));
            setLiveStatus((prev) => (prev && /Send fee updated/i.test(prev) ? null : prev));
            if (err instanceof GatewayClientError) {
              setQuoteError({ code: err.code, message: err.message });
            } else {
              setQuoteError({ code: "QUOTE_FAILED", message: err instanceof Error ? err.message : String(err) });
            }
          })
          .finally(() => {
            if (!cancelled && sendQuoteSeqRef.current === reqSeq) setQuotingFee(false);
          });
      });
      return () => {
        cancelled = true;
      };
    }

    // Exit tab: run the EXACT SAME `resolveWithdrawalPlan` + on-chain `[destAta, escrowInAta]` existence check as `handleFullExit`!
    if (currentExitTargetAmt === null) {
      const clearSeq = ++exitQuoteSeqRef.current;
      queueMicrotask(() => {
        if (cancelled || exitQuoteSeqRef.current !== clearSeq) return;
        setResolvedExitPreview(null);
        setQuoteError(null);
        setQuotingFee(false);
        setLiveError((prev) =>
          prev && /Live withdrawal quote|Live Token-2022 transfer fee|Live shielded notes changed/i.test(prev) ? null : prev,
        );
        setLiveStatus((prev) => (prev && /Withdrawal preview updated/i.test(prev) ? null : prev));
      });
      return () => {
        cancelled = true;
      };
    }

    const targetAmt = currentExitTargetAmt;
    const dstOwner = currentExitDstOwner;
    const isDirect = submissionMode === "direct" || !activeGatewayUrl;
    const gwKey = isDirect ? "direct" : activeGatewayUrl;

    const needLiveMintDesc =
      mint !== WSOL_MINT &&
      (!isActiveMintImmutable || activeDescriptor.isToken2022 || Boolean(activeDescriptor.transferFeeEpochUnknown));

    const exitReqSeq = ++exitQuoteSeqRef.current;

    queueMicrotask(() => {
      if (cancelled || exitQuoteSeqRef.current !== exitReqSeq) return;
      if (!isDirect || needLiveMintDesc) {
        setQuotingFee(true);
        setQuoteError(null);
      }
      (async () => {
        let previewDesc = activeDescriptor;
        let dstAtaMissing = false;
        let escrowAtaMissing = false;
        const rpc = !isDirect || needLiveMintDesc ? new SolanaRpcClient(rpcUrlForCluster(cluster)) : null;

        if (needLiveMintDesc && rpc) {
          previewDesc = await rpc.getMintDescriptor(mint, cluster);
          if (cancelled || exitQuoteSeqRef.current !== exitReqSeq || txBusyRef.current) return;
          if (previewDesc.unsupportedReason) {
            throw new Error(previewDesc.unsupportedReason);
          }
        }

        if (!isDirect && mint !== WSOL_MINT && rpc) {
          const escAddr = escrowPda(AUDREN.programId, 0).address;
          const escAta = associatedTokenAddress(escAddr, mint, previewDesc.tokenProgram).address;
          let destAta: string | null = null;
          if (dstOwner) {
            try {
              destAta = associatedTokenAddress(dstOwner, mint, previewDesc.tokenProgram).address;
            } catch {
              destAta = null;
            }
          }
          const keysToCheck = destAta ? [destAta, escAta] : [escAta];
          try {
            const accs = await rpc.getMultipleAccountsRich(keysToCheck, "confirmed");
            if (destAta) {
              dstAtaMissing = accs[0] === null;
              escrowAtaMissing = accs[1] === null;
            } else {
              dstAtaMissing = false;
              escrowAtaMissing = accs[0] === null;
            }
          } catch {
            // Fallback to known wallet cache for recipient and conservative false for escrow if transient RPC lookup fails
            dstAtaMissing = Boolean(
              destAta && !(walletAssets && dstOwner === walletAssets.owner && walletAssets.existingTokenAccounts.has(destAta)),
            );
            escrowAtaMissing = false;
          }
        }
        if (cancelled || exitQuoteSeqRef.current !== exitReqSeq || txBusyRef.current) return;
        const previewTransferFeeKey = formatTransferFeeKey({
          hasTransferFee: previewDesc.hasTransferFee,
          transferFeeBps: previewDesc.transferFeeBps,
          transferFeeMax: previewDesc.transferFeeMax,
          transferFeeEpochUnknown: previewDesc.transferFeeEpochUnknown,
        });
        const metadataChanged =
          previewDesc !== activeDescriptor &&
          (previewTransferFeeKey !== currentExitTransferFeeKey ||
            previewDesc.decimals !== activeDescriptor.decimals ||
            previewDesc.tokenProgram !== activeDescriptor.tokenProgram ||
            previewDesc.unsupportedReason !== activeDescriptor.unsupportedReason);
        if (metadataChanged) {
          setMintRegistry((prev) => ({ ...prev, [mint]: previewDesc }));
          if (
            previewDesc.decimals !== activeDescriptor.decimals ||
            previewDesc.tokenProgram !== activeDescriptor.tokenProgram
          ) {
            return;
          }
        }
        const gw = !isDirect ? new AudrenGatewayClient(activeGatewayUrl) : null;
        const plan = await resolveWithdrawalPlan({
          mint,
          targetAmt,
          notes: validLiveSync.notes,
          poolPauseState: validLiveSync.poolPauseState,
          isDirect,
          hasTransferFee: previewDesc.hasTransferFee,
          transferFeeBps: previewDesc.transferFeeBps,
          transferFeeMax: previewDesc.transferFeeMax,
          transferFeeEpochUnknown: previewDesc.transferFeeEpochUnknown,
          fetchQuote: gw
            ? async (op) => {
                const q = await gw.quote({
                  operation: op,
                  mint,
                  createRecipientAta: dstAtaMissing,
                  createEscrowAta: op === "swap" && escrowAtaMissing,
                });
                const parsedExitFee = BigInt(q.totalFeeAtomic);
                if (q.pricingMode === "subsidized" && parsedExitFee > 0n) {
                  throw new Error("Gateway returned an invalid subsidized quote with a non-zero fee.");
                }
                return {
                  operation: op,
                  feeAmt: parsedExitFee,
                  feeAta: q.feeAta,
                  quoteId: q.quoteId,
                  ataRentLam: BigInt(q.ataCreationRentLamports ?? "0"),
                  expiresAtMs: q.expiresAtMs,
                  quotedAtMs: Date.now(),
                  pricingMode: parsedExitFee === 0n ? "subsidized" : "cost-recovery",
                  pricingSource: q.pricingSource,
                };
              }
            : undefined,
        });
        if (cancelled || exitQuoteSeqRef.current !== exitReqSeq || txBusyRef.current) return;
        setResolvedExitPreview((prev) => {
          if (
            prev &&
            (prev.plan.recipientNet !== plan.recipientNet ||
              prev.plan.transferFeeKey !== plan.transferFeeKey ||
              prev.plan.feeAmt !== plan.feeAmt)
          ) {
            queueMicrotask(() => {
              setLiveError((e) =>
                e && /Live withdrawal quote|Live Token-2022 transfer fee|Live shielded notes changed/i.test(e) ? null : e,
              );
              setLiveStatus((s) => (s && /Withdrawal preview updated/i.test(s) ? null : s));
            });
          }
          return {
            plan,
            mint,
            targetAmt,
            dstOwner,
            gatewayUrl: gwKey,
            dstAtaMissing,
            escrowAtaMissing,
            notesKey: currentExitNotesKey,
            poolPauseState: validLiveSync.poolPauseState,
            transferFeeKey: previewTransferFeeKey,
            decimals: previewDesc.decimals,
            tokenProgram: previewDesc.tokenProgram,
          };
        });
        setQuoteError(null);
      })()
        .catch((err) => {
          if (cancelled || exitQuoteSeqRef.current !== exitReqSeq || txBusyRef.current) return;
          setResolvedExitPreview(null);
          setLiveError((prev) =>
            prev && /Live withdrawal quote|Live Token-2022 transfer fee|Live shielded notes changed/i.test(prev) ? null : prev,
          );
          setLiveStatus((prev) => (prev && /Withdrawal preview updated/i.test(prev) ? null : prev));
          if (err instanceof GatewayClientError) {
            setQuoteError({ code: err.code, message: err.message });
          } else {
            setQuoteError({ code: "QUOTE_FAILED", message: err instanceof Error ? err.message : String(err) });
          }
        })
        .finally(() => {
          if (!cancelled && exitQuoteSeqRef.current === exitReqSeq) setQuotingFee(false);
        });
    });

    return () => {
      cancelled = true;
    };
  }, [
    mode,
    walletTab,
    submissionMode,
    cluster,
    validLiveSync,
    activeNotes,
    activeMint,
    activeDescriptor,
    isActiveMintImmutable,
    activeShieldedBalance,
    currentExitTargetAmt,
    currentExitDstOwner,
    currentExitNotesKey,
    currentExitTransferFeeKey,
    walletAssets,
    currentSendKemCount,
    transferRecipientInput,
    savedSendChannel,
    activeGatewayUrl,
    rpcUrlForCluster,
    quoteRefreshTick,
  ]);

  function recordReceipt(
    item: {
      label: string;
      sig: string;
      cluster: ClusterId;
      status: "confirmed" | "submitted";
      kind?: PendingOpKind;
      mint?: string;
      amountAtomic?: string;
      timestampMs?: number;
    },
    expectedEpoch = journalEpochRef.current,
  ) {
    const full = {
      ...item,
      kind: item.kind ?? "transact",
      mint: item.mint ?? activeMint,
      amountAtomic: item.amountAtomic ?? "0",
      timestampMs: item.timestampMs ?? Date.now(),
    };
    const storage = activeStorage();
    const res = appendReceiptForEpoch({
      storage,
      epoch: expectedEpoch,
      memoryReceipts: txReceiptsRef.current,
      receipt: full,
      limit: 25,
    });
    if (res.epochChanged) {
      syncTabStateToEpoch(res.epoch);
      return;
    }
    txReceiptsRef.current = res.receipts;
    setTxReceipts(res.receipts);
  }

  function adoptLatestJournalEpoch(): string {
    const storage = activeStorage();
    if (!storage) return journalEpochRef.current;
    const stored = readPendingOpsFromStorage<PendingOperationRecord>(storage);
    if (stored.epoch !== journalEpochRef.current) {
      syncTabStateToEpoch(stored.epoch, stored.ops.slice(0, 20));
    } else {
      const liveSeed = readSeedForEpoch(storage, stored.epoch);
      if (liveSeed && liveSeed.seedHex.toLowerCase() !== seedHexRef.current.toLowerCase()) {
        syncTabStateToEpoch(stored.epoch, stored.ops.slice(0, 20));
      }
    }
    return journalEpochRef.current;
  }

  function hasActiveWalletSwitched(boundSeedHex: string): boolean {
    adoptLatestJournalEpoch();
    return seedHexRef.current.toLowerCase() !== boundSeedHex.toLowerCase();
  }

  function upsertPendingOp(op: PendingOperationRecord, expectedEpoch = journalEpochRef.current) {
    // Persist synchronously returning `{ ops, epoch }` atomically so we NEVER pair a newer epoch
    // with stale operations from an earlier epoch!
    const storage = activeStorage();
    const res = upsertPendingOpsJournalState({
      storage,
      memoryOps: pendingOpsRef.current,
      op,
      expectedEpoch,
    });
    if (storage && res.epoch !== journalEpochRef.current) {
      syncTabStateToEpoch(res.epoch, res.ops);
      return;
    }
    pendingOpsRef.current = res.ops;
    setPendingOps(res.ops);
  }

  async function handleExportEncryptedBackup() {
    setBackupStatus(null);
    setLiveError(null);
    try {
      const pass = backupPassphrase.trim();
      if (pass.length < 8) {
        setBackupStatus("Enter a passphrase of at least 8 characters to encrypt your backup.");
        return;
      }
      const exportedSeedHex = seedHexRef.current.toLowerCase();
      const exportEpoch = journalEpochRef.current;
      const exportPendingOps = [...pendingOpsRef.current];
      const exportReceipts = [...txReceiptsRef.current];
      const nextCardIndices: Record<string, number> = { ...cardNextIndexMapRef.current };
      const exportWallet = AudrenWallet.fromSeed(parseSeedHex(exportedSeedHex));
      const exportCard = exportWallet.deriveSpendingCard(0n);
      const exportCardPda = cardPda(AUDREN.programId, exportCard.lmsRoot, exportCard.lmsI, exportCard.recHash).address;
      const exportLocalStorage = getSafeLocalStorage();
      const exportCardFloor = exportLocalStorage ? readCardFloor(exportLocalStorage, exportCardPda) : 0;
      if (exportCardFloor > 0) {
        nextCardIndices[exportCardPda] = Math.max(nextCardIndices[exportCardPda] ?? 0, exportCardFloor);
      }
      const curPermSess = permSessionRef.current;
      let exportDiskPerms: NonNullable<typeof savedPermStateRef.current> | null = null;
      if (exportLocalStorage) {
        // Check `exportLocalStorage` (even when this tab is in session-only mode!) guarded strictly by
        // `liveSeedMatch` so a session-only tab on the SAME seed still includes same-seed sibling disk
        // grants & nonces, while a session-only tab on a DIFFERENT wallet stays 100% isolated!
        const liveDiskEpoch = readPendingOpsFromStorage(exportLocalStorage).epoch;
        const liveSeedMatch =
          readSeedForEpoch(exportLocalStorage, liveDiskEpoch)?.seedHex?.toLowerCase() === exportedSeedHex;
        const primaryPerms = liveSeedMatch
          ? readPermsForEpoch<NonNullable<typeof savedPermStateRef.current>>(exportLocalStorage, liveDiskEpoch)
          : null;
        const tabEpochSeedMatch =
          !sessionOnlyStorageRef.current &&
          liveDiskEpoch !== exportEpoch &&
          readSeedForEpoch(exportLocalStorage, exportEpoch)?.seedHex?.toLowerCase() === exportedSeedHex;
        const tabEpochPerms = tabEpochSeedMatch
          ? readPermsForEpoch<NonNullable<typeof savedPermStateRef.current>>(exportLocalStorage, exportEpoch)
          : null;
        exportDiskPerms = mergePermissionStates(tabEpochPerms, primaryPerms);
      }
      const mergedExportPerms = mergePermissionStates(
        exportDiskPerms,
        mergePermissionStates(
          savedPermStateRef.current,
          curPermSess?.isLiveVault
            ? { controller: curPermSess.controller.exportState(), verifier: curPermSess.verifier.exportState() }
            : null,
        ),
      );
      const permExport =
        (exportLocalStorage ? applyPermissionRevocations(exportLocalStorage, mergedExportPerms) : mergedExportPerms) ??
        undefined;
      const exportContactsBase = contactBookRef.current.toJSON();
      let exportedContacts = exportContactsBase;
      if (exportLocalStorage) {
        // Snapshot floors BEFORE querying Web Locks so a floor written while `locks.query()` awaits
        // can NEVER be evaluated against a stale `heldLocks` snapshot!
        const floorsBefore = exportContactsBase.map((c) =>
          readContactChannelFloor(exportLocalStorage, c.spendPkHex, c.channelSsHex),
        );
        const hasAnyProvisional = floorsBefore.some((fl) => Boolean(fl?.provisional));
        let locksQueryOk = false;
        let heldLocks = new Set<string>();
        if (hasAnyProvisional && typeof navigator !== "undefined" && typeof navigator.locks?.query === "function") {
          try {
            const q = await navigator.locks.query();
            heldLocks = new Set((q.held ?? []).map((l) => l.name ?? ""));
            locksQueryOk = true;
          } catch {
            locksQueryOk = false;
          }
        }
        // Abort cleanly if the user or a peer tab switched wallets while `navigator.locks.query()` awaited!
        if (seedHexRef.current.toLowerCase() !== exportedSeedHex) {
          setBackupStatus("Active wallet changed during backup export — click Export Backup again for the active wallet.");
          return;
        }
        exportedContacts = exportContactsBase.map((c, idx) => {
          const flBefore = floorsBefore[idx];
          if (!flBefore) return c;
          let effFloor = flBefore;
          if (flBefore.provisional) {
            // Re-read after `locks.query()` so if a definite Gateway refusal already reverted the floor
            // OR a replacement relay started with a DIFFERENT `opId` during the await, we NEVER evaluate
            // a newer provisional operation against an older `locks.query()` snapshot!
            const flAfter = readContactChannelFloor(exportLocalStorage, c.spendPkHex, c.channelSsHex);
            if (!flAfter) return c;
            if (!flAfter.provisional) {
              effFloor = flAfter;
            } else {
              if (flAfter.opId !== flBefore.opId || flAfter.minNextCounter !== flBefore.minNextCounter) {
                return c;
              }
              const lockName = `audren_contact_lock_v1:${c.spendPkHex.toLowerCase()}`;
              // When Web Locks query succeeded, trust the OS lock manager (`heldLocks.has`).
              // When Web Locks is missing or `locks.query()` rejected, fall back to the active 2-key claim!
              const isLiveInFlight = locksQueryOk
                ? heldLocks.has(lockName)
                : hasActiveContactCounterClaim({
                    storage: exportLocalStorage,
                    epoch: exportEpoch,
                    spendPkHex: c.spendPkHex,
                    channelSsHex: c.channelSsHex,
                    counter: Math.max(0, flAfter.minNextCounter - 1),
                  });
              if (isLiveInFlight) return c;
              effFloor = flAfter;
            }
          }
          if (effFloor.minNextCounter > c.nextCounter) {
            return {
              ...c,
              nextCounter: effFloor.minNextCounter,
              ...(effFloor.unconfirmedGap > 0 ? { unconfirmedGap: effFloor.unconfirmedGap } : { unconfirmedGap: undefined }),
            };
          }
          return c;
        });
      }
      const env = await encryptVaultBackup(
        {
          seedHex: exportedSeedHex,
          contacts: exportedContacts,
          cardNextIndex: nextCardIndices,
          pendingOps: exportPendingOps,
          history: exportReceipts.map((r) => ({
            id: r.sig,
            cluster: r.cluster,
            kind: r.kind ?? "transact",
            label: r.label,
            mint: r.mint ?? WSOL_MINT,
            amountAtomic: r.amountAtomic ?? "0",
            finalSignature: r.sig,
            status: r.status,
            timestampMs: r.timestampMs ?? Date.now(),
          })),
          permissionsState: permExport,
        },
        pass,
      );
      if (seedHexRef.current.toLowerCase() !== exportedSeedHex) {
        setBackupStatus("Active wallet changed during backup encryption — click Export Backup again for the active wallet.");
        return;
      }
      const blob = new Blob([JSON.stringify(env, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audren-vault-backup-${cluster}.json`;
      a.click();
      URL.revokeObjectURL(url);
      // Only mark `backedUp` if this tab is STILL on the exact seed that was encrypted!
      if (seedHexRef.current.toLowerCase() === exportedSeedHex) {
        setSeedBackedUp(true);
        writeSeedForEpoch({
          storage: activeStorage(),
          epoch: journalEpochRef.current,
          seedHex: exportedSeedHex,
          backedUp: true,
        });
      }
      setBackupStatus("Encrypted backup downloaded (AES-256-GCM · PBKDF2-SHA256).");
    } catch (err) {
      setBackupStatus(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleImportEncryptedBackup(file: File | null) {
    if (!file) return;
    if (txBusyRef.current) {
      setBackupStatus("Wait for the active transaction to finish before importing a backup.");
      return;
    }
    setBackupStatus(null);
    setLiveError(null);
    try {
      const pass = backupPassphrase.trim();
      if (pass.length < 8) {
        setBackupStatus("Enter the backup passphrase first (min 8 characters).");
        return;
      }
      const text = await file.text();
      const restored = await decryptVaultBackup(text, pass);
      await withWalletPublishLock({
        fn: async () => {
          // Re-check synchronously INSIDE the wallet publish lock after async file read & PBKDF2 decryption
          // so an active Send/Exit started during decryption or concurrent hydration NEVER races with backup commit!
          if (txBusyRef.current) {
            setBackupStatus("Wait for the active transaction to finish before importing a backup.");
            return;
          }
          const storage = getSafeLocalStorage();
          const normRestoredSeed = restored.seedHex.toLowerCase();
          // Read the LIVE disk epoch & seed (never the potentially stale `journalEpochRef.current`!)
          // so a stale tab importing an older same-seed backup NEVER rolls back counters written by another tab!
          const liveStored = storage ? readPendingOpsFromStorage<PendingOperationRecord>(storage) : null;
          const liveDiskSeed = storage && liveStored ? readSeedForEpoch(storage, liveStored.epoch)?.seedHex : null;
          const sameAsDiskSeed = Boolean(liveDiskSeed && normRestoredSeed === liveDiskSeed.toLowerCase());
          const sameAsTabSeed = normRestoredSeed === seedHexRef.current.toLowerCase();
          let mergedRestoredContacts = restored.contacts;
          if (sameAsDiskSeed && storage && liveStored) {
            mergedRestoredContacts = mergeContactChannels(
              readContactsForEpoch(storage, liveStored.epoch, { includeProvisionalFloors: false }),
              mergedRestoredContacts,
            );
          }
          if (sameAsTabSeed) {
            mergedRestoredContacts = mergeContactChannels(
              contactBookRef.current.toJSON(),
              mergedRestoredContacts,
            );
          }
          if (storage) {
            mergedRestoredContacts = applyContactFloors(storage, mergedRestoredContacts, { includeProvisional: false });
          }
          const nextBook = ContactChannelBook.fromJSON(mergedRestoredContacts);
          const restoredReceipts = restored.history.map((h) => ({
            label: h.label,
            sig: h.finalSignature,
            cluster: (h.cluster === "devnet" ? "devnet" : "mainnet-beta") as ClusterId,
            status: (h.status === "submitted" ? "submitted" : "confirmed") as "confirmed" | "submitted",
            kind: h.kind,
            mint: h.mint,
            amountAtomic: h.amountAtomic,
            timestampMs: h.timestampMs,
          }));
          type PermStoreShape = {
            controller: ReturnType<WalletPermissionController["exportState"]>;
            verifier: ReturnType<PermissionProofVerifier["exportState"]>;
          };
          let permState: PermStoreShape | null =
            restored.permissionsState &&
            typeof restored.permissionsState === "object" &&
            "controller" in restored.permissionsState &&
            "verifier" in restored.permissionsState
              ? (restored.permissionsState as PermStoreShape)
              : null;
          // On same-seed restore, monotonically join with live disk/tab permissions so an older backup
          // can NEVER resurrect a grant that was already revoked!
          if (sameAsDiskSeed && storage && liveStored) {
            const diskPerms = readPermsForEpoch<PermStoreShape>(storage, liveStored.epoch);
            if (diskPerms && diskPerms.controller && diskPerms.verifier) {
              permState = mergePermissionStates(diskPerms, permState);
            }
          }
          if (sameAsTabSeed && savedPermStateRef.current) {
            permState = mergePermissionStates(savedPermStateRef.current, permState);
          }
          // Unconditionally apply permanent & deferred per-grant revocation tombstones (matched strictly by
          // unique 256-bit `grantIdHex` already in `permState` — zero cross-wallet leakage!) so restoring an
          // older backup after switching wallets NEVER un-revokes a grant!
          if (storage && permState) {
            permState = applyPermissionRevocations(storage, permState);
          }

          // Merge LMS card indices monotonically on same-seed import (using LIVE `cardNextIndexMapRef.current`
          // and per-epoch `readCardsForEpoch` so another wallet's cards NEVER contaminate this wallet!)
          const mergedCardIndices: Record<string, number> = { ...(restored.cardNextIndex ?? {}) };
          if (sameAsTabSeed || sameAsDiskSeed) {
            const sources: Record<string, number>[] = [];
            if (sameAsTabSeed) sources.push(cardNextIndexMapRef.current);
            if (sameAsDiskSeed && storage && liveStored) {
              sources.push(readCardsForEpoch(storage, liveStored.epoch));
            }
            for (const srcMap of sources) {
              for (const [k, v] of Object.entries(srcMap)) {
                if (typeof v === "number" && Number.isFinite(v)) {
                  mergedCardIndices[k] = Math.max(mergedCardIndices[k] ?? 0, Math.trunc(v));
                }
              }
            }
          }

          // Fold pending ops monotonically on same-seed import so an older backup exported during a relay
          // can NEVER resurrect a `cancelled_local` or `confirmed` op back to `uploading`!
          const mergedRestoredOps =
            sameAsDiskSeed || sameAsTabSeed
              ? foldPendingOps(
                  [
                    restored.pendingOps,
                    ...(sameAsDiskSeed && liveStored ? [liveStored.ops] : []),
                    ...(sameAsTabSeed ? [pendingOpsRef.current] : []),
                  ],
                  20,
                )
              : restored.pendingOps.slice(0, 20);

          // Atomically commit pendingOps + receipts + contacts + cards + seed + perms under ONE brand-new epoch flip,
          // so overlapping restores or quota failures NEVER leave a mixed seed + cards + perms + journal state on disk!
          let journalPersisted = true;
          let catchUpPersisted = true;
          let effectiveBook = nextBook;
          let effectiveCards = mergedCardIndices;
          let effectivePerms = permState;
          if (storage) {
            syncGenRef.current += 1;
            const replaced = replacePendingOpsJournal({
              storage,
              ops: mergedRestoredOps,
              receipts: restoredReceipts,
              contacts: nextBook.toJSON(),
              cards: mergedCardIndices,
              seed: { seedHex: normRestoredSeed, backedUp: true },
              perms: permState ?? null,
            });
            const liveMatchesRestored = replaced.persisted && isLiveDiskSeedMatching(storage, normRestoredSeed);
            journalPersisted = liveMatchesRestored;
            if (!liveMatchesRestored) {
              // Either browser storage was full (`!replaced.persisted`) OR another tab switched wallets on disk
              // during the restore (`replaced.persisted && !liveMatchesRestored`). Keep disk 100% untouched on
              // the active persisted wallet and keep ALL restored state strictly in session memory under a fresh
              // session-only epoch so subsequent writes/reconciles NEVER touch disk or drop pending ops!
              sessionOnlyStorageRef.current = true;
              if (!replaced.persisted) pendingCardPersistRef.current = true;
              journalEpochRef.current = `session_${Date.now()}`;
              seedHexRef.current = normRestoredSeed;
              setSyncing(false);
              setSeedHex(normRestoredSeed);
              setSeedBackedUp(true);
              setLiveSync(null);
              setLiveError(null);
              setLiveStatus(null);
              setFeePreview(null);
              setSyncTriggerTick((t) => t + 1);
              pendingOpsRef.current = mergedRestoredOps;
              setPendingOps(mergedRestoredOps);
              contactBookRef.current = nextBook;
              setContactBook(nextBook);
              txReceiptsRef.current = restoredReceipts;
              setTxReceipts(restoredReceipts);
              cardNextIndexMapRef.current = mergedCardIndices;
              setCardNextIndexMap(mergedCardIndices);
              setPermError(null);
              permSessionRef.current = null;
              setPermSession(null);
              savedPermStateRef.current = permState;
              setSavedPermState(permState);
              setBackupStatus(
                replaced.persisted
                  ? `Restored wallet, contacts, receipts, and pending operations into this session only because another tab switched wallets — the other tab's persisted wallet on disk was left untouched.`
                  : `Restored wallet, contacts, receipts, and pending operations into this session only because browser storage is full — the previous persisted wallet on disk was left untouched. Free browser storage space and re-import to save to disk.`,
              );
              return;
            }
            if (replaced.catchUpPersisted === false) {
              catchUpPersisted = false;
              pendingCatchUpContactRef.current = true;
            } else {
              pendingCatchUpContactRef.current = false;
            }
            pendingCardPersistRef.current = false;
            sessionOnlyStorageRef.current = false;
            journalEpochRef.current = replaced.epoch;
            pendingOpsRef.current = replaced.ops;
            setPendingOps(replaced.ops);
            if (replaced.contacts) {
              effectiveBook = ContactChannelBook.fromJSON(replaced.contacts);
            }
            if (replaced.cards) {
              effectiveCards = replaced.cards;
            }
            if (replaced.perms !== undefined) {
              effectivePerms = (replaced.perms as PermStoreShape | null) ?? effectivePerms;
            }
          } else {
            // Storage unavailable (`SecurityError` or SSR): enter session-only mode under a brand-new session
            // epoch so if storage access returns later, this imported wallet NEVER writes into a prior wallet's epoch!
            if (typeof window !== "undefined") {
              sessionOnlyStorageRef.current = true;
              pendingCardPersistRef.current = true;
              journalEpochRef.current = `session_${Date.now()}`;
              journalPersisted = false;
            }
            pendingOpsRef.current = mergedRestoredOps;
            setPendingOps(mergedRestoredOps);
          }

          await applySeed(normRestoredSeed, true, true);
          contactBookRef.current = effectiveBook;
          setContactBook(effectiveBook);
          txReceiptsRef.current = restoredReceipts;
          setTxReceipts(restoredReceipts);
          cardNextIndexMapRef.current = effectiveCards;
          setCardNextIndexMap(effectiveCards);
          setPermError(null);
          permSessionRef.current = null;
          setPermSession(null);
          savedPermStateRef.current = effectivePerms;
          setSavedPermState(effectivePerms);
          const unsavedParts: string[] = [];
          if (!catchUpPersisted) unsavedParts.push("a concurrent contact, card, or permission update");
          setBackupStatus(
            !storage && typeof window !== "undefined"
              ? `Restored wallet into this session only because browser storage is unavailable — the previous persisted wallet on disk was left untouched. Enable site storage and re-import to persist.`
              : journalPersisted && unsavedParts.length === 0
                ? `Restored seed + ${effectiveBook.toJSON().length} contact(s) + ${restoredReceipts.length} receipt(s) + ${Object.keys(mergedCardIndices).length} card counter(s)${effectivePerms ? " + permission grants" : ""}. Syncing balances…`
                : `Restored seed, contacts, cards, receipts, and pending operations, but browser storage was full so ${unsavedParts.join(" and ")} could only be kept in this session. Free browser storage space and re-import to persist everything.`,
          );
        },
      });
    } catch (err) {
      setBackupStatus(err instanceof Error ? err.message : String(err));
    }
  }

  function switchCluster(next: ClusterId) {
    if (next === cluster || txBusy) return;
    syncGenRef.current += 1;
    setSyncing(false);
    setCluster(next);
    setActiveMint(WSOL_MINT);
    setDepositSourceKey("native-sol");
    setSendAmountInput("");
    setExitAmountInput("");
    setTransferRecipientInput("");
    setLiveSync(null);
    setWalletAssetsEntry(null);
    setLiveError(null);
    setLiveStatus(null);
    setFeePreview(null);
    setQuoteError(null);
    setPublicSolBal(null);
    const nextReg: Record<string, TokenDescriptor> = {};
    for (const t of getWellKnownTokens(next)) nextReg[t.mint] = t;
    setMintRegistry(nextReg);
  }

  function isLiveDiskSeedMatching(storage: Storage, expectedSeedHex: string): boolean {
    return isActiveEpochSeedMatching(storage, expectedSeedHex);
  }

  async function applySeed(
    nextHex: string,
    backedUp: boolean,
    skipDiskWrite = false,
  ): Promise<"persisted" | "busy" | "session_only" | "partial_metadata"> {
    const runApplySeed = (): "persisted" | "busy" | "session_only" | "partial_metadata" => {
      if (!skipDiskWrite && txBusyRef.current) {
        setLiveError("Wait for the active transaction to finish before changing your recovery seed.");
        return "busy";
      }
      const normNext = nextHex.toLowerCase();
      const switchingSeed = normNext !== seedHexRef.current.toLowerCase();
      syncGenRef.current += 1;
      setSyncing(false);
      seedHexRef.current = normNext;
      setSeedHex(normNext);
      setSeedBackedUp(backedUp);
      setLiveSync(null);
      setLiveError(null);
      setLiveStatus(null);
      setFeePreview(null);
      if (switchingSeed) {
        setPermError(null);
        permSessionRef.current = null;
        setPermSession(null);
        savedPermStateRef.current = null;
        setSavedPermState(null);
      }
      if (!skipDiskWrite) setBackupStatus(null);
      setSyncTriggerTick((t) => t + 1);
      if (skipDiskWrite) return "persisted";
    const enterSessionOnly = (reason: "unavailable" | "quota" | "wallet_switched"): "session_only" => {
      lastSessionOnlyReasonRef.current = reason;
      sessionOnlyStorageRef.current = true;
      journalEpochRef.current = `session_${Date.now()}`;
      return "session_only";
    };
    const ls = getSafeLocalStorage();
    if (!ls) {
      // Storage unavailable (`SecurityError` or SSR): isolate Wallet B strictly in session-only memory
      // so Wallet A's ops, receipts, contacts, cards, and permissions NEVER leak into Wallet B!
      if (switchingSeed) {
        const emptyBook = new ContactChannelBook();
        pendingOpsRef.current = [];
        setPendingOps([]);
        txReceiptsRef.current = [];
        setTxReceipts([]);
        contactBookRef.current = emptyBook;
        setContactBook(emptyBook);
        cardNextIndexMapRef.current = {};
        setCardNextIndexMap({});
        pendingCardPersistRef.current = false;
        pendingCatchUpContactRef.current = false;
      }
      if (typeof window === "undefined") return "persisted";
      return enterSessionOnly("unavailable");
    }
    const liveStored = readPendingOpsFromStorage<PendingOperationRecord>(ls);
    const liveDiskSeed = readSeedForEpoch(ls, liveStored.epoch);
    const matchesLiveDiskSeed = Boolean(liveDiskSeed && liveDiskSeed.seedHex.toLowerCase() === normNext);
    if (matchesLiveDiskSeed) {
      const effBackedUp = backedUp || Boolean(liveDiskSeed?.backedUp);
      if (!switchingSeed && sessionOnlyStorageRef.current) {
        // Re-entering the SAME seed while in session-only mode (after a quota-failed restore):
        // MERGE in-memory contacts, cards, ops, and receipts monotonically with disk atomically under ONE epoch!
        const mergedContacts = applyContactFloors(
          ls,
          mergeContactChannels(
            readContactsForEpoch(ls, liveStored.epoch, { includeProvisionalFloors: false }),
            contactBookRef.current.toJSON(),
          ),
          { includeProvisional: false },
        );
        const mergedCards: Record<string, number> = { ...cardNextIndexMapRef.current };
        const diskCards = readCardsForEpoch(ls, liveStored.epoch);
        for (const [k, v] of Object.entries(diskCards)) {
          mergedCards[k] = Math.max(mergedCards[k] ?? 0, v);
        }
        const mergedOps = foldPendingOps([liveStored.ops, pendingOpsRef.current], 20);
        const diskReceipts = readReceiptsForEpoch<(typeof txReceiptsRef.current)[number]>(
          ls,
          liveStored.epoch,
          25,
        );
        const receiptBySig = new Map<string, (typeof txReceiptsRef.current)[number]>();
        for (const r of [...diskReceipts, ...txReceiptsRef.current]) {
          if (!r || !r.sig) continue;
          const prev = receiptBySig.get(r.sig);
          if (!prev) {
            receiptBySig.set(r.sig, r);
          } else {
            const prevConfirmed = prev.status === "confirmed";
            const nextConfirmed = r.status === "confirmed";
            if (
              (nextConfirmed && !prevConfirmed) ||
              (nextConfirmed === prevConfirmed && (r.timestampMs ?? 0) >= (prev.timestampMs ?? 0))
            ) {
              receiptBySig.set(r.sig, r);
            }
          }
        }
        const mergedReceipts = Array.from(receiptBySig.values())
          .sort((a, b) => (b.timestampMs ?? 0) - (a.timestampMs ?? 0) || b.sig.localeCompare(a.sig))
          .slice(0, 25);
        const sessionPermsForFlush = permSessionRef.current?.isLiveVault
          ? {
              controller: permSessionRef.current.controller.exportState(),
              verifier: permSessionRef.current.verifier.exportState(),
            }
          : null;
        const memPermsForFlush = mergePermissionStates(savedPermStateRef.current, sessionPermsForFlush);
        const diskPermsForFlush = readPermsForEpoch<{
          controller: ReturnType<WalletPermissionController["exportState"]>;
          verifier: ReturnType<PermissionProofVerifier["exportState"]>;
        }>(ls, liveStored.epoch);
        const currentPermsForFlush = mergePermissionStates(diskPermsForFlush, memPermsForFlush);
        const replaced = replacePendingOpsJournal({
          storage: ls,
          ops: mergedOps,
          receipts: mergedReceipts,
          contacts: mergedContacts,
          cards: mergedCards,
          seed: { seedHex: normNext, backedUp: effBackedUp },
          perms: currentPermsForFlush,
        });
        const nextBook = ContactChannelBook.fromJSON(replaced.contacts ?? mergedContacts);
        contactBookRef.current = nextBook;
        setContactBook(nextBook);
        pendingOpsRef.current = replaced.persisted ? replaced.ops : mergedOps;
        setPendingOps(pendingOpsRef.current);
        txReceiptsRef.current = mergedReceipts;
        setTxReceipts(mergedReceipts);
        cardNextIndexMapRef.current = replaced.cards ?? mergedCards;
        setCardNextIndexMap(replaced.cards ?? mergedCards);
        if (replaced.perms !== undefined) {
          const nextFlushPerms = replaced.perms as typeof savedPermStateRef.current;
          savedPermStateRef.current = nextFlushPerms;
          setSavedPermState(nextFlushPerms);
        }
        setSeedBackedUp(effBackedUp);
        if (replaced.persisted && isLiveDiskSeedMatching(ls, normNext)) {
          sessionOnlyStorageRef.current = false;
          journalEpochRef.current = replaced.epoch;
          pendingCardPersistRef.current = false;
          if (replaced.catchUpPersisted === false) {
            pendingCatchUpContactRef.current = true;
            return "partial_metadata";
          }
          pendingCatchUpContactRef.current = false;
          return "persisted";
        }
        return enterSessionOnly(replaced.persisted ? "wallet_switched" : "quota");
      }
      if (!switchingSeed && (pendingCardPersistRef.current || pendingCatchUpContactRef.current)) {
        // Seed & journal are ALREADY persisted on disk, but a prior Spending Card tap or concurrent
        // contact catch-up write hit quota: retry persisting them monotonically into the live epoch!
        sessionOnlyStorageRef.current = false;
        let allRetriedOk = true;
        if (pendingCatchUpContactRef.current) {
          const mergedForRetry = applyContactFloors(
            ls,
            mergeContactChannels(
              readContactsForEpoch(ls, liveStored.epoch, { includeProvisionalFloors: false }),
              contactBookRef.current.toJSON(),
            ),
            { includeProvisional: false },
          );
          const retriedContacts = saveContactsForEpoch({
            storage: ls,
            epoch: liveStored.epoch,
            memoryContacts: mergedForRetry,
            updates: mergedForRetry,
          });
          // Guard against another tab switching disk to a DIFFERENT wallet during `saveContactsForEpoch`!
          if (!isLiveDiskSeedMatching(ls, normNext)) {
            return enterSessionOnly("wallet_switched");
          }
          let permsRetryOk = true;
          const sessionPermsRetry = permSessionRef.current
            ? {
                controller: permSessionRef.current.controller.exportState(),
                verifier: permSessionRef.current.verifier.exportState(),
              }
            : null;
          const diskPermsRetry = readPermsForEpoch<{
            controller: ReturnType<WalletPermissionController["exportState"]>;
            verifier: ReturnType<PermissionProofVerifier["exportState"]>;
          }>(ls, liveStored.epoch);
          const memPermsRetry = mergePermissionStates(
            diskPermsRetry,
            mergePermissionStates(savedPermStateRef.current, sessionPermsRetry),
          );
          if (memPermsRetry) {
            savedPermStateRef.current = memPermsRetry;
            setSavedPermState(memPermsRetry);
            // Pin `epoch: liveStored.epoch` (never `retriedContacts.epoch`) with `expectedSeedHex: normNext`
            // so a concurrent wallet switch can NEVER mix Wallet A's permissions into Wallet B!
            permsRetryOk = writePermsForEpoch({
              storage: ls,
              epoch: liveStored.epoch,
              perms: memPermsRetry,
              expectedSeedHex: normNext,
            });
          }
          const verifiedPostPermEpoch = readVerifiedActiveEpochForSeed(ls, normNext);
          if (verifiedPostPermEpoch === null) {
            return enterSessionOnly("wallet_switched");
          }
          if (retriedContacts.persisted && permsRetryOk) {
            pendingCatchUpContactRef.current = false;
          } else {
            allRetriedOk = false;
          }
          syncTabStateToEpoch(
            verifiedPostPermEpoch,
            undefined,
            retriedContacts.epoch === verifiedPostPermEpoch ? retriedContacts.contacts : undefined,
            false,
          );
        } else {
          syncTabStateToEpoch(liveStored.epoch, liveStored.ops.slice(0, 20), undefined, false);
        }
        if (pendingCardPersistRef.current) {
          const retriedCards = saveCardsForEpoch({
            storage: ls,
            epoch: journalEpochRef.current,
            cards: cardNextIndexMapRef.current,
          });
          if (
            (retriedCards.epochChanged &&
              readSeedForEpoch(ls, retriedCards.epoch)?.seedHex?.toLowerCase() !== normNext) ||
            !isLiveDiskSeedMatching(ls, normNext)
          ) {
            return enterSessionOnly("wallet_switched");
          }
          const mergedCardsAfterRetry: Record<string, number> = { ...cardNextIndexMapRef.current };
          for (const [k, v] of Object.entries(retriedCards.cards)) {
            mergedCardsAfterRetry[k] = Math.max(mergedCardsAfterRetry[k] ?? 0, v);
          }
          cardNextIndexMapRef.current = mergedCardsAfterRetry;
          setCardNextIndexMap(mergedCardsAfterRetry);
          if (retriedCards.persisted) {
            pendingCardPersistRef.current = false;
          } else {
            allRetriedOk = false;
          }
        }
        if (effBackedUp) {
          setSeedBackedUp(true);
          writeSeedForEpoch({
            storage: ls,
            epoch: journalEpochRef.current,
            seedHex: normNext,
            backedUp: true,
          });
        }
        if (!isLiveDiskSeedMatching(ls, normNext)) {
          return enterSessionOnly("wallet_switched");
        }
        return allRetriedOk ? "persisted" : "partial_metadata";
      }
      // Stale tab manually entering the SAME seed that is already live on disk: adopt the live wallet's
      // existing epoch cleanly, passing `switchingSeed` as `forceReplace` so returning from a different
      // session-only wallet NEVER leaks the old wallet's in-memory contacts or cards into this wallet!
      sessionOnlyStorageRef.current = false;
      pendingCardPersistRef.current = false;
      pendingCatchUpContactRef.current = false;
      syncTabStateToEpoch(liveStored.epoch, liveStored.ops.slice(0, 20), undefined, switchingSeed);
      if (effBackedUp) {
        setSeedBackedUp(true);
        writeSeedForEpoch({
          storage: ls,
          epoch: liveStored.epoch,
          seedHex: normNext,
          backedUp: true,
        });
      }
      if (!isLiveDiskSeedMatching(ls, normNext)) {
        return enterSessionOnly("wallet_switched");
      }
      return "persisted";
    }
    const switchingDiskSeed = Boolean(liveDiskSeed && liveDiskSeed.seedHex.toLowerCase() !== normNext);
    if (
      switchingSeed ||
      switchingDiskSeed ||
      sessionOnlyStorageRef.current ||
      pendingCardPersistRef.current ||
      pendingCatchUpContactRef.current
    ) {
      const nextCardsPayload: Record<string, number> = switchingSeed ? {} : { ...cardNextIndexMapRef.current };
      if (switchingSeed) {
        const nextWallet = AudrenWallet.fromSeed(parseSeedHex(normNext));
        const nextCard = nextWallet.deriveSpendingCard(0n);
        const nextCardPda = cardPda(AUDREN.programId, nextCard.lmsRoot, nextCard.lmsI, nextCard.recHash).address;
        const nextCardFloor = readCardFloor(ls, nextCardPda);
        if (nextCardFloor > 0) nextCardsPayload[nextCardPda] = nextCardFloor;
      }
      const sessionPermsForSwitch = permSessionRef.current
        ? {
            controller: permSessionRef.current.controller.exportState(),
            verifier: permSessionRef.current.verifier.exportState(),
          }
        : null;
      const currentPermsForSwitch = switchingSeed
        ? null
        : mergePermissionStates(savedPermStateRef.current, sessionPermsForSwitch);
      const replaced = replacePendingOpsJournal({
        storage: ls,
        ops: switchingSeed ? [] : pendingOpsRef.current,
        receipts: switchingSeed ? [] : txReceiptsRef.current,
        contacts: switchingSeed ? [] : contactBookRef.current.toJSON(),
        cards: nextCardsPayload,
        seed: { seedHex: normNext, backedUp },
        perms: currentPermsForSwitch,
      });
      if (switchingSeed) {
        const emptyBook = new ContactChannelBook();
        pendingOpsRef.current = [];
        setPendingOps([]);
        txReceiptsRef.current = [];
        setTxReceipts([]);
        contactBookRef.current = emptyBook;
        setContactBook(emptyBook);
        cardNextIndexMapRef.current = nextCardsPayload;
        setCardNextIndexMap(nextCardsPayload);
        pendingCardPersistRef.current = false;
        pendingCatchUpContactRef.current = false;
      }
      if (replaced.persisted && isLiveDiskSeedMatching(ls, normNext)) {
        sessionOnlyStorageRef.current = false;
        journalEpochRef.current = replaced.epoch;
        if (replaced.cards) {
          cardNextIndexMapRef.current = replaced.cards;
          setCardNextIndexMap(replaced.cards);
        }
        if (!switchingSeed && replaced.perms !== undefined) {
          const nextSwitchPerms = replaced.perms as typeof savedPermStateRef.current;
          savedPermStateRef.current = nextSwitchPerms;
          setSavedPermState(nextSwitchPerms);
        }
        pendingCardPersistRef.current = false;
        if (replaced.catchUpPersisted === false) {
          pendingCatchUpContactRef.current = true;
          return "partial_metadata";
        }
        pendingCatchUpContactRef.current = false;
        return "persisted";
      }
      if (!replaced.persisted) pendingCardPersistRef.current = true;
      return enterSessionOnly(replaced.persisted ? "wallet_switched" : "quota");
    }
    const wroteSeed = writeSeedForEpoch({
      storage: activeStorage(),
      epoch: journalEpochRef.current,
      seedHex: normNext,
      backedUp,
    });
    if (wroteSeed && isLiveDiskSeedMatching(ls, normNext)) {
      return "persisted";
    }
    const postWriteEpoch = ls.getItem("audren_demo_pending_op_v2_epoch") ?? "";
    const postWriteDiskSeed = readSeedForEpoch(ls, postWriteEpoch)?.seedHex?.toLowerCase();
    const switchedDuringWrite = Boolean(
      (postWriteDiskSeed && postWriteDiskSeed !== normNext) ||
        (ls.getItem("audren_demo_pending_op_v2_epoch") ?? "") !== postWriteEpoch,
    );
    return enterSessionOnly(switchedDuringWrite ? "wallet_switched" : "quota");
    };
    if (skipDiskWrite) {
      return runApplySeed();
    }
    if (txBusyRef.current) {
      setLiveError("Wait for the active transaction to finish before changing your recovery seed.");
      return "busy";
    }
    return withWalletPublishLock({ fn: runApplySeed });
  }

  async function copyRecoverySeed() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(seedHex);
      setSeedCopied(true);
      setTimeout(() => setSeedCopied(false), 1800);
    } catch {
      setLiveError("Could not copy recovery seed. Allow clipboard access or select it manually.");
    }
  }

  async function copyAddress(kind: "compact" | "full") {
    if (!walletInfo || typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(kind === "compact" ? walletInfo.compactAddress : walletInfo.fullAddress);
      setAddrCopied(kind);
      setTimeout(() => setAddrCopied(null), 1600);
    } catch {
      setLiveError("Clipboard access denied.");
    }
  }

  async function connectInjectedWallet() {
    setLiveError(null);
    const inj = getInjectedWallet();
    if (!inj) {
      setLiveError(
        "No Solana wallet extension found (Phantom, Solflare, or Backpack). You can create a temporary browser keypair for Devnet or explore the Sandbox with zero wallet.",
      );
      return;
    }
    try {
      const res = await inj.provider.connect();
      const pk = res.publicKey.toBase58();
      setLocalSigner(null);
      setConnectedPubkey(pk);
      setWalletSource(inj.name);
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      setPublicSolBal(await rpc.getBalance(pk, "confirmed").catch(() => null));
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
    }
  }

  async function createBrowserSigner() {
    setLiveError(null);
    const { signer, secretKey64 } = generateEd25519Signer();
    const skHex = bytesToHex(secretKey64.slice(0, 32));
    try {
      getSafeLocalStorage()?.setItem("audren_demo_payer_sk_hex", skHex);
    } catch {
      // ignore storage quota
    }
    setLocalSigner(signer);
    setConnectedPubkey(signer.publicKey);
    setWalletSource("Browser Keypair");
    const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
    setPublicSolBal(await rpc.getBalance(signer.publicKey, "confirmed").catch(() => null));
  }

  function disconnectWallet() {
    setLocalSigner(null);
    setConnectedPubkey(null);
    setWalletSource(null);
    setPublicSolBal(null);
    setWalletAssetsEntry(null);
    setDepositSourceKey("native-sol");
    try {
      getSafeLocalStorage()?.removeItem("audren_demo_payer_sk_hex");
    } catch {
      // ignore storage error
    }
  }

  /**
   * Executes a Solana Legacy transaction via either the local browser keypair OR the connected
   * extension wallet (Phantom / Solflare / Backpack).
   * - Calls `onBeforeBroadcast` AFTER wallet signing succeeds and BEFORE network broadcast (or immediately before `signAndSendTransaction`).
   * - Calls `onSignature` immediately once a signature exists (BEFORE `confirmTransaction`), and ONLY marks
   *   `__audrenWalletPromptRejected = true` inside the immediate wallet-prompt catch — NEVER on `confirmTransaction`!
   */
  async function signAndSendLegacyWithConnectedWallet(
    rpc: SolanaRpcClient,
    instructions: Parameters<typeof compileLegacyMessage>[0]["instructions"],
    callbacks?: {
      isAborted?: () => boolean;
      onBeforeBroadcast?: (usedSignAndSendOnly: boolean, lastValidBlockHeight?: number) => Promise<void> | void;
      onSignature?: (sig: string, lastValidBlockHeight?: number) => Promise<void> | void;
    },
  ): Promise<string> {
    const checkAbortedBeforeSign = () => {
      if (callbacks?.isAborted?.()) {
        const abortErr = new Error(
          "Inputs changed before wallet approval — nothing was submitted. Review your details and try again.",
        );
        (abortErr as Error & { __audrenWalletPromptRejected?: boolean; __audrenIntentAborted?: boolean }).__audrenWalletPromptRejected = true;
        (abortErr as Error & { __audrenWalletPromptRejected?: boolean; __audrenIntentAborted?: boolean }).__audrenIntentAborted = true;
        throw abortErr;
      }
    };
    let broadcastAttempted = false;
    try {
      if (localSigner) {
        checkAbortedBeforeSign();
        await callbacks?.onBeforeBroadcast?.(false);
        checkAbortedBeforeSign();
        const guardedDepositLocalSigner: Ed25519Signer = {
          publicKey: localSigner.publicKey,
          publicKeyBytes: localSigner.publicKeyBytes,
          sign: (msg: Uint8Array) => {
            // Re-check right before signing (AFTER rpc.sendAndConfirmLegacy fetches getLatestBlockhash!)
            // so a wallet switch during blockhash retrieval aborts BEFORE signing or sendRawTransaction!
            checkAbortedBeforeSign();
            broadcastAttempted = true;
            return localSigner.sign(msg);
          },
        };
        const sent = await rpc.sendAndConfirmLegacy({ feePayer: guardedDepositLocalSigner, instructions });
        await callbacks?.onSignature?.(sent.signature);
        return sent.signature;
      }
      if (!connectedPubkey) {
        throw new Error("Connect a Solana wallet first.");
      }
      const inj = getInjectedWallet();
      if (!inj?.provider.signTransaction && !inj?.provider.signAndSendTransaction) {
        throw new Error("Connected wallet does not expose signTransaction.");
      }
      const bh = await rpc.getLatestBlockhash("confirmed");
      const blockhash = bh.blockhash;
      const lastValidBlockHeight = bh.lastValidBlockHeight;
      checkAbortedBeforeSign();
      const compiled = compileLegacyMessage({ feePayer: connectedPubkey, recentBlockhash: blockhash, instructions });
      const unsignedWire = serializeLegacyTransaction(compiled, [new Uint8Array(64)]);
      const txShim = { serialize: () => unsignedWire, serializeMessage: () => compiled.messageBytes };
      let sig: string;
      if (inj.provider.signTransaction) {
        let signed: { serialize(): Uint8Array };
        try {
          signed = await inj.provider.signTransaction(txShim);
        } catch (signErr) {
          const tagged = signErr instanceof Error ? signErr : new Error(String(signErr));
          (tagged as Error & { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected = true;
          throw tagged;
        }
        const rawWire = signed.serialize();
        // Persist broadcast intent AFTER user signs & serializes and STRICTLY BEFORE sendRawTransaction!
        checkAbortedBeforeSign();
        await callbacks?.onBeforeBroadcast?.(false, lastValidBlockHeight);
        checkAbortedBeforeSign();
        broadcastAttempted = true;
        sig = await rpc.sendRawTransaction(rawWire);
        await callbacks?.onSignature?.(sig, lastValidBlockHeight);
      } else {
        // Wallet combines signing + broadcast; persist BEFORE calling so a dropped reply never loses the key!
        await callbacks?.onBeforeBroadcast?.(true, lastValidBlockHeight);
        checkAbortedBeforeSign();
        broadcastAttempted = true;
        try {
          const sent = await inj.provider.signAndSendTransaction!(txShim, { preflightCommitment: "confirmed" });
          sig = sent.signature;
        } catch (signAndSendErr) {
          if (isWalletPromptUserRejection(signAndSendErr)) {
            const tagged = signAndSendErr instanceof Error ? signAndSendErr : new Error(String(signAndSendErr));
            (tagged as Error & { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected = true;
            throw tagged;
          }
          throw signAndSendErr;
        }
        await callbacks?.onSignature?.(sig, lastValidBlockHeight);
      }
      // NEVER classify confirmTransaction errors (including HTTP 504 "upstream declined") as wallet prompt cancellation!
      await rpc.confirmTransaction(sig, { commitment: "confirmed" });
      return sig;
    } catch (err) {
      if (!broadcastAttempted) {
        const tagged = err instanceof Error ? err : new Error(String(err));
        (tagged as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
        throw tagged;
      }
      throw err;
    }
  }

  async function handleClearEmptyDirectBurner() {
    if (!pendingDirectBurner) return;
    const targetEntry = pendingDirectBurner;
    setSweepingBurner(true);
    setLiveError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(targetEntry.cluster));
      const outcome = await safelyClearEmptyDirectBurner({
        entry: targetEntry,
        storage: getSafeLocalStorage(),
        programId: AUDREN.programId,
        getBlockHeight: () => rpc.getBlockHeight("confirmed"),
        checkLive: async (snapshot) => {
          const [liveBal, liveBuf, liveTkt] = await Promise.all([
            rpc.getBalance(snapshot.pubkey, "confirmed"),
            rpc.getAccountInfo(snapshot.bufferAddress, "confirmed"),
            snapshot.ticketAddress
              ? rpc.getAccountInfo(snapshot.ticketAddress, "confirmed")
              : Promise.resolve(null),
          ]);
          return {
            lamports: liveBal,
            bufferOpen: liveBuf !== null,
            ticketOpen: liveTkt !== null,
          };
        },
      });
      if (outcome.status === "cleared") {
        setPendingDirectBurner(null);
        setLiveStatus("Verified 0 SOL and no open buffer on live RPC — cleared Direct Self-Pay recovery entry.");
      } else if (outcome.status === "replaced_by_other_tab") {
        setPendingDirectBurner({
          ...outcome.replacement,
          lamports: null,
          bufferOpen: null,
          ticketOpen: outcome.replacement.ticketAddress ? null : false,
        });
        setLiveError(
          `Another browser tab started a newer Direct Self-Pay session (${shortHash(outcome.replacement.pubkey, 6, 4)}). Kept the newer recovery key safely saved.`,
        );
      } else if (outcome.status === "updated_by_other_tab") {
        setPendingDirectBurner({
          ...outcome.replacement,
          lamports: null,
          bufferOpen: null,
          ticketOpen: outcome.replacement.ticketAddress ? null : false,
        });
        setLiveError(
          `Another browser tab updated funding for Direct Self-Pay session ${shortHash(outcome.replacement.pubkey, 6, 4)} while checking RPC. Kept the updated recovery key safely saved.`,
        );
      } else if (outcome.status === "blockhash_still_valid") {
        setLiveError(
          `Funding transaction's blockhash is still valid on Solana (~${outcome.blocksRemaining} blocks remaining). Wait for blockhash expiry or click "Recover SOL & close buffer" to check live balance.`,
        );
      } else if (outcome.status === "cooldown_active") {
        setLiveError(
          `Funding transaction may still be in flight. Wait ~${outcome.waitSeconds}s (past Solana's blockhash expiry window) or click "Recover SOL & close buffer" to check live balance before clearing.`,
        );
      } else if (outcome.status === "still_has_funds") {
        setPendingDirectBurner({
          ...outcome.snapshot,
          lamports: outcome.lamports,
          bufferOpen: outcome.bufferOpen,
          ticketOpen: outcome.ticketOpen,
        });
        setLiveError(
          `Funds or open accounts were detected on live RPC (${formatTokenAmount(outcome.lamports, 9, 5)} SOL${outcome.bufferOpen ? " + open 36 KB proof buffer" : ""}). Refused to clear — click "Recover SOL & close buffer" instead.`,
        );
      } else {
        setLiveError(
          `Could not verify empty state on Solana RPC (${outcome.message}). Recovery key kept safely saved.`,
        );
      }
    } finally {
      setSweepingBurner(false);
    }
  }

  /**
   * Obtains a Transaction-v1 (`0x81`, 4,096 B) signer for Direct Self-Pay (ZERO Gateway!):
   * - If using the local browser keypair, signs directly.
   * - If using Phantom / Solflare / Backpack (Legacy 1,232 B signers), persists an ephemeral
   *   session keypair + deterministic proof buffer address in `localStorage` BEFORE funding,
   *   uses compare-and-swap session identity on every write/delete across tabs, never deletes
   *   on RPC failure or unconfirmed funding timeout, and closes any open 36 KB proof buffer + ticket before sweeping!
   */
  async function handleSweepPendingDirectBurner() {
    if (!pendingDirectBurner) return;
    let targetEntry: PersistedDirectBurner = pendingDirectBurner;
    const sweepLs = getSafeLocalStorage();
    if (sweepLs) {
      const current = loadNormalizedDirectBurner(sweepLs, AUDREN.programId);
      if (!current) {
        setPendingDirectBurner(null);
        setLiveStatus("Direct Self-Pay recovery entry was already cleared in another tab.");
        return;
      }
      if (current.pubkey !== pendingDirectBurner.pubkey) {
        setPendingDirectBurner({
          ...current,
          lamports: null,
          bufferOpen: null,
          ticketOpen: current.ticketAddress ? null : false,
        });
        setLiveError(
          `Another browser tab started a newer Direct Self-Pay session (${shortHash(current.pubkey, 6, 4)}). Loaded the active session — click Recover again if needed.`,
        );
        return;
      }
      targetEntry = current;
    }
    setSweepingBurner(true);
    setLiveError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(targetEntry.cluster));
      const burnerSigner = createEd25519Signer(hexToBytes(targetEntry.secretHex));
      const dst = connectedPubkey || targetEntry.owner;
      const res = await reclaimDirectBurnerOnChain({
        rpc,
        burnerSigner,
        dst,
        bufferAddress: targetEntry.bufferAddress,
        ticketAddress: targetEntry.ticketAddress,
        programId: AUDREN.programId,
      });
      const canClear =
        !res.bufferOpen &&
        !res.ticketOpen &&
        res.remainingLamports <= 5_000n &&
        (targetEntry.fundingConfirmed || res.sweptLamports > 0n || res.closedBuffer);
      if (canClear) {
        const cas = sweepLs
          ? await withDirectBurnerLock(() => removeDirectBurnerIfMatches(sweepLs, targetEntry, AUDREN.programId))
          : { removed: true, replacement: null };
        if (!cas.removed && cas.replacement) {
          setPendingDirectBurner({
            ...cas.replacement,
            lamports: null,
            bufferOpen: null,
            ticketOpen: cas.replacement.ticketAddress ? null : false,
          });
        } else {
          setPendingDirectBurner(null);
        }
        setLiveStatus(
          res.sweptLamports > 0n
            ? `Recovered ${formatTokenAmount(res.sweptLamports, 9, 5)} SOL${res.closedBuffer ? " (incl. 36 KB buffer rent)" : ""} back to ${shortHash(dst, 6, 4)}.`
            : "Direct Self-Pay temporary keypair and proof buffer are confirmed empty.",
        );
      } else {
        const updated: PendingDirectBurnerState = {
          ...targetEntry,
          lamports: res.remainingLamports,
          bufferOpen: res.bufferOpen,
          ticketOpen: res.ticketOpen,
        };
        setPendingDirectBurner(updated);
        setLiveStatus(
          !targetEntry.fundingConfirmed && res.remainingLamports <= 5_000n && !res.bufferOpen
            ? "Temporary key currently shows 0 SOL and no open buffer. Because funding confirmation previously timed out, the key stays saved until its blockhash expires or you confirm the transfer did not land."
            : `Remaining balance (${formatTokenAmount(res.remainingLamports, 9, 5)} SOL) or open account detected — retry recovery shortly.`,
        );
      }
      await syncLiveCluster(targetEntry.cluster);
    } catch (err) {
      setLiveError(
        `Recovery failed: ${err instanceof Error ? err.message : String(err)}. Your temporary keypair stays saved locally — retry recovery or copy its recovery key.`,
      );
    } finally {
      setSweepingBurner(false);
    }
  }

  async function runWithDirectV1Signer<T>(
    rpc: SolanaRpcClient,
    extraAtaCount: number,
    fn: (ctx: {
      signer: Ed25519Signer;
      bufferSeed: string;
      onBufferAllocated: (addr: string) => void;
      onTicketMinted: (addr: string) => void;
    }) => Promise<T>,
    isAborted?: () => boolean,
  ): Promise<T> {
    if (isAborted?.()) {
      const abortErr = new Error(
        "Inputs changed before wallet approval — nothing was submitted. Review your details and try again.",
      );
      (abortErr as Error & { __audrenIntentAborted?: boolean }).__audrenIntentAborted = true;
      throw abortErr;
    }
    if (localSigner) {
      let anySigned = false;
      const guardedLocalSigner: Ed25519Signer = {
        publicKey: localSigner.publicKey,
        publicKeyBytes: localSigner.publicKeyBytes,
        sign: (msg: Uint8Array) => {
          if (isAborted?.()) {
            const abortErr = new Error(
              anySigned
                ? "Inputs or active wallet changed mid-flow — aborted before signing the remaining transaction."
                : "Inputs changed before signing — nothing was submitted. Review your details and try again.",
            ) as Error & { __audrenWalletPromptRejected?: boolean; __audrenIntentAborted?: boolean };
            if (!anySigned) abortErr.__audrenWalletPromptRejected = true;
            abortErr.__audrenIntentAborted = true;
            throw abortErr;
          }
          const sig = localSigner.sign(msg);
          anySigned = true;
          return sig;
        },
      };
      try {
        return await fn({
          signer: guardedLocalSigner,
          bufferSeed: `aud_sp_${bytesToHex(randomBytes(4))}`,
          onBufferAllocated: () => {},
          onTicketMinted: () => {},
        });
      } catch (err) {
        if (!anySigned) {
          const tagged = err instanceof Error ? err : new Error(String(err));
          (tagged as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
          throw tagged;
        }
        throw err;
      }
    }
    if (!connectedPubkey) {
      const err = new Error("Connect a Solana wallet (or generate a Devnet test key) to submit directly without a gateway.");
      (err as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
      throw err;
    }
    // NEVER overwrite an unrecovered Direct Self-Pay temporary keypair (including from another tab)!
    const directLs = getSafeLocalStorage();
    if (directLs) {
      const existing = loadNormalizedDirectBurner(directLs, AUDREN.programId);
      if (existing) {
        setPendingDirectBurner({
          ...existing,
          lamports: null,
          bufferOpen: null,
          ticketOpen: existing.ticketAddress ? null : false,
        });
        const err = new Error(
          "An unrecovered Direct Self-Pay temporary keypair already exists in this browser. Use the recovery banner above to recover SOL / close its buffer (or clear it once confirmed empty) before starting a new direct transaction.",
        );
        (err as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
        throw err;
      }
    }

    const { signer: ephemeral, secretKey64 } = generateEd25519Signer();
    const secretHex = bytesToHex(secretKey64);
    const bufferSeed = "aud_sp_0";
    const bufferAddress = deriveAddressWithSeed(ephemeral.publicKey, bufferSeed, AUDREN.programId);
    const initialDraft = {
      secretHex,
      pubkey: ephemeral.publicKey,
      owner: connectedPubkey,
      cluster,
      bufferAddress,
      fundingSubmitted: false,
      fundingConfirmed: false,
      createdAtMs: Date.now(),
    };
    let persisted: PersistedDirectBurner;
    if (directLs) {
      let created: ReturnType<typeof createDirectBurnerRecord>;
      try {
        created = await withDirectBurnerLock(() =>
          createDirectBurnerRecord(directLs, initialDraft, AUDREN.programId),
        );
      } catch (createErr) {
        const tagged = createErr instanceof Error ? createErr : new Error(String(createErr));
        (tagged as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
        throw tagged;
      }
      if (!created.ok) {
        if (created.existing) {
          setPendingDirectBurner({
            ...created.existing,
            lamports: null,
            bufferOpen: null,
            ticketOpen: created.existing.ticketAddress ? null : false,
          });
        }
        const err = new Error(
          "Another browser tab started a Direct Self-Pay session simultaneously. Recover or clear that session before starting a new one.",
        );
        (err as Error & { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted = true;
        throw err;
      }
      persisted = created.saved;
    } else {
      persisted = { ...initialDraft, revision: 1 };
    }
    const savePostBroadcast = (patch: Partial<PersistedDirectBurner>) => {
      const candidate: PersistedDirectBurner = { ...persisted, ...patch };
      if (directLs) {
        const merged = mergeDirectBurnerPostBroadcast(directLs, candidate, AUDREN.programId);
        if (merged.ok) {
          persisted = merged.saved;
          return;
        }
      }
      persisted = { ...candidate, revision: persisted.revision + 1 };
    };
    // 0.0932 SOL temporary buffer rent (auto-refunds) + ~0.008 SOL tx/priority fees + ~0.003 SOL per new ATA
    const fundLamports = 102_000_000n + BigInt(Math.max(0, extraAtaCount)) * 3_000_000n;
    let sweptClean = false;
    let definitePreBroadcastReject = false;
    let abortedPreBroadcastDueToStorageChange = false;
    let postFundAbortErr: (Error & { __audrenIntentAborted?: boolean; __audrenCleanupIncomplete?: boolean }) | null = null;
    try {
      setLiveStatus(
        `Approve 1 wallet transfer (${formatTokenAmount(fundLamports, 9, 4)} SOL temporary deposit — ~0.093 SOL buffer rent auto-refunds back to your wallet when done)…`,
      );
      try {
        await signAndSendLegacyWithConnectedWallet(
          rpc,
          [buildSystemTransferIx({ from: connectedPubkey, to: ephemeral.publicKey, lamports: fundLamports })],
          {
            isAborted,
            onBeforeBroadcast: async (_signAndSendOnly, lvbh) => {
              const patch = {
                fundingSubmitted: true,
                fundingSubmittedAtMs: Date.now(),
                ...(typeof lvbh === "number" && Number.isFinite(lvbh) && lvbh > 0
                  ? { fundingLastValidBlockHeight: lvbh }
                  : {}),
              };
              if (directLs) {
                const adv = await withDirectBurnerLock(() =>
                  advanceDirectBurnerPreBroadcast(
                    directLs,
                    persisted,
                    patch,
                    AUDREN.programId,
                  ),
                );
                if (!adv.ok) {
                  if (adv.existing) {
                    setPendingDirectBurner({
                      ...adv.existing,
                      lamports: null,
                      bufferOpen: null,
                      ticketOpen: adv.existing.ticketAddress ? null : false,
                    });
                  }
                  const abortErr = new Error(
                    "Direct Self-Pay recovery slot changed in another browser tab before broadcast. Aborted before sending SOL — check the recovery banner above and retry.",
                  );
                  (
                    abortErr as Error & {
                      __audrenPreBroadcastAborted?: boolean;
                      __audrenStorageSlotChanged?: boolean;
                    }
                  ).__audrenPreBroadcastAborted = true;
                  (
                    abortErr as Error & {
                      __audrenPreBroadcastAborted?: boolean;
                      __audrenStorageSlotChanged?: boolean;
                    }
                  ).__audrenStorageSlotChanged = true;
                  throw abortErr;
                }
                persisted = adv.saved;
              } else {
                persisted = { ...persisted, ...patch, revision: persisted.revision + 1 };
              }
            },
            onSignature: async (sig, lvbh) => {
              await withDirectBurnerLock(() => {
                savePostBroadcast({
                  fundingSubmitted: true,
                  fundingSignature: sig,
                  fundingSubmittedAtMs: persisted.fundingSubmittedAtMs ?? Date.now(),
                  ...(typeof lvbh === "number" && Number.isFinite(lvbh) && lvbh > 0
                    ? { fundingLastValidBlockHeight: lvbh }
                    : {}),
                });
              });
            },
          },
        );
      } catch (fundErr) {
        if (
          fundErr !== null &&
          typeof fundErr === "object" &&
          (fundErr as { __audrenStorageSlotChanged?: boolean }).__audrenStorageSlotChanged === true
        ) {
          abortedPreBroadcastDueToStorageChange = true;
          throw fundErr;
        }
        // ONLY mark definitely-unbroadcast when NO signature was ever returned AND the error happened strictly before broadcast!
        // Any confirmation error (e.g. HTTP 504 "upstream declined the request"), dropped reply, or network error keeps the key saved!
        const promptRejected = Boolean(
          fundErr !== null &&
            typeof fundErr === "object" &&
            ((fundErr as { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected === true ||
              (fundErr as { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted === true),
        );
        if (!persisted.fundingSignature && promptRejected) {
          definitePreBroadcastReject = true;
        }
        throw fundErr;
      }
      savePostBroadcast({ fundingSubmitted: true, fundingConfirmed: true });
      if (isAborted?.()) {
        const abortErr = new Error(
          "Inputs changed while funding Direct Self-Pay — aborted before submitting proof; temporary SOL deposit was reclaimed back to your wallet.",
        ) as Error & { __audrenIntentAborted?: boolean; __audrenCleanupIncomplete?: boolean };
        abortErr.__audrenIntentAborted = true;
        postFundAbortErr = abortErr;
        throw abortErr;
      }
      const guardedEphemeral: Ed25519Signer = {
        publicKey: ephemeral.publicKey,
        publicKeyBytes: ephemeral.publicKeyBytes,
        sign: (msg: Uint8Array) => {
          if (isAborted?.()) {
            const abortErr = new Error(
              "Inputs or active wallet changed while running Direct Self-Pay — aborted before signing the next transaction; temporary SOL deposit was reclaimed back to your wallet.",
            ) as Error & { __audrenIntentAborted?: boolean; __audrenCleanupIncomplete?: boolean };
            abortErr.__audrenIntentAborted = true;
            postFundAbortErr = abortErr;
            throw abortErr;
          }
          return ephemeral.sign(msg);
        },
      };
      return await fn({
        signer: guardedEphemeral,
        bufferSeed,
        onBufferAllocated: (addr) => {
          savePostBroadcast({ bufferAddress: addr });
        },
        onTicketMinted: (addr) => {
          savePostBroadcast({ ticketAddress: addr });
        },
      });
    } finally {
      if (abortedPreBroadcastDueToStorageChange) {
        // Storage slot was cleared or replaced by another tab BEFORE broadcast: zero SOL was sent; leave storage untouched!
      } else if (definitePreBroadcastReject) {
        // Aborted strictly BEFORE any transaction was broadcast: zero SOL was ever sent!
        sweptClean = true;
      } else {
        try {
          const rec = await reclaimDirectBurnerOnChain({
            rpc,
            burnerSigner: ephemeral,
            dst: connectedPubkey,
            bufferAddress: persisted.bufferAddress,
            ticketAddress: persisted.ticketAddress,
            programId: AUDREN.programId,
          });
          // Only delete saved key when funding was confirmed (or funds were actually swept back)
          // AND live RPC confirmed buffer is closed, ticket is closed, and balance <= 5_000 lamports!
          sweptClean =
            (persisted.fundingConfirmed || rec.sweptLamports > 0n) &&
            !rec.bufferOpen &&
            !rec.ticketOpen &&
            rec.remainingLamports <= 5_000n;
          if (!sweptClean) {
            if (postFundAbortErr) postFundAbortErr.__audrenCleanupIncomplete = true;
            const warn = `Direct Self-Pay cleanup left ${formatTokenAmount(rec.remainingLamports, 9, 5)} SOL${rec.bufferOpen ? " + open 36 KB buffer" : ""}${rec.ticketOpen ? " + open ticket" : ""} on the temporary session key. Your key stays safely saved — click "Recover SOL & close buffer" in the banner above.`;
            setPendingDirectBurner({
              ...persisted,
              lamports: rec.remainingLamports,
              bufferOpen: rec.bufferOpen,
              ticketOpen: rec.ticketOpen,
              cleanupWarning: warn,
            });
            setLiveError(warn);
          }
        } catch {
          if (postFundAbortErr) postFundAbortErr.__audrenCleanupIncomplete = true;
          // NEVER swallow RPC failure into 0n or delete the recovery key!
          const rem = await rpc.getBalance(ephemeral.publicKey, "confirmed").catch(() => null);
          const bufOpen = await rpc
            .getAccountInfo(persisted.bufferAddress, "confirmed")
            .then((v) => v !== null)
            .catch(() => null);
          const warn = `Direct Self-Pay cleanup did not verify empty (${rem !== null ? `${formatTokenAmount(rem, 9, 5)} SOL` : "RPC unavailable"}${bufOpen !== false ? " + possible open 36 KB buffer" : ""}). Your temporary session key stays safely saved — click "Recover SOL & close buffer" in the banner above.`;
          setPendingDirectBurner({
            ...persisted,
            lamports: rem,
            bufferOpen: bufOpen,
            ticketOpen: persisted.ticketAddress ? null : false,
            cleanupWarning: warn,
          });
          setLiveError(warn);
        }
      }
      if (sweptClean && directLs) {
        try {
          const cas = await withDirectBurnerLock(() =>
            removeDirectBurnerIfMatches(directLs, persisted, AUDREN.programId),
          );
          if (!cas.removed && cas.replacement) {
            setPendingDirectBurner({
              ...cas.replacement,
              lamports: null,
              bufferOpen: null,
              ticketOpen: cas.replacement.ticketAddress ? null : false,
            });
          } else {
            setPendingDirectBurner(null);
          }
        } catch {
          // If localStorage.setItem threw (e.g. quota full) on a strictly pre-broadcast unsigned session,
          // remove our own unsigned base key directly so we neither retain an orphan burner nor mask the pre-broadcast error.
          if (definitePreBroadcastReject && !persisted.fundingSubmitted) {
            try {
              if (!directLs.getItem(`${DIRECT_BURNER_FUND_PREFIX}${persisted.pubkey}`)) {
                directLs.removeItem(`${DIRECT_BURNER_BASE_PREFIX}${persisted.pubkey}`);
              }
            } catch {
              // ignore storage cleanup failure
            }
          }
        }
      }
    }
  }

  async function handleLiveDeposit() {
    if (!wallet || !connectedPubkey || !validLiveSync) {
      setLiveError("Connect a Solana wallet and wait a moment for pool sync to finish.");
      return;
    }
    if (isUnsafeDepositSeed || !seedBackedUp) {
      setLiveError(
        isUnsafeDepositSeed
          ? "Generate a unique random 32-byte recovery seed (not a sample or repeated-byte test seed) before shielding funds."
          : "Save your 32-byte recovery seed and check the backup confirmation below before shielding funds.",
      );
      return;
    }
    const src = activeDepositSource;
    if (src.descriptor.unsupportedReason) {
      setLiveError(src.descriptor.unsupportedReason);
      return;
    }
    let grossAtomic: bigint;
    try {
      grossAtomic = parseStrictWebAmount(depositAmountInput, src.descriptor.decimals);
      if (grossAtomic <= 0n) throw new Error("Enter an amount greater than 0.");
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
      return;
    }
    if (src.balance > 0n && grossAtomic > src.balance) {
      setLiveError(
        `Insufficient wallet balance: you have ${formatTokenAmount(src.balance, src.descriptor.decimals)} ${src.descriptor.symbol}.`,
      );
      return;
    }
    let depOpEpoch = adoptLatestJournalEpoch();
    if (seedHexRef.current.toLowerCase() !== seedHex.toLowerCase()) {
      setLiveStatus("Another browser tab switched wallets — syncing the active wallet now. Review your balance and try again.");
      return;
    }
    txBusyRef.current = true;
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus(`Building 1-TX shielded Deposit for ${src.descriptor.symbol} directly to Solana (no gateway required)…`);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const pid = AUDREN.programId;
      const isImmutableDepositMint =
        src.isNativeSol || getWellKnownTokens(cluster).some((t) => t.mint === src.mint);
      const depositDesc =
        !src.isNativeSol &&
        (!isImmutableDepositMint || src.descriptor.isToken2022 || Boolean(src.descriptor.transferFeeEpochUnknown))
          ? await rpc.getMintDescriptor(src.mint, cluster)
          : src.descriptor;
      if (depositDesc !== src.descriptor) {
        setMintRegistry((prev) => ({ ...prev, [src.mint]: depositDesc }));
      }
      if (depositDesc.unsupportedReason) {
        throw new Error(depositDesc.unsupportedReason);
      }
      if (depositDesc.decimals !== src.descriptor.decimals || depositDesc.tokenProgram !== src.descriptor.tokenProgram) {
        setLiveError(
          `Live on-chain mint metadata updated for ${depositDesc.symbol} (${depositDesc.decimals !== src.descriptor.decimals ? `decimals ${src.descriptor.decimals} → ${depositDesc.decimals}` : "token program updated"}). Review the exact deposit amount and click Shield again to confirm.`,
        );
        setLiveStatus("Mint decimals/program updated — review the amount and click Shield again to confirm.");
        return;
      }
      const prevDepositFeeKey = formatTransferFeeKey({
        hasTransferFee: src.descriptor.hasTransferFee,
        transferFeeBps: src.descriptor.transferFeeBps,
        transferFeeMax: src.descriptor.transferFeeMax,
        transferFeeEpochUnknown: src.descriptor.transferFeeEpochUnknown,
      });
      const liveDepositFeeKey = formatTransferFeeKey({
        hasTransferFee: depositDesc.hasTransferFee,
        transferFeeBps: depositDesc.transferFeeBps,
        transferFeeMax: depositDesc.transferFeeMax,
        transferFeeEpochUnknown: depositDesc.transferFeeEpochUnknown,
      });
      if (liveDepositFeeKey !== prevDepositFeeKey) {
        const prevPct = `${((src.descriptor.transferFeeBps ?? 0) / 100).toFixed(2)}%`;
        const livePct = `${((depositDesc.transferFeeBps ?? 0) / 100).toFixed(2)}%`;
        const updatedFee =
          depositDesc.hasTransferFee && (depositDesc.transferFeeBps ?? 0) > 0
            ? computeToken2022TransferFee(grossAtomic, depositDesc.transferFeeBps ?? 0, depositDesc.transferFeeMax)
            : 0n;
        const updatedNet = grossAtomic > updatedFee ? grossAtomic - updatedFee : 0n;
        setLiveError(
          `Live Token-2022 transfer fee changed before deposit (${prevPct} → ${livePct}; net shielded amount is now ${formatTokenAmount(updatedNet, depositDesc.decimals, depositDesc.decimals)} ${depositDesc.symbol}). Review the updated estimate and click Shield again to confirm.`,
        );
        setLiveStatus("Deposit preview updated — review the new Token-2022 transfer fee and click Shield again to confirm.");
        return;
      }
      const tp = src.isNativeSol ? SPL_TOKEN_PROGRAM_ID : depositDesc.tokenProgram;
      const vaultAuth = vaultAuthPda(pid).address;
      const vaultAta = associatedTokenAddress(vaultAuth, src.mint, tp).address;
      const assetId = deriveAssetIdKb(src.mint);
      const hasTransferFee =
        !src.isNativeSol && Boolean(depositDesc.hasTransferFee && (depositDesc.transferFeeBps ?? 0) > 0);
      const t22Fee = hasTransferFee
        ? computeToken2022TransferFee(grossAtomic, depositDesc.transferFeeBps ?? 0, depositDesc.transferFeeMax)
        : 0n;
      const netExpected = grossAtomic - t22Fee;
      if (netExpected <= 0n) throw new Error("Deposit amount is fully consumed by the token's transfer fee.");

      const dep = encodeDepositMemo(wallet.view.selfSs, randomBytes(8), wallet.view.spendPk, assetId, netExpected);
      const ixs = [buildSetComputeUnitLimitIx(300_000)];

      // Auto-create canonical Vault custody ATA if this is the first time this SPL / Token-2022 mint enters Pool #0!
      const vaultAtaAcc = await rpc.getAccountInfo(vaultAta, "confirmed");
      if (!vaultAtaAcc) {
        ixs.push(
          buildCreateAtaIdempotentIx({
            payer: connectedPubkey,
            owner: vaultAuth,
            mint: src.mint,
            tokenProgramId: tp,
          }).instruction,
        );
      }

      const flags =
        (src.isNativeSol ? DEP_FLAGS.NATIVE_SOL : 0) |
        DEP_FLAGS.NEXT_LEDGER |
        (hasTransferFee ? DEP_FLAGS.DYNAMIC_MEMO : 0);

      ixs.push(
        createDepositIx({
          depositor: connectedPubkey,
          srcAtaOrSys: src.isNativeSol ? "11111111111111111111111111111111" : src.sourceAccount,
          mint: src.mint,
          vaultAta,
          tokenProgram: tp,
          ledgerSeq: validLiveSync.ledgerPageSeq,
          flags,
          stealth: digestToBytes(dep.stealth),
          blind4: blind4ToBytes(dep.blind4),
          amount: grossAtomic,
          memo21: dep.memo,
          dynMask: hasTransferFee ? dep.dynMask : undefined,
          programId: pid,
        }),
      );

      if (hasActiveWalletSwitched(seedHex)) {
        setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
        return;
      }
      depOpEpoch = journalEpochRef.current;
      setLiveStatus("Signing & confirming on Solana…");
      const sig = await signAndSendLegacyWithConnectedWallet(rpc, ixs, {
        isAborted: () => hasActiveWalletSwitched(seedHex),
      });
      const fmtNet = formatTokenAmount(netExpected, src.descriptor.decimals, src.descriptor.decimals);
      recordReceipt(
        {
          label: `Shield ${fmtNet} ${src.descriptor.symbol}`,
          sig,
          cluster,
          status: "confirmed",
          kind: "deposit",
          mint: src.mint,
          amountAtomic: netExpected.toString(),
        },
        depOpEpoch,
      );
      setLiveStatus("Confirmed on-chain! Updating shielded balance…");
      const synced = await syncLiveCluster(cluster, {
        expectedMinBundleIdx: validLiveSync.nextBundleIdx + 1n,
      });
      setLiveStatus(
        synced
          ? `Shielded ${fmtNet} ${src.descriptor.symbol} confirmed and verified in your private Vault.`
          : `Confirmed on-chain (${shortHash(sig, 10, 8)}); balance refresh retrying.`,
      );
    } catch (err) {
      if (
        err !== null &&
        typeof err === "object" &&
        (err as { __audrenIntentAborted?: boolean }).__audrenIntentAborted === true
      ) {
        setLiveError(null);
        setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
      } else {
        const explained = explainAudrenError(err);
        setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
        setLiveStatus(null);
      }
    } finally {
      txBusyRef.current = false;
      setTxBusy(false);
    }
  }

  async function handlePrivateSend() {
    if (!wallet || !validLiveSync) {
      setLiveError("Waiting for live pool sync.");
      return;
    }
    const sendMint = activeMint;
    const sendDesc = activeDescriptor;
    const sendDecimals = sendDesc.decimals;
    const sendNotes = activeNotes;
    if (sendNotes.length === 0) {
      setLiveError(`Shield ${sendDesc.symbol} first so you have a spendable private note.`);
      return;
    }
    if (submissionMode === "custom" && !customGatewayUrlValid) {
      setLiveError("Enter a valid https:// (or http://localhost) custom gateway URL under Submission route.");
      return;
    }
    txBusyRef.current = true;
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus("Resolving recipient, notes & fee plan…");
    const opId = createOperationId("send");
    const clickedSendRev = sendIntentRevRef.current;
    let sendOwnedSeq: number | null = null;
    let abortedForEdit = false;
    let clickFailed = false;
    let sendPreviewInvalidated = false;
    let persistedPendingOp: PendingOperationRecord | null = null;
    // Capture the operation epoch BEFORE any async RPC/proving work and reload the latest epoch's contacts
    // monotonically so stale tabs NEVER use an old counter or overwrite restored contacts!
    let sendOpEpoch = adoptLatestJournalEpoch();
    if (seedHexRef.current.toLowerCase() !== seedHex.toLowerCase()) {
      txBusyRef.current = false;
      setTxBusy(false);
      setLiveStatus("Another browser tab switched wallets — syncing the active wallet now. Review your balance and try again.");
      return;
    }
    const sharedClaimStorage = getSafeLocalStorage();
    const loadFreshSendContactBook = (includeProvisionalForPk?: string): ContactChannelBook => {
      const s = activeStorage();
      const baseList = s
        ? mergeContactChannels(
            readContactsForEpoch(s, sendOpEpoch, {
              includeProvisionalFloors: false,
              includeProvisionalForSpendPkHex: includeProvisionalForPk,
            }),
            contactBookRef.current.toJSON(),
          )
        : contactBookRef.current.toJSON();
      return ContactChannelBook.fromJSON(
        applyContactFloors(sharedClaimStorage, baseList, {
          includeProvisional: false,
          includeProvisionalForSpendPkHex: includeProvisionalForPk,
        }),
      );
    };
    // BEFORE acquiring the Web Lock, load ONLY non-provisional floors so a peer tab that loses the lock
    // NEVER copies another tab's revertible pre-broadcast provisional advance into its own memory!
    let sendContactBook = loadFreshSendContactBook();
    contactBookRef.current = sendContactBook;
    setContactBook(sendContactBook);
    let didWriteContactState = false;
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const isImmutableSendMint =
        sendMint === WSOL_MINT || getWellKnownTokens(cluster).some((t) => t.mint === sendMint);
      if (!isImmutableSendMint) {
        const liveSendDesc = await rpc.getMintDescriptor(sendMint, cluster);
        if (sendIntentRevRef.current !== clickedSendRev) {
          abortedForEdit = true;
          setLiveStatus("Inputs changed while loading mint metadata — nothing was submitted. Review your details and try again.");
          return;
        }
        setMintRegistry((prev) => ({ ...prev, [sendMint]: liveSendDesc }));
        if (liveSendDesc.unsupportedReason) {
          throw new Error(liveSendDesc.unsupportedReason);
        }
        if (liveSendDesc.decimals !== sendDecimals || liveSendDesc.tokenProgram !== sendDesc.tokenProgram) {
          sendPreviewInvalidated = true;
          clickFailed = true;
          setFeePreview(null);
          setLiveError(
            `Live on-chain mint metadata updated for ${liveSendDesc.symbol} (${liveSendDesc.decimals !== sendDecimals ? `decimals ${sendDecimals} → ${liveSendDesc.decimals}` : "token program updated"}). Review your exact amount and click Send again to confirm.`,
          );
          setLiveStatus("Mint decimals/program refreshed — review the exact amount below, then click Send again to confirm.");
          return;
        }
      }
      const recipientStr = transferRecipientInput.trim();
      let lockSpendPkHex: string | null = null;
      if (recipientStr.length > 0) {
        if (!sendAmountInput.trim()) {
          throw new Error(
            `Enter an exact ${sendDesc.symbol} amount to send to this recipient (blank defaults to a 50% self-split only when recipient is empty).`,
          );
        }
        const recipientLower = recipientStr.toLowerCase();
        if (recipientLower.startsWith("audpq1")) {
          const dec = decodeFullAddress(recipientStr);
          if (dec) lockSpendPkHex = bytesToHex(dec.spendPk);
        } else if (recipientLower.startsWith("aud1")) {
          const dec = decodeCompactAddress(recipientStr);
          if (dec) lockSpendPkHex = bytesToHex(dec.spendPk);
        }
      }

      const executeSendFlow = async () => {
        if (lockSpendPkHex) {
          // Re-adopt latest epoch + reload contacts & permanent floors AFTER acquiring the `spendPkHex` Web Lock!
          sendOpEpoch = adoptLatestJournalEpoch();
          if (seedHexRef.current.toLowerCase() !== seedHex.toLowerCase()) {
            abortedForEdit = true;
            setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
            return;
          }
          if (sendIntentRevRef.current !== clickedSendRev) {
            abortedForEdit = true;
            setLiveStatus("Inputs changed before sending — nothing was submitted. Review your details and try again.");
            return;
          }
          // Now that we hold the exclusive `spendPkHex` Web Lock, include orphaned `provisional: true`
          // floors ONLY for `lockSpendPkHex` (from a previous tab that crashed mid-relay!) so we NEVER
          // reuse a crashed counter AND NEVER absorb another recipient's live in-flight provisional floor!
          sendContactBook = loadFreshSendContactBook(lockSpendPkHex ?? undefined);
          contactBookRef.current = sendContactBook;
          setContactBook(sendContactBook);
        }

        let recipientSpendPk = wallet.view.spendPk;
        let recipientSpendPkHex = bytesToHex(digestToBytes(wallet.view.spendPk));
        let recipientChanSs = wallet.view.selfSs;
        let auxKem: Uint8Array | undefined;
        let nKem: 0 | 1 | 2 = 0;
        let usedCounter = 0;
        let usedChannelEpoch = 0;
        let reusedSavedChannel = false;
        let prevChannelUnconfirmedGap = 0;
        let establishedCounterAdvanced = false;
        let sendQuotaWarning: string | null = null;

        if (recipientStr.length > 0) {
          let recipientXwingPk: Uint8Array | null = null;
          const recipientLower = recipientStr.toLowerCase();
          if (recipientLower.startsWith("audpq1")) {
            const dec = decodeFullAddress(recipientStr);
            const spk = dec ? digestFromBytes(dec.spendPk) : null;
            if (!dec || !spk) throw new Error("Invalid audpq1… full PQ address.");
            recipientSpendPk = spk;
            recipientSpendPkHex = bytesToHex(dec.spendPk);
            recipientXwingPk = dec.xwingPk;
          } else if (recipientLower.startsWith("aud1")) {
            const dec = decodeCompactAddress(recipientStr);
            const spk = dec ? digestFromBytes(dec.spendPk) : null;
            if (!dec || !spk) throw new Error("Invalid aud1… compact address.");
            recipientSpendPk = spk;
            recipientSpendPkHex = bytesToHex(dec.spendPk);
            const existing = sendContactBook.getChannelBytes(recipientSpendPkHex);
            const reusable = Boolean(existing && shouldReuseSavedContactChannel(existing.entry as ContactChannelLike));
            if (!reusable) {
              const regPda = kemRegistryAddressFromKemId(AUDREN.programId, dec.kemId);
              const regAcc = await rpc.getAccountInfo(regPda, "confirmed");
              if (sendIntentRevRef.current !== clickedSendRev) {
                abortedForEdit = true;
                setLiveStatus("Inputs changed while resolving recipient — nothing was submitted. Review your details and try again.");
                return;
              }
              if (!regAcc || regAcc.data.length < 1224) {
                throw new Error(
                  existing
                    ? `Too many unconfirmed relay attempts on this saved contact channel — ask for their full audpq1… address to establish a fresh post-quantum channel.`
                    : `Address ${shortHash(recipientStr, 12, 8)} has no registered key on ${cluster}; ask for their full audpq1… address.`,
                );
              }
              recipientXwingPk = regAcc.data.subarray(8, 8 + 1216);
            }
          } else {
            throw new Error("Enter a valid Audren address starting with aud1… or audpq1… (or leave blank for a private self-split).");
          }

          const existingChan = sendContactBook.getChannelBytes(recipientSpendPkHex);
          if (existingChan && shouldReuseSavedContactChannel(existingChan.entry as ContactChannelLike)) {
            recipientChanSs = existingChan.channelSs;
            usedCounter = existingChan.counter;
            usedChannelEpoch = existingChan.entry.epoch ?? 0;
            const rawGap = (existingChan.entry as ContactChannelLike).unconfirmedGap;
            prevChannelUnconfirmedGap =
              typeof rawGap === "number" && Number.isFinite(rawGap) ? Math.max(0, Math.trunc(rawGap)) : 0;
            reusedSavedChannel = true;
            nKem = 0;
          } else {
            if (!recipientXwingPk) throw new Error("Missing recipient X-Wing public key.");
            const prep = prepareNextOutgoingContactChannel({
              senderSeed: hexToBytes(seedHex),
              recipientSpendPk: digestToBytes(recipientSpendPk),
              recipientXwingPk,
              kemEntries: validLiveSync.gma.kems,
              ledgerRecords: validLiveSync.gma.records,
              knownAssets: validLiveSync.allMints.map((m) => deriveAssetIdKb(m)),
              rotate: Boolean(existingChan),
            });
            recipientChanSs = prep.channelSecret;
            usedChannelEpoch = prep.epoch;
            if (!prep.needsKem) {
              sendContactBook.save({
                spendPkHex: recipientSpendPkHex,
                channelSs: prep.channelSecret,
                nextCounter: prep.counter,
                epoch: prep.epoch,
                seedRecoverable: true,
                address: recipientStr,
              });
              usedCounter = prep.counter;
              prevChannelUnconfirmedGap = 0;
              reusedSavedChannel = true;
              nKem = 0;
            } else {
              auxKem = prep.kemCiphertext;
              usedCounter = 0;
              prevChannelUnconfirmedGap = 0;
              nKem = 1;
            }
          }
        }

        const isDirect = submissionMode === "direct";
        let gw: AudrenGatewayClient | null = null;
        let feePayerAddr = connectedPubkey ?? "";
        let feeAmt = 0n;
        let feeAta: string | undefined;
        let quoteId: string | undefined;

        if (!isDirect) {
          gw = new AudrenGatewayClient(activeGatewayUrl);
          sendOwnedSeq = ++sendQuoteSeqRef.current;
          const canReuseSendQuote = isSendQuoteReusable({
            preview: activeSendFeePreview,
            mint: sendMint,
            kemCount: nKem,
            gatewayUrl: activeGatewayUrl,
          });
          if (canReuseSendQuote && activeSendFeePreview) {
            const info = await gw.info();
            if (sendIntentRevRef.current !== clickedSendRev) {
              abortedForEdit = true;
              setLiveStatus("Inputs changed while preparing send — nothing was submitted. Review your details and try again.");
              return;
            }
            feePayerAddr = info.feePayer;
            feeAmt = activeSendFeePreview.feeLam;
            feeAta = activeSendFeePreview.feeAta;
            quoteId = activeSendFeePreview.quoteId;
          } else {
            const [info, quote] = await Promise.all([
              gw.info(),
              gw.quote({ operation: "transact", mint: sendMint, kemCount: nKem, nOut: 2 }),
            ]);
            if (sendIntentRevRef.current !== clickedSendRev) {
              abortedForEdit = true;
              setLiveStatus("Inputs changed while fetching quote — nothing was submitted. Review your details and try again.");
              return;
            }
            sendOwnedSeq = ++sendQuoteSeqRef.current;
            setQuotingFee(false);
            feePayerAddr = info.feePayer;
            feeAmt = BigInt(quote.totalFeeAtomic);
            if (quote.pricingMode === "subsidized" && feeAmt > 0n) {
              throw new Error("Gateway returned an invalid subsidized quote with a non-zero fee.");
            }
            feeAta = quote.feeAta;
            quoteId = quote.quoteId;
            const freshSendPreview = {
              kind: "transact" as const,
              grossLam: activeShieldedBalance,
              feeLam: feeAmt,
              netLam: activeShieldedBalance > feeAmt ? activeShieldedBalance - feeAmt : 0n,
              ataRentLam: BigInt(quote.ataCreationRentLamports ?? "0"),
              kemCount: nKem,
              quoteId: quote.quoteId,
              feeAta: quote.feeAta,
              expiresAtMs: quote.expiresAtMs,
              quotedAtMs: Date.now(),
              pricingMode: (feeAmt === 0n ? "subsidized" : "cost-recovery") as "cost-recovery" | "subsidized",
              pricingSource: quote.pricingSource,
              mint: sendMint,
              decimals: sendDecimals,
              gatewayUrl: activeGatewayUrl,
            };
            setFeePreview(freshSendPreview);
            setQuoteError(null);
            const sendCheck = verifySendFeeConfirmation({
              preview: activeSendFeePreview,
              fresh: freshSendPreview,
              format: { decimals: sendDecimals, symbol: sendDesc.symbol },
              nowMs: Date.now(),
            });
            if (sendCheck.status === "reconfirm") {
              setLiveError(sendCheck.reason);
              setLiveStatus("Send fee updated — review the new fee and private change below, then click Send again to confirm.");
              return;
            }
          }
        }

        const hasFee = feeAmt > 0n;
        const assetId = deriveAssetIdKb(sendMint);
        const desiredSendAtomic = sendAmountInput.trim()
          ? parseStrictWebAmount(sendAmountInput, sendDecimals)
          : computeDefaultSelfSplitAmount(activeShieldedBalance, feeAmt);
        if (desiredSendAtomic <= 0n) {
          throw new Error(`Enter a valid ${sendDesc.symbol} amount greater than 0.`);
        }

        const sel = selectSpendableNotes(validLiveSync.notes, assetId, desiredSendAtomic + feeAmt);
        if (!sel.ok) {
          if (sel.needsConsolidation) {
            throw new Error(
              `Your ${sendDesc.symbol} balance is split across 3+ notes (largest 2 notes hold ${formatTokenAmount(sel.maxTwoNoteAmount, sendDecimals, 6)} ${sendDesc.symbol}). Run a blank-recipient self-merge first.`,
            );
          }
          throw new Error(
            `Insufficient shielded ${sendDesc.symbol} (short by ${formatTokenAmount(sel.shortfall, sendDecimals, 6)} ${sendDesc.symbol} including fee).`,
          );
        }

        const in0 = sel.selected[0];
        const in1 = sel.selected.length === 2 ? sel.selected[1] : null;
        const out1 = desiredSendAtomic;
        const out0 = sel.change;
        const in0Cm = validLiveSync.gma.cmTree.get(0, BigInt(in0.leafIdx));
        const nf0 = computeNullifierKb(wallet.view.nk, in0Cm, in0.leafIdx);

        const e0 = encodeTxMemo(wallet.view.selfSs, nf0, 0, wallet.view.spendPk, assetId, out0);
        const e1 =
          recipientStr.length > 0
            ? encodeTxMemo(recipientChanSs, nf0, 1, recipientSpendPk, assetId, out1, usedCounter)
            : encodeTxMemo(wallet.view.selfSs, nf0, 1, wallet.view.spendPk, assetId, out1);
        const memos = new Uint8Array(26);
        memos.set(e0.memo, 0);
        memos.set(e1.memo, 13);
        const ctxHash = computeTxCtxHash(2, nKem, memos, hasFee ? feeAta : undefined, auxKem);

        // Acquire the padded 2-key claim BEFORE proving so tight storage fails closed immediately
        // AND non-WebLocks runtimes are locked even during synchronous WASM proof generation!
        const recipientChanSsHex = bytesToHex(recipientChanSs);
        let claimExistsOnDisk = false;
        let releaseClaimInFinally = false;
        let establishedCounterConfirmedPersisted = false;
        let contactOnlyReserveBytes = 2048;

        const hasContactCounterConflict = (): boolean => {
          if (recipientStr.length === 0 || !reusedSavedChannel || establishedCounterAdvanced) return false;
          if (!sharedClaimStorage) return false;
          const floor = readContactChannelFloor(sharedClaimStorage, recipientSpendPkHex, recipientChanSsHex);
          if (floor && floor.minNextCounter > usedCounter) return true;
          const liveEpoch = readPendingOpsFromStorage(sharedClaimStorage).epoch;
          const live = readContactsForEpoch(sharedClaimStorage, liveEpoch, {
            includeProvisionalFloors: false,
            includeProvisionalForSpendPkHex: recipientSpendPkHex,
          });
          const entry = live.find((c) => c.spendPkHex.toLowerCase() === recipientSpendPkHex.toLowerCase());
          if (
            entry &&
            entry.channelSsHex.toLowerCase() === recipientChanSsHex.toLowerCase() &&
            entry.nextCounter > usedCounter
          ) {
            return true;
          }
          return hasActiveContactCounterClaim({
            storage: sharedClaimStorage,
            epoch: liveEpoch,
            spendPkHex: recipientSpendPkHex,
            channelSsHex: recipientChanSsHex,
            counter: usedCounter,
            excludeOpId: opId,
          });
        };

        const releaseEstablishedClaim = () => {
          if (!claimExistsOnDisk || recipientStr.length === 0 || !reusedSavedChannel) return;
          claimExistsOnDisk = false;
          releaseClaimInFinally = false;
          releaseContactCounterClaim({
            storage: sharedClaimStorage,
            epoch: sendOpEpoch,
            spendPkHex: recipientSpendPkHex,
            channelSsHex: recipientChanSsHex,
            counter: usedCounter,
            opId,
          });
        };

        if (recipientStr.length > 0 && reusedSavedChannel) {
          const previewBook = ContactChannelBook.fromJSON(sendContactBook.toJSON());
          previewBook.advanceCounter(recipientSpendPkHex);
          const previewEntryBase = previewBook.get(recipientSpendPkHex);
          const previewEntry: ContactChannelLike | null = previewEntryBase
            ? { ...previewEntryBase, unconfirmedGap: prevChannelUnconfirmedGap + 1 }
            : null;
          contactOnlyReserveBytes = previewEntry
            ? contactItemKey(sendOpEpoch, recipientSpendPkHex, previewEntry.nextCounter, recipientChanSsHex).length +
              JSON.stringify(previewEntry).length +
              128
            : 2048;
          const floorReserveBytes =
            contactFloorKey(recipientSpendPkHex, recipientChanSsHex).length + 160;
          const claim = acquireContactCounterClaim({
            storage: sharedClaimStorage,
            epoch: sendOpEpoch,
            spendPkHex: recipientSpendPkHex,
            channelSsHex: recipientChanSsHex,
            counter: usedCounter,
            opId,
            reserveBytes: contactOnlyReserveBytes + floorReserveBytes,
          });
          if (!claim.acquired) {
            abortedForEdit = true;
            setLiveStatus(
              claim.reason === "claimed_by_other"
                ? "Another tab is currently sending to this contact — wait a moment and click Send again."
                : claim.reason === "storage_full"
                  ? "Browser storage is full — free storage space before sending to a saved contact so payment counters stay synchronized."
                  : "Another tab already used this contact payment counter — click Send again to use the next counter.",
            );
            return;
          }
          claimExistsOnDisk = true;
          releaseClaimInFinally = true;
        }

        const commitPreBroadcastFloor = (confirmedOnChain = false, provisional = false): boolean => {
          if (recipientStr.length === 0 || !reusedSavedChannel) return true;
          const targetGap = confirmedOnChain ? 0 : prevChannelUnconfirmedGap + 1;
          let fl = advanceContactChannelFloor({
            storage: sharedClaimStorage,
            spendPkHex: recipientSpendPkHex,
            channelSsHex: recipientChanSsHex,
            nextCounter: usedCounter + 1,
            unconfirmedGap: targetGap,
            opId,
            provisional,
          });
          if (!fl.persisted && claimExistsOnDisk) {
            shrinkContactCounterClaimForCommit({
              storage: sharedClaimStorage,
              epoch: sendOpEpoch,
              spendPkHex: recipientSpendPkHex,
              channelSsHex: recipientChanSsHex,
              counter: usedCounter,
              opId,
              keepPadBytes: contactOnlyReserveBytes,
            });
            fl = advanceContactChannelFloor({
              storage: sharedClaimStorage,
              spendPkHex: recipientSpendPkHex,
              channelSsHex: recipientChanSsHex,
              nextCounter: usedCounter + 1,
              unconfirmedGap: targetGap,
              opId,
              provisional,
            });
          }
          if (!fl.persisted && claimExistsOnDisk) {
            shrinkContactCounterClaimForCommit({
              storage: sharedClaimStorage,
              epoch: sendOpEpoch,
              spendPkHex: recipientSpendPkHex,
              channelSsHex: recipientChanSsHex,
              counter: usedCounter,
              opId,
              keepPadBytes: 0,
            });
            fl = advanceContactChannelFloor({
              storage: sharedClaimStorage,
              spendPkHex: recipientSpendPkHex,
              channelSsHex: recipientChanSsHex,
              nextCounter: usedCounter + 1,
              unconfirmedGap: targetGap,
              opId,
              provisional,
            });
          }
          if (fl.persisted) didWriteContactState = true;
          return fl.persisted;
        };

        const persistEstablishedCounter = (confirmedOnChain: boolean) => {
          if (recipientStr.length === 0 || !reusedSavedChannel) return;
          if (establishedCounterAdvanced && (!confirmedOnChain || establishedCounterConfirmedPersisted)) return;
          establishedCounterAdvanced = true;
          // Seal the permanent non-expiring floor (`provisional: false`) FIRST!
          const floorOk = commitPreBroadcastFloor(confirmedOnChain, false);
          const draftBook = ContactChannelBook.fromJSON(sendContactBook.toJSON());
          draftBook.advanceCounter(recipientSpendPkHex);
          const updatedBase = draftBook.get(recipientSpendPkHex);
          if (!updatedBase) return;
          const updatedEntry: ContactChannelLike = {
            ...updatedBase,
            unconfirmedGap: confirmedOnChain ? 0 : prevChannelUnconfirmedGap + 1,
          };
          const persistStorage = activeStorage();
          let savedContacts = saveContactsForEpoch({
            storage: persistStorage,
            epoch: sendOpEpoch,
            memoryContacts: contactBookRef.current.toJSON(),
            updates: [updatedEntry],
          });
          if (persistStorage && !savedContacts.persisted && claimExistsOnDisk) {
            // Shrink the padded claim IN-PLACE (freeing the exact reserved bytes while keeping the claim
            // 100% active & locked on disk!) and immediately retry persisting the advanced counter!
            shrinkContactCounterClaimForCommit({
              storage: sharedClaimStorage,
              epoch: sendOpEpoch,
              spendPkHex: recipientSpendPkHex,
              channelSsHex: recipientChanSsHex,
              counter: usedCounter,
              opId,
              keepPadBytes: 0,
            });
            savedContacts = saveContactsForEpoch({
              storage: persistStorage,
              epoch: sendOpEpoch,
              memoryContacts: contactBookRef.current.toJSON(),
              updates: [updatedEntry],
            });
          }
          const diskPersisted = Boolean(persistStorage) && savedContacts.persisted;
          const liveFloorAfter = readContactChannelFloor(
            sharedClaimStorage,
            recipientSpendPkHex,
            recipientChanSsHex,
          );
          const floorVerifiedOnDisk = Boolean(
            floorOk || (liveFloorAfter && liveFloorAfter.minNextCounter >= usedCounter + 1),
          );
          if (diskPersisted) {
            didWriteContactState = true;
            if (confirmedOnChain) establishedCounterConfirmedPersisted = true;
            if (floorVerifiedOnDisk) {
              releaseEstablishedClaim();
            } else {
              // Wallet switched or floor couldn't be written — verify the contact itself is in live disk epoch before releasing claim!
              const liveNowEp = sharedClaimStorage?.getItem("audren_demo_pending_op_v2_epoch") ?? "";
              const liveNowContacts = readContactsForEpoch(sharedClaimStorage, liveNowEp, {
                includeProvisionalFloors: false,
                includeProvisionalForSpendPkHex: recipientSpendPkHex,
              });
              const liveMatch = liveNowContacts.find(
                (c) =>
                  c.spendPkHex.toLowerCase() === recipientSpendPkHex.toLowerCase() &&
                  c.channelSsHex.toLowerCase() === recipientChanSsHex.toLowerCase() &&
                  c.nextCounter >= usedCounter + 1,
              );
              if (liveMatch) {
                releaseEstablishedClaim();
              } else {
                if (claimExistsOnDisk) {
                  shrinkContactCounterClaimForCommit({
                    storage: sharedClaimStorage,
                    epoch: sendOpEpoch,
                    spendPkHex: recipientSpendPkHex,
                    channelSsHex: recipientChanSsHex,
                    counter: usedCounter,
                    opId,
                    keepPadBytes: 0,
                  });
                }
                releaseClaimInFinally = false;
              }
            }
          } else {
            // Full contact record could not be persisted (quota still exhausted or session-only mode):
            // mark `pendingCatchUpContactRef` so Restore retries saving it, surface a durable warning,
            // and release the temporary claim ONLY if the permanent non-expiring floor already protects `usedCounter`!
            pendingCatchUpContactRef.current = true;
            if (floorVerifiedOnDisk) {
              releaseEstablishedClaim();
            } else {
              if (claimExistsOnDisk) {
                shrinkContactCounterClaimForCommit({
                  storage: sharedClaimStorage,
                  epoch: sendOpEpoch,
                  spendPkHex: recipientSpendPkHex,
                  channelSsHex: recipientChanSsHex,
                  counter: usedCounter,
                  opId,
                  keepPadBytes: 0,
                });
              }
              releaseClaimInFinally = false;
            }
            if (persistStorage) {
              sendQuotaWarning =
                "Warning: browser storage is full so this contact's updated record could not be saved to disk (the payment counter remains protected locally). Free storage space and restore/retry to save full contact metadata.";
              setLiveError(sendQuotaWarning);
            }
          }
          if (savedContacts.epochChanged) {
            syncTabStateToEpoch(savedContacts.epoch, undefined, savedContacts.contacts);
          } else {
            const mergedBook = ContactChannelBook.fromJSON(
              applyContactFloors(sharedClaimStorage, savedContacts.contacts, { includeProvisional: false }),
            );
            contactBookRef.current = mergedBook;
            setContactBook(mergedBook);
          }
        };

        try {
          setLiveStatus("Generating post-quantum proof locally in your browser…");
          const { prover } = await loadVerifiedProver();
          if (sendIntentRevRef.current !== clickedSendRev) {
            abortedForEdit = true;
            setLiveStatus("Inputs changed before proving — nothing was submitted. Review your details and try again.");
            return;
          }
          const proved = prover.prove({
            mode: SW_MODE.SW128_DB,
            spendSk: wallet.spendSk,
            txAssetId: assetId,
            cmRoot: validLiveSync.gma.cmTree.root(),
            inputs: [
              {
                eph: in0.eph,
                amount: in0.amount,
                blind4: in0.blind4,
                leafIdx: in0.leafIdx,
                merkleSiblings: validLiveSync.gma.cmTree.path(in0.leafIdx),
                isDummy: false,
              },
              in1
                ? {
                    eph: in1.eph,
                    amount: in1.amount,
                    blind4: in1.blind4,
                    leafIdx: in1.leafIdx,
                    merkleSiblings: validLiveSync.gma.cmTree.path(in1.leafIdx),
                    isDummy: false,
                  }
                : randomDummyInput(),
            ],
            outputs: [
              { recipientPk: e0.stealth, amount: out0, blind: e0.rawBlind },
              { recipientPk: e1.stealth, amount: out1, blind: e1.rawBlind },
              { recipientPk: wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
            ],
            pubOut: 0n,
            fee: feeAmt,
            ctxHash,
          });

          const nf0b = proved.pubInputsBytes.subarray(32, 64);
          const nf1b = proved.pubInputsBytes.subarray(64, 96);
          const [w0, w1] = validLiveSync.gma.imt.preparePair(nf0b, nf1b);
          const pid = AUDREN.programId;
          const vaultAta = associatedTokenAddress(vaultAuthPda(pid).address, sendMint, sendDesc.tokenProgram).address;
          const fmtAmt = formatTokenAmount(out1, sendDecimals, sendDecimals);

          persistedPendingOp = {
            operationId: opId,
            cluster,
            kind: "transact",
            label: recipientStr.length > 0 ? `Private payment (${fmtAmt} ${sendDesc.symbol})` : `Private split (${fmtAmt} ${sendDesc.symbol})`,
            mint: sendMint,
            amountAtomic: out1.toString(),
            destination: recipientStr || undefined,
            gatewayUrl: isDirect ? "direct" : activeGatewayUrl,
            nullifier0Hex: bytesToHex(nf0b),
            nullifier1Hex: bytesToHex(nf1b),
            status: "uploading",
            signatures: [],
            createdAtMs: Date.now(),
            updatedAtMs: Date.now(),
          };
          if (hasActiveWalletSwitched(seedHex)) {
            abortedForEdit = true;
            setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
            return;
          }
          sendOpEpoch = journalEpochRef.current;
          upsertPendingOp(persistedPendingOp, sendOpEpoch);
          if (hasActiveWalletSwitched(seedHex)) {
            abortedForEdit = true;
            setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
            return;
          }

          let finalSignature = "";
          let signatures: string[] = [];
          let slot: number | undefined;
          let status: "confirmed" | "submitted" = "confirmed";

          if (isDirect) {
            const directRes = await runWithDirectV1Signer(
              rpc,
              0,
              ({ signer: v1Signer, bufferSeed, onBufferAllocated, onTicketMinted }) =>
                executeDirectSelfPayVault({
                  rpc,
                  signer: v1Signer,
                  kind: "transact",
                  mode: SW_MODE.SW128_DB,
                  proofBytes: proved.proofBytes,
                  pubInputsBytes: proved.pubInputsBytes,
                  auxBytes: auxKem,
                  programId: pid,
                  bufferSeed,
                  onBufferAllocated: (addr) => {
                    onBufferAllocated(addr);
                    // Require the permanent non-expiring floor to persist on disk BEFORE broadcasting settlement!
                    // If browser storage is completely full (even after shrinking the claim), abort cleanly before
                    // broadcasting so `runWithDirectV1Signer`'s `finally` reclaims the temporary buffer & SOL!
                    if (recipientStr.length > 0 && reusedSavedChannel) {
                      if (!commitPreBroadcastFloor(false, false)) {
                        const floorAbortErr = new Error(
                          "Browser storage is full — aborted before broadcasting private settlement so payment counters stay synchronized. Free storage space and try again.",
                        ) as Error & { __audrenPreBroadcastAborted?: boolean };
                        floorAbortErr.__audrenPreBroadcastAborted = true;
                        throw floorAbortErr;
                      }
                      persistEstablishedCounter(false);
                    }
                  },
                  onTicketMinted,
                  onProgress: (msg) => setLiveStatus(msg),
                  buildSettlementIx: ({ payer, bufferAddress, ticketAddress }) =>
                    createTransactIx({
                      executor: payer,
                      ticket: ticketAddress,
                      ticketOwner: payer,
                      ledgerSeq: validLiveSync.ledgerPageSeq,
                      buffer: nKem > 0 ? bufferAddress : undefined,
                      kemSeq: nKem > 0 ? validLiveSync.kemPageSeq : undefined,
                      nOut: 2,
                      nKem,
                      flags: TX_FLAGS.NEXT_LEDGER | (nKem > 0 ? TX_FLAGS.NEXT_KEM : 0),
                      memos,
                      imtWitness0: w0,
                      imtWitness1: w1,
                      programId: pid,
                    }),
                }),
              () =>
                sendIntentRevRef.current !== clickedSendRev ||
                hasActiveWalletSwitched(seedHex) ||
                hasContactCounterConflict(),
            );
            finalSignature = directRes.finalSignature;
            signatures = directRes.signatures;
            slot = directRes.slot;
            if (recipientStr.length > 0 && reusedSavedChannel) {
              persistEstablishedCounter(true);
            }
          } else {
            if (hasContactCounterConflict()) {
              abortedForEdit = true;
              upsertPendingOp({ ...persistedPendingOp, status: "cancelled_local", updatedAtMs: Date.now() }, sendOpEpoch);
              setLiveStatus("Another tab is sending or already used this contact counter — wait a moment and click Send again.");
              return;
            }
            // Write the permanent non-expiring counter floor (`provisional: true`) to disk BEFORE broadcasting to the Gateway!
            // If the tab crashes, reloads, or switches wallets mid-relay, `usedCounter` is permanently protected forever;
            // ONLY a definite pre-broadcast refusal (`isDefiniteGatewayPreBroadcastRefusal`) rolls it back without poisoning peers!
            if (recipientStr.length > 0 && reusedSavedChannel) {
              if (!commitPreBroadcastFloor(false, true)) {
                abortedForEdit = true;
                upsertPendingOp({ ...persistedPendingOp, status: "cancelled_local", updatedAtMs: Date.now() }, sendOpEpoch);
                setLiveStatus(
                  "Browser storage is full — free storage space before sending to a saved contact so payment counters stay synchronized.",
                );
                return;
              }
            }
            const txIx = createTransactIx({
              executor: feePayerAddr,
              ticket: feePayerAddr,
              ticketOwner: feePayerAddr,
              ledgerSeq: validLiveSync.ledgerPageSeq,
              buffer: nKem > 0 ? feePayerAddr : undefined,
              kemSeq: nKem > 0 ? validLiveSync.kemPageSeq : undefined,
              nOut: 2,
              nKem,
              flags:
                (hasFee ? TX_FLAGS.HAS_FEE : 0) |
                TX_FLAGS.NEXT_LEDGER |
                (nKem > 0 ? TX_FLAGS.NEXT_KEM : 0) |
                TX_FLAGS.KEEP_BUFFER_OPEN,
              memos,
              imtWitness0: w0,
              imtWitness1: w1,
              feeAccounts: hasFee
                ? { vaultAta, mint: sendMint, feeAta: feeAta!, tokenProgram: sendDesc.tokenProgram }
                : undefined,
              programId: pid,
            });
            setLiveStatus(`Submitting via ${activeGatewayHost}…`);
            try {
              const res = await gw!.relayVault({
                operationId: opId,
                quoteId,
                kind: "transact",
                mode: SW_MODE.SW128_DB,
                proofBase64: bytesToBase64(proved.proofBytes),
                pubInputsBase64: bytesToBase64(proved.pubInputsBytes),
                auxBase64: auxKem ? bytesToBase64(auxKem) : undefined,
                settlementIxBase64: bytesToBase64(txIx.data),
                settlementAccounts: txIx.keys,
                ticketAccountIndex: 2,
                bufferAccountIndex: nKem > 0 ? 7 : undefined,
                computeUnitLimit: 350_000,
              });
              finalSignature = res.finalSignature ?? res.signatures[res.signatures.length - 1] ?? "";
              signatures = res.signatures;
              slot = res.slot;
              status = res.status === "confirmed" ? "confirmed" : "submitted";
              if (recipientStr.length > 0 && reusedSavedChannel) {
                persistEstablishedCounter(status === "confirmed");
              }
            } catch (relayErr) {
              if (isDefiniteGatewayPreBroadcastRefusal(relayErr)) {
                // Confirmed pre-broadcast refusal ->
                // 1) Revert ONLY our owned provisional floor (`0` counters burned!),
                // 2) Release our padded claim IMMEDIATELY so tight storage quota has room to persist `cancelled_local`,
                // 3) Mark `persistedPendingOp` as `cancelled_local` (even across a same-seed epoch flip!).
                if (recipientStr.length > 0 && reusedSavedChannel) {
                  revertContactChannelFloorIfOwned({
                    storage: sharedClaimStorage,
                    spendPkHex: recipientSpendPkHex,
                    channelSsHex: recipientChanSsHex,
                    expectedNextCounter: usedCounter + 1,
                    revertToCounter: usedCounter,
                    revertGap: prevChannelUnconfirmedGap,
                    opId,
                  });
                  releaseEstablishedClaim();
                }
                if (persistedPendingOp) {
                  upsertPendingOp(
                    { ...persistedPendingOp, status: "cancelled_local", updatedAtMs: Date.now() },
                    sendOpEpoch,
                  );
                }
              } else if (recipientStr.length > 0 && reusedSavedChannel) {
                persistEstablishedCounter(false);
              }
              throw relayErr;
            }
          }

          // Record completion in pending-ops journal + receipts FIRST so a storage-quota error on contact caching
          // can NEVER leave a confirmed Send stuck as `uploading`!
          upsertPendingOp(
            {
              operationId: opId,
              cluster,
              kind: "transact",
              label: recipientStr.length > 0 ? `Private payment (${fmtAmt} ${sendDesc.symbol})` : `Private split (${fmtAmt} ${sendDesc.symbol})`,
              mint: sendMint,
              amountAtomic: out1.toString(),
              destination: recipientStr || undefined,
              gatewayUrl: isDirect ? "direct" : activeGatewayUrl,
              nullifier0Hex: bytesToHex(nf0b),
              nullifier1Hex: bytesToHex(nf1b),
              status,
              signatures,
              finalSignature,
              slot,
              createdAtMs: persistedPendingOp.createdAtMs,
              updatedAtMs: Date.now(),
            },
            sendOpEpoch,
          );
          recordReceipt(
            {
              label:
                recipientStr.length > 0
                  ? `Private pay ${fmtAmt} ${sendDesc.symbol}${reusedSavedChannel ? " (saved contact)" : ""}`
                  : `Private split ${fmtAmt} ${sendDesc.symbol} (${signatures.length} txs)`,
              sig: finalSignature,
              cluster,
              status,
              kind: "transact",
              mint: sendMint,
              amountAtomic: out1.toString(),
            },
            sendOpEpoch,
          );

          if (recipientStr.length > 0) {
            if (reusedSavedChannel) {
              persistEstablishedCounter(status === "confirmed");
            } else if (status === "confirmed") {
              // Persist a brand-new first-contact X-Wing channel STRICTLY after settlement confirms on Solana,
              // never on unconfirmed `submitted` / `in_progress` responses!
              advanceContactChannelFloor({
                storage: sharedClaimStorage,
                spendPkHex: recipientSpendPkHex,
                channelSsHex: recipientChanSsHex,
                nextCounter: 1,
                unconfirmedGap: 0,
              });
              const draftBook = ContactChannelBook.fromJSON(sendContactBook.toJSON());
              draftBook.save({
                spendPkHex: recipientSpendPkHex,
                channelSs: recipientChanSs,
                nextCounter: 1,
                epoch: usedChannelEpoch,
                seedRecoverable: true,
                address: recipientStr,
              });
              const updatedBase = draftBook.get(recipientSpendPkHex);
              const updatedEntry: ContactChannelLike | undefined = updatedBase
                ? { ...updatedBase, unconfirmedGap: 0 }
                : undefined;
              const savedContacts = saveContactsForEpoch({
                storage: activeStorage(),
                epoch: sendOpEpoch,
                memoryContacts: contactBookRef.current.toJSON(),
                updates: updatedEntry ? [updatedEntry] : [],
              });
              didWriteContactState = true;
              if (savedContacts.epochChanged) {
                syncTabStateToEpoch(savedContacts.epoch, undefined, savedContacts.contacts);
              } else {
                const mergedBook = ContactChannelBook.fromJSON(
                  applyContactFloors(sharedClaimStorage, savedContacts.contacts, { includeProvisional: false }),
                );
                contactBookRef.current = mergedBook;
                setContactBook(mergedBook);
              }
            }
          }
          if (status !== "confirmed") {
            setLiveStatus(`Submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
            return;
          }
          setLiveStatus("Confirmed! Updating shielded balance…");
          await syncLiveCluster(cluster, {
            expectedMinBundleIdx: validLiveSync.nextBundleIdx + 1n,
            expectedSpentNfHex: bytesToHex(digestToBytes(nf0)),
            preserveError: Boolean(sendQuotaWarning),
          });
          setLiveStatus(
            `Private transfer confirmed in slot ${slot}.${out0 > 0n ? ` Private change (${formatTokenAmount(out0, sendDecimals, sendDecimals)} ${sendDesc.symbol}) returned to your Vault.` : ""}`,
          );
        } finally {
          if (releaseClaimInFinally) releaseEstablishedClaim();
        }
      };

      if (lockSpendPkHex) {
        const lockRes = await withContactChannelLock({
          spendPkHex: lockSpendPkHex,
          fn: async () => {
            // Yield 1 macrotask so any buffered Chrome/WebKit storage IPC arrives before reading `localStorage`.
            await new Promise((r) => setTimeout(r, 0));
            try {
              await executeSendFlow();
            } finally {
              if (didWriteContactState) {
                // Allow Chromium Mojo `localStorage` IPC to flush to sibling renderer processes before releasing the lock.
                await new Promise((r) => setTimeout(r, 40));
              }
            }
          },
        });
        if (!lockRes.acquired) {
          abortedForEdit = true;
          setLiveStatus("Another tab is currently sending to this contact — wait a moment and click Send again.");
          return;
        }
      } else {
        await executeSendFlow();
      }
    } catch (err) {
      const isIntentAbort = Boolean(
        err !== null &&
          typeof err === "object" &&
          (err as { __audrenIntentAborted?: boolean }).__audrenIntentAborted === true,
      );
      const isDefinitePreBroadcastReject = Boolean(
        err !== null &&
          typeof err === "object" &&
          ((err as { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected === true ||
            (err as { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted === true),
      );
      const opToCancel = persistedPendingOp as PendingOperationRecord | null;
      if ((isIntentAbort || isDefinitePreBroadcastReject) && opToCancel) {
        upsertPendingOp({ ...opToCancel, status: "cancelled_local", updatedAtMs: Date.now() }, sendOpEpoch);
      }
      if (isIntentAbort) {
        abortedForEdit = true;
        const cleanupIncomplete = Boolean(
          err !== null &&
            typeof err === "object" &&
            (err as { __audrenCleanupIncomplete?: boolean }).__audrenCleanupIncomplete === true,
        );
        if (!cleanupIncomplete) {
          setLiveError(null);
          setLiveStatus(err instanceof Error ? err.message : "Inputs changed before wallet approval — nothing was submitted.");
        } else {
          setLiveStatus(
            "Inputs changed before submitting proof — proof was not submitted; use the recovery banner above to reclaim your temporary SOL deposit.",
          );
        }
      } else {
        clickFailed = true;
        const explained = explainAudrenError(err);
        setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
        setLiveStatus(null);
      }
    } finally {
      txBusyRef.current = false;
      if (sendOwnedSeq !== null && sendQuoteSeqRef.current === sendOwnedSeq) {
        setQuotingFee(false);
      }
      if (
        abortedForEdit ||
        sendIntentRevRef.current !== clickedSendRev ||
        (clickFailed && (!activeSendFeePreview || sendPreviewInvalidated))
      ) {
        setQuoteRefreshTick((t) => t + 1);
      }
      setTxBusy(false);
    }
  }

  async function handleFullExit() {
    if (!wallet || !validLiveSync) {
      setLiveError("Waiting for live pool sync.");
      return;
    }
    const exitMint = activeMint;
    const exitDesc = activeDescriptor;
    const exitDecimals = exitDesc.decimals;
    const exitNotes = activeNotes;
    if (exitNotes.length === 0) {
      setLiveError(`No spendable shielded ${exitDesc.symbol} note found in this vault yet.`);
      return;
    }
    if (submissionMode === "custom" && !customGatewayUrlValid) {
      setLiveError("Enter a valid https:// (or http://localhost) custom gateway URL under Submission route.");
      return;
    }
    const dst = (exitDestInput.trim() || connectedPubkey || "").trim();
    if (!dst) {
      setLiveError("Enter a destination Solana address (works even for a fresh wallet with 0 SOL).");
      return;
    }
    if (isValidAudrenAddress(dst) || (dst.length > 44 && /^aud(?:pq)?1/i.test(dst))) {
      setLiveError("That looks like a private Audren address — switch to the Send tab for private recipient payments.");
      return;
    }
    if (!isValidSolanaPubkey(dst)) {
      setLiveError("Enter a valid 32-byte Base58 destination Solana address.");
      return;
    }
    txBusyRef.current = true;
    setTxBusy(true);
    setLiveError(null);
    const isDirect = submissionMode === "direct";
    setLiveStatus(isDirect ? "Planning direct self-pay withdrawal…" : `Planning payout & quoting fee from ${activeGatewayHost}…`);
    const opId = createOperationId("exit");
    const clickedExitRev = exitIntentRevRef.current;
    let exitOwnedSeq: number | null = ++exitQuoteSeqRef.current;
    let abortedForEdit = false;
    let clickFailed = false;
    let exitPreviewInvalidated = false;
    let persistedPendingOp: PendingOperationRecord | null = null;
    // Capture the operation epoch BEFORE any async RPC/proving work so a pre-restore click
    // can NEVER cross into a backup restored during preparation!
    let exitOpEpoch = adoptLatestJournalEpoch();
    if (seedHexRef.current.toLowerCase() !== seedHex.toLowerCase()) {
      txBusyRef.current = false;
      setTxBusy(false);
      setLiveStatus("Another browser tab switched wallets — syncing the active wallet now. Review your balance and try again.");
      return;
    }
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const pid = AUDREN.programId;
      const assetId = deriveAssetIdKb(exitMint);
      const unwrapSol = exitMint === WSOL_MINT;
      const requestedAtomic = exitAmountInput.trim() ? parseStrictWebAmount(exitAmountInput, exitDecimals) : null;
      if (requestedAtomic !== null && requestedAtomic <= 0n) {
        throw new Error(`Enter a valid ${exitDesc.symbol} amount greater than 0.`);
      }

      // Refresh live on-chain pool pause state, shielded notes (incremental gMA sync), Token-2022 transfer-fee config,
      // AND both [destAta, escrowInAta] in parallel BEFORE deciding whether the preview quote may be reused!
      let destAta = unwrapSol ? dst : associatedTokenAddress(dst, exitMint, exitDesc.tokenProgram).address;
      let escrowInAta = unwrapSol
        ? ""
        : associatedTokenAddress(escrowPda(pid, 0).address, exitMint, exitDesc.tokenProgram).address;
      const prevCursor =
        syncCursorRef.current &&
        syncMetaRef.current &&
        syncMetaRef.current.cluster === cluster &&
        syncMetaRef.current.programId === pid
          ? syncCursorRef.current
          : null;
      const isImmutableExitMint =
        unwrapSol || getWellKnownTokens(cluster).some((t) => t.mint === exitMint);
      const shouldRefreshMintDesc =
        !unwrapSol && (!isImmutableExitMint || exitDesc.isToken2022 || Boolean(exitDesc.transferFeeEpochUnknown));
      const [freshSynced, initialAtaAccs, liveMintDesc] = await Promise.all([
        GmaLedgerState.syncIncrementalFromRpc(prevCursor, rpc, pid, "confirmed"),
        !unwrapSol ? rpc.getMultipleAccountsRich([destAta, escrowInAta], "confirmed") : Promise.resolve(null),
        shouldRefreshMintDesc ? rpc.getMintDescriptor(exitMint, cluster) : Promise.resolve(exitDesc),
      ]);
      syncCursorRef.current = freshSynced;
      syncMetaRef.current = { cluster, programId: pid };
      const freshGma = freshSynced.ledger;
      const freshLedgerPageSeq = freshSynced.ledgerPageSeq;
      const freshPauseState =
        freshSynced.poolData.length > POOL_OFF.PAUSED ? freshSynced.poolData[POOL_OFF.PAUSED] : 0;
      const freshDesc = liveMintDesc;
      if (exitIntentRevRef.current !== clickedExitRev) {
        abortedForEdit = true;
        setLiveStatus("Inputs changed while preparing withdrawal — nothing was submitted. Review your details and try again.");
        return;
      }
      if (freshDesc !== exitDesc) {
        setMintRegistry((prev) => ({ ...prev, [exitMint]: freshDesc }));
      }
      if (freshDesc.unsupportedReason) {
        throw new Error(freshDesc.unsupportedReason);
      }
      if (freshDesc.decimals !== exitDecimals || freshDesc.tokenProgram !== exitDesc.tokenProgram) {
        exitPreviewInvalidated = true;
        clickFailed = true;
        setResolvedExitPreview(null);
        setLiveError(
          `Live on-chain mint metadata updated for ${freshDesc.symbol} (${freshDesc.decimals !== exitDecimals ? `decimals ${exitDecimals} → ${freshDesc.decimals}` : "token program updated"}). Review the updated withdrawal amount and click Withdraw again to confirm.`,
        );
        setLiveStatus("Mint decimals/program refreshed — review the exact amount below, then click Withdraw again to confirm.");
        return;
      }
      const ataAccs = initialAtaAccs;
      const finalDecimals = freshDesc.decimals;
      const finalRequestedAtomic = requestedAtomic;

      // Recover across the FULL tracked mint + Classic SPL card-mint sets (matching `syncLiveCluster`) so:
      // 1) mixed wallets (SOL + SPL/T22) never misattribute WSOL notes to `exitMint` or duplicate SOL in state, and
      // 2) SOL rent notes swept from non-SOL Classic SPL Spending Cards remain recoverable on refresh!
      const recoveryMints = Array.from(
        new Set([...validLiveSync.allMints, ...Object.keys(mintRegistry), ...customMints, exitMint]),
      );
      const recoveryClassicSplMints = Array.from(
        new Set([
          ...validLiveSync.classicSplMints,
          ...Object.values(mintRegistry)
            .filter((d) => !d.isToken2022 && d.tokenProgram === SPL_TOKEN_PROGRAM_ID)
            .map((d) => d.mint),
          ...(freshDesc.isToken2022 ? [] : [exitMint]),
        ]),
      ).filter((m) => !(freshDesc.isToken2022 && m === exitMint));

      const freshRec = wallet.recoverAllFromGma(freshGma, recoveryMints, 16, 0, recoveryClassicSplMints);
      const freshExitNotes = filterNotesByMint(freshRec.unspent, exitMint);
      const freshNotesKey = formatWithdrawalNotesKey(freshExitNotes);
      const freshTransferFeeKey = formatTransferFeeKey({
        hasTransferFee: freshDesc.hasTransferFee,
        transferFeeBps: freshDesc.transferFeeBps,
        transferFeeMax: freshDesc.transferFeeMax,
        transferFeeEpochUnknown: freshDesc.transferFeeEpochUnknown,
      });

      if (
        freshNotesKey !== currentExitNotesKey ||
        freshPauseState !== validLiveSync.poolPauseState ||
        freshTransferFeeKey !== currentExitTransferFeeKey
      ) {
        exitPreviewInvalidated = true;
      }

      if (
        freshPauseState !== validLiveSync.poolPauseState ||
        freshSynced.nextBundleIdx !== validLiveSync.nextBundleIdx ||
        freshNotesKey !== currentExitNotesKey
      ) {
        setLiveSync({
          ...validLiveSync,
          gma: freshGma,
          nextBundleIdx: freshSynced.nextBundleIdx,
          ledgerPageSeq: freshLedgerPageSeq,
          kemPageSeq: freshSynced.kemPageSeq,
          cmRootHex: bytesToHex(freshGma.cmTree.rootBytes()),
          nfRootHex: bytesToHex(freshGma.imt.root()),
          poolPauseState: freshPauseState,
          notes: freshRec.unspent,
          channels: freshRec.channels,
          unknownMintHintsCount: freshRec.unknownMintHints.length,
          allMints: recoveryMints,
          classicSplMints: recoveryClassicSplMints,
        });
      }

      if (freshExitNotes.length === 0) {
        throw new Error(
          `No unspent shielded ${freshDesc.symbol} notes remain on-chain after refreshing pool state.`,
        );
      }
      const targetAmt = finalRequestedAtomic ?? defaultFullExitTarget(freshExitNotes);
      if (targetAmt === null || targetAmt <= 0n) {
        throw new Error(
          `No unspent shielded ${freshDesc.symbol} notes remain on-chain after refreshing pool state.`,
        );
      }
      const dstAtaMissing = !unwrapSol && ataAccs !== null && ataAccs[0] === null;
      const escrowAtaMissing = !unwrapSol && ataAccs !== null && ataAccs[1] === null;

      let gw: AudrenGatewayClient | null = null;
      let feePayerAddr = connectedPubkey ?? "";
      if (!isDirect) {
        gw = new AudrenGatewayClient(activeGatewayUrl);
        const info = await gw.info();
        if (exitIntentRevRef.current !== clickedExitRev) {
          abortedForEdit = true;
          setLiveStatus("Inputs changed while preparing withdrawal — nothing was submitted. Review your details and try again.");
          return;
        }
        feePayerAddr = info.feePayer;
      }

      const freshCtx: WithdrawalPreviewContext = {
        mint: exitMint,
        targetAmt,
        dstOwner: dst,
        gatewayUrl: isDirect ? "direct" : activeGatewayUrl,
        dstAtaMissing,
        escrowAtaMissing,
        notesKey: freshNotesKey,
        poolPauseState: freshPauseState,
        transferFeeKey: freshTransferFeeKey,
        decimals: freshDesc.decimals,
        tokenProgram: freshDesc.tokenProgram,
      };

      // Reuse the displayed preview quote ONLY when fresh on-chain notes, pool pause state, Token-2022 fee config,
      // and [destAta, escrowInAta] match 100% AND the preview quote still has >= 15s left before expiry!
      const canReuseDisplayedQuote = canReuseWithdrawalPreview({
        preview: activeExitPreviewRecord,
        fresh: freshCtx,
        isDirect,
      });

      const resolved = canReuseDisplayedQuote
        ? activeExitPreviewRecord!.plan
        : await resolveWithdrawalPlan({
            mint: exitMint,
            targetAmt,
            notes: freshExitNotes,
            poolPauseState: freshPauseState,
            isDirect,
            hasTransferFee: freshDesc.hasTransferFee,
            transferFeeBps: freshDesc.transferFeeBps,
            transferFeeMax: freshDesc.transferFeeMax,
            transferFeeEpochUnknown: freshDesc.transferFeeEpochUnknown,
            fetchQuote: gw
              ? async (op) => {
                  const q = await gw!.quote({
                    operation: op,
                    mint: exitMint,
                    createRecipientAta: dstAtaMissing,
                    createEscrowAta: op === "swap" && escrowAtaMissing,
                  });
                  const parsedExitFee = BigInt(q.totalFeeAtomic);
                  if (q.pricingMode === "subsidized" && parsedExitFee > 0n) {
                    throw new Error("Gateway returned an invalid subsidized quote with a non-zero fee.");
                  }
                  return {
                    operation: op,
                    feeAmt: parsedExitFee,
                    feeAta: q.feeAta,
                    quoteId: q.quoteId,
                    ataRentLam: BigInt(q.ataCreationRentLamports ?? "0"),
                    expiresAtMs: q.expiresAtMs,
                    quotedAtMs: Date.now(),
                    pricingMode: (parsedExitFee === 0n ? "subsidized" : "cost-recovery") as "cost-recovery" | "subsidized",
                    pricingSource: q.pricingSource,
                  };
                }
              : undefined,
          });

      // Compare freshly resolved payout terms (including selected notes!) against the displayed preview BEFORE proving or submitting!
      const execCheck = verifyWithdrawalExecutionPlan({
        previewPlan: activeExitPlan,
        freshPlan: resolved,
        isDirect,
        expectedTargetAmt: currentExitTargetAmt,
        format: { decimals: finalDecimals, symbol: freshDesc.symbol },
        nowMs: Date.now(),
      });
      if (exitIntentRevRef.current !== clickedExitRev) {
        abortedForEdit = true;
        setLiveStatus("Inputs changed while fetching quote — nothing was submitted. Review your details and try again.");
        return;
      }
      if (execCheck.status === "blocked") {
        exitOwnedSeq = ++exitQuoteSeqRef.current;
        setQuotingFee(false);
        setQuoteError(null);
        setResolvedExitPreview({ ...freshCtx, plan: execCheck.plan });
        throw new Error(execCheck.reason);
      }
      if (execCheck.status === "reconfirm") {
        exitOwnedSeq = ++exitQuoteSeqRef.current;
        setQuotingFee(false);
        setQuoteError(null);
        setResolvedExitPreview({ ...freshCtx, plan: execCheck.freshPlan });
        setLiveError(execCheck.reason);
        setLiveStatus("Withdrawal preview updated — review the new route/fee/net payout below and click Withdraw again to confirm.");
        return;
      }

      const confirmedPlan = execCheck.plan;
      const selection = confirmedPlan.plan.selection;
      if (!selection.ok) {
        throw new Error(confirmedPlan.summary);
      }

      const feeAmt = confirmedPlan.feeAmt;
      const feeAta = confirmedPlan.quote?.feeAta;
      const quoteId = confirmedPlan.quote?.quoteId;
      const usePartialEscrow = confirmedPlan.route === "one_way_escrow_payout";
      const hasFee = feeAmt > 0n;

      if (!usePartialEscrow) {
        // Exact Full Exit (`0x0B Exit` — 1 or 2 notes, atomic WSOL unwrap OR Classic SPL / Token-2022 with auto-ATA!)
        const in0 = selection.selected[0];
        const in1 = selection.selected.length === 2 ? selection.selected[1] : null;
        const totalIn = selection.totalSelected;
        if (totalIn <= feeAmt) {
          throw new Error(
            `Private note total (${formatTokenAmount(totalIn, finalDecimals, 6)} ${freshDesc.symbol}) is smaller than the fee (${formatTokenAmount(feeAmt, finalDecimals, 6)} ${freshDesc.symbol}).`,
          );
        }
        const pubOut = totalIn - feeAmt;
        const exitT22Fee =
          !unwrapSol && freshDesc.hasTransferFee && (freshDesc.transferFeeBps ?? 0) > 0
            ? computeToken2022TransferFee(pubOut, freshDesc.transferFeeBps ?? 0, freshDesc.transferFeeMax)
            : 0n;
        const pubOutNet = pubOut - exitT22Fee;
        const ctxHash = computeExitCtxHash(destAta, unwrapSol, hasFee ? feeAta : undefined);

        setLiveStatus("Generating post-quantum exit proof locally in WebAssembly…");
        const { prover } = await loadVerifiedProver();
        if (exitIntentRevRef.current !== clickedExitRev) {
          abortedForEdit = true;
          setLiveStatus("Inputs changed before proving — nothing was submitted. Review your details and try again.");
          return;
        }
        const proved = prover.prove({
          mode: SW_MODE.SW128_DB,
          spendSk: wallet.spendSk,
          txAssetId: assetId,
          cmRoot: freshGma.cmTree.root(),
          inputs: [
            {
              eph: in0.eph,
              amount: in0.amount,
              blind4: in0.blind4,
              leafIdx: in0.leafIdx,
              merkleSiblings: freshGma.cmTree.path(in0.leafIdx),
              isDummy: false,
            },
            in1
              ? {
                  eph: in1.eph,
                  amount: in1.amount,
                  blind4: in1.blind4,
                  leafIdx: in1.leafIdx,
                  merkleSiblings: freshGma.cmTree.path(in1.leafIdx),
                  isDummy: false,
                }
              : randomDummyInput(),
          ],
          outputs: [
            { recipientPk: wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
            { recipientPk: wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
            { recipientPk: wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
          ],
          pubOut,
          fee: feeAmt,
          ctxHash,
        });

        const nf0 = proved.pubInputsBytes.subarray(32, 64);
        const nf1 = proved.pubInputsBytes.subarray(64, 96);
        const [w0, w1] = freshGma.imt.preparePair(nf0, nf1);
        const vaultAta = associatedTokenAddress(vaultAuthPda(pid).address, exitMint, freshDesc.tokenProgram).address;
        const fmtAmt = formatTokenAmount(pubOutNet, finalDecimals, finalDecimals);

        persistedPendingOp = {
          operationId: opId,
          cluster,
          kind: "exit",
          label: `Exit ${fmtAmt} ${freshDesc.symbol}${exitT22Fee > 0n ? " net" : ""}`,
          mint: exitMint,
          amountAtomic: pubOutNet.toString(),
          destination: dst,
          gatewayUrl: isDirect ? "direct" : activeGatewayUrl,
          nullifier0Hex: bytesToHex(nf0),
          nullifier1Hex: bytesToHex(nf1),
          status: "uploading",
          signatures: [],
          createdAtMs: Date.now(),
          updatedAtMs: Date.now(),
        };
        if (hasActiveWalletSwitched(seedHex)) {
          abortedForEdit = true;
          setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
          return;
        }
        exitOpEpoch = journalEpochRef.current;
        upsertPendingOp(persistedPendingOp, exitOpEpoch);
        if (hasActiveWalletSwitched(seedHex)) {
          abortedForEdit = true;
          setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
          return;
        }

        let finalSignature = "";
        let signatures: string[] = [];
        let slot: number | undefined;
        let st: "confirmed" | "submitted" = "confirmed";

        if (isDirect) {
          const directRes = await runWithDirectV1Signer(
            rpc,
            dstAtaMissing ? 1 : 0,
            ({ signer: v1Signer, bufferSeed, onBufferAllocated, onTicketMinted }) =>
              executeDirectSelfPayVault({
                rpc,
                signer: v1Signer,
                kind: "exit",
                mode: SW_MODE.SW128_DB,
                proofBytes: proved.proofBytes,
                pubInputsBytes: proved.pubInputsBytes,
                programId: pid,
                bufferSeed,
                onBufferAllocated,
                onTicketMinted,
                onProgress: (msg) => setLiveStatus(msg),
                setupInstructions: dstAtaMissing
                  ? [
                      buildCreateAtaIdempotentIx({
                        payer: v1Signer.publicKey,
                        owner: dst,
                        mint: exitMint,
                        tokenProgramId: freshDesc.tokenProgram,
                      }).instruction,
                    ]
                  : [],
                buildSettlementIx: ({ payer, bufferAddress, tailOffset, tailBytes }) =>
                  createExitIx({
                    payer,
                    buffer: bufferAddress,
                    vaultAta,
                    mint: exitMint,
                    destination: destAta,
                    tokenProgram: freshDesc.tokenProgram,
                    ledgerSeq: freshLedgerPageSeq,
                    mode: SW_MODE.SW128_DB,
                    flags:
                      (unwrapSol ? EXIT_FLAGS.UNWRAP_SOL : 0) |
                      (freshDesc.isToken2022 ? EXIT_FLAGS.TOKEN_2022 : 0) |
                      EXIT_FLAGS.NEXT_LEDGER,
                    pubInputs: proved.pubInputsBytes,
                    imtWitness0: w0,
                    imtWitness1: w1,
                    nf0,
                    tailOffset,
                    tailBytes,
                    programId: pid,
                  }),
              }),
            () => exitIntentRevRef.current !== clickedExitRev || hasActiveWalletSwitched(seedHex),
          );
          finalSignature = directRes.finalSignature;
          signatures = directRes.signatures;
          slot = directRes.slot;
        } else {
          const exitIx = createExitIx({
            payer: feePayerAddr,
            buffer: feePayerAddr,
            vaultAta,
            mint: exitMint,
            destination: destAta,
            tokenProgram: freshDesc.tokenProgram,
            ledgerSeq: freshLedgerPageSeq,
            mode: SW_MODE.SW128_DB,
            flags:
              (unwrapSol ? EXIT_FLAGS.UNWRAP_SOL : 0) |
              (freshDesc.isToken2022 ? EXIT_FLAGS.TOKEN_2022 : 0) |
              (hasFee ? EXIT_FLAGS.HAS_FEE : 0) |
              EXIT_FLAGS.NEXT_LEDGER |
              EXIT_FLAGS.KEEP_BUFFER_OPEN,
            pubInputs: proved.pubInputsBytes,
            imtWitness0: w0,
            imtWitness1: w1,
            nf0,
            feeAta: hasFee ? feeAta : undefined,
            programId: pid,
          });
          const ensureAtas: GatewayEnsureAtaSpec[] = dstAtaMissing
            ? [{ owner: dst, mint: exitMint, tokenProgram: freshDesc.tokenProgram }]
            : [];
          setLiveStatus(`Submitting full exit via ${activeGatewayHost}…`);
          const res = await gw!.relayVault({
            operationId: opId,
            quoteId,
            kind: "exit",
            mode: SW_MODE.SW128_DB,
            proofBase64: bytesToBase64(proved.proofBytes),
            pubInputsBase64: bytesToBase64(proved.pubInputsBytes),
            settlementIxBase64: bytesToBase64(exitIx.data),
            settlementAccounts: exitIx.keys,
            bufferAccountIndex: 2,
            ensureAtas,
            computeUnitLimit: 1_400_000,
          });
          finalSignature = res.finalSignature ?? res.signatures[res.signatures.length - 1] ?? "";
          signatures = res.signatures;
          slot = res.slot;
          st = res.status === "confirmed" ? "confirmed" : "submitted";
        }

        upsertPendingOp(
          {
            ...persistedPendingOp,
            status: st,
            signatures,
            finalSignature,
            slot,
            updatedAtMs: Date.now(),
          },
          exitOpEpoch,
        );
        recordReceipt(
          {
            label: `Exit ${fmtAmt} ${freshDesc.symbol}${exitT22Fee > 0n ? " net" : ""}`,
            sig: finalSignature,
            cluster,
            status: st,
            kind: "exit",
            mint: exitMint,
            amountAtomic: pubOutNet.toString(),
          },
          exitOpEpoch,
        );
        if (st !== "confirmed") {
          setLiveStatus(`Exit submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
          return;
        }
        setLiveStatus("Exit confirmed! Updating shielded balance…");
        await syncLiveCluster(cluster, { expectedSpentNfHex: bytesToHex(nf0) });
        setLiveStatus(
          `Exited ${fmtAmt} ${freshDesc.symbol}${exitT22Fee > 0n ? ` net (after ${formatTokenAmount(exitT22Fee, finalDecimals, finalDecimals)} Token-2022 transfer fee)` : ""} to ${shortHash(dst, 6, 4)} (slot ${slot}).`,
        );
      } else {
        // Exact-Amount Partial Withdrawal with Private Change via `0x0A ExecViaEscrow (ZERO_OUTPUT)`!
        const in0 = selection.selected[0];
        const in1 = selection.selected.length === 2 ? selection.selected[1] : null;
        const prepared = prepareOneWayEscrowPayout({
          wallet,
          mint: exitMint,
          decimals: finalDecimals,
          tokenProgramId: freshDesc.tokenProgram,
          transferFeeBps: freshDesc.transferFeeBps,
          transferFeeMax: freshDesc.transferFeeMax,
          hasTransferHook: freshDesc.hasTransferHook,
          nativeSolOut: unwrapSol,
          destinationAddress: dst,
          amount: confirmedPlan.targetAmt,
          feeAmt,
          feeAta: hasFee ? feeAta : undefined,
          shard: 0,
          ledgerSeq: freshLedgerPageSeq,
          executor: feePayerAddr || connectedPubkey || pid,
          ticket: feePayerAddr || connectedPubkey || pid,
          ticketOwner: feePayerAddr || connectedPubkey || pid,
          inputs: [
            {
              eph: in0.eph,
              amount: in0.amount,
              blind4: in0.blind4,
              leafIdx: in0.leafIdx,
              merkleSiblings: freshGma.cmTree.path(in0.leafIdx),
              isDummy: false,
            },
            in1
              ? {
                  eph: in1.eph,
                  amount: in1.amount,
                  blind4: in1.blind4,
                  leafIdx: in1.leafIdx,
                  merkleSiblings: freshGma.cmTree.path(in1.leafIdx),
                  isDummy: false,
                }
              : randomDummyInput(),
          ],
          cmTree: freshGma.cmTree,
          imt: freshGma.imt,
          programId: pid,
        });

        setLiveStatus("Generating post-quantum proof (exact payout + private change)…");
        const { prover } = await loadVerifiedProver();
        if (exitIntentRevRef.current !== clickedExitRev) {
          abortedForEdit = true;
          setLiveStatus("Inputs changed before proving — nothing was submitted. Review your details and try again.");
          return;
        }
        const proved = prover.prove(prepared.proveParams);
        const nf0 = proved.pubInputsBytes.subarray(32, 64);
        const nf1 = proved.pubInputsBytes.subarray(64, 96);
        const fmtOut = formatTokenAmount(prepared.recipientNetAmount, finalDecimals, finalDecimals);
        const fmtChg = formatTokenAmount(prepared.privateChange, finalDecimals, finalDecimals);

        persistedPendingOp = {
          operationId: opId,
          cluster,
          kind: "one_way_payout",
          label: `Payout ${fmtOut} ${freshDesc.symbol} (${fmtChg} private change)`,
          mint: exitMint,
          amountAtomic: prepared.recipientNetAmount.toString(),
          destination: dst,
          gatewayUrl: isDirect ? "direct" : activeGatewayUrl,
          nullifier0Hex: bytesToHex(nf0),
          nullifier1Hex: bytesToHex(nf1),
          status: "uploading",
          signatures: [],
          createdAtMs: Date.now(),
          updatedAtMs: Date.now(),
        };
        if (hasActiveWalletSwitched(seedHex)) {
          abortedForEdit = true;
          setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
          return;
        }
        exitOpEpoch = journalEpochRef.current;
        upsertPendingOp(persistedPendingOp, exitOpEpoch);
        if (hasActiveWalletSwitched(seedHex)) {
          abortedForEdit = true;
          setLiveStatus("Another browser tab switched wallets — nothing was submitted. Syncing the active wallet now.");
          return;
        }

        let finalSignature = "";
        let signatures: string[] = [];
        let slot: number | undefined;
        let st: "confirmed" | "submitted" = "confirmed";

        if (isDirect) {
          const directAtaCount = unwrapSol ? 0 : (dstAtaMissing ? 1 : 0) + (escrowAtaMissing ? 1 : 0);
          const directRes = await runWithDirectV1Signer(
            rpc,
            directAtaCount,
            ({ signer: v1Signer, bufferSeed, onBufferAllocated, onTicketMinted }) => {
              const directSetup = unwrapSol
                ? []
                : [
                    ...(escrowAtaMissing
                      ? [
                          buildCreateAtaIdempotentIx({
                            payer: v1Signer.publicKey,
                            owner: prepared.escrowAddress,
                            mint: exitMint,
                            tokenProgramId: freshDesc.tokenProgram,
                          }).instruction,
                        ]
                      : []),
                    ...(dstAtaMissing
                      ? [
                          buildCreateAtaIdempotentIx({
                            payer: v1Signer.publicKey,
                            owner: dst,
                            mint: exitMint,
                            tokenProgramId: freshDesc.tokenProgram,
                          }).instruction,
                        ]
                      : []),
                  ];
              return executeDirectSelfPayVault({
                rpc,
                signer: v1Signer,
                kind: "escrow",
                mode: SW_MODE.SW128_DB,
                proofBytes: proved.proofBytes,
                pubInputsBytes: proved.pubInputsBytes,
                setupInstructions: directSetup,
                computeUnitLimit: 450_000,
                programId: pid,
                bufferSeed,
                onBufferAllocated,
                onTicketMinted,
                onProgress: (msg) => setLiveStatus(msg),
                buildSettlementIx: ({ payer, ticketAddress }) => {
                  const ix = prepared.buildSettlementIx(proved);
                  const patchedKeys = ix.keys.map((k, idx) =>
                    idx === 0
                      ? { pubkey: payer, isSigner: true, isWritable: true }
                      : idx === 2
                        ? { pubkey: ticketAddress, isSigner: false, isWritable: true }
                        : idx === 3
                          ? { pubkey: payer, isSigner: false, isWritable: true }
                          : k,
                  );
                  return { ...ix, keys: patchedKeys };
                },
              });
            },
            () => exitIntentRevRef.current !== clickedExitRev || hasActiveWalletSwitched(seedHex),
          );
          finalSignature = directRes.finalSignature;
          signatures = directRes.signatures;
          slot = directRes.slot;
        } else {
          const escrowIx = prepared.buildSettlementIx(proved);
          setLiveStatus(`Submitting one-way escrow payout via ${activeGatewayHost}…`);
          const res = await gw!.relayVault({
            operationId: opId,
            quoteId,
            kind: "escrow",
            mode: SW_MODE.SW128_DB,
            proofBase64: bytesToBase64(proved.proofBytes),
            pubInputsBase64: bytesToBase64(proved.pubInputsBytes),
            settlementIxBase64: bytesToBase64(escrowIx.data),
            settlementAccounts: escrowIx.keys,
            ticketAccountIndex: 2,
            ensureAtas: prepared.ensureAtas,
            computeUnitLimit: 450_000,
          });
          finalSignature = res.finalSignature ?? res.signatures[res.signatures.length - 1] ?? "";
          signatures = res.signatures;
          slot = res.slot;
          st = res.status === "confirmed" ? "confirmed" : "submitted";
        }

        upsertPendingOp(
          {
            ...persistedPendingOp,
            status: st,
            signatures,
            finalSignature,
            slot,
            updatedAtMs: Date.now(),
          },
          exitOpEpoch,
        );
        recordReceipt(
          {
            label: `Withdraw ${fmtOut} ${freshDesc.symbol} (+${fmtChg} change)`,
            sig: finalSignature,
            cluster,
            status: st,
            kind: "one_way_payout",
            mint: exitMint,
            amountAtomic: prepared.recipientNetAmount.toString(),
          },
          exitOpEpoch,
        );
        if (st !== "confirmed") {
          setLiveStatus(`Payout submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
          return;
        }
        setLiveStatus("Confirmed! Updating shielded balance…");
        await syncLiveCluster(cluster, {
          expectedMinBundleIdx: freshSynced.nextBundleIdx + 1n,
          expectedSpentNfHex: bytesToHex(nf0),
        });
        setLiveStatus(
          `Paid ${fmtOut} ${freshDesc.symbol} to ${shortHash(dst, 6, 4)} and returned ${fmtChg} ${freshDesc.symbol} privately to your Vault (slot ${slot}).`,
        );
      }
    } catch (err) {
      const isIntentAbort = Boolean(
        err !== null &&
          typeof err === "object" &&
          (err as { __audrenIntentAborted?: boolean }).__audrenIntentAborted === true,
      );
      const isDefinitePreBroadcastReject = Boolean(
        err !== null &&
          typeof err === "object" &&
          ((err as { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected === true ||
            (err as { __audrenPreBroadcastAborted?: boolean }).__audrenPreBroadcastAborted === true),
      );
      if ((isIntentAbort || isDefinitePreBroadcastReject) && persistedPendingOp) {
        upsertPendingOp({ ...persistedPendingOp, status: "cancelled_local", updatedAtMs: Date.now() }, exitOpEpoch);
      }
      if (isIntentAbort) {
        abortedForEdit = true;
        const cleanupIncomplete = Boolean(
          err !== null &&
            typeof err === "object" &&
            (err as { __audrenCleanupIncomplete?: boolean }).__audrenCleanupIncomplete === true,
        );
        if (!cleanupIncomplete) {
          setLiveError(null);
          setLiveStatus(err instanceof Error ? err.message : "Inputs changed before wallet approval — nothing was submitted.");
        } else {
          setLiveStatus(
            "Inputs changed before submitting proof — proof was not submitted; use the recovery banner above to reclaim your temporary SOL deposit.",
          );
        }
      } else {
        clickFailed = true;
        const explained = explainAudrenError(err);
        setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
        setLiveStatus(null);
      }
    } finally {
      txBusyRef.current = false;
      if (exitOwnedSeq !== null && exitQuoteSeqRef.current === exitOwnedSeq) {
        setQuotingFee(false);
      }
      if (
        abortedForEdit ||
        exitIntentRevRef.current !== clickedExitRev ||
        (clickFailed && (!activeExitPlan || exitPreviewInvalidated))
      ) {
        setQuoteRefreshTick((t) => t + 1);
      }
      setTxBusy(false);
    }
  }

  async function runLiveWasmProof() {
    if (provingRef.current) return;
    provingRef.current = true;
    setProving(true);
    setProofError(null);
    try {
      // Strictly isolated ephemeral sandbox seed — never touches the user's live wallet seed or storage!
      const alice = AudrenWallet.fromSeed(getEphemeralSandboxSeed());
      const bob = AudrenWallet.fromSeed(sha256(new TextEncoder().encode("audren/demo/bob")));
      const assetId = deriveAssetIdKb(WSOL_MINT);
      const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, assetId, 2_000_000_000n);
      const decDep = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [assetId], true);
      if (!decDep) throw new Error("Failed to decode local deposit memo");

      const tree = new CommitmentTree();
      tree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));

      const res = await proveInWorkerOrFallback({
        mode: SW_MODE.SW128_DB,
        spendSk: alice.spendSk,
        txAssetId: assetId,
        cmRoot: tree.root(),
        inputs: [
          { eph: decDep.eph, amount: decDep.amount, blind4: decDep.blind4, leafIdx: 0, merkleSiblings: tree.path(0), isDummy: false },
          randomDummyInput(),
        ],
        outputs: [
          { recipientPk: bob.view.spendPk, amount: 1_250_000_000n, blind: alice.view.spendPk },
          { recipientPk: alice.view.spendPk, amount: 750_000_000n, blind: bob.view.spendPk },
          { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
        ],
        pubOut: 0n,
        fee: 0n,
        ctxHash: sha256(new TextEncoder().encode("audren-browser-live-demo")),
        seed: randomBytes(32),
      });
      setProofResult({
        proofBytesLen: res.proofBytes.length,
        proveMs: res.proveMs,
        verified: res.verified,
        wasmSha: res.wasmSha,
        wasmBytes: res.wasmBytes,
        cmRootHex: bytesToHex(tree.rootBytes()),
        nf0Hex: bytesToHex(res.pubInputsBytes.slice(32, 64)),
      });
    } catch (err) {
      setProofError(err instanceof Error ? err.message : String(err));
    } finally {
      provingRef.current = false;
      setProving(false);
    }
  }

  /**
   * Local cryptographic demonstration of RFC 8554 LMS_SHA256_M32_H10 + LMOTS_SHA256_N32_W4.
   * Uses a strictly isolated ephemeral demo keypair & in-memory counter — NEVER derived from the
   * user's live recovery seed and NEVER touches production Card #0 state, cardFloor, or backups!
   */
  function runLocalCardDemoTap() {
    const demoWallet = AudrenWallet.fromSeed(getEphemeralDemoCardSeed());
    const card = demoWallet.deriveSpendingCard(0n);
    const pda = cardPda(AUDREN.programId, card.lmsRoot, card.lmsI, card.recHash).address;
    const cardAta = associatedTokenAddress(pda, USDC_MINT).address;
    const merchantAta = associatedTokenAddress(AUDREN.programId, USDC_MINT).address;
    const q = demoCardNextQRef.current;
    if (q >= 1024) {
      // Reset ephemeral demo card cleanly so the local demo never dead-ends
      demoCardSeedRef.current = randomBytes(32);
      demoCardNextQRef.current = 0;
      return runLocalCardDemoTap();
    }
    demoCardNextQRef.current = q + 1;
    const msg = buildCardPayMessage(pda, cardAta, merchantAta, 5_000_000n);
    const sig = card.keypair.sign(q, msg);
    const sigValid = verifyLmsH10(card.lmsRoot, card.lmsI, q, msg, sig);
    const tampered = buildCardPayMessage(pda, cardAta, merchantAta, 500_000_000n);
    const tamperRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q, tampered, sig);
    const replayRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q + 1, msg, sig);
    setDemoCardState({
      cardPda: pda,
      lmsRootHex: bytesToHex(card.lmsRoot),
      q,
      sigLen: sig.length,
      sigValid,
      tamperRejected,
      replayRejected,
      coffeeUsdc: "$5.00 USDC",
    });
  }

  function runContactChannelDemo() {
    const bob = AudrenWallet.fromSeed(getEphemeralSandboxSeed());
    const aid = deriveAssetIdKb(WSOL_MINT);
    const { ciphertext, sharedSecret } = xwingEncapsulate(bob.view.xwingPk);
    const bobSs = xwingDecapsulate(bob.view.xwingSeed, ciphertext);
    const chanSs = deriveChannelSs(bobSs);
    const dep = encodeDepositMemo(chanSs, new Uint8Array([7, 0, 0, 0, 0, 0, 0, 0]), bob.view.spendPk, aid, 1_500_000_000n);
    const decDep = decodeDepositMemo(chanSs, bob.view.spendPk, digestToBytes(dep.commitment), dep.memo, [aid], false);
    const table = new ContactChannelTable();
    table.registerChannel(chanSs);
    const nf0 = computeNullifierKb(bob.view.nk, dep.commitment, 0);
    const tx2 = encodeTxMemo(chanSs, nf0, 1, bob.view.spendPk, aid, 420_000_000n, 2);
    const tx1 = encodeTxMemo(chanSs, nf0, 1, bob.view.spendPk, aid, 180_000_000n, 1);
    const cm2 = computeNoteCmKb(tx2.stealth, aid, 420_000_000n, tx2.effBlind4);
    const cm1 = computeNoteCmKb(tx1.stealth, aid, 180_000_000n, tx1.effBlind4);
    const dec2 = table.tryDecryptTx(bob.view.selfSs, bob.view.spendPk, digestToBytes(nf0), 1, digestToBytes(cm2), tx2.memo, [aid]);
    const dec1 = table.tryDecryptTx(bob.view.selfSs, bob.view.spendPk, digestToBytes(nf0), 1, digestToBytes(cm1), tx1.memo, [aid]);
    const sharedMatch =
      bytesToHex(sharedSecret) === bytesToHex(bobSs) &&
      decDep !== null &&
      dec2 !== null &&
      dec1 !== null &&
      dec2.amount === 420_000_000n &&
      dec1.amount === 180_000_000n;
    setChannelState({
      xwingCtBytes: ciphertext.length,
      sharedMatch,
      depMemoBytes: dep.memo.length,
      repeatMemoBytes: tx2.memo.length,
      viewTagHex: bytesToHex(tx2.memo.slice(0, 3)),
      recoveredAmountSol: dec2 && dec1 ? (Number(dec2.amount + dec1.amount) / 1e9).toFixed(3) : "0",
    });
  }

  async function runRealHoldingsVerification(sample: HoldingsSample) {
    if (verifyingHoldingsRef.current) return;
    verifyingHoldingsRef.current = true;
    setVerifyingHoldings(true);
    setHoldingsResult(null);
    try {
      await yieldToPaint();
      const { prover } = await loadVerifiedProver();
      // Strictly synthetic offline fixture wallet — NEVER reads live wallet balances or user seed
      const w = AudrenWallet.fromSeed(getEphemeralSandboxSeed());
      const challengeBytes = sha256(new TextEncoder().encode(sample.challenge));
      const t0 = performance.now();

      if (sample.kind === "receipt") {
        const usdcAsset = deriveAssetIdKb(USDC_MINT);
        const dep = encodeDepositMemo(w.view.selfSs, new Uint8Array([4, 2, 0, 0, 0, 0, 0, 0]), w.view.spendPk, usdcAsset, sample.vaultAtomic);
        const recomputed = computeNoteCmKb(dep.stealth, usdcAsset, sample.thresholdAtomic, dep.blind4);
        const wrongAmt = computeNoteCmKb(dep.stealth, usdcAsset, sample.thresholdAtomic + 1n, dep.blind4);
        const ok = bytesToHex(digestToBytes(recomputed)) === bytesToHex(digestToBytes(dep.commitment));
        const tamperRejected = bytesToHex(digestToBytes(wrongAmt)) !== bytesToHex(digestToBytes(dep.commitment));
        const tree = new CommitmentTree();
        tree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
        const imt = new IndexedNullifierTree();
        setHoldingsResult({
          sampleId: sample.id,
          ok: ok && tamperRejected,
          spentRejected: tamperRejected,
          proveMs: performance.now() - t0,
          proofBytes: 64,
          cmRootHex: bytesToHex(tree.rootBytes()),
          nfRootHex: bytesToHex(imt.root()),
          detail: "Offline synthetic fixture (Mode 1 receipt) — Poseidon2-KB commitment matches 420.00 USDC and rejects tampered amounts (simulated notes, not your live wallet).",
        });
        return;
      }

      const proveAsset = (mint: string, vaultAmt: bigint, minAmt: bigint, nonceByte: number) => {
        const aid = deriveAssetIdKb(mint);
        const dep = encodeDepositMemo(w.view.selfSs, new Uint8Array([nonceByte, 0, 0, 0, 0, 0, 0, 0]), w.view.spendPk, aid, vaultAmt);
        const dec = decodeDepositMemo(w.view.selfSs, w.view.spendPk, digestToBytes(dep.commitment), dep.memo, [aid], true);
        if (!dec) throw new Error("Failed to decode sample note");
        const cmTree = new CommitmentTree();
        cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
        const imt = new IndexedNullifierTree();
        for (let i = 0; i < 64; i++) imt.insert(sha256(new Uint8Array([0x55, nonceByte, i])));
        const nf0 = digestToBytes(computeNullifierKb(w.view.nk, dep.commitment, 0));
        const tbp = generateMode3ThresholdProof({
          prover,
          spendSk: w.spendSk,
          txAssetId: aid,
          inputs: [
            { eph: dec.eph, amount: dec.amount, blind4: dec.blind4, leafIdx: 0, merkleSiblings: cmTree.path(0), isDummy: false },
            { eph: zeroDigestAt(0), amount: 0n, blind4: new Uint32Array([1, 1, 1, 1]), leafIdx: 0, merkleSiblings: [], isDummy: true },
          ],
          cmRoot: cmTree.root(),
          imt,
          threshold: minAmt,
          challenge: challengeBytes,
        });
        const liveCheck = verifyMode3ThresholdProof({
          prover,
          proof: tbp,
          expectedCmRoot: cmTree.rootBytes(),
          expectedNfRoot: imt.root(),
        });
        imt.insert(nf0);
        const postSpendCheck = verifyMode3ThresholdProof({
          prover,
          proof: tbp,
          expectedCmRoot: cmTree.rootBytes(),
          expectedNfRoot: imt.root(),
        });
        return {
          ok: liveCheck.ok,
          spentRejected: !postSpendCheck.ok,
          proofBytes: tbp.proofBytes.length,
          cmRootHex: bytesToHex(cmTree.rootBytes()),
          nfRootHex: bytesToHex(imt.root()),
          reason: liveCheck.reason,
        };
      };

      if (sample.kind === "threshold-dual") {
        const r1 = proveAsset(WSOL_MINT, sample.vaultAtomic, sample.thresholdAtomic, 11);
        const r2 = proveAsset(USDC_MINT, sample.vaultAtomic2!, sample.thresholdAtomic2!, 12);
        setHoldingsResult({
          sampleId: sample.id,
          ok: r1.ok && r2.ok,
          spentRejected: r1.spentRejected && r2.spentRejected,
          proveMs: performance.now() - t0,
          proofBytes: r1.proofBytes + r2.proofBytes,
          cmRootHex: r1.cmRootHex,
          nfRootHex: r1.nfRootHex,
          detail: "Offline synthetic fixture — both SOL & USDC proofs verified locally and rejected post-spend replay (simulated notes, not your live wallet).",
        });
      } else {
        const mint = sample.kind === "threshold-usdc" ? USDC_MINT : WSOL_MINT;
        const r = proveAsset(mint, sample.vaultAtomic, sample.thresholdAtomic, 9);
        setHoldingsResult({
          sampleId: sample.id,
          ok: r.ok,
          spentRejected: r.spentRejected,
          proveMs: performance.now() - t0,
          proofBytes: r.proofBytes,
          cmRootHex: r.cmRootHex,
          nfRootHex: r.nfRootHex,
          detail: r.ok
            ? "Offline synthetic fixture — SmallWood+GKR proof & unspent witness verified; post-spend replay rejected (simulated notes, not your live wallet)."
            : `Offline fixture verification failed: ${r.reason ?? "unknown"}`,
        });
      }
    } catch (err) {
      setHoldingsResult({
        sampleId: sample.id,
        ok: false,
        spentRejected: false,
        proveMs: 0,
        proofBytes: 0,
        cmRootHex: "",
        nfRootHex: "",
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      verifyingHoldingsRef.current = false;
      setVerifyingHoldings(false);
    }
  }

  async function runApprovePermissionAndProve() {
    if (permBusyRef.current) return;
    const startSeedHex = seedHexRef.current.toLowerCase();
    if (hasActiveWalletSwitched(startSeedHex)) {
      setPermError("Another browser tab switched wallets — synced to the active wallet. Click Approve again.");
      return;
    }
    permBusyRef.current = true;
    setPermBusy(true);
    setPermError(null);
    try {
      await yieldToPaint();
      const { prover } = await loadVerifiedProver();
      if (seedHexRef.current.toLowerCase() !== startSeedHex || hasActiveWalletSwitched(startSeedHex)) {
        return;
      }
      const w = AudrenWallet.fromSeed(parseSeedHex(startSeedHex));
      if (!effectivePermMint || !effectivePermDescriptor) {
        throw new Error("Connect your Solana wallet to load your assets or enter an SPL / Token-2022 mint address first.");
      }
      const desc = effectivePermDescriptor;
      const mint = effectivePermMint;
      const aid = deriveAssetIdKb(mint);
      const minAtomic = parseStrictWebAmount(permMinInput, desc.decimals);
      if (minAtomic <= 0n) throw new Error("Minimum threshold must be greater than 0.");

      // Prefer REAL Vault notes + REAL verified pool roots whenever the user holds >= threshold in this asset!
      const realSel = validLiveSync ? selectSpendableNotes(validLiveSync.notes, aid, minAtomic) : null;
      const isLiveVault = Boolean(validLiveSync && realSel?.ok);

      let cmTree: CommitmentTree;
      let imt: IndexedNullifierTree;
      let s0: { slot: bigint; cmRoot: Uint8Array; nfRoot: Uint8Array };
      let proveInputs: [
        { eph: Uint32Array; amount: bigint; blind4: Uint32Array; leafIdx: number; merkleSiblings: Uint32Array[]; isDummy: false },
        { eph: Uint32Array; amount: bigint; blind4: Uint32Array; leafIdx: number; merkleSiblings: Uint32Array[]; isDummy: boolean },
      ];
      let spentNf0: Uint8Array;

      let authoritativeNowSec = Math.floor(Date.now() / 1000);

      if (isLiveVault && validLiveSync && realSel?.ok) {
        const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
        const finalizedSnap = await fetchFinalizedPoolSnapshot(rpc, {
          cluster,
          programId: AUDREN.programId,
          commitment: "finalized",
          requireOnChainClock: true,
        }).catch(() => null);
        let liveSlot = finalizedSnap?.slot ?? validLiveSync.rpcSlot;
        if (finalizedSnap?.unixTimestamp) {
          // Anchor timestamps to Solana's finalized SysvarClock so fresh proofs never fail as not_yet_active!
          authoritativeNowSec = Math.min(authoritativeNowSec, finalizedSnap.unixTimestamp);
        }
        if (liveSlot === null) {
          const ep = await rpc.getEpochInfo("finalized").catch(() => null);
          if (typeof ep?.absoluteSlot === "number" && ep.absoluteSlot > 0) {
            liveSlot = BigInt(ep.absoluteSlot);
          } else {
            const s = await rpc.call<number>("getSlot", [{ commitment: "finalized" }]).catch(() => null);
            if (typeof s === "number" && s > 0) liveSlot = BigInt(s);
          }
        }
        if (liveSlot === null) {
          throw new Error(
            "Unable to fetch the current finalized Solana slot from RPC. Wait for RPC connectivity and retry before generating a live-slot permission proof.",
          );
        }
        cmTree = validLiveSync.gma.cmTree;
        imt = validLiveSync.gma.imt;
        s0 = {
          slot: liveSlot,
          cmRoot: cmTree.rootBytes().slice(),
          nfRoot: imt.root().slice(),
        };
        const n0 = realSel.selected[0];
        const n1 = realSel.selected.length === 2 ? realSel.selected[1] : null;
        proveInputs = [
          {
            eph: n0.eph,
            amount: n0.amount,
            blind4: n0.blind4,
            leafIdx: n0.leafIdx,
            merkleSiblings: cmTree.path(n0.leafIdx),
            isDummy: false,
          },
          n1
            ? {
                eph: n1.eph,
                amount: n1.amount,
                blind4: n1.blind4,
                leafIdx: n1.leafIdx,
                merkleSiblings: cmTree.path(n1.leafIdx),
                isDummy: false,
              }
            : randomDummyInput(),
        ];
        spentNf0 = n0.nullifier;
      } else {
        // Explicit Sample Proof (simulated notes) when the vault does not yet hold >= threshold in this asset
        const note0Amt = (minAtomic * 85n) / 100n || 1n;
        const note1Amt = (minAtomic * 58n) / 100n || 1n;
        cmTree = new CommitmentTree();
        imt = new IndexedNullifierTree();
        for (let i = 0; i < 64; i++) imt.insert(sha256(new Uint8Array([0x63, i])));

        const d0 = encodeDepositMemo(w.view.selfSs, randomBytes(8), w.view.spendPk, aid, note0Amt);
        const dec0 = decodeDepositMemo(w.view.selfSs, w.view.spendPk, digestToBytes(d0.commitment), d0.memo, [aid], true);
        const d1 = encodeDepositMemo(w.view.selfSs, randomBytes(8), w.view.spendPk, aid, note1Amt);
        const dec1 = decodeDepositMemo(w.view.selfSs, w.view.spendPk, digestToBytes(d1.commitment), d1.memo, [aid], true);
        if (!dec0 || !dec1) throw new Error("Failed to build sample permissioned vault notes");
        const leaf0 = Number(cmTree.appendBundle(d0.commitment, zeroDigestAt(0), zeroDigestAt(0))) * 4;
        const leaf1 = Number(cmTree.appendBundle(d1.commitment, zeroDigestAt(0), zeroDigestAt(0))) * 4;
        s0 = { slot: 481_823_100n, cmRoot: cmTree.rootBytes().slice(), nfRoot: imt.root().slice() };
        proveInputs = [
          { eph: dec0.eph, amount: note0Amt, blind4: dec0.blind4, leafIdx: leaf0, merkleSiblings: cmTree.path(leaf0), isDummy: false },
          { eph: dec1.eph, amount: note1Amt, blind4: dec1.blind4, leafIdx: leaf1, merkleSiblings: cmTree.path(leaf1), isDummy: false },
        ];
        spentNf0 = digestToBytes(computeNullifierKb(w.view.nk, d0.commitment, leaf0));
      }

      const DAY = 86_400;
      const nowSec = authoritativeNowSec;
      const validFromSec = permAccess === "scheduled" ? nowSec + DAY : nowSec;
      const validUntilSec =
        permAccess === "ongoing"
          ? null
          : permAccess === "once" || permAccess === "24h" || permAccess === "scheduled"
            ? validFromSec + DAY
            : permAccess === "7d"
              ? validFromSec + 7 * DAY
              : validFromSec + 30 * DAY;
      const cadenceSec = permCadence === "once" ? 0 : DAY;
      const maxUses =
        permAccess === "once" || permCadence === "once"
          ? 1
          : permCadence === "3_total"
            ? 3
            : permAccess === "ongoing"
              ? null
              : permAccess === "7d"
                ? 7
                : permAccess === "30d"
                  ? 30
                  : 1;

      // Re-verify active wallet AFTER any async slot fetch and BEFORE reading/writing permission state!
      if (seedHexRef.current.toLowerCase() !== startSeedHex || hasActiveWalletSwitched(startSeedHex)) {
        return;
      }
      // Offline synthetic demos MUST stay strictly ephemeral in memory and NEVER pollute real wallet storage/backups!
      let controller: WalletPermissionController;
      let verifier: PermissionProofVerifier;
      if (isLiveVault) {
        const permStoragePre = activeStorage();
        const diskPermPre = permStoragePre
          ? readPermsForEpoch<{
              controller: ReturnType<WalletPermissionController["exportState"]>;
              verifier: ReturnType<PermissionProofVerifier["exportState"]>;
            }>(permStoragePre, journalEpochRef.current)
          : null;
        const basePermState = mergePermissionStates(diskPermPre, savedPermStateRef.current);
        controller = basePermState
          ? WalletPermissionController.importState(basePermState.controller)
          : new WalletPermissionController();
        verifier = basePermState
          ? PermissionProofVerifier.importState(basePermState.verifier)
          : new PermissionProofVerifier();
      } else {
        controller = new WalletPermissionController();
        verifier = new PermissionProofVerifier();
      }
      const grant = controller.approveGrant({
        cluster,
        programId: AUDREN.programId,
        recipient: permRecipient.trim() || "Goldman Sachs",
        purpose: permPurpose.trim() || "Trading eligibility",
        mint,
        minAmount: minAtomic,
        validFromSec,
        validUntilSec,
        cadenceSec,
        maxUses,
        proofTtlSec: permTtlSec,
        snapshotKind: permSnapKind,
        historicalSnapshot: permSnapKind === "historical" ? s0 : undefined,
        singleUse: true,
      });
      verifier.registerGrant(grant);
      const evalTime = permAccess === "scheduled" ? validFromSec + 1 : nowSec;
      const req = verifier.issueRequest({ grantId: grant.grantId, nowSec, notBeforeSec: validFromSec, snapshot: s0 });
      const checks: Array<{ label: string; outcome: string; ok: boolean }> = [];

      if (permAccess === "scheduled") {
        const early = controller.canAnswer({ grantId: grant.grantId, request: req, nowSec, currentSnapshot: s0 });
        checks.push({
          label: "Early check before scheduled start (today)",
          outcome: `Rejected (${early.code}) ✓`,
          ok: !early.ok && early.code === "not_yet_active",
        });
      }

      const t0 = performance.now();
      const ans = controller.answerRequest({
        grantId: grant.grantId,
        request: req,
        nowSec: evalTime,
        prover,
        spendSk: w.spendSk,
        inputs: proveInputs,
        cmTree,
        imt,
        currentSnapshot: s0,
      });
      const proveMs = performance.now() - t0;
      if (!ans.ok) throw new Error(`${ans.code}: ${ans.reason}`);

      const firstUse = verifier.verifyPresentation({
        presentation: ans.presentation,
        prover,
        expectedRecipient: grant.recipient,
        expectedPurpose: grant.purpose,
        nowSec: evalTime + 2,
        trustedSnapshot: s0,
      });
      checks.push({
        label: `Local verification by ${grant.recipient} (${isLiveVault ? "live vault notes" : "offline sample notes"} · ${permAccess === "scheduled" ? "simulated future window — scheduled live proofs activate at start time" : "within TTL"})`,
        outcome: firstUse.ok ? "Accepted locally ✓" : `Rejected (${firstUse.code})`,
        ok: firstUse.ok,
      });

      const challengeHex = bytesToHex(computePermissionChallenge(grant, req));
      // Final active-wallet check right before mutating state or disk so an async approval from Wallet A
      // can NEVER land in Wallet B's state, epoch storage, or backup!
      if (seedHexRef.current.toLowerCase() !== startSeedHex || hasActiveWalletSwitched(startSeedHex)) {
        return;
      }
      // Persist ONLY real live-vault permission grants & nonces; keep offline synthetic demos strictly ephemeral!
      if (isLiveVault) {
        const nextPermSaved = { controller: controller.exportState(), verifier: verifier.exportState() };
        const permStorage = activeStorage();
        let persistedPermState = nextPermSaved;
        if (permStorage) {
          const diskBeforeWrite = readPermsForEpoch<typeof nextPermSaved>(permStorage, journalEpochRef.current);
          persistedPermState = mergePermissionStates(diskBeforeWrite, nextPermSaved) ?? nextPermSaved;
          writePermsForEpoch({
            storage: permStorage,
            epoch: journalEpochRef.current,
            perms: persistedPermState,
            expectedSeedHex: startSeedHex,
          });
        }
        savedPermStateRef.current = persistedPermState;
        setSavedPermState(persistedPermState);
      }
      const nextPermSessionObj = {
        grantIdHex: bytesToHex(grant.grantId),
        challengeHex,
        proveMs,
        proofBytes: ans.presentation.proof.proofBytes.length,
        revoked: false,
        isLiveVault,
        assetSymbol: desc.symbol,
        checks,
        controller,
        verifier,
        grantId: grant.grantId,
        nowSec: evalTime,
        snapshot: s0,
        spentNf0,
        imt,
        presentation: ans.presentation,
      };
      permSessionRef.current = nextPermSessionObj;
      setPermSession(nextPermSessionObj);
    } catch (err) {
      if (seedHexRef.current.toLowerCase() === startSeedHex && !hasActiveWalletSwitched(startSeedHex)) {
        setPermError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      permBusyRef.current = false;
      setPermBusy(false);
    }
  }

  async function runVerifyCopiedPermissionEnvelope() {
    const raw = permVerifyInput.trim();
    if (!raw) {
      setPermVerifyResult({ ok: false, detail: "Paste an audren-permission-presentation/v1 JSON envelope first." });
      return;
    }
    const expectedRecipient = permVerifyRecipient.trim();
    if (!expectedRecipient) {
      setPermVerifyResult({ ok: false, detail: "Enter an expected recipient before verifying a copied proof." });
      return;
    }
    const expectedMint = permVerifyMint.trim() || undefined;
    let expectedMinAmount: bigint | undefined;
    if (permVerifyMinInput.trim()) {
      const targetDesc = expectedMint
        ? (mintRegistry[expectedMint] ?? { decimals: 6, symbol: shortMintLabel(expectedMint) })
        : activeDescriptor;
      try {
        expectedMinAmount = parseStrictWebAmount(permVerifyMinInput.trim(), targetDesc.decimals);
      } catch (e) {
        setPermVerifyResult({ ok: false, detail: e instanceof Error ? e.message : "Invalid expected minimum amount." });
        return;
      }
    }
    setPermVerifyBusy(true);
    setPermVerifyResult(null);
    try {
      await yieldToPaint();
      const { prover } = await loadVerifiedProver();
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const res = await verifyPermissionEnvelopeAgainstRpc({
        envelope: raw,
        rpc,
        prover,
        expectedRecipient,
        expectedPurpose: permVerifyPurpose.trim() || undefined,
        expectedProgramId: AUDREN.programId,
        expectedCluster: cluster,
        expectedMint,
        expectedMinAmount,
      });
      const verifiedMintDesc = res.grant
        ? (mintRegistry[res.grant.mint] ?? { symbol: shortMintLabel(res.grant.mint), decimals: 6 })
        : null;
      const verifiedSummary =
        res.grant && verifiedMintDesc
          ? `Verified terms: >= ${formatTokenAmount(res.grant.minAmount, verifiedMintDesc.decimals, verifiedMintDesc.decimals)} ${verifiedMintDesc.symbol} (${shortMintLabel(res.grant.mint)}) for "${res.grant.recipient}" (${res.grant.purpose}).`
          : "";
      setPermVerifyResult({
        ok: res.ok,
        detail: res.ok
          ? `Verified directly against finalized Solana ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} PoolState + SysvarClock (zero Gateway). ${verifiedSummary}`
          : `Rejected (${res.code ?? "invalid"}): ${res.reason ?? "Verification failed"}`,
        chainSlot: res.chainSlot !== undefined ? res.chainSlot.toString() : undefined,
        chainUnixTime: res.chainUnixTimestamp !== undefined ? new Date(res.chainUnixTimestamp * 1000).toISOString() : undefined,
      });
    } catch (err) {
      setPermVerifyResult({
        ok: false,
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setPermVerifyBusy(false);
    }
  }

  async function runPermAdversarialCheck(kind: "replay" | "expiry" | "recipient" | "spend" | "revoke") {
    const startSess = permSessionRef.current;
    if (!startSess) return;
    const startSeedHex = seedHexRef.current.toLowerCase();
    if (hasActiveWalletSwitched(startSeedHex)) return;
    const { prover } = await loadVerifiedProver();
    if (
      seedHexRef.current.toLowerCase() !== startSeedHex ||
      permSessionRef.current !== startSess ||
      hasActiveWalletSwitched(startSeedHex)
    ) {
      return;
    }
    const g = startSess.controller.getGrant(startSess.grantId)!;
    let label = "";
    let outcome = "";
    let ok = false;
    let revoked = startSess.revoked;

    if (kind === "replay") {
      const r = startSess.verifier.verifyPresentation({
        presentation: startSess.presentation,
        prover,
        expectedRecipient: g.recipient,
        expectedPurpose: g.purpose,
        nowSec: startSess.nowSec + 3,
        trustedSnapshot: startSess.snapshot,
      });
      label = "Replay (2nd use of same single-use proof)";
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "expiry") {
      const r = startSess.verifier.verifyPresentation({
        presentation: startSess.presentation,
        prover,
        expectedRecipient: g.recipient,
        expectedPurpose: g.purpose,
        nowSec: startSess.nowSec + permTtlSec + 5,
        trustedSnapshot: startSess.snapshot,
      });
      label = `Fast-forward past ${permTtlSec}s proof validity`;
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "recipient") {
      const r = startSess.verifier.verifyPresentation({
        presentation: startSess.presentation,
        prover,
        expectedRecipient: "Unauthorized Desk",
        expectedPurpose: g.purpose,
        nowSec: startSess.nowSec + 2,
        trustedSnapshot: startSess.snapshot,
      });
      label = 'Different recipient ("Unauthorized Desk")';
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "spend") {
      const imtAfter = new IndexedNullifierTree();
      for (let i = 0; i < 64; i++) imtAfter.insert(sha256(new Uint8Array([0x63, i])));
      imtAfter.insert(startSess.spentNf0);
      const res = verifyMode3ThresholdProof({
        prover,
        proof: startSess.presentation.proof,
        expectedCmRoot: startSess.snapshot.cmRoot,
        expectedNfRoot: imtAfter.root(),
      });
      label = "Underlying funds spent (checked against updated state)";
      outcome = res.ok ? "Unexpectedly accepted" : "Rejected (spent in IMT) ✓";
      ok = !res.ok;
    } else if (kind === "revoke") {
      // Stage revocation on cloned controller/verifier FIRST and persist durably BEFORE mutating live
      // session or displaying `Revoked` so full storage quota fails closed honestly!
      // Offline synthetic demos stay strictly in-memory and never touch localStorage or wallet backups.
      const revokeTs = startSess.nowSec + 10;
      if (startSess.isLiveVault) {
        const clonedCtrl = WalletPermissionController.importState(startSess.controller.exportState());
        const clonedVer = PermissionProofVerifier.importState(startSess.verifier.exportState());
        clonedCtrl.revokeGrant(startSess.grantId, revokeTs);
        clonedVer.revokeGrant(startSess.grantId, revokeTs);
        const revokedDraft = {
          controller: clonedCtrl.exportState(),
          verifier: clonedVer.exportState(),
        };
        const permStorage = activeStorage();
        const grantIdHex = bytesToHex(startSess.grantId);
        if (permStorage) {
          const persistedTombstone = writePermissionRevocation(permStorage, grantIdHex, revokeTs);
          if (!persistedTombstone) {
            setPermError(
              "Browser storage is full — this revocation could not be saved to disk. Free browser storage space and click Revoke permission again.",
            );
            return;
          }
        } else {
          const globalLs = getSafeLocalStorage();
          if (globalLs) writePermissionRevocation(globalLs, grantIdHex, revokeTs);
        }
        const mergedRevoked = permStorage
          ? (mergePermissionStates(
              readPermsForEpoch<typeof revokedDraft>(permStorage, journalEpochRef.current),
              revokedDraft,
            ) ?? revokedDraft)
          : (mergePermissionStates(savedPermStateRef.current, revokedDraft) ?? revokedDraft);
        if (permStorage) {
          writePermsForEpoch({
            storage: permStorage,
            epoch: journalEpochRef.current,
            perms: mergedRevoked,
            expectedSeedHex: startSeedHex,
          });
        }
        savedPermStateRef.current = mergedRevoked;
        setSavedPermState(mergedRevoked);
      }
      setPermError(null);
      startSess.controller.revokeGrant(startSess.grantId, revokeTs);
      startSess.verifier.revokeGrant(startSess.grantId, revokeTs);
      const nextReq = startSess.verifier.issueRequest({
        grantId: startSess.grantId,
        nowSec: startSess.nowSec + 86_400,
        snapshot: startSess.snapshot,
      });
      const r = startSess.controller.canAnswer({
        grantId: startSess.grantId,
        request: nextReq,
        nowSec: startSess.nowSec + 86_400,
        currentSnapshot: startSess.snapshot,
      });
      revoked = true;
      label = "Next check after instant permission revocation";
      outcome = r.ok ? "Unexpectedly allowed" : `Blocked (${r.code}) ✓`;
      ok = !r.ok;
    }

    const updatedSess = { ...startSess, revoked, checks: [...startSess.checks, { label, outcome, ok }] };
    permSessionRef.current = updatedSess;
    setPermSession(updatedSess);
  }

  const activeSample = HOLDINGS_SAMPLES[sampleIdx];
  const strangerView = lens === "chain";
  const poolPdaAddr = validLiveSync?.poolPda ?? poolPda(AUDREN.programId).address;
  const vaultAuthAddr = useMemo(() => vaultAuthPda(AUDREN.programId).address, []);

  return (
    <div className="page-shell demo-page">
      <SiteHeader current="demo" />
      <main>
        <div className="container">
          {/* HEADER & 3-MODE SWITCHER (Swiss Private Ledger) */}
          <header className="demo-header">
            <div>
              <h1>
                {!modeResolved
                  ? "Audren"
                  : mode === "permissions"
                    ? "Proof permissions"
                    : mode === "sandbox"
                      ? "Free sandbox"
                      : "Audren wallet"}
              </h1>
              <p>
                {!modeResolved
                  ? "Loading the requested workspace…"
                  : mode === "wallet"
                    ? "Shield SOL or tokens, send privately, load an Everyday Spending Card, or inspect DeFi escrow routing. Syncs directly from Solana."
                    : mode === "permissions"
                      ? "Control who can verify your balance, how often, and for how long—verified directly against Solana state & Clock without sharing your keys."
                      : "Generate real post-quantum proofs, test a local Spending Card signature, and run hybrid PQ contact channels in your browser—no wallet or network requests required."}
              </p>
            </div>
            <div className="demo-mode-tabs" role="group" aria-label="App mode">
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
                  aria-pressed={modeResolved && mode === id}
                  className={`demo-mode-tab ${modeResolved && mode === id ? "is-active" : ""}`}
                  onClick={() => {
                    setMode(id);
                    setModeResolved(true);
                  }}
                >
                  <Icon size={15} aria-hidden="true" /> {label}
                </button>
              ))}
            </div>
          </header>

          {!modeResolved && (
            <div className="lv-shell" role="status" aria-live="polite" style={{ paddingBlock: 40, textAlign: "center", color: "var(--muted)" }}>
              <Loader2 size={18} className="spin" style={{ display: "inline", verticalAlign: "middle", marginRight: 8 }} />
              Loading workspace…
            </div>
          )}

          {/* ==================== MODE 1: LIVE WALLET ==================== */}
          {modeResolved && mode === "wallet" && (
            <div className="lv-shell">
              {/* Calm Top Bar: Cluster switch + Automatic Live Status + Wallet Connect */}
              <div className="lv-topbar">
                <div className="lv-cluster-switch" role="group" aria-label="Solana network">
                  <button
                    type="button"
                    className={`lv-cluster-btn ${cluster === "mainnet-beta" ? "is-active" : ""}`}
                    aria-pressed={cluster === "mainnet-beta"}
                    onClick={() => switchCluster("mainnet-beta")}
                  >
                    <span className="lv-cluster-dot is-mainnet" />
                    Mainnet
                  </button>
                  <button
                    type="button"
                    className={`lv-cluster-btn ${cluster === "devnet" ? "is-active" : ""}`}
                    aria-pressed={cluster === "devnet"}
                    onClick={() => switchCluster("devnet")}
                  >
                    <span className="lv-cluster-dot is-devnet" />
                    Devnet
                  </button>
                </div>

                <div className="lv-wallet-bar">
                  <span className="lv-wallet-pill mono" role="status">
                    {syncing ? (
                      <>
                        <Loader2 size={12} className="spin" /> Syncing {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"}…
                      </>
                    ) : validLiveSync ? (
                      <>
                        <Check size={12} /> Pool #0 · {validLiveSync.nextBundleIdx.toString()} bundles
                      </>
                    ) : (
                      <>Connecting to Solana…</>
                    )}
                  </span>
                  <button
                    type="button"
                    className="lv-mini-btn"
                    aria-label="Refresh pool state"
                    title="Refresh pool state"
                    disabled={syncing || txBusy}
                    onClick={() => void syncLiveCluster(cluster)}
                  >
                    <RefreshCw size={12} className={syncing ? "spin" : ""} />
                  </button>
                  {connectedPubkey ? (
                    <>
                      <span className="lv-wallet-pill mono">
                        <Wallet size={12} /> {walletSource} · {shortHash(connectedPubkey, 4, 4)}
                        {publicSolBal !== null ? ` (${(Number(publicSolBal) / 1e9).toFixed(3)} SOL)` : ""}
                      </span>
                      <button type="button" className="lv-mini-btn" disabled={txBusy} onClick={disconnectWallet}>
                        Disconnect
                      </button>
                    </>
                  ) : (
                    <>
                      <button type="button" className="lv-mini-btn is-active" onClick={() => void connectInjectedWallet()}>
                        <Wallet size={13} /> Connect wallet
                      </button>
                      {cluster === "devnet" && (
                        <button type="button" className="lv-mini-btn" onClick={() => void createBrowserSigner()}>
                          <KeyRound size={12} /> Devnet test key
                        </button>
                      )}
                    </>
                  )}
                </div>
              </div>

              {/* Interactive Privacy Lens Bar */}
              {walletInfo && (
                <DemoPrivacyLens
                  lens={lens}
                  onLensChange={setLens}
                  cluster={cluster}
                  compactAddress={walletInfo.compactAddress}
                  poolPda={poolPdaAddr}
                  vaultAuthPda={vaultAuthAddr}
                  gatewayHost={activeGatewayHost}
                  submissionMode={submissionMode}
                  shieldedNoteCount={validLiveSync?.notes.length ?? 0}
                  poolBundleCount={validLiveSync ? validLiveSync.nextBundleIdx.toString() : undefined}
                />
              )}

              {/* Explicit confirmation banner for ?gateway=... deep-links (never silently hijacks routing!) */}
              {pendingGatewayBanner && (
                <div className="lv-notice-bar" role="region" aria-label="Custom gateway link confirmation">
                  <ShieldCheck size={15} />
                  <span style={{ flex: 1 }}>
                    Link requested custom gateway <code className="mono">{pendingGatewayBanner.url}</code>
                    {pendingGatewayBanner.cluster ? ` on ${pendingGatewayBanner.cluster}` : ""}. Confirm before routing proofs through an external gateway.
                  </span>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      type="button"
                      className="lv-mini-btn is-active"
                      onClick={() => {
                        setCustomGatewayUrl(pendingGatewayBanner.url);
                        setSubmissionMode("custom");
                        if (pendingGatewayBanner.cluster) switchCluster(pendingGatewayBanner.cluster);
                        setPendingGatewayBanner(null);
                      }}
                    >
                      Use gateway
                    </button>
                    <button type="button" className="lv-mini-btn" onClick={() => setPendingGatewayBanner(null)}>
                      Dismiss
                    </button>
                  </div>
                </div>
              )}

              {pendingDirectBurner && (
                <div className="lv-error-bar" role="status" style={{ flexWrap: "wrap", gap: 8 }}>
                  <AlertCircle size={15} />
                  <span style={{ flex: 1 }}>
                    <strong>Direct Self-Pay recovery session active:</strong>{" "}
                    {pendingDirectBurner.lamports !== null
                      ? `${formatTokenAmount(pendingDirectBurner.lamports, 9, 5)} SOL`
                      : "Balance pending RPC check"}{" "}
                    {pendingDirectBurner.bufferOpen === true
                      ? "+ open 36 KB proof buffer (~0.0932 SOL rent) "
                      : pendingDirectBurner.bufferOpen === null
                        ? "+ proof buffer status unchecked "
                        : ""}
                    {pendingDirectBurner.ticketOpen === true ? "+ open ticket account " : ""}
                    {pendingDirectBurner.fundingSubmitted && !pendingDirectBurner.fundingConfirmed
                      ? "(funding tx confirmation timed out — may still settle) "
                      : ""}
                    on temporary session key <code className="mono">{shortHash(pendingDirectBurner.pubkey, 6, 4)}</code> (
                    {pendingDirectBurner.cluster}).
                    {pendingDirectBurner.cleanupWarning ? ` ${pendingDirectBurner.cleanupWarning}` : ""}
                  </span>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="lv-mini-btn is-active"
                      disabled={sweepingBurner}
                      onClick={() => void handleSweepPendingDirectBurner()}
                    >
                      {sweepingBurner ? "Recovering…" : "Recover SOL & close buffer"}
                    </button>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => {
                        void navigator.clipboard?.writeText(pendingDirectBurner.secretHex);
                        setLiveStatus("Copied 64-byte Direct Self-Pay temporary keypair hex to clipboard.");
                      }}
                    >
                      Copy key
                    </button>
                    {pendingDirectBurner.lamports !== null &&
                      pendingDirectBurner.lamports <= 5_000n &&
                      pendingDirectBurner.bufferOpen === false &&
                      pendingDirectBurner.ticketOpen === false && (
                        <button
                          type="button"
                          className="lv-mini-btn"
                          disabled={sweepingBurner}
                          onClick={() => void handleClearEmptyDirectBurner()}
                        >
                          Clear empty entry
                        </button>
                      )}
                  </div>
                </div>
              )}

              {liveError && (
                <div className="lv-error-bar" role="alert">
                  <AlertCircle size={15} />
                  <span>{liveError}</span>
                </div>
              )}

              {liveStatus && (
                <div className="lv-notice-bar" role="status">
                  <ShieldCheck size={15} />
                  <span style={{ flex: 1 }}>{liveStatus}</span>
                </div>
              )}

              {/* Mobile quick-jump bar so Deposit/Send/Card/Exit are 1 tap away on narrow screens */}
              <div className="lv-mobile-jump" role="navigation" aria-label="Jump to wallet actions">
                {(
                  [
                    ["deposit", "Deposit"],
                    ["send", "Send"],
                    ["card", "Card"],
                    ["exit", "Exit"],
                  ] as const
                ).map(([tabId, lbl]) => (
                  <button
                    key={tabId}
                    type="button"
                    className={`lv-mini-btn ${walletTab === tabId ? "is-active" : ""}`}
                    onClick={() => {
                      setWalletTab(tabId);
                      document.getElementById("wallet-actions")?.scrollIntoView({ behavior: "auto", block: "start" });
                    }}
                  >
                    {lbl} ↓
                  </button>
                ))}
              </div>

              {/* 2-Column Swiss Ledger Workspace */}
              <div className="lv-workspace">
                {/* LEFT STICKY CARD: Shielded Balances, Everyday Card, Receive Address & Progressive Drawers */}
                <section className={`lv-card lv-private-card ${strangerView ? "is-stranger" : ""}`}>
                  <div className="lv-card-head">
                    <span className="lv-ledger-kicker is-ok">
                      {strangerView ? "What Solana observers see" : "Shielded vault"}
                    </span>
                    <div className="lv-card-head-right">
                      <button
                        type="button"
                        className={`lv-eyes-toggle ${strangerView ? "is-active" : ""}`}
                        aria-pressed={strangerView}
                        onClick={() => setLens(strangerView ? "owner" : "chain")}
                      >
                        {strangerView ? <EyeOff size={13} /> : <Eye size={13} />}
                        {strangerView ? "Back to my view" : "Solana view"}
                      </button>
                    </div>
                  </div>

                  <div className="lv-balance-list">
                    {(() => {
                      const verifiedOrActiveRows = unifiedAssetRows.filter(
                        (r) =>
                          r.descriptor.verified ||
                          r.privateTotal > 0n ||
                          r.mint === activeMint ||
                          customMints.includes(r.mint),
                      );
                      const unverifiedRows = unifiedAssetRows.filter((r) => !verifiedOrActiveRows.includes(r));
                      const displayRows = showUnverifiedTokens
                        ? [...verifiedOrActiveRows, ...unverifiedRows]
                        : verifiedOrActiveRows;
                      const firstReadyWalletRow =
                        validLiveSync && validLiveSync.notes.length === 0
                          ? unifiedAssetRows.find((r) => r.publicTotal > 0n && !r.descriptor.unsupportedReason)
                          : null;

                      return (
                        <>
                          {firstReadyWalletRow && !strangerView && (
                            <div
                              style={{
                                padding: "8px 10px",
                                borderRadius: 4,
                                background: "rgba(33, 98, 69, 0.08)",
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: 8,
                                fontSize: 12.5,
                              }}
                            >
                              <span>
                                You have{" "}
                                <strong className="mono">
                                  {formatCompactBalance(firstReadyWalletRow.publicTotal, firstReadyWalletRow.descriptor.decimals, 4)}{" "}
                                  {firstReadyWalletRow.descriptor.symbol}
                                </strong>{" "}
                                ready to make private.
                              </span>
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => {
                                  selectAssetRow(firstReadyWalletRow.mint);
                                  setWalletTab("deposit");
                                }}
                              >
                                Shield {firstReadyWalletRow.descriptor.symbol}
                              </button>
                            </div>
                          )}

                          {displayRows.length === 0 && !strangerView && (
                            <div
                              style={{
                                padding: "10px 12px",
                                borderRadius: 4,
                                border: "1px dashed var(--rule)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 8,
                                fontSize: 12.5,
                              }}
                            >
                              <span>
                                {connectedPubkey
                                  ? walletDiscoveryIncomplete
                                    ? `Wallet balances could not be fully loaded from Solana RPC on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} (partial discovery). Retry sync or paste a mint address below.`
                                    : `No positive balances detected in your connected wallet or Vault on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} yet. Paste any SPL or Token-2022 mint below to track it.`
                                  : "Connect your Solana wallet to automatically load every SOL, SPL, and Token-2022 asset you hold—or track any mint address below."}
                              </span>
                              {connectedPubkey && walletDiscoveryIncomplete && (
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  style={{ alignSelf: "flex-start" }}
                                  onClick={() => void syncLiveCluster(cluster)}
                                >
                                  Retry wallet sync
                                </button>
                              )}
                              {!connectedPubkey && (
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  style={{ alignSelf: "flex-start" }}
                                  onClick={() => void connectInjectedWallet()}
                                >
                                  <Wallet size={13} /> Connect wallet
                                </button>
                              )}
                            </div>
                          )}

                          {displayRows.map((row) => {
                            const isSelected = row.mint === activeMint;
                            const d = row.descriptor;
                            return (
                              <button
                                key={row.mint}
                                type="button"
                                className="lv-balance-row"
                                onClick={() => selectAssetRow(row.mint)}
                                style={{
                                  width: "100%",
                                  textAlign: "left",
                                  cursor: "pointer",
                                  background: isSelected ? "rgba(18, 18, 16, 0.055)" : "transparent",
                                  borderRadius: 4,
                                  paddingLeft: 6,
                                  paddingRight: 6,
                                }}
                              >
                                <div style={{ minWidth: 0 }}>
                                  <span className="lv-row-title" style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                    <span>{d.symbol}</span>
                                    <span className="mono" style={{ fontSize: 11, opacity: 0.6 }}>
                                      {d.shortMint}
                                    </span>
                                    {d.isToken2022 && (
                                      <span className="mono" style={{ fontSize: 10, padding: "1px 4px", border: "1px solid currentColor", borderRadius: 3 }}>
                                        T22
                                      </span>
                                    )}
                                    {d.unsupportedReason && (
                                      <span style={{ fontSize: 10, color: "#9c2b28" }}>Blocked</span>
                                    )}
                                  </span>
                                  <span>
                                    {strangerView
                                      ? "Sealed commitments · hidden on Solscan"
                                      : d.unsupportedReason
                                        ? d.unsupportedReason
                                        : connectedPubkey
                                          ? `Wallet: ${formatCompactBalance(row.publicTotal, d.decimals, 4)} ${d.symbol} · ${row.privateNoteCount} private note(s)`
                                          : validLiveSync
                                            ? `${row.privateNoteCount} private note(s)`
                                            : "Syncing live from Solana…"}
                                  </span>
                                </div>
                                <span className={`lv-balance-amt mono ${row.privateTotal > 0n ? "is-pine" : ""}`}>
                                  {strangerView
                                    ? "Hidden"
                                    : `${formatCompactBalance(row.privateTotal, d.decimals, d.decimals === 6 ? 2 : 4)} ${d.symbol}`}
                                </span>
                              </button>
                            );
                          })}

                          {unverifiedRows.length > 0 && (
                            <button
                              type="button"
                              className="lv-inline-link"
                              style={{ alignSelf: "flex-start", fontSize: 12, marginTop: 2 }}
                              onClick={() => setShowUnverifiedTokens((v) => !v)}
                            >
                              {showUnverifiedTokens
                                ? "Hide unverified wallet tokens"
                                : `Show ${unverifiedRows.length} unverified wallet token(s)`}
                            </button>
                          )}

                          {validLiveSync && validLiveSync.unknownMintHintsCount > 0 && (
                            <div style={{ fontSize: 12, color: "#8c5319", padding: "6px 8px", border: "1px solid rgba(140,83,25,0.28)", borderRadius: 4 }}>
                              {validLiveSync.unknownMintHintsCount} private note(s) belong to a token mint not yet tracked — paste its mint below to reveal.
                            </div>
                          )}

                          <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                            <input
                              type="text"
                              className="lv-input mono"
                              style={{ fontSize: 12, padding: "6px 8px", flex: 1 }}
                              value={customMintInput}
                              onChange={(e) => setCustomMintInput(e.target.value)}
                              placeholder="Track any SPL or Token-2022 mint…"
                              aria-label="Track any SPL or Token-2022 mint address"
                            />
                            <button
                              type="button"
                              className="lv-mini-btn"
                              disabled={resolvingMint || !customMintInput.trim()}
                              onClick={() => void handleAddCustomMint()}
                            >
                              {resolvingMint ? "…" : "Track"}
                            </button>
                          </div>
                        </>
                      );
                    })()}

                    <div className="lv-balance-row">
                      <div>
                        <span className="lv-row-title">Everyday Spending Card</span>
                        <span>
                          {strangerView
                            ? "Independent hash-based card · unlinked to Vault on-chain"
                            : "Any Classic SPL token · 1,024 one-time taps · 1 TX"}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="lv-copy-chip"
                        onClick={() => setWalletTab("card")}
                      >
                        Open card
                      </button>
                    </div>
                  </div>

                  {/* Receive address + progressive-disclosure controls (Zero clutter unless expanded!) */}
                  <div className="lv-private-foot">
                    {walletInfo && (
                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <span>{strangerView ? "Audren address (never written on-chain)" : "Your private receive address"}</span>
                          <button
                            type="button"
                            className="lv-inline-link"
                            onClick={() => setShowFullAddress((v) => !v)}
                          >
                            {showFullAddress ? "Compact aud1…" : "Full PQ audpq1…"}
                          </button>
                        </div>
                        <div className="lv-addr-row">
                          <code className="mono">
                            {showFullAddress
                              ? shortHash(walletInfo.fullAddress, 14, 10)
                              : shortHash(walletInfo.compactAddress, 14, 10)}
                          </code>
                          <button
                            type="button"
                            className="lv-copy-chip"
                            onClick={() => void copyAddress(showFullAddress ? "full" : "compact")}
                          >
                            {addrCopied ? <Check size={12} /> : <Copy size={12} />}
                            {addrCopied ? "Copied" : "Copy"}
                          </button>
                        </div>
                      </div>
                    )}

                    {/* Drawer 1: Recovery seed & backup */}
                    <details className="demo-key-details">
                      <summary>
                        Recovery seed &amp; backup{" "}
                        {seedBackedUp ? "· Saved ✓" : "· Backup needed before depositing"}
                      </summary>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 10 }}>
                        <p className="lv-receipt-copy">
                          <strong>Recovery seed alone</strong> restores spendable Vault balances, incoming notes, spent marks (via fee-free Solana RPC reads), and your Spending Card sweep rights (executing <code>0x16 EmergencySweepCard</code> is a signed Solana transaction).{" "}
                          <strong>Export an encrypted backup</strong> to also preserve saved outgoing contact channels (for cheaper repeat sends), receipts, pending operation records, permissions, and Card signing state.
                        </p>
                        <div className="lv-addr-row">
                          <code className="mono">{shortHash(seedHex, 12, 10)}</code>
                          <button type="button" className="lv-copy-chip" onClick={() => void copyRecoverySeed()}>
                            {seedCopied ? <Check size={12} /> : <Copy size={12} />}
                            {seedCopied ? "Seed copied" : "Copy seed"}
                          </button>
                          <button
                            type="button"
                            className="lv-copy-chip"
                            disabled={txBusy}
                            onClick={() => {
                              void (async () => {
                                const res = await applySeed(bytesToHex(randomBytes(32)), false);
                                if (res === "busy") return;
                                const reason = lastSessionOnlyReasonRef.current;
                                setLiveStatus(
                                  res === "session_only"
                                    ? `New seed loaded in this session only (${reason === "unavailable" ? "browser storage is unavailable" : reason === "wallet_switched" ? "another tab switched wallets" : "browser storage is full"}) — copy or export your seed before closing this tab.`
                                    : res === "partial_metadata"
                                      ? "New seed persisted to disk, but browser storage was full for a concurrent background update."
                                      : "Generated a fresh recovery seed — copy or export an encrypted backup before depositing.",
                                );
                              })();
                            }}
                          >
                            New seed
                          </button>
                        </div>
                        <div className="lv-backup-row">
                          <input
                            type="text"
                            aria-label="Restore 64-character hex recovery seed"
                            className="lv-input mono"
                            placeholder="Paste 64-hex seed to restore…"
                            value={restoreSeedInput}
                            onChange={(e) => setRestoreSeedInput(e.target.value)}
                          />
                          <button
                            type="button"
                            className="lv-mini-btn"
                            disabled={txBusy}
                            onClick={() => {
                              if (txBusyRef.current) {
                                setLiveError("Wait for the active transaction to finish before changing your recovery seed.");
                                return;
                              }
                              const cleaned = restoreSeedInput.trim().toLowerCase();
                              if (!/^[0-9a-f]{64}$/.test(cleaned)) {
                                setLiveError("Recovery seed must be exactly 64 hexadecimal characters (32 bytes).");
                                return;
                              }
                              if (cleaned === SAMPLE_SEED_HEX) {
                                setLiveError("Refusing to restore the public sample seed; enter or generate a unique 32-byte seed.");
                                return;
                              }
                              void (async () => {
                                const res = await applySeed(cleaned, false);
                                if (res === "busy") return;
                                setRestoreSeedInput("");
                                const reason = lastSessionOnlyReasonRef.current;
                                setLiveStatus(
                                  res === "session_only"
                                    ? reason === "unavailable"
                                      ? "Recovery seed loaded in this session only (browser storage is unavailable) — enable site storage and restore again to persist."
                                      : reason === "wallet_switched"
                                        ? "Recovery seed loaded in this session only because another tab switched wallets — copy or export your seed before closing this tab."
                                        : "Recovery seed loaded in this session only (browser storage is full) — free browser storage space and restore again to persist."
                                    : res === "partial_metadata"
                                      ? "Recovery seed persisted to disk, but browser storage was full so Spending Card counters or concurrent contact/permission updates stayed in this session — free browser storage space and restore again to finish saving."
                                      : /^([0-9a-f]{2})\1{31}$/.test(cleaned)
                                        ? "Repeated-byte test seed restored for recovery/withdrawal only — deposits are blocked until you generate a unique random seed."
                                        : "Recovery seed restored — syncing your shielded balances automatically… Confirm backup before depositing.",
                                );
                              })();
                            }}
                          >
                            Restore
                          </button>
                        </div>
                        <div style={{ borderTop: "1px solid var(--border-subtle, #e4dfd5)", paddingTop: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                          <span className="lv-label">
                            Encrypted backup (seed + saved contacts + history · AES-256-GCM)
                          </span>
                          <div className="lv-backup-row">
                            <input
                              type="password"
                              aria-label="Passphrase for encrypted vault backup"
                              className="lv-input"
                              placeholder="Passphrase (min 8 chars)…"
                              value={backupPassphrase}
                              onChange={(e) => setBackupPassphrase(e.target.value)}
                            />
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => void handleExportEncryptedBackup()}
                            >
                              Export .json
                            </button>
                            <label
                              className="lv-mini-btn"
                              style={{ cursor: txBusy ? "not-allowed" : "pointer", opacity: txBusy ? 0.55 : 1, display: "inline-flex", alignItems: "center" }}
                            >
                              Import
                              <input
                                type="file"
                                accept="application/json,.json"
                                disabled={txBusy}
                                style={{ display: "none" }}
                                onChange={(e) => {
                                  const f = e.target.files?.[0] ?? null;
                                  e.target.value = "";
                                  void handleImportEncryptedBackup(f);
                                }}
                              />
                            </label>
                          </div>
                          {backupStatus && <span className="lv-receipt-copy">{backupStatus}</span>}
                        </div>
                      </div>
                    </details>

                    {/* Drawer 2: Submission route (Neutral Protocol — Gateway is 100% optional!) */}
                    <details className="demo-key-details">
                      <summary>
                        Submission route ·{" "}
                        {submissionMode === "direct"
                          ? "Direct wallet (no gateway)"
                          : submissionMode === "custom"
                            ? `Custom (${activeGatewayHost})`
                            : `${activeGatewayHost} (optional)`}
                      </summary>
                      <div className="lv-custom-relay" style={{ marginTop: 10 }}>
                        <p className="lv-receipt-copy">
                          Audren is a neutral Solana protocol. Gateways are 100% optional: submit directly with your wallet, use any community gateway, or self-host your own.
                        </p>
                        <div className="lv-quick-pills">
                          {(
                            [
                              ["gateway", "Default gateway"],
                              ["custom", "Custom gateway URL"],
                              ["direct", "Direct (no gateway)"],
                            ] as const
                          ).map(([k, lbl]) => (
                            <button
                              key={k}
                              type="button"
                              className={`lv-quick-pill ${submissionMode === k ? "is-active" : ""}`}
                              onClick={() => setSubmissionMode(k)}
                            >
                              {lbl}
                            </button>
                          ))}
                        </div>
                        {submissionMode === "custom" && (
                          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                            <input
                              type="url"
                              className="lv-input mono"
                              placeholder="https://your-gateway.example.com (or http://localhost:8787)"
                              value={customGatewayUrl}
                              onChange={(e) => setCustomGatewayUrl(e.target.value)}
                            />
                            {customGatewayUrl.trim().length > 0 && !customGatewayUrlValid && (
                              <span style={{ fontSize: 12, color: "#9c2b28" }}>
                                Enter a valid <code>https://</code> URL (or <code>http://localhost</code> for local dev).
                              </span>
                            )}
                          </div>
                        )}
                        <span style={{ fontSize: 12 }}>
                          Want zero dependency on third-party infrastructure?{" "}
                          <Link href="/gateways/" className="lv-inline-link">
                            Run your own gateway
                          </Link>{" "}
                          or{" "}
                          <Link href="/developers/#raw" className="lv-inline-link">
                            call Solana directly without an SDK
                          </Link>
                          .
                        </span>
                      </div>
                    </details>
                  </div>
                </section>

                {/* RIGHT ACTION WORKBENCH: 5 Crisp Tabs (Deposit · Send · Card · Swap · Exit) */}
                <section id="wallet-actions" className="lv-card lv-simple-action">
                  <div
                    className="lv-verb-tabs"
                    role="tablist"
                    aria-label="Wallet actions"
                  >
                    {(
                      [
                        ["deposit", "Deposit", "Any token", ArrowDownToLine],
                        ["send", "Send", "Private pay", Send],
                        ["card", "Card", "1-TX tap", CreditCard],
                        ["swap", "Swap", "SDK / CPI", ArrowLeftRight],
                        ["exit", "Exit", "Withdraw", ArrowUpFromLine],
                      ] as const
                    ).map(([id, title, sub, Icon]) => (
                      <button
                        key={id}
                        type="button"
                        role="tab"
                        aria-selected={walletTab === id}
                        className={`lv-verb-tab ${walletTab === id ? "is-active" : ""}`}
                        onClick={() => {
                          if (id === walletTab) return;
                          setWalletTab(id);
                          setLiveError(null);
                        }}
                      >
                        <span className="lv-verb-title">
                          <Icon size={13} aria-hidden="true" /> {title}
                        </span>
                        <span>{sub}</span>
                      </button>
                    ))}
                  </div>

                  {/* TAB: DEPOSIT (Dynamic — Native SOL, WSOL, Classic SPL & Token-2022 from connected wallet!) */}
                  {walletTab === "deposit" && (
                    <div className="lv-simple-body">
                      {depositSources.length > 0 ? (
                        <div className="lv-field-block">
                          <label className="lv-label" htmlFor="audren-deposit-asset">
                            Wallet asset to shield ({cluster === "mainnet-beta" ? "Mainnet" : "Devnet"})
                          </label>
                          <select
                            id="audren-deposit-asset"
                            className="lv-input mono"
                            value={activeDepositSource.key}
                            onChange={(e) => {
                              const nextSrc = depositSources.find((d) => d.key === e.target.value);
                              setDepositSourceKey(e.target.value);
                              if (nextSrc) setActiveMint(nextSrc.mint);
                              setDepositAmountInput("");
                            }}
                          >
                            {depositSources.map((src) => (
                              <option key={src.key} value={src.key}>
                                {src.label} — {formatCompactBalance(src.balance, src.descriptor.decimals, 6)} {src.descriptor.symbol}
                                {src.descriptor.isToken2022 ? " [Token-2022]" : ""}
                                {src.descriptor.unsupportedReason ? " [Unsupported]" : ""}
                              </option>
                            ))}
                          </select>
                        </div>
                      ) : (
                        <div className="lv-quote-card" style={{ padding: "10px 12px" }}>
                          <span style={{ fontSize: 12.5 }}>
                            {connectedPubkey
                              ? walletDiscoveryIncomplete
                                ? `Wallet balance discovery was incomplete on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} due to an RPC error. Retry sync to load your wallet balances.`
                                : `No positive balances detected in your connected wallet on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} yet.`
                              : "Connect your Solana wallet above to load your real SOL, SPL, and Token-2022 balances."}
                          </span>
                          {connectedPubkey && walletDiscoveryIncomplete && (
                            <button
                              type="button"
                              className="lv-mini-btn is-active"
                              style={{ marginTop: 6 }}
                              onClick={() => void syncLiveCluster(cluster)}
                            >
                              Retry wallet sync
                            </button>
                          )}
                        </div>
                      )}

                      {activeDepositSource.descriptor.unsupportedReason && (
                        <div className="lv-error-bar" role="status">
                          <AlertCircle size={15} />
                          <span>{activeDepositSource.descriptor.unsupportedReason}</span>
                        </div>
                      )}

                      <div className="lv-field-block">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <label className="lv-label" htmlFor="audren-deposit-amount">
                            {depositSources.length > 0 ? `Amount to shield (${activeDepositSource.descriptor.symbol})` : "Amount to shield"}
                          </label>
                          {activeDepositSource.balance > 0n && (
                            <button
                              type="button"
                              className="lv-inline-link mono"
                              style={{ fontSize: 12 }}
                              onClick={() => {
                                const feeReserve = activeDepositSource.isNativeSol ? 5_000_000n : 0n;
                                const usable =
                                  activeDepositSource.balance > feeReserve
                                    ? activeDepositSource.balance - feeReserve
                                    : 0n;
                                setDepositAmountInput(
                                  usable > 0n ? formatTokenAmount(usable, activeDepositSource.descriptor.decimals) : "",
                                );
                              }}
                            >
                              Max ({formatTokenAmount(activeDepositSource.balance, activeDepositSource.descriptor.decimals, 4)}{" "}
                              {activeDepositSource.descriptor.symbol}
                              {activeDepositSource.isNativeSol ? " · leaves fee buffer" : ""})
                            </button>
                          )}
                        </div>
                        <input
                          id="audren-deposit-amount"
                          type="text"
                          inputMode="decimal"
                          className="lv-input lv-amount-big mono"
                          value={depositAmountInput}
                          onChange={(e) => setDepositAmountInput(e.target.value)}
                          placeholder={activeDepositSource.isNativeSol ? "0.01" : "10"}
                        />
                        {activeDepositSource.isNativeSol && (
                          <div className="lv-quick-pills">
                            {DEPOSIT_PRESETS.map((amt) => (
                              <button
                                key={amt}
                                type="button"
                                className={`lv-quick-pill mono ${depositAmountInput === amt ? "is-active" : ""}`}
                                onClick={() => setDepositAmountInput(amt)}
                              >
                                {amt} SOL
                              </button>
                            ))}
                          </div>
                        )}
                      </div>

                      {!activeDepositSource.isNativeSol &&
                        activeDepositSource.descriptor.hasTransferFee &&
                        (activeDepositSource.descriptor.transferFeeBps ?? 0) > 0 &&
                        (() => {
                          try {
                            const g = parseStrictWebAmount(depositAmountInput || "0", activeDepositSource.descriptor.decimals);
                            if (g <= 0n) return null;
                            const fee = computeToken2022TransferFee(
                              g,
                              activeDepositSource.descriptor.transferFeeBps ?? 0,
                              activeDepositSource.descriptor.transferFeeMax ?? 0n,
                            );
                            const net = g - fee;
                            return (
                              <p className="lv-quote-loading">
                                Token-2022 transfer fee ({((activeDepositSource.descriptor.transferFeeBps ?? 0) / 100).toFixed(2)}%):{" "}
                                <strong>
                                  You send {formatTokenAmount(g, activeDepositSource.descriptor.decimals, activeDepositSource.descriptor.decimals)} →{" "}
                                  {formatTokenAmount(net, activeDepositSource.descriptor.decimals, activeDepositSource.descriptor.decimals)}{" "}
                                  {activeDepositSource.descriptor.symbol} becomes private
                                </strong>
                                .
                              </p>
                            );
                          } catch {
                            return null;
                          }
                        })()}

                      {(!seedBackedUp || isUnsafeDepositSeed) && (
                        <label className="lv-checkbox-card">
                          <input
                            type="checkbox"
                            checked={seedBackedUp && !isUnsafeDepositSeed}
                            disabled={isUnsafeDepositSeed}
                            onChange={(e) => {
                              const ok = e.target.checked && !isUnsafeDepositSeed;
                              setSeedBackedUp(ok);
                              const st = activeStorage();
                              if (st) {
                                writeSeedForEpoch({
                                  storage: st,
                                  epoch: journalEpochRef.current,
                                  seedHex: seedHexRef.current,
                                  backedUp: ok,
                                });
                              } else if (ok) {
                                setLiveStatus(
                                  "Backup confirmed for this session only — copy or export your encrypted backup before closing or reloading this tab.",
                                );
                              }
                            }}
                          />
                          <div style={{ flex: 1 }}>
                            <span className="lv-checkbox-title">
                              {isUnsafeDepositSeed
                                ? "Weak sample or repeated-byte test seed — deposits are blocked (withdrawals remain open)"
                                : "I have backed up my 32-byte recovery seed (required to enable live deposits)"}
                            </span>
                            <span>
                              {isUnsafeDepositSeed
                                ? "Generate a unique random seed under Recovery seed & backup before shielding funds."
                                : "Your seed restores every shielded note on any device."}{" "}
                              {!isUnsafeDepositSeed && (
                                <button
                                  type="button"
                                  className="lv-inline-link"
                                  onClick={(e) => {
                                    e.preventDefault();
                                    void copyRecoverySeed();
                                  }}
                                >
                                  {seedCopied ? "Copied ✓" : "Copy recovery seed now"}
                                </button>
                              )}
                            </span>
                          </div>
                        </label>
                      )}

                      <p className="lv-quote-loading">
                        Submits 1 direct Solana transaction (no gateway needed; creates the pool token account automatically if this is a brand-new mint). Deposit amount is public at entry; future private spends stay sealed.
                      </p>

                      {parsedDepositState && !parsedDepositState.ok && (
                        <div className="lv-error-bar" role="status">
                          <AlertCircle size={15} />
                          <span>{parsedDepositState.error}</span>
                        </div>
                      )}

                      {connectedPubkey ? (
                        <button
                          type="button"
                          className="btn-primary lv-submit-btn"
                          disabled={
                            txBusy ||
                            !validLiveSync ||
                            isUnsafeDepositSeed ||
                            !seedBackedUp ||
                            !parsedDepositState?.ok ||
                            (!activeDepositSource.isNativeSol && activeDepositSource.balance <= 0n) ||
                            Boolean(activeDepositSource.descriptor.unsupportedReason)
                          }
                          onClick={() => void handleLiveDeposit()}
                        >
                          {txBusy ? <Loader2 size={15} className="spin" /> : <ArrowDownToLine size={15} />}
                          {txBusy
                            ? `Shielding ${activeDepositSource.descriptor.symbol}…`
                            : parsedDepositState?.ok
                              ? `Shield ${formatTokenAmount(parsedDepositState.amount, activeDepositSource.descriptor.decimals, activeDepositSource.descriptor.decimals)} ${activeDepositSource.descriptor.symbol}`
                              : `Shield ${activeDepositSource.descriptor.symbol}`}
                        </button>
                      ) : (
                        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn-primary"
                            style={{ flex: 1 }}
                            onClick={() => void connectInjectedWallet()}
                          >
                            <Wallet size={15} /> Connect Solana wallet to shield
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => setMode("sandbox")}
                          >
                            Try without a wallet
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB: PRIVATE SEND (Dynamic — ONLY actual shielded Vault assets!) */}
                  {walletTab === "send" && (
                    <div className="lv-simple-body">
                      {selectableShieldedMints.length > 0 && (
                        <div className="lv-field-block">
                          <span className="lv-label">Shielded asset ({activeDescriptor.symbol} · {activeDescriptor.shortMint})</span>
                          <div className="lv-quick-pills">
                            {selectableShieldedMints.map((item) => (
                              <button
                                key={item.mint}
                                type="button"
                                className={`lv-quick-pill ${activeMint === item.mint ? "is-active" : ""}`}
                                onClick={() => selectAssetRow(item.mint)}
                              >
                                {item.descriptor.symbol}
                                {item.balance > 0n
                                  ? ` (${formatTokenAmount(item.balance, item.descriptor.decimals, 4)})`
                                  : ""}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-send-amount">
                          {transferRecipientInput.trim()
                            ? `Exact amount (${activeDescriptor.symbol})`
                            : `Exact amount (${activeDescriptor.symbol} · blank = 50% self-split)`}
                        </label>
                        <input
                          id="audren-send-amount"
                          type="text"
                          inputMode="decimal"
                          className="lv-input mono"
                          value={sendAmountInput}
                          onChange={(e) => setSendAmountInput(e.target.value)}
                          placeholder={activeDescriptor.decimals === 9 ? "e.g. 0.005" : "e.g. 10.00"}
                        />
                      </div>

                      {activeNotes.length > 0 && (
                        <div className="lv-quick-pills">
                          {(
                            [
                              [25n, "25%"],
                              [50n, "50%"],
                              [90n, "90%"],
                            ] as const
                          ).map(([pct, lbl]) => {
                            const fee = activeSendFeePreview ? activeSendFeePreview.feeLam : 0n;
                            const avail = activeShieldedBalance > fee ? activeShieldedBalance - fee : 0n;
                            const val = (avail * pct) / 100n;
                            return (
                              <button
                                key={lbl}
                                type="button"
                                className="lv-quick-pill mono"
                                disabled={val <= 0n}
                                onClick={() => {
                                  if (val > 0n) {
                                    setSendAmountInput(
                                      formatTokenAmount(val, activeDescriptor.decimals, activeDescriptor.decimals),
                                    );
                                  }
                                }}
                              >
                                {lbl}
                              </button>
                            );
                          })}
                        </div>
                      )}

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-send-recipient">
                          Recipient Audren address (optional — leave blank to privately split or merge notes)
                        </label>
                        <input
                          id="audren-send-recipient"
                          type="text"
                          className="lv-input mono"
                          value={transferRecipientInput}
                          onChange={(e) => setTransferRecipientInput(e.target.value)}
                          placeholder="aud1… or audpq1… (blank = private self-split)"
                        />
                        {savedSendChannel && (
                          <span className="sb-confirmed-pill" style={{ alignSelf: "flex-start", marginTop: 4 }}>
                            Saved contact channel · 13 B repeat memo (skips 1,120 B handshake)
                          </span>
                        )}
                        {(() => {
                          const trimmed = transferRecipientInput.trim();
                          if (!isValidSolanaPubkey(trimmed)) return null;
                          return (
                            <div className="lv-error-bar" role="status" style={{ marginTop: 6, flexWrap: "wrap", gap: 8 }}>
                              <AlertCircle size={15} />
                              <span style={{ flex: 1 }}>
                                That looks like a public Solana wallet address — use the <strong>Exit</strong> tab for public withdrawals.
                              </span>
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => {
                                  setExitDestInput(trimmed);
                                  setExitAmountInput(sendAmountInput.trim());
                                  setTransferRecipientInput("");
                                  setSendAmountInput("");
                                  setWalletTab("exit");
                                }}
                              >
                                Move to Exit tab
                              </button>
                            </div>
                          );
                        })()}
                      </div>

                      {activeNotes.length > 0 ? (
                        <>
                          {quoteError && submissionMode !== "direct" && (
                            <div className="lv-error-bar" role="status" style={{ flexWrap: "wrap", gap: 8 }}>
                              <AlertCircle size={15} />
                              <span style={{ flex: 1 }}>
                                <strong>{quoteError.code}:</strong> {quoteError.message}
                              </span>
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                <button
                                  type="button"
                                  className="lv-mini-btn"
                                  onClick={() => {
                                    setQuoteError(null);
                                    setQuoteRefreshTick((t) => t + 1);
                                  }}
                                >
                                  Retry quote
                                </button>
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  onClick={() => setSubmissionMode("direct")}
                                >
                                  Pay network fees yourself (Direct Self-Pay)
                                </button>
                              </div>
                            </div>
                          )}

                          {submissionMode !== "direct" && activeSendFeePreview ? (() => {
                            const sendSecLeft = activeSendFeePreview.expiresAtMs
                              ? Math.max(0, Math.ceil((activeSendFeePreview.expiresAtMs - quoteNowMs) / 1000))
                              : null;
                            const sendExpired = sendSecLeft !== null && sendSecLeft <= 0;
                            const isSponsoredSend = activeSendFeePreview.feeLam === 0n;
                            return (
                            <div className="lv-quote-card">
                              <div className="lv-quote-head">
                                <span>
                                  {sendRoutePlan?.route === "consolidate_first"
                                    ? "Note consolidation needed"
                                    : sendRoutePlan?.route === "insufficient_balance"
                                      ? "Insufficient shielded balance"
                                      : "Live private send quote"}
                                </span>
                                <span className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                                  {activeGatewayHost}
                                  {sendExpired ? (
                                    <span style={{ color: "var(--vermilion)" }}>· Expired</span>
                                  ) : sendSecLeft !== null ? (
                                    <span>· {sendSecLeft}s</span>
                                  ) : null}
                                  <button
                                    type="button"
                                    className="lv-inline-link"
                                    style={{ fontSize: 11 }}
                                    onClick={() => setQuoteRefreshTick((t) => t + 1)}
                                  >
                                    Refresh
                                  </button>
                                </span>
                              </div>
                              <div className="lv-quote-pair">
                                <div>
                                  <span>Shielded {activeDescriptor.symbol}</span>
                                  <span className="lv-quote-val mono">
                                    {formatTokenAmount(activeShieldedBalance, activeDescriptor.decimals, activeDescriptor.decimals)} {activeDescriptor.symbol}
                                  </span>
                                </div>
                                <div>
                                  <span>
                                    {isSponsoredSend
                                      ? "Sponsored fee (0 user fee)"
                                      : `Gateway fee (${activeSendFeePreview.kemCount > 0 ? "1st contact · new channel" : "repeat/self"})`}
                                  </span>
                                  <span className="lv-quote-val mono">
                                    {isSponsoredSend
                                      ? `0 ${activeDescriptor.symbol}`
                                      : `${formatTokenAmount(activeSendFeePreview.feeLam, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}`}
                                  </span>
                                </div>
                                <div>
                                  <span>Private change</span>
                                  <span className="lv-quote-val is-pine mono">
                                    {sendRoutePlan?.selection.ok
                                      ? `${formatTokenAmount(sendRoutePlan.selection.change, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}`
                                      : "—"}
                                  </span>
                                </div>
                              </div>
                              <p className="lv-quote-loading" style={{ marginTop: 6, marginBottom: 0 }}>
                                {sendExpired
                                  ? "This quote expired — click Refresh (or click Send to load and review the updated fee before submitting)."
                                  : isSponsoredSend
                                    ? "Sponsored by gateway (0 token fee on-chain — token mint is not exposed by a relay fee transfer)."
                                    : `Paid in ${activeDescriptor.symbol} (${activeSendFeePreview.pricingMode ?? "cost-recovery"}${activeSendFeePreview.pricingSource ? ` · ${activeSendFeePreview.pricingSource}` : ""}). Because a token relay fee settles on-chain, the fee mint, fee amount, and gateway fee account are public on Solana while recipient and transfer amount stay hidden.`}
                              </p>
                            </div>
                            );
                          })() : quotingFee && submissionMode !== "direct" ? (
                            <p className="lv-quote-loading">Fetching live network &amp; relay quote…</p>
                          ) : null}

                          {submissionMode === "direct" && (
                            <p className="lv-quote-loading">
                              <strong>Direct Self-Pay (no gateway):</strong> Your wallet pays Solana network fees directly (~0.001 SOL net; temporary ~0.093 SOL buffer rent auto-refunds). Your wallet address is public on-chain as fee payer.
                            </p>
                          )}

                          {sendRoutePlan && (
                            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                              <p className="lv-quote-loading" style={{ margin: 0 }}>{sendRoutePlan.summary} {sendRoutePlan.privacyNote}</p>
                              {sendRoutePlan.route === "consolidate_first" && (
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  style={{ alignSelf: "flex-start" }}
                                  onClick={() => {
                                    setTransferRecipientInput("");
                                    setSendAmountInput("");
                                    setLiveError(null);
                                  }}
                                >
                                  Prepare 1-step private merge (2 largest notes)
                                </button>
                              )}
                            </div>
                          )}

                          {parsedSendState && !parsedSendState.ok && (
                            <div className="lv-error-bar" role="status">
                              <AlertCircle size={15} />
                              <span>{parsedSendState.error}</span>
                            </div>
                          )}

                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={
                              txBusy ||
                              !validLiveSync ||
                              validLiveSync.poolPauseState >= 1 ||
                              sendRoutePlan?.route === "blocked" ||
                              sendRoutePlan?.route === "insufficient_balance" ||
                              sendRoutePlan?.route === "consolidate_first" ||
                              (submissionMode !== "direct" && quoteError !== null) ||
                              (parsedSendState !== null && !parsedSendState.ok) ||
                              (transferRecipientInput.trim().length > 0 && !parsedSendState?.ok)
                            }
                            onClick={() => void handlePrivateSend()}
                          >
                            {txBusy ? <Loader2 size={15} className="spin" /> : <Send size={15} />}
                            {txBusy
                              ? "Proving & settling…"
                              : parsedSendState && !parsedSendState.ok
                                ? `Enter a valid ${activeDescriptor.symbol} amount`
                                : transferRecipientInput.trim()
                                  ? parsedSendState?.ok
                                    ? `Prove & send ${formatTokenAmount(parsedSendState.amount, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol} privately`
                                    : `Enter ${activeDescriptor.symbol} amount to send`
                                  : parsedSendState?.ok
                                    ? `Prove & split ${formatTokenAmount(parsedSendState.amount, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol} privately`
                                    : `Prove & split ${activeDescriptor.symbol} privately`}
                          </button>
                        </>
                      ) : (
                        <div className="lv-empty-action">
                          <p>
                            You don’t have a shielded {activeDescriptor.symbol} note on {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} yet. Shield {activeDescriptor.symbol} first—or try an instant local proof in the Sandbox.
                          </p>
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            <button type="button" className="lv-mini-btn is-active" onClick={() => setWalletTab("deposit")}>
                              Shield {activeDescriptor.symbol}
                            </button>
                            <button type="button" className="lv-mini-btn" onClick={() => setMode("sandbox")}>
                              Try local proof in Sandbox
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB: EVERYDAY SPENDING CARD */}
                  {walletTab === "card" && (
                    <div className="lv-simple-body">
                      <div className="lv-field-block">
                        <h3 className="demo-step">Everyday Spending Card · 1-TX hash-locked checkout</h3>
                        <p className="lv-receipt-copy">
                          Load pocket money once from your Vault onto a dedicated Card account (1,024 one-time RFC 8554{" "}
                          <code>LMS_SHA256_M32_H10</code> + <code>LMOTS_SHA256_N32_W4</code> signatures, 1 Solana transaction per tap, 0 B pool page growth). Card checkout amounts and merchant addresses are <strong>public on Solana</strong>, while your main Vault stays separate and your recovery seed can sweep unused Card funds back via <code>0x16 EmergencySweepCard</code>.
                        </p>
                      </div>

                      {walletInfo && (
                        <div className="lv-quote-card">
                          <div className="lv-quote-head">
                            <span>Your production Card #0 (derived from recovery seed)</span>
                            <span className="mono">1,024 one-time positions</span>
                          </div>
                          <div className="lv-quote-pair">
                            <div>
                              <span>Card #0 PDA</span>
                              <span className="lv-quote-val mono">{shortHash(walletInfo.card0Pda, 8, 6)}</span>
                            </div>
                            <div>
                              <span>Network execution</span>
                              <span className="lv-quote-val mono">5,000 lamports base + priority</span>
                            </div>
                            <div>
                              <span>Live Gateway tap quote ({cluster === "mainnet-beta" ? "Mainnet" : "Devnet"})</span>
                              <span className="lv-quote-val is-pine mono">
                                {cardPricing.loading
                                  ? "Fetching…"
                                  : cardPricing.pricing?.cardPayUsdc
                                    ? BigInt(cardPricing.pricing.cardPayUsdc.totalFeeAtomic) === 0n
                                      ? "$0.00 (sponsored) · 1 TX"
                                      : cardPricing.pricing.cardPayUsdc.feeMint === WSOL_MINT
                                        ? `${formatTokenAmount(BigInt(cardPricing.pricing.cardPayUsdc.totalFeeAtomic), cardPricing.pricing.cardPayUsdc.mintDecimals, 6)} SOL · 1 TX`
                                        : `${formatUsdcFee(cardPricing.pricing.cardPayUsdc)} · 1 TX`
                                    : "Live quote unavailable · 1 TX"}
                              </span>
                            </div>
                          </div>
                          <p className="lv-quote-loading" style={{ marginTop: 6, marginBottom: 0 }}>
                            Real on-chain Card setup (<code>0x12 InitCard</code>), Vault funding (<code>0x0A</code>), and taps (<code>0x13 CardPay</code>) run via <code>@audren-xyz/sdk</code>, CLI, or raw Solana instructions. The button below runs an isolated local cryptographic demo only.
                          </p>
                        </div>
                      )}

                      <div className="lv-quote-card" style={{ borderStyle: "dashed" }}>
                        <div className="lv-quote-head">
                          <span>Local cryptographic demo · isolated ephemeral key</span>
                          <span className="mono">
                            {demoCardState ? `Demo tap #${demoCardState.q + 1} / 1,024 (q = ${demoCardState.q})` : "0 demo taps · no real funds"}
                          </span>
                        </div>
                        <p className="lv-receipt-copy" style={{ marginBottom: 8 }}>
                          Uses a separate ephemeral demo keypair strictly in memory — sends no Solana transaction and <strong>never consumes or touches your real Card #0 signing state</strong>.
                        </p>
                        <button type="button" className="btn-primary lv-submit-btn" onClick={runLocalCardDemoTap}>
                          <CreditCard size={15} /> Test a $5.00 tap locally (isolated demo key · RFC 8554 LMS_H10)
                        </button>
                      </div>

                      <div role="status" aria-live="polite">
                        {demoCardState && (
                          <div className="lv-receipt-verdict is-valid">
                            <strong>Local demo tap #{demoCardState.q + 1} (q = {demoCardState.q}) verified</strong> ({demoCardState.coffeeUsdc}, {demoCardState.sigLen.toLocaleString()} B hash signature · isolated demo key, no Mainnet tx) · Amount tamper rejected ✓ · Nonce replay rejected ✓
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* TAB: ATOMIC DEFI SWAP */}
                  {walletTab === "swap" && (
                    <div className="lv-simple-body">
                      <div className="lv-field-block">
                        <h3 className="demo-step">Atomic DeFi via 16 shared escrows (SDK &amp; Program CPI)</h3>
                        <p className="lv-receipt-copy">
                          <strong>Web app status:</strong> In-browser swap execution is not yet wired in this web wallet (for either unfunded or funded accounts). Atomic <code>0x0A ExecViaEscrow</code> swaps are live on Mainnet today via <code>@audren-xyz/sdk</code> (<code>AudrenSwapRouter</code>) and Solana program CPI.
                        </p>
                      </div>

                      <div className="lv-quote-card">
                        <div className="lv-quote-head">
                          <span>Protocol-agnostic routing</span>
                          <span className="mono">~80% CU free for DEX routes</span>
                        </div>
                        <p className="lv-quote-loading">
                          Supported adapters in the optional SDK (or wire any Solana router directly via{" "}
                          <code>0x0A ExecViaEscrow</code>):{" "}
                          <strong>{SUPPORTED_AGGREGATORS.join(" · ")} · Kamino Lending</strong>. Observers see the escrow shard, router, token pair, and traded amounts on Solana, while the pool hides cryptographically which shielded note funded the trade or owns the output (subject to timing/amount side channels).
                        </p>
                      </div>

                      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                        <Link href="/how-it-works/#defi" className="btn-primary" style={{ flex: 1 }}>
                          See how escrow swaps work <ArrowUpRight size={15} />
                        </Link>
                        <Link href="/developers/" className="btn-secondary">
                          Swap &amp; CPI code
                        </Link>
                      </div>
                    </div>
                  )}

                  {/* TAB: WITHDRAW / EXIT (Dynamic — ONLY actual shielded Vault assets!) */}
                  {walletTab === "exit" && (
                    <div className="lv-simple-body">
                      {selectableShieldedMints.length > 0 && (
                        <div className="lv-field-block">
                          <span className="lv-label">Shielded asset ({activeDescriptor.symbol} · {activeDescriptor.shortMint})</span>
                          <div className="lv-quick-pills">
                            {selectableShieldedMints.map((item) => (
                              <button
                                key={item.mint}
                                type="button"
                                className={`lv-quick-pill ${activeMint === item.mint ? "is-active" : ""}`}
                                onClick={() => selectAssetRow(item.mint)}
                              >
                                {item.descriptor.symbol}
                                {item.balance > 0n
                                  ? ` (${formatTokenAmount(item.balance, item.descriptor.decimals, 4)})`
                                  : ""}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-exit-amount">
                          Amount to withdraw from Vault ({activeDescriptor.symbol} · blank ={" "}
                          {activeNotes.length > 2 ? "exit top 2 notes" : "full exit"})
                        </label>
                        <input
                          id="audren-exit-amount"
                          type="text"
                          inputMode="decimal"
                          className="lv-input mono"
                          value={exitAmountInput}
                          onChange={(e) => setExitAmountInput(e.target.value)}
                          placeholder={
                            activeNotes.length > 2
                              ? "Blank = exit top 2 notes (or type partial amount to keep private change)"
                              : "Blank = full exit (or type partial amount to keep private change)"
                          }
                        />
                        {activeExitPlan &&
                          activeExitPlan.transferFeeHops > 0 &&
                          activeExitPlan.pubOut > 0n && (
                            <p className="lv-quote-loading" style={{ marginTop: 6 }}>
                              Token-2022 transfer fee ({((activeDescriptor.transferFeeBps ?? 0) / 100).toFixed(2)}%{" "}
                              {activeExitPlan.transferFeeHops === 2 ? "× 2 hops via escrow" : "× 1 hop"}):{" "}
                              <strong>
                                {activeExitPlan.route === "full_exit" && activeExitPlan.feeAmt > 0n
                                  ? `Note ${formatTokenAmount(activeExitPlan.selectedTotal, activeDescriptor.decimals, activeDescriptor.decimals)} − ${formatTokenAmount(activeExitPlan.feeAmt, activeDescriptor.decimals, activeDescriptor.decimals)} relay fee → `
                                  : `Vault debits ${formatTokenAmount(activeExitPlan.pubOut, activeDescriptor.decimals, activeDescriptor.decimals)} → `}
                                Recipient receives ~
                                {formatTokenAmount(activeExitPlan.recipientNet, activeDescriptor.decimals, activeDescriptor.decimals)}{" "}
                                {activeDescriptor.symbol} net
                              </strong>
                              .
                            </p>
                          )}
                      </div>

                      {activeNotes.length > 0 && (
                        <div className="lv-quick-pills">
                          <button
                            type="button"
                            className={`lv-quick-pill ${exitAmountInput.trim() === "" ? "is-active" : ""}`}
                            onClick={() => setExitAmountInput("")}
                          >
                            {activeNotes.length > 2 ? "Full exit (top 2 notes)" : "Full exit"}
                          </button>
                          {(
                            [
                              [25n, "25% + private change"],
                              [50n, "50% + private change"],
                            ] as const
                          ).map(([pct, lbl]) => {
                            const val = (activeShieldedBalance * pct) / 100n;
                            return (
                              <button
                                key={lbl}
                                type="button"
                                className="lv-quick-pill"
                                disabled={val <= 0n}
                                onClick={() => {
                                  if (val > 0n) {
                                    setExitAmountInput(
                                      formatTokenAmount(val, activeDescriptor.decimals, activeDescriptor.decimals),
                                    );
                                  }
                                }}
                              >
                                {lbl}
                              </button>
                            );
                          })}
                        </div>
                      )}

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-exit-dest">
                          Destination Solana address (works even for a fresh 0-SOL wallet — missing token account is created automatically)
                        </label>
                        <input
                          id="audren-exit-dest"
                          type="text"
                          className="lv-input mono"
                          value={exitDestInput}
                          onChange={(e) => setExitDestInput(e.target.value)}
                          placeholder={connectedPubkey ? `Default: ${connectedPubkey}` : "Paste any Solana address…"}
                        />
                        {(() => {
                          const trimmed = exitDestInput.trim();
                          if (!trimmed) return null;
                          if (isValidAudrenAddress(trimmed) || (trimmed.length > 44 && /^aud(?:pq)?1/i.test(trimmed))) {
                            return (
                              <div className="lv-error-bar" role="status" style={{ marginTop: 6, flexWrap: "wrap", gap: 8 }}>
                                <AlertCircle size={15} />
                                <span style={{ flex: 1 }}>
                                  That looks like a private Audren address — use the <strong>Send</strong> tab for private recipient payments.
                                </span>
                                <button
                                  type="button"
                                  className="lv-mini-btn is-active"
                                  onClick={() => {
                                    setTransferRecipientInput(trimmed);
                                    setSendAmountInput(exitAmountInput.trim());
                                    setExitDestInput("");
                                    setExitAmountInput("");
                                    setWalletTab("send");
                                  }}
                                >
                                  Move to Send tab
                                </button>
                              </div>
                            );
                          }
                          if (!isValidSolanaPubkey(trimmed)) {
                            return (
                              <div className="lv-error-bar" role="status" style={{ marginTop: 6 }}>
                                <AlertCircle size={15} />
                                <span>Enter a valid 32-byte Base58 Solana wallet address.</span>
                              </div>
                            );
                          }
                          return null;
                        })()}
                      </div>

                      {activeNotes.length > 0 ? (
                        <>
                          {quoteError && (
                            <div className="lv-error-bar" role="status" style={{ flexWrap: "wrap", gap: 8 }}>
                              <AlertCircle size={15} />
                              <span style={{ flex: 1 }}>
                                <strong>{quoteError.code}:</strong> {quoteError.message}
                              </span>
                              {submissionMode !== "direct" && (
                                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                  <button
                                    type="button"
                                    className="lv-mini-btn"
                                    onClick={() => {
                                      setQuoteError(null);
                                      setQuoteRefreshTick((t) => t + 1);
                                    }}
                                  >
                                    Retry quote
                                  </button>
                                  <button
                                    type="button"
                                    className="lv-mini-btn is-active"
                                    onClick={() => setSubmissionMode("direct")}
                                  >
                                    Pay network fees yourself (Direct Self-Pay)
                                  </button>
                                </div>
                              )}
                            </div>
                          )}

                          {submissionMode !== "direct" && activeExitPlan && activeExitPlan.quote ? (() => {
                            const isRunnableExit =
                              (activeExitPlan.route === "full_exit" ||
                                activeExitPlan.route === "one_way_escrow_payout") &&
                              activeExitPlan.plan.selection.ok &&
                              activeExitPlan.recipientNet > 0n;
                            const prec = activeDescriptor.decimals;
                            const selCount = activeExitPlan.plan.selection.ok
                              ? activeExitPlan.plan.selection.selected.length
                              : 0;
                            const untouchedCount = Math.max(0, activeNotes.length - selCount);
                            const exitSecLeft = activeExitPlan.quote.expiresAtMs
                              ? Math.max(0, Math.ceil((activeExitPlan.quote.expiresAtMs - quoteNowMs) / 1000))
                              : null;
                            const exitExpired = exitSecLeft !== null && exitSecLeft <= 0;
                            const isSponsoredExit = activeExitPlan.feeAmt === 0n;
                            return (
                              <div className="lv-quote-card">
                                <div className="lv-quote-head">
                                  <span>
                                    {activeExitPlan.route === "one_way_escrow_payout"
                                      ? activeExitPlan.privateChange > 0n
                                        ? "Exact-amount payout + private change"
                                        : "Exact-amount payout via escrow"
                                      : activeExitPlan.route === "full_exit"
                                        ? "Atomic Full Exit quote"
                                        : activeExitPlan.route === "blocked"
                                          ? "Withdrawal paused / unavailable"
                                          : activeExitPlan.route === "consolidate_first"
                                            ? "Note consolidation needed"
                                            : activeExitPlan.plan.selection.ok && activeExitPlan.recipientNet === 0n
                                              ? "Amount too small after fees"
                                              : "Insufficient balance for withdrawal"}
                                  </span>
                                  <span className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                                    {activeGatewayHost}
                                    {exitExpired ? (
                                      <span style={{ color: "var(--vermilion)" }}>· Expired</span>
                                    ) : exitSecLeft !== null ? (
                                      <span>· {exitSecLeft}s</span>
                                    ) : null}
                                    <button
                                      type="button"
                                      className="lv-inline-link"
                                      style={{ fontSize: 11 }}
                                      onClick={() => setQuoteRefreshTick((t) => t + 1)}
                                    >
                                      Refresh
                                    </button>
                                  </span>
                                </div>
                                {isRunnableExit ? (
                                  <>
                                    <div className="lv-quote-pair">
                                      <div>
                                        <span>
                                          You receive (net)
                                          {activeNotes.length > 1 ? ` · ${selCount}/${activeNotes.length} notes` : ""}
                                        </span>
                                        <span className="lv-quote-val mono">
                                          {formatTokenAmount(activeExitPlan.recipientNet, prec, prec)} {activeDescriptor.symbol}
                                        </span>
                                      </div>
                                      <div>
                                        <span>
                                          {isSponsoredExit
                                            ? "Sponsored (0 user fee)"
                                            : `Gateway relay fee${activeExitPlan.quote.ataRentLam > 0n ? " (incl. new token account)" : ""}`}
                                        </span>
                                        <span className="lv-quote-val mono">
                                          {isSponsoredExit
                                            ? `0 ${activeDescriptor.symbol}`
                                            : `${formatTokenAmount(activeExitPlan.feeAmt, prec, prec)} ${activeDescriptor.symbol}`}
                                        </span>
                                      </div>
                                      <div>
                                        <span>Private change kept</span>
                                        <span className="lv-quote-val is-pine mono">
                                          {`${formatTokenAmount(activeExitPlan.privateChange, prec, prec)} ${activeDescriptor.symbol}`}
                                        </span>
                                      </div>
                                    </div>
                                    {exitExpired && (
                                      <p className="lv-quote-loading" style={{ marginTop: 6, marginBottom: 0, color: "var(--vermilion)" }}>
                                        Quote expired — click Refresh (or click Withdraw to load and confirm the updated quote before signing).
                                      </p>
                                    )}
                                    {untouchedCount > 0 && (
                                      <p className="lv-quote-loading" style={{ marginTop: 6, marginBottom: 0 }}>
                                        Exits {selCount} of {activeNotes.length} shielded notes; your other {untouchedCount} note(s) stay untouched in Vault.
                                      </p>
                                    )}
                                  </>
                                ) : (
                                  <div className="lv-quote-pair">
                                    <div>
                                      <span>Shielded {activeDescriptor.symbol}</span>
                                      <span className="lv-quote-val mono">
                                        {formatTokenAmount(activeShieldedBalance, prec, prec)} {activeDescriptor.symbol}
                                      </span>
                                    </div>
                                    <div>
                                      <span>
                                        Quoted fee{activeExitPlan.quote.ataRentLam > 0n ? " (incl. new token account)" : ""}
                                      </span>
                                      <span className="lv-quote-val mono">
                                        {formatTokenAmount(activeExitPlan.feeAmt, prec, prec)} {activeDescriptor.symbol}
                                      </span>
                                    </div>
                                    <div>
                                      <span>Vault impact</span>
                                      <span className="lv-quote-val is-pine mono">Unchanged</span>
                                    </div>
                                  </div>
                                )}
                              </div>
                            );
                          })() : quotingFee ? (
                            <p className="lv-quote-loading">
                              {submissionMode === "direct"
                                ? "Checking live Token-2022 transfer fee & resolving exact route…"
                                : "Planning withdrawal & fetching live quote…"}
                            </p>
                          ) : null}

                          {submissionMode === "direct" && (
                            <p className="lv-quote-loading">
                              <strong>Direct Self-Pay (no gateway):</strong> Your wallet pays Solana fees directly (~0.001 SOL net; ~0.093 SOL buffer rent auto-refunds; creates recipient token account if needed). Your wallet address is public on-chain as fee payer.
                            </p>
                          )}

                          {activeExitPlan && activeExitPlan.transferFeeHops > 0 && activeExitPlan.pubOut > 0n && (
                            <p className="lv-quote-loading">
                              <strong>
                                Estimated recipient net:{" "}
                                {formatTokenAmount(activeExitPlan.recipientNet, activeDescriptor.decimals, activeDescriptor.decimals)}{" "}
                                {activeDescriptor.symbol}
                              </strong>{" "}
                              (after{" "}
                              {formatTokenAmount(activeExitPlan.transferFeeWithheld, activeDescriptor.decimals, activeDescriptor.decimals)}{" "}
                              {activeDescriptor.symbol} Token-2022 transfer fee at{" "}
                              {(activeExitPlan.transferFeeBps / 100).toFixed(2)}% across{" "}
                              {activeExitPlan.transferFeeHops} hop{activeExitPlan.transferFeeHops === 1 ? "" : "s"}).
                            </p>
                          )}

                          <p className="lv-quote-loading">
                            {activeExitPlan
                              ? `${activeExitPlan.summary} ${activeExitPlan.privacyNote}`
                              : quotingFee
                                ? "Checking live token extensions & resolving exact route…"
                                : "Whole-note exits unwrap WSOL to native SOL atomically and remain open during soft pause within per-mint VaultGuard limits. Enter a partial amount to withdraw exact funds while keeping private change in your Vault."}
                          </p>

                          {parsedExitState && !parsedExitState.ok && (
                            <div className="lv-error-bar" role="status">
                              <AlertCircle size={15} />
                              <span>{parsedExitState.error}</span>
                            </div>
                          )}

                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={
                              txBusy ||
                              !validLiveSync ||
                              (parsedExitState !== null && !parsedExitState.ok) ||
                              (!connectedPubkey && !exitDestInput.trim()) ||
                              (exitDestInput.trim().length > 0 && !isValidSolanaPubkey(exitDestInput)) ||
                              activeExitPlan?.route === "blocked" ||
                              activeExitPlan?.route === "insufficient_balance" ||
                              activeExitPlan?.route === "consolidate_first"
                            }
                            onClick={() => void handleFullExit()}
                          >
                            {txBusy ? <Loader2 size={15} className="spin" /> : <ArrowUpFromLine size={15} />}
                            {txBusy
                              ? "Proving & withdrawing…"
                              : parsedExitState && !parsedExitState.ok
                                ? `Enter a valid ${activeDescriptor.symbol} amount`
                                : !connectedPubkey && !exitDestInput.trim()
                                  ? "Enter destination Solana address"
                                  : exitDestInput.trim().length > 0 && !isValidSolanaPubkey(exitDestInput)
                                    ? "Enter a valid Solana destination"
                                  : activeExitPlan?.route === "blocked"
                                    ? "Withdrawals paused"
                                    : activeExitPlan?.route === "insufficient_balance"
                                      ? activeExitPlan.plan.selection.ok && activeExitPlan.recipientNet === 0n
                                        ? "Amount too small after fees"
                                        : "Insufficient balance for withdrawal"
                                      : activeExitPlan?.route === "consolidate_first"
                                        ? "Consolidate notes first (Send tab)"
                                      : activeExitPlan?.route === "one_way_escrow_payout"
                                        ? activeExitPlan.privateChange > 0n
                                          ? `Withdraw ${formatTokenAmount(activeExitPlan.recipientNet, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}${activeExitPlan.transferFeeHops > 0 ? " net" : ""} (+ private change)`
                                          : `Withdraw ${formatTokenAmount(activeExitPlan.recipientNet, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}${activeExitPlan.transferFeeHops > 0 ? " net" : ""} (via escrow)`
                                        : activeExitPlan?.route === "full_exit"
                                          ? `Full Exit ${formatTokenAmount(activeExitPlan.recipientNet, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}`
                                          : parsedExitState?.ok
                                            ? `Withdraw ${formatTokenAmount(parsedExitState.amount, activeDescriptor.decimals, activeDescriptor.decimals)} ${activeDescriptor.symbol}`
                                            : activeNotes.length > 2
                                              ? `Withdraw top 2 ${activeDescriptor.symbol} notes`
                                              : `Withdraw all ${activeDescriptor.symbol}`}
                          </button>
                        </>
                      ) : (
                        <div className="lv-empty-action">
                          <p>
                            No shielded {activeDescriptor.symbol} note available to withdraw on {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} yet.
                          </p>
                          <button type="button" className="lv-mini-btn is-active" onClick={() => setWalletTab("deposit")}>
                            Shield {activeDescriptor.symbol} first
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </section>
              </div>

              {/* Confirmed transaction receipts strip */}
              {txReceipts.length > 0 && (
                <section className="lv-audit-card" aria-label="Recent transactions">
                  <div className="lv-audit-head">
                    <h3>Verified on Solana</h3>
                    <span className="sb-confirmed-pill mono">{txReceipts.length} receipt(s)</span>
                  </div>
                  <div className="lv-balance-list">
                    {txReceipts.map((r) => (
                      <div key={r.sig} className="lv-balance-row">
                        <div>
                          <span className="lv-row-title">{r.label}</span>
                          <span className="mono">{r.status === "confirmed" ? "Confirmed" : "Submitted"}</span>
                        </div>
                        <a
                          href={solscanTxUrl(r.sig, r.cluster)}
                          target="_blank"
                          rel="noreferrer"
                          className="lv-ledger-ext mono"
                        >
                          {shortHash(r.sig, 8, 6)} <ArrowUpRight size={12} />
                        </a>
                      </div>
                    ))}
                  </div>
                </section>
              )}
            </div>
          )}

          {/* ==================== MODE 2: FIRST-CLASS PROOF PERMISSIONS ==================== */}
          {modeResolved && mode === "permissions" && (
            <div className="lv-shell">
              {/* Wallet & Cluster Connection Bar — loads user's real Vault & connected wallet assets dynamically */}
              <div className="lv-bar">
                <div className="lv-cluster-switch" role="group" aria-label="Solana cluster for proof permissions">
                  <button
                    type="button"
                    className={cluster === "mainnet-beta" ? "is-active" : ""}
                    disabled={txBusy || permBusy}
                    onClick={() => switchCluster("mainnet-beta")}
                  >
                    <span className="lv-live-dot" aria-hidden="true" /> Mainnet
                  </button>
                  <button
                    type="button"
                    className={cluster === "devnet" ? "is-active" : ""}
                    disabled={txBusy || permBusy}
                    onClick={() => switchCluster("devnet")}
                  >
                    Devnet
                  </button>
                </div>

                <div className="lv-bar-right">
                  <span className="lv-wallet-pill mono" role="status">
                    {syncing ? (
                      <>
                        <Loader2 size={12} className="spin" /> Syncing {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"}…
                      </>
                    ) : validLiveSync ? (
                      <>
                        <Check size={12} /> Pool #0 · {validLiveSync.nextBundleIdx.toString()} bundles
                      </>
                    ) : (
                      <>Connecting to Solana…</>
                    )}
                  </span>
                  {connectedPubkey ? (
                    <>
                      <span className="lv-wallet-pill mono">
                        <Wallet size={12} /> {walletSource} · {shortHash(connectedPubkey, 4, 4)}
                      </span>
                      <button type="button" className="lv-mini-btn" disabled={txBusy || permBusy} onClick={disconnectWallet}>
                        Disconnect
                      </button>
                    </>
                  ) : (
                    <button type="button" className="lv-mini-btn is-active" onClick={() => void connectInjectedWallet()}>
                      <Wallet size={13} /> Connect wallet
                    </button>
                  )}
                </div>
              </div>

              <div className="lv-workspace">
                {/* LEFT CARD: Share Proof of Funds Sheet */}
                <section className="lv-card">
                  <div className="lv-card-head">
                    <span className="lv-ledger-kicker is-ok">Share proof of funds</span>
                    <span className="lv-wallet-pill mono">0 Solana txs</span>
                  </div>
                  <div className="lv-simple-body">
                    <p className="lv-receipt-copy">
                      Separates <strong>snapshot time</strong>, <strong>proof expiration</strong>, and{" "}
                      <strong>permission duration</strong>—without ever sharing your spending key or permanent viewing key.
                    </p>

                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="perm-recipient">Recipient</label>
                        <input
                          id="perm-recipient"
                          type="text"
                          className="lv-input"
                          value={permRecipient}
                          onChange={(e) => setPermRecipient(e.target.value)}
                        />
                      </div>
                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="perm-purpose">Purpose</label>
                        <input
                          id="perm-purpose"
                          type="text"
                          className="lv-input"
                          value={permPurpose}
                          onChange={(e) => setPermPurpose(e.target.value)}
                        />
                      </div>
                    </div>

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-end" }}>
                      <div className="lv-field-block" style={{ flex: "1 1 240px", minWidth: 0 }}>
                        <label className="lv-label" htmlFor="perm-min">
                          {effectivePermDescriptor
                            ? `Minimum ${effectivePermDescriptor.symbol} (${effectivePermDescriptor.shortMint}) threshold — exact balance stays hidden`
                            : "Asset & minimum threshold — exact balance stays hidden"}
                        </label>
                        {selectablePermissionMints.length > 0 ? (
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {selectablePermissionMints.map((item) => (
                              <button
                                key={item.mint}
                                type="button"
                                className={`lv-quick-pill ${effectivePermMint === item.mint ? "is-active" : ""}`}
                                onClick={() => {
                                  selectAssetRow(item.mint);
                                  setPermMinInput(
                                    item.balance > 0n
                                      ? formatTokenAmount(item.balance, item.descriptor.decimals, item.descriptor.decimals)
                                      : item.publicBalance > 0n
                                        ? formatTokenAmount(item.publicBalance, item.descriptor.decimals, item.descriptor.decimals)
                                        : "1",
                                  );
                                }}
                              >
                                {item.descriptor.symbol}
                                {item.balance > 0n
                                  ? ` (${formatCompactBalance(item.balance, item.descriptor.decimals, 4)} vault)`
                                  : item.publicBalance > 0n
                                    ? ` (${formatCompactBalance(item.publicBalance, item.descriptor.decimals, 4)} wallet)`
                                    : ""}
                              </button>
                            ))}
                            <input
                              id="perm-min"
                              type="text"
                              className="lv-input mono"
                              style={{ flex: "1 1 110px", minWidth: 110 }}
                              value={permMinInput}
                              onChange={(e) => setPermMinInput(e.target.value)}
                            />
                          </div>
                        ) : (
                          <div
                            className="lv-quote-card"
                            style={{ padding: "8px 10px", display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}
                          >
                            <span style={{ fontSize: 12.5, flex: "1 1 180px" }}>
                              {connectedPubkey
                                ? walletDiscoveryIncomplete
                                  ? `Wallet balances could not be fully loaded on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} (partial RPC response). Retry sync or paste any SPL or Token-2022 mint below.`
                                  : `No positive Vault or wallet balances found on ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} yet — paste any SPL or Token-2022 mint below.`
                                : "Connect your Solana wallet to load your real tokens—or paste any SPL or Token-2022 mint below."}
                            </span>
                            {connectedPubkey && walletDiscoveryIncomplete && (
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => void syncLiveCluster(cluster)}
                              >
                                Retry wallet sync
                              </button>
                            )}
                            {!connectedPubkey && (
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => void connectInjectedWallet()}
                              >
                                <Wallet size={13} /> Connect wallet
                              </button>
                            )}
                          </div>
                        )}
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                          <input
                            type="text"
                            className="lv-input mono"
                            style={{ fontSize: 12, padding: "5px 8px", flex: "1 1 180px", minWidth: 160 }}
                            value={permCustomMintInput}
                            onChange={(e) => setPermCustomMintInput(e.target.value)}
                            placeholder="Use any SPL or Token-2022 mint address…"
                            aria-label="Add any SPL or Token-2022 mint for proof permission"
                          />
                          <button
                            type="button"
                            className="lv-mini-btn"
                            style={{ whiteSpace: "nowrap", flexShrink: 0 }}
                            disabled={resolvingMint || !permCustomMintInput.trim()}
                            onClick={() => void handleAddCustomMint(permCustomMintInput)}
                          >
                            {resolvingMint ? "…" : "Use mint"}
                          </button>
                        </div>
                      </div>
                      <div className="lv-field-block" style={{ flex: "0 0 auto" }}>
                        <span className="lv-label">Snapshot</span>
                        <div style={{ display: "flex", gap: 6 }}>
                          {(
                            [
                              ["live", "Live"],
                              ["historical", "Historical"],
                            ] as const
                          ).map(([k, lbl]) => (
                            <button
                              key={k}
                              type="button"
                              className={`lv-quick-pill ${permSnapKind === k ? "is-active" : ""}`}
                              style={{ whiteSpace: "nowrap" }}
                              onClick={() => setPermSnapKind(k)}
                            >
                              {lbl}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="lv-field-block">
                      <span className="lv-label">Permission duration</span>
                      <div className="lv-quick-pills">
                        {(
                          [
                            ["once", "Once"],
                            ["24h", "24 hours"],
                            ["7d", "7 days"],
                            ["30d", "30 days"],
                            ["scheduled", "Scheduled tomorrow"],
                            ["ongoing", "Until revoked"],
                          ] as const
                        ).map(([k, lbl]) => (
                          <button
                            key={k}
                            type="button"
                            className={`lv-quick-pill ${permAccess === k ? "is-active" : ""}`}
                            onClick={() => {
                              setPermAccess(k);
                              if (k === "once" || k === "scheduled") setPermCadence("once");
                            }}
                          >
                            {lbl}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                      <div className="lv-field-block">
                        <span className="lv-label">Verification cadence</span>
                        <div className="lv-quick-pills">
                          {(
                            [
                              ["once", "Once"],
                              ["daily", "Once daily"],
                              ["3_total", "Max 3 checks"],
                            ] as const
                          ).map(([k, lbl]) => (
                            <button
                              key={k}
                              type="button"
                              className={`lv-quick-pill ${permCadence === k ? "is-active" : ""}`}
                              onClick={() => setPermCadence(k)}
                            >
                              {lbl}
                            </button>
                          ))}
                        </div>
                      </div>
                      <div className="lv-field-block">
                        <span className="lv-label">Proof validity</span>
                        <div className="lv-quick-pills">
                          {(
                            [
                              [60, "60 sec"],
                              [300, "5 min"],
                              [3600, "1 hour"],
                            ] as const
                          ).map(([sec, lbl]) => (
                            <button
                              key={sec}
                              type="button"
                              className={`lv-quick-pill ${permTtlSec === sec ? "is-active" : ""}`}
                              onClick={() => setPermTtlSec(sec)}
                            >
                              {lbl}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    {(() => {
                      const canProveLive =
                        parsedPermState.ok &&
                        Boolean(
                          effectivePermMint &&
                            validLiveSync &&
                            selectSpendableNotes(validLiveSync.notes, deriveAssetIdKb(effectivePermMint), parsedPermState.amount).ok,
                        );
                      return (
                        <div className="lv-quote-card" style={{ padding: "8px 10px" }}>
                          <span style={{ fontSize: 12.5 }}>
                            {!effectivePermDescriptor ? (
                              <>
                                <strong>Data source: Waiting for wallet or mint</strong> — connect your Solana wallet to load your real balances, paste any SPL/Token-2022 mint above, or open the{" "}
                                <strong>Offline synthetic fixture demos</strong> drawer on the right to test without funds.
                              </>
                            ) : canProveLive ? (
                              <>
                                <strong>Data source: Live Vault balance</strong> ({formatCompactBalance(effectivePermShieldedBalance, effectivePermDescriptor.decimals, 4)} {effectivePermDescriptor.symbol} shielded on {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"}). Approving generates and locally verifies a proof against your synced notes (anchored to finalized Solana <code>SysvarClock</code>); use the independent verifier below to check a copied proof directly against live Solana <code>PoolState</code> &amp; <code>SysvarClock</code>.
                              </>
                            ) : (
                              <>
                                <strong>Data source: Offline sample demo (no live funds)</strong> — your shielded Vault currently holds{" "}
                                {formatCompactBalance(effectivePermShieldedBalance, effectivePermDescriptor.decimals, 4)} {effectivePermDescriptor.symbol}. Approving builds a simulated demonstration proof for {effectivePermDescriptor.symbol} so you can test expiry, recipient binding, and revocation without depositing first.
                              </>
                            )}
                          </span>
                        </div>
                      );
                    })()}

                    {!parsedPermState.ok && effectivePermDescriptor && (
                      <div className="lv-error-bar" role="status">
                        <AlertCircle size={15} />
                        <span>{parsedPermState.error}</span>
                      </div>
                    )}

                    {permError && (
                      <div className="lv-error-bar" role="alert">
                        <AlertCircle size={15} />
                        <span>{permError}</span>
                      </div>
                    )}

                    <button
                      type="button"
                      className="btn-primary lv-submit-btn"
                      disabled={permBusy || !parsedPermState.ok}
                      onClick={() => void runApprovePermissionAndProve()}
                    >
                      {permBusy ? <Loader2 size={15} className="spin" /> : <ShieldCheck size={15} />}
                      {permBusy
                        ? "Generating post-quantum proof…"
                        : !effectivePermDescriptor
                          ? "Connect wallet or paste a token mint"
                          : !parsedPermState.ok
                            ? `Enter a valid ${effectivePermDescriptor.symbol} threshold`
                            : "Approve permission & issue proof"}
                    </button>
                  </div>
                </section>

                {/* RIGHT CARD: Live Enforcement & Adversarial Checks */}
                <section className="lv-card">
                  <div className="lv-card-head">
                    <span className="lv-ledger-kicker is-ok">Live verification &amp; enforcement</span>
                    {permSession && (
                      <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                        <span className="lv-wallet-pill mono">
                          {permSession.isLiveVault ? `Live vault (${permSession.assetSymbol})` : `Sample (${permSession.assetSymbol})`}
                        </span>
                        <span className={permSession.revoked ? "lv-ledger-kicker is-warn" : "sb-confirmed-pill"}>
                          {permSession.revoked ? "Revoked" : "Active grant"}
                        </span>
                      </div>
                    )}
                  </div>
                  <div className="lv-simple-body">
                    {!permSession ? (
                      <div className="lv-empty-action">
                        <p>
                          Click <strong>Approve permission &amp; issue proof</strong> to generate a real zero-setup{" "}
                          <code>SmallWood+GKR</code> proof bound to your exact recipient, purpose, cadence, and validity window—then test replay, expiration, wrong recipient, post-spend, and instant revocation live.
                        </p>
                      </div>
                    ) : (
                      <>
                        <div className="sb-mini-proof">
                          <div className="sb-mini-proof-top mono">
                            <span>WASM {permSession.proveMs.toFixed(1)} ms · {permSession.proofBytes.toLocaleString()} B</span>
                            <span>challenge {shortHash(permSession.challengeHex, 8, 6)}</span>
                          </div>
                          <div className="lv-quick-pills">
                            <button type="button" className="lv-mini-btn" onClick={() => void runPermAdversarialCheck("replay")}>
                              Test replay
                            </button>
                            <button type="button" className="lv-mini-btn" onClick={() => void runPermAdversarialCheck("expiry")}>
                              Test expiry
                            </button>
                            <button type="button" className="lv-mini-btn" onClick={() => void runPermAdversarialCheck("recipient")}>
                              Wrong recipient
                            </button>
                            <button type="button" className="lv-mini-btn" onClick={() => void runPermAdversarialCheck("spend")}>
                              Post-spend check
                            </button>
                            <button
                              type="button"
                              className="lv-mini-btn"
                              disabled={permSession.revoked}
                              onClick={() => void runPermAdversarialCheck("revoke")}
                            >
                              {permSession.revoked ? "Revoked" : "Revoke permission"}
                            </button>
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => {
                                const g = permSession.controller.getGrant(permSession.grantId);
                                if (!g) return;
                                const env = serializePermissionPresentation(g, permSession.presentation);
                                const json = JSON.stringify(env, null, 2);
                                setPermVerifyInput(json);
                                setPermVerifyRecipient(g.recipient);
                                setPermVerifyPurpose(g.purpose);
                                if (typeof navigator !== "undefined" && navigator.clipboard) {
                                  void navigator.clipboard.writeText(json).then(() => {
                                    setPermCopied(true);
                                    setTimeout(() => setPermCopied(false), 1800);
                                  });
                                }
                              }}
                            >
                              {permCopied ? "Copied envelope ✓" : "Copy portable proof (.json)"}
                            </button>
                          </div>
                        </div>

                        <div role="status" aria-live="polite" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                          {permSession.checks.map((c, idx) => (
                            <div
                              key={`${c.label}-${idx}`}
                              className={`lv-receipt-verdict ${c.ok ? "is-valid" : "is-forged"}`}
                            >
                              <span style={{ display: "block", fontSize: 12, opacity: 0.82 }}>{c.label}</span>
                              <span className="mono">{c.outcome}</span>
                            </div>
                          ))}
                        </div>
                      </>
                    )}

                    <p className="lv-quote-loading">
                      <strong>Cryptographic &amp; on-chain clock boundary:</strong> Every timestamp (<code>notBefore</code>, <code>expiresAt</code>, grant window), recipient, purpose, mint, threshold, and nonce is cryptographically bound into the SmallWood+GKR challenge. Any verifier can check proofs directly against Solana’s on-chain <code>PoolState</code> &amp; <code>SysvarClock</code> via RPC with <strong>zero Gateway</strong> — nobody can extend expiry, change recipient/purpose, or pass a live check after funds are spent. Revocation stops all future wallet answers immediately. Because no protocol can erase a copy someone already saw before expiry, never share a permanent viewing key for temporary checks.
                    </p>

                    {/* Independent On-Chain Solana Clock + PoolState Verifier (Zero Gateway!) */}
                    <details className="demo-key-details">
                      <summary>Verify a copied proof directly against Solana PoolState &amp; Clock (no Gateway)</summary>
                      <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 10 }}>
                        <p className="lv-receipt-copy">
                          Paste any <code>audren-permission-presentation/v1</code> JSON envelope. This reads finalized{" "}
                          <code>PoolState</code> + <code>SysvarClock</code> directly from Solana RPC (zero Gateway) and rejects expired timestamps, tampered fields, wrong recipients, or spent notes.
                        </p>
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
                          <input
                            type="text"
                            className="lv-input"
                            value={permVerifyRecipient}
                            onChange={(e) => setPermVerifyRecipient(e.target.value)}
                            placeholder="Expected recipient (required)"
                            aria-label="Expected recipient for verification"
                          />
                          <input
                            type="text"
                            className="lv-input"
                            value={permVerifyPurpose}
                            onChange={(e) => setPermVerifyPurpose(e.target.value)}
                            placeholder="Expected purpose (optional)"
                            aria-label="Expected purpose for verification"
                          />
                          <input
                            type="text"
                            className="lv-input mono"
                            value={permVerifyMint}
                            onChange={(e) => setPermVerifyMint(e.target.value)}
                            placeholder="Expected mint (optional)"
                            aria-label="Expected mint for verification"
                          />
                          <input
                            type="text"
                            className="lv-input mono"
                            value={permVerifyMinInput}
                            onChange={(e) => setPermVerifyMinInput(e.target.value)}
                            placeholder="Expected min amount (optional)"
                            aria-label="Expected minimum amount for verification"
                          />
                        </div>
                        <textarea
                          rows={3}
                          className="lv-input mono"
                          style={{ fontSize: 11.5 }}
                          value={permVerifyInput}
                          onChange={(e) => setPermVerifyInput(e.target.value)}
                          placeholder='Paste audren-permission-presentation/v1 JSON here…'
                          aria-label="Permission proof JSON envelope"
                        />
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={permVerifyBusy || !permVerifyInput.trim()}
                          onClick={() => void runVerifyCopiedPermissionEnvelope()}
                        >
                          {permVerifyBusy ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}
                          {permVerifyBusy ? "Checking Solana PoolState & Clock…" : `Verify against live ${cluster === "mainnet-beta" ? "Mainnet" : "Devnet"} Clock & PoolState`}
                        </button>
                        <div role="status" aria-live="polite">
                          {permVerifyResult && (
                            <div className={`lv-receipt-verdict ${permVerifyResult.ok ? "is-valid" : "is-forged"}`}>
                              {permVerifyResult.detail}
                              {permVerifyResult.chainSlot && (
                                <span className="mono" style={{ display: "block", fontSize: 11.5, marginTop: 4 }}>
                                  Solana SysvarClock: slot {permVerifyResult.chainSlot} · {permVerifyResult.chainUnixTime}
                                </span>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </details>

                    {/* Progressive Disclosure: Offline Synthetic Fixture Demo (clearly separated from live wallet!) */}
                    <details className="demo-key-details">
                      <summary>Offline synthetic fixture demos (simulated notes — not your live wallet)</summary>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 10 }}>
                        <p className="lv-quote-loading" style={{ margin: 0 }}>
                          <strong>Synthetic offline demo:</strong> Runs real SmallWood+GKR WebAssembly math on locally generated fixture notes (e.g. 42.8 SOL / 18,400 USDC) without touching your connected wallet, live balances, or custom rule fields above.
                        </p>
                        <div className="lv-quick-pills">
                          {HOLDINGS_SAMPLES.map((item, i) => (
                            <button
                              key={item.id}
                              type="button"
                              disabled={verifyingHoldings}
                              className={`lv-quick-pill ${sampleIdx === i ? "is-active" : ""}`}
                              onClick={() => {
                                setSampleIdx(i);
                                setHoldingsResult(null);
                              }}
                            >
                              {item.label}
                            </button>
                          ))}
                        </div>
                        <p className="lv-receipt-copy">
                          <strong>Synthetic fixture ({activeSample.claimedMin})</strong> — {activeSample.summary}
                        </p>
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={verifyingHoldings}
                          onClick={() => void runRealHoldingsVerification(activeSample)}
                        >
                          {verifyingHoldings ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}
                          {verifyingHoldings
                            ? "Proving & verifying locally (may take a few seconds)…"
                            : `Run offline fixture check (${activeSample.label})`}
                        </button>
                        <div role="status" aria-live="polite">
                          {verifyingHoldings && (
                            <div className="lv-quote-loading">Generating SmallWood+GKR WebAssembly proof locally…</div>
                          )}
                          {holdingsResult && (
                            <div className={`lv-receipt-verdict ${holdingsResult.ok ? "is-valid" : "is-forged"}`}>
                              {holdingsResult.ok ? (
                                <Check size={13} style={{ display: "inline", verticalAlign: "middle" }} />
                              ) : (
                                <X size={13} style={{ display: "inline", verticalAlign: "middle" }} />
                              )}{" "}
                              {holdingsResult.detail} ({holdingsResult.proveMs.toFixed(1)} ms ·{" "}
                              {holdingsResult.proofBytes.toLocaleString()} B)
                            </div>
                          )}
                        </div>
                      </div>
                    </details>
                  </div>
                </section>
              </div>
            </div>
          )}

          {/* ==================== MODE 3: ZERO-WALLET SANDBOX ==================== */}
          {modeResolved && mode === "sandbox" && (
            <div className="lv-shell">
              <div className="lv-workspace">
                {/* LEFT CARD: Temporary Private Vault with 1-Click Public/Private Flip */}
                <section className={`lv-card lv-private-card ${sandboxPublicView ? "is-stranger" : ""}`}>
                  <div className="lv-card-head">
                    <span className="lv-ledger-kicker is-ok">
                      {sandboxPublicView ? "What Solana observers see" : "Isolated sandbox demo"}
                    </span>
                    <button
                      type="button"
                      className={`lv-eyes-toggle ${sandboxPublicView ? "is-active" : ""}`}
                      aria-pressed={sandboxPublicView}
                      onClick={() => setSandboxPublicView((v) => !v)}
                    >
                      {sandboxPublicView ? <EyeOff size={13} /> : <Eye size={13} />}
                      {sandboxPublicView ? "Show private view" : "Show public fields"}
                    </button>
                  </div>

                  <div className="lv-simple-body">
                    <p className="lv-receipt-copy">
                      {sandboxPublicView
                        ? "In a zero-fee / direct private send, Solana observers see sealed commitments, spent marks, and encrypted 13-byte memos—not your recipient or amount. When a Gateway charges a token relay fee on-chain, the fee mint, fee amount, and fee account are also public."
                        : "Runs strictly offline on ephemeral in-memory demo keys. Makes zero Gateway or Solana RPC calls, touches zero real wallet keys or funds, and loads only the integrity-checked 421 KB WebAssembly prover."}
                    </p>

                    <div className="sb-mini-proof is-dark-proof">
                      <div className="sb-mini-proof-top">
                        <span className="mono">Synthetic local demo note (0 fee)</span>
                        <span className="sb-confirmed-pill mono">Local only</span>
                      </div>
                      {sandboxPublicView ? (
                        <p className="mono">
                          Commitment {proofResult ? shortHash(proofResult.cmRootHex, 10, 8) : "0x94c1…7e2b"} · Memo{" "}
                          13 B encrypted · Spend mark {proofResult ? shortHash(proofResult.nf0Hex, 10, 8) : "sealed"}
                        </p>
                      ) : (
                        <p>
                          Synthetic note: <span className="lv-strong">2.0000 SOL</span> · Demo split (0 fee):{" "}
                          <span className="lv-strong">1.25 SOL</span> to Bob +{" "}
                          <span className="lv-strong">0.75 SOL</span> private change.
                        </p>
                      )}
                    </div>

                    <details className="demo-key-details">
                      <summary>Inspect sandbox WASM digest &amp; isolation</summary>
                      <div className="lv-balance-list" style={{ marginTop: 8 }}>
                        <div className="lv-balance-row">
                          <span>Key isolation</span>
                          <code className="mono">Ephemeral memory only</code>
                        </div>
                        <div className="lv-balance-row">
                          <span>Proving key download</span>
                          <code className="mono">0 B (transparent)</code>
                        </div>
                        <div className="lv-balance-row">
                          <span>WASM prover SHA-256</span>
                          <code className="mono">{shortHash(AUDREN.wasmSha256, 10, 8)}</code>
                        </div>
                      </div>
                    </details>
                  </div>
                </section>

                {/* RIGHT CARD: 3 Crisp 1-Click Live Cryptographic Demonstrations */}
                <section className="lv-card lv-simple-action">
                  <div className="lv-simple-body">
                    {/* Exercise 1: Zero-Setup PQ Proof */}
                    <div id="sandbox-proof" className="lv-field-block">
                      <h2 className="demo-step">1 · Generate a post-quantum payment proof</h2>
                      <p className="lv-receipt-copy">
                        Runs the integrity-verified 421 KB WebAssembly prover in a background Web Worker (<code>0 B</code> setup, zero elliptic curves). Typical proving takes &lt;1 s on modern desktop Chrome, or a few seconds on mobile/busy devices due to 20-bit PoW grinding.
                      </p>
                      <button
                        type="button"
                        className="btn-primary lv-submit-btn"
                        disabled={proving}
                        onClick={() => void runLiveWasmProof()}
                      >
                        {proving ? <Loader2 size={15} className="spin" /> : <Lock size={15} />}
                        {proving ? "Proving locally in Web Worker…" : "Generate & verify real PQ proof"}
                      </button>
                      <div role="status" aria-live="polite">
                        {proving && (
                          <div className="lv-quote-loading">Computing SmallWood+GKR proof locally…</div>
                        )}
                        {proofError && (
                          <div className="lv-receipt-verdict is-forged">{proofError}</div>
                        )}
                        {proofResult && (
                          <div className={`lv-receipt-verdict ${proofResult.verified ? "is-valid" : "is-forged"}`}>
                            <strong>{proofResult.verified ? "Local demo verified ✓" : "Failed"}</strong> ·{" "}
                            {proofResult.proveMs.toFixed(1)} ms · {proofResult.proofBytesLen.toLocaleString()} B · 0 B setup (synthetic note, no tx)
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Exercise 2: Everyday Coffee Tap (Isolated Demo Key) */}
                    <div id="sandbox-card" className="lv-field-block">
                      <h2 className="demo-step">2 · Tap an Everyday Spending Card (local demo)</h2>
                      <p className="lv-receipt-copy">
                        Signs a real one-time hash authorization (RFC 8554 <code>LMS_SHA256_M32_H10</code> + <code>LMOTS_SHA256_N32_W4</code>) for a $5.00 coffee using an isolated ephemeral key, then verifies tamper and replay rejection locally.
                      </p>
                      <button type="button" className="btn-secondary lv-submit-btn" onClick={runLocalCardDemoTap}>
                        <CreditCard size={15} /> Tap local demo card for $5.00 coffee
                      </button>
                      <div role="status" aria-live="polite">
                        {demoCardState && (
                          <div className="lv-receipt-verdict is-valid">
                            <strong>Local demo tap #{demoCardState.q + 1} (q = {demoCardState.q}) verified ✓</strong> ({demoCardState.sigLen.toLocaleString()} B hash signature · isolated key) · Tamper rejected ✓ · Replay rejected ✓
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Exercise 3: Post-Quantum Contact Channel */}
                    <div
                      id="sandbox-channel"
                      className="lv-field-block"
                      style={
                        sandboxFocus === "channel"
                          ? { outline: "2px solid var(--vault)", outlineOffset: 8, borderRadius: 4 }
                          : undefined
                      }
                    >
                      <h2 className="demo-step">3 · Post-quantum contact channel (13 B repeat memos)</h2>
                      <p className="lv-receipt-copy">
                        Establishes a hybrid post-quantum X-Wing handshake (IETF Internet-Draft{" "}
                        <code>draft-connolly-cfrg-xwing-kem-11</code>) once, then decrypts out-of-order 13-byte repeat memos using 24-bit (3-byte) view tags.
                      </p>
                      <button type="button" className="btn-secondary lv-submit-btn" onClick={runContactChannelDemo}>
                        <ShieldCheck size={15} /> Run X-Wing handshake &amp; out-of-order memos
                      </button>
                      <div role="status" aria-live="polite">
                        {channelState && (
                          <div className="lv-receipt-verdict is-valid">
                            <strong>Local channel demo verified ✓</strong> · First contact {channelState.xwingCtBytes.toLocaleString()} B X-Wing → repeat memos {channelState.repeatMemoBytes} B (24-bit tag{" "}
                            <code>0x{channelState.viewTagHex}</code>) · Recovered {channelState.recoveredAmountSol} SOL out-of-order
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                </section>
              </div>
            </div>
          )}
        </div>
      </main>
      <SiteFooter current="demo" />
    </div>
  );
}
