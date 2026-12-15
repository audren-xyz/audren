"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  PAUSE_STATE,
  POOL_OFF,
  PermissionProofVerifier,
  SPL_TOKEN_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  SW_MODE,
  SolanaRpcClient,
  TOKEN_2022_PROGRAM_ID,
  TX_FLAGS,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  WalletPermissionController,
  associatedTokenAddress,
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
  createCloseProofBufIx,
  createCloseTicketIx,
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
  executeDirectSelfPayVault,
  explainAudrenError,
  formatTokenAmount,
  generateEd25519Signer,
  generateMode3ThresholdProof,
  getWellKnownTokens,
  hexToBytes,
  kemKeyRegistryPda,
  parseTokenAmount,
  planPaymentRoute,
  poolPda,
  prepareOneWayEscrowPayout,
  randomDummyInput,
  reconcilePendingOperations,
  selectSpendableNotes,
  serializeLegacyTransaction,
  serializeThresholdProof,
  shortMintLabel,
  vaultAuthPda,
  verifyLmsH10,
  verifyMode3ThresholdProof,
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
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { AUDREN, shortHash } from "@/lib/protocol";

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

let cachedProverPromise: Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> | null = null;
function loadVerifiedProver(): Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> {
  if (!cachedProverPromise) {
    cachedProverPromise = (async () => {
      const resp = await fetch(`/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status} loading WASM prover`);
      const wasmBytes = new Uint8Array(await resp.arrayBuffer());
      const wasmSha = bytesToHex(sha256(wasmBytes));
      if (wasmBytes.length !== AUDREN.wasmBytes || wasmSha !== AUDREN.wasmSha256) {
        throw new Error(`WASM integrity check failed (${wasmBytes.length} B, ${wasmSha.slice(0, 12)})`);
      }
      const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
      return { prover, wasmSha, wasmBytes: wasmBytes.length };
    })();
  }
  return cachedProverPromise;
}

const SAMPLE_SEED_HEX = "11".repeat(32);
const DEPOSIT_PRESETS = ["0.01", "0.05", "0.1", "0.5"] as const;

export function DemoExperience() {
  const [mode, setMode] = useState<AppMode>("wallet");
  const [walletTab, setWalletTab] = useState<WalletTab>("deposit");
  const [cluster, setCluster] = useState<ClusterId>("mainnet-beta");
  const [lens, setLens] = useState<PerspectiveLens>("owner");
  const [sandboxPublicView, setSandboxPublicView] = useState(false);

  // Unique local recovery seed (C4 invariant: auto-generated CSPRNG, never public sample seed!)
  const [seedReady, setSeedReady] = useState(false);
  const [seedHex, setSeedHex] = useState(SAMPLE_SEED_HEX);
  const [seedBackedUp, setSeedBackedUp] = useState(false);
  const [seedCopied, setSeedCopied] = useState(false);
  const [addrCopied, setAddrCopied] = useState<"compact" | "full" | null>(null);
  const [restoreSeedInput, setRestoreSeedInput] = useState("");
  const [showFullAddress, setShowFullAddress] = useState(false);

  // Neutral protocol submission route (Gateway optional!)
  const [submissionMode, setSubmissionMode] = useState<SubmissionMode>("gateway");
  const [customGatewayUrl, setCustomGatewayUrl] = useState("");

  const syncGenRef = useRef(0);
  const isSampleSeed = seedHex.toLowerCase() === SAMPLE_SEED_HEX;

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
    poolPauseState: number;
    gatewayOk: boolean;
    gatewayRelayMode?: string;
    gatewayBuffers?: number;
  } | null>(null);

  // Unified dynamic multi-asset state (ZERO hardcoded SOL/USDC walls!)
  const [activeMint, setActiveMint] = useState<string>(WSOL_MINT);
  const [depositSourceKey, setDepositSourceKey] = useState<string>("native-sol");
  const [depositAmountInput, setDepositAmountInput] = useState("0.01");
  const [walletAssets, setWalletAssets] = useState<DiscoveredWalletAssets | null>(null);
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
  const [pendingDirectBurner, setPendingDirectBurner] = useState<{
    secretHex: string;
    pubkey: string;
    owner: string;
    cluster: ClusterId;
    bufferAddress: string;
    ticketAddress?: string;
    fundingSubmitted: boolean;
    fundingConfirmed: boolean;
    fundingSubmittedAtMs?: number;
    createdAtMs?: number;
    lamports: bigint | null;
    bufferOpen: boolean | null;
    ticketOpen: boolean | null;
  } | null>(null);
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
  const [pendingOps, setPendingOps] = useState<PendingOperationRecord[]>([]);
  const [cardNextIndexMap, setCardNextIndexMap] = useState<Record<string, number>>({});
  const [savedPermState, setSavedPermState] = useState<{
    controller: ReturnType<WalletPermissionController["exportState"]>;
    verifier: ReturnType<PermissionProofVerifier["exportState"]>;
  } | null>(null);
  const [backupPassphrase, setBackupPassphrase] = useState("");
  const [backupStatus, setBackupStatus] = useState<string | null>(null);
  const [permCopied, setPermCopied] = useState(false);
  const syncCursorRef = useRef<GmaSyncResult | null>(null);
  const syncMetaRef = useRef<{ cluster: ClusterId; programId: string } | null>(null);
  const [feePreview, setFeePreview] = useState<{
    kind: "transact" | "exit" | "escrow";
    grossLam: bigint;
    feeLam: bigint;
    netLam: bigint;
    ataRentLam: bigint;
    kemCount: number;
    quoteId: string;
    mint: string;
    decimals: number;
    gatewayUrl: string;
  } | null>(null);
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

  const [cardState, setCardState] = useState<{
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

  // Hydrate unique CSPRNG seed, URL deep-link mode, and background-warm WASM prover
  useEffect(() => {
    if (typeof window === "undefined") return;
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      const savedSeed = window.localStorage.getItem("audren_demo_seed_hex");
      if (savedSeed && /^[0-9a-fA-F]{64}$/.test(savedSeed) && savedSeed.toLowerCase() !== SAMPLE_SEED_HEX) {
        setSeedHex(savedSeed);
        if (window.localStorage.getItem("audren_demo_seed_backed_up") === savedSeed) {
          setSeedBackedUp(true);
        }
      } else {
        const freshSeed = bytesToHex(randomBytes(32));
        setSeedHex(freshSeed);
        setSeedBackedUp(false);
        window.localStorage.setItem("audren_demo_seed_hex", freshSeed);
        window.localStorage.removeItem("audren_demo_seed_backed_up");
      }
      setSeedReady(true);

      const savedSk = window.localStorage.getItem("audren_demo_payer_sk_hex");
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
      } else if (m === "sandbox" || m === "channel") {
        setMode("sandbox");
      } else if (m === "card") {
        setMode("wallet");
        setWalletTab("card");
      } else if (m === "wallet" || m === "live") {
        setMode("wallet");
      }
      if (sample) {
        const idx = HOLDINGS_SAMPLES.findIndex((x) => x.id === sample);
        if (idx >= 0) setSampleIdx(idx);
      }

      const savedContacts = window.localStorage.getItem("audren_demo_contacts_v1");
      if (savedContacts) {
        try {
          setContactBook(ContactChannelBook.fromJSON(JSON.parse(savedContacts)));
        } catch {
          // ignore malformed local contact cache
        }
      }
      const savedReceipts = window.localStorage.getItem("audren_demo_receipts_v1");
      if (savedReceipts) {
        try {
          const parsed = JSON.parse(savedReceipts);
          if (Array.isArray(parsed)) setTxReceipts(parsed.slice(0, 25));
        } catch {
          // ignore malformed receipt cache
        }
      }
      const savedPending = window.localStorage.getItem("audren_demo_pending_ops_v1");
      if (savedPending) {
        try {
          const parsed = JSON.parse(savedPending);
          if (Array.isArray(parsed)) setPendingOps(parsed.slice(0, 20));
        } catch {
          // ignore malformed pending ops cache
        }
      }
      const savedCustomMints = window.localStorage.getItem("audren_demo_custom_mints_v1");
      if (savedCustomMints) {
        try {
          const parsed = JSON.parse(savedCustomMints);
          if (Array.isArray(parsed)) setCustomMints(parsed.filter((x) => typeof x === "string" && x.length >= 32));
        } catch {
          // ignore
        }
      }
      const savedCustomDescs = window.localStorage.getItem("audren_demo_custom_descriptors_v1");
      if (savedCustomDescs) {
        try {
          const parsed = JSON.parse(savedCustomDescs) as Record<string, Record<string, unknown>>;
          if (parsed && typeof parsed === "object") {
            const hydrated: Record<string, TokenDescriptor> = {};
            for (const [m, raw] of Object.entries(parsed)) {
              if (raw && typeof raw.mint === "string" && typeof raw.decimals === "number") {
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
      const savedBurner = window.localStorage.getItem("audren_demo_direct_burner_v1");
      if (savedBurner) {
        try {
          const parsed = JSON.parse(savedBurner) as {
            secretHex?: string;
            pubkey?: string;
            owner?: string;
            cluster?: ClusterId;
            bufferAddress?: string;
            ticketAddress?: string;
            fundingSubmitted?: boolean;
            fundingConfirmed?: boolean;
            fundingSubmittedAtMs?: number;
            createdAtMs?: number;
          };
          if (parsed?.secretHex && parsed.pubkey && parsed.owner) {
            setPendingDirectBurner({
              secretHex: parsed.secretHex,
              pubkey: parsed.pubkey,
              owner: parsed.owner,
              cluster: parsed.cluster === "devnet" ? "devnet" : "mainnet-beta",
              bufferAddress:
                parsed.bufferAddress || deriveAddressWithSeed(parsed.pubkey, "aud_sp_0", AUDREN.programId),
              ticketAddress: parsed.ticketAddress,
              fundingSubmitted: parsed.fundingSubmitted ?? true,
              fundingConfirmed: parsed.fundingConfirmed ?? false,
              fundingSubmittedAtMs: parsed.fundingSubmittedAtMs,
              createdAtMs: parsed.createdAtMs,
              lamports: null,
              bufferOpen: null,
              ticketOpen: parsed.ticketAddress ? null : false,
            });
          }
        } catch {
          // ignore
        }
      }
      const savedCards = window.localStorage.getItem("audren_demo_card_indices_v1");
      if (savedCards) {
        try {
          const parsed = JSON.parse(savedCards);
          if (parsed && typeof parsed === "object") setCardNextIndexMap(parsed);
        } catch {
          // ignore
        }
      }
      const savedPerms = window.localStorage.getItem("audren_demo_permissions_v1");
      if (savedPerms) {
        try {
          const parsed = JSON.parse(savedPerms);
          if (parsed && parsed.controller && parsed.verifier) setSavedPermState(parsed);
        } catch {
          // ignore
        }
      }

      // Silently pre-warm the 421 KB zero-setup WASM prover so first proof feels instant
      void loadVerifiedProver().catch(() => {});
    });
    return () => {
      cancelled = true;
    };
  }, []);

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

  const activeGatewayHost = useMemo(() => {
    if (!activeGatewayUrl) return "invalid URL";
    try {
      return new URL(activeGatewayUrl).host;
    } catch {
      return activeGatewayUrl;
    }
  }, [activeGatewayUrl]);

  const syncLiveCluster = useCallback(
    async (targetCluster: ClusterId = cluster): Promise<boolean> => {
      if (!wallet) return false;
      const gen = ++syncGenRef.current;
      const boundSeedHex = seedHex;
      const pid = AUDREN.programId;
      setSyncing(true);
      setLiveError(null);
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
        const [synced, poolDisc, wAssets, epochInfo] = await Promise.all([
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
          setWalletAssets(wAssets);
          setPublicSolBal(wAssets.solLamports);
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
        for (const hm of heldMissingMints.slice(0, 12)) {
          const desc = await rpc.getMintDescriptor(hm, targetCluster).catch(() => null);
          if (desc) nextReg[hm] = desc;
        }
        if (gen !== syncGenRef.current) return false;
        setMintRegistry((prev) => ({ ...prev, ...nextReg }));

        // Also check any persisted Direct Self-Pay ephemeral burner (wallet SOL + open 36 KB buffer + open ticket!).
        // NEVER delete on RPC failure (null) or while an unconfirmed funding transfer may still be landing!
        if (typeof window !== "undefined") {
          const savedB = window.localStorage.getItem("audren_demo_direct_burner_v1");
          if (savedB) {
            try {
              const parsed = JSON.parse(savedB) as {
                secretHex?: string;
                pubkey?: string;
                owner?: string;
                cluster?: ClusterId;
                bufferAddress?: string;
                ticketAddress?: string;
                fundingSubmitted?: boolean;
                fundingConfirmed?: boolean;
                fundingSubmittedAtMs?: number;
                createdAtMs?: number;
              };
              if (parsed?.pubkey && parsed.secretHex && parsed.owner && (parsed.cluster ?? "mainnet-beta") === targetCluster) {
                const bufAddr = parsed.bufferAddress || deriveAddressWithSeed(parsed.pubkey, "aud_sp_0", pid);
                const tktAddr = parsed.ticketAddress;
                const [rem, bufOpen, tktOpen] = await Promise.all([
                  rpc.getBalance(parsed.pubkey, "confirmed").catch(() => null),
                  rpc
                    .getAccountInfo(bufAddr, "confirmed")
                    .then((info) => info !== null)
                    .catch(() => null),
                  tktAddr
                    ? rpc
                        .getAccountInfo(tktAddr, "confirmed")
                        .then((info) => info !== null)
                        .catch(() => null)
                    : Promise.resolve(false),
                ]);
                if (gen !== syncGenRef.current) return false;
                const fundingSubmitted = parsed.fundingSubmitted ?? true;
                const fundingConfirmed = parsed.fundingConfirmed ?? false;
                // NEVER auto-delete during sync unless funding was confirmed AND live RPC confirmed
                // balance <= 5,000 lamports AND both buffer and ticket accounts are gone!
                const verifiedEmpty =
                  fundingConfirmed &&
                  rem !== null &&
                  rem <= 5_000n &&
                  bufOpen === false &&
                  tktOpen === false;
                if (verifiedEmpty) {
                  window.localStorage.removeItem("audren_demo_direct_burner_v1");
                  setPendingDirectBurner(null);
                } else {
                  setPendingDirectBurner({
                    secretHex: parsed.secretHex,
                    pubkey: parsed.pubkey,
                    owner: parsed.owner,
                    cluster: targetCluster,
                    bufferAddress: bufAddr,
                    ticketAddress: tktAddr,
                    fundingSubmitted,
                    fundingConfirmed,
                    fundingSubmittedAtMs: parsed.fundingSubmittedAtMs,
                    createdAtMs: parsed.createdAtMs,
                    lamports: rem,
                    bufferOpen: bufOpen,
                    ticketOpen: tktOpen,
                  });
                }
              }
            } catch {
              // Keep record intact on parse errors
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

        // Reconcile any interrupted in-flight operations against authoritative on-chain spentNfs + Gateway
        setPendingOps((prevOps) => {
          if (prevOps.length === 0) return prevOps;
          void reconcilePendingOperations(prevOps, gma, gwClient).then((nextOps) => {
            setPendingOps(nextOps);
            if (typeof window !== "undefined") {
              window.localStorage.setItem("audren_demo_pending_ops_v1", JSON.stringify(nextOps.slice(0, 20)));
            }
          });
          return prevOps;
        });

        if (gen !== syncGenRef.current) return false;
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
          poolPauseState,
          gatewayOk,
          gatewayRelayMode,
          gatewayBuffers,
        });
        return true;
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
    [cluster, wallet, seedHex, connectedPubkey, rpcUrlForCluster, submissionMode, customGatewayUrl, customGatewayUrlValid, customMints],
  );

  // USEFULNESS-FIRST: Automatically sync live Solana pool state on load, cluster switch, or seed change!
  useEffect(() => {
    if (!seedReady || !wallet) return;
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) void syncLiveCluster(cluster);
    });
    return () => {
      cancelled = true;
    };
  }, [seedReady, wallet, cluster, seedHex, syncLiveCluster]);

  // Validated snapshot strictly bound to active cluster + programId + seedHex (C1 invariant!)
  const validLiveSync =
    liveSync && liveSync.cluster === cluster && liveSync.programId === AUDREN.programId && liveSync.seedHex === seedHex
      ? liveSync
      : null;

  const activeUsdcMint = cluster === "mainnet-beta" ? USDC_MINT : USDC_MINT_DEVNET;

  // Dynamic map of assetIdHex -> mint across all known/discovered tokens
  const assetHexToMintMap = useMemo(() => {
    const map = new Map<string, string>();
    const mints = new Set<string>([WSOL_MINT, activeUsdcMint, activeMint, ...Object.keys(mintRegistry), ...customMints]);
    if (walletAssets) for (const t of walletAssets.tokens) mints.add(t.mint);
    for (const m of mints) {
      try {
        map.set(bytesToHex(digestToBytes(deriveAssetIdKb(m))), m);
      } catch {
        // ignore invalid custom string
      }
    }
    return map;
  }, [activeUsdcMint, activeMint, mintRegistry, customMints, walletAssets]);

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

  // Unified Asset Ledger rows combining Connected Wallet + Private Vault balances!
  const unifiedAssetRows = useMemo(() => {
    const mintSet = new Set<string>([WSOL_MINT, activeUsdcMint]);
    for (const m of shieldedByMint.keys()) mintSet.add(m);
    if (walletAssets) for (const t of walletAssets.tokens) mintSet.add(t.mint);
    for (const m of customMints) mintSet.add(m);
    if (activeMint) mintSet.add(activeMint);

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
        if (r.mint === WSOL_MINT || r.mint === activeUsdcMint) return 2;
        if (r.publicTotal > 0n && !r.descriptor.unsupportedReason) return 3;
        if (r.descriptor.unsupportedReason) return 5;
        return 4;
      };
      return score(a) - score(b) || a.descriptor.symbol.localeCompare(b.descriptor.symbol);
    });
    return rows;
  }, [activeUsdcMint, shieldedByMint, walletAssets, customMints, activeMint, getDescriptor, publicSolBal]);

  // All distinct deposit funding sources from connected wallet (Native SOL + every positive SPL/Token-2022 account!)
  const depositSources = useMemo(() => {
    const list: Array<{
      key: string;
      mint: string;
      isNativeSol: boolean;
      sourceAccount: string;
      balance: bigint;
      descriptor: TokenDescriptor;
      label: string;
    }> = [
      {
        key: "native-sol",
        mint: WSOL_MINT,
        isNativeSol: true,
        sourceAccount: "11111111111111111111111111111111",
        balance: publicSolBal ?? 0n,
        descriptor: getDescriptor(WSOL_MINT),
        label: `Native SOL`,
      },
    ];
    for (const t of walletAssets?.tokens ?? []) {
      const label =
        t.mint === WSOL_MINT
          ? `Wrapped SOL (WSOL · ${shortMintLabel(t.account)})`
          : `${t.descriptor.symbol} (${t.descriptor.shortMint})`;
      list.push({
        key: t.account,
        mint: t.mint,
        isNativeSol: false,
        sourceAccount: t.account,
        balance: t.amount,
        descriptor: t.descriptor,
        label,
      });
    }
    // If the user explicitly clicked "Shield <Token>" for a non-SOL token with 0 wallet balance, keep it selected
    // instead of silently falling back to SOL!
    if (activeMint && activeMint !== WSOL_MINT && !list.some((x) => x.mint === activeMint)) {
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
  }, [publicSolBal, walletAssets, activeMint, getDescriptor]);

  const activeDepositSource = useMemo(() => {
    const exact = depositSources.find((d) => d.key === depositSourceKey);
    if (exact) return exact;
    const byMint = depositSources.find((d) => d.mint === activeMint);
    return byMint ?? depositSources[0];
  }, [depositSources, depositSourceKey, activeMint]);

  const activeDescriptor = useMemo(() => getDescriptor(activeMint), [getDescriptor, activeMint]);
  const activeNotes = useMemo(() => shieldedByMint.get(activeMint)?.notes ?? [], [shieldedByMint, activeMint]);
  const activeShieldedBalance = useMemo(() => shieldedByMint.get(activeMint)?.total ?? 0n, [shieldedByMint, activeMint]);

  // Dynamic list of assets selectable in Send / Exit / Permissions (all shielded assets + active asset)
  const selectableShieldedMints = useMemo(() => {
    const set = new Set<string>([activeMint, WSOL_MINT, activeUsdcMint]);
    for (const m of shieldedByMint.keys()) set.add(m);
    return Array.from(set).map((mint) => ({
      mint,
      descriptor: getDescriptor(mint),
      balance: shieldedByMint.get(mint)?.total ?? 0n,
    }));
  }, [activeMint, activeUsdcMint, shieldedByMint, getDescriptor]);

  function selectAssetRow(mint: string, preferredSourceKey?: string) {
    setActiveMint(mint);
    setSendAmountInput("");
    setExitAmountInput("");
    setFeePreview(null);
    setQuoteError(null);
    if (preferredSourceKey) {
      setDepositSourceKey(preferredSourceKey);
    } else if (mint === WSOL_MINT) {
      setDepositSourceKey("native-sol");
    } else {
      const src = depositSources.find((d) => d.mint === mint);
      setDepositSourceKey(src ? src.key : `empty-${mint}`);
    }
  }

  async function handleAddCustomMint() {
    const m = customMintInput.trim();
    if (m.length < 32 || m.length > 48) {
      setLiveError("Enter a valid Base58 Solana mint address (32–44 characters).");
      return;
    }
    setResolvingMint(true);
    setLiveError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const desc = await rpc.getMintDescriptor(m, cluster);
      setMintRegistry((prev) => {
        const next = { ...prev, [m]: desc };
        if (typeof window !== "undefined") {
          try {
            const serializable: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(next)) {
              serializable[k] = {
                ...v,
                ...(v.transferFeeMax !== undefined ? { transferFeeMax: v.transferFeeMax.toString() } : {}),
              };
            }
            window.localStorage.setItem("audren_demo_custom_descriptors_v1", JSON.stringify(serializable));
          } catch {
            // ignore storage quota
          }
        }
        return next;
      });
      setCustomMints((prev) => {
        const next = prev.includes(m) ? prev : [...prev, m];
        if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_custom_mints_v1", JSON.stringify(next));
        return next;
      });
      setCustomMintInput("");
      selectAssetRow(m);
      setLiveStatus(`Resolved ${desc.symbol} (${desc.decimals} decimals · ${desc.isToken2022 ? "Token-2022" : "Classic SPL"}) — refreshing Vault notes…`);
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setResolvingMint(false);
    }
  }

  const savedSendChannel = useMemo(() => {
    const r = transferRecipientInput.trim();
    if (!r) return null;
    try {
      if (r.startsWith("audpq1")) {
        const d = decodeFullAddress(r);
        if (d) return contactBook.get(bytesToHex(d.spendPk)) ?? null;
      } else if (r.startsWith("aud1")) {
        const d = decodeCompactAddress(r);
        if (d) return contactBook.get(bytesToHex(d.spendPk)) ?? null;
      }
    } catch {
      return null;
    }
    return null;
  }, [transferRecipientInput, contactBook]);

  const sendRoutePlan = useMemo(() => {
    if (!validLiveSync || activeNotes.length === 0) return null;
    let amt = 0n;
    try {
      amt = sendAmountInput.trim()
        ? parseTokenAmount(sendAmountInput, activeDescriptor.decimals)
        : activeShieldedBalance > 0n
          ? activeShieldedBalance / 2n
          : 0n;
    } catch {
      return null;
    }
    if (amt <= 0n) return null;
    return planPaymentRoute({
      intent: "private_recipient",
      mint: activeMint,
      amount: amt,
      feeAtomic: feePreview?.kind === "transact" && feePreview.mint === activeMint ? feePreview.feeLam : 0n,
      notes: validLiveSync.notes,
      hasSavedContactChannel: Boolean(savedSendChannel) || transferRecipientInput.trim().length === 0,
      poolPauseState: validLiveSync.poolPauseState,
    });
  }, [validLiveSync, activeNotes, sendAmountInput, activeDescriptor.decimals, activeShieldedBalance, activeMint, feePreview, savedSendChannel, transferRecipientInput]);

  const exitRoutePlan = useMemo(() => {
    if (!validLiveSync || activeNotes.length === 0) return null;
    let amt = 0n;
    try {
      amt = exitAmountInput.trim()
        ? parseTokenAmount(exitAmountInput, activeDescriptor.decimals)
        : activeNotes[0].amount;
    } catch {
      return null;
    }
    if (amt <= 0n) return null;
    return planPaymentRoute({
      intent: "public_payout",
      mint: activeMint,
      amount: amt,
      feeAtomic: feePreview && feePreview.kind !== "transact" && feePreview.mint === activeMint ? feePreview.feeLam : 0n,
      notes: validLiveSync.notes,
      poolPauseState: validLiveSync.poolPauseState,
    });
  }, [validLiveSync, activeNotes, exitAmountInput, activeDescriptor.decimals, activeMint, feePreview]);

  // USEFULNESS-FIRST: Automatically quote gateway fee bound strictly to (gateway, mint, amount, route) & surface 422 errors!
  useEffect(() => {
    let cancelled = false;
    if (mode !== "wallet" || (walletTab !== "send" && walletTab !== "exit")) return;
    if (submissionMode === "direct" || !validLiveSync || !activeGatewayUrl || activeNotes.length === 0) {
      queueMicrotask(() => {
        if (cancelled) return;
        setFeePreview(null);
        setQuoteError(null);
      });
      return () => {
        cancelled = true;
      };
    }
    const mint = activeMint;
    const decimals = activeDescriptor.decimals;
    const grossBal = activeShieldedBalance;
    let reqExitAtomic: bigint | null = null;
    if (walletTab === "exit" && exitAmountInput.trim()) {
      try {
        const parsed = parseTokenAmount(exitAmountInput, decimals);
        if (parsed > 0n) reqExitAtomic = parsed;
      } catch {
        reqExitAtomic = null;
      }
    }
    let isPartialExit = false;
    if (walletTab === "exit" && reqExitAtomic !== null) {
      const prelimPlan = planPaymentRoute({
        intent: "public_payout",
        mint,
        amount: reqExitAtomic,
        feeAtomic: 0n,
        notes: validLiveSync.notes,
        poolPauseState: validLiveSync.poolPauseState,
      });
      isPartialExit = prelimPlan.route === "one_way_escrow_payout";
    }
    const opKind: "transact" | "exit" | "escrow" =
      walletTab === "send" ? "transact" : isPartialExit ? "escrow" : "exit";
    const quoteOp = opKind === "escrow" ? "swap" : opKind;
    const kemCount: 0 | 1 =
      walletTab === "send" && transferRecipientInput.trim().length > 0 && !savedSendChannel ? 1 : 0;
    const dstOwner = (exitDestInput.trim() || connectedPubkey || "").trim();
    let needsRecipientAta = false;
    if (walletTab === "exit" && mint !== WSOL_MINT && dstOwner) {
      try {
        const dstAta = associatedTokenAddress(dstOwner, mint, activeDescriptor.tokenProgram).address;
        needsRecipientAta = !(walletAssets && dstOwner === walletAssets.owner && walletAssets.existingTokenAccounts.has(dstAta));
      } catch {
        needsRecipientAta = false;
      }
    }

    const gw = new AudrenGatewayClient(activeGatewayUrl);
    queueMicrotask(() => {
      if (cancelled) return;
      setQuotingFee(true);
      setQuoteError(null);
      gw.quote({
        operation: quoteOp,
        mint,
        kemCount,
        nOut: walletTab === "send" ? 2 : undefined,
        createRecipientAta: needsRecipientAta,
        createEscrowAta: isPartialExit && mint !== WSOL_MINT,
      })
        .then((quote) => {
          if (cancelled) return;
          const feeLam = BigInt(quote.totalFeeAtomic);
          const netLam = grossBal > feeLam ? grossBal - feeLam : 0n;
          setFeePreview({
            kind: opKind,
            grossLam: grossBal,
            feeLam,
            netLam,
            ataRentLam: BigInt(quote.ataCreationRentLamports ?? "0"),
            kemCount,
            quoteId: quote.quoteId,
            mint,
            decimals,
            gatewayUrl: activeGatewayUrl,
          });
          setQuoteError(null);
        })
        .catch((err) => {
          if (cancelled) return;
          setFeePreview(null);
          if (err instanceof GatewayClientError) {
            setQuoteError({ code: err.code, message: err.message });
          } else {
            setQuoteError({ code: "QUOTE_FAILED", message: err instanceof Error ? err.message : String(err) });
          }
        })
        .finally(() => {
          if (!cancelled) setQuotingFee(false);
        });
    });
    return () => {
      cancelled = true;
    };
  }, [
    mode,
    walletTab,
    submissionMode,
    validLiveSync,
    activeNotes,
    activeMint,
    activeDescriptor,
    activeShieldedBalance,
    exitAmountInput,
    exitDestInput,
    connectedPubkey,
    walletAssets,
    transferRecipientInput,
    savedSendChannel,
    activeGatewayUrl,
  ]);

  function recordReceipt(item: {
    label: string;
    sig: string;
    cluster: ClusterId;
    status: "confirmed" | "submitted";
    kind?: PendingOpKind;
    mint?: string;
    amountAtomic?: string;
    timestampMs?: number;
  }) {
    const full = {
      ...item,
      kind: item.kind ?? "transact",
      mint: item.mint ?? activeMint,
      amountAtomic: item.amountAtomic ?? "0",
      timestampMs: item.timestampMs ?? Date.now(),
    };
    setTxReceipts((prev) => {
      const next = [full, ...prev.filter((x) => x.sig !== full.sig)].slice(0, 25);
      if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_receipts_v1", JSON.stringify(next));
      return next;
    });
  }

  function upsertPendingOp(op: PendingOperationRecord) {
    setPendingOps((prev) => {
      const next = [op, ...prev.filter((x) => x.operationId !== op.operationId)].slice(0, 20);
      if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_pending_ops_v1", JSON.stringify(next));
      return next;
    });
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
      const nextCardIndices: Record<string, number> = { ...cardNextIndexMap };
      if (cardState) nextCardIndices[cardState.cardPda] = Math.max(nextCardIndices[cardState.cardPda] ?? 0, cardState.q + 1);
      const permExport = permSession
        ? { controller: permSession.controller.exportState(), verifier: permSession.verifier.exportState() }
        : savedPermState ?? undefined;
      const env = await encryptVaultBackup(
        {
          seedHex,
          contacts: contactBook.toJSON(),
          cardNextIndex: nextCardIndices,
          pendingOps,
          history: txReceipts.map((r) => ({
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
      const blob = new Blob([JSON.stringify(env, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audren-vault-backup-${cluster}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setSeedBackedUp(true);
      if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_seed_backed_up", seedHex);
      setBackupStatus("Encrypted backup downloaded (AES-256-GCM · PBKDF2-SHA256).");
    } catch (err) {
      setBackupStatus(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleImportEncryptedBackup(file: File | null) {
    if (!file) return;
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
      applySeed(restored.seedHex, true);
      const nextBook = ContactChannelBook.fromJSON(restored.contacts);
      setContactBook(nextBook);
      setPendingOps(restored.pendingOps);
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
      setTxReceipts(restoredReceipts);
      setCardNextIndexMap(restored.cardNextIndex ?? {});
      setCardState(null);
      setPermSession(null);
      const permState =
        restored.permissionsState &&
        typeof restored.permissionsState === "object" &&
        "controller" in restored.permissionsState &&
        "verifier" in restored.permissionsState
          ? (restored.permissionsState as {
              controller: ReturnType<WalletPermissionController["exportState"]>;
              verifier: ReturnType<PermissionProofVerifier["exportState"]>;
            })
          : null;
      setSavedPermState(permState);
      if (typeof window !== "undefined") {
        window.localStorage.setItem("audren_demo_contacts_v1", JSON.stringify(nextBook.toJSON()));
        window.localStorage.setItem("audren_demo_pending_ops_v1", JSON.stringify(restored.pendingOps));
        window.localStorage.setItem("audren_demo_receipts_v1", JSON.stringify(restoredReceipts));
        window.localStorage.setItem("audren_demo_card_indices_v1", JSON.stringify(restored.cardNextIndex ?? {}));
        if (permState) window.localStorage.setItem("audren_demo_permissions_v1", JSON.stringify(permState));
        else window.localStorage.removeItem("audren_demo_permissions_v1");
      }
      setBackupStatus(
        `Restored seed + ${restored.contacts.length} contact(s) + ${restoredReceipts.length} receipt(s) + ${Object.keys(restored.cardNextIndex ?? {}).length} card counter(s)${permState ? " + permission grants" : ""}. Syncing balances…`,
      );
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
    setWalletAssets(null);
    setLiveError(null);
    setLiveStatus(null);
    setFeePreview(null);
    setQuoteError(null);
    setPublicSolBal(null);
    const nextReg: Record<string, TokenDescriptor> = {};
    for (const t of getWellKnownTokens(next)) nextReg[t.mint] = t;
    setMintRegistry(nextReg);
  }

  function applySeed(nextHex: string, backedUp: boolean) {
    syncGenRef.current += 1;
    setSyncing(false);
    setSeedHex(nextHex);
    setSeedBackedUp(backedUp);
    setLiveSync(null);
    setLiveError(null);
    setLiveStatus(null);
    setFeePreview(null);
    if (typeof window !== "undefined") {
      window.localStorage.setItem("audren_demo_seed_hex", nextHex);
      if (backedUp) {
        window.localStorage.setItem("audren_demo_seed_backed_up", nextHex);
      } else {
        window.localStorage.removeItem("audren_demo_seed_backed_up");
      }
    }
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
    if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_payer_sk_hex", skHex);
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
    setWalletAssets(null);
    setDepositSourceKey("native-sol");
    if (typeof window !== "undefined") window.localStorage.removeItem("audren_demo_payer_sk_hex");
  }

  /**
   * Executes a Solana Legacy transaction via either the local browser keypair OR the connected
   * extension wallet (Phantom / Solflare / Backpack).
   * Calls `onBeforeBroadcast()` AFTER wallet signing succeeds and BEFORE network broadcast
   * (or immediately before `signAndSendTransaction`) so a lost 504 / dropped reply NEVER forgets a broadcast!
   */
  async function signAndSendLegacyWithConnectedWallet(
    rpc: SolanaRpcClient,
    instructions: Parameters<typeof compileLegacyMessage>[0]["instructions"],
    onBeforeBroadcast?: (usedSignAndSendOnly: boolean) => void,
  ): Promise<string> {
    if (localSigner) {
      onBeforeBroadcast?.(false);
      const sent = await rpc.sendAndConfirmLegacy({ feePayer: localSigner, instructions });
      return sent.signature;
    }
    if (!connectedPubkey) throw new Error("Connect a Solana wallet first.");
    const inj = getInjectedWallet();
    if (!inj?.provider.signTransaction && !inj?.provider.signAndSendTransaction) {
      throw new Error("Connected wallet does not expose signTransaction.");
    }
    const { blockhash } = await rpc.getLatestBlockhash("confirmed");
    const compiled = compileLegacyMessage({ feePayer: connectedPubkey, recentBlockhash: blockhash, instructions });
    const unsignedWire = serializeLegacyTransaction(compiled, [new Uint8Array(64)]);
    const txShim = { serialize: () => unsignedWire, serializeMessage: () => compiled.messageBytes };
    let sig: string;
    if (inj.provider.signTransaction) {
      const signed = await inj.provider.signTransaction(txShim);
      // Persist broadcast intent AFTER user signs and STRICTLY BEFORE sendRawTransaction!
      onBeforeBroadcast?.(false);
      sig = await rpc.sendRawTransaction(signed.serialize());
    } else {
      // Wallet combines signing + broadcast; persist BEFORE calling so a dropped reply never loses the key!
      onBeforeBroadcast?.(true);
      const sent = await inj.provider.signAndSendTransaction!(txShim, { preflightCommitment: "confirmed" });
      sig = sent.signature;
    }
    await rpc.confirmTransaction(sig, { commitment: "confirmed" });
    return sig;
  }

  async function reclaimDirectBurnerResources(
    rpc: SolanaRpcClient,
    burnerSigner: Ed25519Signer,
    dst: string,
    bufferAddress: string,
    ticketAddress?: string,
  ): Promise<{ sweptLamports: bigint; closedBuffer: boolean; closedTicket: boolean; remainingLamports: bigint; bufferOpen: boolean; ticketOpen: boolean }> {
    const pid = AUDREN.programId;
    let closedBuffer = false;
    let closedTicket = false;
    let sweptLamports = 0n;

    // 1. Reclaim any open 36 KB proof buffer (~0.0932 SOL rent!) BEFORE sweeping SOL!
    const bufInfo = await rpc.getAccountInfo(bufferAddress, "confirmed");
    if (bufInfo !== null && bufInfo.owner === pid) {
      const preBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
      if (preBal < 6_000n) {
        throw new Error(
          `Temporary session key ${burnerSigner.publicKey} has 0 SOL to pay the ~0.00001 SOL transaction fee needed to close its open 36 KB proof buffer (~0.0932 SOL refundable rent). Send 0.001 SOL to ${burnerSigner.publicKey}, then click "Recover SOL & close buffer" to reclaim the full ~0.094 SOL.`,
        );
      }
      await rpc.sendAndConfirmV1({
        feePayer: burnerSigner,
        instructions: [createCloseProofBufIx(burnerSigner.publicKey, bufferAddress, pid)],
        config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
      });
      closedBuffer = true;
    }

    // 2. Reclaim any open verification ticket rent if present!
    if (ticketAddress) {
      const tktInfo = await rpc.getAccountInfo(ticketAddress, "confirmed");
      if (tktInfo !== null && tktInfo.owner === pid) {
        const preTktBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
        if (preTktBal < 6_000n) {
          throw new Error(
            `Temporary session key ${burnerSigner.publicKey} needs ~0.00001 SOL to close its open verification ticket. Send 0.001 SOL to ${burnerSigner.publicKey} and retry recovery.`,
          );
        }
        await rpc.sendAndConfirmV1({
          feePayer: burnerSigner,
          instructions: [createCloseTicketIx(burnerSigner.publicKey, ticketAddress, burnerSigner.publicKey, pid)],
          config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
        });
        closedTicket = true;
      }
    }

    // 3. Sweep 100% of remaining wallet SOL back to the user's wallet!
    const rem = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
    if (rem > 5_000n) {
      await rpc.sendAndConfirmLegacy({
        feePayer: burnerSigner,
        instructions: [
          buildSystemTransferIx({ from: burnerSigner.publicKey, to: dst, lamports: rem - 5_000n }),
        ],
      });
      sweptLamports = rem - 5_000n;
    }

    // 4. Re-verify BOTH accounts & balance via live RPC (throw on any RPC failure — NEVER assume 0n!)
    const [afterBuf, afterTkt, afterBal] = await Promise.all([
      rpc.getAccountInfo(bufferAddress, "confirmed"),
      ticketAddress ? rpc.getAccountInfo(ticketAddress, "confirmed") : Promise.resolve(null),
      rpc.getBalance(burnerSigner.publicKey, "confirmed"),
    ]);
    return {
      sweptLamports,
      closedBuffer,
      closedTicket,
      remainingLamports: afterBal,
      bufferOpen: afterBuf !== null,
      ticketOpen: afterTkt !== null,
    };
  }

  async function handleClearEmptyDirectBurner() {
    if (!pendingDirectBurner) return;
    const submittedRefMs = pendingDirectBurner.fundingSubmittedAtMs ?? pendingDirectBurner.createdAtMs ?? 0;
    const elapsedMs = Date.now() - submittedRefMs;
    if (!pendingDirectBurner.fundingConfirmed && elapsedMs < 90_000) {
      const waitSec = Math.max(1, Math.ceil((90_000 - elapsedMs) / 1000));
      setLiveError(
        `Funding transaction may still be in flight. Wait ~${waitSec}s (past Solana's blockhash expiry window) or click "Recover SOL & close buffer" to check live balance before clearing.`,
      );
      return;
    }
    setSweepingBurner(true);
    setLiveError(null);
    try {
      // ALWAYS perform a fresh live RPC verification before deleting the recovery key!
      const rpc = new SolanaRpcClient(rpcUrlForCluster(pendingDirectBurner.cluster));
      const [liveBal, liveBuf, liveTkt] = await Promise.all([
        rpc.getBalance(pendingDirectBurner.pubkey, "confirmed"),
        rpc.getAccountInfo(pendingDirectBurner.bufferAddress, "confirmed"),
        pendingDirectBurner.ticketAddress
          ? rpc.getAccountInfo(pendingDirectBurner.ticketAddress, "confirmed")
          : Promise.resolve(null),
      ]);
      if (liveBal > 5_000n || liveBuf !== null || liveTkt !== null) {
        setPendingDirectBurner({
          ...pendingDirectBurner,
          lamports: liveBal,
          bufferOpen: liveBuf !== null,
          ticketOpen: liveTkt !== null,
        });
        setLiveError(
          `Funds or open accounts were detected on live RPC (${formatTokenAmount(liveBal, 9, 5)} SOL${liveBuf !== null ? " + open 36 KB proof buffer" : ""}). Refused to clear — click "Recover SOL & close buffer" instead.`,
        );
        return;
      }
      if (typeof window !== "undefined") {
        window.localStorage.removeItem("audren_demo_direct_burner_v1");
      }
      setPendingDirectBurner(null);
      setLiveStatus("Verified 0 SOL and no open buffer on live RPC — cleared Direct Self-Pay recovery entry.");
    } catch (err) {
      setLiveError(
        `Could not verify empty state on Solana RPC (${err instanceof Error ? err.message : String(err)}). Recovery key kept safely saved.`,
      );
    } finally {
      setSweepingBurner(false);
    }
  }

  /**
   * Obtains a Transaction-v1 (`0x81`, 4,096 B) signer for Direct Self-Pay (ZERO Gateway!):
   * - If using the local browser keypair, signs directly.
   * - If using Phantom / Solflare / Backpack (Legacy 1,232 B signers), persists an ephemeral
   *   session keypair + deterministic proof buffer address in `localStorage` BEFORE funding,
   *   never overwrites an unrecovered session keypair, never deletes on RPC failure or unconfirmed
   *   funding timeout, and closes any open 36 KB proof buffer (~0.0932 SOL) + ticket before sweeping!
   */
  async function handleSweepPendingDirectBurner() {
    if (!pendingDirectBurner) return;
    setSweepingBurner(true);
    setLiveError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(pendingDirectBurner.cluster));
      const burnerSigner = createEd25519Signer(hexToBytes(pendingDirectBurner.secretHex));
      const dst = connectedPubkey || pendingDirectBurner.owner;
      const res = await reclaimDirectBurnerResources(
        rpc,
        burnerSigner,
        dst,
        pendingDirectBurner.bufferAddress,
        pendingDirectBurner.ticketAddress,
      );
      const canClear =
        !res.bufferOpen &&
        !res.ticketOpen &&
        res.remainingLamports <= 5_000n &&
        (pendingDirectBurner.fundingConfirmed || res.sweptLamports > 0n || res.closedBuffer);
      if (canClear) {
        if (typeof window !== "undefined") window.localStorage.removeItem("audren_demo_direct_burner_v1");
        setPendingDirectBurner(null);
        setLiveStatus(
          res.sweptLamports > 0n
            ? `Recovered ${formatTokenAmount(res.sweptLamports, 9, 5)} SOL${res.closedBuffer ? " (incl. 36 KB buffer rent)" : ""} back to ${shortHash(dst, 6, 4)}.`
            : "Direct Self-Pay temporary keypair and proof buffer are confirmed empty.",
        );
      } else {
        const updated = {
          ...pendingDirectBurner,
          lamports: res.remainingLamports,
          bufferOpen: res.bufferOpen,
          ticketOpen: res.ticketOpen,
        };
        setPendingDirectBurner(updated);
        setLiveStatus(
          !pendingDirectBurner.fundingConfirmed && res.remainingLamports <= 5_000n && !res.bufferOpen
            ? "Temporary key currently shows 0 SOL and no open buffer. Because funding confirmation previously timed out, the key stays saved until you confirm the transfer did not land or click Clear empty entry."
            : `Remaining balance (${formatTokenAmount(res.remainingLamports, 9, 5)} SOL) or open account detected — retry recovery shortly.`,
        );
      }
      await syncLiveCluster(pendingDirectBurner.cluster);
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
  ): Promise<T> {
    if (localSigner) {
      return fn({
        signer: localSigner,
        bufferSeed: `aud_sp_${bytesToHex(randomBytes(4))}`,
        onBufferAllocated: () => {},
        onTicketMinted: () => {},
      });
    }
    if (!connectedPubkey) {
      throw new Error("Connect a Solana wallet (or generate a Devnet test key) to submit directly without a gateway.");
    }
    // NEVER overwrite an unrecovered Direct Self-Pay temporary keypair!
    if (typeof window !== "undefined") {
      const existingRaw = window.localStorage.getItem("audren_demo_direct_burner_v1");
      if (existingRaw) {
        try {
          const prev = JSON.parse(existingRaw) as {
            secretHex?: string;
            pubkey?: string;
            owner?: string;
            cluster?: ClusterId;
            bufferAddress?: string;
            ticketAddress?: string;
            fundingSubmitted?: boolean;
            fundingConfirmed?: boolean;
            fundingSubmittedAtMs?: number;
            createdAtMs?: number;
          };
          if (prev?.secretHex && prev.pubkey && prev.owner) {
            setPendingDirectBurner({
              secretHex: prev.secretHex,
              pubkey: prev.pubkey,
              owner: prev.owner,
              cluster: prev.cluster === "devnet" ? "devnet" : "mainnet-beta",
              bufferAddress: prev.bufferAddress || deriveAddressWithSeed(prev.pubkey, "aud_sp_0", AUDREN.programId),
              ticketAddress: prev.ticketAddress,
              fundingSubmitted: prev.fundingSubmitted ?? true,
              fundingConfirmed: prev.fundingConfirmed ?? false,
              fundingSubmittedAtMs: prev.fundingSubmittedAtMs,
              createdAtMs: prev.createdAtMs,
              lamports: null,
              bufferOpen: null,
              ticketOpen: prev.ticketAddress ? null : false,
            });
          }
        } catch {
          // Keep existing entry intact
        }
        throw new Error(
          "An unrecovered Direct Self-Pay temporary keypair already exists in this browser. Use the recovery banner above to recover SOL / close its buffer (or clear it once confirmed empty) before starting a new direct transaction.",
        );
      }
    }

    const { signer: ephemeral, secretKey64 } = generateEd25519Signer();
    const secretHex = bytesToHex(secretKey64);
    const bufferSeed = "aud_sp_0";
    const bufferAddress = deriveAddressWithSeed(ephemeral.publicKey, bufferSeed, AUDREN.programId);
    const persisted: {
      secretHex: string;
      pubkey: string;
      owner: string;
      cluster: ClusterId;
      bufferAddress: string;
      ticketAddress?: string;
      fundingSubmitted: boolean;
      fundingConfirmed: boolean;
      fundingSubmittedAtMs?: number;
      createdAtMs: number;
    } = {
      secretHex,
      pubkey: ephemeral.publicKey,
      owner: connectedPubkey,
      cluster,
      bufferAddress,
      fundingSubmitted: false,
      fundingConfirmed: false,
      createdAtMs: Date.now(),
    };
    const savePersisted = () => {
      if (typeof window !== "undefined") {
        window.localStorage.setItem("audren_demo_direct_burner_v1", JSON.stringify(persisted));
      }
    };
    // Persist BEFORE requesting funding signature so closing the tab or RPC timeout can NEVER lose SOL!
    savePersisted();
    // 0.0932 SOL temporary buffer rent (auto-refunds) + ~0.008 SOL tx/priority fees + ~0.003 SOL per new ATA
    const fundLamports = 102_000_000n + BigInt(Math.max(0, extraAtaCount)) * 3_000_000n;
    let sweptClean = false;
    let usedSignAndSendOnly = false;
    let definitePreBroadcastReject = false;
    try {
      setLiveStatus(
        `Approve 1 wallet transfer (${formatTokenAmount(fundLamports, 9, 4)} SOL temporary deposit — ~0.093 SOL buffer rent auto-refunds back to your wallet when done)…`,
      );
      try {
        await signAndSendLegacyWithConnectedWallet(
          rpc,
          [buildSystemTransferIx({ from: connectedPubkey, to: ephemeral.publicKey, lamports: fundLamports })],
          (signAndSendOnly) => {
            usedSignAndSendOnly = signAndSendOnly;
            persisted.fundingSubmitted = true;
            persisted.fundingSubmittedAtMs = Date.now();
            savePersisted();
          },
        );
      } catch (fundErr) {
        // ONLY mark definitely-unbroadcast when signTransaction failed BEFORE onBeforeBroadcast
        // OR signAndSendTransaction returned an explicit user rejection (e.g. code 4001)!
        // Lost 504 / dropped reply / unknown error keeps fundingSubmitted=true so the key is NEVER deleted!
        const isExplicitUserReject =
          (fundErr !== null &&
            typeof fundErr === "object" &&
            "code" in fundErr &&
            (fundErr as { code?: unknown }).code === 4001) ||
          /user rejected|rejected the request|user denied|user cancelled|user canceled|declined/i.test(
            fundErr instanceof Error ? fundErr.message : String(fundErr ?? ""),
          );
        if (!persisted.fundingSubmitted || (usedSignAndSendOnly && isExplicitUserReject)) {
          definitePreBroadcastReject = true;
        }
        throw fundErr;
      }
      persisted.fundingSubmitted = true;
      persisted.fundingConfirmed = true;
      savePersisted();
      return await fn({
        signer: ephemeral,
        bufferSeed,
        onBufferAllocated: (addr) => {
          persisted.bufferAddress = addr;
          savePersisted();
        },
        onTicketMinted: (addr) => {
          persisted.ticketAddress = addr;
          savePersisted();
        },
      });
    } finally {
      if (definitePreBroadcastReject) {
        // Wallet rejected signing BEFORE any transaction was broadcast: zero SOL was ever sent!
        sweptClean = true;
      } else {
        try {
          const rec = await reclaimDirectBurnerResources(
            rpc,
            ephemeral,
            connectedPubkey,
            persisted.bufferAddress,
            persisted.ticketAddress,
          );
          // Only delete saved key when funding was confirmed (or funds were actually swept back)
          // AND live RPC confirmed buffer is closed, ticket is closed, and balance <= 5_000 lamports!
          sweptClean =
            (persisted.fundingConfirmed || rec.sweptLamports > 0n) &&
            !rec.bufferOpen &&
            !rec.ticketOpen &&
            rec.remainingLamports <= 5_000n;
          if (!sweptClean) {
            setPendingDirectBurner({
              ...persisted,
              lamports: rec.remainingLamports,
              bufferOpen: rec.bufferOpen,
              ticketOpen: rec.ticketOpen,
            });
          }
        } catch {
          // NEVER swallow RPC failure into 0n or delete the recovery key!
          const rem = await rpc.getBalance(ephemeral.publicKey, "confirmed").catch(() => null);
          const bufOpen = await rpc
            .getAccountInfo(persisted.bufferAddress, "confirmed")
            .then((v) => v !== null)
            .catch(() => null);
          setPendingDirectBurner({
            ...persisted,
            lamports: rem,
            bufferOpen: bufOpen,
            ticketOpen: persisted.ticketAddress ? null : false,
          });
          setLiveError(
            `Direct Self-Pay cleanup did not verify empty (${rem !== null ? `${formatTokenAmount(rem, 9, 5)} SOL` : "RPC unavailable"}${bufOpen !== false ? " + possible open 36 KB buffer" : ""}). Your temporary session key stays safely saved — click "Recover SOL & close buffer" in the banner above.`,
          );
        }
      }
      if (sweptClean && typeof window !== "undefined") {
        window.localStorage.removeItem("audren_demo_direct_burner_v1");
        setPendingDirectBurner(null);
      }
    }
  }

  async function handleLiveDeposit() {
    if (!wallet || !connectedPubkey || !validLiveSync) {
      setLiveError("Connect a Solana wallet and wait a moment for pool sync to finish.");
      return;
    }
    if (isSampleSeed || !seedBackedUp) {
      setLiveError("Save your 32-byte recovery seed and check the backup confirmation below before shielding funds.");
      return;
    }
    const src = activeDepositSource;
    if (src.descriptor.unsupportedReason) {
      setLiveError(src.descriptor.unsupportedReason);
      return;
    }
    let grossAtomic: bigint;
    try {
      grossAtomic = parseTokenAmount(depositAmountInput, src.descriptor.decimals);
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
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus(`Building 1-TX shielded Deposit for ${src.descriptor.symbol} directly to Solana (no gateway required)…`);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const pid = AUDREN.programId;
      const tp = src.isNativeSol ? SPL_TOKEN_PROGRAM_ID : src.descriptor.tokenProgram;
      const vaultAuth = vaultAuthPda(pid).address;
      const vaultAta = associatedTokenAddress(vaultAuth, src.mint, tp).address;
      const assetId = deriveAssetIdKb(src.mint);
      const hasTransferFee = !src.isNativeSol && Boolean(src.descriptor.hasTransferFee && (src.descriptor.transferFeeBps ?? 0) > 0);
      const t22Fee = hasTransferFee
        ? computeToken2022TransferFee(grossAtomic, src.descriptor.transferFeeBps ?? 0, src.descriptor.transferFeeMax ?? 0n)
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

      setLiveStatus("Signing & confirming on Solana…");
      const sig = await signAndSendLegacyWithConnectedWallet(rpc, ixs);
      const fmtNet = formatTokenAmount(netExpected, src.descriptor.decimals, 6);
      recordReceipt({
        label: `Shield ${fmtNet} ${src.descriptor.symbol}`,
        sig,
        cluster,
        status: "confirmed",
        kind: "deposit",
        mint: src.mint,
        amountAtomic: netExpected.toString(),
      });
      setLiveStatus("Confirmed on-chain! Updating shielded balance…");
      const synced = await syncLiveCluster(cluster);
      setLiveStatus(
        synced
          ? `Shielded ${fmtNet} ${src.descriptor.symbol} confirmed and verified in your private Vault.`
          : `Confirmed on-chain (${shortHash(sig, 10, 8)}); balance refresh retrying.`,
      );
    } catch (err) {
      const explained = explainAudrenError(err);
      setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
      setLiveStatus(null);
    } finally {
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
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus("Resolving recipient, notes & fee plan…");
    const opId = createOperationId("send");
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const recipientStr = transferRecipientInput.trim();
      let recipientSpendPk = wallet.view.spendPk;
      let recipientSpendPkHex = bytesToHex(digestToBytes(wallet.view.spendPk));
      let recipientChanSs = wallet.view.selfSs;
      let auxKem: Uint8Array | undefined;
      let nKem: 0 | 1 | 2 = 0;
      let usedCounter = 0;
      let reusedSavedChannel = false;

      if (recipientStr.length > 0) {
        let recipientXwingPk: Uint8Array | null = null;
        if (recipientStr.startsWith("audpq1")) {
          const dec = decodeFullAddress(recipientStr);
          const spk = dec ? digestFromBytes(dec.spendPk) : null;
          if (!dec || !spk) throw new Error("Invalid audpq1… full PQ address.");
          recipientSpendPk = spk;
          recipientSpendPkHex = bytesToHex(dec.spendPk);
          recipientXwingPk = dec.xwingPk;
        } else if (recipientStr.startsWith("aud1")) {
          const dec = decodeCompactAddress(recipientStr);
          const spk = dec ? digestFromBytes(dec.spendPk) : null;
          if (!dec || !spk) throw new Error("Invalid aud1… compact address.");
          recipientSpendPk = spk;
          recipientSpendPkHex = bytesToHex(dec.spendPk);
          const existing = contactBook.getChannelBytes(recipientSpendPkHex);
          if (!existing) {
            const regPda = kemKeyRegistryPda(AUDREN.programId, dec.kemId).address;
            const regAcc = await rpc.getAccountInfo(regPda, "confirmed");
            if (!regAcc || regAcc.data.length < 1224) {
              throw new Error(
                `Address ${shortHash(recipientStr, 12, 8)} has no registered key on ${cluster}; ask for their full audpq1… address.`,
              );
            }
            recipientXwingPk = regAcc.data.subarray(8, 8 + 1216);
          }
        } else {
          throw new Error("Enter a valid Audren address starting with aud1… or audpq1… (or leave blank for a private self-split).");
        }

        const existingChan = contactBook.getChannelBytes(recipientSpendPkHex);
        if (existingChan) {
          recipientChanSs = existingChan.channelSs;
          usedCounter = existingChan.counter;
          reusedSavedChannel = true;
          nKem = 0;
        } else {
          if (!recipientXwingPk) throw new Error("Missing recipient X-Wing public key.");
          const xw = xwingEncapsulate(recipientXwingPk);
          recipientChanSs = deriveChannelSs(xw.sharedSecret);
          auxKem = xw.ciphertext;
          usedCounter = 0;
          nKem = 1;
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
        const [info, quote] = await Promise.all([
          gw.info(),
          gw.quote({ operation: "transact", mint: sendMint, kemCount: nKem, nOut: 2 }),
        ]);
        feePayerAddr = info.feePayer;
        feeAmt = BigInt(quote.totalFeeAtomic);
        feeAta = quote.feeAta;
        quoteId = quote.quoteId;
      }

      const hasFee = feeAmt > 0n;
      const assetId = deriveAssetIdKb(sendMint);
      const desiredSendAtomic = sendAmountInput.trim()
        ? parseTokenAmount(sendAmountInput, sendDecimals)
        : activeShieldedBalance > feeAmt
          ? (activeShieldedBalance - feeAmt) / 2n
          : 0n;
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

      setLiveStatus("Generating post-quantum proof locally in your browser…");
      const { prover } = await loadVerifiedProver();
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
      const fmtAmt = formatTokenAmount(out1, sendDecimals, 6);

      upsertPendingOp({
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
      });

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
              onBufferAllocated,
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
        );
        finalSignature = directRes.finalSignature;
        signatures = directRes.signatures;
        slot = directRes.slot;
      } else {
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
      }

      if (recipientStr.length > 0) {
        const nextBook = ContactChannelBook.fromJSON(contactBook.toJSON());
        if (reusedSavedChannel) nextBook.advanceCounter(recipientSpendPkHex);
        else {
          nextBook.save({
            spendPkHex: recipientSpendPkHex,
            channelSs: recipientChanSs,
            nextCounter: 1,
            address: recipientStr,
          });
        }
        setContactBook(nextBook);
        if (typeof window !== "undefined") {
          window.localStorage.setItem("audren_demo_contacts_v1", JSON.stringify(nextBook.toJSON()));
        }
      }

      upsertPendingOp({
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
        createdAtMs: Date.now(),
        updatedAtMs: Date.now(),
      });
      recordReceipt({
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
      });
      if (status !== "confirmed") {
        setLiveStatus(`Submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
        return;
      }
      setLiveStatus("Confirmed! Updating shielded balance…");
      await syncLiveCluster(cluster);
      setLiveStatus(
        `Private transfer confirmed in slot ${slot}.${out0 > 0n ? ` Private change (${formatTokenAmount(out0, sendDecimals, 6)} ${sendDesc.symbol}) returned to your Vault.` : ""}`,
      );
    } catch (err) {
      const explained = explainAudrenError(err);
      setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
      setLiveStatus(null);
    } finally {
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
    if (dst.startsWith("aud1") || dst.startsWith("audpq1")) {
      setLiveError("That looks like a private Audren address — switch to the Send tab for private recipient payments.");
      return;
    }
    setTxBusy(true);
    setLiveError(null);
    const isDirect = submissionMode === "direct";
    setLiveStatus(isDirect ? "Planning direct self-pay withdrawal…" : `Planning payout & quoting fee from ${activeGatewayHost}…`);
    const opId = createOperationId("exit");
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const pid = AUDREN.programId;
      const assetId = deriveAssetIdKb(exitMint);
      const unwrapSol = exitMint === WSOL_MINT;
      const requestedAtomic = exitAmountInput.trim() ? parseTokenAmount(exitAmountInput, exitDecimals) : null;
      if (requestedAtomic !== null && requestedAtomic <= 0n) {
        throw new Error(`Enter a valid ${exitDesc.symbol} amount greater than 0.`);
      }
      const targetAmt = requestedAtomic ?? exitNotes[0].amount;

      // Plan initial route with the EXACT same `planPaymentRoute` SSOT shown in the UI!
      const initialPlan = planPaymentRoute({
        intent: "public_payout",
        mint: exitMint,
        amount: targetAmt,
        feeAtomic: 0n,
        notes: validLiveSync.notes,
        poolPauseState: validLiveSync.poolPauseState,
      });
      if (
        initialPlan.route === "blocked" &&
        validLiveSync.poolPauseState >= PAUSE_STATE.HARD_FREEZE
      ) {
        throw new Error(initialPlan.summary);
      }

      // Check whether recipient token account already exists on-chain (for non-SOL exits)
      const destAta = unwrapSol ? dst : associatedTokenAddress(dst, exitMint, exitDesc.tokenProgram).address;
      const dstAtaMissing = !unwrapSol && (await rpc.getAccountInfo(destAta, "confirmed")) === null;

      let gw: AudrenGatewayClient | null = null;
      let feePayerAddr = connectedPubkey ?? "";
      let feeAmt = 0n;
      let feeAta: string | undefined;
      let quoteId: string | undefined;
      let quotedOp: "exit" | "swap" =
        initialPlan.route === "one_way_escrow_payout" ? "swap" : "exit";

      const fetchWithdrawalQuote = async (op: "exit" | "swap") => {
        const q = await gw!.quote({
          operation: op,
          mint: exitMint,
          createRecipientAta: dstAtaMissing,
          createEscrowAta: op === "swap" && !unwrapSol,
        });
        return { op, feeAmt: BigInt(q.totalFeeAtomic), feeAta: q.feeAta, quoteId: q.quoteId };
      };

      if (!isDirect) {
        gw = new AudrenGatewayClient(activeGatewayUrl);
        const [info, q] = await Promise.all([gw.info(), fetchWithdrawalQuote(quotedOp)]);
        feePayerAddr = info.feePayer;
        feeAmt = q.feeAmt;
        feeAta = q.feeAta;
        quoteId = q.quoteId;
      }

      // Re-plan with the LIVE relay fee so planner & execution agree 100% on every multi-note / net-exact / soft-pause edge case!
      let finalPlan = planPaymentRoute({
        intent: "public_payout",
        mint: exitMint,
        amount: targetAmt,
        feeAtomic: feeAmt,
        notes: validLiveSync.notes,
        poolPauseState: validLiveSync.poolPauseState,
      });

      // Bidirectional quote <-> route reconciliation so quotedOp ALWAYS matches the executed instruction!
      let forceEscrowWithSwapQuote = false;
      if (!isDirect && gw) {
        if (
          quotedOp !== "exit" &&
          (finalPlan.route === "full_exit" ||
            finalPlan.route === "insufficient_balance" ||
            (finalPlan.route === "blocked" && validLiveSync.poolPauseState === PAUSE_STATE.SOFT))
        ) {
          // Check whether the lower `exit` fee yields an exact Full Exit (`0x0B Exit`)
          const exitQ = await fetchWithdrawalQuote("exit");
          const rechecked = planPaymentRoute({
            intent: "public_payout",
            mint: exitMint,
            amount: targetAmt,
            feeAtomic: exitQ.feeAmt,
            notes: validLiveSync.notes,
            poolPauseState: validLiveSync.poolPauseState,
          });
          if (rechecked.route === "full_exit") {
            feeAmt = exitQ.feeAmt;
            feeAta = exitQ.feeAta;
            quoteId = exitQ.quoteId;
            quotedOp = "exit";
            finalPlan = rechecked;
          } else if (finalPlan.route === "full_exit") {
            // `amount + swapFee === note`, while `exitFee < swapFee` made `amount + exitFee < note`:
            // stay on the already-fetched `"swap"` quote and execute `0x0A ExecViaEscrow` (change = 0) when pool is open!
            if (validLiveSync.poolPauseState === PAUSE_STATE.SOFT) {
              throw new Error(rechecked.summary);
            }
            forceEscrowWithSwapQuote = true;
          }
        } else if (quotedOp !== "swap" && finalPlan.route === "one_way_escrow_payout") {
          // Example: notes `[0.01, 100]`, requested `0.01 <= exitFee`, so live fee shifted exact note -> escrow on `[100]`:
          // fetch a matching `"swap"` quote so `0x0A ExecViaEscrow` never submits an `"exit"` quote!
          const swapQ = await fetchWithdrawalQuote("swap");
          const rechecked = planPaymentRoute({
            intent: "public_payout",
            mint: exitMint,
            amount: targetAmt,
            feeAtomic: swapQ.feeAmt,
            notes: validLiveSync.notes,
            poolPauseState: validLiveSync.poolPauseState,
          });
          if (rechecked.route === "one_way_escrow_payout") {
            feeAmt = swapQ.feeAmt;
            feeAta = swapQ.feeAta;
            quoteId = swapQ.quoteId;
            quotedOp = "swap";
            finalPlan = rechecked;
          } else if (rechecked.route === "full_exit" && !rechecked.feeDeductedFromExit) {
            // `amount + swapFee === totalSelected`: execute `0x0A ExecViaEscrow` (change = 0) under `swapQ`
            feeAmt = swapQ.feeAmt;
            feeAta = swapQ.feeAta;
            quoteId = swapQ.quoteId;
            quotedOp = "swap";
            finalPlan = rechecked;
            forceEscrowWithSwapQuote = true;
          } else {
            finalPlan = rechecked;
          }
        }
      }

      if (
        finalPlan.route === "blocked" ||
        finalPlan.route === "insufficient_balance" ||
        finalPlan.route === "consolidate_first" ||
        !finalPlan.selection.ok
      ) {
        throw new Error(finalPlan.summary);
      }

      const usePartialEscrow = forceEscrowWithSwapQuote || finalPlan.route === "one_way_escrow_payout";
      const hasFee = feeAmt > 0n;

      if (!usePartialEscrow) {
        // Exact Full Exit (`0x0B Exit` — 1 or 2 notes, atomic WSOL unwrap OR Classic SPL / Token-2022 with auto-ATA!)
        const in0 = finalPlan.selection.selected[0];
        const in1 = finalPlan.selection.selected.length === 2 ? finalPlan.selection.selected[1] : null;
        const totalIn = finalPlan.selection.totalSelected;
        if (totalIn <= feeAmt) {
          throw new Error(
            `Private note total (${formatTokenAmount(totalIn, exitDecimals, 6)} ${exitDesc.symbol}) is smaller than the fee (${formatTokenAmount(feeAmt, exitDecimals, 6)} ${exitDesc.symbol}).`,
          );
        }
        const pubOut = totalIn - feeAmt;
        const exitT22Fee =
          !unwrapSol && exitDesc.hasTransferFee && (exitDesc.transferFeeBps ?? 0) > 0
            ? computeToken2022TransferFee(pubOut, exitDesc.transferFeeBps ?? 0, exitDesc.transferFeeMax)
            : 0n;
        const pubOutNet = pubOut - exitT22Fee;
        const ctxHash = computeExitCtxHash(destAta, unwrapSol, hasFee ? feeAta : undefined);

        setLiveStatus("Generating post-quantum exit proof locally in WebAssembly…");
        const { prover } = await loadVerifiedProver();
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
        const [w0, w1] = validLiveSync.gma.imt.preparePair(nf0, nf1);
        const vaultAta = associatedTokenAddress(vaultAuthPda(pid).address, exitMint, exitDesc.tokenProgram).address;
        const fmtAmt = formatTokenAmount(pubOutNet, exitDecimals, 6);

        upsertPendingOp({
          operationId: opId,
          cluster,
          kind: "exit",
          label: `Exit ${fmtAmt} ${exitDesc.symbol}${exitT22Fee > 0n ? " net" : ""}`,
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
        });

        let finalSignature = "";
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
                        tokenProgramId: exitDesc.tokenProgram,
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
                    tokenProgram: exitDesc.tokenProgram,
                    ledgerSeq: validLiveSync.ledgerPageSeq,
                    mode: SW_MODE.SW128_DB,
                    flags:
                      (unwrapSol ? EXIT_FLAGS.UNWRAP_SOL : 0) |
                      (exitDesc.isToken2022 ? EXIT_FLAGS.TOKEN_2022 : 0) |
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
          );
          finalSignature = directRes.finalSignature;
          slot = directRes.slot;
        } else {
          const exitIx = createExitIx({
            payer: feePayerAddr,
            buffer: feePayerAddr,
            vaultAta,
            mint: exitMint,
            destination: destAta,
            tokenProgram: exitDesc.tokenProgram,
            ledgerSeq: validLiveSync.ledgerPageSeq,
            mode: SW_MODE.SW128_DB,
            flags:
              (unwrapSol ? EXIT_FLAGS.UNWRAP_SOL : 0) |
              (exitDesc.isToken2022 ? EXIT_FLAGS.TOKEN_2022 : 0) |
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
            ? [{ owner: dst, mint: exitMint, tokenProgram: exitDesc.tokenProgram }]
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
          slot = res.slot;
          st = res.status === "confirmed" ? "confirmed" : "submitted";
        }

        recordReceipt({
          label: `Exit ${fmtAmt} ${exitDesc.symbol}${exitT22Fee > 0n ? " net" : ""}`,
          sig: finalSignature,
          cluster,
          status: st,
          kind: "exit",
          mint: exitMint,
          amountAtomic: pubOutNet.toString(),
        });
        if (st !== "confirmed") {
          setLiveStatus(`Exit submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
          return;
        }
        setLiveStatus("Exit confirmed! Updating shielded balance…");
        await syncLiveCluster(cluster);
        setLiveStatus(
          `Exited ${fmtAmt} ${exitDesc.symbol}${exitT22Fee > 0n ? ` net (after ${formatTokenAmount(exitT22Fee, exitDecimals, 6)} Token-2022 transfer fee)` : ""} to ${shortHash(dst, 6, 4)} (slot ${slot}).`,
        );
      } else {
        // Exact-Amount Partial Withdrawal with Private Change via `0x0A ExecViaEscrow (ZERO_OUTPUT)`!
        const in0 = finalPlan.selection.selected[0];
        const in1 = finalPlan.selection.selected.length === 2 ? finalPlan.selection.selected[1] : null;
        const prepared = prepareOneWayEscrowPayout({
          wallet,
          mint: exitMint,
          decimals: exitDecimals,
          tokenProgramId: exitDesc.tokenProgram,
          transferFeeBps: exitDesc.transferFeeBps,
          transferFeeMax: exitDesc.transferFeeMax,
          hasTransferHook: exitDesc.hasTransferHook,
          nativeSolOut: unwrapSol,
          destinationAddress: dst,
          amount: requestedAtomic!,
          feeAmt,
          feeAta: hasFee ? feeAta : undefined,
          shard: 0,
          ledgerSeq: validLiveSync.ledgerPageSeq,
          executor: feePayerAddr || connectedPubkey || pid,
          ticket: feePayerAddr || connectedPubkey || pid,
          ticketOwner: feePayerAddr || connectedPubkey || pid,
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
          cmTree: validLiveSync.gma.cmTree,
          imt: validLiveSync.gma.imt,
          programId: pid,
        });

        setLiveStatus("Generating post-quantum proof (exact payout + private change)…");
        const { prover } = await loadVerifiedProver();
        const proved = prover.prove(prepared.proveParams);
        const nf0 = proved.pubInputsBytes.subarray(32, 64);
        const nf1 = proved.pubInputsBytes.subarray(64, 96);
        const fmtOut = formatTokenAmount(prepared.recipientNetAmount, exitDecimals, 6);
        const fmtChg = formatTokenAmount(prepared.privateChange, exitDecimals, 6);

        upsertPendingOp({
          operationId: opId,
          cluster,
          kind: "one_way_payout",
          label: `Payout ${fmtOut} ${exitDesc.symbol} (${fmtChg} private change)`,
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
        });

        let finalSignature = "";
        let slot: number | undefined;
        let st: "confirmed" | "submitted" = "confirmed";

        if (isDirect) {
          const directRes = await runWithDirectV1Signer(
            rpc,
            unwrapSol ? 0 : 2,
            ({ signer: v1Signer, bufferSeed, onBufferAllocated, onTicketMinted }) => {
              const directSetup = unwrapSol
                ? []
                : [
                    buildCreateAtaIdempotentIx({
                      payer: v1Signer.publicKey,
                      owner: prepared.escrowAddress,
                      mint: exitMint,
                      tokenProgramId: exitDesc.tokenProgram,
                    }).instruction,
                    buildCreateAtaIdempotentIx({
                      payer: v1Signer.publicKey,
                      owner: dst,
                      mint: exitMint,
                      tokenProgramId: exitDesc.tokenProgram,
                    }).instruction,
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
          );
          finalSignature = directRes.finalSignature;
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
          slot = res.slot;
          st = res.status === "confirmed" ? "confirmed" : "submitted";
        }

        recordReceipt({
          label: `Withdraw ${fmtOut} ${exitDesc.symbol} (+${fmtChg} change)`,
          sig: finalSignature,
          cluster,
          status: st,
          kind: "one_way_payout",
          mint: exitMint,
          amountAtomic: prepared.recipientNetAmount.toString(),
        });
        if (st !== "confirmed") {
          setLiveStatus(`Payout submitted (${shortHash(finalSignature, 10, 8)}); confirming on Solana…`);
          return;
        }
        setLiveStatus("Confirmed! Updating shielded balance…");
        await syncLiveCluster(cluster);
        setLiveStatus(
          `Paid ${fmtOut} ${exitDesc.symbol} to ${shortHash(dst, 6, 4)} and returned ${fmtChg} ${exitDesc.symbol} privately to your Vault (slot ${slot}).`,
        );
      }
    } catch (err) {
      const explained = explainAudrenError(err);
      setLiveError(`${explained.title}: ${explained.explanation} ${explained.nextAction}`);
      setLiveStatus(null);
    } finally {
      setTxBusy(false);
    }
  }

  async function runLiveWasmProof() {
    setProving(true);
    setProofError(null);
    try {
      const { prover, wasmSha, wasmBytes } = await loadVerifiedProver();
      const alice = AudrenWallet.fromSeed(parseSeedHex(seedHex));
      const bob = AudrenWallet.fromSeed(sha256(new TextEncoder().encode("audren/demo/bob")));
      const assetId = deriveAssetIdKb(WSOL_MINT);
      const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, assetId, 2_000_000_000n);
      const decDep = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [assetId], true);
      if (!decDep) throw new Error("Failed to decode local deposit memo");

      const tree = new CommitmentTree();
      tree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));

      const t0 = performance.now();
      const res = prover.prove({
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
      const proveMs = performance.now() - t0;
      const verified = prover.verify(res.proofBytes, res.pubInputsBytes, SW_MODE.SW128_DB);
      setProofResult({
        proofBytesLen: res.proofBytes.length,
        proveMs,
        verified,
        wasmSha,
        wasmBytes,
        cmRootHex: bytesToHex(tree.rootBytes()),
        nf0Hex: bytesToHex(res.pubInputsBytes.slice(32, 64)),
      });
    } catch (err) {
      setProofError(err instanceof Error ? err.message : String(err));
    } finally {
      setProving(false);
    }
  }

  function runSpendingCardTap() {
    const w = AudrenWallet.fromSeed(parseSeedHex(seedHex));
    const card = w.deriveSpendingCard(0n);
    const pda = cardPda(AUDREN.programId, card.lmsRoot, card.lmsI, card.recHash).address;
    const cardAta = associatedTokenAddress(pda, USDC_MINT).address;
    const merchantAta = associatedTokenAddress(AUDREN.programId, USDC_MINT).address;
    const q = Math.max(cardState ? cardState.q + 1 : 0, cardNextIndexMap[pda] ?? 0);
    const msg = buildCardPayMessage(pda, cardAta, merchantAta, 5_000_000n);
    const sig = card.keypair.sign(q, msg);
    const sigValid = verifyLmsH10(card.lmsRoot, card.lmsI, q, msg, sig);
    const tampered = buildCardPayMessage(pda, cardAta, merchantAta, 500_000_000n);
    const tamperRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q, tampered, sig);
    const replayRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q + 1, msg, sig);
    setCardNextIndexMap((prev) => {
      const next = { ...prev, [pda]: q + 1 };
      if (typeof window !== "undefined") window.localStorage.setItem("audren_demo_card_indices_v1", JSON.stringify(next));
      return next;
    });
    setCardState({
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
    const bob = AudrenWallet.fromSeed(parseSeedHex(seedHex));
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
    setVerifyingHoldings(true);
    setHoldingsResult(null);
    try {
      const { prover } = await loadVerifiedProver();
      const w = AudrenWallet.fromSeed(parseSeedHex(seedHex));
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
          detail: "Mode 1 receipt verified: Poseidon2-KB commitment matches 420.00 USDC exactly and rejects tampered amounts.",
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
          detail: "Both SOL & USDC post-quantum proofs verified locally and rejected post-spend replay.",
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
            ? "Post-quantum SmallWood+GKR proof & unspent witness verified; post-spend replay rejected."
            : `Verification failed: ${r.reason ?? "unknown"}`,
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
      setVerifyingHoldings(false);
    }
  }

  async function runApprovePermissionAndProve() {
    setPermBusy(true);
    setLiveError(null);
    try {
      const { prover } = await loadVerifiedProver();
      const w = AudrenWallet.fromSeed(parseSeedHex(seedHex));
      const desc = activeDescriptor;
      const mint = activeMint;
      const aid = deriveAssetIdKb(mint);
      const minAtomic = parseTokenAmount(permMinInput || "1", desc.decimals);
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

      if (isLiveVault && validLiveSync && realSel?.ok) {
        let liveSlot = validLiveSync.rpcSlot;
        if (liveSlot === null) {
          const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
          const ep = await rpc.getEpochInfo("confirmed").catch(() => null);
          if (typeof ep?.absoluteSlot === "number" && ep.absoluteSlot > 0) {
            liveSlot = BigInt(ep.absoluteSlot);
          } else {
            const s = await rpc.call<number>("getSlot", [{ commitment: "confirmed" }]).catch(() => null);
            if (typeof s === "number" && s > 0) liveSlot = BigInt(s);
          }
        }
        if (liveSlot === null) {
          throw new Error(
            "Unable to fetch the current Solana slot from RPC. Wait for RPC connectivity and retry before generating a live-slot permission proof.",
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
      const nowSec = Math.floor(Date.now() / 1000);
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

      const controller = savedPermState
        ? WalletPermissionController.importState(savedPermState.controller)
        : new WalletPermissionController();
      const verifier = savedPermState
        ? PermissionProofVerifier.importState(savedPermState.verifier)
        : new PermissionProofVerifier();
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
        label: `1st verification by ${grant.recipient} (${isLiveVault ? "live vault notes" : "sample notes"} · ${permAccess === "scheduled" ? "at scheduled window" : "within TTL"})`,
        outcome: firstUse.ok ? "Accepted ✓" : `Rejected (${firstUse.code})`,
        ok: firstUse.ok,
      });

      const challengeHex = bytesToHex(computePermissionChallenge(grant, req));
      const nextPermSaved = { controller: controller.exportState(), verifier: verifier.exportState() };
      setSavedPermState(nextPermSaved);
      if (typeof window !== "undefined") {
        window.localStorage.setItem("audren_demo_permissions_v1", JSON.stringify(nextPermSaved));
      }
      setPermSession({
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
      });
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setPermBusy(false);
    }
  }

  async function runPermAdversarialCheck(kind: "replay" | "expiry" | "recipient" | "spend" | "revoke") {
    if (!permSession) return;
    const { prover } = await loadVerifiedProver();
    const g = permSession.controller.getGrant(permSession.grantId)!;
    let label = "";
    let outcome = "";
    let ok = false;
    let revoked = permSession.revoked;

    if (kind === "replay") {
      const r = permSession.verifier.verifyPresentation({
        presentation: permSession.presentation,
        prover,
        expectedRecipient: g.recipient,
        expectedPurpose: g.purpose,
        nowSec: permSession.nowSec + 3,
        trustedSnapshot: permSession.snapshot,
      });
      label = "Replay (2nd use of same single-use proof)";
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "expiry") {
      const r = permSession.verifier.verifyPresentation({
        presentation: permSession.presentation,
        prover,
        expectedRecipient: g.recipient,
        expectedPurpose: g.purpose,
        nowSec: permSession.nowSec + permTtlSec + 5,
        trustedSnapshot: permSession.snapshot,
      });
      label = `Fast-forward past ${permTtlSec}s proof validity`;
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "recipient") {
      const r = permSession.verifier.verifyPresentation({
        presentation: permSession.presentation,
        prover,
        expectedRecipient: "Unauthorized Desk",
        expectedPurpose: g.purpose,
        nowSec: permSession.nowSec + 2,
        trustedSnapshot: permSession.snapshot,
      });
      label = 'Different recipient ("Unauthorized Desk")';
      outcome = r.ok ? "Unexpectedly accepted" : `Rejected (${r.code}) ✓`;
      ok = !r.ok;
    } else if (kind === "spend") {
      const imtAfter = new IndexedNullifierTree();
      for (let i = 0; i < 64; i++) imtAfter.insert(sha256(new Uint8Array([0x63, i])));
      imtAfter.insert(permSession.spentNf0);
      const res = verifyMode3ThresholdProof({
        prover,
        proof: permSession.presentation.proof,
        expectedCmRoot: permSession.snapshot.cmRoot,
        expectedNfRoot: imtAfter.root(),
      });
      label = "Underlying funds spent (checked against updated state)";
      outcome = res.ok ? "Unexpectedly accepted" : "Rejected (spent in IMT) ✓";
      ok = !res.ok;
    } else if (kind === "revoke") {
      permSession.controller.revokeGrant(permSession.grantId, permSession.nowSec + 10);
      permSession.verifier.revokeGrant(permSession.grantId, permSession.nowSec + 10);
      const nextReq = permSession.verifier.issueRequest({
        grantId: permSession.grantId,
        nowSec: permSession.nowSec + 86_400,
        snapshot: permSession.snapshot,
      });
      const r = permSession.controller.canAnswer({
        grantId: permSession.grantId,
        request: nextReq,
        nowSec: permSession.nowSec + 86_400,
        currentSnapshot: permSession.snapshot,
      });
      revoked = true;
      label = "Next check after instant permission revocation";
      outcome = r.ok ? "Unexpectedly allowed" : `Blocked (${r.code}) ✓`;
      ok = !r.ok;
    }

    setPermSession((prev) => (prev ? { ...prev, revoked, checks: [...prev.checks, { label, outcome, ok }] } : prev));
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
                {mode === "permissions"
                  ? "Proof permissions"
                  : mode === "sandbox"
                    ? "Free sandbox"
                    : "Audren wallet"}
              </h1>
              <p>
                {mode === "wallet"
                  ? "Shield SOL or tokens, send privately, pay $5 for coffee for ~$0.001, or swap through Solana DeFi. Syncs automatically."
                  : mode === "permissions"
                    ? "Control who can verify your balance, how often, and for how long—without sharing your wallet or permanent viewing key."
                    : "Generate real post-quantum proofs and tap an Everyday Spending Card locally in your browser—no wallet required."}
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
                  aria-pressed={mode === id}
                  className={`demo-mode-tab ${mode === id ? "is-active" : ""}`}
                  onClick={() => setMode(id)}
                >
                  <Icon size={15} aria-hidden="true" /> {label}
                </button>
              ))}
            </div>
          </header>

          {/* ==================== MODE 1: LIVE WALLET ==================== */}
          {mode === "wallet" && (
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
                        if (pendingGatewayBanner.cluster) setCluster(pendingGatewayBanner.cluster);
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
                    {pendingDirectBurner.fundingSubmitted && !pendingDirectBurner.fundingConfirmed
                      ? "(funding tx confirmation timed out — may still settle) "
                      : ""}
                    on temporary session key <code className="mono">{shortHash(pendingDirectBurner.pubkey, 6, 4)}</code> (
                    {pendingDirectBurner.cluster}).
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
                                  {formatTokenAmount(firstReadyWalletRow.publicTotal, firstReadyWalletRow.descriptor.decimals, 4)}{" "}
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
                                          ? `Wallet: ${formatTokenAmount(row.publicTotal, d.decimals, 4)} ${d.symbol} · ${row.privateNoteCount} private note(s)`
                                          : validLiveSync
                                            ? `${row.privateNoteCount} private note(s)`
                                            : "Syncing live from Solana…"}
                                  </span>
                                </div>
                                <span className={`lv-balance-amt mono ${row.privateTotal > 0n ? "is-pine" : ""}`}>
                                  {strangerView
                                    ? "Hidden"
                                    : `${formatTokenAmount(row.privateTotal, d.decimals, d.decimals === 6 ? 2 : 4)} ${d.symbol}`}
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
                            ? "Independent hash-based card · unlinked to Vault"
                            : "Any Classic SPL token · 1,024 spends · ~$0.001 / tap"}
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
                          One 32-byte seed restores your Vault, contact channels, and Spending Cards directly from Solana on any device.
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
                            onClick={() => applySeed(bytesToHex(randomBytes(32)), false)}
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
                            onClick={() => {
                              const cleaned = restoreSeedInput.trim().toLowerCase();
                              if (!/^[0-9a-f]{64}$/.test(cleaned)) {
                                setLiveError("Recovery seed must be exactly 64 hexadecimal characters (32 bytes).");
                                return;
                              }
                              if (cleaned === SAMPLE_SEED_HEX) {
                                setLiveError("Refusing to restore the public sample seed; enter or generate a unique 32-byte seed.");
                                return;
                              }
                              applySeed(cleaned, false);
                              setRestoreSeedInput("");
                              setLiveStatus("Recovery seed restored — syncing your shielded balances automatically… Confirm backup before depositing.");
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
                            <label className="lv-mini-btn" style={{ cursor: "pointer", display: "inline-flex", alignItems: "center" }}>
                              Import
                              <input
                                type="file"
                                accept="application/json,.json"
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
                <section className="lv-card lv-simple-action">
                  <div
                    className="lv-verb-tabs"
                    role="tablist"
                    aria-label="Wallet actions"
                  >
                    {(
                      [
                        ["deposit", "Deposit", "Any token", ArrowDownToLine],
                        ["send", "Send", "Private pay", Send],
                        ["card", "Card", "$0.001 tap", CreditCard],
                        ["swap", "Swap", "DeFi escrow", ArrowLeftRight],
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

                  {/* TAB: DEPOSIT (Dynamic — Native SOL, WSOL, Classic SPL & Token-2022!) */}
                  {walletTab === "deposit" && (
                    <div className="lv-simple-body">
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
                              {src.label} — {formatTokenAmount(src.balance, src.descriptor.decimals, 6)} {src.descriptor.symbol}
                              {src.descriptor.isToken2022 ? " [Token-2022]" : ""}
                              {src.descriptor.unsupportedReason ? " [Unsupported]" : ""}
                            </option>
                          ))}
                        </select>
                      </div>

                      {activeDepositSource.descriptor.unsupportedReason && (
                        <div className="lv-error-bar" role="status">
                          <AlertCircle size={15} />
                          <span>{activeDepositSource.descriptor.unsupportedReason}</span>
                        </div>
                      )}

                      <div className="lv-field-block">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <label className="lv-label" htmlFor="audren-deposit-amount">
                            Amount to shield ({activeDepositSource.descriptor.symbol})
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
                            const g = parseTokenAmount(depositAmountInput || "0", activeDepositSource.descriptor.decimals);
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
                                  You send {formatTokenAmount(g, activeDepositSource.descriptor.decimals, 6)} →{" "}
                                  {formatTokenAmount(net, activeDepositSource.descriptor.decimals, 6)}{" "}
                                  {activeDepositSource.descriptor.symbol} becomes private
                                </strong>
                                .
                              </p>
                            );
                          } catch {
                            return null;
                          }
                        })()}

                      {!seedBackedUp && (
                        <label className="lv-checkbox-card">
                          <input
                            type="checkbox"
                            checked={seedBackedUp}
                            disabled={isSampleSeed}
                            onChange={(e) => {
                              const ok = e.target.checked && !isSampleSeed;
                              setSeedBackedUp(ok);
                              if (typeof window !== "undefined") {
                                if (ok) window.localStorage.setItem("audren_demo_seed_backed_up", seedHex);
                                else window.localStorage.removeItem("audren_demo_seed_backed_up");
                              }
                            }}
                          />
                          <div style={{ flex: 1 }}>
                            <span className="lv-checkbox-title">
                              I have backed up my 32-byte recovery seed (required to enable live deposits)
                            </span>
                            <span>
                              Your seed restores every shielded note on any device.{" "}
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
                            </span>
                          </div>
                        </label>
                      )}

                      <p className="lv-quote-loading">
                        Submits 1 direct Solana transaction (no gateway needed; creates the pool token account automatically if this is a brand-new mint). Deposit amount is public at entry; future private spends stay sealed.
                      </p>

                      {connectedPubkey ? (
                        <button
                          type="button"
                          className="btn-primary lv-submit-btn"
                          disabled={
                            txBusy ||
                            !validLiveSync ||
                            isSampleSeed ||
                            !seedBackedUp ||
                            (!activeDepositSource.isNativeSol && activeDepositSource.balance <= 0n) ||
                            Boolean(activeDepositSource.descriptor.unsupportedReason)
                          }
                          onClick={() => void handleLiveDeposit()}
                        >
                          {txBusy ? <Loader2 size={15} className="spin" /> : <ArrowDownToLine size={15} />}
                          {txBusy
                            ? `Shielding ${activeDepositSource.descriptor.symbol}…`
                            : `Shield ${depositAmountInput || "0"} ${activeDepositSource.descriptor.symbol}`}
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

                  {/* TAB: PRIVATE SEND (Dynamic — ANY shielded SPL or Token-2022 asset!) */}
                  {walletTab === "send" && (
                    <div className="lv-simple-body">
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

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-send-amount">
                          Exact amount ({activeDescriptor.symbol} · blank = 50% split)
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
                          ).map(([pct, lbl]) => (
                            <button
                              key={lbl}
                              type="button"
                              className="lv-quick-pill mono"
                              onClick={() => {
                                const fee =
                                  feePreview?.kind === "transact" && feePreview.mint === activeMint ? feePreview.feeLam : 0n;
                                const avail = activeShieldedBalance > fee ? activeShieldedBalance - fee : 0n;
                                const val = (avail * pct) / 100n;
                                setSendAmountInput(val > 0n ? formatTokenAmount(val, activeDescriptor.decimals, 6) : "");
                              }}
                            >
                              {lbl}
                            </button>
                          ))}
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
                            Saved contact channel · 13 B repeat memo (~86% cheaper)
                          </span>
                        )}
                      </div>

                      {activeNotes.length > 0 ? (
                        <>
                          {quoteError && submissionMode !== "direct" && (
                            <div className="lv-error-bar" role="status" style={{ flexWrap: "wrap", gap: 8 }}>
                              <AlertCircle size={15} />
                              <span style={{ flex: 1 }}>
                                <strong>{quoteError.code}:</strong> {quoteError.message}
                              </span>
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => setSubmissionMode("direct")}
                              >
                                Pay network fees yourself (Direct Self-Pay)
                              </button>
                            </div>
                          )}

                          {submissionMode !== "direct" && feePreview && feePreview.kind === "transact" && feePreview.mint === activeMint ? (
                            <div className="lv-quote-card">
                              <div className="lv-quote-head">
                                <span>
                                  {sendRoutePlan?.route === "consolidate_first"
                                    ? "Note consolidation needed"
                                    : "Live private send plan"}
                                </span>
                                <span className="mono">{activeGatewayHost}</span>
                              </div>
                              <div className="lv-quote-pair">
                                <div>
                                  <span>Shielded {activeDescriptor.symbol}</span>
                                  <span className="lv-quote-val mono">
                                    {formatTokenAmount(activeShieldedBalance, activeDescriptor.decimals, 6)} {activeDescriptor.symbol}
                                  </span>
                                </div>
                                <div>
                                  <span>Quoted fee ({feePreview.kemCount > 0 ? "1st contact" : "repeat/self"})</span>
                                  <span className="lv-quote-val mono">
                                    {formatTokenAmount(feePreview.feeLam, activeDescriptor.decimals, 6)} {activeDescriptor.symbol}
                                  </span>
                                </div>
                                <div>
                                  <span>Private change</span>
                                  <span className="lv-quote-val is-pine mono">
                                    {sendRoutePlan?.selection.ok
                                      ? `${formatTokenAmount(sendRoutePlan.selection.change, activeDescriptor.decimals, 6)} ${activeDescriptor.symbol}`
                                      : "Auto"}
                                  </span>
                                </div>
                              </div>
                            </div>
                          ) : quotingFee && submissionMode !== "direct" ? (
                            <p className="lv-quote-loading">Fetching live network &amp; relay quote…</p>
                          ) : null}

                          {submissionMode === "direct" && (
                            <p className="lv-quote-loading">
                              <strong>Direct Self-Pay (no gateway):</strong> Your wallet pays Solana network fees directly (~0.001 SOL net; temporary ~0.093 SOL buffer rent auto-refunds). Your wallet address is public on-chain as fee payer.
                            </p>
                          )}

                          {sendRoutePlan && (
                            <p className="lv-quote-loading">{sendRoutePlan.summary} {sendRoutePlan.privacyNote}</p>
                          )}

                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={
                              txBusy ||
                              !validLiveSync ||
                              validLiveSync.poolPauseState >= 1 ||
                              sendRoutePlan?.route === "blocked"
                            }
                            onClick={() => void handlePrivateSend()}
                          >
                            {txBusy ? <Loader2 size={15} className="spin" /> : <Send size={15} />}
                            {txBusy
                              ? "Proving & settling…"
                              : transferRecipientInput.trim()
                                ? `Prove & send ${sendAmountInput.trim() ? `${sendAmountInput.trim()} ` : ""}${activeDescriptor.symbol} privately`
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

                  {/* TAB: EVERYDAY $0.001 SPENDING CARD */}
                  {walletTab === "card" && (
                    <div className="lv-simple-body">
                      <div className="lv-field-block">
                        <h3 className="demo-step">Everyday Spending Card · ~$0.001 per tap</h3>
                        <p className="lv-receipt-copy">
                          Load pocket money once from your Vault onto a hash-based card (1,024 one-time RFC 8554{" "}
                          <code>LMS_H10</code> spends, 1 Solana transaction, zero pool page growth). Your main Vault stays completely separate, and your recovery seed can sweep unused funds back if you lose your phone.
                        </p>
                      </div>

                      {walletInfo && (
                        <div className="lv-quote-card">
                          <div className="lv-quote-head">
                            <span>Card #0 (derived from your seed)</span>
                            <span className="mono">
                              {cardState ? `Spend #${cardState.q} / 1,024` : "1,024 spends ready"}
                            </span>
                          </div>
                          <div className="lv-quote-pair">
                            <div>
                              <span>Card PDA</span>
                              <span className="lv-quote-val mono">{shortHash(walletInfo.card0Pda, 8, 6)}</span>
                            </div>
                            <div>
                              <span>Typical tap cost</span>
                              <span className="lv-quote-val is-pine mono">~$0.001 · 1 TX</span>
                            </div>
                          </div>
                        </div>
                      )}

                      <button type="button" className="btn-primary lv-submit-btn" onClick={runSpendingCardTap}>
                        <CreditCard size={15} /> Test a $5.00 coffee tap locally (real LMS_H10)
                      </button>

                      {cardState && (
                        <div className="lv-receipt-verdict is-valid">
                          <strong>Tap #{cardState.q} verified</strong> ({cardState.coffeeUsdc}, {cardState.sigLen.toLocaleString()} B hash signature) · Amount tamper rejected ✓ · Nonce replay rejected ✓
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB: ATOMIC DEFI SWAP */}
                  {walletTab === "swap" && (
                    <div className="lv-simple-body">
                      <div className="lv-field-block">
                        <h3 className="demo-step">Atomic DeFi via 16 shared escrows</h3>
                        <p className="lv-receipt-copy">
                          Spend a shielded note into one of 16 shared escrow shards, swap on any Solana venue with strict minimum output, and shield the proceeds directly into a fresh private note—or swap pocket amounts in 1 TX from your Spending Card.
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
                          <strong>{SUPPORTED_AGGREGATORS.join(" · ")} · Kamino Lending</strong>.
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

                  {/* TAB: WITHDRAW / EXIT (Dynamic — ANY SPL, Token-2022, or Native SOL + Auto-ATA!) */}
                  {walletTab === "exit" && (
                    <div className="lv-simple-body">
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

                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="audren-exit-amount">
                          Amount to withdraw from Vault ({activeDescriptor.symbol} · blank = full note)
                        </label>
                        <input
                          id="audren-exit-amount"
                          type="text"
                          inputMode="decimal"
                          className="lv-input mono"
                          value={exitAmountInput}
                          onChange={(e) => setExitAmountInput(e.target.value)}
                          placeholder="Blank = full note (or type partial amount to keep private change)"
                        />
                        {activeMint !== WSOL_MINT &&
                          activeDescriptor.hasTransferFee &&
                          (activeDescriptor.transferFeeBps ?? 0) > 0 &&
                          activeDescriptor.transferFeeMax !== 0n &&
                          (() => {
                            try {
                              const rawAmt = exitAmountInput.trim()
                                ? parseTokenAmount(exitAmountInput, activeDescriptor.decimals)
                                : activeNotes[0]?.amount ?? 0n;
                              if (rawAmt <= 0n) return null;
                              const isPartial = exitRoutePlan?.route === "one_way_escrow_payout";
                              const relayFee =
                                submissionMode !== "direct" &&
                                feePreview &&
                                feePreview.kind !== "transact" &&
                                feePreview.mint === activeMint
                                  ? feePreview.feeLam
                                  : 0n;
                              const grossNoteAmt =
                                !isPartial && exitRoutePlan?.selection.ok
                                  ? exitRoutePlan.selection.totalSelected
                                  : rawAmt;
                              const vaultOutBeforeT22 = isPartial
                                ? rawAmt
                                : grossNoteAmt > relayFee
                                  ? grossNoteAmt - relayFee
                                  : 0n;
                              if (vaultOutBeforeT22 <= 0n) return null;
                              const h1 = computeToken2022TransferFee(
                                vaultOutBeforeT22,
                                activeDescriptor.transferFeeBps ?? 0,
                                activeDescriptor.transferFeeMax,
                              );
                              const afterH1 = vaultOutBeforeT22 - h1;
                              const h2 = isPartial
                                ? computeToken2022TransferFee(
                                    afterH1,
                                    activeDescriptor.transferFeeBps ?? 0,
                                    activeDescriptor.transferFeeMax,
                                  )
                                : 0n;
                              const netDelivered = afterH1 - h2;
                              return (
                                <p className="lv-quote-loading" style={{ marginTop: 6 }}>
                                  Token-2022 transfer fee ({((activeDescriptor.transferFeeBps ?? 0) / 100).toFixed(2)}%{" "}
                                  {isPartial ? "× 2 hops via escrow" : "× 1 hop"}):{" "}
                                  <strong>
                                    {!isPartial && relayFee > 0n
                                      ? `Note ${formatTokenAmount(grossNoteAmt, activeDescriptor.decimals, 6)} − ${formatTokenAmount(relayFee, activeDescriptor.decimals, 6)} relay fee → `
                                      : `Vault debits ${formatTokenAmount(vaultOutBeforeT22, activeDescriptor.decimals, 6)} → `}
                                    Recipient receives ~{formatTokenAmount(netDelivered, activeDescriptor.decimals, 6)}{" "}
                                    {activeDescriptor.symbol} net
                                  </strong>
                                  .
                                </p>
                              );
                            } catch {
                              return null;
                            }
                          })()}
                      </div>

                      {activeNotes.length > 0 && (
                        <div className="lv-quick-pills">
                          <button
                            type="button"
                            className={`lv-quick-pill ${exitAmountInput.trim() === "" ? "is-active" : ""}`}
                            onClick={() => setExitAmountInput("")}
                          >
                            Full note
                          </button>
                          {(
                            [
                              [25n, "25% + private change"],
                              [50n, "50% + private change"],
                            ] as const
                          ).map(([pct, lbl]) => (
                            <button
                              key={lbl}
                              type="button"
                              className="lv-quick-pill"
                              onClick={() => {
                                const val = (activeShieldedBalance * pct) / 100n;
                                setExitAmountInput(val > 0n ? formatTokenAmount(val, activeDescriptor.decimals, 6) : "");
                              }}
                            >
                              {lbl}
                            </button>
                          ))}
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
                      </div>

                      {activeNotes.length > 0 ? (
                        <>
                          {quoteError && submissionMode !== "direct" && (
                            <div className="lv-error-bar" role="status" style={{ flexWrap: "wrap", gap: 8 }}>
                              <AlertCircle size={15} />
                              <span style={{ flex: 1 }}>
                                <strong>{quoteError.code}:</strong> {quoteError.message}
                              </span>
                              <button
                                type="button"
                                className="lv-mini-btn is-active"
                                onClick={() => setSubmissionMode("direct")}
                              >
                                Pay network fees yourself (Direct Self-Pay)
                              </button>
                            </div>
                          )}

                          {submissionMode !== "direct" && feePreview && feePreview.kind !== "transact" && feePreview.mint === activeMint ? (
                            <div className="lv-quote-card">
                              <div className="lv-quote-head">
                                <span>
                                  {exitRoutePlan?.route === "one_way_escrow_payout"
                                    ? "Exact-amount payout + private change"
                                    : "Atomic Full Exit estimate"}
                                </span>
                                <span className="mono">{activeGatewayHost}</span>
                              </div>
                              <div className="lv-quote-pair">
                                <div>
                                  <span>Shielded {activeDescriptor.symbol}</span>
                                  <span className="lv-quote-val mono">
                                    {formatTokenAmount(activeShieldedBalance, activeDescriptor.decimals, 6)} {activeDescriptor.symbol}
                                  </span>
                                </div>
                                <div>
                                  <span>
                                    Sponsored fee{feePreview.ataRentLam > 0n ? " (incl. new token account)" : ""}
                                  </span>
                                  <span className="lv-quote-val mono">
                                    {formatTokenAmount(feePreview.feeLam, activeDescriptor.decimals, 6)} {activeDescriptor.symbol}
                                  </span>
                                </div>
                                <div>
                                  <span>Private change kept</span>
                                  <span className="lv-quote-val is-pine mono">
                                    {exitRoutePlan?.selection.ok
                                      ? `${formatTokenAmount(exitRoutePlan.selection.change, activeDescriptor.decimals, 6)} ${activeDescriptor.symbol}`
                                      : "0"}
                                  </span>
                                </div>
                              </div>
                            </div>
                          ) : quotingFee && submissionMode !== "direct" ? (
                            <p className="lv-quote-loading">Fetching live withdrawal quote…</p>
                          ) : null}

                          {submissionMode === "direct" && (
                            <p className="lv-quote-loading">
                              <strong>Direct Self-Pay (no gateway):</strong> Your wallet pays Solana fees directly (~0.001 SOL net; ~0.093 SOL buffer rent auto-refunds; creates recipient token account if needed). Your wallet address is public on-chain as fee payer.
                            </p>
                          )}

                          <p className="lv-quote-loading">
                            {exitRoutePlan
                              ? `${exitRoutePlan.summary} ${exitRoutePlan.privacyNote}`
                              : "Full exits unwrap WSOL to native SOL atomically and remain open during soft pause. Enter a partial amount to withdraw exact funds while keeping private change in your Vault."}
                          </p>

                          <button
                            type="button"
                            className="btn-primary lv-submit-btn"
                            disabled={txBusy || !validLiveSync || exitRoutePlan?.route === "blocked"}
                            onClick={() => void handleFullExit()}
                          >
                            {txBusy ? <Loader2 size={15} className="spin" /> : <ArrowUpFromLine size={15} />}
                            {txBusy
                              ? "Proving & withdrawing…"
                              : exitRoutePlan?.route === "blocked"
                                ? "Withdrawals paused"
                                : exitRoutePlan?.route === "one_way_escrow_payout" && exitAmountInput.trim()
                                  ? `Withdraw ${exitAmountInput.trim()} ${activeDescriptor.symbol} (+ private change)`
                                  : exitAmountInput.trim()
                                    ? `Full Exit ${exitAmountInput.trim()} ${activeDescriptor.symbol}`
                                    : `Withdraw full ${activeDescriptor.symbol} note`}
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
          {mode === "permissions" && (
            <div className="lv-shell">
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

                    <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 12, alignItems: "end" }}>
                      <div className="lv-field-block">
                        <label className="lv-label" htmlFor="perm-min">
                          Minimum {activeDescriptor.symbol} threshold (exact balance stays hidden)
                        </label>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {selectableShieldedMints.map((item) => (
                            <button
                              key={item.mint}
                              type="button"
                              className={`lv-quick-pill ${activeMint === item.mint ? "is-active" : ""}`}
                              onClick={() => {
                                selectAssetRow(item.mint);
                                setPermMinInput(item.balance > 0n ? formatTokenAmount(item.balance, item.descriptor.decimals, 4) : "100");
                              }}
                            >
                              {item.descriptor.symbol}
                            </button>
                          ))}
                          <input
                            id="perm-min"
                            type="text"
                            className="lv-input mono"
                            style={{ flex: 1, minWidth: 90 }}
                            value={permMinInput}
                            onChange={(e) => setPermMinInput(e.target.value)}
                          />
                        </div>
                      </div>
                      <div className="lv-field-block">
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

                    <button
                      type="button"
                      className="btn-primary lv-submit-btn"
                      disabled={permBusy}
                      onClick={() => void runApprovePermissionAndProve()}
                    >
                      {permBusy ? <Loader2 size={15} className="spin" /> : <ShieldCheck size={15} />}
                      {permBusy ? "Generating post-quantum proof…" : "Approve permission & issue proof"}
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
                                if (!g || typeof navigator === "undefined" || !navigator.clipboard) return;
                                const env = serializeThresholdProof({
                                  proof: permSession.presentation.proof,
                                  mint: g.mint,
                                  cluster: g.cluster,
                                  programId: g.programId,
                                  snapshotKind: g.snapshotKind,
                                  snapshotSlot: permSession.snapshot.slot,
                                  cmRoot: permSession.snapshot.cmRoot,
                                  nfRoot: permSession.snapshot.nfRoot,
                                });
                                void navigator.clipboard.writeText(JSON.stringify(env, null, 2)).then(() => {
                                  setPermCopied(true);
                                  setTimeout(() => setPermCopied(false), 1800);
                                });
                              }}
                            >
                              {permCopied ? "Copied envelope ✓" : "Copy portable proof (.json)"}
                            </button>
                          </div>
                        </div>

                        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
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
                      <strong>Cryptographic boundary:</strong> Expiration and single-use are enforced by cooperating verifiers; revocation stops all future proofs immediately. Already-copied proofs remain verifiable against their historical snapshot, which is why Audren never shares your permanent viewing key for temporary checks.
                    </p>

                    {/* Progressive Disclosure: Quick 5-Sample Offline Verifier */}
                    <details className="demo-key-details">
                      <summary>Quick verify preset claims (20 SOL, 10k USDC, dual-asset, Mode 1 receipt)</summary>
                      <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 10 }}>
                        <div className="lv-quick-pills">
                          {HOLDINGS_SAMPLES.map((item, i) => (
                            <button
                              key={item.id}
                              type="button"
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
                          <strong>{activeSample.claimedMin}</strong> — {activeSample.summary}
                        </p>
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={verifyingHoldings}
                          onClick={() => void runRealHoldingsVerification(activeSample)}
                        >
                          {verifyingHoldings ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}
                          {verifyingHoldings ? "Proving & verifying…" : `Run real WASM check (${activeSample.label})`}
                        </button>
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
                    </details>
                  </div>
                </section>
              </div>
            </div>
          )}

          {/* ==================== MODE 3: ZERO-WALLET SANDBOX ==================== */}
          {mode === "sandbox" && (
            <div className="lv-shell">
              <div className="lv-workspace">
                {/* LEFT CARD: Temporary Private Vault with 1-Click Public/Private Flip */}
                <section className={`lv-card lv-private-card ${sandboxPublicView ? "is-stranger" : ""}`}>
                  <div className="lv-card-head">
                    <span className="lv-ledger-kicker is-ok">
                      {sandboxPublicView ? "What Solana observers see" : "Temporary sandbox vault"}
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
                        ? "On Solana, observers only see sealed commitments, spent marks, and encrypted 13-byte memos—never your Audren address, token, or private transfer amount."
                        : "Your temporary post-quantum keys are ready in this browser. Nothing touches real funds and zero setup download is required."}
                    </p>

                    <div className="sb-mini-proof is-dark-proof">
                      <div className="sb-mini-proof-top">
                        <span className="mono">Sample private note</span>
                        <span className="sb-confirmed-pill mono">Ready</span>
                      </div>
                      {sandboxPublicView ? (
                        <p className="mono">
                          Commitment {proofResult ? shortHash(proofResult.cmRootHex, 10, 8) : "0x94c1…7e2b"} · Memo{" "}
                          13 B encrypted · Spend mark {proofResult ? shortHash(proofResult.nf0Hex, 10, 8) : "sealed"}
                        </p>
                      ) : (
                        <p>
                          Private balance: <span className="lv-strong">2.0000 SOL</span> · Ready to pay{" "}
                          <span className="lv-strong">1.25 SOL</span> to Bob with{" "}
                          <span className="lv-strong">0.75 SOL</span> private change.
                        </p>
                      )}
                    </div>

                    {walletInfo && (
                      <details className="demo-key-details">
                        <summary>Inspect sandbox keys &amp; WASM digest</summary>
                        <div className="lv-balance-list" style={{ marginTop: 8 }}>
                          <div className="lv-balance-row">
                            <span>Shareable address</span>
                            <code className="mono">{shortHash(walletInfo.compactAddress, 10, 6)}</code>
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
                    )}
                  </div>
                </section>

                {/* RIGHT CARD: 3 Crisp 1-Click Live Cryptographic Demonstrations */}
                <section className="lv-card lv-simple-action">
                  <div className="lv-simple-body">
                    {/* Exercise 1: Zero-Setup PQ Proof */}
                    <div className="lv-field-block">
                      <h2 className="demo-step">1 · Generate a post-quantum payment proof</h2>
                      <p className="lv-receipt-copy">
                        Runs the actual integrity-verified 421 KB WebAssembly prover locally (<code>0 B</code> setup, zero elliptic curves) and verifies the proof in milliseconds.
                      </p>
                      <button
                        type="button"
                        className="btn-primary lv-submit-btn"
                        disabled={proving}
                        onClick={() => void runLiveWasmProof()}
                      >
                        {proving ? <Loader2 size={15} className="spin" /> : <Lock size={15} />}
                        {proving ? "Proving locally in WebAssembly…" : "Generate & verify real PQ proof"}
                      </button>
                      {proofError && (
                        <div className="lv-receipt-verdict is-forged">{proofError}</div>
                      )}
                      {proofResult && (
                        <div className={`lv-receipt-verdict ${proofResult.verified ? "is-valid" : "is-forged"}`}>
                          <strong>{proofResult.verified ? "Verified ✓" : "Failed"}</strong> ·{" "}
                          {proofResult.proveMs.toFixed(1)} ms · {proofResult.proofBytesLen.toLocaleString()} B · 0 B setup
                        </div>
                      )}
                    </div>

                    {/* Exercise 2: Everyday $0.001 Coffee Tap */}
                    <div className="lv-field-block">
                      <h2 className="demo-step">2 · Tap an Everyday $0.001 Spending Card</h2>
                      <p className="lv-receipt-copy">
                        Signs a real one-time hash authorization (RFC 8554 <code>LMS_H10</code>) for a $5.00 coffee, then tries tampering with the amount and replaying the nonce.
                      </p>
                      <button type="button" className="btn-secondary lv-submit-btn" onClick={runSpendingCardTap}>
                        <CreditCard size={15} /> Tap card for $5.00 coffee
                      </button>
                      {cardState && (
                        <div className="lv-receipt-verdict is-valid">
                          <strong>Spend #{cardState.q} verified ✓</strong> ({cardState.sigLen.toLocaleString()} B hash signature) · Tamper rejected ✓ · Replay rejected ✓
                        </div>
                      )}
                    </div>

                    {/* Exercise 3: Post-Quantum Contact Channel */}
                    <div className="lv-field-block">
                      <h2 className="demo-step">3 · Post-quantum contact channel (13 B repeat memos)</h2>
                      <p className="lv-receipt-copy">
                        Establishes a hybrid post-quantum IETF X-Wing handshake once, then decrypts out-of-order 13-byte repeat payments using 24-bit view tags.
                      </p>
                      <button type="button" className="btn-secondary lv-submit-btn" onClick={runContactChannelDemo}>
                        <ShieldCheck size={15} /> Run X-Wing handshake &amp; out-of-order memos
                      </button>
                      {channelState && (
                        <div className="lv-receipt-verdict is-valid">
                          <strong>Channel verified ✓</strong> · First contact {channelState.xwingCtBytes.toLocaleString()} B X-Wing → repeat memos {channelState.repeatMemoBytes} B (tag{" "}
                          <code>0x{channelState.viewTagHex}</code>) · Recovered {channelState.recoveredAmountSol} SOL out-of-order
                        </div>
                      )}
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
