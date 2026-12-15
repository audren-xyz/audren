"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Lock,
  Play,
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
  ContactChannelTable,
  DEP_FLAGS,
  EXIT_FLAGS,
  GmaLedgerState,
  IndexedNullifierTree,
  POOL_OFF,
  PermissionProofVerifier,
  SW_MODE,
  SolanaRpcClient,
  TX_FLAGS,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
  WalletPermissionController,
  associatedTokenAddress,
  blind4ToBytes,
  buildCardPayMessage,
  buildSetComputeUnitLimitIx,
  bytesToBase64,
  bytesToHex,
  cardPda,
  compileLegacyMessage,
  computeExitCtxHash,
  computeNoteCmKb,
  computeNullifierKb,
  computePermissionChallenge,
  computeTxCtxHash,
  createDepositIx,
  createEd25519Signer,
  createExitIx,
  createTransactIx,
  decodeCompactAddress,
  decodeDepositMemo,
  decodeFullAddress,
  deriveAssetIdKb,
  deriveChannelSs,
  digestFromBytes,
  digestToBytes,
  encodeBearerLink,
  encodeDepositMemo,
  encodeTxMemo,
  generateEd25519Signer,
  generateMode3ThresholdProof,
  hexToBytes,
  kemKeyRegistryPda,
  kemPagePda,
  ledgerPagePda,
  poolPda,
  randomDummyInput,
  serializeLegacyTransaction,
  vaultAuthPda,
  verifyLmsH10,
  verifyMode3ThresholdProof,
  xwingDecapsulate,
  xwingEncapsulate,
  zeroDigestAt,
  type Ed25519Signer,
  type RecoveredNote,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { AUDREN, shortHash } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

type DemoMode = "live" | "sandbox" | "card" | "channel" | "verify";
type ClusterId = "devnet" | "mainnet-beta";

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
    summary: "Mode 1 single-payment disclosure: proves one specific note commitment equals 420 USDC while keeping the rest of your vault sealed.",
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
  signMessage?(msg: Uint8Array): Promise<{ signature: Uint8Array }>;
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
  const out = new Uint8Array(len);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(out);
  } else {
    for (let i = 0; i < len; i++) out[i] = (i * 37 + 11) & 0xff;
  }
  return out;
}

function solscanTxUrl(sig: string, cluster: ClusterId): string {
  return cluster === "devnet" ? `https://solscan.io/tx/${sig}?cluster=devnet` : `https://solscan.io/tx/${sig}`;
}

function solscanAccUrl(addr: string, cluster: ClusterId): string {
  return cluster === "devnet"
    ? `https://solscan.io/account/${addr}?cluster=devnet`
    : `https://solscan.io/account/${addr}`;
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

export function DemoExperience() {
  const [mode, setMode] = useState<DemoMode>("live");
  const [cluster, setCluster] = useState<ClusterId>("mainnet-beta");
  const [seedHex, setSeedHex] = useState(SAMPLE_SEED_HEX);
  const [seedBackedUp, setSeedBackedUp] = useState(false);
  const [seedCopied, setSeedCopied] = useState(false);
  const [restoreSeedInput, setRestoreSeedInput] = useState("");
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
    const seedBytes = parseSeedHex(seedHex);
    return {
      compactAddress: wallet.view.compactAddress,
      fullAddress: wallet.view.fullAddress,
      bearerLink: encodeBearerLink(sha256(seedBytes), new Uint8Array([0, 1])),
      spendPkHex: bytesToHex(digestToBytes(wallet.view.spendPk)),
    };
  }, [wallet, seedHex]);

  // Live cluster + signer state
  const [localSigner, setLocalSigner] = useState<Ed25519Signer | null>(null);
  const [connectedPubkey, setConnectedPubkey] = useState<string | null>(null);
  const [walletSource, setWalletSource] = useState<string>("None");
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
    ledgerPageSeq: number;
    kemPageSeq: number;
    cmRootHex: string;
    nfRootHex: string;
    gma: GmaLedgerState;
    notes: RecoveredNote[];
    channels: number;
    scannedCardNonces: number;
    gatewayOk: boolean;
    gatewayRelayMode?: string;
    gatewayBuffers?: number;
  } | null>(null);
  const [depositSolInput, setDepositSolInput] = useState("0.01");
  const [transferRecipientInput, setTransferRecipientInput] = useState("");
  const [exitDestInput, setExitDestInput] = useState("");
  const [feePreview, setFeePreview] = useState<{
    kind: "transact" | "exit";
    grossLam: bigint;
    feeLam: bigint;
    netLam: bigint;
    kemCount: number;
    quoteId: string;
  } | null>(null);
  const [txBusy, setTxBusy] = useState(false);
  const [txReceipts, setTxReceipts] = useState<
    Array<{ label: string; sig: string; cluster: ClusterId; status: "confirmed" | "submitted" }>
  >([]);

  // Tab 1: Live WASM prover state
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

  // Tab 2: Live Spending Card state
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

  // Tab 3: Live PQ Contact Channel state
  const [channelState, setChannelState] = useState<{
    xwingCtBytes: number;
    sharedMatch: boolean;
    depMemoBytes: number;
    repeatMemoBytes: number;
    viewTagHex: string;
    recoveredAmountSol: string;
  } | null>(null);

  // Tab 4: Real Mode 3 / Mode 1 cryptographic verification & Proof Permissions state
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
  const [permAsset, setPermAsset] = useState<"USDC" | "SOL">("USDC");
  const [permMinInput, setPermMinInput] = useState("100000");
  const [permAccess, setPermAccess] = useState<"once" | "24h" | "30d" | "scheduled" | "ongoing">("30d");
  const [permCadence, setPermCadence] = useState<"once" | "daily" | "3x_week">("daily");
  const [permTtlSec, setPermTtlSec] = useState<60 | 300 | 3600>(300);
  const [permSnapKind, setPermSnapKind] = useState<"live" | "historical">("live");
  const [permBusy, setPermBusy] = useState(false);
  const [permSession, setPermSession] = useState<{
    grantIdHex: string;
    challengeHex: string;
    proveMs: number;
    proofBytes: number;
    revoked: boolean;
    checks: Array<{ label: string; outcome: string; ok: boolean }>;
    controller: WalletPermissionController;
    verifier: PermissionProofVerifier;
    grantId: Uint8Array;
    nowSec: number;
    snapshot: { slot: bigint; cmRoot: Uint8Array; nfRoot: Uint8Array };
    spentNf0: Uint8Array;
    imt: IndexedNullifierTree;
    presentation: import("@audren-xyz/sdk").PermissionedHoldingsProof;
  } | null>(null);

  // Sync URL query params + restore local seed/keypair after hydration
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
        // Generate a fresh unique CSPRNG 32-byte seed on first load (NEVER allow depositing into a public sample seed!)
        const freshSeed = bytesToHex(randomBytes(32));
        setSeedHex(freshSeed);
        setSeedBackedUp(false);
        window.localStorage.setItem("audren_demo_seed_hex", freshSeed);
        window.localStorage.removeItem("audren_demo_seed_backed_up");
      }
      const savedSk = window.localStorage.getItem("audren_demo_payer_sk_hex");
      if (savedSk && /^[0-9a-fA-F]{64}$/.test(savedSk)) {
        try {
          const s = createEd25519Signer(hexToBytes(savedSk));
          setLocalSigner(s);
          setConnectedPubkey(s.publicKey);
          setWalletSource("Browser Keypair");
        } catch {
          // ignore invalid stored key
        }
      }
      const params = new URLSearchParams(window.location.search);
      const m = params.get("mode");
      const sample = params.get("sample");
      const cl = params.get("cluster");
      if (cl === "mainnet" || cl === "mainnet-beta") setCluster("mainnet-beta");
      if (cl === "devnet") setCluster("devnet");
      if (m === "live" || m === "card" || m === "channel" || m === "verify" || m === "sandbox") {
        setMode(m);
      }
      if (sample) {
        const idx = HOLDINGS_SAMPLES.findIndex((x) => x.id === sample);
        if (idx >= 0) setSampleIdx(idx);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const rpcUrlForCluster = useCallback((cl: ClusterId): string => {
    if (typeof window !== "undefined" && !window.location.hostname.includes("localhost") && window.location.hostname !== "127.0.0.1") {
      return cl === "mainnet-beta" ? "/api/rpc/mainnet" : "/api/rpc/devnet";
    }
    return cl === "mainnet-beta" ? "https://api.mainnet-beta.solana.com" : "https://api.devnet.solana.com";
  }, []);

  const gatewayUrlForCluster = useCallback(
    (cl: ClusterId): string => (cl === "mainnet-beta" ? AUDREN.mainnetGatewayUrl : AUDREN.devnetGatewayUrl),
    [],
  );

  const syncLiveCluster = useCallback(async (targetCluster: ClusterId = cluster): Promise<boolean> => {
    if (!wallet) return false;
    const gen = ++syncGenRef.current;
    const boundSeedHex = seedHex;
    const pid = AUDREN.programId;
    setSyncing(true);
    setLiveError(null);
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(targetCluster));
      const pda = poolPda(pid).address;
      const poolAcc = await rpc.getAccountInfo(pda, "confirmed");
      if (gen !== syncGenRef.current) return false;
      if (!poolAcc || poolAcc.data.length < 8384) {
        throw new Error(`PoolState (${shortHash(pda, 8, 6)}) is not initialized on ${targetCluster} yet.`);
      }
      const pdv = new DataView(poolAcc.data.buffer, poolAcc.data.byteOffset, poolAcc.data.byteLength);
      const nextBundleIdx = pdv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true);
      const ledgerPageSeq = pdv.getUint32(POOL_OFF.LEDGER_SEQ, true);
      const kemPageSeq = pdv.getUint32(POOL_OFF.KEM_SEQ, true);

      const lAddrs = Array.from({ length: ledgerPageSeq + 1 }, (_, i) => ledgerPagePda(pid, i).address);
      const kAddrs = Array.from({ length: kemPageSeq + 1 }, (_, i) => kemPagePda(pid, i).address);
      const allRaw = await rpc.getMultipleAccounts([...lAddrs, ...kAddrs], "confirmed");
      if (gen !== syncGenRef.current) return false;

      // Fail closed if ANY expected ledger or KEM page is missing (zero silent balance omission!)
      const ledgerPages: Uint8Array[] = [];
      for (let i = 0; i < lAddrs.length; i++) {
        const raw = allRaw[i];
        if (!raw) {
          if (i === 0 && ledgerPageSeq === 0 && nextBundleIdx === 0n) continue;
          throw new Error(`Incomplete gMA recovery: CompactLedgerPage #${i} (${shortHash(lAddrs[i], 8, 6)}) missing from RPC.`);
        }
        ledgerPages.push(raw);
      }
      const kemPages: Uint8Array[] = [];
      for (let i = 0; i < kAddrs.length; i++) {
        const raw = allRaw[lAddrs.length + i];
        if (!raw) {
          if (i === 0 && kemPageSeq === 0 && nextBundleIdx === 0n) continue;
          throw new Error(`Incomplete gMA recovery: KemPage #${i} (${shortHash(kAddrs[i], 8, 6)}) missing from RPC.`);
        }
        kemPages.push(raw);
      }

      const gma = GmaLedgerState.fromPagesVerified(poolAcc.data, ledgerPages, kemPages);
      const usdcMint = targetCluster === "mainnet-beta" ? USDC_MINT : USDC_MINT_DEVNET;
      const rec = wallet.recoverAllFromGma(gma, [WSOL_MINT, usdcMint], 16);

      if (connectedPubkey) {
        const bal = await rpc.getBalance(connectedPubkey, "confirmed").catch(() => null);
        if (gen !== syncGenRef.current) return false;
        setPublicSolBal(bal);
      }

      // Non-blocking Gateway health probe
      let gatewayOk = false;
      let gatewayRelayMode: string | undefined;
      let gatewayBuffers: number | undefined;
      try {
        const gw = new AudrenGatewayClient(gatewayUrlForCluster(targetCluster));
        const [info, health] = await Promise.all([gw.info(), gw.health()]);
        gatewayOk = Boolean(health.ok);
        gatewayRelayMode = info.relayMode;
        gatewayBuffers = info.pooledBuffersAvailable;
      } catch {
        gatewayOk = false;
      }

      if (gen !== syncGenRef.current) return false;
      setLiveSync({
        cluster: targetCluster,
        programId: pid,
        seedHex: boundSeedHex,
        poolPda: pda,
        nextBundleIdx,
        ledgerPageSeq,
        kemPageSeq,
        cmRootHex: bytesToHex(gma.cmTree.rootBytes()),
        nfRootHex: bytesToHex(gma.imt.root()),
        gma,
        notes: rec.unspent,
        channels: rec.channels,
        scannedCardNonces: rec.coverage.cardNonceEnd - rec.coverage.cardNonceStart,
        gatewayOk,
        gatewayRelayMode,
        gatewayBuffers,
      });
      return true;
    } catch (err) {
      if (gen === syncGenRef.current) {
        setLiveError(err instanceof Error ? err.message : String(err));
        setLiveSync(null);
      }
      return false;
    } finally {
      if (gen === syncGenRef.current) setSyncing(false);
    }
  }, [cluster, wallet, seedHex, connectedPubkey, rpcUrlForCluster, gatewayUrlForCluster]);

  async function connectInjectedWallet() {
    setLiveError(null);
    const inj = getInjectedWallet();
    if (!inj) {
      setLiveError("No Solana browser wallet extension detected (Phantom / Solflare / Backpack). Use 'Generate Browser Keypair' for instant Devnet testing.");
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

  // Validated snapshot strictly bound to active cluster + programId + seedHex (C1 invariant!)
  const validLiveSync =
    liveSync && liveSync.cluster === cluster && liveSync.programId === AUDREN.programId && liveSync.seedHex === seedHex
      ? liveSync
      : null;

  async function handleLiveDepositSol() {
    if (!wallet || !connectedPubkey || !validLiveSync) {
      setLiveError("Sync the live pool for the active network and connect a wallet first.");
      return;
    }
    if (isSampleSeed || !seedBackedUp) {
      setLiveError("Generate or restore a unique 32-byte recovery seed and confirm backup above before shielding funds.");
      return;
    }
    const solAmt = Number(depositSolInput);
    if (!Number.isFinite(solAmt) || solAmt <= 0) {
      setLiveError("Enter a positive SOL deposit amount.");
      return;
    }
    const lamports = BigInt(Math.round(solAmt * 1e9));
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus("Building 1-TX shielded Deposit (0x02, 250k CU)…");
    try {
      const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
      const pid = AUDREN.programId;
      const vaultAuth = vaultAuthPda(pid).address;
      const vaultWsol = associatedTokenAddress(vaultAuth, WSOL_MINT).address;
      const assetId = deriveAssetIdKb(WSOL_MINT);
      const nonce8 = randomBytes(8);
      const dep = encodeDepositMemo(wallet.view.selfSs, nonce8, wallet.view.spendPk, assetId, lamports);
      const cuIx = buildSetComputeUnitLimitIx(250_000);
      const ix = createDepositIx({
        depositor: connectedPubkey,
        srcAtaOrSys: "11111111111111111111111111111111",
        mint: WSOL_MINT,
        vaultAta: vaultWsol,
        ledgerSeq: validLiveSync.ledgerPageSeq,
        flags: DEP_FLAGS.NATIVE_SOL | DEP_FLAGS.NEXT_LEDGER,
        stealth: digestToBytes(dep.stealth),
        blind4: blind4ToBytes(dep.blind4),
        amount: lamports,
        memo21: dep.memo,
        programId: pid,
      });

      let sig: string;
      if (localSigner) {
        setLiveStatus("Signing & confirming on Solana…");
        const sent = await rpc.sendAndConfirmLegacy({ feePayer: localSigner, instructions: [cuIx, ix] });
        sig = sent.signature;
      } else {
        const inj = getInjectedWallet();
        if (!inj?.provider.signTransaction && !inj?.provider.signAndSendTransaction) {
          throw new Error("Connected wallet does not expose signTransaction; use Browser Keypair for direct signing.");
        }
        const { blockhash } = await rpc.getLatestBlockhash("confirmed");
        const compiled = compileLegacyMessage({ feePayer: connectedPubkey, recentBlockhash: blockhash, instructions: [cuIx, ix] });
        const unsignedWire = serializeLegacyTransaction(compiled, [new Uint8Array(64)]);
        const txShim = {
          serialize: () => unsignedWire,
          serializeMessage: () => compiled.messageBytes,
        };
        if (inj.provider.signTransaction) {
          const signed = await inj.provider.signTransaction(txShim);
          sig = await rpc.sendRawTransaction(signed.serialize());
        } else {
          const sent = await inj.provider.signAndSendTransaction!(txShim, { preflightCommitment: "confirmed" });
          sig = sent.signature;
        }
        await rpc.confirmTransaction(sig, { commitment: "confirmed" });
      }
      setTxReceipts((prev) => [{ label: `Shield ${solAmt} SOL (0x02 Deposit)`, sig, cluster, status: "confirmed" }, ...prev]);
      setLiveStatus("Confirmed on-chain! Re-syncing gMA ledger…");
      const synced = await syncLiveCluster(cluster);
      setLiveStatus(
        synced
          ? `Confirmed & recovered: shielded ${solAmt} SOL verified via gMA!`
          : `Confirmed on-chain (${shortHash(sig, 10, 8)}), but post-tx gMA refresh failed — click Sync Live Pool to retry.`,
      );
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
      setLiveStatus(null);
    } finally {
      setTxBusy(false);
    }
  }

  async function previewGatewayFee(kind: "transact" | "exit") {
    if (!validLiveSync) {
      setLiveError("Sync the live pool first.");
      return;
    }
    const wsolAssetHexLocal = bytesToHex(digestToBytes(deriveAssetIdKb(WSOL_MINT)));
    const solNote = validLiveSync.notes.find(
      (n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHexLocal && n.amount > 1_000_000n,
    );
    if (!solNote) {
      setLiveError("No single spendable shielded SOL note (> 0.001 SOL) found.");
      return;
    }
    setLiveError(null);
    try {
      const gw = new AudrenGatewayClient(gatewayUrlForCluster(cluster));
      const kemCount = kind === "transact" && transferRecipientInput.trim().length > 0 ? 1 : 0;
      const quote = await gw.quote({
        operation: kind,
        mint: WSOL_MINT,
        kemCount,
        nOut: kind === "transact" ? 2 : undefined,
      });
      const feeLam = BigInt(quote.totalFeeAtomic);
      const netLam = solNote.amount > feeLam ? solNote.amount - feeLam : 0n;
      setFeePreview({ kind, grossLam: solNote.amount, feeLam, netLam, kemCount, quoteId: quote.quoteId });
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleGatewaySponsoredExit() {
    if (!wallet || !validLiveSync) {
      setLiveError("Sync the live pool for the active network first.");
      return;
    }
    const wsolAssetHexLocal = bytesToHex(digestToBytes(deriveAssetIdKb(WSOL_MINT)));
    const solNote = validLiveSync.notes.find(
      (n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHexLocal && n.amount > 1_000_000n,
    );
    if (!solNote) {
      setLiveError("No single spendable shielded SOL note (> 0.001 SOL) found in your synced vault yet.");
      return;
    }
    const dst = (exitDestInput.trim() || connectedPubkey || "").trim();
    if (!dst) {
      setLiveError("Enter a destination Solana address (or connect a wallet).");
      return;
    }
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus("Quoting fee from live Audren Gateway…");
    try {
      const gw = new AudrenGatewayClient(gatewayUrlForCluster(cluster));
      const [info, quote] = await Promise.all([
        gw.info(),
        gw.quote({ operation: "exit", mint: WSOL_MINT }),
      ]);
      const feeAmt = BigInt(quote.totalFeeAtomic);
      if (solNote.amount <= feeAmt) {
        throw new Error(`Shielded note (${solNote.amount} lam) is smaller than gateway fee (${feeAmt} lam).`);
      }
      const hasFee = feeAmt > 0n;
      const pubOut = solNote.amount - feeAmt;
      setFeePreview({ kind: "exit", grossLam: solNote.amount, feeLam: feeAmt, netLam: pubOut, kemCount: 0, quoteId: quote.quoteId });
      const wsolAsset = deriveAssetIdKb(WSOL_MINT);
      const ctxHash = computeExitCtxHash(dst, true, hasFee ? quote.feeAta : undefined);
      setLiveStatus("Proving SmallWood+GKR exit locally in WebAssembly…");
      const { prover } = await loadVerifiedProver();
      const proved = prover.prove({
        mode: SW_MODE.SW128_DB,
        spendSk: wallet.spendSk,
        txAssetId: wsolAsset,
        cmRoot: validLiveSync.gma.cmTree.root(),
        inputs: [
          {
            eph: solNote.eph,
            amount: solNote.amount,
            blind4: solNote.blind4,
            leafIdx: solNote.leafIdx,
            merkleSiblings: validLiveSync.gma.cmTree.path(solNote.leafIdx),
            isDummy: false,
          },
          randomDummyInput(),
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
      const pid = AUDREN.programId;
      const vaultWsol = associatedTokenAddress(vaultAuthPda(pid).address, WSOL_MINT).address;
      const exitIx = createExitIx({
        payer: info.feePayer,
        buffer: info.feePayer, // Gateway substitutes leased 36 KB ProofBuffer
        vaultAta: vaultWsol,
        mint: WSOL_MINT,
        destination: dst,
        ledgerSeq: validLiveSync.ledgerPageSeq,
        mode: SW_MODE.SW128_DB,
        flags: EXIT_FLAGS.UNWRAP_SOL | (hasFee ? EXIT_FLAGS.HAS_FEE : 0) | EXIT_FLAGS.NEXT_LEDGER | EXIT_FLAGS.KEEP_BUFFER_OPEN,
        pubInputs: proved.pubInputsBytes,
        imtWitness0: w0,
        imtWitness1: w1,
        nf0,
        feeAta: hasFee ? quote.feeAta : undefined,
        programId: pid,
      });

      setLiveStatus("Relaying chunked proof + fused 0x0B Exit via Gateway…");
      const res = await gw.relayVault({
        kind: "exit",
        mode: SW_MODE.SW128_DB,
        proofBase64: bytesToBase64(proved.proofBytes),
        pubInputsBase64: bytesToBase64(proved.pubInputsBytes),
        settlementIxBase64: bytesToBase64(exitIx.data),
        settlementAccounts: exitIx.keys,
        bufferAccountIndex: 2,
        computeUnitLimit: 1_400_000,
      });
      const st = res.status === "confirmed" ? "confirmed" : "submitted";
      setTxReceipts((prev) => [
        { label: `Gateway-Sponsored Exit (${(Number(pubOut) / 1e9).toFixed(4)} SOL)`, sig: res.finalSignature, cluster, status: st },
        ...prev,
      ]);
      if (st !== "confirmed") {
        setLiveStatus(`Submitted (${shortHash(res.finalSignature, 10, 8)}), awaiting on-chain confirmation — click Sync Live Pool shortly.`);
        return;
      }
      setLiveStatus(`Confirmed in ${res.signatures.length} txs (slot ${res.slot})! Re-syncing gMA…`);
      const synced = await syncLiveCluster(cluster);
      setLiveStatus(
        synced
          ? `Sponsored Exit confirmed in ${res.signatures.length} txs (slot ${res.slot}) — gMA verified!`
          : `Sponsored Exit confirmed (slot ${res.slot}), but post-tx gMA refresh failed — click Sync Live Pool to retry.`,
      );
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
      setLiveStatus(null);
    } finally {
      setTxBusy(false);
    }
  }

  async function handleGatewayPrivateTransfer() {
    if (!wallet || !validLiveSync) {
      setLiveError("Sync the live pool for the active network first.");
      return;
    }
    const wsolAssetHexLocal = bytesToHex(digestToBytes(deriveAssetIdKb(WSOL_MINT)));
    const solNote = validLiveSync.notes.find(
      (n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHexLocal && n.amount > 1_000_000n,
    );
    if (!solNote) {
      setLiveError("No single spendable shielded SOL note (> 0.001 SOL) found in your synced vault yet.");
      return;
    }
    setTxBusy(true);
    setLiveError(null);
    setLiveStatus("Resolving recipient & quoting fee from live Gateway…");
    try {
      const recipientStr = transferRecipientInput.trim();
      let recipientSpendPk = wallet.view.spendPk;
      let recipientChanSs = wallet.view.selfSs;
      let auxKem: Uint8Array | undefined;
      let nKem: 0 | 1 | 2 = 0;

      if (recipientStr.length > 0) {
        let recipientXwingPk: Uint8Array;
        if (recipientStr.startsWith("audpq1")) {
          const dec = decodeFullAddress(recipientStr);
          const spk = dec ? digestFromBytes(dec.spendPk) : null;
          if (!dec || !spk) throw new Error("Invalid audpq1… full PQ address.");
          recipientSpendPk = spk;
          recipientXwingPk = dec.xwingPk;
        } else if (recipientStr.startsWith("aud1")) {
          const dec = decodeCompactAddress(recipientStr);
          const spk = dec ? digestFromBytes(dec.spendPk) : null;
          if (!dec || !spk) throw new Error("Invalid aud1… compact address.");
          recipientSpendPk = spk;
          const rpc = new SolanaRpcClient(rpcUrlForCluster(cluster));
          const regPda = kemKeyRegistryPda(AUDREN.programId, dec.kemId).address;
          const regAcc = await rpc.getAccountInfo(regPda, "confirmed");
          if (!regAcc || regAcc.data.length < 1224) {
            throw new Error(`Compact address ${shortHash(recipientStr, 12, 8)} has no registered KemKeyRegistry on ${cluster}; ask for their audpq1… full address.`);
          }
          recipientXwingPk = regAcc.data.subarray(8, 8 + 1216);
        } else {
          throw new Error("Recipient must be a valid Audren address starting with audpq1… or aud1… (or leave blank for private self-split).");
        }
        const xw = xwingEncapsulate(recipientXwingPk);
        recipientChanSs = deriveChannelSs(xw.sharedSecret);
        auxKem = xw.ciphertext;
        nKem = 1;
      }

      const gw = new AudrenGatewayClient(gatewayUrlForCluster(cluster));
      const [info, quote] = await Promise.all([
        gw.info(),
        gw.quote({ operation: "transact", mint: WSOL_MINT, kemCount: nKem, nOut: 2 }),
      ]);
      const feeAmt = BigInt(quote.totalFeeAtomic);
      if (solNote.amount <= feeAmt + 200_000n) {
        throw new Error(`Note (${solNote.amount} lam) too small to cover gateway fee (${feeAmt} lam).`);
      }
      const hasFee = feeAmt > 0n;
      const netTotal = solNote.amount - feeAmt;
      const out0 = netTotal / 2n; // change to self (slot 0)
      const out1 = netTotal - out0; // payment to recipient or self (slot 1)
      setFeePreview({ kind: "transact", grossLam: solNote.amount, feeLam: feeAmt, netLam: netTotal, kemCount: nKem, quoteId: quote.quoteId });
      const wsolAsset = deriveAssetIdKb(WSOL_MINT);
      const inLeafCm = validLiveSync.gma.cmTree.get(0, BigInt(solNote.leafIdx));
      const nf0 = computeNullifierKb(wallet.view.nk, inLeafCm, solNote.leafIdx);

      const e0 = encodeTxMemo(wallet.view.selfSs, nf0, 0, wallet.view.spendPk, wsolAsset, out0);
      const e1 =
        nKem === 1
          ? encodeTxMemo(recipientChanSs, nf0, 1, recipientSpendPk, wsolAsset, out1, 0)
          : encodeTxMemo(wallet.view.selfSs, nf0, 1, wallet.view.spendPk, wsolAsset, out1);
      const memos = new Uint8Array(26);
      memos.set(e0.memo, 0);
      memos.set(e1.memo, 13);
      const ctxHash = computeTxCtxHash(2, nKem, memos, hasFee ? quote.feeAta : undefined, auxKem);

      setLiveStatus("Proving SmallWood+GKR private transfer locally in WebAssembly…");
      const { prover } = await loadVerifiedProver();
      const proved = prover.prove({
        mode: SW_MODE.SW128_DB,
        spendSk: wallet.spendSk,
        txAssetId: wsolAsset,
        cmRoot: validLiveSync.gma.cmTree.root(),
        inputs: [
          {
            eph: solNote.eph,
            amount: solNote.amount,
            blind4: solNote.blind4,
            leafIdx: solNote.leafIdx,
            merkleSiblings: validLiveSync.gma.cmTree.path(solNote.leafIdx),
            isDummy: false,
          },
          randomDummyInput(),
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
      const vaultWsol = associatedTokenAddress(vaultAuthPda(pid).address, WSOL_MINT).address;
      const txIx = createTransactIx({
        executor: info.feePayer,
        ticket: info.feePayer, // Gateway substitutes minted VerifiedTicket PDA
        ticketOwner: info.feePayer,
        ledgerSeq: validLiveSync.ledgerPageSeq,
        buffer: nKem > 0 ? info.feePayer : undefined, // Gateway substitutes leased 36 KB ProofBuffer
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
        feeAccounts: hasFee ? { vaultAta: vaultWsol, mint: WSOL_MINT, feeAta: quote.feeAta } : undefined,
        programId: pid,
      });

      setLiveStatus("Relaying chunked proof + 0x08 Verify + 0x09 Transact via Gateway…");
      const res = await gw.relayVault({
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
      const st = res.status === "confirmed" ? "confirmed" : "submitted";
      setTxReceipts((prev) => [
        {
          label:
            nKem > 0
              ? `Private Payment w/ X-Wing KEM (${(Number(out1) / 1e9).toFixed(4)} SOL)`
              : `Private Split via Gateway (${res.signatures.length} txs)`,
          sig: res.finalSignature,
          cluster,
          status: st,
        },
        ...prev,
      ]);
      if (st !== "confirmed") {
        setLiveStatus(`Submitted (${shortHash(res.finalSignature, 10, 8)}), awaiting on-chain confirmation — click Sync Live Pool shortly.`);
        return;
      }
      setLiveStatus(`Confirmed private transfer (slot ${res.slot})! Re-syncing gMA…`);
      const synced = await syncLiveCluster(cluster);
      setLiveStatus(
        synced
          ? `Private transfer confirmed in ${res.signatures.length} txs (slot ${res.slot}) — gMA verified!`
          : `Private transfer confirmed (slot ${res.slot}), but post-tx gMA refresh failed — click Sync Live Pool to retry.`,
      );
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : String(err));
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

      const dep = encodeDepositMemo(
        alice.view.selfSs,
        new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]),
        alice.view.spendPk,
        assetId,
        2_000_000_000n,
      );
      const decDep = decodeDepositMemo(
        alice.view.selfSs,
        alice.view.spendPk,
        digestToBytes(dep.commitment),
        dep.memo,
        [assetId],
        true,
      );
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
          {
            eph: decDep.eph,
            amount: decDep.amount,
            blind4: decDep.blind4,
            leafIdx: 0,
            merkleSiblings: tree.path(0),
            isDummy: false,
          },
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
    const q = cardState ? cardState.q + 1 : 0;
    const msg = buildCardPayMessage(pda, cardAta, merchantAta, 5_000_000n);
    const sig = card.keypair.sign(q, msg);
    const sigValid = verifyLmsH10(card.lmsRoot, card.lmsI, q, msg, sig);
    const tampered = buildCardPayMessage(pda, cardAta, merchantAta, 500_000_000n);
    const tamperRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q, tampered, sig);
    const replayRejected = !verifyLmsH10(card.lmsRoot, card.lmsI, q + 1, msg, sig);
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
    // Exercise the actual production out-of-order ContactChannelTable across arrival order [0, 2, 1]!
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
        // Real Mode 1 cryptographic note commitment receipt check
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
        // Populate a realistic 64-entry Depth-30 IMT so BOTH real & dummy nullifiers prove non-membership against a non-empty tree!
        const imt = new IndexedNullifierTree();
        for (let i = 0; i < 64; i++) {
          imt.insert(sha256(new Uint8Array([0x55, nonceByte, i])));
        }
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
        // Prove that spending the note immediately invalidates the Mode 3 proof against the updated IMT root!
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
          detail: "Both SOL & USDC SmallWood+GKR Mode 3 proofs passed local WASM + Depth-30 IMT verification and rejected post-spend replay.",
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
            ? "Real SmallWood+GKR WASM proof + Depth-30 IMT non-membership verified, and post-spend invalidation confirmed."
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
    try {
      const { prover } = await loadVerifiedProver();
      const w = AudrenWallet.fromSeed(parseSeedHex(seedHex));
      const mint = permAsset === "USDC" ? USDC_MINT : WSOL_MINT;
      const decimals = permAsset === "USDC" ? 1_000_000n : 1_000_000_000n;
      const minUnits = BigInt(Math.max(1, Math.round(Number(permMinInput) || 1)));
      const minAtomic = minUnits * decimals;
      // Synthetic private vault holding 1.428x the claimed minimum (split across 2 hidden notes!)
      const note0Amt = (minAtomic * 85n) / 100n;
      const note1Amt = (minAtomic * 58n) / 100n;
      const aid = deriveAssetIdKb(mint);
      const cmTree = new CommitmentTree();
      const imt = new IndexedNullifierTree();
      for (let i = 0; i < 64; i++) imt.insert(sha256(new Uint8Array([0x63, i])));

      const d0 = encodeDepositMemo(w.view.selfSs, randomBytes(8), w.view.spendPk, aid, note0Amt);
      const dec0 = decodeDepositMemo(w.view.selfSs, w.view.spendPk, digestToBytes(d0.commitment), d0.memo, [aid], true);
      const d1 = encodeDepositMemo(w.view.selfSs, randomBytes(8), w.view.spendPk, aid, note1Amt);
      const dec1 = decodeDepositMemo(w.view.selfSs, w.view.spendPk, digestToBytes(d1.commitment), d1.memo, [aid], true);
      if (!dec0 || !dec1) throw new Error("Failed to build permissioned vault notes");
      const leaf0 = Number(cmTree.appendBundle(d0.commitment, zeroDigestAt(0), zeroDigestAt(0))) * 4;
      const leaf1 = Number(cmTree.appendBundle(d1.commitment, zeroDigestAt(0), zeroDigestAt(0))) * 4;
      const s0 = { slot: 481_823_100n, cmRoot: cmTree.rootBytes().slice(), nfRoot: imt.root().slice() };
      const DAY = 86_400;
      const nowSec = Math.floor(Date.now() / 1000);
      const validFromSec = permAccess === "scheduled" ? nowSec + DAY : nowSec;
      const validUntilSec =
        permAccess === "ongoing"
          ? null
          : permAccess === "once" || permAccess === "24h"
            ? validFromSec + DAY
            : permAccess === "scheduled"
              ? validFromSec + DAY
              : validFromSec + 30 * DAY;
      const cadenceSec = permCadence === "once" ? 0 : DAY;
      const maxUses =
        permAccess === "once"
          ? 1
          : permAccess === "ongoing"
            ? null
            : permCadence === "3x_week"
              ? 3
              : permAccess === "30d"
                ? 30
                : 1;

      const controller = new WalletPermissionController();
      const verifier = new PermissionProofVerifier();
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
          outcome: `Rejected (${early.code})`,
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
        inputs: [
          { eph: dec0.eph, amount: note0Amt, blind4: dec0.blind4, leafIdx: leaf0, merkleSiblings: cmTree.path(leaf0), isDummy: false },
          { eph: dec1.eph, amount: note1Amt, blind4: dec1.blind4, leafIdx: leaf1, merkleSiblings: cmTree.path(leaf1), isDummy: false },
        ],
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
        label: `1st verification by ${grant.recipient} (${permAccess === "scheduled" ? "at scheduled window" : "within TTL"})`,
        outcome: firstUse.ok ? "Accepted ✓" : `Rejected (${firstUse.code})`,
        ok: firstUse.ok,
      });

      const challengeHex = bytesToHex(computePermissionChallenge(grant, req));
      const spentNf0 = digestToBytes(computeNullifierKb(w.view.nk, d0.commitment, leaf0));
      setPermSession({
        grantIdHex: bytesToHex(grant.grantId),
        challengeHex,
        proveMs,
        proofBytes: ans.presentation.proof.proofBytes.length,
        revoked: false,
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
      label = "Underlying funds spent (checked against updated IMT)";
      outcome = res.ok ? "Unexpectedly accepted" : "Rejected (spent in IMT) ✓";
      ok = !res.ok;
    } else if (kind === "revoke") {
      permSession.controller.revokeGrant(permSession.grantId, permSession.nowSec + 10);
      permSession.verifier.revokeGrant(permSession.grantId, permSession.nowSec + 10);
      revoked = true;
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
      label = "Next check after instant permission revocation";
      outcome = r.ok ? "Unexpectedly allowed" : `Blocked (${r.code}) ✓`;
      ok = !r.ok;
    }

    setPermSession({
      ...permSession,
      revoked,
      checks: [...permSession.checks, { label, outcome, ok }],
    });
  }

  const activeSample = HOLDINGS_SAMPLES[sampleIdx] ?? HOLDINGS_SAMPLES[0];
  const cardAllOk = Boolean(cardState && cardState.sigValid && cardState.tamperRejected && cardState.replayRejected);

  const wsolAssetHex = bytesToHex(digestToBytes(deriveAssetIdKb(WSOL_MINT)));
  const usdcAssetHex = bytesToHex(digestToBytes(deriveAssetIdKb(cluster === "mainnet-beta" ? USDC_MINT : USDC_MINT_DEVNET)));
  const shieldedSolLamports = validLiveSync
    ? validLiveSync.notes.filter((n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHex).reduce((a, n) => a + n.amount, 0n)
    : 0n;
  const shieldedUsdcMicro = validLiveSync
    ? validLiveSync.notes.filter((n) => bytesToHex(digestToBytes(n.assetId)) === usdcAssetHex).reduce((a, n) => a + n.amount, 0n)
    : 0n;
  const qualifyingSolNote = validLiveSync
    ? validLiveSync.notes.find((n) => bytesToHex(digestToBytes(n.assetId)) === wsolAssetHex && n.amount > 1_000_000n) ?? null
    : null;

  function applySeed(nextHex: string, alreadyBackedUp: boolean) {
    syncGenRef.current += 1;
    setSyncing(false);
    const isSample = nextHex.toLowerCase() === SAMPLE_SEED_HEX;
    setSeedHex(nextHex);
    setSeedBackedUp(!isSample && alreadyBackedUp);
    setLiveSync(null);
    setLiveStatus(null);
    setLiveError(null);
    setFeePreview(null);
    setProofResult(null);
    setCardState(null);
    setChannelState(null);
    setHoldingsResult(null);
    if (typeof window !== "undefined") {
      window.localStorage.setItem("audren_demo_seed_hex", nextHex);
      if (!isSample && alreadyBackedUp) window.localStorage.setItem("audren_demo_seed_backed_up", nextHex);
      else window.localStorage.removeItem("audren_demo_seed_backed_up");
    }
  }

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="demo" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Audren App &amp; Live Post-Quantum Sandbox.</h1>
              <p className={s.heroLead}>
                Connect a Solana wallet to shield, transfer, and withdraw on live{" "}
                <strong>Devnet or Mainnet</strong> using zero-indexer <code>gMA</code> sync, or test the real{" "}
                <code>audren_prover.wasm</code> (421 KB, 0 B proving key) locally in your browser.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            {/* DETERMINISTIC SEED BAR WITH BACKUP & RESTORE JOURNEY */}
            <div className={s.ledgerCell} style={{ marginBottom: 28 }}>
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 12, marginBottom: 14 }}>
                <div>
                  <span className={s.cellIndex}>Deterministic Audren Vault Seed (Backup &amp; Restore)</span>
                  <h3 style={{ margin: 0 }}>One 32-byte seed derives your Vault, Spending Cards &amp; PQ Keys</h3>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(seedHex);
                        setSeedCopied(true);
                        setTimeout(() => setSeedCopied(false), 1800);
                      } catch {
                        // ignore clipboard restriction
                      }
                    }}
                  >
                    {seedCopied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}{" "}
                    {seedCopied ? "Seed Copied" : "Copy 32-Byte Seed"}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => applySeed(bytesToHex(randomBytes(32)), false)}
                  >
                    <RefreshCw size={14} aria-hidden="true" /> New random seed
                  </button>
                </div>
              </div>
              {walletInfo ? (
                <div className={s.ledger3}>
                  <div>
                    <span className={s.heroMetaLabel}>Compact Address (aud1…)</span>
                    <code style={{ wordBreak: "break-all" }}>{shortHash(walletInfo.compactAddress, 18, 12)}</code>
                  </div>
                  <div>
                    <span className={s.heroMetaLabel}>Full PQ Address (audpq1…)</span>
                    <code style={{ wordBreak: "break-all" }}>{shortHash(walletInfo.fullAddress, 18, 12)}</code>
                  </div>
                  <div>
                    <span className={s.heroMetaLabel}>Canonical Program ID</span>
                    <code style={{ wordBreak: "break-all" }}>{shortHash(AUDREN.programId, 14, 10)}</code>
                  </div>
                </div>
              ) : null}
              <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--rule)", display: "flex", flexWrap: "wrap", gap: 16, alignItems: "center", justifyContent: "space-between" }}>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: isSampleSeed ? "not-allowed" : "pointer" }}>
                  <input
                    type="checkbox"
                    checked={!isSampleSeed && seedBackedUp}
                    disabled={isSampleSeed}
                    onChange={(e) => {
                      if (isSampleSeed) return;
                      const ok = e.target.checked;
                      setSeedBackedUp(ok);
                      if (typeof window !== "undefined") {
                        if (ok) window.localStorage.setItem("audren_demo_seed_backed_up", seedHex);
                        else window.localStorage.removeItem("audren_demo_seed_backed_up");
                      }
                    }}
                  />
                  <span>
                    {isSampleSeed
                      ? "Generating unique 32-byte recovery seed…"
                      : "I have backed up my 32-byte recovery seed (required to enable live deposits)"}
                  </span>
                </label>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  <input
                    type="password"
                    value={restoreSeedInput}
                    onChange={(e) => setRestoreSeedInput(e.target.value)}
                    placeholder="Restore 64-hex-char seed on a new device"
                    aria-label="Restore 32-byte recovery seed hex"
                    style={{
                      width: 260,
                      padding: "7px 10px",
                      border: "1px solid var(--rule)",
                      borderRadius: 4,
                      background: "var(--paper)",
                      fontFamily: "var(--font-mono)",
                      fontSize: 12,
                    }}
                  />
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => {
                      const clean = restoreSeedInput.trim().toLowerCase();
                      if (!/^[0-9a-f]{64}$/.test(clean)) {
                        setLiveError("Enter an exact 64-character hex recovery seed (32 bytes) to restore.");
                        return;
                      }
                      if (clean === SAMPLE_SEED_HEX) {
                        setLiveError("Refusing to restore the public sample seed; enter or generate a unique 32-byte seed.");
                        return;
                      }
                      setRestoreSeedInput("");
                      applySeed(clean, true);
                      setLiveStatus("Recovery seed restored! Click 'Sync Live Pool (gMA)' to recover your balance.");
                    }}
                  >
                    Restore Seed
                  </button>
                </div>
              </div>
            </div>

            {/* MODE TABS */}
            <div className={s.tabBar} role="tablist" aria-label="Audren app and sandbox modes">
              {(
                [
                  ["live", "Live Wallet (On-Chain)"],
                  ["sandbox", "PQ Proof (WASM)"],
                  ["card", "$0.001 Card Lab"],
                  ["channel", "PQ Contact Channel"],
                  ["verify", "Holdings & Permissions"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  className={`${s.tabBtn} ${mode === id ? s.tabBtnActive : ""}`}
                  onClick={() => setMode(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* TAB 0: LIVE ON-CHAIN WALLET & VAULT */}
            {mode === "live" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
                <div className={s.ledger2}>
                  <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                    <span className={s.cellIndex}>1. Cluster &amp; Wallet Connection</span>
                    <h3>Connect to live Solana {cluster === "mainnet-beta" ? "Mainnet" : "Devnet"}</h3>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12, marginBottom: 16 }}>
                      {(["mainnet-beta", "devnet"] as const).map((cl) => (
                        <button
                          key={cl}
                          type="button"
                          className={cluster === cl ? "btn-ink" : "btn-secondary"}
                          onClick={() => {
                            syncGenRef.current += 1;
                            setSyncing(false);
                            setCluster(cl);
                            setLiveSync(null);
                            setLiveError(null);
                            setLiveStatus(null);
                            setFeePreview(null);
                            setPublicSolBal(null);
                          }}
                        >
                          {cl === "devnet" ? "Solana Devnet" : "Solana Mainnet"}
                        </button>
                      ))}
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button type="button" className="btn-ink" onClick={connectInjectedWallet}>
                        <Wallet size={14} aria-hidden="true" /> Connect Phantom / Solflare
                      </button>
                      <button type="button" className="btn-secondary" onClick={createBrowserSigner}>
                        <KeyRound size={14} aria-hidden="true" /> Generate Browser Keypair
                      </button>
                      <button type="button" className="btn-secondary" onClick={() => syncLiveCluster(cluster)} disabled={syncing}>
                        <RefreshCw size={14} aria-hidden="true" /> {syncing ? "Syncing gMA…" : "Sync Live Pool (gMA)"}
                      </button>
                    </div>
                    {connectedPubkey ? (
                      <div style={{ marginTop: 14, fontSize: 13 }}>
                        <div>
                          <span className={s.compareLabel}>{walletSource}: </span>
                          <a href={solscanAccUrl(connectedPubkey, cluster)} target="_blank" rel="noreferrer">
                            <code>{shortHash(connectedPubkey, 12, 8)}</code> <ExternalLink size={11} style={{ display: "inline" }} />
                          </a>
                        </div>
                        {publicSolBal !== null ? (
                          <div style={{ marginTop: 4 }}>
                            <span className={s.compareLabel}>Public SOL balance: </span>
                            <code>{(Number(publicSolBal) / 1e9).toFixed(6)} SOL</code>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                    {liveStatus ? (
                      <p style={{ marginTop: 12, color: "var(--green)", fontSize: 13, fontWeight: 500 }}>{liveStatus}</p>
                    ) : null}
                    {liveError ? (
                      <p style={{ marginTop: 12, color: "var(--accent)", fontSize: 13 }}>{liveError}</p>
                    ) : null}
                  </article>

                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}>2. Verified On-Chain gMA State ({cluster === "mainnet-beta" ? "Mainnet" : "Devnet"})</span>
                    {validLiveSync ? (
                      <>
                        <h3 style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--green)" }}>
                          <ShieldCheck size={20} aria-hidden="true" /> Roots Verified Against Solana ({cluster === "mainnet-beta" ? "Mainnet" : "Devnet"})
                        </h3>
                        <ul className={s.compareList}>
                          <li>
                            <span className={s.compareLabel}>Shielded SOL · USDC (from seed)</span>
                            <code>
                              {(Number(shieldedSolLamports) / 1e9).toFixed(6)} SOL · {(Number(shieldedUsdcMicro) / 1e6).toFixed(2)} USDC ({validLiveSync.notes.length} notes · {validLiveSync.scannedCardNonces} cards scanned)
                            </code>
                          </li>
                          <li>
                            <span className={s.compareLabel}>Pool Bundles · Ledger / KEM Pages</span>
                            <code>
                              {validLiveSync.nextBundleIdx.toString()} bundles · L#0..{validLiveSync.ledgerPageSeq} / K#0..{validLiveSync.kemPageSeq} (complete)
                            </code>
                          </li>
                          <li>
                            <span className={s.compareLabel}>Verified Depth-31 cm_root</span>
                            <code>{shortHash(validLiveSync.cmRootHex, 14, 10)}</code>
                          </li>
                          <li>
                            <span className={s.compareLabel}>Verified Depth-30 nf_root</span>
                            <code>{shortHash(validLiveSync.nfRootHex, 14, 10)}</code>
                          </li>
                          <li>
                            <span className={s.compareLabel}>Pool #0 PDA</span>
                            <a href={solscanAccUrl(validLiveSync.poolPda, cluster)} target="_blank" rel="noreferrer">
                              <code>{shortHash(validLiveSync.poolPda, 12, 8)}</code> <ExternalLink size={11} style={{ display: "inline" }} />
                            </a>
                          </li>
                          <li>
                            <span className={s.compareLabel}>Live Audren Gateway ({gatewayUrlForCluster(cluster).replace("https://", "")})</span>
                            <code>
                              {validLiveSync.gatewayOk
                                ? `Online (${validLiveSync.gatewayRelayMode ?? "ready"}, ${validLiveSync.gatewayBuffers ?? 0} buffers)`
                                : "Offline / unreachable"}
                            </code>
                          </li>
                        </ul>
                      </>
                    ) : (
                      <>
                        <h3>Click “Sync Live Pool (gMA)”</h3>
                        <p className={s.cellLead}>
                          Reads <code>PoolState</code> for program <code>{AUDREN.programId}</code> and every
                          compact ledger page directly from Solana RPC via <code>getMultipleAccounts</code>, verifying
                          both consensus roots locally in your browser with zero indexer.
                        </p>
                      </>
                    )}
                  </article>
                </div>

                {/* LIVE ON-CHAIN ACTIONS */}
                {feePreview ? (
                  <div className={s.ledgerCell} style={{ padding: "14px 18px" }}>
                    <span className={s.cellIndex}>Live Gateway Fee Preview ({feePreview.kind === "exit" ? "0x0B Exit" : "0x09 Transact"})</span>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 18, fontSize: 13, fontFamily: "var(--font-mono)" }}>
                      <span>Gross Note: <strong>{(Number(feePreview.grossLam) / 1e9).toFixed(6)} SOL</strong></span>
                      <span>Gateway Fee ({feePreview.kemCount} KEM): <strong>{(Number(feePreview.feeLam) / 1e9).toFixed(6)} SOL</strong></span>
                      <span>Net Output: <strong>{(Number(feePreview.netLam) / 1e9).toFixed(6)} SOL</strong></span>
                      <span>Quote: <code>{feePreview.quoteId}</code></span>
                    </div>
                  </div>
                ) : null}
                <div className={s.ledger3}>
                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}>Action A · 1-TX Deposit</span>
                    <h3>Shield SOL into Vault</h3>
                    <p className={s.cellLead}>Submits a real <code>0x02 Deposit</code> transaction (250k CU) to the live pool.</p>
                    <input
                      type="text"
                      value={depositSolInput}
                      onChange={(e) => setDepositSolInput(e.target.value)}
                      aria-label="Deposit SOL amount"
                      style={{
                        width: "100%",
                        padding: "9px 11px",
                        marginBottom: 10,
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                    <button
                      type="button"
                      className="btn-ink"
                      onClick={handleLiveDepositSol}
                      disabled={txBusy || !validLiveSync || !connectedPubkey || isSampleSeed || !seedBackedUp}
                    >
                      <Play size={14} aria-hidden="true" /> Shield {depositSolInput} SOL
                    </button>
                    {!seedBackedUp ? (
                      <p style={{ marginTop: 8, fontSize: 12, color: "var(--ink-subtle)" }}>
                        Confirm seed backup above to unlock live deposits.
                      </p>
                    ) : null}
                  </article>

                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}>Action B · Private Transfer</span>
                    <h3>Send Privately via Gateway</h3>
                    <p className={s.cellLead}>
                      Proves a real <code>SmallWood+GKR</code> transfer in WASM and relays via live Gateway (zero SOL
                      required on sender!).
                    </p>
                    <input
                      type="text"
                      value={transferRecipientInput}
                      onChange={(e) => setTransferRecipientInput(e.target.value)}
                      placeholder="Optional recipient audpq1… or aud1… (blank = self-split)"
                      aria-label="Recipient Audren address"
                      style={{
                        width: "100%",
                        padding: "9px 11px",
                        marginBottom: 10,
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 12,
                      }}
                    />
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => previewGatewayFee("transact")}
                        disabled={txBusy || !qualifyingSolNote}
                      >
                        Preview Fee
                      </button>
                      <button
                        type="button"
                        className="btn-ink"
                        onClick={handleGatewayPrivateTransfer}
                        disabled={txBusy || !qualifyingSolNote}
                      >
                        <Send size={14} aria-hidden="true" /> Prove &amp; Relay
                      </button>
                    </div>
                  </article>

                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}>Action C · Sponsored Exit</span>
                    <h3>Withdraw Native SOL</h3>
                    <p className={s.cellLead}>
                      Fused <code>0x0B Exit</code> with atomic WSOL unwrap &amp; atomic Gateway fee.
                    </p>
                    <input
                      type="text"
                      value={exitDestInput}
                      onChange={(e) => setExitDestInput(e.target.value)}
                      placeholder={connectedPubkey ?? "Destination Solana pubkey"}
                      aria-label="Exit destination Solana address"
                      style={{
                        width: "100%",
                        padding: "9px 11px",
                        marginBottom: 10,
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 12,
                      }}
                    />
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => previewGatewayFee("exit")}
                        disabled={txBusy || !qualifyingSolNote}
                      >
                        Preview Fee
                      </button>
                      <button
                        type="button"
                        className="btn-ink"
                        onClick={handleGatewaySponsoredExit}
                        disabled={txBusy || !qualifyingSolNote}
                      >
                        <ArrowUpRight size={14} aria-hidden="true" /> Sponsored Exit
                      </button>
                    </div>
                  </article>
                </div>

                {txReceipts.length > 0 ? (
                  <div className={s.ledgerCell}>
                    <span className={s.cellIndex}>On-Chain Transaction Receipts</span>
                    <ul className={s.compareList}>
                      {txReceipts.map((r) => (
                        <li key={r.sig}>
                          <span className={s.compareLabel}>
                            {r.label} · <strong>{r.status === "confirmed" ? "Confirmed" : "Submitted"}</strong>
                          </span>
                          <a href={solscanTxUrl(r.sig, r.cluster)} target="_blank" rel="noreferrer">
                            <code>{shortHash(r.sig, 14, 10)}</code> <ExternalLink size={12} style={{ display: "inline" }} />
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
            ) : null}

            {/* TAB 1: LIVE WASM PROVER */}
            {mode === "sandbox" ? (
              <div className={s.ledger2}>
                <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                  <span className={s.cellIndex}>Zero-Setup WebAssembly Prover</span>
                  <h3>Generate a real post-quantum JoinSplit proof</h3>
                  <p className={s.cellLead}>
                    Click below to fetch <code>/wasm/audren_prover.wasm</code> (420,792 B), verify its SHA-256 hash
                    locally, build a real Depth-31 note commitment tree, generate a <code>SmallWood+GKR</code> spend
                    proof (2 SOL → 1.25 SOL to Bob + 0.75 SOL change), and verify it right here in your browser.
                  </p>
                  <div style={{ marginTop: 12 }}>
                    <button type="button" className="btn-ink" onClick={runLiveWasmProof} disabled={proving}>
                      <Play size={14} aria-hidden="true" />{" "}
                      {proving ? "Proving in WebAssembly…" : "Generate & Verify Live PQ Proof"}
                    </button>
                  </div>
                  {proofError ? (
                    <p style={{ color: "var(--accent)", marginTop: 14, fontSize: 14 }}>Error: {proofError}</p>
                  ) : null}
                </article>

                <article className={s.ledgerCell}>
                  <span className={s.cellIndex}>Observed Browser Output</span>
                  {proofResult ? (
                    <>
                      <h3
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          color: proofResult.verified ? "var(--green)" : "var(--accent)",
                        }}
                      >
                        {proofResult.verified ? (
                          <ShieldCheck size={20} aria-hidden="true" />
                        ) : (
                          <X size={20} aria-hidden="true" />
                        )}
                        {proofResult.verified ? "Verified locally in WebAssembly" : "Verification failed"}
                      </h3>
                      <ul className={s.compareList}>
                        <li>
                          <span className={s.compareLabel}>Proving time (real browser WASM)</span>
                          <code>{proofResult.proveMs.toFixed(1)} ms</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Proof size · Setup key download</span>
                          <code>{proofResult.proofBytesLen.toLocaleString()} bytes · 0 B proving key</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Verified WASM SHA-256 ({proofResult.wasmBytes.toLocaleString()} B)</span>
                          <code>{shortHash(proofResult.wasmSha, 16, 12)}</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Depth-31 Commitment Root</span>
                          <code>{shortHash(proofResult.cmRootHex, 16, 12)}</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Nullifier (spent mark)</span>
                          <code>{shortHash(proofResult.nf0Hex, 16, 12)}</code>
                        </li>
                      </ul>
                    </>
                  ) : (
                    <>
                      <h3>Waiting for a live run</h3>
                      <p className={s.cellLead}>
                        No pre-baked proof strings—clicking the button runs the real compiled Rust prover in your
                        browser’s WebAssembly engine with zero elliptic curves and zero ceremony files.
                      </p>
                    </>
                  )}
                </article>
              </div>
            ) : null}

            {/* TAB 2: $0.001 SPENDING CARD LAB */}
            {mode === "card" ? (
              <div className={s.ledger2}>
                <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                  <span className={s.cellIndex}>1-TX Everyday Spending Card (Local Signing Lab)</span>
                  <h3>Sign &amp; verify a $5.00 coffee tap (RFC 8554 LMS_H10)</h3>
                  <p className={s.cellLead}>
                    Derive Everyday Spending Card #0 deterministically from your seed, generate a real 2,496-byte
                    post-quantum one-time hash signature locally, verify it, and test both amount tampering ($5 → $500)
                    and counter replay rejection.
                  </p>
                  <div style={{ marginTop: 12 }}>
                    <button type="button" className="btn-ink" onClick={runSpendingCardTap}>
                      <Wallet size={14} aria-hidden="true" />{" "}
                      {cardState ? `Sign Next Coffee Tap (q = ${cardState.q + 1})` : "Sign $5.00 Coffee Tap (q = 0)"}
                    </button>
                  </div>
                </article>

                <article className={s.ledgerCell}>
                  <span className={s.cellIndex}>Live LMS Verification Result</span>
                  {cardState ? (
                    <>
                      <h3 style={{ color: cardAllOk ? "var(--green)" : "var(--accent)" }}>
                        {cardAllOk
                          ? `Card tap q = ${cardState.q} verified (${cardState.coffeeUsdc})`
                          : `Card tap q = ${cardState.q} failed verification`}
                      </h3>
                      <ul className={s.compareList}>
                        <li>
                          <span className={s.compareLabel}>Card PDA (derived deterministically)</span>
                          <code>{shortHash(cardState.cardPda, 14, 10)}</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Hash-based signature size</span>
                          <code>{cardState.sigLen.toLocaleString()} bytes · 1 Solana TX (~$0.001)</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Honest $5.00 tap verified</span>
                          <span className={cardState.sigValid ? s.visHidden : s.visPublic}>
                            {cardState.sigValid ? <Check size={12} /> : <X size={12} />} {cardState.sigValid ? "Valid" : "Invalid"}
                          </span>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Amount tampered ($5 → $500)</span>
                          <span className={s.visPublic}>
                            <X size={12} /> {cardState.tamperRejected ? "Rejected" : "Unexpected"}
                          </span>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Replayed at next counter (q + 1)</span>
                          <span className={s.visPublic}>
                            <X size={12} /> {cardState.replayRejected ? "Rejected (LmsIndexReplayed)" : "Unexpected"}
                          </span>
                        </li>
                      </ul>
                    </>
                  ) : (
                    <>
                      <h3>Ready to sign</h3>
                      <p className={s.cellLead}>
                        Each card holds up to 1,024 one-time hash signatures and settles in ~95k CU—with zero pool page
                        rent and lost-phone emergency recovery back to your Vault.
                      </p>
                    </>
                  )}
                </article>
              </div>
            ) : null}

            {/* TAB 3: PQ CONTACT CHANNEL */}
            {mode === "channel" ? (
              <div className={s.ledger2}>
                <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                  <span className={s.cellIndex}>Hybrid PQ Handshake + 24-Bit View Tag</span>
                  <h3>Establish a private repeat-contact channel</h3>
                  <p className={s.cellLead}>
                    Run a live IETF X-Wing (ML-KEM-768 + X25519) key encapsulation in your browser, derive a shared
                    post-quantum contact channel, encrypt a 21 B deposit memo and a 13 B repeat-contact memo, and
                    verify the receiver recovers the exact amount and commitment.
                  </p>
                  <div style={{ marginTop: 12 }}>
                    <button type="button" className="btn-ink" onClick={runContactChannelDemo}>
                      <KeyRound size={14} aria-hidden="true" /> Run Live X-Wing + 13 B Memo Roundtrip
                    </button>
                  </div>
                </article>

                <article className={s.ledgerCell}>
                  <span className={s.cellIndex}>Live Channel Output</span>
                  {channelState ? (
                    <>
                      <h3 style={{ color: channelState.sharedMatch ? "var(--green)" : "var(--accent)" }}>
                        {channelState.sharedMatch
                          ? "Channel established & commitment verified"
                          : "Channel verification failed"}
                      </h3>
                      <ul className={s.compareList}>
                        <li>
                          <span className={s.compareLabel}>First-contact X-Wing ciphertext</span>
                          <code>{channelState.xwingCtBytes.toLocaleString()} bytes (paid once per contact)</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Repeat-contact encrypted memo</span>
                          <code>{channelState.repeatMemoBytes} bytes (24-bit view tag 0x{channelState.viewTagHex})</code>
                        </li>
                        <li>
                          <span className={s.compareLabel}>Receiver decrypted amount &amp; matched commitment</span>
                          <span className={channelState.sharedMatch ? s.visHidden : s.visPublic}>
                            {channelState.sharedMatch ? <Check size={12} /> : <X size={12} />} +{channelState.recoveredAmountSol} SOL ·{" "}
                            {channelState.sharedMatch ? "Verified" : "Mismatch"}
                          </span>
                        </li>
                      </ul>
                    </>
                  ) : (
                    <>
                      <h3>Ready to run handshake</h3>
                      <p className={s.cellLead}>
                        Once two wallets exchange one X-Wing capsule, every future transfer between them costs ~$0.08
                        with 0 B of extra KEM data on Solana.
                      </p>
                    </>
                  )}
                </article>
              </div>
            ) : null}

            {/* TAB 4: REAL CRYPTOGRAPHIC MODE 3 / MODE 1 PROOF OF HOLDINGS */}
            {mode === "verify" ? (
              <div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginBottom: 20 }}>
                  {HOLDINGS_SAMPLES.map((item, idx) => (
                    <button
                      key={item.id}
                      type="button"
                      className={idx === sampleIdx ? "btn-ink" : "btn-secondary"}
                      onClick={() => {
                        setSampleIdx(idx);
                        setHoldingsResult(null);
                      }}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
                <div className={s.ledger2}>
                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}><Lock size={12} /> Hidden Vault State</span>
                    <h3>{activeSample.vaultBalance}</h3>
                    <p className={s.cellLead}>{activeSample.summary}</p>
                    <ul className={s.dashList}>
                      <li>Exact balance, wallet address, and other notes never leave your device.</li>
                      <li>Bound to verifier challenge <code>{activeSample.challenge}</code> to prevent replay.</li>
                    </ul>
                  </article>
                  <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                    <span className={s.cellIndex}>
                      <ShieldCheck size={12} />{" "}
                      {activeSample.kind === "receipt" ? "Mode 1 Payment Receipt Verifier" : "Mode 3 Cryptographic Holdings Verifier"}
                    </span>
                    <h3>Claim: {activeSample.claimedMin}</h3>
                    <p className={s.cellLead}>
                      {activeSample.kind === "receipt"
                        ? "Recomputes the exact Poseidon2-KB note commitment for one disclosed payment and verifies tampered amounts are rejected."
                        : "Generates and cryptographically verifies a real SmallWood+GKR Mode 3 threshold proof against a populated 64-entry Depth-30 IMT (plus post-spend invalidation) right inside WebAssembly."}
                    </p>
                    <div style={{ marginTop: 12 }}>
                      <button
                        type="button"
                        className="btn-ink"
                        disabled={verifyingHoldings}
                        onClick={() => runRealHoldingsVerification(activeSample)}
                      >
                        <Play size={14} aria-hidden="true" />{" "}
                        {verifyingHoldings ? "Proving & Verifying in WASM…" : "Prove & Cryptographically Verify"}
                      </button>
                    </div>
                    {holdingsResult && holdingsResult.sampleId === activeSample.id ? (
                      <div style={{ marginTop: 16 }}>
                        <p
                          style={{
                            color: holdingsResult.ok ? "var(--green)" : "var(--accent)",
                            fontWeight: 600,
                            marginBottom: 8,
                          }}
                        >
                          {holdingsResult.ok ? (
                            <Check size={14} style={{ display: "inline", verticalAlign: "middle" }} />
                          ) : (
                            <X size={14} style={{ display: "inline", verticalAlign: "middle" }} />
                          )}{" "}
                          {holdingsResult.ok ? "Cryptographically Verified" : "Verification Failed"} (
                          {holdingsResult.proveMs.toFixed(1)} ms · {holdingsResult.proofBytes.toLocaleString()} B)
                        </p>
                        <p style={{ fontSize: 13, color: "var(--ink-subtle)", marginBottom: 6 }}>
                          {holdingsResult.detail}
                        </p>
                        <p style={{ fontSize: 12, fontFamily: "var(--font-mono)" }}>
                          Post-spend/tamper check: {holdingsResult.spentRejected ? "Rejected cleanly ✓" : "Unexpected"}
                        </p>
                      </div>
                    ) : null}
                  </article>
                </div>

                {/* FIRST-CLASS PROOF PERMISSIONS BUILDER */}
                <div className={s.ledger2} style={{ marginTop: 24 }}>
                  <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                    <span className={s.cellIndex}>Share Proof of Funds · First-Class Proof Permissions</span>
                    <h3>Control who can verify, how often, and for how long</h3>
                    <p className={s.cellLead}>
                      Separates <strong>snapshot time</strong>, <strong>proof expiration</strong>, and{" "}
                      <strong>permission duration</strong>—without ever sharing your spending key or permanent viewing
                      key, and with zero Solana transactions per check.
                    </p>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 12 }}>
                      <label style={{ fontSize: 12 }}>
                        <span className={s.compareLabel}>Recipient</span>
                        <input
                          type="text"
                          value={permRecipient}
                          onChange={(e) => setPermRecipient(e.target.value)}
                          style={{ width: "100%", padding: "8px 10px", marginTop: 4, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", fontSize: 13 }}
                        />
                      </label>
                      <label style={{ fontSize: 12 }}>
                        <span className={s.compareLabel}>Purpose</span>
                        <input
                          type="text"
                          value={permPurpose}
                          onChange={(e) => setPermPurpose(e.target.value)}
                          style={{ width: "100%", padding: "8px 10px", marginTop: 4, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", fontSize: 13 }}
                        />
                      </label>
                      <label style={{ fontSize: 12 }}>
                        <span className={s.compareLabel}>Asset &amp; Minimum (Exact balance stays hidden)</span>
                        <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                          {(["USDC", "SOL"] as const).map((a) => (
                            <button
                              key={a}
                              type="button"
                              className={permAsset === a ? "btn-ink" : "btn-secondary"}
                              onClick={() => {
                                setPermAsset(a);
                                setPermMinInput(a === "USDC" ? "100000" : "20");
                              }}
                            >
                              {a}
                            </button>
                          ))}
                          <input
                            type="text"
                            value={permMinInput}
                            onChange={(e) => setPermMinInput(e.target.value)}
                            aria-label="Minimum balance threshold"
                            style={{ flex: 1, minWidth: 80, padding: "8px 10px", border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", fontFamily: "var(--font-mono)", fontSize: 13 }}
                          />
                        </div>
                      </label>
                      <label style={{ fontSize: 12 }}>
                        <span className={s.compareLabel}>Snapshot State</span>
                        <div style={{ display: "flex", gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                          {(
                            [
                              ["live", "Live"],
                              ["historical", "Historical"],
                            ] as const
                          ).map(([k, lbl]) => (
                            <button
                              key={k}
                              type="button"
                              className={permSnapKind === k ? "btn-ink" : "btn-secondary"}
                              style={{ whiteSpace: "nowrap" }}
                              onClick={() => setPermSnapKind(k)}
                            >
                              {lbl}
                            </button>
                          ))}
                        </div>
                      </label>
                    </div>
                    <div style={{ marginTop: 12 }}>
                      <span className={s.compareLabel} style={{ fontSize: 12 }}>Permission Duration</span>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                        {(
                          [
                            ["once", "Once"],
                            ["24h", "24 hours"],
                            ["30d", "30 days"],
                            ["scheduled", "Scheduled tomorrow"],
                            ["ongoing", "Until revoked"],
                          ] as const
                        ).map(([k, lbl]) => (
                          <button key={k} type="button" className={permAccess === k ? "btn-ink" : "btn-secondary"} onClick={() => setPermAccess(k)}>
                            {lbl}
                          </button>
                        ))}
                      </div>
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 16, marginTop: 12 }}>
                      <div>
                        <span className={s.compareLabel} style={{ fontSize: 12 }}>Verification Cadence</span>
                        <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
                          {(
                            [
                              ["once", "Once"],
                              ["daily", "Once daily"],
                              ["3x_week", "3× / week"],
                            ] as const
                          ).map(([k, lbl]) => (
                            <button key={k} type="button" className={permCadence === k ? "btn-ink" : "btn-secondary"} onClick={() => setPermCadence(k)}>
                              {lbl}
                            </button>
                          ))}
                        </div>
                      </div>
                      <div>
                        <span className={s.compareLabel} style={{ fontSize: 12 }}>Proof Validity</span>
                        <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
                          {([60, 300, 3600] as const).map((sec) => (
                            <button key={sec} type="button" className={permTtlSec === sec ? "btn-ink" : "btn-secondary"} onClick={() => setPermTtlSec(sec)}>
                              {sec === 60 ? "60 sec" : sec === 300 ? "5 min" : "1 hour"}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                    <div style={{ marginTop: 16 }}>
                      <button type="button" className="btn-ink" disabled={permBusy} onClick={runApprovePermissionAndProve}>
                        <ShieldCheck size={14} aria-hidden="true" />{" "}
                        {permBusy ? "Approving & Proving in WASM…" : "Approve Permission & Issue Proof"}
                      </button>
                    </div>
                  </article>

                  <article className={s.ledgerCell}>
                    <span className={s.cellIndex}>Live Permission Enforcement &amp; Adversarial Checks</span>
                    {permSession ? (
                      <>
                        <h3 style={{ color: permSession.revoked ? "var(--accent)" : "var(--green)" }}>
                          {permSession.revoked ? "Permission Revoked" : "Permission Active & Proof Verified"}
                        </h3>
                        <p style={{ fontSize: 12, fontFamily: "var(--font-mono)", color: "var(--ink-subtle)", marginBottom: 10 }}>
                          WASM {permSession.proveMs.toFixed(1)} ms · {permSession.proofBytes.toLocaleString()} B · challenge{" "}
                          {shortHash(permSession.challengeHex, 12, 8)}
                        </p>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 14 }}>
                          <button type="button" className="btn-secondary" onClick={() => runPermAdversarialCheck("replay")}>
                            Test Replay
                          </button>
                          <button type="button" className="btn-secondary" onClick={() => runPermAdversarialCheck("expiry")}>
                            Test Expiry
                          </button>
                          <button type="button" className="btn-secondary" onClick={() => runPermAdversarialCheck("recipient")}>
                            Wrong Recipient
                          </button>
                          <button type="button" className="btn-secondary" onClick={() => runPermAdversarialCheck("spend")}>
                            Post-Spend Check
                          </button>
                          <button type="button" className="btn-secondary" disabled={permSession.revoked} onClick={() => runPermAdversarialCheck("revoke")}>
                            Revoke Permission
                          </button>
                        </div>
                        <ul className={s.compareList}>
                          {permSession.checks.map((c, idx) => (
                            <li key={idx}>
                              <span className={s.compareLabel}>{c.label}</span>
                              <code style={{ color: c.ok ? "var(--green)" : "var(--accent)" }}>{c.outcome}</code>
                            </li>
                          ))}
                        </ul>
                        <p style={{ fontSize: 12, color: "var(--ink-subtle)", marginTop: 12 }}>
                          Boundary: Expiration and single-use are enforced by cooperating verifiers; revocation stops all
                          future proofs immediately. Already-copied proofs remain checkable against their original
                          historical snapshot—which is why Audren never shares your permanent viewing key for temporary checks.
                        </p>
                      </>
                    ) : (
                      <>
                        <h3>Approve a permission to test live</h3>
                        <p className={s.cellLead}>
                          Click <strong>Approve Permission &amp; Issue Proof</strong> to bind your recipient, purpose,
                          validity window, and snapshot roots into a real post-quantum <code>SmallWood+GKR</code> proof,
                          then test replay, expiration, wrong recipient, post-spend invalidation, and instant revocation.
                        </p>
                      </>
                    )}
                  </article>
                </div>
              </div>
            ) : null}
          </div>
        </section>
      </main>
      <SiteFooter current="demo" />
    </div>
  );
}
