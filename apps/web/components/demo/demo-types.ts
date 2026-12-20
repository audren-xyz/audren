"use client";

import {
  AudrenWasmProver,
  AudrenWorkerProverClient,
  TOKEN_2022_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SolanaRpcClient,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  deriveAssetId,
  deriveMetaplexMetadataPda,
  formatTokenAmount,
  getWellKnownTokens,
  hexToBytes,
  lookupWellKnownToken,
  parseAssetVault,
  parseMetaplexMetadataAccount,
  parseMintAccountData,
  shortMintLabel,
  type AssetIdKb,
  type PaymentReceiptEnvelope,
  type TokenDescriptor,
  type WasmSpendRequest,
  type WasmSpendResult,
} from "@audren-xyz/sdk";
import { AUDREN } from "@/lib/protocol";

export type AppMode = "wallet" | "permissions" | "sandbox";
export type WalletTab = "deposit" | "send" | "links" | "card" | "defi" | "exit";
export type ClusterId = "mainnet-beta" | "devnet";
export type SubmissionMode = "gateway" | "custom" | "direct";

export interface BrowserWalletProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58(): string; toBytes?(): Uint8Array };
  connect(opts?: { onlyIfTrusted?: boolean }): Promise<{ publicKey: { toBase58(): string } }>;
  signTransaction?(tx: unknown): Promise<{ serialize(): Uint8Array }>;
  signAndSendTransaction?(tx: unknown, opts?: unknown): Promise<{ signature: string }>;
  on?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
  off?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
  removeListener?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
}

export const NATIVE_SOL_ASSET_KEY = "native:SOL";

export interface DiscoveredAsset extends TokenDescriptor {
  /** Distinct UI key: `"native:SOL"` for Native SOL, or Base58 mint pubkey for SPL/Token-2022 (incl. SPL WSOL). */
  assetKey: string;
  publicBalance: bigint;
  /** Balance held specifically in the wallet's canonical Associated Token Account (used by Shield Max). */
  canonicalPublicBalance: bigint;
  /** True when the RPC read for this asset's public balance failed (distinguishes RPC failure from genuine 0). */
  balanceUnavailable?: boolean;
  isNativeSol?: boolean;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  transferFeeEpochUnknown?: boolean;
  unsupportedReason?: string;
}

export function getSafeLocalStorage(): Storage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function getInjectedWallet(): { name: string; provider: BrowserWalletProvider } | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as {
    phantom?: { solana?: BrowserWalletProvider };
    solflare?: BrowserWalletProvider;
    solana?: BrowserWalletProvider;
  };
  if (w.phantom?.solana?.isPhantom) return { name: "Phantom", provider: w.phantom.solana };
  if (w.solflare?.isSolflare) return { name: "Solflare", provider: w.solflare };
  if (w.solana) return { name: w.solana.isPhantom ? "Phantom" : "Solana Wallet", provider: w.solana };
  return null;
}

export function randomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return b;
}

export function solscanTxUrl(sig: string, cluster: ClusterId): string {
  return cluster === "devnet"
    ? `https://solscan.io/tx/${sig}?cluster=devnet`
    : `https://solscan.io/tx/${sig}`;
}

export function solscanAccountUrl(addr: string, cluster: ClusterId): string {
  return cluster === "devnet"
    ? `https://solscan.io/account/${addr}?cluster=devnet`
    : `https://solscan.io/account/${addr}`;
}

/** Build a zero-server-leak shareable auditor URL (`#verify=audtx1…` stays strictly in browser fragment). */
export function buildAuditorVerifyUrl(txViewKey: string, cluster: ClusterId): string {
  const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
  const clusterParam = cluster === "devnet" ? "&cluster=devnet" : "";
  return `${origin}/demo/?mode=permissions&view=verify${clusterParam}#verify=${txViewKey}`;
}

export interface SavedOutgoingReceiptRecord {
  id: string;
  walletOwnerPkHex: string;
  cluster: ClusterId;
  receipt: PaymentReceiptEnvelope;
  symbol: string;
  decimals: number;
  recipientLabel?: string;
  direction: "sent" | "deposit";
  createdAtMs: number;
}

const OUTGOING_RECEIPTS_KEY_PREFIX = "audren_outgoing_receipts_v1_";

export function loadOutgoingReceipts(storage: Storage | null, cluster: ClusterId, walletOwnerPkHex?: string): SavedOutgoingReceiptRecord[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(`${OUTGOING_RECEIPTS_KEY_PREFIX}${cluster}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (r: unknown): r is SavedOutgoingReceiptRecord =>
        Boolean(
          r &&
            typeof r === "object" &&
            typeof (r as SavedOutgoingReceiptRecord).id === "string" &&
            typeof (r as SavedOutgoingReceiptRecord).walletOwnerPkHex === "string" &&
            (r as SavedOutgoingReceiptRecord).receipt &&
            typeof (r as SavedOutgoingReceiptRecord).receipt.commitmentHex === "string" &&
            (!walletOwnerPkHex || (r as SavedOutgoingReceiptRecord).walletOwnerPkHex === walletOwnerPkHex),
        ),
    );
  } catch {
    return [];
  }
}

export function saveOutgoingReceipts(
  storage: Storage | null,
  cluster: ClusterId,
  records: SavedOutgoingReceiptRecord[],
): { persisted: boolean; saved: SavedOutgoingReceiptRecord[]; error?: string } {
  const dedup = new Map<string, SavedOutgoingReceiptRecord>();
  for (const r of records) {
    const k = `${r.walletOwnerPkHex}:${r.receipt.epoch}:${r.receipt.globalPos}:${r.receipt.commitmentHex}`;
    const prev = dedup.get(k);
    if (!prev) {
      dedup.set(k, r);
    } else {
      // Merge cleanly so rescanning from seed NEVER overwrites an existing txSignature, recipientLabel, or original createdAtMs!
      dedup.set(k, {
        ...prev,
        ...r,
        recipientLabel: prev.recipientLabel ?? r.recipientLabel,
        createdAtMs: Math.min(prev.createdAtMs || r.createdAtMs, r.createdAtMs || prev.createdAtMs),
        receipt: {
          ...prev.receipt,
          ...r.receipt,
          txSignature: prev.receipt.txSignature ?? r.receipt.txSignature,
          invRefHex: prev.receipt.invRefHex ?? r.receipt.invRefHex,
        },
      });
    }
  }
  const merged = Array.from(dedup.values())
    .sort((a, b) => b.createdAtMs - a.createdAtMs)
    .slice(0, 200);
  if (!storage) {
    return { persisted: false, saved: merged, error: "Browser storage is unavailable." };
  }
  try {
    storage.setItem(`${OUTGOING_RECEIPTS_KEY_PREFIX}${cluster}`, JSON.stringify(merged));
    return { persisted: true, saved: merged };
  } catch (err) {
    return {
      persisted: false,
      saved: merged,
      error: err instanceof Error ? err.message : "Browser storage quota exceeded.",
    };
  }
}

export function parseSeedHex(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-f]{64}$/i.test(clean)) {
    throw new Error("Recovery seed must be exactly 64 hex characters (32 bytes).");
  }
  return hexToBytes(clean);
}

export function formatCompactBalance(atomic: bigint, decimals: number, maxFrac = 4): string {
  const formatted = formatTokenAmount(atomic, decimals, maxFrac);
  if (atomic > 0n && formatted === "0") {
    return maxFrac > 1 ? `<0.${"0".repeat(maxFrac - 1)}1` : "<1";
  }
  const [intPart, fracPart] = formatted.split(".");
  const groupedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return fracPart !== undefined ? `${groupedInt}.${fracPart}` : groupedInt;
}

/** True when `atomic` renders as a visible non-zero balance at 6-decimal display precision (preserves small 8-decimal holdings). */
export function isDisplayableBalance(atomic: bigint, decimals: number): boolean {
  return atomic > 0n && formatTokenAmount(atomic, decimals, 6) !== "0";
}

/** True when `atomic` renders as a non-dust balance at 4-decimal compact display precision (>= 0.0001). */
export function isCompactDisplayableBalance(atomic: bigint, decimals: number): boolean {
  return atomic > 0n && formatTokenAmount(atomic, decimals, 4) !== "0";
}

/**
 * Shared dynamic asset ordering for Wallet, Card/Swap dropdowns, and Proof Permissions:
 * 1) Shielded Vault holdings first
 * 2) Native SOL right at the top of its balance tier
 * 3) Real usable public balances (>= 0.0001) before sub-0.0001 micro-dust
 * 4) Verified well-known tokens ahead of unverified/unrecognized tokens
 * 5) Named symbols before truncated mint labels, then alphabetical
 */
export function sortAssetsForDisplay<T extends DiscoveredAsset & { shieldedBalance: bigint }>(assets: readonly T[]): T[] {
  const symbolRank = (a: T) => {
    if (a.isNativeSol) return 0;
    if (a.symbol.includes("…")) return 3;
    if (!/^[A-Za-z]/.test(a.symbol)) return 2;
    return 1;
  };
  return assets.slice().sort((a, b) => {
    const aSh = a.shieldedBalance > 0n ? 1 : 0;
    const bSh = b.shieldedBalance > 0n ? 1 : 0;
    if (aSh !== bSh) return bSh - aSh;
    if (a.isNativeSol !== b.isNativeSol) return a.isNativeSol ? -1 : 1;
    const aCompact = isCompactDisplayableBalance(a.publicBalance, a.decimals) ? 1 : 0;
    const bCompact = isCompactDisplayableBalance(b.publicBalance, b.decimals) ? 1 : 0;
    if (aCompact !== bCompact) return bCompact - aCompact;
    const aVis = isDisplayableBalance(a.publicBalance, a.decimals) ? 1 : 0;
    const bVis = isDisplayableBalance(b.publicBalance, b.decimals) ? 1 : 0;
    if (aVis !== bVis) return bVis - aVis;
    const aPub = a.publicBalance > 0n ? 1 : 0;
    const bPub = b.publicBalance > 0n ? 1 : 0;
    if (aPub !== bPub) return bPub - aPub;
    const aVer = a.verified ? 1 : 0;
    const bVer = b.verified ? 1 : 0;
    if (aVer !== bVer) return bVer - aVer;
    const rDiff = symbolRank(a) - symbolRank(b);
    if (rDiff !== 0) return rDiff;
    return a.symbol.localeCompare(b.symbol);
  });
}

export function yieldToPaint(): Promise<void> {
  return new Promise((resolve) => {
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => setTimeout(resolve, 0));
    } else {
      setTimeout(resolve, 0);
    }
  });
}

export function isValidSolanaPubkey(value: string): boolean {
  try {
    return base58Decode(value.trim()).length === 32;
  } catch {
    return false;
  }
}

/**
 * Matches on-chain `AssetIdKb`: Native SOL (`isNativeSol` or System Program placeholder) derives from `[0; 32]`,
 * while SPL & Token-2022 mints (including SPL WSOL) derive from the 32-byte mint pubkey.
 */
export function assetIdForToken(mint: string, isNativeSol = false): AssetIdKb {
  if (isNativeSol || mint === "11111111111111111111111111111111") {
    return deriveAssetId(new Uint8Array(32));
  }
  return deriveAssetId(mint);
}

export function assetIdKey(aid: AssetIdKb): string {
  return `${aid[0]}:${aid[1]}`;
}

// =============================================================================
// Cached Verified WASM Prover & Non-Blocking Worker Prover
// =============================================================================

let cachedProverPromise: Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> | null = null;
let cachedWorkerClient: AudrenWorkerProverClient | null = null;

export function loadVerifiedProver(): Promise<{ prover: AudrenWasmProver; wasmSha: string; wasmBytes: number }> {
  if (!cachedProverPromise) {
    const wasmUrl = `/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}`;
    cachedProverPromise = AudrenWasmProver.fromUrl(wasmUrl, true)
      .then((prover) => ({
        prover,
        wasmSha: AUDREN.wasmSha256,
        wasmBytes: AUDREN.wasmBytes,
      }))
      .catch((err) => {
        cachedProverPromise = null;
        throw err;
      });
  }
  return cachedProverPromise;
}

function getWorkerClient(): AudrenWorkerProverClient | null {
  if (typeof window === "undefined" || typeof Worker === "undefined") return null;
  if (!cachedWorkerClient) {
    const ver = AUDREN.wasmSha256.slice(0, 8);
    cachedWorkerClient = new AudrenWorkerProverClient(
      `/wasm/prover-worker.js?v=${ver}`,
      `/wasm/audren_prover.wasm?v=${ver}`,
    );
  }
  return cachedWorkerClient;
}

export async function proveSpendInWorkerOrMain(req: WasmSpendRequest): Promise<WasmSpendResult> {
  const client = getWorkerClient();
  if (client) {
    try {
      return await client.proveSpend(req);
    } catch {
      // Fallback to verified main-thread WASM prover
    }
  }
  await yieldToPaint();
  const { prover } = await loadVerifiedProver();
  return prover.proveSpend(req);
}

// =============================================================================
// Dynamic Connected-Wallet Asset Discovery (Zero Hardcoded SOL/USDC Lists!)
// =============================================================================

export async function discoverDynamicAssets(params: {
  rpc: SolanaRpcClient;
  cluster: ClusterId;
  walletAddress: string | null;
  extraMints?: readonly string[];
  recoveredAssetIds?: readonly AssetIdKb[];
  programId?: string;
  epoch?: number;
}): Promise<DiscoveredAsset[]> {
  const {
    rpc,
    cluster,
    walletAddress,
    extraMints = [],
    recoveredAssetIds = [],
    programId = AUDREN.programId,
    epoch = 0,
  } = params;
  const byKey = new Map<string, DiscoveredAsset>();

  // 1. Native SOL entry (distinguishes RPC failure from genuine 0 SOL!) — keyed separately from SPL WSOL!
  let solBalance = 0n;
  let solUnavailable = false;
  if (walletAddress) {
    try {
      solBalance = await rpc.getBalance(walletAddress, "confirmed");
    } catch {
      solBalance = 0n;
      solUnavailable = true;
    }
  }
  byKey.set(NATIVE_SOL_ASSET_KEY, {
    assetKey: NATIVE_SOL_ASSET_KEY,
    mint: WSOL_MINT,
    symbol: "SOL",
    name: "Native Solana",
    decimals: 9,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isToken2022: false,
    isNativeSol: true,
    verified: true,
    shortMint: shortMintLabel(WSOL_MINT),
    isCardSupported: true,
    publicBalance: solBalance,
    canonicalPublicBalance: solBalance,
    balanceUnavailable: solUnavailable,
  });

  // 2. Discover EVERY Classic SPL and Token-2022 account held by the connected wallet (tracking canonical ATA vs auxiliary!)
  const discoveredMintBalances = new Map<string, { balance: bigint; canonicalBalance: bigint; tokenProgram: string }>();
  const failedTokenPrograms = new Set<string>();
  if (walletAddress) {
    const fetchProgramTokens = async (tokenProgram: string) => {
      try {
        const res = (await rpc.call("getTokenAccountsByOwner", [
          walletAddress,
          { programId: tokenProgram },
          { encoding: "base64", commitment: "confirmed" },
        ])) as { value?: Array<{ pubkey?: string; account?: { data?: [string, string] } }> };
        for (const item of res?.value ?? []) {
          const b64 = item?.account?.data?.[0];
          if (!b64) continue;
          const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          if (raw.length < 72) continue;
          const mint = base58Encode(raw.slice(0, 32));
          const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
          const amt = dv.getBigUint64(64, true);
          const canonicalAta = associatedTokenAddress(walletAddress, mint, tokenProgram).address;
          const isCanonical = !item.pubkey || item.pubkey === canonicalAta;
          const prev = discoveredMintBalances.get(mint);
          discoveredMintBalances.set(mint, {
            balance: (prev?.balance ?? 0n) + amt,
            canonicalBalance: (prev?.canonicalBalance ?? 0n) + (isCanonical ? amt : 0n),
            tokenProgram,
          });
        }
      } catch {
        failedTokenPrograms.add(tokenProgram);
      }
    };
    await Promise.all([
      fetchProgramTokens(SPL_TOKEN_PROGRAM_ID),
      fetchProgramTokens(TOKEN_2022_PROGRAM_ID),
    ]);
  }

  // 3. Collect all mints to resolve metadata for: wallet-held mints (incl. WSOL SPL!) + custom extra mints + cluster catalog
  const wellKnown = getWellKnownTokens(cluster);
  const mintsToInspect = new Set<string>();
  for (const m of discoveredMintBalances.keys()) {
    mintsToInspect.add(m);
  }
  for (const m of extraMints) {
    if (m && isValidSolanaPubkey(m)) mintsToInspect.add(m);
  }
  for (const wk of wellKnown) {
    mintsToInspect.add(wk.mint);
  }

  // 3b. Auto-discover any unfamiliar recovered private note assetIds via batched AssetVault PDA lookup (M1)!
  if (recoveredAssetIds.length > 0) {
    const knownAidKeys = new Set<string>([assetIdKey(deriveAssetId(new Uint8Array(32)))]);
    for (const m of mintsToInspect) {
      knownAidKeys.add(assetIdKey(deriveAssetId(m)));
    }
    const missingAids: AssetIdKb[] = [];
    const seenMissing = new Set<string>();
    for (const aid of recoveredAssetIds) {
      const k = assetIdKey(aid);
      if (!knownAidKeys.has(k) && !seenMissing.has(k)) {
        seenMissing.add(k);
        missingAids.push(aid);
      }
    }
    if (missingAids.length > 0) {
      try {
        const vaultAddrs = missingAids.map((aid) => assetVaultPda(programId, epoch, aid).address);
        const vaultInfos = await rpc.getMultipleAccountsRich(vaultAddrs, "confirmed");
        for (const vInfo of vaultInfos) {
          if (!vInfo || vInfo.owner !== programId) continue;
          try {
            const parsed = parseAssetVault(vInfo.data);
            if (parsed.assetKind !== 0 && isValidSolanaPubkey(parsed.mintKey)) {
              mintsToInspect.add(parsed.mintKey);
            }
          } catch {
            // Skip non-vault account
          }
        }
      } catch {
        // Non-fatal fallback; unresolved notes will remain surfaced
      }
    }
  }

  const mintList = Array.from(mintsToInspect);
  if (mintList.length > 0) {
    try {
      const [mintInfos, metaInfos, epochInfo] = await Promise.all([
        rpc.getMultipleAccountsRich(mintList, "confirmed"),
        rpc.getMultipleAccountsRich(mintList.map((m) => deriveMetaplexMetadataPda(m)), "confirmed").catch(() => mintList.map(() => null)),
        rpc.getEpochInfo("confirmed").catch(() => null),
      ]);
      const currentEpoch = epochInfo ? BigInt(epochInfo.epoch) : undefined;
      for (let i = 0; i < mintList.length; i++) {
        const mint = mintList[i];
        const info = mintInfos[i];
        const metaInfo = metaInfos[i];
        const wk = lookupWellKnownToken(mint, cluster);
        const balRec = discoveredMintBalances.get(mint);
        const isWsolSpl = mint === WSOL_MINT;
        if (!info) {
          if (wk) {
            const tokProg = wk.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
            byKey.set(mint, {
              ...wk,
              assetKey: mint,
              symbol: isWsolSpl ? "WSOL" : wk.symbol,
              name: isWsolSpl ? "Wrapped SOL (SPL)" : wk.name,
              isNativeSol: false,
              publicBalance: balRec?.balance ?? 0n,
              canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
              balanceUnavailable: Boolean(walletAddress && failedTokenPrograms.has(tokProg)),
            });
          }
          continue;
        }
        const parsed = parseMintAccountData(mint, info.owner, info.data, currentEpoch);
        const metaplex = metaInfo?.data ? parseMetaplexMetadataAccount(metaInfo.data) : null;
        const symbol = isWsolSpl ? "WSOL" : (parsed.embeddedSymbol || metaplex?.symbol || wk?.symbol || shortMintLabel(mint));
        const name = isWsolSpl ? "Wrapped SOL (SPL)" : (parsed.embeddedName || metaplex?.name || wk?.name || `Token ${shortMintLabel(mint)}`);
        byKey.set(mint, {
          assetKey: mint,
          mint,
          symbol,
          name,
          decimals: parsed.decimals,
          tokenProgram: info.owner,
          isToken2022: parsed.isToken2022,
          isNativeSol: false,
          verified: Boolean(wk),
          shortMint: shortMintLabel(mint),
          isCardSupported: !parsed.unsupportedReason,
          publicBalance: balRec?.balance ?? 0n,
          canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
          balanceUnavailable: Boolean(walletAddress && failedTokenPrograms.has(info.owner)),
          hasTransferFee: parsed.hasTransferFee,
          transferFeeBps: parsed.transferFeeBps,
          transferFeeMax: parsed.transferFeeMax,
          transferFeeEpochUnknown: parsed.transferFeeEpochUnknown,
          unsupportedReason: parsed.unsupportedReason,
        });
      }
    } catch {
      for (const wk of wellKnown) {
        const isWsolSpl = wk.mint === WSOL_MINT;
        if (!byKey.has(wk.mint)) {
          const balRec = discoveredMintBalances.get(wk.mint);
          byKey.set(wk.mint, {
            ...wk,
            assetKey: wk.mint,
            symbol: isWsolSpl ? "WSOL" : wk.symbol,
            name: isWsolSpl ? "Wrapped SOL (SPL)" : wk.name,
            isNativeSol: false,
            publicBalance: balRec?.balance ?? 0n,
            canonicalPublicBalance: balRec?.canonicalBalance ?? 0n,
            balanceUnavailable: failedTokenPrograms.has(wk.tokenProgram ?? SPL_TOKEN_PROGRAM_ID),
          });
        }
      }
    }
  }

  // Sort: wallet-held positive balances FIRST (Native SOL first if positive, then named symbols), then remaining catalog
  return Array.from(byKey.values()).sort((a, b) => {
    const aHas = a.publicBalance > 0n ? 1 : 0;
    const bHas = b.publicBalance > 0n ? 1 : 0;
    if (aHas !== bHas) return bHas - aHas;
    if (a.isNativeSol !== b.isNativeSol) return a.isNativeSol ? -1 : 1;
    return a.symbol.localeCompare(b.symbol);
  });
}
