"use client";

import {
  AudrenWasmProver,
  AudrenWorkerInitError,
  AudrenWorkerProverClient,
  base58Decode,
  deriveAssetId,
  formatTokenAmount,
  hexToBytes,
  type AssetIdKb,
  type PaymentReceiptEnvelope,
  type WasmSpendRequest,
  type WasmSpendResult,
} from "@audren-xyz/sdk";
import type { DiscoveredAsset } from "@/lib/asset-discovery";
import { AUDREN } from "@/lib/protocol";

export type AppMode = "wallet" | "permissions" | "sandbox";
export type WalletTab = "deposit" | "send" | "links" | "card" | "defi" | "exit";
export type ClusterId = "mainnet-beta" | "devnet";
export type SubmissionMode = "gateway" | "custom" | "direct";

interface BrowserWalletProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58(): string };
  connect(opts?: { onlyIfTrusted?: boolean }): Promise<{ publicKey: { toBase58(): string } }>;
  signTransaction?(tx: unknown): Promise<{ serialize(): Uint8Array }>;
  signAndSendTransaction?(tx: unknown, opts?: unknown): Promise<{ signature: string }>;
  on?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
  off?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
  removeListener?(event: "accountChanged" | "disconnect" | "connect", handler: (...args: unknown[]) => void): void;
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
  /** For a payment the wallet sent: what its confirmation rests on (`SpendConfirmation` in `lib/settlement.ts`). */
  confirmedBy?: "own_outputs" | "own_transaction" | "spent_note_only";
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
function isCompactDisplayableBalance(atomic: bigint, decimals: number): boolean {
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

let cachedProverPromise: Promise<AudrenWasmProver> | null = null;
let cachedWorkerClient: AudrenWorkerProverClient | null = null;

export function loadVerifiedProver(): Promise<AudrenWasmProver> {
  if (!cachedProverPromise) {
    const wasmUrl = `/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}`;
    cachedProverPromise = AudrenWasmProver.fromUrl(wasmUrl, true).catch((err) => {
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
  try {
    const client = getWorkerClient();
    if (client) {
      return await client.proveSpend(req);
    }
  } catch (err) {
    // Permit main-thread fallback STRICTLY for pre-dispatch worker constructor, script-load,
    // or initialization failures — NEVER replay a dispatched proving request!
    if (!(err instanceof AudrenWorkerInitError)) {
      throw err;
    }
    try { cachedWorkerClient?.terminate(); } catch { /* ignore */ }
    cachedWorkerClient = null;
  }
  await yieldToPaint();
  const prover = await loadVerifiedProver();
  return prover.proveSpend(req);
}
