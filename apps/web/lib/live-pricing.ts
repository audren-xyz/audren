import { useCallback, useEffect, useState } from "react";
import { USDC_MINT, formatTokenAmount, type GatewayQuoteResponse } from "@audren-xyz/sdk";

export const DEFAULT_MAINNET_GATEWAY_URL = "https://gateway.audren.xyz";

export interface LiveOperationQuote {
  operation: "card_pay" | "exit" | "transact_repeat" | "transact_first_contact" | "swap";
  feeMint: string;
  mintDecimals: number;
  feeDenomination: string;
  totalFeeAtomic: string;
  baseFeeLamports: string;
  amortizedLedgerRentLamports: string;
  amortizedKemRentLamports: string;
  ataCreationRentLamports: string;
  quotedLamportsTotal: string;
  pricingMode: "cost-recovery" | "subsidized";
  pricingSource: string;
  expiresAtMs: number;
  priceTimestampMs?: number;
}

export interface LivePricingSnapshot {
  status: "live" | "unavailable";
  gatewayUrl: string;
  cluster: string;
  pricingMode: "cost-recovery" | "subsidized" | "unknown";
  fetchedAtMs: number;
  expiresAtMs: number;
  impliedSolUsd: number | null;
  cardPayUsdc: LiveOperationQuote | null;
  exitUsdc: LiveOperationQuote | null;
  repeatSendUsdc: LiveOperationQuote | null;
  firstContactSendUsdc: LiveOperationQuote | null;
  swapUsdc: LiveOperationQuote | null;
  error?: string;
}

const SESSION_CACHE_PREFIX = "audren_live_pricing_v1:";
const MIN_FRESH_MARGIN_MS = 5_000;
const MAX_CACHE_AGE_MS = 55_000;

const memoryCacheMap = new Map<string, LivePricingSnapshot>();
const inflightMap = new Map<string, Promise<LivePricingSnapshot>>();

function makeCacheKey(baseUrl: string, mint: string): string {
  return `${baseUrl}|${mint}`;
}

export function isLivePricingFresh(snap: LivePricingSnapshot | null, nowMs = Date.now()): boolean {
  if (!snap || snap.status !== "live") return false;
  if (nowMs - snap.fetchedAtMs >= MAX_CACHE_AGE_MS) return false;
  if (snap.expiresAtMs > 0 && nowMs >= snap.expiresAtMs - MIN_FRESH_MARGIN_MS) return false;
  return true;
}

export function computeFreshnessDeadlineMs(snap: LivePricingSnapshot | null): number {
  if (!snap || snap.status !== "live") return 0;
  const cacheDeadline = snap.fetchedAtMs + MAX_CACHE_AGE_MS;
  if (snap.expiresAtMs > 0) {
    return Math.min(cacheDeadline, snap.expiresAtMs - MIN_FRESH_MARGIN_MS);
  }
  return cacheDeadline;
}

function readSessionCache(baseUrl: string, mint: string, nowMs = Date.now()): LivePricingSnapshot | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(`${SESSION_CACHE_PREFIX}${makeCacheKey(baseUrl, mint)}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as LivePricingSnapshot;
    if (isLivePricingFresh(parsed, nowMs)) return parsed;
  } catch {
    // ignore storage errors
  }
  return null;
}

function writeSessionCache(baseUrl: string, mint: string, snap: LivePricingSnapshot): void {
  if (typeof window === "undefined" || snap.status !== "live") return;
  try {
    window.sessionStorage.setItem(`${SESSION_CACHE_PREFIX}${makeCacheKey(baseUrl, mint)}`, JSON.stringify(snap));
  } catch {
    // ignore storage errors
  }
}

function normalizeQuote(
  operation: LiveOperationQuote["operation"],
  q: GatewayQuoteResponse,
): LiveOperationQuote {
  const atomic = BigInt(q.totalFeeAtomic);
  // Security invariant: never label a non-zero fee as "subsidized" / sponsored!
  const effectivePricingMode: "cost-recovery" | "subsidized" =
    q.pricingMode === "subsidized" && atomic === 0n ? "subsidized" : "cost-recovery";
  return {
    operation,
    feeMint: q.feeMint,
    mintDecimals: q.mintDecimals ?? 6,
    feeDenomination: q.feeDenomination ?? "micro-usdc",
    totalFeeAtomic: q.totalFeeAtomic,
    baseFeeLamports: q.baseFeeLamports,
    amortizedLedgerRentLamports: q.amortizedLedgerRentLamports,
    amortizedKemRentLamports: q.amortizedKemRentLamports,
    ataCreationRentLamports: q.ataCreationRentLamports ?? "0",
    quotedLamportsTotal: q.quotedLamportsTotal ?? q.baseFeeLamports,
    pricingMode: effectivePricingMode,
    pricingSource: q.pricingSource ?? "stablecoin",
    expiresAtMs: q.expiresAtMs,
    priceTimestampMs: q.priceTimestampMs,
  };
}

export function computeImpliedSolUsd(quote: LiveOperationQuote | null): number | null {
  if (!quote || BigInt(quote.totalFeeAtomic) === 0n) return null;
  const atomic = Number(quote.totalFeeAtomic);
  const lamports = Number(quote.quotedLamportsTotal);
  if (!Number.isFinite(atomic) || !Number.isFinite(lamports) || atomic <= 0 || lamports <= 0) return null;
  const usdc = atomic / 10 ** quote.mintDecimals;
  const sol = lamports / 1e9;
  const rate = usdc / sol;
  return Number.isFinite(rate) && rate > 0 ? rate : null;
}

export function formatUsdcFee(
  quote: LiveOperationQuote | null,
  opts?: { unavailableLabel?: string; includeDenom?: boolean },
): string {
  const denom = opts?.includeDenom === false ? "" : " USDC";
  if (!quote) return opts?.unavailableLabel ?? "live quote unavailable";
  const atomic = BigInt(quote.totalFeeAtomic);
  if (atomic === 0n) {
    return `$0.00${denom} (sponsored)`;
  }
  const usd = Number(atomic) / 10 ** quote.mintDecimals;
  if (usd < 0.01) return `$${usd.toFixed(4)}${denom}`;
  if (usd < 0.1) return `$${usd.toFixed(3)}${denom}`;
  return `$${usd.toFixed(2)}${denom}`;
}

export function formatExactUsdcAtomic(atomic: bigint): string {
  return formatTokenAmount(atomic, 6, 6);
}

export function formatLamportsSummary(lamportsStr: string): string {
  try {
    const lam = BigInt(lamportsStr);
    const sol = formatTokenAmount(lam, 9, 7);
    return `${lam.toLocaleString()} lamports (${sol} SOL)`;
  } catch {
    return lamportsStr;
  }
}

export interface PaymentExampleArithmetic {
  startUsdcLabel: string;
  recipientUsdcLabel: string;
  feeUsdcLabel: string;
  remainingUsdcLabel: string;
  isSponsored: boolean;
  isLiveQuote: boolean;
  feeAtomic: bigint;
  remainingAtomic: bigint;
  summaryLine: string;
}

/**
 * Computes exact micro-USDC integer arithmetic for the 800 USDC -> 420 USDC payment walkthrough.
 * Guarantees `startAtomic === recipientAtomic + feeAtomic + remainingAtomic` with zero rounding drift.
 * When no live Gateway quote is available, explicitly labels the example as Sponsored (0 fee).
 */
export function computePaymentExampleArithmetic(params: {
  startUsdc?: number;
  recipientUsdc?: number;
  quote: LiveOperationQuote | null;
}): PaymentExampleArithmetic {
  const startUsdc = params.startUsdc ?? 800;
  const recipientUsdc = params.recipientUsdc ?? 420;
  const startAtomic = BigInt(Math.round(startUsdc * 1_000_000));
  const recipientAtomic = BigInt(Math.round(recipientUsdc * 1_000_000));
  const q = params.quote;

  if (!q || BigInt(q.totalFeeAtomic) === 0n) {
    const remainingAtomic = startAtomic - recipientAtomic;
    const remStr = formatTokenAmount(remainingAtomic, 6, 2);
    return {
      startUsdcLabel: `${startUsdc} USDC`,
      recipientUsdcLabel: `${recipientUsdc} USDC`,
      feeUsdcLabel: "0 USDC (sponsored)",
      remainingUsdcLabel: `${remStr} USDC`,
      isSponsored: true,
      isLiveQuote: Boolean(q),
      feeAtomic: 0n,
      remainingAtomic,
      summaryLine: `${startUsdc} USDC note − ${recipientUsdc} USDC to Bob − 0 USDC (sponsored example) = ${remStr} USDC private change`,
    };
  }

  const feeAtomic = BigInt(q.totalFeeAtomic);
  const remainingAtomic = startAtomic > recipientAtomic + feeAtomic ? startAtomic - recipientAtomic - feeAtomic : 0n;
  const feeExact = formatExactUsdcAtomic(feeAtomic);
  const remExact = formatExactUsdcAtomic(remainingAtomic);
  return {
    startUsdcLabel: `${startUsdc} USDC`,
    recipientUsdcLabel: `${recipientUsdc} USDC`,
    feeUsdcLabel: `${feeExact} USDC`,
    remainingUsdcLabel: `${remExact} USDC`,
    isSponsored: false,
    isLiveQuote: true,
    feeAtomic,
    remainingAtomic,
    summaryLine: `${startUsdc} USDC note − ${recipientUsdc} USDC to Bob − ${feeExact} USDC live repeat relay fee = ${remExact} USDC private change`,
  };
}

export function resetLivePricingCacheForTests(): void {
  memoryCacheMap.clear();
  inflightMap.clear();
}

export async function fetchLiveGatewayPricing(opts?: {
  force?: boolean;
  gatewayUrl?: string;
  cluster?: string;
  mint?: string;
  fetchImpl?: typeof fetch;
  nowMs?: number;
}): Promise<LivePricingSnapshot> {
  const nowMs = opts?.nowMs ?? Date.now();
  const baseUrl = (opts?.gatewayUrl ?? DEFAULT_MAINNET_GATEWAY_URL).replace(/\/+$/, "");
  const mint = opts?.mint ?? USDC_MINT;
  const cluster = opts?.cluster ?? "mainnet-beta";
  const cacheKey = makeCacheKey(baseUrl, mint);

  if (!opts?.force) {
    const mem = memoryCacheMap.get(cacheKey) ?? null;
    if (mem && isLivePricingFresh(mem, nowMs)) {
      return mem;
    }
    const cached = readSessionCache(baseUrl, mint, nowMs);
    if (cached) {
      memoryCacheMap.set(cacheKey, cached);
      return cached;
    }
    const existingInflight = inflightMap.get(cacheKey);
    if (existingInflight && !opts?.fetchImpl) {
      return existingInflight;
    }
  }

  const fetchFn = opts?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const run = (async (): Promise<LivePricingSnapshot> => {
    try {
      const postQuote = async (body: Record<string, unknown>): Promise<GatewayQuoteResponse> => {
        const res = await fetchFn(`${baseUrl}/v1/quote`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as GatewayQuoteResponse;
      };

      const [cardPayRaw, exitRaw, repeatRaw, firstRaw, swapRaw] = await Promise.all([
        postQuote({ operation: "card_pay", mint }),
        postQuote({ operation: "exit", mint }),
        postQuote({ operation: "transact", mint, kemCount: 0, nOut: 2 }),
        postQuote({ operation: "transact", mint, kemCount: 1, nOut: 2 }),
        postQuote({ operation: "swap", mint }),
      ]);

      const cardPayUsdc = normalizeQuote("card_pay", cardPayRaw);
      const exitUsdc = normalizeQuote("exit", exitRaw);
      const repeatSendUsdc = normalizeQuote("transact_repeat", repeatRaw);
      const firstContactSendUsdc = normalizeQuote("transact_first_contact", firstRaw);
      const swapUsdc = normalizeQuote("swap", swapRaw);

      const minExpiry = Math.min(
        cardPayUsdc.expiresAtMs,
        exitUsdc.expiresAtMs,
        repeatSendUsdc.expiresAtMs,
        firstContactSendUsdc.expiresAtMs,
        swapUsdc.expiresAtMs,
      );

      const snap: LivePricingSnapshot = {
        status: "live",
        gatewayUrl: baseUrl,
        cluster,
        pricingMode: repeatSendUsdc.pricingMode,
        fetchedAtMs: opts?.nowMs ?? Date.now(),
        expiresAtMs: minExpiry,
        impliedSolUsd: computeImpliedSolUsd(repeatSendUsdc) ?? computeImpliedSolUsd(cardPayUsdc),
        cardPayUsdc,
        exitUsdc,
        repeatSendUsdc,
        firstContactSendUsdc,
        swapUsdc,
      };
      if (!opts?.fetchImpl) {
        memoryCacheMap.set(cacheKey, snap);
        writeSessionCache(baseUrl, mint, snap);
      }
      return snap;
    } catch (err) {
      return {
        status: "unavailable",
        gatewayUrl: baseUrl,
        cluster,
        pricingMode: "unknown",
        fetchedAtMs: opts?.nowMs ?? Date.now(),
        expiresAtMs: 0,
        impliedSolUsd: null,
        cardPayUsdc: null,
        exitUsdc: null,
        repeatSendUsdc: null,
        firstContactSendUsdc: null,
        swapUsdc: null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  })();

  if (!opts?.fetchImpl) {
    const tracked = run.finally(() => {
      if (inflightMap.get(cacheKey) === tracked) {
        inflightMap.delete(cacheKey);
      }
    });
    inflightMap.set(cacheKey, tracked);
    return tracked;
  }
  return run;
}

export function useLiveGatewayPricing(
  opts: boolean | { enabled?: boolean; gatewayUrl?: string; cluster?: string; mint?: string } = true,
) {
  const enabled = typeof opts === "boolean" ? opts : (opts.enabled ?? true);
  const baseUrl = (typeof opts === "boolean" ? DEFAULT_MAINNET_GATEWAY_URL : (opts.gatewayUrl ?? DEFAULT_MAINNET_GATEWAY_URL)).replace(/\/+$/, "");
  const cluster = typeof opts === "boolean" ? "mainnet-beta" : (opts.cluster ?? "mainnet-beta");
  const mint = typeof opts === "boolean" ? USDC_MINT : (opts.mint ?? USDC_MINT);
  const cacheKey = makeCacheKey(baseUrl, mint);

  const [entry, setEntry] = useState<{ key: string; snap: LivePricingSnapshot } | null>(() => {
    if (!enabled) return null;
    const mem = memoryCacheMap.get(cacheKey) ?? null;
    return mem && isLivePricingFresh(mem) ? { key: cacheKey, snap: mem } : null;
  });
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [expiredKey, setExpiredKey] = useState<string | null>(null);

  const load = useCallback(
    async (force = false) => {
      if (!enabled) return;
      setRefreshing(true);
      try {
        const snap = await fetchLiveGatewayPricing({ force, gatewayUrl: baseUrl, cluster, mint });
        setEntry({ key: cacheKey, snap });
        setExpiredKey(snap.status === "live" && !isLivePricingFresh(snap) ? `${cacheKey}:${snap.fetchedAtMs}` : null);
      } finally {
        setRefreshing(false);
      }
    },
    [enabled, baseUrl, cluster, mint, cacheKey],
  );

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    void fetchLiveGatewayPricing({ gatewayUrl: baseUrl, cluster, mint }).then((snap) => {
      if (cancelled) return;
      setEntry({ key: cacheKey, snap });
      setExpiredKey(snap.status === "live" && !isLivePricingFresh(snap) ? `${cacheKey}:${snap.fetchedAtMs}` : null);
    });
    return () => {
      cancelled = true;
    };
  }, [enabled, baseUrl, cluster, mint, cacheKey]);

  const activeSnap = entry && entry.key === cacheKey ? entry.snap : null;
  const activeSnapToken = activeSnap ? `${cacheKey}:${activeSnap.fetchedAtMs}` : null;

  useEffect(() => {
    if (!activeSnap || activeSnap.status !== "live" || !activeSnapToken) return;
    const deadlineMs = computeFreshnessDeadlineMs(activeSnap);
    const delay = Math.max(0, deadlineMs - Date.now() + 50);
    const timer = setTimeout(() => setExpiredKey(activeSnapToken), delay);
    return () => clearTimeout(timer);
  }, [activeSnap, activeSnapToken]);

  const expired = Boolean(activeSnapToken && expiredKey === activeSnapToken);
  const loading = enabled && (refreshing || activeSnap === null);
  const effectivePricing = activeSnap && activeSnap.status === "live" && !expired ? activeSnap : null;

  return {
    pricing: effectivePricing,
    rawPricing: activeSnap,
    loading,
    expired,
    unavailable: Boolean(activeSnap && activeSnap.status === "unavailable"),
    refresh: () => void load(true),
  };
}
