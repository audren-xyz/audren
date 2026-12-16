"use client";

import { RefreshCw } from "lucide-react";
import type { LivePricingSnapshot } from "@/lib/live-pricing";

export function LivePricingBar({
  pricing,
  rawPricing,
  loading,
  expired,
  unavailable,
  onRefresh,
  compact = false,
}: {
  pricing: LivePricingSnapshot | null;
  rawPricing: LivePricingSnapshot | null;
  loading: boolean;
  expired: boolean;
  unavailable: boolean;
  onRefresh: () => void;
  compact?: boolean;
}) {
  const updatedTime =
    pricing && pricing.fetchedAtMs
      ? new Date(pricing.fetchedAtMs).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        })
      : null;

  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: compact ? "6px 10px" : "8px 14px",
        fontSize: compact ? 12 : 12.5,
        color: "var(--muted)",
        marginTop: compact ? 6 : 10,
      }}
    >
      {loading ? (
        <span>Fetching live Mainnet estimates from gateway.audren.xyz…</span>
      ) : pricing ? (
        <>
          <span>
            <strong style={{ color: "var(--ink)" }}>Live quote</strong> · USDC ({pricing.pricingMode === "subsidized" ? "sponsored / 0 fee" : "cost-recovery + 5% margin"}
            {pricing.impliedSolUsd ? ` · ~$${pricing.impliedSolUsd.toFixed(2)}/SOL` : ""})
            {updatedTime ? ` · Updated ${updatedTime}` : ""}
          </span>
          <button
            type="button"
            onClick={onRefresh}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              background: "transparent",
              border: "1px solid var(--rule)",
              borderRadius: 3,
              padding: "2px 8px",
              fontSize: 11.5,
              color: "var(--ink-secondary)",
              cursor: "pointer",
            }}
          >
            <RefreshCw size={11} aria-hidden="true" /> Refresh
          </button>
        </>
      ) : expired && rawPricing ? (
        <>
          <span style={{ color: "var(--vermilion)" }}>
            Live quote window expired — refresh to view current USDC fees (network execution mechanics shown below).
          </span>
          <button
            type="button"
            onClick={onRefresh}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              background: "transparent",
              border: "1px solid var(--vermilion)",
              borderRadius: 3,
              padding: "2px 8px",
              fontSize: 11.5,
              color: "var(--vermilion)",
              cursor: "pointer",
            }}
          >
            <RefreshCw size={11} aria-hidden="true" /> Refresh live quote
          </button>
        </>
      ) : unavailable ? (
        <>
          <span>
            Live Gateway quote unavailable — showing underlying Solana protocol fee &amp; storage mechanics instead of static USD prices.
          </span>
          <button
            type="button"
            onClick={onRefresh}
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              background: "transparent",
              border: "1px solid var(--rule)",
              borderRadius: 3,
              padding: "2px 8px",
              fontSize: 11.5,
              color: "var(--ink-secondary)",
              cursor: "pointer",
            }}
          >
            <RefreshCw size={11} aria-hidden="true" /> Retry quote
          </button>
        </>
      ) : null}
    </div>
  );
}
