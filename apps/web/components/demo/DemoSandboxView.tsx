"use client";

import { useState } from "react";
import { CreditCard, KeyRound, Loader2 } from "lucide-react";
import { SandboxPayment } from "./SandboxPayment";

export function DemoSandboxView(props: {
  onRunCardTap: () => Promise<{ ok: boolean; tapNumber: number; detail: string; ms: number }>;
  onRunContactChannel: () => Promise<{ ok: boolean; detail: string; ms: number }>;
  cardDemoCount: number;
}) {
  const { onRunCardTap, onRunContactChannel, cardDemoCount } = props;

  const [cardBusy, setCardBusy] = useState(false);
  const [cardRes, setCardRes] = useState<{ ok: boolean; tapNumber: number; detail: string; ms: number } | null>(null);
  const [cardErr, setCardErr] = useState<string | null>(null);

  const [chanBusy, setChanBusy] = useState(false);
  const [chanRes, setChanRes] = useState<{ ok: boolean; detail: string; ms: number } | null>(null);
  const [chanErr, setChanErr] = useState<string | null>(null);

  async function handleCardClick() {
    if (cardBusy) return;
    setCardBusy(true);
    setCardRes(null);
    setCardErr(null);
    try {
      setCardRes(await onRunCardTap());
    } catch (e) {
      setCardErr(e instanceof Error ? e.message : String(e));
    } finally {
      setCardBusy(false);
    }
  }

  async function handleChannelClick() {
    if (chanBusy) return;
    setChanBusy(true);
    setChanRes(null);
    setChanErr(null);
    try {
      setChanRes(await onRunContactChannel());
    } catch (e) {
      setChanErr(e instanceof Error ? e.message : String(e));
    } finally {
      setChanBusy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <SandboxPayment />

      <details className="sandbox-tools">
        <summary>Test Spending Cards and contact channels</summary>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 300px), 1fr))", gap: 20 }}>
          <div
            style={{
              background: "var(--sheet)",
              border: "1px solid var(--rule)",
              borderRadius: 6,
              padding: 22,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <CreditCard size={16} color="var(--vault)" />
              <strong style={{ fontSize: 14.5 }}>Test a Spending Card</strong>
            </div>
            <p style={{ fontSize: 13, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
              Uses an ephemeral throwaway seed strictly isolated from your real wallet. Signs a one-time card tap,
              verifies it, confirms a tampered amount fails, confirms replay fails, and verifies cold-seed reclaim.
            </p>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--muted)" }}>
              Sandbox throwaway card counter: {cardDemoCount} / 1,024 taps (live wallet untouched)
            </div>
            <div>
              <button type="button" className="btn-secondary" disabled={cardBusy} onClick={handleCardClick} style={{ padding: "9px 14px", fontSize: 13, minHeight: 44 }}>
                {cardBusy ? <Loader2 size={13} className="animate-spin" /> : <CreditCard size={13} />}{" "}
                {cardBusy ? "Testing…" : "Run isolated tap, tamper & replay test"}
              </button>
            </div>
            {cardErr && (
              <div role="alert" style={{ color: "var(--vermilion)", fontSize: 12.5 }}>
                {cardErr}
              </div>
            )}
            {cardRes && (
              <div role="status" style={{ fontSize: 12.5, padding: 11, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
                <strong>{cardRes.ok ? "All checks passed" : "Check failed"}</strong> ({cardRes.ms.toFixed(2)} ms · Sandbox tap #{cardRes.tapNumber}) — {cardRes.detail}
              </div>
            )}
          </div>

          <div
            style={{
              background: "var(--sheet)",
              border: "1px solid var(--rule)",
              borderRadius: 6,
              padding: 22,
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <KeyRound size={16} color="var(--vault)" />
              <strong style={{ fontSize: 14.5 }}>Test a private contact</strong>
            </div>
            <p style={{ fontSize: 13, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
              Runs a first-contact handshake, establishes a Contact Channel, rotates its key, and verifies a compact repeat
              memo with automatic view-tag filtering. Rotation protects earlier payments only.
            </p>
            <div>
              <button type="button" className="btn-secondary" disabled={chanBusy} onClick={handleChannelClick} style={{ padding: "9px 14px", fontSize: 13, minHeight: 44 }}>
                {chanBusy ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}{" "}
                {chanBusy ? "Testing…" : "Run first-contact & repeat memo test"}
              </button>
            </div>
            {chanErr && (
              <div role="alert" style={{ color: "var(--vermilion)", fontSize: 12.5 }}>
                {chanErr}
              </div>
            )}
            {chanRes && (
              <div role="status" style={{ fontSize: 12.5, padding: 11, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
                <strong>{chanRes.ok ? "Channel verified" : "Check failed"}</strong> ({chanRes.ms.toFixed(2)} ms) — {chanRes.detail}
              </div>
            )}
          </div>
        </div>
      </details>
    </div>
  );
}
