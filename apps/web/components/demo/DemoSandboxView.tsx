"use client";

import { useState } from "react";
import {
  CheckCircle2,
  Cpu,
  CreditCard,
  KeyRound,
  Loader2,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  type ProofSuiteId,
} from "@audren-xyz/sdk";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash } from "@/lib/protocol";
import { loadVerifiedProver, yieldToPaint } from "./demo-types";

interface ProofRunResult {
  suiteId: ProofSuiteId;
  suiteLabel: string;
  proofLen: number;
  proveMs: number;
  verified: boolean;
  runIndex: number;
}

const SUITES: ReadonlyArray<{
  id: ProofSuiteId;
  label: string;
  sizeNote: string;
  detail: string;
}> = [
  {
    id: SUITE_1IN_UNION,
    label: "1-in Private Spend (Default)",
    sizeNote: "~15.1 KB proof",
    detail: "Zero-conjecture single-input private spend verified directly on Solana in one settlement step.",
  },
  {
    id: SUITE_2IN_UNION,
    label: "2-in / 2-out Private Merge",
    sizeNote: "~18.3 KB proof",
    detail: "Zero-conjecture two-input merge & payment settled seamlessly via two-stage resumable verification.",
  },
];

export function DemoSandboxView(props: {
  onRunCardTap: () => Promise<{ ok: boolean; tapNumber: number; detail: string; ms: number }>;
  onRunContactChannel: () => Promise<{ ok: boolean; detail: string; ms: number }>;
  cardDemoCount: number;
}) {
  const { onRunCardTap, onRunContactChannel, cardDemoCount } = props;

  const [selectedSuite, setSelectedSuite] = useState<ProofSuiteId>(SUITE_1IN_UNION);
  const [proving, setProving] = useState(false);
  const [proofResult, setProofResult] = useState<ProofRunResult | null>(null);
  const [proofRuns, setProofRuns] = useState(0);
  const [proofErr, setProofErr] = useState<string | null>(null);

  const [cardBusy, setCardBusy] = useState(false);
  const [cardRes, setCardRes] = useState<{ ok: boolean; tapNumber: number; detail: string; ms: number } | null>(null);
  const [cardErr, setCardErr] = useState<string | null>(null);

  const [chanBusy, setChanBusy] = useState(false);
  const [chanRes, setChanRes] = useState<{ ok: boolean; detail: string; ms: number } | null>(null);
  const [chanErr, setChanErr] = useState<string | null>(null);

  async function handleRunSandboxProof() {
    if (proving) return;
    setProving(true);
    setProofErr(null);
    await yieldToPaint();
    try {
      const { prover } = await loadVerifiedProver();
      const out = prover.runSandboxSuite(selectedSuite, false);
      const nextIdx = proofRuns + 1;
      setProofRuns(nextIdx);
      setProofResult({
        suiteId: selectedSuite,
        suiteLabel: SUITES.find((s) => s.id === selectedSuite)?.label ?? `Suite ${selectedSuite}`,
        proofLen: out.proofLen,
        proveMs: out.proveMs,
        verified: out.verified,
        runIndex: nextIdx,
      });
    } catch (e) {
      setProofErr(e instanceof Error ? e.message : String(e));
    } finally {
      setProving(false);
    }
  }

  async function handleCardClick() {
    if (cardBusy) return;
    setCardBusy(true);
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
      <div
        style={{
          padding: "13px 16px",
          borderRadius: 6,
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          fontSize: 13,
          color: "var(--ink-secondary)",
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 8,
        }}
      >
        <span>
          <strong style={{ color: "var(--ink)" }}>Local browser sandbox:</strong> Runs real Audren cryptography locally
          in WebAssembly—no wallet connection, no funds, and strictly isolated from any live Vault or Card state.
        </span>
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: "var(--muted)", display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span>WASM {(AUDREN.wasmBytes / 1024).toFixed(1)} KiB · SHA-256</span>
          <CopyableId value={AUDREN.wasmSha256} display={shortHash(AUDREN.wasmSha256, 10, 6)} copyLabel="Copy WASM prover SHA-256" />
          <span>· No proving-key download</span>
        </span>
      </div>

      {/* 1. Browser Prover */}
      <div
        style={{
          background: "var(--sheet)",
          border: "1px solid var(--rule)",
          borderRadius: 6,
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 14,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Cpu size={16} color="var(--vault)" />
          <strong style={{ fontSize: 15 }}>1. Browser spend prover</strong>
        </div>
        <p style={{ fontSize: 13.5, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
          Generates and verifies a real hash-based zero-knowledge proof directly in browser WebAssembly. Typical warm
          desktop run: ~0.7–1.7 s (cold first compile and mobile browsers may take longer).
        </p>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
          {SUITES.map((st) => (
            <button
              key={st.id}
              type="button"
              disabled={proving}
              onClick={() => setSelectedSuite(st.id)}
              style={{
                textAlign: "left",
                padding: 13,
                borderRadius: 4,
                border: selectedSuite === st.id ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                background: selectedSuite === st.id ? "var(--vault-tint)" : "var(--paper)",
                cursor: proving ? "wait" : "pointer",
              }}
            >
              <div style={{ fontWeight: 600, fontSize: 13.5, color: selectedSuite === st.id ? "var(--vault)" : "var(--ink)" }}>
                {st.label}
              </div>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: "var(--muted)", marginTop: 3 }}>
                {st.sizeNote}
              </div>
              <div style={{ fontSize: 12.5, color: "var(--ink-secondary)", marginTop: 6, lineHeight: 1.45 }}>{st.detail}</div>
            </button>
          ))}
        </div>

        <div>
          <button type="button" className="btn-primary" disabled={proving} onClick={handleRunSandboxProof} style={{ padding: "10px 18px", fontSize: 14 }}>
            {proving ? (
              <>
                <Loader2 size={14} className="animate-spin" /> Proving &amp; verifying in browser…
              </>
            ) : (
              <>
                <ShieldCheck size={14} /> Run real WASM proof &amp; verify
              </>
            )}
          </button>
        </div>

        {proofErr && (
          <div style={{ color: "var(--vermilion)", fontSize: 13, display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
            <span>
              <XCircle size={14} style={{ display: "inline", verticalAlign: "text-bottom" }} /> {proofErr}
            </span>
            <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "5px 10px" }} onClick={() => void handleRunSandboxProof()}>
              Retry
            </button>
          </div>
        )}

        {proofResult && (
          <div
            style={{
              padding: 12,
              borderRadius: 4,
              border: proofResult.verified ? "1px solid var(--vault-rule)" : "1px solid var(--vermilion)",
              background: proofResult.verified ? "var(--vault-tint)" : "var(--vermilion-tint)",
              fontSize: 13,
              display: "flex",
              flexWrap: "wrap",
              gap: "6px 16px",
              alignItems: "center",
            }}
          >
            {proofResult.verified ? (
              <CheckCircle2 size={16} color="var(--vault)" />
            ) : (
              <XCircle size={16} color="var(--vermilion)" />
            )}
            <span>
              <strong>{proofResult.verified ? "Verified locally" : "Verification failed"}</strong> ({proofResult.suiteLabel} · Run #{proofResult.runIndex}
              {proofResult.runIndex === 1 ? " cold" : " warm"})
            </span>
            <span style={{ fontFamily: "var(--font-mono)", fontSize: 12 }}>
              {proofResult.proveMs.toFixed(1)} ms · {proofResult.proofLen.toLocaleString()} B
            </span>
          </div>
        )}
      </div>

      {/* 2 & 3. Spending Card + Encrypted Contact Channel */}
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
            <strong style={{ fontSize: 14.5 }}>2. Isolated Spending Card signer</strong>
          </div>
          <p style={{ fontSize: 13, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
            Uses an ephemeral throwaway seed strictly isolated from your real wallet. Signs a one-time card tap,
            verifies it, confirms a tampered amount fails, confirms replay fails, and verifies cold-seed reclaim.
          </p>
          <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--muted)" }}>
            Sandbox throwaway card counter: {cardDemoCount} / 1,024 taps (live wallet untouched)
          </div>
          <div>
            <button type="button" className="btn-secondary" disabled={cardBusy} onClick={handleCardClick} style={{ padding: "9px 14px", fontSize: 13 }}>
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
            <div style={{ fontSize: 12.5, padding: 11, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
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
            <strong style={{ fontSize: 14.5 }}>3. Encrypted Contact Channel</strong>
          </div>
          <p style={{ fontSize: 13, color: "var(--muted)", margin: 0, lineHeight: 1.55 }}>
            Runs a first-contact handshake, establishes a Contact Channel, rotates its key, and verifies a compact repeat
            memo with automatic view-tag filtering. Rotation protects earlier payments only.
          </p>
          <div>
            <button type="button" className="btn-secondary" disabled={chanBusy} onClick={handleChannelClick} style={{ padding: "9px 14px", fontSize: 13 }}>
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
            <div style={{ fontSize: 12.5, padding: 11, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
              <strong>{chanRes.ok ? "Channel verified" : "Check failed"}</strong> ({chanRes.ms.toFixed(2)} ms) — {chanRes.detail}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
