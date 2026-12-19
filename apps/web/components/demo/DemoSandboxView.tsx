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
  SUITE_1IN_COMPACT,
  SUITE_1IN_UNION,
  SUITE_2IN_COMPACT,
  type ProofSuiteId,
} from "@audren-xyz/sdk";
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
    label: "1-in Default (0-Conjecture Union)",
    sizeNote: "~15.0 KB · 0 B setup",
    detail: "Mainnet default with zero proximity-gap conjecture (137-bit union bound, 256-bit leaf randomness).",
  },
  {
    id: SUITE_1IN_COMPACT,
    label: "1-in Express (1-TX @ 12 kB)",
    sizeNote: "~11.4 KB · 0 B setup",
    detail: "Governance-gated compact suite reaching 1 single Solana transaction on 12 kB Feb 2027 transactions.",
  },
  {
    id: SUITE_2IN_COMPACT,
    label: "2-in / 2-out Private Merge",
    sizeNote: "~14.1 KB · 0 B setup",
    detail: "Combine two shielded notes privately in one proof without revealing balances.",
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

  const [chanBusy, setChanBusy] = useState(false);
  const [chanRes, setChanRes] = useState<{ ok: boolean; detail: string; ms: number } | null>(null);

  async function handleRunSandboxProof() {
    if (proving) return;
    setProving(true);
    setProofErr(null);
    await yieldToPaint();
    try {
      const { prover } = await loadVerifiedProver();
      const out = prover.runSandboxSuite(selectedSuite, selectedSuite === SUITE_1IN_COMPACT);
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
    try {
      setCardRes(await onRunCardTap());
    } finally {
      setCardBusy(false);
    }
  }

  async function handleChannelClick() {
    if (chanBusy) return;
    setChanBusy(true);
    try {
      setChanRes(await onRunContactChannel());
    } finally {
      setChanBusy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div
        style={{
          padding: "12px 16px",
          borderRadius: 6,
          background: "var(--paper-alt, #f6f4ef)",
          border: "1px solid var(--rule)",
          fontSize: 13,
          color: "var(--ink-secondary)",
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <span>
          <strong>Zero-wallet local sandbox:</strong> Runs real post-quantum WASM cryptography locally in your browser.
          No wallet connection, no funds, and strictly isolated from any live Vault or Card state.
        </span>
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 11.5 }}>
          WASM {(AUDREN.wasmBytes / 1024).toFixed(1)} KB · SHA-256 {shortHash(AUDREN.wasmSha256, 10, 6)} · 0 B proving key
        </span>
      </div>

      {/* 1. SmallWood+GKR Browser Prover */}
      <div
        style={{
          background: "var(--paper)",
          border: "1px solid var(--rule)",
          borderRadius: 8,
          padding: 22,
          display: "flex",
          flexDirection: "column",
          gap: 14,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Cpu size={16} />
          <strong style={{ fontSize: 15 }}>1. Post-quantum SmallWood+GKR spend prover (0 B proving key)</strong>
        </div>
        <p style={{ fontSize: 13, color: "var(--ink-muted)", margin: 0, lineHeight: 1.55 }}>
          Generates and independently verifies a 100% Perfect-ZK Plonky3 Poseidon2-KoalaBear-t32 SmallWood+GKR proof
          directly inside single-threaded browser WASM. Typical desktop warm run: ~0.7–1.7 s (cold first compile and
          mobile/low-power browsers may take several seconds).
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
                padding: 12,
                borderRadius: 6,
                border: selectedSuite === st.id ? "1.5px solid var(--ink)" : "1px solid var(--rule)",
                background: selectedSuite === st.id ? "var(--paper-alt, #f6f4ef)" : "var(--paper)",
                cursor: proving ? "wait" : "pointer",
              }}
            >
              <div style={{ fontWeight: 600, fontSize: 13 }}>{st.label}</div>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: 11.5, color: "var(--ink-muted)", marginTop: 3 }}>
                {st.sizeNote}
              </div>
              <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 5, lineHeight: 1.45 }}>{st.detail}</div>
            </button>
          ))}
        </div>

        <div>
          <button type="button" className="btn-ink" disabled={proving} onClick={handleRunSandboxProof}>
            {proving ? (
              <>
                <Loader2 size={14} className="animate-spin" /> Proving &amp; verifying in browser WASM…
              </>
            ) : (
              <>
                <ShieldCheck size={14} /> Run real WASM proof &amp; verify
              </>
            )}
          </button>
        </div>

        {proofErr && (
          <div style={{ color: "#9c2b28", fontSize: 13 }}>
            <XCircle size={14} style={{ display: "inline", verticalAlign: "text-bottom" }} /> {proofErr}
          </div>
        )}

        {proofResult && (
          <div
            style={{
              padding: 12,
              borderRadius: 6,
              border: proofResult.verified ? "1px solid #1a7f4b" : "1px solid #c0392b",
              background: proofResult.verified ? "rgba(26, 127, 75, 0.06)" : "rgba(192, 57, 43, 0.06)",
              fontSize: 13,
              display: "flex",
              flexWrap: "wrap",
              gap: "6px 16px",
              alignItems: "center",
            }}
          >
            {proofResult.verified ? (
              <CheckCircle2 size={16} color="#1a7f4b" />
            ) : (
              <XCircle size={16} color="#c0392b" />
            )}
            <span>
              <strong>{proofResult.verified ? "Verified locally" : "Verification failed"}</strong> ({proofResult.suiteLabel} · Run #{proofResult.runIndex}
              {proofResult.runIndex === 1 ? " cold" : " warm"})
            </span>
            <span style={{ fontFamily: "var(--font-mono)", fontSize: 12 }}>
              {proofResult.proveMs.toFixed(1)} ms · {proofResult.proofLen.toLocaleString()} B · 0 B proving key · 0 elliptic curves
            </span>
          </div>
        )}
      </div>

      {/* 2 & 3. Spending Card + X-Wing Contact Channel */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 20 }}>
        <div
          style={{
            background: "var(--paper)",
            border: "1px solid var(--rule)",
            borderRadius: 8,
            padding: 20,
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <CreditCard size={16} />
            <strong style={{ fontSize: 14.5 }}>2. Isolated 1,024-tap WOTS+ Spending Card</strong>
          </div>
          <p style={{ fontSize: 13, color: "var(--ink-muted)", margin: 0, lineHeight: 1.5 }}>
            Uses an ephemeral throwaway seed strictly isolated from your real wallet. Signs a 1-TX tweaked-SHA-256 WOTS+
            tap, verifies it, confirms a tampered amount fails, confirms replay fails, and verifies 576 B stateless cold reclaim.
          </p>
          <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--ink-muted)" }}>
            Sandbox throwaway card counter: {cardDemoCount} / 1,024 taps (live wallet untouched)
          </div>
          <div>
            <button type="button" className="btn-secondary" disabled={cardBusy} onClick={handleCardClick}>
              {cardBusy ? <Loader2 size={13} className="animate-spin" /> : <CreditCard size={13} />}{" "}
              {cardBusy ? "Testing…" : "Run isolated WOTS+ tap, tamper & replay test"}
            </button>
          </div>
          {cardRes && (
            <div style={{ fontSize: 12.5, padding: 10, borderRadius: 6, border: "1px solid var(--rule)", lineHeight: 1.5 }}>
              <strong>{cardRes.ok ? "All checks passed" : "Check failed"}</strong> ({cardRes.ms.toFixed(2)} ms · Sandbox tap #{cardRes.tapNumber}) — {cardRes.detail}
            </div>
          )}
        </div>

        <div
          style={{
            background: "var(--paper)",
            border: "1px solid var(--rule)",
            borderRadius: 8,
            padding: 20,
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <KeyRound size={16} />
            <strong style={{ fontSize: 14.5 }}>3. Hybrid X-Wing + 44 B Contact Channel</strong>
          </div>
          <p style={{ fontSize: 13, color: "var(--ink-muted)", margin: 0, lineHeight: 1.5 }}>
            Runs IETF X-Wing (ML-KEM-768 + X25519) first-contact mail (1,155 B), establishes a forward-secure rotatable
            Contact Channel, and verifies repeat 44 B memos with 24-bit view-tag filtering.
          </p>
          <div>
            <button type="button" className="btn-secondary" disabled={chanBusy} onClick={handleChannelClick}>
              {chanBusy ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}{" "}
              {chanBusy ? "Testing…" : "Run X-Wing + 44 B Contact Channel test"}
            </button>
          </div>
          {chanRes && (
            <div style={{ fontSize: 12.5, padding: 10, borderRadius: 6, border: "1px solid var(--rule)", lineHeight: 1.5 }}>
              <strong>{chanRes.ok ? "Channel verified" : "Check failed"}</strong> ({chanRes.ms.toFixed(2)} ms) — {chanRes.detail}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
