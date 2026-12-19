"use client";

import type React from "react";
import { KeyRound, Lock } from "lucide-react";
import m from "./motion.module.css";
import s from "./PoolScene.module.css";
import { dockStyle, useDocks, usePhase } from "./useDocks";
import { computePaymentExampleArithmetic, formatUsdcFee, type LiveOperationQuote } from "@/lib/live-pricing";

export type PoolCaseId = "pay" | "card" | "swap" | "withdraw" | "receipt";

type Dock = "device" | "pool" | "poolL" | "poolR" | "outA" | "outB";
type Tone = "sealed" | "proof" | "public" | "fee" | "key";

interface PacketDef {
  id: string;
  from: Dock;
  to: Dock;
  label: string;
  tone: Tone;
  settle?: { label: string; tone: Tone };
}

interface BoxCopy {
  title: string;
  body: string;
  settled?: string;
  tone?: "public" | "private";
}

interface StepDef {
  caption: string;
  packets: PacketDef[];
  pulse?: boolean;
  spend?: number;
  append?: number;
  device: { note: string; detail?: string; keyNote?: string };
  outA?: BoxCopy;
  outB: BoxCopy;
}

const POOL_NOTES = 15;
const POOL_SLOTS = 18;
const BASE_SPENT = 5;

function buildScenes(opts?: {
  repeatQuote?: LiveOperationQuote | null;
  cardQuote?: LiveOperationQuote | null;
}): Record<PoolCaseId, readonly [StepDef, StepDef, StepDef]> {
  const payMath = computePaymentExampleArithmetic({
    startUsdc: 800,
    recipientUsdc: 420,
    quote: opts?.repeatQuote ?? null,
  });
  const cardDetail = opts?.cardQuote
    ? `Live tap fee: ${formatUsdcFee(opts.cardQuote)}`
    : "5,000 lamports base fee (1 TX)";
  return {
  pay: [
    {
      caption:
        "Illustrative walkthrough: your device finds an 800 USDC note inside the pool. Only its hash commitment sits on Solana—hiding the owner, token, and amount.",
      packets: [],
      device: { note: "800 USDC note" },
      outB: { title: "Bob’s device", body: "Shares one aud1… address.", tone: "private" },
    },
    {
      caption: payMath.isSponsored
        ? `Your browser proves you can spend 800 USDC locally with zero setup download and no elliptic curves. In this sponsored (0 fee) example, it prepares 420 USDC for Bob and ${payMath.remainingUsdcLabel} in private change (800 − 420 − 0 = 380).`
        : `Your browser proves you can spend 800 USDC locally with zero setup download and no elliptic curves. Deducting the live repeat relay fee (${payMath.feeUsdcLabel}), it prepares 420 USDC for Bob and ${payMath.remainingUsdcLabel} in private change (800 − 420 − ${payMath.feeUsdcLabel.replace(" USDC", "")} = ${payMath.remainingUsdcLabel.replace(" USDC", "")}).`,
      packets: [{ id: "proof", from: "device", to: "pool", label: "PQ proof", tone: "proof" }],
      pulse: true,
      device: {
        note: "800 USDC note",
        detail: payMath.isSponsored ? "Sponsored (0 fee) example" : `Fee: ${payMath.feeUsdcLabel}`,
      },
      outB: { title: "Bob’s device", body: "Shares one aud1… address.", tone: "private" },
    },
    {
      caption: payMath.isSponsored
        ? `Solana records the spend marks and sealed commitments. Bob’s wallet filters pages with 24-bit view tags and decrypts +420 USDC; you keep ${payMath.remainingUsdcLabel} change (0 sponsored fee).`
        : `Solana records the spend marks, sealed commitments, and public ${payMath.feeUsdcLabel} relay fee transfer (fee mint & fee account are public; recipient & 420 USDC stay hidden). Bob decrypts +420 USDC; you keep ${payMath.remainingUsdcLabel}.`,
      packets: [
        {
          id: "memo",
          from: "pool",
          to: "outB",
          label: "44 B sealed note",
          tone: "sealed",
          settle: { label: "+420 USDC", tone: "key" },
        },
      ],
      spend: 2,
      append: 2,
      device: {
        note: `${payMath.remainingUsdcLabel} change`,
        detail: payMath.isSponsored ? "0 fee (sponsored)" : `After ${payMath.feeUsdcLabel} fee`,
      },
      outB: {
        title: "Bob’s device",
        body: "Checking 24-bit tags…",
        settled: "Found and decrypted +420 USDC.",
        tone: "private",
      },
    },
  ],
  card: [
    {
      caption:
        "Illustrative walkthrough: load an Everyday Spending Card once from your private Vault—like moving $50 from savings onto a prepaid debit card. Your remaining Vault balance stays shielded.",
      packets: [{ id: "topup", from: "pool", to: "outA", label: "$50 USDC", tone: "sealed" }],
      pulse: true,
      spend: 1,
      device: { note: "Spending Card", detail: "1,024 one-time taps" },
      outA: { title: "Spending Card", body: "Hash-locked allowance", settled: "$50 USDC ready", tone: "private" },
      outB: { title: "Coffee shop", body: "Requests $5 USDC", tone: "public" },
    },
    {
      caption:
        "At checkout, your device signs one post-quantum hash-based authorization (tweaked-SHA-256 WOTS+ — no proof upload) and settles in a single Solana transaction (Solana execution fee paid in SOL or by a Gateway).",
      packets: [{ id: "sig", from: "device", to: "outA", label: "1-TX WOTS+ tap", tone: "proof" }],
      device: { note: "Pay $5.00", detail: cardDetail },
      outA: { title: "Spending Card", body: "Checks counter q = 0", settled: "Counter advances to 1", tone: "private" },
      outB: { title: "Coffee shop", body: "Waiting for settlement", tone: "public" },
    },
    {
      caption:
        "The merchant receives $5 USDC publicly in 1 TX ($45 remains on the card). Your main Vault is not referenced on-chain, and your recovery seed can sweep unused Card funds back if you lose your phone.",
      packets: [
        {
          id: "coffee",
          from: "outA",
          to: "outB",
          label: "$5 USDC",
          tone: "public",
          settle: { label: "+$5.00 paid", tone: "key" },
        },
      ],
      device: { note: "$45 remaining", detail: "0 B pool page growth" },
      outA: { title: "Spending Card", body: "Replay-locked (q = 1)", tone: "private" },
      outB: { title: "Coffee shop", body: "Receiving…", settled: "Paid $5.00 in 1 TX", tone: "public" },
    },
  ],
  swap: [
    {
      caption:
        "Illustrative walkthrough: Solana verifies your spend proof and routes 1 WSOL from the pool into a one-time per-nullifier escrow account.",
      packets: [{ id: "tok", from: "pool", to: "outA", label: "1 WSOL", tone: "public" }],
      pulse: true,
      spend: 2,
      device: { note: "1 SOL note", detail: "Proof sent via gateway" },
      outA: { title: "One-time escrow", body: "Per-nullifier PDA", tone: "public" },
      outB: { title: "DeFi router", body: "Jupiter / Kamino", tone: "public" },
    },
    {
      caption:
        "The escrow executes the trade on Solana DeFi. The router, tokens, traded amounts, and timing are public on Solana, while your main wallet does not sign the swap.",
      packets: [
        {
          id: "tok",
          from: "outA",
          to: "outB",
          label: "1 WSOL",
          tone: "public",
          settle: { label: "~0.8 JitoSOL", tone: "public" },
        },
      ],
      device: { note: "1 SOL note", detail: "Spent" },
      outA: { title: "One-time escrow", body: "Per-nullifier PDA", tone: "public" },
      outB: { title: "DeFi router", body: "Running trade…", settled: "Output to escrow", tone: "public" },
    },
    {
      caption:
        "Escrow returns proceeds to the pool. Audren checks your minimum output, reverts on slippage, and mints one fresh private note (subject to timing and amount correlation risks).",
      packets: [
        {
          id: "tok",
          from: "outA",
          to: "pool",
          label: "~0.8 JitoSOL",
          tone: "public",
          settle: { label: "sealed note", tone: "sealed" },
        },
      ],
      append: 1,
      device: { note: "JitoSOL note", detail: "Private note" },
      outA: { title: "One-time escrow", body: "Output returned", tone: "public" },
      outB: { title: "DeFi router", body: "Trade settled", tone: "public" },
    },
  ],
  withdraw: [
    {
      caption:
        "Illustrative walkthrough: your device builds a post-quantum exit proof for a 1.254 SOL note. A gateway can front the SOL network fee and deduct its quoted fee (e.g. 0.004 SOL) atomically.",
      packets: [{ id: "proof", from: "device", to: "pool", label: "PQ exit proof", tone: "proof" }],
      pulse: true,
      spend: 2,
      device: { note: "1.254 SOL note", detail: "Local PQ proof" },
      outA: { title: "Gateway", body: "Fronts SOL network fee", tone: "public" },
      outB: { title: "Fresh wallet", body: "0 SOL, never used", tone: "public" },
    },
    {
      caption:
        "Audren checks the per-mint VaultGuard limits, unwraps native SOL atomically, and splits 1.25 SOL to your destination + 0.004 SOL to the gateway (1.254 − 0.004 = 1.25).",
      packets: [
        {
          id: "sol",
          from: "poolL",
          to: "poolL",
          label: "1.254 WSOL",
          tone: "public",
          settle: { label: "1.25 SOL", tone: "public" },
        },
        { id: "fee", from: "poolR", to: "outA", label: "0.004 SOL fee", tone: "fee" },
      ],
      device: { note: "1.254 SOL note", detail: "Spent" },
      outA: { title: "Gateway", body: "Fronts SOL network fee", settled: "Fee received", tone: "public" },
      outB: { title: "Fresh wallet", body: "0 SOL, never used", tone: "public" },
    },
    {
      caption:
        "The brand-new wallet receives 1.25 SOL publicly. Whole-note full exits stay open during a soft pause within per-mint VaultGuard limits (unless hard-frozen).",
      packets: [
        { id: "fee", from: "outA", to: "outA", label: "0.004 SOL fee", tone: "fee" },
        { id: "sol", from: "pool", to: "outB", label: "1.25 SOL", tone: "public" },
      ],
      device: { note: "Note spent", detail: "Full exit (0 change)" },
      outA: { title: "Gateway", body: "Fee received", tone: "public" },
      outB: { title: "Fresh wallet", body: "Receiving…", settled: "+1.25 SOL, publicly", tone: "public" },
    },
  ],
  receipt: [
    {
      caption:
        "Illustrative walkthrough: your device proves you hold at least 20 SOL inside a 42.8 SOL note, binding recipient, purpose, and expiry into the proof—zero Solana transactions required.",
      packets: [{ id: "rcpt", from: "device", to: "outB", label: "Proof ≥ 20 SOL", tone: "proof" }],
      device: { note: "42.8 SOL", detail: "Proving ≥ 20 SOL" },
      outB: { title: "Verifier", body: "Waiting for proof", settled: "Proof received", tone: "private" },
    },
    {
      caption:
        "The verifier checks the hash-based proof locally and reads Solana’s finalized MaspPool, ImtShard, and SysvarClock directly (no Gateway needed) to confirm unspent status and validity window.",
      packets: [{ id: "hash", from: "outB", to: "pool", label: "Reads Pool & Clock", tone: "proof" }],
      pulse: true,
      device: { note: "42.8 SOL", detail: "Exact balance hidden" },
      outB: { title: "Verifier", body: "Checking Pool & Clock…", settled: "Minimum met", tone: "private" },
    },
    {
      caption:
        "The counterparty learns only that you meet the 20 SOL threshold for this window—never your wallet address, history, or exact balance.",
      packets: [],
      device: { note: "42.8 SOL", detail: "Exact balance hidden", keyNote: "never shared" },
      outB: { title: "Verifier", body: "Verified ≥ 20 SOL · 0 spend rights", tone: "private" },
    },
  ],
  };
}

export function poolSceneCaption(
  caseId: PoolCaseId,
  step: number,
  opts?: { repeatQuote?: LiveOperationQuote | null; cardQuote?: LiveOperationQuote | null },
) {
  return buildScenes(opts)[caseId][step]?.caption ?? "";
}

export function PoolScene({
  caseId,
  step,
  cycle,
  reduced,
  repeatQuote,
  cardQuote,
}: {
  caseId: PoolCaseId;
  step: number;
  cycle: string;
  reduced: boolean;
  repeatQuote?: LiveOperationQuote | null;
  cardQuote?: LiveOperationQuote | null;
}) {
  const steps = buildScenes({ repeatQuote, cardQuote })[caseId];
  const def = steps[step] ?? steps[0];
  const phase = usePhase(`${caseId}-${step}-${cycle}`, reduced);
  const settled = phase >= 2;
  const stageRef = useDocks<HTMLDivElement>(`${caseId}-${step}-${phase}`);

  let spent = BASE_SPENT;
  let appended = 0;
  steps.forEach((st, idx) => {
    if (idx < step || (idx === step && settled)) {
      spent += st.spend ?? 0;
      appended += st.append ?? 0;
    }
  });
  const newSpentFrom = BASE_SPENT + steps.slice(0, step).reduce((n, st) => n + (st.spend ?? 0), 0);
  const twoBoxes = Boolean(def.outA);

  return (
    <div className={s.scene}>
      <div ref={stageRef} className={s.stage} data-case={caseId} data-static={reduced} aria-hidden="true">
        <div className={`${s.zone} ${s.zoneDevice}`}>
          <span className={s.zoneLabel}>Your device</span>
          <span className={`${m.chip} ${s.keyChip}`} data-tone="key">
            <KeyRound size={11} /> spend key
            <Lock size={10} className={s.keyLock} />
          </span>
          {def.device.keyNote && settled ? (
            <span className={`${m.stamp} ${m.stampOk} ${s.keyStamp}`}>{def.device.keyNote}</span>
          ) : null}
          <div className={s.noteCard}>
            <span className={s.noteLabel}>{caseId === "card" ? "Card wallet" : "Your note"}</span>
            <span key={def.device.note} className={s.noteValue}>
              {def.device.note}
            </span>
            {def.device.detail ? (
              <span key={def.device.detail} className={s.noteDetail}>
                {def.device.detail}
              </span>
            ) : null}
          </div>
          <div className={s.dockRow}>
            <span data-dock="device" className={s.dock} />
          </div>
        </div>

        <div className={`${s.zone} ${s.zonePool}`}>
          <span className={s.zoneLabel}>Shared pool on Solana</span>
          <div className={s.noteGrid} data-pulse={def.pulse && phase >= 1 ? "on" : "off"}>
            {Array.from({ length: POOL_SLOTS }, (_, idx) => {
              const filled = idx < POOL_NOTES + appended;
              const fresh = idx >= POOL_NOTES && filled;
              return (
                <span
                  key={idx}
                  className={s.cell}
                  data-filled={filled ? "true" : "false"}
                  data-fresh={fresh ? "true" : "false"}
                  style={{ "--i": idx } as React.CSSProperties}
                />
              );
            })}
          </div>
          <div className={s.spentRow}>
            <span className={s.spentLabel}>Spent marks</span>
            <span className={s.ticks}>
              {Array.from({ length: spent }, (_, idx) => (
                <span key={idx} className={s.tick} data-new={idx >= newSpentFrom ? "true" : "false"} />
              ))}
            </span>
          </div>
          <div className={s.dockRow}>
            <span data-dock="pool" className={s.dock} />
            <span data-dock="poolL" className={`${s.dock} ${s.dockL}`} />
            <span data-dock="poolR" className={`${s.dock} ${s.dockR}`} />
          </div>
        </div>

        <div className={`${s.zone} ${s.zoneOut}`} data-split={twoBoxes ? "true" : "false"}>
          {def.outA ? <OutBox box={def.outA} dock="outA" settled={settled} /> : null}
          <OutBox box={def.outB} dock="outB" settled={settled} />
        </div>

        <div className={s.packets}>
          {def.packets.map((p) => {
            const at = phase >= 1 ? p.to : p.from;
            const label = settled && p.settle ? p.settle.label : p.label;
            const tone = settled && p.settle ? p.settle.tone : p.tone;
            return (
              <span key={p.id} className={`${m.chip} ${s.packet}`} data-tone={tone} style={dockStyle(at)}>
                <span key={label} className={s.packetLabel}>
                  {label}
                </span>
              </span>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function OutBox({ box, dock, settled }: { box: BoxCopy; dock: Dock; settled: boolean }) {
  const body = settled && box.settled ? box.settled : box.body;
  return (
    <div className={s.outBox} data-tone={box.tone ?? "private"}>
      <span className={s.zoneLabel}>
        {box.title}
        {box.tone === "public" ? <span className={s.publicTag}>public</span> : null}
      </span>
      <span key={body} className={s.outBody}>
        {body}
      </span>
      <div className={s.dockRow}>
        <span data-dock={dock} className={s.dock} />
      </div>
    </div>
  );
}
