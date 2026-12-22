"use client";

import type React from "react";
import { KeyRound, Lock } from "lucide-react";
import m from "./motion.module.css";
import s from "./PoolScene.module.css";
import { dockTranslate, useDocks, usePhase } from "./useDocks";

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
  device: { note: string; detail?: string };
  outA?: BoxCopy;
  outB: BoxCopy;
}

const POOL_NOTES = 15;
const POOL_SLOTS = 18;
const BASE_SPENT = 5;

const SCENES: Record<PoolCaseId, readonly [StepDef, StepDef, StepDef]> = {
  pay: [
    {
      caption:
        "Alice’s wallet finds her 50 USDC note in the pool. The note hides its owner, token and value.",
      packets: [],
      device: { note: "50 USDC", detail: "Ready to spend" },
      outB: { title: "Bob’s device", body: "Shares an Audren address.", tone: "private" },
    },
    {
      caption:
        "Alice’s browser proves the split into Bob’s payment, her change and any fee. Her spending key stays on her device.",
      packets: [{ id: "proof", from: "device", to: "pool", label: "Private proof", tone: "proof" }],
      pulse: true,
      device: {
        note: "50 USDC",
        detail: "Proving the split",
      },
      outB: { title: "Bob’s device", body: "Shares an Audren address.", tone: "private" },
    },
    {
      caption:
        "Solana records a spent marker and two sealed notes. Bob’s wallet can read his payment. A public observer cannot.",
      packets: [
        {
          id: "memo",
          from: "pool",
          to: "outB",
          label: "Sealed note",
          tone: "sealed",
          settle: { label: "+30 USDC", tone: "key" },
        },
      ],
      spend: 1,
      append: 2,
      device: {
        note: "20 USDC",
        detail: "Private change",
      },
      outB: {
        title: "Bob’s device",
        body: "Scanning tags…",
        settled: "Found and decrypted +30 USDC.",
        tone: "private",
      },
    },
  ],
  card: [
    {
      caption:
        "Move 50 USDC onto your Spending Card. The card balance is public. Your remaining vault balance stays private.",
      packets: [{ id: "topup", from: "pool", to: "outA", label: "50 USDC", tone: "sealed" }],
      pulse: true,
      spend: 1,
      device: { note: "Spending Card", detail: "Up to 1,024 taps" },
      outA: { title: "Spending Card", body: "Prepaid allowance", settled: "50 USDC ready", tone: "public" },
      outB: { title: "Coffee shop", body: "Requests 5 USDC", tone: "public" },
    },
    {
      caption:
        "Your device signs a one-time card payment. It settles publicly in one Solana transaction.",
      packets: [{ id: "sig", from: "device", to: "outA", label: "Card tap", tone: "proof" }],
      device: { note: "Pay 5 USDC", detail: "Single Solana tx" },
      outA: { title: "Spending Card", body: "Checks tap #1", settled: "Counter advances", tone: "public" },
      outB: { title: "Coffee shop", body: "Waiting for settlement", tone: "public" },
    },
    {
      caption:
        "The shop receives 5 USDC and 45 USDC stays on the card, before fees. Use your recovery seed to reclaim the remainder.",
      packets: [
        {
          id: "coffee",
          from: "outA",
          to: "outB",
          label: "5 USDC",
          tone: "public",
          settle: { label: "+5 USDC", tone: "key" },
        },
      ],
      device: { note: "45 USDC left", detail: "Before fees" },
      outA: { title: "Spending Card", body: "Tap recorded", tone: "public" },
      outB: { title: "Coffee shop", body: "Receiving…", settled: "Paid 5 USDC", tone: "public" },
    },
  ],
  swap: [
    {
      caption:
        "Solana checks your proof and moves 1 WSOL into a temporary account for this trade.",
      packets: [{ id: "tok", from: "pool", to: "outA", label: "1 WSOL", tone: "public" }],
      pulse: true,
      spend: 1,
      device: { note: "1 WSOL note", detail: "Verified on Solana" },
      outA: { title: "One-time escrow", body: "Temporary account", tone: "public" },
      outB: { title: "DeFi router", body: "DEX aggregator / DeFi", tone: "public" },
    },
    {
      caption:
        "The temporary account signs the trade. The router, tokens, amounts and timing are public.",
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
      device: { note: "1 WSOL note", detail: "Spent" },
      outA: { title: "One-time escrow", body: "Temporary account", tone: "public" },
      outB: { title: "DeFi router", body: "Running trade…", settled: "Output to escrow", tone: "public" },
    },
    {
      caption:
        "The escrow returns the proceeds to the pool. Audren checks your minimum output, reverts if slippage is too high, and shields the result into a fresh private note.",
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
        "Your device proves you can spend a 1.25 SOL note. The receiving wallet can start with no SOL.",
      packets: [{ id: "proof", from: "device", to: "pool", label: "Exit proof", tone: "proof" }],
      pulse: true,
      spend: 1,
      device: { note: "1.25 SOL note", detail: "Local proof" },
      outA: { title: "Optional Gateway", body: "Can pay network fees", tone: "public" },
      outB: { title: "Fresh wallet", body: "0 SOL, never used", tone: "public" },
    },
    {
      caption:
        "Audren checks the withdrawal limit. If a gateway submits it, the quoted fee comes out of the payout.",
      packets: [
        {
          id: "sol",
          from: "poolL",
          to: "poolL",
          label: "1.25 SOL",
          tone: "public",
          settle: { label: "Native SOL", tone: "public" },
        },
        { id: "fee", from: "poolR", to: "outA", label: "Network fee", tone: "fee" },
      ],
      device: { note: "1.25 SOL note", detail: "Spent" },
      outA: { title: "Optional Gateway", body: "Pays network fees", settled: "Fee settled", tone: "public" },
      outB: { title: "Fresh wallet", body: "0 SOL, never used", tone: "public" },
    },
    {
      caption:
        "The new wallet receives SOL publicly. A soft pause allows full withdrawals within the token’s cap. A hard pause stops them.",
      packets: [
        { id: "fee", from: "outA", to: "outA", label: "Fee settled", tone: "fee" },
        { id: "sol", from: "pool", to: "outB", label: "SOL after fees", tone: "public" },
      ],
      device: { note: "Note spent", detail: "Full exit (0 change)" },
      outA: { title: "Optional Gateway", body: "Fee settled", tone: "public" },
      outB: { title: "Fresh wallet", body: "Receiving…", settled: "SOL received", tone: "public" },
    },
  ],
  receipt: [
    {
      caption:
        "Your device proves you meet the 20 SOL minimum. The proof names a recipient, purpose and expiry.",
      packets: [{ id: "rcpt", from: "device", to: "outB", label: "Proof ≥ 20 SOL", tone: "proof" }],
      device: { note: "42.8 SOL", detail: "Proving minimum" },
      outB: { title: "Verifier", body: "Waiting for proof", settled: "Proof received", tone: "private" },
    },
    {
      caption:
        "The verifier checks Solana’s pool and clock to confirm the funds are unspent and the proof is still valid.",
      packets: [{ id: "hash", from: "outB", to: "pool", label: "Checks Solana", tone: "proof" }],
      pulse: true,
      device: { note: "42.8 SOL", detail: "Balance hidden" },
      outB: { title: "Verifier", body: "Checking Solana…", settled: "Minimum met", tone: "private" },
    },
    {
      caption:
        "The verifier sees that you meet the 20 SOL minimum. Your address, history and exact balance stay private.",
      packets: [],
      device: { note: "42.8 SOL", detail: "Balance hidden" },
      outB: { title: "Verifier", body: "Verified ≥ 20 SOL · 0 spend rights", tone: "private" },
    },
  ],
};

export function poolSceneCaption(caseId: PoolCaseId, step: number) {
  return SCENES[caseId][step]?.caption ?? "";
}

export function PoolScene({
  caseId,
  paysTokenFee,
  step,
  cycle,
  reduced,
}: {
  caseId: PoolCaseId;
  paysTokenFee: boolean;
  step: number;
  cycle: string;
  reduced: boolean;
}) {
  const steps = SCENES[caseId];
  const def = steps[step] ?? steps[0];
  const noteDetail = caseId === "pay" && paysTokenFee && step === 2 ? "Before fees" : def.device.detail;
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
          <span className={s.zoneLabel}>{caseId === "pay" ? "Alice’s device" : "Your device"}</span>
          <span className={`${m.chip} ${s.keyChip}`} data-tone="key">
            <KeyRound size={11} /> spend key
            <Lock size={10} className={s.keyLock} />
          </span>
          <div className={s.noteCard}>
            <span className={s.noteLabel}>{caseId === "card" ? "Card wallet" : caseId === "pay" ? "Alice’s note" : "Your note"}</span>
            <span key={def.device.note} className={s.noteValue}>
              {def.device.note}
            </span>
            {noteDetail ? (
              <span key={noteDetail} className={s.noteDetail}>
                {noteDetail}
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
            // Only the bottom row has a clear travel lane. Fade in at the
            // upper destination instead of flying through the lower labels.
            const crossRow = p.from === "outA" || p.to === "outA";
            const key = `${caseId}-${step}-${p.id}${crossRow ? at : ""}`;
            return (
              <span key={key} className={`${m.chip} ${s.packet}`} data-tone={tone} style={dockTranslate(at)}>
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
