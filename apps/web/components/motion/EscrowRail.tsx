"use client";

import { Pause, Play } from "lucide-react";
import { SceneCaption } from "./SceneControls";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import r from "./EscrowRail.module.css";
import { dockStyle, useDocks, usePhase } from "./useDocks";

interface RailFlow {
  id: string;
  tab: string;
  stops: readonly [string, string];
  stopNotes: readonly [string, string];
  chips: readonly [string, string, string, string];
  caption: string;
}

const RAIL_FLOWS: readonly RailFlow[] = [
  {
    id: "dex",
    tab: "DEX aggregator",
    stops: ["One-time escrow", "DEX aggregator"],
    stopNotes: ["Isolated temp account", "Multi-aggregator live · any DEX"],
    chips: ["private note", "100 USDC", "SOL ≥ min out", "private note"],
    caption:
      "A swap moves 100 USDC through a temporary one-time escrow into any compatible Solana DEX aggregator (live multi-aggregator routing in the app across Jupiter, bloXroute, Titan, DFlow, and OKX). Audren verifies your minimum output and returns proceeds directly to a new private note.",
  },
  {
    id: "card-swap",
    tab: "Card swap",
    stops: ["Spending Card", "DEX aggregator"],
    stopNotes: ["Single-tx card (public)", "~96% compute free"],
    chips: ["card balance", "20 USDC", "WSOL ≥ min out", "output token acct"],
    caption:
      "Illustrative flow: an Everyday Spending Card swaps small SPL/Token-2022 amounts in one transaction through any compatible DEX router with ~96% of Solana’s compute budget free, delivering proceeds to your configured output token account (Card balances and swap amounts are public on Solana).",
  },
  {
    id: "lend",
    tab: "Lending market",
    stops: ["One-time escrow", "Lending protocol"],
    stopNotes: ["Isolated temp account", "Any lending CPI (Kamino · Jup Lend)"],
    chips: ["private note", "100 USDC", "deposit token", "private note"],
    caption:
      "Illustrative SDK integration pattern: supply USDC to a Solana lending protocol (such as Kamino Lending via Direct Escrow CPI or Jupiter Lend Earn via disposable signer) while keeping your main Vault hidden. The supply amount and minted receipt token are public on Solana, while a fresh private note controls the output.",
  },
  {
    id: "vault",
    tab: "Yield vault",
    stops: ["One-time escrow", "Yield vault"],
    stopNotes: ["Isolated temp account", "Any share vault (Kamino · Jup Lend)"],
    chips: ["private note", "100 USDC", "vault shares", "private note"],
    caption:
      "Illustrative SDK integration pattern: deposit into a Solana yield vault through a temporary one-time escrow and receive yield-bearing vault shares inside a shielded note.",
  },
  {
    id: "stake",
    tab: "Liquid staking",
    stops: ["One-time escrow", "LST route"],
    stopNotes: ["Isolated temp account", "Any LST (e.g. WSOL → JitoSOL)"],
    chips: ["private note", "2 WSOL", "JitoSOL", "private note"],
    caption:
      "Swap privately from wrapped SOL (WSOL) into liquid staking tokens without exposing your primary funding wallet to the router (traded amounts, tokens, and timing remain public on Solana).",
  },
  {
    id: "custom",
    tab: "Custom program",
    stops: ["One-time escrow", "Any Solana CPI"],
    stopNotes: ["Isolated temp account", "Your contract or protocol"],
    chips: ["private note", "100 USDC", "output token", "private note"],
    caption:
      "Audren is an unopinionated primitive: any Solana program that accepts SPL or Token-2022 tokens from an escrow account can receive shielded funds and return proceeds directly to a fresh private note (amounts, tokens, and timing remain public on Solana and can still create correlation risks).",
  },
];

const FLOW_MS = 9500;
const PHASE_TIMES = [700, 1900, 3100] as const;

export function EscrowRail() {
  const [viewRef, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: RAIL_FLOWS.length, durations: FLOW_MS, active: inView });
  const flow = RAIL_FLOWS[stepper.step] ?? RAIL_FLOWS[0];
  const phase = usePhase(`${flow.id}-${stepper.cycle}`, !stepper.running, PHASE_TIMES);
  const stageRef = useDocks<HTMLDivElement>(`${flow.id}-${phase}`);

  return (
    <div ref={viewRef} className={r.wrap} data-active-flow={flow.id}>
      <div className={r.head}>
        <button
          type="button"
          className={m.playBtn}
          onClick={stepper.togglePlay}
          aria-label={stepper.playing ? "Pause DeFi walkthrough" : "Play DeFi walkthrough"}
        >
          {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
        </button>
        <div className={r.tabs} role="group" aria-label="DeFi examples">
          {RAIL_FLOWS.map((f, idx) => (
            <button
              key={f.id}
              type="button"
              aria-pressed={idx === stepper.step}
              className={r.tab}
              data-selected={idx === stepper.step ? "true" : "false"}
              onClick={() => stepper.select(idx)}
            >
              {f.tab}
            </button>
          ))}
        </div>
      </div>

      <div className={r.scene}>
        <div ref={stageRef} className={r.stage} data-flow={flow.id} data-running={stepper.running} aria-hidden="true">
          <div className={r.privateBand} data-side="start">
            <span className={r.bandLabel}>{flow.id === "card-swap" ? "Public Card" : "Private"}</span>
          </div>
          <div className={r.publicBand}>
            <span className={r.bandLabel}>Public on Solana</span>
          </div>
          <div className={r.privateBand} data-side="end">
            <span className={r.bandLabel}>{flow.id === "card-swap" ? "Public Output" : "Private"}</span>
          </div>

          {[
            { title: flow.id === "card-swap" ? "Spending Card" : "Shared pool", note: flow.id === "card-swap" ? "Hash-locked allowance" : "Your sealed note" },
            { title: flow.stops[0], note: flow.stopNotes[0] },
            { title: flow.stops[1], note: flow.stopNotes[1] },
            {
              title: flow.id === "card-swap" ? "Output Token Account" : "Shared pool",
              note: flow.id === "card-swap" ? "Distinct SPL/T22 output" : "Reshielded as private note",
            },
          ].map((node, idx) => (
            <div key={idx} className={r.node} data-idx={idx} data-reached={phase >= idx ? "true" : "false"}>
              <span className={r.nodeIdx}>{idx + 1}</span>
              <span className={r.nodeTitle}>{node.title}</span>
              <span className={r.nodeNote}>{node.note}</span>
              <span className={r.dock} data-dock={`n${idx}`} />
            </div>
          ))}

          <span
            className={`${m.chip} ${r.chip}`}
            data-tone={flow.id === "card-swap" ? "public" : phase === 0 || phase === 3 ? "sealed" : "public"}
            style={dockStyle(`n${phase}`)}
          >
            <span key={flow.chips[phase]} className={r.chipLabel}>
              {flow.chips[phase]}
            </span>
          </span>
        </div>
      </div>

      <SceneCaption className={r.caption} texts={RAIL_FLOWS.map((f) => f.caption)} index={stepper.step} live={!stepper.playing} />
    </div>
  );
}
