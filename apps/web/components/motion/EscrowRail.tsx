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
    tab: "DEX swap",
    stops: ["One-time escrow", "DEX route"],
    stopNotes: ["Per-nullifier PDA", "Jupiter live · other DEX SDK templates"],
    chips: ["private note", "100 USDC", "SOL ≥ min out", "private note"],
    caption:
      "A swap moves 100 USDC through a one-time per-nullifier escrow into a public Solana route. Audren verifies your minimum output and returns proceeds directly to a new private note.",
  },
  {
    id: "card-swap",
    tab: "Card swap (1 TX)",
    stops: ["Spending Card", "DEX route"],
    stopNotes: ["Hash-locked (1 TX)", "~92% compute free"],
    chips: ["card balance", "20 USDC", "SOL ≥ min out", "card balance"],
    caption:
      "Illustrative flow: an Everyday Spending Card swaps small amounts in one transaction with ~92% of Solana’s compute budget free for DEX routes (Card balances and swap amounts are public on Solana).",
  },
  {
    id: "lend",
    tab: "Lending",
    stops: ["One-time escrow", "Kamino Lending"],
    stopNotes: ["Per-nullifier PDA", "Kamino Lending (SDK template)"],
    chips: ["private note", "100 USDC", "cUSDC", "private note"],
    caption:
      "Illustrative SDK integration template: supply USDC to Kamino Lending via a one-time per-nullifier escrow. The supply amount and cUSDC minted are public on Solana, while a fresh private note controls the resulting cUSDC (verify full withdraw lifecycle before production).",
  },
  {
    id: "vault",
    tab: "Yield vault",
    stops: ["One-time escrow", "Kamino Vault"],
    stopNotes: ["Per-nullifier PDA", "Kamino Vault (SDK template)"],
    chips: ["private note", "100 USDC", "vault shares", "private note"],
    caption:
      "Illustrative SDK integration template: deposit into a Kamino yield vault through a one-time escrow PDA and receive yield-bearing vault shares inside a shielded note (verify full withdraw lifecycle before production).",
  },
  {
    id: "stake",
    tab: "Liquid staking",
    stops: ["One-time escrow", "LST route"],
    stopNotes: ["Per-nullifier PDA", "SOL → JitoSOL"],
    chips: ["private note", "2 SOL", "JitoSOL", "private note"],
    caption:
      "Swap privately into liquid staking tokens like JitoSOL without ever exposing your primary funding wallet to the DEX router.",
  },
  {
    id: "lp",
    tab: "JLP token",
    stops: ["One-time escrow", "JLP route"],
    stopNotes: ["Per-nullifier PDA", "Buys or sells JLP"],
    chips: ["private note", "100 USDC", "JLP", "private note"],
    caption:
      "Acquire or exit Jupiter JLP through supported aggregator routes with strict on-chain slippage enforcement without exposing your funding wallet to the router (traded amounts, tokens, and timing remain public on Solana and can still create correlation risks).",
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
            <span className={r.bandLabel}>Private</span>
          </div>
          <div className={r.publicBand}>
            <span className={r.bandLabel}>Public on Solana</span>
          </div>
          <div className={r.privateBand} data-side="end">
            <span className={r.bandLabel}>Private</span>
          </div>

          {[
            { title: flow.id === "card-swap" ? "Spending Card" : "Shared pool", note: flow.id === "card-swap" ? "Hash-locked allowance" : "Your sealed note" },
            { title: flow.stops[0], note: flow.stopNotes[0] },
            { title: flow.stops[1], note: flow.stopNotes[1] },
            {
              title: flow.id === "card-swap" ? "Spending Card" : "Shared pool",
              note: flow.id === "card-swap" ? "Updated card balance" : "Reshielded as private note",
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
            data-tone={phase === 0 || phase === 3 ? "sealed" : "public"}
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
