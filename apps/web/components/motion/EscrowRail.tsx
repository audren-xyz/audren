"use client";

import { useEffect } from "react";
import { Pause, Play } from "lucide-react";
import { SceneCaption } from "./SceneControls";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import r from "./EscrowRail.module.css";
import { dockTranslate, useDocks, usePhase } from "./useDocks";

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
    stopNotes: ["Temporary account", "Auto (Jupiter ready out of the box)"],
    chips: ["private note", "100 USDC", "SOL ≥ min out", "private note"],
    caption:
      "In this example a temporary account swaps 100 USDC for SOL. Audren checks your minimum and returns the proceeds to your vault. The app defaults to Auto across configured aggregators (using Jupiter out of the box).",
  },
  {
    id: "card-swap",
    tab: "Card swap",
    stops: ["Spending Card", "DEX aggregator"],
    stopNotes: ["One transaction", "Public trade"],
    chips: ["card balance", "20 USDC", "WSOL ≥ min out", "public or private note"],
    caption:
      "The card swaps 20 USDC in one transaction. The card balance and trade are public; proceeds can settle to a public token account or re-shield directly into a private vault note.",
  },
  {
    id: "lend",
    tab: "Lending market",
    stops: ["One-time escrow", "Lending pool"],
    stopNotes: ["Temporary account", "SDK example"],
    chips: ["private note", "100 USDC", "deposit token", "private note"],
    caption:
      "An app can supply 100 USDC to a lending market and return a receipt token to the vault. The supply amount and token are public. This is an SDK example.",
  },
  {
    id: "vault",
    tab: "Yield vault",
    stops: ["One-time escrow", "Yield vault"],
    stopNotes: ["Temporary account", "SDK example"],
    chips: ["private note", "100 USDC", "vault shares", "private note"],
    caption:
      "An app can deposit 100 USDC into a yield vault through a temporary account and return the shares as a private note. This is an SDK example.",
  },
  {
    id: "stake",
    tab: "Liquid staking",
    stops: ["One-time escrow", "LST route"],
    stopNotes: ["Temporary account", "WSOL to JitoSOL"],
    chips: ["private note", "2 WSOL", "JitoSOL", "private note"],
    caption:
      "Trade wrapped SOL for a liquid staking token such as JitoSOL. The amounts, tokens and timing remain public, and the output returns to the vault.",
  },
  {
    id: "custom",
    tab: "Custom program",
    stops: ["One-time escrow", "Solana program"],
    stopNotes: ["Temporary account", "Custom logic"],
    chips: ["private note", "100 USDC", "output token", "private note"],
    caption:
      "A developer can use a compatible Solana program to exchange tokens and return the output to the vault. The trade remains public.",
  },
];

const FLOW_MS = 9500;
const PHASE_TIMES = [700, 1900, 3100] as const;

export function EscrowRail({ selectedId, onSelect }: {
  selectedId?: string | null;
  onSelect?: (id: string) => void;
}) {
  const [viewRef, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: RAIL_FLOWS.length, durations: FLOW_MS, active: inView });
  const { select } = stepper;
  useEffect(() => {
    // Only a visitor's explicit choice should be shared. Auto-play stays local.
    const index = RAIL_FLOWS.findIndex((item) => item.id === selectedId);
    if (index >= 0) select(index);
  }, [selectedId, select]);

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
              onClick={() => {
                select(idx);
                onSelect?.(f.id);
              }}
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
            <span className={r.bandLabel}>{flow.id === "card-swap" ? "Public or Private" : "Private"}</span>
          </div>

          {[
            { title: flow.id === "card-swap" ? "Spending Card" : "Shared pool", note: flow.id === "card-swap" ? "Public balance" : "Your sealed note" },
            { title: flow.stops[0], note: flow.stopNotes[0] },
            { title: flow.stops[1], note: flow.stopNotes[1] },
            {
              title: flow.id === "card-swap" ? "Token account or Vault" : "Shared pool",
              note: flow.id === "card-swap" ? "Public or re-shielded note" : "New private note",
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
            key={flow.id}
            className={`${m.chip} ${r.chip}`}
            data-tone={flow.id === "card-swap" ? "public" : phase === 0 || phase === 3 ? "sealed" : "public"}
            style={dockTranslate(`n${phase}`)}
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
