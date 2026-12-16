"use client";

import { KeyRound, Lock } from "lucide-react";
import { SceneCaption, SceneControls } from "./SceneControls";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import x from "./SubScenes.module.css";
import { dockStyle, useDocks, usePhase } from "./useDocks";

const ZONES = [
  {
    id: "device",
    kicker: "Your device",
    title: "Vault & Spending Card",
    items: [
      "Derives Vault & Card keys from one seed",
      "Scans compact pages & decrypts memos",
      "Builds PQ proofs locally (0 B setup)",
    ],
    foot: "Your spending keys never leave your device.",
  },
  {
    id: "infra",
    kicker: "Replaceable network",
    title: "RPC & optional Gateway",
    items: [
      "RPC serves public compact ledger pages",
      "Gateway relays proofs & pays SOL fees",
      "Zero custody, zero database, replaceable anytime",
    ],
    foot: "Run your own Cloudflare Gateway in one click.",
  },
  {
    id: "chain",
    kicker: "Public on Solana",
    title: "Immutable settlement",
    items: [
      "PQ proof verification & spent marks",
      "Sealed commitments & 13–21 B memos",
      "Fee mint/amount public if token relay fee > 0; deposit/exit/Card/DeFi public",
    ],
    foot: "Direct & sponsored sends hide asset; token-fee sends expose fee mint/amount.",
  },
] as const;

const STEPS = [
  {
    label: "Derive locally",
    focus: "device",
    caption:
      "One 32-byte seed deterministically derives your Vault spending key, viewing key, post-quantum encryption keys, and Everyday Spending Cards.",
  },
  {
    label: "Sync directly",
    focus: "infra",
    caption:
      "Your device reads compact 10 KB ledger pages directly from Solana RPC and filters them locally with 24-bit view tags.",
  },
  {
    label: "Prove or tap",
    focus: "infra",
    caption:
      "Send a post-quantum Vault proof or a 1-TX Spending Card signature directly or via any Gateway. Gateways cannot redirect outputs or spend your funds.",
  },
  {
    label: "Settle on Solana",
    focus: "chain",
    caption:
      "Solana verifies the proof or one-time card counter, records spent marks, and writes sealed notes. Private payments hide sender note, recipient, and transfer amount; token relay fees, deposits, exits, Card taps, DeFi amounts, and timing remain public.",
  },
] as const;

const PHASE_TIMES = [550, 2250] as const;

export function DataBoundaryMap() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: STEPS.length, durations: 7500, active: inView });
  const step = stepper.step;
  const current = STEPS[step] ?? STEPS[0];
  const phase = usePhase(`map-${stepper.cycle}`, !stepper.running, PHASE_TIMES);
  const stageRef = useDocks<HTMLDivElement>(`${step}-${phase}`);

  let packet: { label: string; at: string; tone: "proof" | "public" } | null = null;
  if (step === 1) packet = { label: "compact pages", at: phase >= 1 ? "infra" : "device", tone: "public" };
  if (step === 2) {
    packet = {
      label: phase >= 2 ? "settled tx" : "PQ proof / tap",
      at: phase >= 2 ? "chain" : phase >= 1 ? "infra" : "device",
      tone: "proof",
    };
  }

  return (
    <div ref={ref} className={x.boundary}>
      <div ref={stageRef} className={x.boundaryStage} data-running={stepper.running}>
        {ZONES.map((zone) => (
          <div
            key={zone.id}
            className={x.zone}
            data-zone={zone.id}
            data-focus={(packet?.at ?? current.focus) === zone.id ? "true" : "false"}
          >
            <span className={x.zoneKicker}>{zone.kicker}</span>
            <span className={x.zoneTitle}>{zone.title}</span>
            <ul className={x.zoneItems}>
              {zone.items.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
            {zone.id === "device" ? (
              <span
                className={`${m.chip} ${x.zoneKey}`}
                data-tone="key"
                data-focus={step === 0 ? "true" : "false"}
                aria-hidden="true"
              >
                <KeyRound size={11} /> keys stay here <Lock size={10} />
              </span>
            ) : zone.id === "infra" ? (
              <span className={`${m.chip} ${x.zoneKey}`} data-tone="fee" aria-hidden="true">
                non-custodial relay
              </span>
            ) : (
              <span className={`${m.chip} ${x.zoneKey}`} data-tone="public" aria-hidden="true">
                public ledger record
              </span>
            )}
            <span className={x.zoneFoot}>{zone.foot}</span>
            <span className={x.zoneDock} data-dock={zone.id} />
          </div>
        ))}
        {packet ? (
          <span
            key={`pkt-${step}-${stepper.cycle}`}
            className={`${m.chip} ${x.zonePacket}`}
            data-tone={packet.tone}
            style={dockStyle(packet.at)}
            aria-hidden="true"
          >
            {packet.label}
          </span>
        ) : null}
      </div>

      <SceneCaption texts={STEPS.map((s) => s.caption)} index={step} live={!stepper.playing} />

      <SceneControls
        steps={STEPS.map((s) => s.label)}
        step={step}
        playing={stepper.playing}
        running={stepper.running}
        duration={stepper.duration}
        cycle={stepper.cycle}
        onSelect={stepper.select}
        onTogglePlay={stepper.togglePlay}
        label="Data boundary walkthrough"
      />
    </div>
  );
}
