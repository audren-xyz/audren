"use client";

import { ArrowRight } from "lucide-react";
import { SceneCaption, SceneControls } from "./SceneControls";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import h from "./HowScenes.module.css";
import { usePhase } from "./useDocks";

const PAYMENTS = [
  { payer: "Alice", amount: "500 USDC", note: "First contact · 1,166 B X-Wing channel setup", commitment: "0x34ec…291a" },
  { payer: "Alice", amount: "120 USDC", note: "Repeat contact · 55 B memo (reuses saved channel)", commitment: "0x2ee1…8d13" },
  { payer: "Carol", amount: "2 SOL", note: "Fresh sender · unique one-time owner", commitment: "0x9c40…2723" },
] as const;

const CAPTIONS = [
  "Illustrative walkthrough: Alice sends her first payment to your single aud1… address. Her wallet establishes an encrypted contact channel and blinds the note.",
  "When Alice pays you again, her wallet reuses that saved outgoing channel—skipping the 1,166-byte first-contact envelope and writing only a 55-byte memo (including an optional encrypted invoice reference). After a seed-only restore, her wallet finds this channel again when she pays the same address, if the first payment left her change. Otherwise the next payment is a first contact again.",
  "Carol pays the exact same aud1… address. Fresh randomness produces an unlinkable on-chain commitment.",
  "Your wallet scans compact on-chain pages directly from Solana RPC and recovers all three incoming payments from your recovery seed alone—even on a brand-new device.",
] as const;

const STEP_LABELS = ["First payment", "Repeat contact", "New sender", "You find all 3"] as const;
const STEP_MS = [7800, 8200, 7800, 8200] as const;
const PHASE_TIMES = [450, 1300] as const;

export function StealthDemo() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: 4, durations: STEP_MS, active: inView });
  const phase = usePhase(`stealth-${stepper.cycle}`, !stepper.running, PHASE_TIMES);
  const { step } = stepper;

  return (
    <div ref={ref} className={h.stealth}>
      <div className={h.stealthHead}>
        <h3>Three payments to one public address</h3>
        <span className={`${m.chip} ${h.addrChip}`} data-tone="key">
          aud1qy9j…psty2r
        </span>
      </div>

      <div className={h.stealthRows} aria-hidden="true">
        {PAYMENTS.map((p, idx) => {
          const state = idx < step || step === 3 ? "done" : idx === step ? "active" : "todo";
          const printed = state === "done" || (state === "active" && phase >= 2);
          return (
            <div key={`${p.payer}-${idx}`} className={h.stealthRow} data-state={state}>
              <span className={h.stealthPayer}>
                <span className={h.payerName}>{p.payer}</span>
                <span className={h.payerAmt}>sends {p.amount}</span>
              </span>
              <span className={h.mixer} data-on={state === "active" && phase >= 1 && phase < 2 ? "true" : "false"}>
                <span className={h.mixerTop}>{p.note}</span>
                <span className={h.mixerFn}>One-time stealth owner + blinding</span>
              </span>
              <ArrowRight size={14} className={h.stealthArrow} />
              <span className={h.ownerCell}>
                <span className={h.ownerLabel}>On-chain commitment</span>
                <span className={h.ownerHex} data-printed={printed ? "true" : "false"}>
                  {p.commitment}
                </span>
              </span>
              {step === 3 ? (
                <span className={`${m.stamp} ${m.stampOk} ${h.foundStamp}`} style={{ animationDelay: `${idx * 160}ms` }}>
                  yours
                </span>
              ) : null}
            </div>
          );
        })}
      </div>

      <SceneCaption texts={CAPTIONS} index={step} live={!stepper.playing} />

      <SceneControls
        steps={STEP_LABELS}
        step={step}
        playing={stepper.playing}
        running={stepper.running}
        duration={stepper.duration}
        cycle={stepper.cycle}
        onSelect={stepper.select}
        onTogglePlay={stepper.togglePlay}
        label="Stealth address and contact channel walkthrough"
      />
    </div>
  );
}
