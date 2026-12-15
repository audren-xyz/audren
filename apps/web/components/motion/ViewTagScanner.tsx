"use client";

import type { CSSProperties } from "react";
import { Check } from "lucide-react";
import { SceneCaption, SceneControls } from "./SceneControls";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import h from "./HowScenes.module.css";

const MEMOS = 80;
const MATCHES: Record<number, { amount: string; source: string }> = {
  23: { amount: "+500 USDC", source: "repeat channel · 13 B" },
  58: { amount: "+2 SOL", source: "self deposit · 21 B" },
};

const STEPS = [
  {
    label: "Fetch compact page",
    caption:
      "Your wallet fetches compact 10 KB ledger pages directly from any ordinary Solana RPC—no private backend or third-party indexer needed.",
  },
  {
    label: "Filter 24-bit tags",
    caption:
      "Each memo starts with a 3-byte (24-bit) view tag. Your device checks tags at wire speed, filtering out 99.999994% of strangers’ records before decrypting anything.",
  },
  {
    label: "Decrypt matches",
    caption:
      "Two tags match in this page. Your device opens those two encrypted memos locally using your viewing key and contact channels.",
  },
  {
    label: "Verify commitments",
    caption:
      "Before counting any balance, your wallet recomputes each commitment and confirms it matches the immutable on-chain record.",
  },
  {
    label: "Ready on any device",
    caption:
      "Checked against the spent-mark tree, your exact balance and contact channels are restored—even from scratch on a brand-new phone.",
  },
] as const;

const STEP_MS = [7500, 8600, 7500, 7500, 7500] as const;

export function ViewTagScanner() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: STEPS.length, durations: STEP_MS, active: inView });
  const step = stepper.step;
  const matchList = Object.entries(MATCHES);

  return (
    <div ref={ref} className={h.scanner}>
      <div className={h.scanGridWrap}>
        <div className={h.scanGridHead}>
          <span>CompactLedgerPage · 10,240 B · 24-bit view tags</span>
          <span className={h.scanLegend}>
            <span aria-hidden="true" data-kind="skip" /> skipped <span aria-hidden="true" data-kind="hit" />{" "}
            {step >= 3 ? "verified" : "candidate"}
          </span>
        </div>
        <div
          key={step <= 1 ? `grid-${stepper.cycle}` : "grid-settled"}
          className={h.scanGrid}
          data-step={step}
          data-running={stepper.running}
          aria-hidden="true"
        >
          {Array.from({ length: MEMOS }, (_, idx) => {
            const hit = idx in MATCHES;
            return (
              <span
                key={idx}
                className={h.memo}
                data-hit={hit ? "true" : "false"}
                style={{ "--i": idx, "--row": Math.floor(idx / 12) } as CSSProperties}
              >
                {hit && step >= 3 ? <Check size={10} /> : null}
              </span>
            );
          })}
        </div>
      </div>

      <div className={h.scanSide}>
        <ol className={h.scanSteps}>
          {STEPS.map((s, idx) => (
            <li key={s.label} data-state={idx < step ? "done" : idx === step ? "active" : "todo"}>
              <span className={h.scanStepNum}>{idx < step ? <Check size={11} /> : idx + 1}</span>
              {s.label}
            </li>
          ))}
        </ol>

        <div className={h.found} data-show={step >= 2 ? "true" : "false"}>
          {matchList.map(([idx, note]) => (
            <div key={idx} className={h.foundRow}>
              <span className={h.foundAmt}>{note.amount}</span>
              <span className={h.foundSrc}>{note.source}</span>
              {step >= 3 ? <span className={`${m.stamp} ${m.stampOk}`}>matches chain</span> : null}
            </div>
          ))}
        </div>

        <p className={h.scanTally}>
          {step >= 2 ? (
            <>
              <span>80</span> records checked · <span>78</span> skipped in microseconds · <span>2</span> opened
            </>
          ) : step === 1 ? (
            "Filtering 24-bit view tags…"
          ) : (
            "Reading compact page directly from Solana…"
          )}
        </p>
      </div>

      <div className={h.scanFoot}>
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
          label="Wallet scanning walkthrough"
        />
      </div>
    </div>
  );
}
