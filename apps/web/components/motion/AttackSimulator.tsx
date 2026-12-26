"use client";

import { Check, Minus, Pause, Play, X } from "lucide-react";
import { useAutoStepper, useInView } from "./hooks";
import m from "./motion.module.css";
import h from "./HowScenes.module.css";
import { usePhase } from "./useDocks";

const CHECKS = [
  { id: "root", label: "Pool root matches dual-ring root history (>=168 appends)" },
  { id: "proof", label: "Zero-knowledge proof verifies ownership, value conservation & recipient binding" },
  { id: "nullifier", label: "Insert spent marks into Depth-30 nullifier tree (rejects double spends)" },
  { id: "defi", label: "Escrow / Card checks pass (minimum output, guard limits, one-time counter)" },
  { id: "settle", label: "Write fresh sealed notes onto compact ledger page" },
] as const;

interface Attempt {
  id: string;
  tab: string;
  failAt: number;
  skip: readonly number[];
  error?: string;
  verdict: string;
}

const ATTEMPTS: readonly Attempt[] = [
  {
    id: "honest",
    tab: "Honest private payment",
    failAt: -1,
    skip: [3],
    verdict:
      "Proof, spent marks, and recipient bindings all pass. Solana records the new sealed notes and Bob’s phone picks up +420 USDC via its 24-bit view tag.",
  },
  {
    id: "replay",
    tab: "Spend the same note twice",
    failAt: 2,
    skip: [3],
    error: "DoubleSpend · 7109",
    verdict:
      "The spend mark is already present in the Depth-30 indexed nullifier tree. The transaction rejects immediately and no duplicate funds can ever leave.",
  },
  {
    id: "inflate",
    tab: "Pay out more than the note holds",
    failAt: 1,
    skip: [3],
    error: "VerifierReject · 8xxx",
    verdict:
      "The zero-knowledge proof enforces strict 64-bit balance conservation across inputs, outputs, and fees. No forged proof can pass on-chain verification.",
  },
  {
    id: "tamper",
    tab: "Gateway swaps in its own recipient",
    failAt: 1,
    skip: [3],
    error: "VerifierReject / RelayerMismatch · 8xxx / 7131",
    verdict:
      "Your proof commits cryptographically to every output, destination, and gateway fee. Modifying a single byte in transit breaks verification.",
  },
  {
    id: "router",
    tab: "DeFi route returns less than promised",
    failAt: 3,
    skip: [],
    error: "SlippageExceeded · 7124",
    verdict:
      "Audren measures the exact vault balance delta after the external swap. Below your minimum output, the entire transaction reverts so your note stays untouched.",
  },
  {
    id: "card-replay",
    tab: "Replay a Spending Card tap",
    failAt: 3,
    skip: [0, 1, 2],
    error: "CardReplay · 7135",
    verdict:
      "Every Spending Card tap uses a strictly increasing one-time hash signature index (q = 0, 1, 2…). Replaying an already-used tap fails on-chain immediately.",
  },
];

const CHECK_MS = 580;
const PHASE_TIMES = CHECKS.map((_, idx) => 450 + idx * CHECK_MS);
const ATTEMPT_MS = 7600;

export function AttackSimulator() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: ATTEMPTS.length, durations: ATTEMPT_MS, active: inView });
  const attempt = ATTEMPTS[stepper.step] ?? ATTEMPTS[0];
  const evaluated = usePhase(`${attempt.id}-${stepper.cycle}`, !stepper.running, PHASE_TIMES);
  const lastCheck = attempt.failAt === -1 ? CHECKS.length - 1 : attempt.failAt;
  const finished = evaluated > lastCheck;

  return (
    <div ref={ref} className={h.attack}>
      <div className={h.attackPicker}>
        <div className={h.attackPickerHead}>
          <span>Illustrative on-chain check walkthrough</span>
          <button
            type="button"
            className={m.playBtn}
            onClick={stepper.togglePlay}
            aria-label={stepper.playing ? "Pause attack walkthrough" : "Play attack walkthrough"}
          >
            {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
          </button>
        </div>
        <div className={h.attackTabs} role="group" aria-label="Attack scenarios">
          {ATTEMPTS.map((a, idx) => (
            <button
              key={a.id}
              type="button"
              aria-pressed={idx === stepper.step}
              className={h.attackTab}
              data-selected={idx === stepper.step ? "true" : "false"}
              onClick={() => stepper.select(idx)}
            >
              <span className={h.attackTabDot} data-kind={a.failAt === -1 ? "ok" : "bad"} />
              {a.tab}
            </button>
          ))}
        </div>
      </div>

      <div className={h.attackRun} role="group" aria-label={attempt.tab}>
        <ol className={h.checkList}>
          {CHECKS.map((c, idx) => {
            const skipped = attempt.skip.includes(idx);
            let state: "pending" | "pass" | "fail" | "skip" | "unreached" = "pending";
            if (attempt.failAt !== -1 && idx > attempt.failAt) state = finished ? "unreached" : "pending";
            else if (idx < evaluated) state = skipped ? "skip" : idx === attempt.failAt ? "fail" : "pass";
            return (
              <li key={c.id} className={h.check} data-state={state}>
                <span className={h.checkIcon} aria-hidden="true">
                  {state === "pass" ? (
                    <Check size={11} />
                  ) : state === "fail" ? (
                    <X size={11} />
                  ) : state === "skip" ? (
                    <Minus size={11} />
                  ) : null}
                </span>
                <span className={h.checkLabel}>
                  {c.label}
                  {state === "skip" ? <span> · not used here</span> : null}
                </span>
              </li>
            );
          })}
        </ol>

        <p className={m.visuallyHidden} aria-live="polite">
          {!stepper.playing && finished
            ? `${attempt.failAt === -1 ? "Settled" : "Rejected"}${attempt.error ? `, ${attempt.error}` : ""}. ${attempt.verdict}`
            : ""}
        </p>
        <div className={h.verdict} data-show={finished ? "true" : "false"}>
          {finished ? (
            <>
              <span className={`${m.stamp} ${attempt.failAt === -1 ? m.stampOk : m.stampBad}`}>
                {attempt.failAt === -1 ? "Settled" : "Rejected"}
              </span>
              {attempt.error ? <code className={h.errCode}>{attempt.error}</code> : null}
              <p key={attempt.id} className={h.verdictText}>
                {attempt.verdict}
              </p>
            </>
          ) : (
            <span className={h.verdictWaiting}>Evaluating transaction checks…</span>
          )}
        </div>
      </div>
    </div>
  );
}
