"use client";

import { type ComponentProps, useEffect, useSyncExternalStore } from "react";
import NextLink, { useLinkStatus } from "next/link";
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  KeyRound,
  Lock,
  Loader2,
  Pause,
  Play,
  ArrowDown,
  ShieldCheck,
} from "lucide-react";
import { selectTabWithKey } from "./tabKeys";
import { PaymentReceipt } from "./PaymentReceipt";
import { exampleRoute, sampleHref, type FeeRoute } from "@/lib/payment-example";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { EscrowRail } from "@/components/motion/EscrowRail";
import { PoolScene, poolSceneCaption, type PoolCaseId } from "@/components/motion/PoolScene";
import { SceneCaption, StepButton } from "@/components/motion/SceneControls";
import { useAutoStepper, useInView } from "@/components/motion/hooks";
import m from "@/components/motion/motion.module.css";
import { AUDREN } from "@/lib/protocol";
import styles from "./LandingExperience.module.css";

function linkedSection() {
  const id = window.location.hash.slice(1);
  if (id === "main") return document.getElementById("promise");
  return id === "getting-started" || id === "use-cases" || id === "security" ? document.getElementById(id) : null;
}

function focusSection(id: "getting-started" | "use-cases" | "security") {
  const heading = document.getElementById(id);
  heading?.focus({ preventScroll: true });
  // Next only scrolls for a new fragment. Repeat visits should still reveal the heading.
  if (window.location.hash === `#${id}`) heading?.scrollIntoView({ behavior: "instant" });
}

// A stale fragment can override the saved scroll position on Back.
function keepReturnPosition() {
  const heading = linkedSection();
  if (!heading) return;
  const { top, bottom } = heading.getBoundingClientRect();
  if (bottom < 0 || top > window.innerHeight) {
    window.history.replaceState({ audrenStep: window.history.state?.audrenStep }, "", window.location.pathname + window.location.search);
  }
}

function Link({ onNavigate = keepReturnPosition, ...props }: ComponentProps<typeof NextLink>) {
  return (
    <NextLink
      {...props}
      onNavigate={(event) => {
        const origin = document.activeElement;
        const index = origin instanceof HTMLAnchorElement && origin.matches(":focus-visible")
          ? Array.from(document.querySelectorAll("main a")).indexOf(origin)
          : -1;
        onNavigate(event);
        if (index >= 0 || window.history.state?.audrenLink != null) {
          window.history.replaceState({ ...window.history.state, audrenLink: index }, "");
        }
      }}
    />
  );
}

// Keep an in-view section link in place when the hero switches between one
// and two columns. WebKit reports the change before it finishes layout.
function useSectionPosition() {
  useEffect(() => {
    const visible = new Set<Element>();
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target);
        else visible.delete(entry.target);
      }
    });
    document.querySelectorAll("main h2[id]").forEach((heading) => observer.observe(heading));
    const orientation = window.matchMedia("(orientation: landscape)");
    let frame = 0;

    // A shared link initially renders the default example. WebKit keeps the
    // original scroll offset when the chosen example changes height on hydration.
    const initial = linkedSection();
    if (initial && window.location.search) {
      const top = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop);
      const start = window.scrollY;
      if (Math.abs(initial.getBoundingClientRect().top - top) < 2) {
        frame = requestAnimationFrame(() => {
          if (window.scrollY === start) initial.scrollIntoView({ behavior: "instant" });
        });
      }
    }

    function reposition() {
      const target = linkedSection();
      if (!target || !visible.has(target)) return;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        frame = requestAnimationFrame(() => target.scrollIntoView({ behavior: "instant" }));
      });
    }
    // Back can restore the scroll offset while leaving focus on the page we left.
    // Wait for the selected walkthrough to render before looking up the keyboard link.
    let focusFrame = 0;
    function restoreFocus() {
      const index = window.history.state?.audrenLink;
      cancelAnimationFrame(focusFrame);
      focusFrame = requestAnimationFrame(() => {
        if (Number.isInteger(index) && index >= 0) {
          const link = document.querySelectorAll<HTMLAnchorElement>("main a")[index];
          link?.focus({ preventScroll: true });
        } else if (document.activeElement?.id === "main") {
          // Back from the logo can leave the tab order at the top of the page.
          linkedSection()?.focus({ preventScroll: true });
        }
      });
    }
    restoreFocus();
    window.addEventListener("popstate", restoreFocus);
    orientation.addEventListener("change", reposition);
    return () => {
      observer.disconnect();
      window.removeEventListener("popstate", restoreFocus);
      cancelAnimationFrame(focusFrame);
      orientation.removeEventListener("change", reposition);
      cancelAnimationFrame(frame);
    };
  }, []);
}

function SamplePaymentLabel() {
  const { pending } = useLinkStatus();
  return (
    <>
      Try a payment
      {pending ? <Loader2 size={16} className="motion-safe:animate-spin" aria-label="Opening sample" /> : <ArrowRight size={16} aria-hidden="true" />}
    </>
  );
}

interface ProtocolStep {
  phase: string;
  headline: string;
  detail: string;
}

interface PoolCase {
  id: PoolCaseId;
  tab: string;
  stageMeta: string;
  title: string;
  detail: string;
  steps: readonly [ProtocolStep, ProtocolStep, ProtocolStep];
  resultText?: string;
  hiddenLabel: string;
  publicLabel: string;
  txHref: string;
  txLabel: string;
  tone: "pool" | "exit" | "receipt";
}

const HOLDINGS_SCENARIOS = [
  {
    id: "receipt",
    chip: "One payment",
    vault: "30 USDC paid + 9 other transfers",
    question: "Can my accountant verify one payment without seeing my other transactions?",
    claim: "One verified 30 USDC payment",
    detail:
      "A single-payment view key lets your accountant check the token and amount against Solana. Your other nine transfers and vault balance stay private.",
    ctaHref: "/demo/?mode=permissions&view=share",
    ctaLabel: "Share a payment receipt",
  },
  {
    id: "bundle",
    chip: "Audit bundle",
    vault: "3 Q4 invoices out of 40 transfers",
    question: "Can I prove only the payments from one client or tax quarter?",
    claim: "3 verified receipts & exact total",
    detail:
      "Choose the three payments to include. The auditor checks each receipt against Solana and can confirm the total without seeing the other 37 transfers.",
    ctaHref: "/demo/?mode=permissions&view=share",
    ctaLabel: "Create an audit bundle",
  },
  {
    id: "vip-sol",
    chip: "20 SOL minimum",
    vault: "42.8 SOL",
    question: "Do I meet the 20 SOL minimum for this group?",
    claim: "At least 20 SOL (unspent)",
    detail:
      "The group can check the minimum without learning your wallet address or your exact balance. You keep the funds.",
    ctaHref: "/demo/?mode=permissions&view=balance&sample=vip-sol",
    ctaLabel: "Set up a balance proof",
  },
  {
    id: "otc-usdc",
    chip: "10k USDC minimum",
    vault: "18,400 USDC",
    question: "Can a trading desk check my minimum once a day for a month?",
    claim: "At least 10,000 USDC (daily for 30 days)",
    detail:
      "Choose a recipient, purpose and time limit for the check. The verifier must enforce the expiry. A saved proof can still show what you held then.",
    ctaHref: "/demo/?mode=permissions&view=balance&sample=otc-usdc",
    ctaLabel: "Set up a balance proof",
  },
  {
    id: "watch-only",
    chip: "Watch-only keys",
    vault: "Incoming sales and vault history",
    question: "Can a checkout system see new payments without being able to spend?",
    claim: "Incoming payments or vault history",
    detail:
      "Choose an incoming-only key for checkout or a full viewing key for vault history. Neither can spend. Swap outputs and refunds appear as hints, excluded from the balance.",
    ctaHref: "/demo/?mode=permissions&view=verify#receipt-check",
    ctaLabel: "Open the verifier",
  },
] as const;

const POOL_CASES: readonly PoolCase[] = [
  {
    id: "pay",
    tab: "Pay someone",
    stageMeta: "Example · Private payment",
    title: "Send Bob 30 USDC.",
    detail:
      "Alice’s 50 USDC deposit is public. She pays Bob’s Audren address from her vault.",
    steps: [
      { phase: "Select", headline: "50 USDC", detail: "One private note" },
      { phase: "Prove", headline: "Local proof", detail: "Generated on device" },
      { phase: "Settle", headline: "Bob gets 30", detail: "20 USDC in change" },
    ],
    hiddenLabel: "Bob’s address, the payment amount, Alice’s change and the memo",
    publicLabel: "A spent marker and two sealed notes.",
    txHref: sampleHref(),
    txLabel: "Try this sample payment",
    tone: "pool",
  },
  {
    id: "card",
    tab: "Spending Card",
    stageMeta: "Example · 5 USDC at checkout",
    title: "Buy a coffee with a Spending Card.",
    detail:
      "Set aside 50 USDC from your vault. Pay a participating shop 5 USDC in a single Solana transaction. The card balance and purchase are public.",
    steps: [
      { phase: "Load", headline: "50 USDC", detail: "Funded from Vault" },
      { phase: "Tap", headline: "Pay 5 USDC", detail: "One transaction" },
      { phase: "Recover", headline: "45 USDC left", detail: "Reclaim with seed" },
    ],
    resultText:
      "If you lose the device, use your recovery seed to reclaim the remaining funds and excess rent.",
    hiddenLabel: "Your vault balance and other private notes",
    publicLabel: "The card balance, merchant, amount, token, fee and return wallet",
    txHref: "/demo/?tab=card#actions",
    txLabel: "Open Spending Card in app",
    tone: "pool",
  },
  {
    id: "swap",
    tab: "Swap tokens",
    stageMeta: "Escrow swap · Private WSOL to Private JitoSOL",
    title: "Swap through an isolated escrow.",
    detail:
      "Choose a minimum amount to receive. A temporary account trades just the tokens you set aside. The proceeds return to your vault.",
    steps: [
      { phase: "Fund", headline: "Move 1 WSOL", detail: "Into one-time escrow" },
      { phase: "Trade", headline: "Swap publicly", detail: "Strict min output" },
      { phase: "Return", headline: "Receive JitoSOL", detail: "Fresh private note" },
    ],
    resultText:
      "A single-step swap cancels if the price misses your minimum. If a two-step swap expires, a refund returns the funds to your vault.",
    hiddenLabel: "The source note and who controls the new note",
    publicLabel: "One-time escrow account, DeFi router, tokens, traded amounts, timing, fee payer, and any relay fee",
    txHref: "/how-it-works/#defi",
    txLabel: "Explore the swap process",
    tone: "pool",
  },
  {
    id: "withdraw",
    tab: "Withdraw",
    stageMeta: "Full exit · Native SOL (illustrative 1.25 SOL)",
    title: "Send SOL to a fresh wallet.",
    detail:
      "Withdraw to a Solana address, even a new wallet with no SOL. Pay the network fee yourself or use a gateway that charges a quoted fee.",
    steps: [
      { phase: "Prove", headline: "Spend 1.25 SOL", detail: "Full note balance" },
      { phase: "Settle", headline: "Unwrap & pay", detail: "Direct or relayed" },
      { phase: "Receive", headline: "Native SOL", detail: "Public payout" },
    ],
    resultText:
      "A full withdrawal spends the entire note. Withdrawal limits and emergency pauses can restrict access.",
    hiddenLabel: "The link to the private note you spent",
    publicLabel: "Destination wallet, token, amount, fee payer, and any gateway fee",
    txHref: "/demo/?tab=exit#actions",
    txLabel: "Open withdrawals",
    tone: "exit",
  },
  {
    id: "receipt",
    tab: "Prove holdings",
    stageMeta: "Offline balance proof · 20 SOL minimum (illustrative)",
    title: "Prove a minimum balance.",
    detail:
      "Show a group you hold at least 20 SOL. The group can check the proof against Solana without learning your full balance.",
    steps: [
      { phase: "Choose", headline: "At least 20 SOL", detail: "Recipient & expiry bound" },
      { phase: "Check", headline: "Read Solana", detail: "Live pool & clock" },
      { phase: "Result", headline: "Minimum met", detail: "Zero on-chain tx" },
    ],
    resultText:
      "No funds move. Verifiers must enforce expiry and single use. A saved copy can still prove what you held at that time.",
    hiddenLabel: "Spending key, wallet address, exact balance, and unrelated notes",
    publicLabel: "Asset, minimum threshold, bound recipient/purpose/expiry, and live unspent status",
    txHref: "/demo/?mode=permissions&view=balance&sample=vip-sol",
    txLabel: "Set up a balance proof",
    tone: "receipt",
  },
];

function paymentExample(item: PoolCase, route: FeeRoute): PoolCase {
  return {
    ...item,
    stageMeta: `Select a step · ${route.label}`,
    txHref: sampleHref(route),
    publicLabel: `${item.publicLabel} ${route.note}`,
    steps: route.id === "token"
      ? [item.steps[0], item.steps[1], { ...item.steps[2], detail: "20 USDC before fees" }]
      : item.steps,
    resultText: route.id === "token"
      ? "Bob gets 30 USDC. Alice keeps 20 USDC minus the gateway’s quoted fee."
      : "Bob gets 30 USDC. Alice keeps 20 USDC in her vault.",
  };
}

const PAYMENT_STEP_MS = [4700, 5600, 6600] as const;
const TRACE_STEP_MS = [8400, 8800, 9600] as const;

function ProtocolTracePanel({
  activeCase,
  paysTokenFee,
}: {
  activeCase: PoolCase;
  paysTokenFee: boolean;
}) {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({
    count: 3,
    durations: activeCase.id === "pay" ? PAYMENT_STEP_MS : TRACE_STEP_MS,
    active: inView,
    resetKey: activeCase.id,
  });
  const selectStep = stepper.select;
  useEffect(() => {
    const saved = window.history.state?.audrenStep;
    if (saved?.example === activeCase.id && Number.isInteger(saved.index) && saved.index >= 0 && saved.index < 3) {
      selectStep(saved.index);
    }
  }, [activeCase.id, selectStep]);

  function rememberStep(index: number | null) {
    const audrenStep = index === null ? null : { example: activeCase.id, index };
    window.history.replaceState({ ...window.history.state, audrenStep }, "");
  }

  const toneClass =
    activeCase.tone === "exit"
      ? styles.traceExit
      : activeCase.tone === "receipt"
        ? styles.traceReceipt
        : "";

  return (
    <div ref={ref} className={`${styles.tracePanel} ${toneClass}`}>
      <div className={styles.traceMetaRow}>
        <p className={styles.traceMeta}>{activeCase.stageMeta}</p>
        <button
          type="button"
          className={m.playBtn}
          onClick={() => {
            rememberStep(stepper.playing ? stepper.step : null);
            stepper.togglePlay();
          }}
          aria-label={stepper.playing ? "Pause walkthrough" : "Play walkthrough"}
        >
          {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
        </button>
      </div>

      <ol className={styles.traceSteps} aria-label="Steps in this flow">
        {activeCase.steps.map((step, index) => (
          <li key={step.phase} className={styles.traceStep}>
            <StepButton
              idx={index}
              step={stepper.step}
              text={step.headline}
              playing={stepper.playing}
              running={stepper.running}
              duration={stepper.duration}
              cycle={stepper.cycle}
              onSelect={(index) => {
                rememberStep(index);
                selectStep(index);
              }}
              className={styles.traceStepBtn}
            >
              <span className={styles.tracePhase}>
                {index + 1}. {step.phase}
              </span>
              <span className={styles.traceHeadline}>{step.headline}</span>
              <span className={styles.traceDetail}>{step.detail}</span>
            </StepButton>
          </li>
        ))}
      </ol>

      <PoolScene
        caseId={activeCase.id}
        paysTokenFee={paysTokenFee}
        step={stepper.step}
        cycle={stepper.cycle}
        reduced={!stepper.running}
      />

      <SceneCaption
        key={activeCase.id}
        className={styles.traceCaption}
        texts={[0, 1, 2].map((idx) => poolSceneCaption(activeCase.id, idx))}
        index={stepper.step}
        live={!stepper.playing}
      />
    </div>
  );
}

const HANDOFF_STEPS = ["Prove", "Send", "Membership", "Conservation", "Nullifier", "Accepted"] as const;
const HANDOFF_MS = [1700, 1300, 950, 950, 950, 3200] as const;
const CHAIN_CHECKS = [
  "Checks that the note belongs to the pool",
  "Checks that payments, change and fees add up",
  "Records the spend so the note cannot be reused",
] as const;

function ProofHandoff({ sandboxHref }: { sandboxHref: string }) {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: HANDOFF_STEPS.length, durations: HANDOFF_MS, active: inView });
  const step = stepper.reduced ? HANDOFF_STEPS.length - 1 : stepper.step;

  return (
    <div ref={ref} className={styles.mechanism} data-step={step} data-running={stepper.running}>
      <article className={styles.device}>
        <h3>On your device</h3>
        <p>
          Your wallet reads the pool directly from Solana and builds a proof locally. Your spending key stays on your device.
        </p>
        <div className={styles.deviceWork} aria-hidden="true">
          <span className={`${m.chip} ${styles.deviceKey}`} data-tone="key">
            <KeyRound size={11} /> spend key <Lock size={10} />
          </span>
          <span className={styles.proveTrack}>
            <span
              key={step === 0 ? `prove-${stepper.cycle}` : "proved"}
              className={styles.proveFill}
              data-state={step === 0 ? "proving" : "done"}
            />
          </span>
          <span className={styles.proveLabel}>{step === 0 ? "Generating proof…" : "Proof ready · key stays local"}</span>
        </div>
        <span className={styles.deviceMeta}>
          One recovery seed restores your spendable Vault balances &amp; Card reclaim rights; an encrypted backup also
          saves outgoing contact channels and local Card counters.
        </span>
      </article>

      <div className={styles.proofLink} aria-hidden="true">
        <span className={styles.proofLinkLabel}>Private proof</span>
        <span className={styles.proofTrack}>
          <span
            key={step === 1 ? `send-${stepper.cycle}` : "rest"}
            className={styles.proofPacket}
            data-state={step < 1 ? "waiting" : step === 1 ? "sending" : "arrived"}
          />
          <ArrowRight size={16} className={styles.proofArrow} />
        </span>
        <span className={styles.proofLinkSub}>No setup file</span>
      </div>

      <article className={styles.chain}>
        <h3>Verified on Solana</h3>
        <ul>
          {CHAIN_CHECKS.map((check, idx) => (
            <li key={check} data-state={step >= idx + 2 ? "ok" : "pending"}>
              <span className={styles.checkMark} aria-hidden="true">
                <Check size={11} />
              </span>
              {check}
            </li>
          ))}
        </ul>
        <div className={styles.chainVerdict}>
          {step >= 5 ? (
            <span className={`${m.stamp} ${m.stampOk}`} aria-hidden="true">
              Example accepted
            </span>
          ) : (
            <span className={styles.chainWaiting} aria-hidden="true">
              {step < 2 ? "Waiting for proof" : "Checking…"}
            </span>
          )}
          <button
            type="button"
            className={styles.handoffToggle}
            onClick={stepper.togglePlay}
            aria-label={stepper.playing ? "Pause proof animation" : "Play proof animation"}
          >
            {stepper.playing ? <Pause size={12} aria-hidden="true" /> : <Play size={12} aria-hidden="true" />}
          </button>
        </div>
        <div className={styles.vaultLinks}>
          <Link href={sandboxHref}>
            Try a sample proof <ArrowRight size={13} />
          </Link>
          <Link href="/architecture/">
            Read the specification <ArrowRight size={13} />
          </Link>
        </div>
      </article>
    </div>
  );
}

// Keep the selected examples in this history entry. Returning from the app restores
// the visitor’s place without persisting any preferences in browser storage.
function subscribeToHistory(update: () => void) {
  window.addEventListener("popstate", update);
  window.addEventListener("audren:example", update);
  return () => {
    window.removeEventListener("popstate", update);
    window.removeEventListener("audren:example", update);
  };
}

function chooseExample(param: string, id: string) {
  const url = new URL(window.location.href);
  url.searchParams.set(param, id);
  const audrenStep = param === "example" ? null : window.history.state?.audrenStep;
  window.history.replaceState({ audrenStep }, "", url);
  window.dispatchEvent(new Event("audren:example"));
}

export function LandingExperience() {
  useSectionPosition();
  const search = useSyncExternalStore(subscribeToHistory, () => window.location.search, () => "");
  const params = new URLSearchParams(search);
  const activeIdx = Math.max(0, POOL_CASES.findIndex(({ id }) => id === params.get("example")));
  const scenarioIdx = Math.max(0, HOLDINGS_SCENARIOS.findIndex(({ id }) => id === params.get("disclosure")));
  const feeRoute = exampleRoute(params.get("fee"));
  const sandboxHref = sampleHref(feeRoute);
  const selectedCase = POOL_CASES[activeIdx];
  const current = selectedCase.id === "pay" ? paymentExample(selectedCase, feeRoute) : selectedCase;
  const scenario = HOLDINGS_SCENARIOS[scenarioIdx];
  const stepsParams = new URLSearchParams(search);
  if (selectedCase.id !== "pay") stepsParams.set("example", "pay");
  const stepsHref = `${stepsParams.size ? `?${stepsParams}` : ""}#use-cases`;

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="home" sandboxHref={sandboxHref} />
      <main id="main" tabIndex={-1}>
        <section aria-labelledby="promise">
          <div className={`container ${styles.hero}`}>
            <div className={styles.heroCopy}>
              <h1 id="promise">Private payments on Solana.</h1>
              <p>Send SOL or tokens from your Audren vault. Keep the recipient’s address and the amount private.</p>
              <div className={styles.actions}>
                <Link href={sandboxHref} className="btn-ink" prefetch={false}>
                  <SamplePaymentLabel />
                </Link>
                <Link
                  prefetch={false}
                  href={stepsHref}
                  className={styles.textLink}
                  onNavigate={() => {
                    if (selectedCase.id !== "pay") chooseExample("example", "pay");
                    focusSection("use-cases");
                  }}
                >
                  See the steps <ArrowDown size={15} aria-hidden="true" />
                </Link>
              </div>
              <span className={styles.sandboxNote}>Sample funds only. No wallet needed.</span>
              <p className={styles.heroBoundary}>
                <Link
                  prefetch={false}
                  href={`${search}#getting-started`}
                  onNavigate={() => focusSection("getting-started")}
                >
                  Setup &amp; fees
                </Link>
                <Link
                  prefetch={false}
                  href={`${search}#security`}
                  onNavigate={() => focusSection("security")}
                >
                  Not yet audited
                </Link>
                <Link prefetch={false} href="/faq/#recovery">Recovery guide</Link>
              </p>
            </div>
            <PaymentReceipt route={feeRoute} onChange={(id) => chooseExample("fee", id)} />
          </div>
        </section>

        <section className={styles.assetBand} aria-label="Using Audren">
          <div className={`container ${styles.assetBandInner}`}>
            <div>
              <h2 id="getting-started" tabIndex={-1}>How do I start?</h2>
              <p>Save your vault’s recovery seed offline. Deposit SOL, SPL tokens or compatible Token-2022 assets from a Solana wallet. Pay Bob’s Audren address. If he has no wallet, send him a <Link prefetch={false} href="/demo/?tab=links#actions">Claim Link</Link> privately.</p>
            </div>
            <div>
              <h2>What does it cost?</h2>
              <p>Pay directly in SOL or use a gateway. On Dec 22, 2026, one gateway quoted about 0.22 USDC for a first send and 0.04 USDC for a repeat. <Link prefetch={false} href="/faq/#costs">How fees work</Link></p>
            </div>
            <div>
              <h2>What stays public?</h2>
              <p>Deposits, withdrawals, card payments and trades are public. Timing and matching amounts can link activity. <Link prefetch={false} href="/compare/">Compare privacy tools</Link></p>
            </div>
          </div>
        </section>

        {/* FIVE THINGS YOU CAN DO */}
        <section aria-labelledby="use-cases">
          <div className={`container ${styles.lifeSection}`}>
            <div className={styles.sectionIntro}>
              <h2 id="use-cases" tabIndex={-1}>Inside a private payment.</h2>
              <p>
                Your vault stores funds as private notes. Each note can be spent once.
              </p>
            </div>

            <div className={styles.usecaseNav} role="tablist" aria-label="What you can do with Audren">
              {POOL_CASES.map((item, idx) => (
                <button
                  key={item.id}
                  id={`ring-tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={activeIdx === idx}
                  aria-controls="ring-tabpanel"
                  tabIndex={activeIdx === idx ? 0 : -1}
                  onClick={() => chooseExample("example", item.id)}
                  onKeyDown={selectTabWithKey}
                  className={activeIdx === idx ? styles.selected : ""}
                >
                  {item.tab}
                </button>
              ))}
            </div>

            <div
              id="ring-tabpanel"
              role="tabpanel"
              aria-labelledby={`ring-tab-${current.id}`}
              className={styles.scenario}
            >
              <div className={styles.scenarioCopy}>
                <h3>{current.title}</h3>
                <p>{current.detail}</p>
                <div className={styles.scenarioControls}>
                  <Link className={styles.txActionLink} href={current.txHref}>
                    {current.txLabel} <ArrowRight size={14} />
                  </Link>
                  {current.id === "pay" && (
                    <Link
                      className={styles.txActionLink}
                      href={`${search}#getting-started`}
                      prefetch={false}
                      onNavigate={() => focusSection("getting-started")}
                    >
                      Setup &amp; fees
                    </Link>
                  )}
                </div>
              </div>

              <ProtocolTracePanel activeCase={current} paysTokenFee={feeRoute.id === "token"} />
              <div className={styles.traceFooter}>
                <p className={styles.traceResult}>{current.resultText}</p>
                <dl className={styles.boundaryLedger}>
                  <div>
                    <dt>Stays private</dt>
                    <dd>{current.hiddenLabel}</dd>
                  </div>
                  <div>
                    <dt>{current.tone === "receipt" ? "Shared with verifier" : "Visible on Solana"}</dt>
                    <dd>{current.publicLabel}</dd>
                  </div>
                </dl>
              </div>
            </div>

            <p className={styles.editorialNote}>
              <span className={styles.noteLead}>Timing still matters.</span>{" "}
              Depositing and withdrawing the same amount seconds apart can suggest a link. An RPC provider may also see your IP address or a recipient lookup. <Link href="/privacy/">Privacy details</Link>
            </p>
          </div>
        </section>

        {/* PROVE & AUDIT SPOTLIGHT */}
        <section className={styles.holdingsSection} id="prove-holdings">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>Share just the receipt you need.</h2>
              <p>
                Your accountant can verify one payment without seeing the rest of your vault. Choose what to share.
                The check requires no Solana transaction.
              </p>
            </div>

            <div className={styles.holdingsPresets} role="tablist" aria-label="Selective disclosure and viewing key examples">
              {HOLDINGS_SCENARIOS.map((item, idx) => (
                <button
                  key={item.id}
                  id={`holdings-tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={scenarioIdx === idx}
                  aria-controls="holdings-tabpanel"
                  tabIndex={scenarioIdx === idx ? 0 : -1}
                  className={styles.holdingsPresetBtn}
                  onClick={() => chooseExample("disclosure", item.id)}
                  onKeyDown={selectTabWithKey}
                >
                  {item.chip}
                </button>
              ))}
            </div>

            <div
              id="holdings-tabpanel"
              role="tabpanel"
              aria-labelledby={`holdings-tab-${scenario.id}`}
              className={styles.holdingsSplit}
            >
              <article className={styles.holdingsCardPrivate}>
                <span className={styles.holdingsBadge}>
                  <Lock size={14} aria-hidden="true" /> Example vault
                </span>
                <h3>{scenario.vault}</h3>
                <p className={styles.holdingsDesc}>{scenario.question}</p>
              </article>
              <article className={styles.holdingsCardPublic}>
                <span className={`${styles.holdingsBadge} ${styles.holdingsBadgeVerified}`}>
                  <ShieldCheck size={15} aria-hidden="true" /> What the auditor or verifier learns
                </span>
                <h3>{scenario.claim}</h3>
                <p className={styles.holdingsDesc}>{scenario.detail}</p>
              </article>
            </div>

            <div className={styles.holdingsActions}>
              <Link href={scenario.ctaHref} className="btn-paper">
                {scenario.ctaLabel} <ArrowRight size={15} />
              </Link>
              {scenario.id !== "watch-only" && (
                <Link href="/demo/?mode=permissions&view=verify#receipt-check" className={styles.holdingsDarkLink}>
                  Verify without a wallet
                </Link>
              )}
            </div>
            <p className={styles.holdingsNote}>
              For a one-time check, share a receipt or a time-limited proof. Watch-only keys give ongoing access.
            </p>
          </div>
        </section>

        <section aria-labelledby="security">
          <div className={`container ${styles.fundingGrid}`}>
            <div>
              <h2 id="security" tabIndex={-1}>Before you use real funds.</h2>
              <p>
                Audren has not yet had an independent audit. Try the sample first.
                If you open a live vault, save your recovery seed offline before depositing.
              </p>
              <div className={styles.actions}>
                <Link href={sandboxHref} className="btn-ink">
                  <SamplePaymentLabel />
                </Link>
                <Link href="/demo/" className={styles.textLink}>Open live wallet <ArrowRight size={15} /></Link>
              </div>
            </div>
            <div className={styles.fundingNotes}>
              <h3>From wallet to vault</h3>
              <p>
                Use Shield to deposit. The deposit is public. Once it settles, use Private Send with the recipient’s
                Audren address. <Link href="/faq/#recovery">Recovery guide</Link>
              </p>
              <h3>Withdrawal limits</h3>
              <p>
                A soft pause limits withdrawals to whole notes within each token’s cap. A hard pause stops pool
                spends. Token issuers may freeze assets. <Link href="/faq/#pause">How pauses work</Link>
              </p>
            </div>
          </div>
        </section>

        {/* LOCAL PROVING & GATEWAYS */}
        <section className={styles.mechanismSection} id="how-it-works">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>How Solana checks a payment.</h2>
              <p>
                Your device proves the payment is valid. Solana checks the proof without needing to see who received the funds
                or how much they received.
              </p>
            </div>

            <ProofHandoff sandboxHref={sandboxHref} />
          </div>
        </section>

        {/* SOLANA DEFI */}
        <section className={styles.defiSection} id="defi-primitives">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>What’s public in a swap?</h2>
              <p>
                A vault swap uses a temporary account for the public trade, then returns the proceeds to a private note.
                A Spending Card swap has a public output.
              </p>
            </div>
            <EscrowRail />
            <p className={styles.editorialNote}>
              The router, token amounts, time and fee payer are public. Timing and unusual amounts can suggest a link to your vault.{" "}
              <Link href="/how-it-works/#defi">How swaps work</Link>
            </p>
          </div>
        </section>

        {/* SOURCE & INTEGRATIONS */}
        <section>
          <div className={`container ${styles.proofSection}`}>
            <div>
              <h2>Explore the open source code.</h2>
              <p>
                Compare the program deployed on Solana with its source. The program, browser prover, gateway and
                SDKs for Rust, TypeScript, Swift and Kotlin use the Apache 2.0 license.
              </p>

              <div className={styles.linkGroups}>
                <div className={styles.linkGroup}>
                  <span className={styles.linkGroupLabel}>Solana program</span>
                  <div className={styles.proofLinks}>
                    <a href={AUDREN.explorerVerifiedBuildUrl} target="_blank" rel="noreferrer">
                      Check the deployed build <ArrowUpRight size={13} />
                    </a>
                    <a href={AUDREN.githubCore} target="_blank" rel="noreferrer">
                      Protocol source <ArrowUpRight size={13} />
                    </a>
                  </div>
                </div>

                <div className={styles.linkGroup}>
                  <span className={styles.linkGroupLabel}>Open-source &amp; specifications</span>
                  <div className={styles.proofLinks}>
                    <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer">
                      Cloudflare Gateway <ArrowUpRight size={13} />
                    </a>
                    <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer">
                      SDK examples <ArrowUpRight size={13} />
                    </a>
                    <Link href="/architecture/">
                      Program specification <ArrowRight size={13} />
                    </Link>
                    <Link href="/developers/">
                      Developer guides <ArrowRight size={13} />
                    </Link>
                  </div>
                </div>
              </div>
            </div>

            <div className={styles.asideStack}>
              <article className={styles.trustAside}>
                <h3>What protects the payment?</h3>
                <p>
                  Audren uses hash-based ownership, spend proofs, Spending Cards and repeat payment channels. First contact uses hybrid
                  X-Wing encryption. The proofs require no trusted setup. Solana still uses Ed25519 signatures for the outer transaction.
                </p>
                <div className={styles.trustAsideLinks}>
                  <Link href="/architecture/#quantum-readiness">
                    Cryptography details <ArrowRight size={14} />
                  </Link>
                  <Link href="/faq/">
                    Plain-language FAQ <ArrowRight size={14} />
                  </Link>
                </div>
              </article>

              <article className={styles.trustAside}>
                <h3>Build with or without a gateway</h3>
                <p>
                  Apps can use the published instructions without an SDK. Submit directly, use an independent gateway
                  to pay network fees or run your own.
                </p>
                <div className={styles.trustAsideLinks}>
                  <Link href="/gateways/">Policy builder &amp; setup <ArrowRight size={14} /></Link>
                  <a href={AUDREN.cloudflareDeployGatewayUrl} target="_blank" rel="noreferrer">
                    Deploy to Cloudflare Workers <ArrowUpRight size={14} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* CLOSING BAND */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Try your first private payment.</h2>
              <p>
                Run a sample with test funds in your browser. You can see the result without connecting a wallet.
              </p>
            </div>
            <div className={styles.actions}>
              <Link href={sandboxHref} className="btn-paper">
                <SamplePaymentLabel />
              </Link>
              <Link href="/demo/" className={styles.buildLink}>
                Open App <ArrowRight size={15} />
              </Link>
              <Link href="/developers/" className={styles.buildLink}>
                Developer docs <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="home" sandboxHref={sandboxHref} />
    </div>
  );
}
