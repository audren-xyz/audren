"use client";

import { useState, type CSSProperties } from "react";
import Link from "next/link";
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  KeyRound,
  Lock,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
} from "lucide-react";
import { selectTabWithKey } from "./tabKeys";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { EscrowRail } from "@/components/motion/EscrowRail";
import { PoolScene, poolSceneCaption, type PoolCaseId } from "@/components/motion/PoolScene";
import { SceneCaption, StepButton } from "@/components/motion/SceneControls";
import { useAutoStepper, useHydrated, useInView } from "@/components/motion/hooks";
import m from "@/components/motion/motion.module.css";
import { AUDREN } from "@/lib/protocol";
import styles from "./LandingExperience.module.css";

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
  resultText: string;
  hiddenLabel: string;
  publicLabel: string;
  txHref: string;
  txLabel: string;
  tone: "pool" | "exit" | "receipt";
}

const HOLDINGS_SCENARIOS = [
  {
    id: "receipt",
    chip: "One payment (audtx1…)",
    vault: "420 USDC paid + 9 other transfers",
    question: "Can my accountant verify one payment without seeing my other transactions?",
    claim: "One verified 420 USDC payment",
    detail:
      "A scoped transaction view key (audtx1…) proves the asset, amount, and on-chain match for a single payment directly against Solana—hiding every other transaction, your Vault balance, and when funds move next.",
    ctaHref: "/demo/?mode=permissions&view=share",
    ctaLabel: "Share a TX view key",
  },
  {
    id: "bundle",
    chip: "Audit bundle",
    vault: "3 Q4 invoices out of 40 transfers",
    question: "Can I prove only the payments from one client or tax quarter?",
    claim: "3 verified receipts & exact total",
    detail:
      "Select just the transactions an auditor needs and export one verifiable bundle. Unrelated notes stay sealed, duplicate-receipt inflation is rejected automatically, and verification runs directly on Solana.",
    ctaHref: "/demo/?mode=permissions&view=share",
    ctaLabel: "Build an Audit Bundle",
  },
  {
    id: "vip-sol",
    chip: "20 SOL minimum",
    vault: "42.8 SOL",
    question: "Do I meet the 20 SOL minimum for this group?",
    claim: "At least 20 SOL (unspent)",
    detail:
      "The group verifies the minimum right now in zero Solana transactions without receiving your wallet address or your exact balance.",
    ctaHref: "/demo/?mode=permissions&view=balance&sample=vip-sol",
    ctaLabel: "Configure Proof Permissions",
  },
  {
    id: "otc-usdc",
    chip: "10k USDC minimum",
    vault: "18,400 USDC",
    question: "Can I show a trading desk I hold enough USDC for 5 minutes?",
    claim: "At least 10,000 USDC (5-min proof)",
    detail:
      "Bound to one recipient, purpose, cadence, and short expiration window—so you never hand out a permanent viewing key for a temporary check.",
    ctaHref: "/demo/?mode=permissions&view=balance&sample=otc-usdc",
    ctaLabel: "Configure Proof Permissions",
  },
  {
    id: "watch-only",
    chip: "Watch-only keys",
    vault: "Merchant POS or continuous treasury",
    question: "What if a checkout system or auditor truly needs ongoing visibility?",
    claim: "Incoming-only (audivk1…) or Vault history (audfvk1…)",
    detail:
      "Optional continuous viewing keys track incoming payments for merchants or Vault history for accountants, with zero spending authority. Swap outputs and refunds appear as hints and are not counted in the balance.",
    ctaHref: "/demo/?mode=permissions&view=verify",
    ctaLabel: "Open Auditor Verifier",
  },
] as const;

const POOL_CASES: readonly PoolCase[] = [
  {
    id: "pay",
    tab: "Pay someone",
    stageMeta: "Private vault transfer · 420 USDC (illustrative)",
    title: "Send 420 USDC to Bob.",
    detail:
      "Bob shares one Audren address. Your browser builds a private proof locally in about a second on desktop—with no setup file to download. Your first send sets up an encrypted connection; repeat payments reuse it for pennies (or $0 when sponsored).",
    steps: [
      { phase: "Select", headline: "800 USDC", detail: "One private note" },
      { phase: "Prove", headline: "Local proof", detail: "Generated on device" },
      { phase: "Settle", headline: "Bob gets 420", detail: "Keep 380 USDC privately" },
    ],
    resultText:
      "Your recovery seed restores spendable Vault balances directly from Solana; an encrypted backup also saves outgoing contact channels and local Spending Card counters.",
    hiddenLabel: "Input note, recipient, transfer amount, private change, and encrypted memo contents",
    publicLabel:
      "Fee payer, timing, spent marks, and sealed commitments — plus fee token and fee amount when paying a gateway relay fee in a token",
    txHref: "/demo/?mode=sandbox",
    txLabel: "Generate a local proof in the sandbox",
    tone: "pool",
  },
  {
    id: "card",
    tab: "Spending Card",
    stageMeta: "Everyday Spending Card · $5.00 coffee (illustrative)",
    title: "Pay $5 for coffee in one tap.",
    detail:
      "Load an Everyday Spending Card once from your private Vault—like moving pocket money onto a prepaid debit card. Each tap settles in a single Solana transaction for fractions of a cent across SOL, SPL, and Token-2022 assets.",
    steps: [
      { phase: "Load", headline: "$50 USDC", detail: "Funded from Vault" },
      { phase: "Tap", headline: "Single-tx pay", detail: "Fractions of a cent" },
      { phase: "Recover", headline: "Lost-phone safe", detail: "Reclaim anytime" },
    ],
    resultText:
      "Your main Vault balance stays separate on-chain, and a single cold-seed reclaim lets your recovery seed sweep unused Card funds and excess rent back to your wallet if you lose your phone.",
    hiddenLabel: "Your main Vault balance, deposit source, and other private notes (subject to funding timing/amount correlation)",
    publicLabel: "The Card’s public checkout payment, merchant address, token, $5 amount, network fee, and the wallet its leftover funds return to",
    txHref: "/demo/?tab=card",
    txLabel: "Open Spending Card in app",
    tone: "pool",
  },
  {
    id: "swap",
    tab: "Swap tokens",
    stageMeta: "Escrow swap · Private WSOL to Private JitoSOL",
    title: "Swap through an isolated escrow.",
    detail:
      "Set your minimum output. Audren routes your trade through a temporary one-time escrow into any compatible Solana DEX aggregator or protocol (with live multi-aggregator routing in the app)—handling Token-2022 transfer fees and partial fills automatically—and shields the proceeds straight back into a private note.",
    steps: [
      { phase: "Fund", headline: "Move 1 WSOL", detail: "Into one-time escrow" },
      { phase: "Trade", headline: "Swap publicly", detail: "Strict min output" },
      { phase: "Return", headline: "Receive JitoSOL", detail: "Fresh private note" },
    ],
    resultText:
      "On single-step swaps, slippage reverts atomically; on complex multi-hop ticket swaps, an expired or failed settle can be refunded privately after timeout.",
    hiddenLabel: "Cryptographically hides which Vault note funded the swap and who controls the new output note (subject to timing/amount side channels)",
    publicLabel: "One-time escrow account, DeFi router, tokens, traded amounts, timing, fee payer, and any relay fee",
    txHref: "/how-it-works/#defi",
    txLabel: "See how one-time escrows protect DeFi",
    tone: "pool",
  },
  {
    id: "withdraw",
    tab: "Withdraw",
    stageMeta: "Full exit · Native SOL (illustrative 1.25 SOL)",
    title: "Send SOL to a fresh wallet.",
    detail:
      "Exit privately into a brand-new wallet with zero prior SOL. An optional gateway can front the Solana network fee and deduct its quoted fee transparently, or you can sign and pay directly in SOL.",
    steps: [
      { phase: "Prove", headline: "Spend 1.25 SOL", detail: "Full note balance" },
      { phase: "Settle", headline: "Unwrap & pay", detail: "Direct or relayed" },
      { phase: "Receive", headline: "Native SOL", detail: "Public payout" },
    ],
    resultText:
      "Full exits emit zero private change and stay open during a soft pause within each mint’s caps. A hard pause by the pool authority stops all pool spends.",
    hiddenLabel: "Which prior deposit or private note funded the withdrawal (subject to timing and exact-amount correlation)",
    publicLabel: "Destination wallet, token, amount, fee payer, and any gateway fee",
    txHref: "/demo/?mode=sandbox",
    txLabel: "Explore proofs in the sandbox",
    tone: "exit",
  },
  {
    id: "receipt",
    tab: "Prove holdings",
    stageMeta: "Offline balance proof · 20 SOL minimum (illustrative)",
    title: "Prove a minimum balance.",
    detail:
      "Share a scoped balance proof with a venue, trading desk, or app. They verify your minimum directly against Solana (no gateway needed)—without connecting your wallet or revealing your exact balance.",
    steps: [
      { phase: "Choose", headline: "At least 20 SOL", detail: "Recipient & expiry bound" },
      { phase: "Check", headline: "Read Solana", detail: "Live pool & clock" },
      { phase: "Result", headline: "Minimum met", detail: "Zero on-chain tx" },
    ],
    resultText:
      "Zero funds move, zero Solana transaction is broadcast, and the verifier receives zero spending rights. Expiry and single-use are enforced by cooperating verifiers; copied proofs remain verifiable offline against their historical snapshot.",
    hiddenLabel: "Spending key, wallet address, exact balance, and unrelated notes",
    publicLabel: "Asset, minimum threshold, bound recipient/purpose/expiry, and live unspent status",
    txHref: "/demo/?mode=permissions",
    txLabel: "Configure Proof Permissions",
    tone: "receipt",
  },
];

function at(seconds: number): CSSProperties {
  return { "--d": `${seconds}s` } as CSSProperties;
}

function PrivacyComparisonCard() {
  const [ref, inView] = useInView<HTMLElement>();
  const hydrated = useHydrated();
  const [started, setStarted] = useState(false);
  const [run, setRun] = useState(0);
  if (inView && !started) setStarted(true);

  return (
    <figure
      ref={ref}
      className={styles.comparison}
      data-play={!hydrated ? "static" : started ? "on" : "off"}
      aria-label="Public fields for a regular transfer, a direct self-paid private send, a token-fee gateway send, and a sponsored gateway send"
    >
      <figcaption className={styles.figureHeader}>
        <div>
          <h3>What shows up on Solana?</h3>
          <span className={styles.figureSub}>Alice pays Bob 420 USDC — four routes compared</span>
        </div>
        <button
          type="button"
          className={styles.replayBtn}
          onClick={() => {
            setStarted(true);
            setRun((n) => n + 1);
          }}
        >
          <RotateCcw size={12} aria-hidden="true" /> Replay
        </button>
      </figcaption>

      <div className={styles.columnLabels} aria-hidden="true">
        <span>Payment</span>
        <span>Public fee payer</span>
        <span>Recipient</span>
        <span>Amount / token</span>
      </div>
      <div key={run}>
        {[
          { name: "Solana", route: "Public transfer", payer: "Alice", recipientHidden: false, amountText: "420 USDC", amountHidden: false },
          { name: "Audren", route: "Direct self-pay (SOL)", payer: "Alice", recipientHidden: true, amountText: "Hidden", amountHidden: true },
          { name: "Audren", route: "Gateway (token fee)", payer: "Gateway", recipientHidden: true, amountText: "Amt hidden*", amountHidden: false },
          { name: "Audren", route: "Gateway (sponsored)", payer: "Gateway", recipientHidden: true, amountText: "Hidden", amountHidden: true },
        ].map(({ name, route, payer, recipientHidden, amountText, amountHidden }, idx) => (
          <div
            key={route}
            className={`${styles.comparisonRow} ${idx >= 2 ? styles.audrenRow : ""}`}
            style={at(idx * 0.56)}
          >
            <div className={styles.rowName}>
              <span className={styles.rowTitle}>{name}</span>
              <span className={styles.rowMeta}>{route}</span>
            </div>
            <span className={styles.payer}>
              <span className={styles.visuallyHidden}>Public fee payer </span>
              {payer}
            </span>
            <span className={styles.value}>
              <span className={styles.visuallyHidden}>Recipient </span>
              {!recipientHidden ? (
                "Bob"
              ) : (
                <>
                  <span className={styles.swap} style={at(idx * 0.56)} aria-hidden="true">
                    <span className={styles.swapTo}>Hidden</span>
                  </span>
                  <span className={styles.visuallyHidden}>Hidden</span>
                </>
              )}
            </span>
            <span className={styles.value}>
              <span className={styles.visuallyHidden}>Token and amount </span>
              {!amountHidden ? (
                amountText
              ) : (
                <>
                  <span className={styles.swap} style={at(idx * 0.56 + 0.18)} aria-hidden="true">
                    <span className={styles.swapTo}>Hidden</span>
                  </span>
                  <span className={styles.visuallyHidden}>Hidden</span>
                </>
              )}
            </span>
          </div>
        ))}
      </div>
      <p className={styles.hiddenSummary}>
        *All three Audren sends hide Bob and the 420 USDC transfer amount. Direct self-pay (SOL fee) and sponsored (0 fee)
        gateways also hide the token mint; when a gateway deducts a token relay fee on-chain, the fee mint (USDC), fee
        amount, and gateway fee account are public on Solana.
      </p>
      <p className={styles.figureNote}>
        Timing remains public, and deposits, exits, Spending Card taps, and DeFi trade amounts are public.{" "}
        <Link href="/compare/">Compare privacy options</Link>
      </p>
    </figure>
  );
}

const TRACE_STEP_MS = [8400, 8800, 9600] as const;

function ProtocolTracePanel({
  activeCase,
}: {
  activeCase: PoolCase;
}) {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({
    count: 3,
    durations: TRACE_STEP_MS,
    active: inView,
    resetKey: activeCase.id,
  });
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
          onClick={stepper.togglePlay}
          aria-label={stepper.playing ? "Pause walkthrough" : "Play walkthrough"}
        >
          {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
        </button>
      </div>

      <PoolScene
        caseId={activeCase.id}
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
              onSelect={stepper.select}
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
    </div>
  );
}

const HANDOFF_STEPS = ["Prove", "Send", "Membership", "Conservation", "Nullifier", "Accepted"] as const;
const HANDOFF_MS = [1700, 1300, 950, 950, 950, 3200] as const;
const CHAIN_CHECKS = [
  "Verifies membership against an accepted pool root",
  "Confirms inputs cover outputs and fees exactly",
  "Marks the note spent on-chain and rejects replays",
] as const;

function ProofHandoff() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const stepper = useAutoStepper({ count: HANDOFF_STEPS.length, durations: HANDOFF_MS, active: inView });
  const step = stepper.reduced ? HANDOFF_STEPS.length - 1 : stepper.step;

  return (
    <div ref={ref} className={styles.mechanism} data-step={step} data-running={stepper.running}>
      <article className={styles.device}>
        <h3>On your device</h3>
        <p>
          Your wallet syncs directly from Solana with no indexer, skips unrelated messages automatically, and creates a
          private proof locally in about a second on desktop (longer on mobile or busy tabs). Your spending key never
          leaves your device.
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
          <Link href="/demo/?mode=sandbox">
            Run a live browser proof now <ArrowRight size={13} />
          </Link>
          <Link href="/architecture/">
            Read the full technical spec <ArrowRight size={13} />
          </Link>
        </div>
      </article>
    </div>
  );
}

export function LandingExperience() {
  const [activeIdx, setActiveIdx] = useState(0);
  const [scenarioIdx, setScenarioIdx] = useState(0);
  const current = POOL_CASES[activeIdx];
  const scenario = HOLDINGS_SCENARIOS[scenarioIdx];

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="home" />
      <main>
        {/* HERO */}
        <section>
          <div className={`container ${styles.hero}`}>
            <div className={styles.heroCopy}>
              <h1>Private payments on Solana.</h1>
              <p>
                Keep savings in a private pool, send privately or share Claim Links, load a Spending Card for everyday
                purchases, connect to Solana DeFi, and prove balances on your terms—open-source and built to stay secure
                long-term.
              </p>
              <div className={styles.actions}>
                <Link href="/demo/" className="btn-ink">
                  Open App <ArrowRight size={15} />
                </Link>
                <Link href="/demo/?mode=sandbox" className={styles.textLink}>
                  Try browser sandbox
                </Link>
              </div>
              <span className={styles.sandboxNote}>No indexer · No setup download · Zero SDK or gateway lock-in</span>
            </div>

            <PrivacyComparisonCard />

            <p className={styles.heroBoundary}>
              Open-source and pre-audit. Always save your recovery seed before using real funds (and export an encrypted
              backup to preserve outgoing contact channels and Card counters).{" "}
              <Link href="/faq/#recovery">How recovery works</Link>
            </p>
          </div>
        </section>

        {/* COST & ASSET STRIP */}
        <section className={styles.assetBand} aria-label="Everyday cost overview and supported Solana assets">
          <div className={`container ${styles.assetBandInner}`}>
            <div className={styles.assetLead}>
              <p className={styles.assetHeading}>Built for both everyday coffee and institutional treasuries.</p>
              <p className={styles.assetNote}>
                Pay for everyday purchases from a Spending Card in a single Solana transaction for fractions of a cent.
                Keep savings in your private Vault, share Claim Links with anyone, send to repeat contacts for a few
                cents (or $0 when sponsored), and pay directly in SOL or through any optional Gateway—right inside
                Solana instead of bridging to an isolated privacy chain.{" "}
                <Link href="/faq/#costs">How fees work</Link>
              </p>
            </div>
            <div className={styles.assetTypes}>
              <span>Native SOL</span>
              <span>SPL tokens</span>
              <span>Compatible Token-2022</span>
            </div>
          </div>
        </section>

        {/* FIVE THINGS YOU CAN DO */}
        <section id="use-cases">
          <div className={`container ${styles.lifeSection}`}>
            <div className={styles.sectionIntro}>
              <h2>Follow a payment through the pool.</h2>
              <p>
                A note is a private record of funds only you can spend. Choose an everyday scenario below, or click any
                step to pause and inspect what changes on Solana.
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
                  onClick={() => setActiveIdx(idx)}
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
                </div>
              </div>

              <ProtocolTracePanel activeCase={current} />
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
              Depositing and withdrawing identical amounts seconds apart can suggest a link. Keep everyday pocket money
              on a Spending Card and leave savings in the Vault.
            </p>
          </div>
        </section>

        {/* PROVE & AUDIT SPOTLIGHT */}
        <section className={styles.holdingsSection} id="prove-holdings">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>Show an auditor one payment—never your whole wallet.</h2>
              <p>
                Share a scoped single-transaction view key (<code>audtx1…</code>) for one payment, an audit bundle for a
                chosen subset, or a short-lived balance proof. Verifies directly against Solana in zero transactions—no
                Gateway and no permanent viewing key required.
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
                  onClick={() => setScenarioIdx(idx)}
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
              <Link href="/demo/?mode=permissions&view=verify" className={styles.holdingsDarkLink}>
                Verify a view key directly on Solana (no wallet needed)
              </Link>
            </div>
            <p className={styles.holdingsNote}>
              Start with least privilege: share one transaction (<code>audtx1…</code>), a chosen Audit Bundle, or a
              recipient- and expiry-bound balance proof. Only share continuous watch-only keys (<code>audivk1…</code>{" "}
              incoming-only or <code>audfvk1…</code> Vault history) when an auditor or POS terminal genuinely needs
              ongoing access.
            </p>
          </div>
        </section>

        {/* SOLANA DEFI */}
        <section className={styles.defiSection} id="defi-primitives">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>The trade is public. The new note is private.</h2>
              <p>
                Audren is an unopinionated Solana primitive: route shielded funds through a temporary one-time escrow
                into any compatible Solana protocol—DEX aggregators, lending markets, yield vaults, or custom programs—and
                shield the proceeds (plus any partial fill) back into your pool. The live app and SDK demonstrate
                multi-aggregator optionality (Jupiter live by default, selectable bloXroute public testing, plus Titan,
                DFlow, OKX, Bedrock, or any custom adapter) alongside Kamino and Jupiter Lend SDK integration
                examples—never locking you into a single venue. Spending Cards can also swap small amounts directly in
                one transaction.
              </p>
            </div>
            <EscrowRail />
            <p className={styles.editorialNote}>
              On Solana, observers see the one-time escrow PDA, DeFi router, tokens, traded amounts, timing, and fee
              payer. Cryptographically, the pool does not reveal which shielded note funded the trade or owns the newly
              minted output note—though timing, unique trade sizes, and fee-payer metadata can still create correlation
              risks.
            </p>
          </div>
        </section>

        {/* LOCAL PROVING & GATEWAYS */}
        <section className={styles.mechanismSection} id="how-it-works">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>How Solana checks a private spend.</h2>
              <p>
                No proving-key download and no trusted setup ceremony. Your browser generates the proof locally in about
                a second on desktop (longer on mobile or busy devices), and Solana verifies every rule on-chain.
              </p>
            </div>

            <ProofHandoff />

            <div className={styles.gatewayBanner}>
              <div>
                <h3>Neutral protocol. Optional gateways. Zero lock-in.</h3>
                <p>
                  Submit directly with your own Solana wallet, build raw transactions against our published IDLs without
                  any SDK, or relay through any independent Gateway. Anyone can deploy a Gateway on
                  Cloudflare Workers in minutes—and no one has to use ours.
                </p>
              </div>
              <div className={styles.gatewayBannerActions}>
                <a
                  href={AUDREN.cloudflareDeployGatewayUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="btn-ink"
                >
                  Deploy to Cloudflare Workers <ArrowUpRight size={15} />
                </a>
                <Link href="/gateways/" className={styles.textLink}>
                  Policy builder &amp; setup <ArrowRight size={15} />
                </Link>
              </div>
            </div>
          </div>
        </section>

        {/* RADICAL HONESTY & POST-QUANTUM FOUNDATION */}
        <section id="security">
          <div className={`container ${styles.proofSection}`}>
            <div>
              <h2>Inspect every line and byte.</h2>
              <p>
                Audren is open-source Apache-2.0 across its Solana program, local browser prover, four optional SDKs
                (Rust, TypeScript, Swift, Kotlin), and Gateway.
              </p>

              <div className={styles.linkGroups}>
                <div className={styles.linkGroup}>
                  <span className={styles.linkGroupLabel}>Try live in your browser</span>
                  <div className={styles.proofLinks}>
                    <Link href="/demo/?mode=sandbox">
                      Browser Sandbox <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?tab=links">
                      Claim Links <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?tab=card">
                      Everyday Spending Card <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?tab=defi">
                      Private DeFi <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?mode=permissions">
                      Proof Permissions <ArrowRight size={13} />
                    </Link>
                  </div>
                </div>

                <div className={styles.linkGroup}>
                  <span className={styles.linkGroupLabel}>Open-source &amp; specifications</span>
                  <div className={styles.proofLinks}>
                    <a href={AUDREN.githubCore} target="_blank" rel="noreferrer">
                      Protocol source <ArrowUpRight size={13} />
                    </a>
                    <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer">
                      Cloudflare Gateway <ArrowUpRight size={13} />
                    </a>
                    <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer">
                      4-Language Examples <ArrowUpRight size={13} />
                    </a>
                    <Link href="/architecture/">
                      Protocol Spec &amp; Opcodes <ArrowRight size={13} />
                    </Link>
                    <Link href="/developers/">
                      SDK Docs &amp; Program CPI <ArrowRight size={13} />
                    </Link>
                  </div>
                </div>
              </div>
            </div>

            <div className={styles.asideStack}>
              <aside className={styles.trustAside}>
                <h3>What is post-quantum today?</h3>
                <p>
                  Note ownership, shielded spend proofs, Everyday Spending Cards, and repeat contact channels are 100%
                  hash-based with zero elliptic curves and zero trusted setup. First-contact handshakes use hybrid
                  post-quantum X-Wing. Solana’s outer transaction envelope still uses Ed25519 today until the base chain
                  activates native PQ signers.
                </p>
                <div className={styles.trustAsideLinks}>
                  <Link href="/architecture/#quantum-readiness">
                    Primitive readiness matrix <ArrowRight size={14} />
                  </Link>
                  <Link href="/faq/">
                    Plain-language FAQ <ArrowRight size={14} />
                  </Link>
                </div>
              </aside>

              <aside className={styles.trustAside}>
                <h3>Before using real funds</h3>
                <p>
                  Audren is open-source and pre-audit. Always back up your recovery seed. Per-mint safety guards cap
                  outflows, and whole-note exits remain available during a soft pause within those per-mint caps. A note above
                  its mint’s per-withdrawal cap cannot exit whole until the soft pause ends, and a hard pause by the pool
                  authority stops all pool spends. Token issuers retain their underlying mint freeze controls.
                </p>
                <Link href="/architecture/">
                  Read the security model &amp; spec <ArrowRight size={14} />
                </Link>
              </aside>
            </div>
          </div>
        </section>

        {/* CLOSING BAND */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Use the app, adopt an SDK, or talk straight to Solana.</h2>
              <p>
                Audren is an open, neutral protocol—use the browser wallet, any of our four optional SDKs, your own
                gateway, or raw Solana instructions from the published IDLs.
              </p>
            </div>
            <div className={styles.actions}>
              <Link href="/demo/" className="btn-paper">
                Open App
              </Link>
              <Link href="/developers/" className={styles.buildLink}>
                Developer docs &amp; SDKs <ArrowRight size={15} />
              </Link>
              <Link href="/gateways/" className={styles.buildLink}>
                Deploy a Gateway <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="home" />
    </div>
  );
}
