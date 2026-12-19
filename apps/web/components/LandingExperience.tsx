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
import {
  computePaymentExampleArithmetic,
  formatUsdcFee,
  useLiveGatewayPricing,
  type LiveOperationQuote,
} from "@/lib/live-pricing";
import { LivePricingBar } from "@/components/LivePricingBar";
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
    id: "vip-sol",
    chip: "20 SOL minimum",
    vault: "42.8 SOL",
    question: "Do I meet the 20 SOL minimum for this group?",
    claim: "At least 20 SOL",
    detail: "The group verifies the minimum without receiving your wallet address or your full balance.",
  },
  {
    id: "otc-usdc",
    chip: "10,000 USDC minimum",
    vault: "18,400 USDC",
    question: "Can I show a trading desk that I have enough USDC?",
    claim: "At least 10,000 USDC",
    detail: "Proves liquid funds at verification time with zero elliptic curves and zero on-chain transaction.",
  },
  {
    id: "asset-only",
    chip: "Asset ownership",
    vault: "42.8 SOL",
    question: "Can I show that I hold SOL without choosing a larger minimum?",
    claim: "At least one lamport",
    detail: "A lamport is the smallest unit of SOL. This claim proves a positive balance while keeping the exact amount sealed.",
  },
  {
    id: "portfolio-sol-usdc",
    chip: "Two assets",
    vault: "42.8 SOL and 18,400 USDC",
    question: "Can I meet two asset requirements in one submission?",
    claim: "At least 20 SOL and 10,000 USDC",
    detail: "Two proofs share one verifier challenge—each stands on its own without exposing your other balances.",
  },
  {
    id: "receipt",
    chip: "Payment receipt",
    vault: "A 420 USDC payment",
    question: "Can I share one payment with my accountant?",
    claim: "One note for 420 USDC",
    detail: "A receipt discloses only the token, amount, and commitment match for one payment—leaving your rest of vault private.",
  },
] as const;

function buildPoolCases(opts: {
  repeatQuote: LiveOperationQuote | null;
  firstContactQuote: LiveOperationQuote | null;
  cardQuote: LiveOperationQuote | null;
  exitQuote: LiveOperationQuote | null;
}): readonly PoolCase[] {
  const payMath = computePaymentExampleArithmetic({
    startUsdc: 800,
    recipientUsdc: 420,
    quote: opts.repeatQuote,
  });
  const repeatFeeText = opts.repeatQuote
    ? formatUsdcFee(opts.repeatQuote)
    : "a compact 44-byte encrypted memo with no new handshake storage";
  const cardFeeText = opts.cardQuote
    ? formatUsdcFee(opts.cardQuote)
    : "base Solana network execution (5,000 lamports + optional priority)";

  return [
  {
    id: "pay",
    tab: "Pay someone",
    stageMeta: payMath.isSponsored
      ? "Private vault transfer · 420 USDC (sponsored 0-fee example)"
      : `Private vault transfer · 420 USDC (live repeat fee ${payMath.feeUsdcLabel})`,
    title: "Send 420 USDC to Bob.",
    detail: `Bob shares one Audren address. Your browser builds a zero-setup post-quantum proof locally (typically <1 s on desktop Chrome; longer on mobile or busy tabs due to 20-bit PoW grinding). The first send establishes an encrypted contact channel; repeat sends reuse it (${repeatFeeText}) unless the saved outgoing channel is lost.`,
    steps: [
      { phase: "Select", headline: "800 USDC", detail: "One private note" },
      { phase: "Prove", headline: "Local PQ proof", detail: "0 B setup · no curves" },
      {
        phase: "Settle",
        headline: "Bob gets 420",
        detail: payMath.isSponsored
          ? `Keep ${payMath.remainingUsdcLabel} (0 fee)`
          : `Fee ${payMath.feeUsdcLabel} · keep ${payMath.remainingUsdcLabel}`,
      },
    ],
    resultText:
      "Your recovery seed restores spendable Vault balances directly from Solana RPC; an encrypted backup also preserves saved outgoing contact channels, receipts, and permissions.",
    hiddenLabel: "Input note, recipient, transfer amount, private change, and encrypted memo contents",
    publicLabel: payMath.isSponsored
      ? "Gateway fee payer, timing, spent marks, and sealed commitments (0 token fee on-chain)"
      : "Gateway fee payer, timing, spent marks, sealed commitments — plus fee mint, fee amount, and Gateway fee account when paying a token relay fee on-chain",
    txHref: "/demo/?mode=sandbox",
    txLabel: "Generate a local proof in the sandbox",
    tone: "pool",
  },
  {
    id: "card",
    tab: "Tap-to-pay (1 TX)",
    stageMeta: "Everyday Spending Card · $5.00 coffee (illustrative)",
    title: "Pay $5 for coffee in one tap.",
    detail: `Load an Everyday Spending Card once from your private Vault—like moving pocket money onto a prepaid debit card. Each tap signs a post-quantum one-time hash authorization (tweaked-SHA-256 WOTS+, 1,024 taps, Classic SPL & Token-2022) in 1 Solana transaction (${cardFeeText}).`,
    steps: [
      { phase: "Load", headline: "$50 USDC", detail: "Funded from Vault" },
      {
        phase: "Tap",
        headline: "1-TX hash sign",
        detail: opts.cardQuote ? `Live tap fee ${formatUsdcFee(opts.cardQuote)}` : "5,000 lamports base fee",
      },
      { phase: "Recover", headline: "Lost-phone safe", detail: "Sweep back anytime" },
    ],
    resultText:
      "Your main Vault balance stays separate on-chain, and a 2-step recovery preimage lets your recovery seed sweep unused Card funds back into your Vault if you lose your device.",
    hiddenLabel: "Your main Vault balance, deposit source, and other private notes (subject to funding timing/amount correlation)",
    publicLabel: "The Card’s public checkout payment, merchant address, token, $5 amount, and execution fee",
    txHref: "/demo/?mode=card",
    txLabel: "Inspect Spending Card & local demo",
    tone: "pool",
  },
  {
    id: "swap",
    tab: "Swap tokens",
    stageMeta: "Atomic escrow swap · Private SPL to Private Token-2022",
    title: "Swap through an isolated escrow.",
    detail:
      "Set your minimum output. Audren routes your trade through a one-time per-nullifier escrow into Jupiter (~1.33M CU free on 2-TX Heavy DeFi; Token-2022 fee & partial-fill aware) and shields the proceeds straight back into an unlinkable private note.",
    steps: [
      { phase: "Fund", headline: "Move 1 SOL", detail: "Into one-time escrow" },
      { phase: "Trade", headline: "Swap publicly", detail: "Strict min output" },
      { phase: "Return", headline: "Receive JitoSOL", detail: "Fresh private note" },
    ],
    resultText: "If a route returns less than your minimum, the entire transaction reverts atomically so your note stays untouched.",
    hiddenLabel: "Cryptographically hides which Vault note funded the swap and who controls the new output note (subject to timing/amount side channels)",
    publicLabel: "One-time escrow PDA, DeFi router, tokens, traded amounts, timing, fee payer, and any token relay fee",
    txHref: "/how-it-works/#defi",
    txLabel: "See how one-time escrows protect DeFi",
    tone: "pool",
  },
  {
    id: "withdraw",
    tab: "Withdraw",
    stageMeta: "Full exit · Native SOL (illustrative 1.254 → 1.25 SOL)",
    title: "Send SOL to a fresh wallet.",
    detail: `Exit privately into a brand-new wallet with zero prior SOL. A gateway can front the Solana fee and deduct its quoted fee atomically (${opts.exitQuote ? `live USDC exit quote: ${formatUsdcFee(opts.exitQuote)}` : "or sponsor 0 fee"}), or you can sign and pay directly in SOL.`,
    steps: [
      { phase: "Prove", headline: "Spend 1.254 SOL", detail: "Full note balance" },
      { phase: "Unwrap", headline: "Atomic SOL", detail: "0.004 SOL example fee" },
      { phase: "Receive", headline: "1.25 SOL", detail: "Public payout" },
    ],
    resultText:
      "Full exits emit zero private change and remain open during a soft pause within each asset’s VaultGuard limits (unless hard-frozen).",
    hiddenLabel: "Which prior deposit or private note funded the withdrawal (subject to timing and exact-amount correlation)",
    publicLabel: "Destination wallet, token, amount, fee payer, and gateway fee",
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
      "Share a scoped post-quantum proof with a venue, trading desk, or app. They verify your minimum against Solana’s live MaspPool, ImtShard, and SysvarClock directly via RPC (zero Gateway needed)—without connecting your wallet or revealing your exact balance.",
    steps: [
      { phase: "Choose", headline: "At least 20 SOL", detail: "Recipient & expiry bound" },
      { phase: "Check", headline: "Read Solana", detail: "MaspPool & Clock" },
      { phase: "Result", headline: "Minimum met", detail: "0 Solana txs" },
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
}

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
      <div key={run} className={styles.ledgerRows}>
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
  repeatQuote,
  cardQuote,
}: {
  activeCase: PoolCase;
  repeatQuote: LiveOperationQuote | null;
  cardQuote: LiveOperationQuote | null;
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
        repeatQuote={repeatQuote}
        cardQuote={cardQuote}
      />

      <SceneCaption
        key={activeCase.id}
        className={styles.traceCaption}
        texts={[0, 1, 2].map((idx) => poolSceneCaption(activeCase.id, idx, { repeatQuote, cardQuote }))}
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
  "Verifies membership against an accepted pool root (0 elliptic curves)",
  "Confirms inputs cover outputs and fees exactly in 64-bit arithmetic",
  "Records spent marks in the indexed nullifier tree and rejects replays",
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
          Your device reads compact pool pages directly from Solana RPC (bandwidth and scan time grow with pool
          history), filters unrelated memos locally with 24-bit view tags, and builds a zero-setup post-quantum proof
          locally (typically &lt;1 s on modern desktop, up to a few seconds on mobile or busy tabs due to 20-bit PoW
          grinding). Your spending key never leaves your device.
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
          <span className={styles.proveLabel}>{step === 0 ? "Proving (0 B key)…" : "PQ proof ready · key stays"}</span>
        </div>
        <span className={styles.deviceMeta}>
          One recovery seed restores your spendable Vault balances &amp; Card sweeps; an encrypted backup also restores
          outgoing contact channels, receipts, permissions &amp; Card counter state.
        </span>
      </article>

      <div className={styles.proofLink} aria-hidden="true">
        <span className={styles.proofLinkLabel}>PQ proof</span>
        <span className={styles.proofTrack}>
          <span
            key={step === 1 ? `send-${stepper.cycle}` : "rest"}
            className={styles.proofPacket}
            data-state={step < 1 ? "waiting" : step === 1 ? "sending" : "arrived"}
          />
          <ArrowRight size={16} className={styles.proofArrow} />
        </span>
        <span className={styles.proofLinkSub}>0 B setup · no curves</span>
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
  const { pricing, rawPricing, loading, expired, unavailable, refresh } = useLiveGatewayPricing(true);
  const poolCases = buildPoolCases({
    repeatQuote: pricing?.repeatSendUsdc ?? null,
    firstContactQuote: pricing?.firstContactSendUsdc ?? null,
    cardQuote: pricing?.cardPayUsdc ?? null,
    exitQuote: pricing?.exitUsdc ?? null,
  });
  const current = poolCases[activeIdx];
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
                Keep your savings in a private pool, load a 1-TX Everyday Spending Card for coffee, and route Solana
                DeFi through one-time per-nullifier escrows—built without elliptic-curve spend proofs or trusted setup ceremonies.
              </p>
              <div className={styles.actions}>
                <Link href="/demo/" className="btn-ink">
                  Open App <ArrowRight size={15} />
                </Link>
                <Link href="/demo/?mode=sandbox" className={styles.textLink}>
                  Try zero-wallet sandbox
                </Link>
              </div>
              <span className={styles.sandboxNote}>Direct Solana RPC reads · 0 B setup download · Zero SDK or gateway lock-in</span>
            </div>

            <PrivacyComparisonCard />

            <p className={styles.heroBoundary}>
              Open-source and pre-audit. Always save your recovery seed before using real funds (and export an encrypted
              backup to preserve outgoing contact channels, receipts, and permissions).{" "}
              <Link href="/faq/#recovery">How recovery works</Link>
            </p>
          </div>
        </section>

        {/* COST & ASSET STRIP (Live Mainnet Gateway Quotes — zero hardcoded USD!) */}
        <section className={styles.assetBand} aria-label="Live Gateway cost estimates and supported Solana assets">
          <div className={`container ${styles.assetBandInner}`}>
            <div className={styles.assetLead}>
              <p className={styles.assetHeading}>Built for both everyday coffee and institutional treasuries.</p>
              <p className={styles.assetNote}>
                {pricing ? (
                  <>
                    Live Mainnet Gateway estimates (USDC): Everyday Card tap{" "}
                    <strong>{formatUsdcFee(pricing.cardPayUsdc)}</strong> (1 TX) · Vault full exit{" "}
                    <strong>{formatUsdcFee(pricing.exitUsdc)}</strong> · Repeat private transfer{" "}
                    <strong>{formatUsdcFee(pricing.repeatSendUsdc)}</strong> · DeFi escrow swap{" "}
                    <strong>{formatUsdcFee(pricing.swapUsdc)}</strong> · First contact to a new recipient{" "}
                    <strong>{formatUsdcFee(pricing.firstContactSendUsdc)}</strong> (one-time channel setup while saved).{" "}
                    <Link href="/faq/#costs">Full fee breakdown</Link>
                  </>
                ) : (
                  <>
                    Everyday Spending Card taps settle in 1 Solana transaction (5,000 lamports base Solana fee + optional
                    priority/gateway fee). Vault deposits &amp; exits fund compact ledger pages; repeat private transfers
                    reuse saved 44-byte contact channels to skip first-contact handshake rent (or can be sponsored at 0
                    user fee by any Gateway, or self-paid directly in SOL).{" "}
                    <Link href="/faq/#costs">Full fee breakdown</Link>
                  </>
                )}
              </p>
              <LivePricingBar
                pricing={pricing}
                rawPricing={rawPricing}
                loading={loading}
                expired={expired}
                unavailable={unavailable}
                onRefresh={refresh}
                compact
              />
            </div>
            <div className={styles.assetTypes}>
              <span>Native SOL</span>
              <span>USDC &amp; SPL tokens</span>
              <span>Supported Token-2022</span>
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
              {poolCases.map((item, idx) => (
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

              <ProtocolTracePanel
                activeCase={current}
                repeatQuote={pricing?.repeatSendUsdc ?? null}
                cardQuote={pricing?.cardPayUsdc ?? null}
              />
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

        {/* PROVE WHAT YOU HOLD SPOTLIGHT */}
        <section className={styles.holdingsSection} id="prove-holdings">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>What can you prove without sharing your wallet?</h2>
              <p>
                Choose a claim to compare an example vault with what a verifier learns. A holdings proof moves no funds
                and broadcasts no Solana transaction.
              </p>
            </div>

            <div className={styles.holdingsPresets} role="tablist" aria-label="Private proof of holdings examples">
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
                  <ShieldCheck size={15} aria-hidden="true" /> What the verifier learns
                </span>
                <h3>{scenario.claim}</h3>
                <p className={styles.holdingsDesc}>{scenario.detail}</p>
              </article>
            </div>

            <div className={styles.holdingsActions}>
              <Link href={`/demo/?mode=permissions&sample=${scenario.id}`} className="btn-paper">
                Configure Proof Permissions <ArrowRight size={15} />
              </Link>
              <Link href="/demo/?mode=sandbox" className={styles.holdingsDarkLink}>
                Generate a live proof in browser
              </Link>
            </div>
            <p className={styles.holdingsNote}>
              Control who can verify, for what purpose, how often (once, daily for 30 days, scheduled, or until revoked),
              and how long each proof stays valid (e.g., 5 minutes)—without ever handing out a permanent viewing key or
              broadcasting a Solana transaction.
            </p>
          </div>
        </section>

        {/* SOLANA DEFI */}
        <section className={styles.defiSection} id="defi-primitives">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>The trade is public. The new note is private.</h2>
              <p>
                For swaps and DeFi CPI (Jupiter verified end-to-end; additional aggregator &amp; Kamino
                integration templates in the SDK), Audren routes tokens through a one-time per-nullifier escrow and shields
                the proceeds (plus any partial fill) back into your pool—or swaps small amounts directly from a Spending Card in one
                transaction.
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
                No giant proving key download and no trusted setup ceremony. Your browser proves locally (typically &lt;1 s
                on modern desktop Chrome, longer on mobile or busy devices due to 20-bit PoW grinding) and Solana verifies
                every constraint on-chain.
              </p>
            </div>

            <ProofHandoff />

            <div className={styles.gatewayBanner}>
              <div>
                <h3>Neutral protocol. Optional gateways. Zero lock-in.</h3>
                <p>
                  Submit directly with your own Solana wallet, build raw transactions against our published IDLs without
                  any SDK, or relay through any independent zero-database Gateway. Anyone can deploy a Gateway on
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
                Audren is open-source Apache-2.0 across its Solana program, browser WebAssembly prover (617 KiB, 0 B
                setup), four native SDKs (Rust, TypeScript, Swift, Kotlin), and zero-database Gateway.
              </p>

              <div className={styles.linkGroups}>
                <div className={styles.linkGroup}>
                  <span className={styles.linkGroupLabel}>Try live in your browser</span>
                  <div className={styles.proofLinks}>
                    <Link href="/demo/?mode=sandbox">
                      Live WASM Prover <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?mode=card">
                      Everyday Spending Card <ArrowRight size={13} />
                    </Link>
                    <Link href="/demo/?mode=channel">
                      PQ Contact Channel <ArrowRight size={13} />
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
                  outflows, and whole-note exits remain available during a soft pause within those per-mint caps. Token
                  issuers retain their underlying mint freeze controls.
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
