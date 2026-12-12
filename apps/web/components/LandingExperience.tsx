'use client'

import { useState, type CSSProperties, type KeyboardEvent } from 'react'
import Link from 'next/link'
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
} from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { EscrowRail } from '@/components/motion/EscrowRail'
import { PoolScene, poolSceneCaption } from '@/components/motion/PoolScene'
import { SceneCaption, StepButton } from '@/components/motion/SceneControls'
import { useAutoStepper, useHydrated, useInView } from '@/components/motion/hooks'
import m from '@/components/motion/motion.module.css'
import { AUDREN, explorerAddress, solscanAddress, solscanTx } from '@/lib/protocol'
import styles from './LandingExperience.module.css'

type CaseId = 'pay' | 'swap' | 'withdraw' | 'receipt'

interface ProtocolStep {
  phase: string
  headline: string
  detail: string
}

interface PoolCase {
  id: CaseId
  tab: string
  stageMeta: string
  title: string
  detail: string
  steps: readonly [ProtocolStep, ProtocolStep, ProtocolStep]
  resultText: string
  hiddenLabel: string
  publicLabel: string
  txHref: string | null
  txLabel: string
  tone: 'pool' | 'exit' | 'receipt'
}

interface HoldingsScenario {
  id: string
  chip: string
  useCase: string
  vaultTitle: string
  vaultSummary: string
  vaultBalance: string
  vaultExtra: string
  provenHeadline: string
  provenSub: string
  provenClaim: string
  hiddenItems: string
  demoHref: string
  demoCta: string
}

const HOLDINGS_SCENARIOS: readonly HoldingsScenario[] = [
  {
    id: 'vip-sol',
    chip: 'VIP · ≥ 20 SOL',
    useCase: 'Unlock token-gated communities, lower fees, or launchpad tiers',
    vaultTitle: 'Private inside your vault',
    vaultSummary: 'You hold 42.8 SOL, 18,400 USDC, and 120 JLP across your private balance.',
    vaultBalance: '42.8 SOL (exact amount stays private)',
    vaultExtra: 'Main wallet, other tokens & deposit history',
    provenHeadline: 'Verified live: holds at least 20 SOL',
    provenSub:
      'The app confirms you currently control ≥ 20 SOL on Solana, never whether you hold 20.1 SOL or 5,000 SOL.',
    provenClaim: 'Live unspent ≥ 20 SOL · Configurable expiry (offline sample has no expiry)',
    hiddenItems: 'Exact balance, wallet address, other holdings & spending rights',
    demoHref: '/demo/?mode=verify&sample=vip-sol',
    demoCta: 'Try verifying a real ≥ 20 SOL sample proof',
  },
  {
    id: 'otc-usdc',
    chip: 'OTC · ≥ 10,000 USDC',
    useCase: 'Prove liquidity to an OTC desk, landlord, DAO, or counterparty',
    vaultTitle: 'Private inside your vault',
    vaultSummary: 'You hold 18,400 USDC privately without exposing your treasury or trading wallet.',
    vaultBalance: '18,400 USDC (exact amount stays private)',
    vaultExtra: 'Full portfolio, counterparties & transaction history',
    provenHeadline: 'Verified live: holds at least 10,000 USDC',
    provenSub:
      'No fakeable screenshots and no doxxing your public address. The counterparty checks Solana directly and knows the funds have not already been spent.',
    provenClaim: 'Live unspent ≥ 10,000 USDC · Bound to counterparty',
    hiddenItems: 'Exact treasury size, wallet address, deposit source & spending rights',
    demoHref: '/demo/?mode=verify&sample=otc-usdc',
    demoCta: 'Try verifying a real USDC threshold sample proof',
  },
  {
    id: 'asset-only',
    chip: 'Holder gate · Amount hidden',
    useCase: 'Prove you hold a specific Solana asset without revealing how much',
    vaultTitle: 'Private inside your vault',
    vaultSummary: 'You hold 120 JLP (or any SOL, USDC, or SPL token) in your private balance.',
    vaultBalance: '120 JLP (completely hidden)',
    vaultExtra: 'Whether you hold $5 or $500,000 stays secret',
    provenHeadline: 'Verified live: holds this token right now',
    provenSub:
      'Ideal for holder polls, token-gated chats, or perks where you only need to prove membership, never size.',
    provenClaim: 'Live asset ownership (≥ 1 unit) · Zero Solana tx fees',
    hiddenItems: 'Balance size, wallet address, other assets & spending rights',
    demoHref: '/demo/?mode=verify&sample=asset-only',
    demoCta: 'Try verifying a real hidden-amount sample proof',
  },
  {
    id: 'portfolio',
    chip: 'Portfolio · SOL + USDC',
    useCase: 'Prove multi-asset thresholds in one bundle (per-mint proofs sharing one challenge)',
    vaultTitle: 'Private inside your vault',
    vaultSummary: 'You hold 42.8 SOL, 18,400 USDC, and 120 JLP privately across multiple assets.',
    vaultBalance: '42.8 SOL + 18,400 USDC (exact balances stay private)',
    vaultExtra: 'Total net worth, main wallet & rest of your portfolio',
    provenHeadline: 'Verified live: holds ≥ 20 SOL AND ≥ 10,000 USDC',
    provenSub:
      'Combine per-mint proofs under one shared challenge into one portfolio package for accredited tiers, prime brokers, or multi-token DAO gates without revealing exact balances or your wallet (each mint is proven separately and does not cryptographically link cross-mint ownership).',
    provenClaim: 'Bundled live proofs (≥ 20 SOL + ≥ 10,000 USDC)',
    hiddenItems: 'Exact SOL/USDC amounts, other tokens, wallet address & spending rights',
    demoHref: '/demo/?mode=verify&sample=portfolio-sol-usdc',
    demoCta: 'Try verifying a real SOL + USDC portfolio proof',
  },
  {
    id: 'receipt',
    chip: 'Receipt · 1 payment',
    useCase: 'Prove one specific transfer to a merchant, employer, or accountant',
    vaultTitle: 'Private inside your vault',
    vaultSummary: 'You paid 420 USDC with an encrypted invoice note out of a much larger private vault.',
    vaultBalance: 'Rest of your vault & private memo text stay invisible',
    vaultExtra: 'Every other payment, swap & balance stays hidden',
    provenHeadline: 'Verified: one specific payment of 420 USDC',
    provenSub:
      'Export a cryptographic receipt (Mode 1) proving exact token and amount without exposing your private encrypted memo text, or share a read-only viewing key (Mode 2) so your accountant or merchant checkout automatically matches encrypted invoice references with zero spending power.',
    provenClaim: 'Single-payment receipt matched on Solana',
    hiddenItems: 'Private memo text, all other payments, total balance & spending key',
    demoHref: '/demo/?mode=sandbox',
    demoCta: 'Generate a live receipt in the free Devnet Sandbox',
  },
]

const POOL_CASES: readonly PoolCase[] = [
  {
    id: 'pay',
    tab: 'Pay someone',
    stageMeta: 'Private transfer & encrypted memos',
    title: 'Send SOL, USDC, or supported tokens with private notes & invoice IDs.',
    detail:
      'Share one reusable private aud1… address or payment link with an attached private note or invoice number (like "Split dinner" or "INV-1042") encrypted on-chain so only you and the receiver can read it (an off-chain payment link carries its query parameters in plaintext until sent). Sender (when relayed), recipient, token, amount, and note stay invisible on Solscan, and funds are spendable immediately on confirmation.',
    steps: [
      {
        phase: 'Your balance',
        headline: 'Private note in the pool',
        detail: 'Sits among everyone else’s shielded funds',
      },
      {
        phase: 'Proof & note',
        headline: 'Local ZK proof + private memo',
        detail: 'Attach an optional order ID or P2P note (up to 14 bytes) only the receiver can read',
      },
      {
        phase: 'Settlement',
        headline: 'Private payment lands',
        detail: 'Recipient, token, amount & memo stay hidden on-chain',
      },
    ],
    resultText:
      'A payment settles in one Solana transaction when up to two notes cover it (larger sets of notes may need a separate consolidation first), with hidden sender (when relayed), hidden recipient, hidden token, hidden amount, and an encrypted private note for P2P payments, payroll, or single-address merchant checkout.',
    hiddenLabel: 'Which deposit paid for it, recipient, token, amount, and encrypted memo (plus sender when using a gateway)',
    publicLabel: 'Transaction timing, pool update, and whoever paid the Solana network fee',
    txHref: solscanTx(AUDREN.mainnet.transferTx),
    txLabel: 'Inspect a real Mainnet private transfer on Solscan',
    tone: 'pool',
  },
  {
    id: 'swap',
    tab: 'Swap & earn privately',
    stageMeta: 'Live Solana DeFi',
    title: 'Swap, lend, and earn yield from private balances in one transaction.',
    detail:
      'Spend straight from your private balance into any compatible Solana program via permissionless ExecViaEscrow CPI and reshield the output in the same transaction when up to two notes cover the input (larger sets of notes may need a separate consolidation first). Reference Mainnet integrations include 6-aggregator swaps (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute), Kamino Lending (USDC to cUSDC), Kamino Yield Vaults, JitoSOL, and JLP. When using a Gateway, your main wallet never signs the trade (Direct Self-Pay uses your connected wallet as the public fee payer).',
    steps: [
      {
        phase: 'Enter escrow',
        headline: 'Shared temporary escrow',
        detail: 'Breaks the link to your personal wallet',
      },
      {
        phase: 'Live DeFi',
        headline: 'Trade or supply on Solana',
        detail: 'Runs through unmodified Solana liquidity',
      },
      {
        phase: 'Reshield',
        headline: 'Output sealed back in',
        detail: 'The swap and its amounts are public; the output returns to a private note in the same transaction',
      },
    ],
    resultText:
      'The swap and its amounts are public; the output or yield shares return to a fresh private note in one atomic transaction (using a gateway keeps your connected wallet off the transaction as fee payer).',
    hiddenLabel: 'Which private balance funded the trade and your main wallet',
    publicLabel: 'The DeFi app used, token pair, traded amounts, timing, and network fee payer',
    txHref: solscanTx(AUDREN.mainnet.swapTx),
    txLabel: 'Inspect a real Mainnet private swap on Solscan',
    tone: 'pool',
  },
  {
    id: 'withdraw',
    tab: 'Withdraw or fund wallet',
    stageMeta: 'Public exit & fresh wallets',
    title: 'Withdraw to any address, or fund a brand-new wallet with zero SOL.',
    detail:
      'Send SOL or tokens from your private balance out to any regular Solana wallet, exchange, or brand-new wallet that holds 0 SOL. Network and gateway fees are taken directly out of the withdrawal, and during a soft pause full exits remain open within the asset’s VaultGuard per-transaction limits (while hard-freeze and VaultGuard caps guard against cryptographic emergencies).',
    steps: [
      {
        phase: 'Prove ownership',
        headline: 'Spend from the pool',
        detail: 'Hides which earlier deposit funded it',
      },
      {
        phase: 'Self-paying fee',
        headline: 'Zero prior SOL needed',
        detail: 'Fee comes directly out of the payout',
      },
      {
        phase: 'Public arrival',
        headline: 'Arrives in any wallet',
        detail: 'Ready to trade, borrow, or send anywhere',
      },
    ],
    resultText:
      'Public payout or brand-new 0-SOL wallet funded in a single transaction, without linking back to your funding wallet.',
    hiddenLabel: 'Which earlier deposit funded the withdrawal',
    publicLabel: 'Destination wallet, token, payout amount, fee payer, and anything that wallet does next',
    txHref: solscanTx(AUDREN.mainnet.withdrawTx),
    txLabel: 'Inspect a real Mainnet withdrawal on Solscan',
    tone: 'exit',
  },
  {
    id: 'receipt',
    tab: 'Prove what you hold',
    stageMeta: 'Private balance & asset proofs',
    title: 'Prove you hold at least X (or own a token) without revealing your wallet.',
    detail:
      'Create a free, BLS12-381 Groth16 zero-knowledge proof directly in your browser showing you own a token (amount hidden) or hold at least a chosen amount (like ≥ 20 SOL or ≥ 300 USDC) right now. Anyone can verify it live against Solana in milliseconds with zero Solana transaction fees, zero wallet connect, and zero risk to your funds, or export a single-payment receipt for accounting.',
    steps: [
      {
        phase: 'Prove locally',
        headline: 'Pick a threshold or asset',
        detail: 'Free proof built on your device; no on-chain tx',
      },
      {
        phase: 'Verify live',
        headline: 'Instant check on Solana',
        detail: 'Confirms funds are real and still unspent',
      },
      {
        phase: 'Stay private',
        headline: 'Exact balance hidden',
        detail: 'Your wallet, other tokens, and keys stay secret',
      },
    ],
    resultText:
      'Live proof of holdings (≥ X or asset ownership) verified against Solana in milliseconds while exact balance and wallet stay hidden.',
    hiddenLabel: 'Exact balance, wallet address, deposit history, other tokens, and spending key',
    publicLabel:
      'Chosen threshold (e.g. ≥ 20 SOL), verifier domain, per-pair subtotals when > 2 notes are bundled, and note spend mark (make a quick self-transfer afterward to isolate future spends)',
    txHref: '/demo/?mode=verify',
    txLabel: 'Try verifying a holdings proof (no wallet needed)',
    tone: 'receipt',
  },
]

/** Delay (seconds) as a CSS variable for the hero ledger choreography. */
function at(seconds: number): CSSProperties {
  return { '--d': `${seconds}s` } as CSSProperties
}

/**
 * The same 420 USDC payment printed three times. Once the card is on screen,
 * ink bars wipe across exactly what each model hides from a chain observer.
 */
function PrivacyComparisonCard() {
  const [ref, inView] = useInView<HTMLElement>()
  const hydrated = useHydrated()
  const [started, setStarted] = useState(false)
  const [run, setRun] = useState(0)
  if (inView && !started) setStarted(true)

  return (
    <figure
      ref={ref}
      className={styles.comparison}
      data-play={!hydrated ? 'static' : started ? 'on' : 'off'}
      aria-label="Public visibility comparison: ordinary Solana transfer, amount-only privacy tools, and Audren private transfer"
    >
      <figcaption className={styles.figureHeader}>
        <div>
          <h3>What Solscan shows on a transfer</h3>
          <span className={styles.figureSub}>The same 420 USDC payment, three ways</span>
        </div>
        <button
          type="button"
          className={styles.replayBtn}
          onClick={() => {
            setStarted(true)
            setRun((n) => n + 1)
          }}
        >
          <RotateCcw size={12} aria-hidden="true" /> Replay
        </button>
      </figcaption>

      <div className={styles.columnLabels} aria-hidden="true">
        <span>Method</span>
        <span>From → To</span>
        <span>Token / amount</span>
      </div>

      <div key={run} className={styles.ledgerRows}>
        <div className={styles.comparisonRow} style={at(0.2)}>
          <div className={styles.rowName}>
            <span className={styles.rowTitle}>Ordinary Solana</span>
            <span className={styles.rowMeta}>Everything public</span>
          </div>
          <div className={styles.people}>
            <span>Wallet A</span>
            <ArrowRight size={13} className={styles.rowArrow} aria-hidden="true" />
            <span>Wallet B</span>
          </div>
          <div className={styles.value}>
            <span className={styles.valueUnit}>USDC</span>
            <span className={styles.valueAmount}>420.00</span>
          </div>
        </div>

        <div className={styles.comparisonRow} style={at(0.7)}>
          <div className={styles.rowName}>
            <span className={styles.rowTitle}>Amount-only privacy tools</span>
            <span className={styles.rowMeta}>Wallets still visible on-chain</span>
          </div>
          <div className={styles.people}>
            <span>Wallet A</span>
            <ArrowRight size={13} className={styles.rowArrow} aria-hidden="true" />
            <span>Wallet B</span>
          </div>
          <div className={styles.value}>
            <span className={`${styles.valueUnit} ${styles.inkBar} ${styles.inkBarPartial}`} style={at(1.35)} aria-hidden="true">
              TOKEN
            </span>
            <span className={`${styles.valueAmount} ${styles.inkBar}`} style={at(1.15)} aria-hidden="true">
              420.00
            </span>
            <span className={styles.visuallyHidden}>
              Amount hidden, but sender and recipient wallets remain public on Solana
            </span>
          </div>
        </div>

        <div className={`${styles.comparisonRow} ${styles.audrenRow}`} style={at(1.3)}>
          <div className={styles.rowName}>
            <span className={styles.rowTitle}>Audren Private Transfer</span>
            <span className={styles.rowMeta}>SOL, USDC, or supported tokens</span>
          </div>
          <div className={styles.people}>
            <span className={styles.swap} style={at(1.9)} aria-hidden="true">
              <span className={styles.swapFrom}>Wallet A</span>
              <span className={styles.swapTo}>Hidden sender</span>
            </span>
            <ArrowRight size={13} className={styles.rowArrow} aria-hidden="true" />
            <span className={styles.swap} style={at(2.1)} aria-hidden="true">
              <span className={styles.swapFrom}>Wallet B</span>
              <span className={styles.swapTo}>Hidden recipient</span>
            </span>
            <span className={styles.visuallyHidden}>Hidden sender to a hidden recipient</span>
          </div>
          <div className={styles.value}>
            <span className={`${styles.valueUnit} ${styles.inkBar}`} style={at(2.35)} aria-hidden="true">
              USDC
            </span>
            <span className={`${styles.valueAmount} ${styles.inkBar}`} style={at(2.5)} aria-hidden="true">
              420.00
            </span>
            <span className={styles.visuallyHidden}>Token and amount hidden</span>
          </div>
        </div>
      </div>

      <div className={styles.ledgerLegend} aria-hidden="true">
        <span>
          <span aria-hidden="true" className={styles.legendSolid} /> hidden from observers
        </span>
        <span>
          <span aria-hidden="true" className={styles.legendHatch} /> depends on the tool
        </span>
      </div>

      <p className={styles.hiddenSummary}>
        Hidden on private transfers: sender (via gateway), recipient, token, amount, and private payment note.
      </p>

      <p className={styles.figureNote}>
        Deposits, public withdrawals, and external DeFi trades still show token and amount on-chain.{' '}
        <Link href="/compare">Compare all privacy tools</Link>.
      </p>
    </figure>
  )
}

const TRACE_STEP_MS = [6200, 6600, 7000] as const

function ProtocolTracePanel({ activeCase }: { activeCase: PoolCase }) {
  const [ref, inView] = useInView<HTMLDivElement>()
  const stepper = useAutoStepper({
    count: 3,
    durations: TRACE_STEP_MS,
    active: inView,
    resetKey: activeCase.id,
  })
  const toneClass =
    activeCase.tone === 'exit'
      ? styles.traceExit
      : activeCase.tone === 'receipt'
        ? styles.traceReceipt
        : ''

  return (
    <div ref={ref} className={`${styles.tracePanel} ${toneClass}`}>
      <div className={styles.traceMetaRow}>
        <p className={styles.traceMeta}>{activeCase.stageMeta}</p>
        <button
          type="button"
          className={m.playBtn}
          onClick={stepper.togglePlay}
          aria-label={stepper.playing ? 'Pause walkthrough' : 'Play walkthrough'}
        >
          {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
        </button>
      </div>

      <PoolScene
        caseId={activeCase.id}
        step={stepper.step}
        cycle={stepper.cycle}
        reduced={stepper.reduced}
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

      <div className={styles.traceFooter}>
        <p className={styles.traceResult}>{activeCase.resultText}</p>
        <dl className={styles.boundaryLedger}>
          <div>
            <dt>Stays private</dt>
            <dd>{activeCase.hiddenLabel}</dd>
          </div>
          <div>
            <dt>Visible on Solana</dt>
            <dd>{activeCase.publicLabel}</dd>
          </div>
        </dl>
      </div>
    </div>
  )
}

const HANDOFF_STEPS = ['Prove', 'Send', 'Membership', 'Conservation', 'Nullifier', 'Accepted'] as const
const HANDOFF_MS = [1700, 1300, 950, 950, 950, 3200] as const
const CHAIN_CHECKS = [
  'Confirms the balance belongs to a real deposit in the shared pool',
  'Verifies exact value is conserved so no tokens are created out of thin air',
  'Marks the note spent so it can never be double-spent',
] as const

/** Device → compact zero-knowledge proof → Solana checks, with the spending key pinned to the device. */
function ProofHandoff() {
  const [ref, inView] = useInView<HTMLDivElement>()
  const stepper = useAutoStepper({ count: HANDOFF_STEPS.length, durations: HANDOFF_MS, active: inView })
  const step = stepper.reduced ? HANDOFF_STEPS.length - 1 : stepper.step

  return (
    <div ref={ref} className={styles.mechanism} data-step={step}>
      <article className={styles.device}>
        <h3>On your device</h3>
        <p>
          Your browser scans Solana directly and builds a tiny zero-knowledge proof in seconds.
          Your spending key never leaves your phone or laptop: no server, custodian, or gateway ever
          sees it.
        </p>
        <div className={styles.deviceWork} aria-hidden="true">
          <span className={`${m.chip} ${styles.deviceKey}`} data-tone="key">
            <KeyRound size={11} /> spend key <Lock size={10} />
          </span>
          <span className={styles.proveTrack}>
            <span
              key={step === 0 ? `prove-${stepper.cycle}` : 'proved'}
              className={styles.proveFill}
              data-state={step === 0 ? 'proving' : 'done'}
            />
          </span>
          <span className={styles.proveLabel}>{step === 0 ? 'Proving…' : 'Proof ready · key stays'}</span>
        </div>
        <span className={styles.deviceMeta}>100% self-custodial · Recover with Phantom, Solflare &amp; Backpack or export an encrypted portable backup / standalone random-seed vault</span>
      </article>

      <div className={styles.proofLink} aria-hidden="true">
        <span className={styles.proofLinkLabel}>ZK proof</span>
        <span className={styles.proofTrack}>
          <span
            key={step === 1 ? `send-${stepper.cycle}` : 'rest'}
            className={styles.proofPacket}
            data-state={step < 1 ? 'waiting' : step === 1 ? 'sending' : 'arrived'}
          />
          <ArrowRight size={16} className={styles.proofArrow} />
        </span>
        <span className={styles.proofLinkSub}>No keys sent</span>
      </div>

      <article className={styles.chain}>
        <h3>Verified on Solana</h3>
        <ul>
          {CHAIN_CHECKS.map((check, idx) => (
            <li key={check} data-state={step >= idx + 2 ? 'ok' : 'pending'}>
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
              Verified on-chain
            </span>
          ) : (
            <span className={styles.chainWaiting} aria-hidden="true">
              {step < 2 ? 'Waiting for a proof' : 'Checking…'}
            </span>
          )}
          <button
            type="button"
            className={styles.handoffToggle}
            onClick={stepper.togglePlay}
            aria-label={stepper.playing ? 'Pause proof animation' : 'Play proof animation'}
          >
            {stepper.playing ? <Pause size={12} aria-hidden="true" /> : <Play size={12} aria-hidden="true" />}
          </button>
        </div>
        <div className={styles.vaultLinks}>
          <a
            href={`${solscanAddress(AUDREN.vaultAuthPda)}#portfolio`}
            target="_blank"
            rel="noreferrer"
          >
            Inspect public pool vault on Solscan <ArrowUpRight size={13} />
          </a>
          <Link href="/architecture">
            Read the full technical spec <ArrowRight size={13} />
          </Link>
        </div>
      </article>
    </div>
  )
}

export function LandingExperience() {
  const [activeIdx, setActiveIdx] = useState(0)
  const [scenarioIdx, setScenarioIdx] = useState(0)
  const current = POOL_CASES[activeIdx]
  const scenario = HOLDINGS_SCENARIOS[scenarioIdx]

  const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault()
      setActiveIdx((idx + 1) % POOL_CASES.length)
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault()
      setActiveIdx((idx - 1 + POOL_CASES.length) % POOL_CASES.length)
    }
  }

  const handleScenarioKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault()
      setScenarioIdx((idx + 1) % HOLDINGS_SCENARIOS.length)
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault()
      setScenarioIdx((idx - 1 + HOLDINGS_SCENARIOS.length) % HOLDINGS_SCENARIOS.length)
    }
  }

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="home" />
      <main>
        {/* HERO */}
        <section>
          <div className={`container ${styles.hero}`}>
          <div className={styles.heroCopy}>
            <h1>Composable shielded primitives on Solana: private payments, arbitrary DeFi CPI, and live balance proofs.</h1>
            <p>
              Shield your existing SOL, USDC, and Solana tokens in one unified pool with zero
              wrapper tokens and zero protocol fee. Send privately, compose atomically with any
              Solana program via ExecViaEscrow or on-chain audren-cpi, or prove holdings without
              ever revealing your wallet or exact balance.
            </p>
            <div className={styles.actions}>
              <Link href="/demo" className="btn-ink">
                Open App
              </Link>
              <Link href="/demo/?mode=sandbox" className={styles.textLink}>
                Try free with Devnet test SOL
              </Link>
              <Link href="/demo/?mode=verify" className={styles.textLink}>
                Try sample balance proofs
              </Link>
            </div>
          </div>

          <PrivacyComparisonCard />

          <p className={styles.heroBoundary}>
            Your Phantom, Solflare, or Backpack wallet recovers your private vault automatically on
            any device: closing your browser never loses your funds.{' '}
            <Link href="/faq">How wallet recovery &amp; privacy work</Link>.
          </p>
          </div>
        </section>

        {/* ASSET SUPPORT STRIP */}
        <section className={styles.assetBand} aria-label="Supported Solana assets">
          <div className={`container ${styles.assetBandInner}`}>
            <div className={styles.assetLead}>
              <p className={styles.assetHeading}>Your real Solana tokens. No wrapped IOUs. No protocol fee.</p>
              <p className={styles.assetNote}>
                Shield native SOL, USDC, and standard Solana tokens directly inside one shared pool.
                Transactions pay only standard Solana network fees and permanent account rent (~0.00037 to 0.0082 SOL under active SIMD-0437-3 rent).
              </p>
            </div>
            <div className={styles.assetTypes}>
              <span>Native SOL</span>
              <span>USDC &amp; SPL tokens</span>
              <span>Token-2022</span>
            </div>
          </div>
        </section>

        {/* FOUR THINGS YOU CAN DO */}
        <section id="use-cases">
          <div className={`container ${styles.lifeSection}`}>
          <div className={styles.sectionIntro}>
            <h2>Shield once. Pay privately, trade DeFi, or prove what you hold.</h2>
            <p>
              Everything happens inside one shared pool on Solana: no accounts to sign up for, no
              waiting periods, and your funds are ready to use the moment a transaction confirms.
            </p>
          </div>

          <div
            className={styles.usecaseNav}
            role="tablist"
            aria-label="What you can do with Audren"
          >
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
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={activeIdx === idx ? styles.selected : ''}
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
                {current.txHref && current.txHref.startsWith('http') ? (
                  <a
                    className={styles.txActionLink}
                    href={current.txHref}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {current.txLabel} <ArrowUpRight size={14} />
                  </a>
                ) : (
                  <Link className={styles.txActionLink} href={current.txHref ?? '/demo/?mode=sandbox'}>
                    {current.txLabel} <ArrowRight size={14} />
                  </Link>
                )}
              </div>
            </div>

            <ProtocolTracePanel activeCase={current} />
          </div>

          <p className={styles.editorialNote}>
            <span className={styles.noteLead}>Good privacy takes real activity, not just big numbers.</span>{' '}
            The pool is still early, so privacy gets stronger as more independent people use it.
            Matching deposit and withdrawal amounts close together in time can still create clues.
          </p>
          </div>
        </section>

        {/* PROVE WHAT YOU HOLD SPOTLIGHT */}
        <section className={styles.holdingsSection} id="prove-holdings">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>Prove what you hold without showing your wallet.</h2>
              <p>
                Connecting a public wallet exposes your entire financial history, and screenshots are
                trivial to fake. With Audren, you prove you own a token (amount hidden) or hold at least a chosen
                amount live on Solana with zero transaction fees and zero risk to your funds.
              </p>
            </div>

            <div className={styles.holdingsHowStrip} aria-label="How a private balance proof works">
              <div className={styles.holdingsHowStep}>
                <span className={styles.holdingsStepNum}>Step 1 · Choose your claim</span>
                <p>
                  Pick a minimum threshold (like ≥ 20 SOL or ≥ 10,000 USDC), prove you own a token
                  without showing how much, or bundle multiple tokens into a portfolio proof.
                </p>
              </div>
              <div className={styles.holdingsHowStep}>
                <span className={styles.holdingsStepNum}>Step 2 · Prove free on your device</span>
                <p>
                  Your browser builds a cryptographically verified zero-knowledge proof locally in ~4 seconds. No
                  on-chain transaction, no Solana transaction fees, and your funds never move or
                  leave your vault.
                </p>
              </div>
              <div className={styles.holdingsHowStep}>
                <span className={styles.holdingsStepNum}>Step 3 · Anyone verifies live</span>
                <p>
                  An app, OTC desk, or VIP Gateway checks the math in ~30 ms plus one Solana RPC
                  check confirming the funds are real and still unspent today.
                </p>
              </div>
            </div>

            <div
              className={styles.holdingsPresets}
              role="tablist"
              aria-label="Private proof of holdings examples"
            >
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
                  onKeyDown={(e) => handleScenarioKeyDown(e, idx)}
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
                  <Lock size={13} aria-hidden="true" /> Only visible to you
                </span>
                <h3>{scenario.vaultTitle}</h3>
                <p className={styles.holdingsDesc}>{scenario.vaultSummary}</p>
                <div className={styles.holdingsRows}>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Real balance</span>
                    <span className={styles.holdingsRowVal}>{scenario.vaultBalance}</span>
                  </div>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Kept private</span>
                    <span className={styles.holdingsRowVal}>{scenario.vaultExtra}</span>
                  </div>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Use case</span>
                    <span className={styles.holdingsRowVal}>{scenario.useCase}</span>
                  </div>
                </div>
              </article>

              <article className={styles.holdingsCardPublic}>
                <span className={`${styles.holdingsBadge} ${styles.holdingsBadgeVerified}`}>
                  <ShieldCheck size={14} aria-hidden="true" /> What the app or counterparty sees
                </span>
                <h3>{scenario.provenHeadline}</h3>
                <p className={styles.holdingsDesc}>{scenario.provenSub}</p>
                <div className={styles.holdingsRows}>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Verified claim</span>
                    <span className={styles.holdingsRowVal}>{scenario.provenClaim}</span>
                  </div>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Hidden from verifier</span>
                    <span className={styles.holdingsRowHidden}>{scenario.hiddenItems}</span>
                  </div>
                  <div className={styles.holdingsRow}>
                    <span className={styles.holdingsRowLabel}>Cost &amp; verification</span>
                    <span className={styles.holdingsRowVal}>
                      {scenario.id === 'receipt'
                        ? 'Free · Mode 1 receipt matched against Solana'
                        : 'Free · ~30 ms in browser or server + 1 Solana RPC check'}
                    </span>
                  </div>
                </div>
              </article>
            </div>

            <div className={styles.holdingsActions}>
              <Link href={scenario.demoHref} className="btn-paper">
                {scenario.demoCta} <ArrowRight size={15} />
              </Link>
              {scenario.id === 'receipt' ? (
                <Link href="/demo/?mode=verify" className={styles.holdingsDarkLink}>
                  Or try verifying a holdings sample proof (no wallet)
                </Link>
              ) : (
                <Link href="/demo/?mode=sandbox" className={styles.holdingsDarkLink}>
                  Create a live Devnet proof yourself (free, no wallet)
                </Link>
              )}
            </div>

            <p className={styles.holdingsNote}>
              <span className={styles.holdingsNoteLead}>Honest note on how live verification works:</span>{' '}
              Each proof covers one shielded token (combine multiple proofs for a multi-asset
              portfolio), while single-payment receipts verify one specific transfer. To confirm
              your funds have not already been spent, the verifier checks that note&rsquo;s spend
              mark on Solana; make a quick private transfer to yourself afterward if you don&rsquo;t
              want them noticing when you spend it later.
            </p>
          </div>
        </section>

        {/* LIVE SOLANA DEFI */}
        <section className={styles.defiSection} id="defi-primitives">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>Compose with arbitrary Solana DeFi programs from a shared escrow.</h2>
              <p>
                ExecViaEscrow (0x15) is a protocol-neutral 1-transaction CPI primitive: a shared
                temporary escrow invokes any compatible external Solana contract (excluding Audren
                and 5 core system/token/registry programs enforced by the Escrow Firewall) and seals
                measured net output straight into a fresh private balance (via a Gateway to hide your
                fee payer, or Direct Self-Pay using your connected wallet). Solana programs can also
                CPI inbound via #![no_std] audren-cpi. Below are live Mainnet reference integrations.
              </p>
            </div>

            <EscrowRail />

            <div className={styles.defiGrid}>
              <article className={styles.defiCell} data-flow="dex">
                <h3>Token swaps</h3>
                <p>
                  Swap SOL, USDC, and Solana tokens directly from your private balance through top
                  Solana liquidity aggregators (Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute), with
                  on-chain minimum-output protection and automatic reshielding.
                </p>
                <span className={styles.defiFlowTag}>
                  Private balance → Best DEX route → Private output
                </span>
              </article>

              <article className={styles.defiCell} data-flow="lend">
                <h3>Lending yield</h3>
                <p>
                  Live on Mainnet with Kamino Lending: supply shielded USDC in one step, hold
                  interest-bearing cUSDC privately in your vault, and redeem back to USDC whenever
                  you want from the Web Wallet or SDKs.
                </p>
                <span className={styles.defiFlowTag}>
                  Private USDC → Kamino Lending → Private cUSDC
                </span>
              </article>

              <article className={styles.defiCell} data-flow="vault">
                <h3>Yield vaults</h3>
                <p>
                  Live on Mainnet with Kamino Prime USDC Vault: enter or exit single-call yield
                  vaults straight from your private balance and keep your vault shares hidden until
                  you withdraw.
                </p>
                <span className={styles.defiFlowTag}>
                  Private USDC → Kamino Vault → Private shares
                </span>
              </article>

              <article className={styles.defiCell} data-flow="stake">
                <h3>Liquid staking</h3>
                <p>
                  Convert private SOL into liquid staking tokens like JitoSOL or mSOL in one
                  transaction so you can earn staking rewards without holding them on your public
                  wallet.
                </p>
                <span className={styles.defiFlowTag}>
                  Private SOL → Liquid staking → Private JitoSOL
                </span>
              </article>

              <article className={styles.defiCell} data-flow="lp">
                <h3>Perp LP tokens</h3>
                <p>
                  Buy or sell pooled liquidity tokens like Jupiter JLP in one atomic transaction
                  and keep your position private inside your vault.
                </p>
                <span className={styles.defiFlowTag}>
                  Private USDC → Aggregator route → Private JLP
                </span>
              </article>

              <article className={`${styles.defiCell} ${styles.defiCellSession}`} data-flow="session">
                <h3>Borrowing &amp; perps via fresh sessions</h3>
                <p>
                  Want to borrow or trade perps on apps that require a persistent wallet? Fund a
                  brand-new 0-SOL session wallet directly from your private balance, trade normally,
                  and sweep all remaining SOL back when you close out.
                </p>
                <span className={styles.defiFlowTag}>
                  Private exit → Fresh 0-SOL session → Sweep back
                </span>
              </article>
            </div>

            <p className={styles.editorialNote}>
              <span className={styles.noteLead}>Clear DeFi privacy boundary.</span> External swaps,
              lending calls, and session-wallet positions are public on Solana (anyone can see the
              protocol, tokens, and amounts traded). Audren hides which earlier private balance
              funded the trade and keeps your main wallet out of the transaction when using a
              gateway.
            </p>
          </div>
        </section>

        {/* WHY AUDREN */}
        <section id="why-audren">
          <div className={`container ${styles.cardsSection}`}>
          <div className={styles.sectionIntro}>
            <h2>Why everyday users and builders pick Audren.</h2>
            <p>
              Other tools either leave your wallets exposed, lock tokens into tiny single-asset
              pools, depend on centralized operators, or force you off Solana. Audren keeps the
              experience simple while staying fully self-custodial.
            </p>
          </div>

          <div className={styles.compareGrid}>
            <article className={`${styles.compareCol} ${styles.compareColAudren}`}>
              <h3>Full transfer privacy by default</h3>
              <p className={styles.colLead}>
                One shared pool mixes SOL, USDC, and Solana tokens together, with no waiting for
                &ldquo;anonymous modes&rdquo; and no isolated per-token pools.
              </p>
              <ul className={styles.colList}>
                <li>Hides sender (via gateway), recipient, token, and amount</li>
                <li>Zero protocol fee and zero account registration</li>
                <li>Prove holdings (≥ X or token ownership, amount hidden) or export single-payment receipts anytime</li>
              </ul>
            </article>

            <article className={`${styles.compareCol} ${styles.compareColAudren}`}>
              <h3>No mandatory middlemen or lock-in</h3>
              <p className={styles.colLead}>
                Works over ordinary Solana RPC with no centralized indexers, no trusted hardware
                servers, and no signing committees standing between you and your funds.
              </p>
              <ul className={styles.colList}>
                <li>Spending keys stay strictly on your device; your Solana wallet recovers your vault on any browser</li>
                <li>Pay Solana fees yourself or pick any open third-party Gateway</li>
                <li>Full withdrawals remain open during soft pauses, with on-chain VaultGuard outflow caps and a permissionless soundness canary for cryptographic emergencies</li>
              </ul>
            </article>

            <article className={`${styles.compareCol} ${styles.compareColAudren}`}>
              <h3>Composable primitives &amp; open SDKs</h3>
              <p className={styles.colLead}>
                Build custom shielded wallets, DeFi protocols, or on-chain CPIs with zero vendor
                lock-in, or try the live reference Web Vault with Phantom, Solflare, or Backpack.
              </p>
              <ul className={styles.colList}>
                <li>Protocol-neutral ExecViaEscrow (0x15) + #![no_std] audren-cpi, proven live on Mainnet swaps &amp; Kamino</li>
                <li>Open-source Rust, TypeScript, Swift (iOS), and Kotlin (Android) SDKs (138 UniFFI exports)</li>
                <li>Verify live balance proofs in ~30 ms + 1 Solana RPC check (pure JS, no WASM)</li>
              </ul>
            </article>
          </div>

          <div className={styles.cardsFoot}>
            <Link className={styles.textLink} href="/compare">
              Compare Audren against other Solana privacy tools <ArrowRight size={15} />
            </Link>
            <Link className={styles.textLink} href="/how-it-works">
              See how Audren works step by step <ArrowRight size={15} />
            </Link>
          </div>
          </div>
        </section>

        {/* PUBLIC VAULT ASSETS & LOCAL PROVING */}
        <section className={styles.mechanismSection} id="how-it-works">
          <div className="container">
            <div className={styles.sectionIntro}>
              <h2>Your keys stay on your device. Solana verifies the math.</h2>
              <p>
                Anyone can inspect the pooled SOL and tokens held by the Audren program on Solscan.
                Your device creates the zero-knowledge proof locally and sends only the proof, never
                your private key.
              </p>
            </div>

            <ProofHandoff />

            <div className={styles.gatewayBanner}>
              <div>
                <h3>No middleman lock-in: self-pay or deploy your own Gateway in 1 click.</h3>
                <p>
                  Because Solana requires a fee payer on every transaction, optional Gateways let
                  someone else pay the network fee so your public wallet never appears on-chain.
                  Self-pay anytime, or deploy a Mainnet-ready Cloudflare Workers Gateway in ~45
                  seconds with custom fees, compliance, or holder-VIP rules.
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
                <Link href="/gateways" className={styles.textLink}>
                  Policy builder &amp; setup <ArrowRight size={15} />
                </Link>
              </div>
            </div>
          </div>
        </section>

        {/* ON-CHAIN TRANSACTIONS & PRE-AUDIT NOTICE */}
        <section id="security">
          <div className={`container ${styles.proofSection}`}>
          <div>
            <h2>Verify real Mainnet transactions yourself.</h2>
            <p>
              Don&rsquo;t take our word for it: open real settled Mainnet transactions directly on
              Solscan, inspect the verified open-source build, or review the on-chain program{' '}
              <code>
                {AUDREN.programId.slice(0, 8)}…{AUDREN.programId.slice(-6)}
              </code>
              .
            </p>

            <div className={styles.linkGroups}>
              <div className={styles.linkGroup}>
                <span className={styles.linkGroupLabel}>Real Mainnet transactions</span>
                <div className={styles.proofLinks}>
                  {(
                    [
                      ['depositTx', 'Deposit'],
                      ['transferTx', 'Private transfer'],
                      ['swapTx', 'Private DEX swap'],
                      ['lendingSupplyTx', 'Kamino Lending'],
                      ['vaultDepositTx', 'Kamino Vault'],
                      ['withdrawTx', 'Full withdrawal'],
                      ['archiveRootTx', 'Root checkpoint'],
                    ] as const
                  ).map(([key, label]) => (
                    <a
                      key={key}
                      href={solscanTx(AUDREN.mainnet[key])}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {label}
                      <ArrowUpRight size={13} />
                    </a>
                  ))}
                </div>
              </div>

              <div className={styles.linkGroup}>
                <span className={styles.linkGroupLabel}>Open-source &amp; build verification</span>
                <div className={styles.proofLinks}>
                  <a
                    href={explorerAddress(AUDREN.programId, 'verified-build')}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Verified build <ArrowUpRight size={13} />
                  </a>
                  <a
                    href={explorerAddress(AUDREN.programId, 'idl')}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Program IDL <ArrowUpRight size={13} />
                  </a>
                  <a
                    href={explorerAddress(AUDREN.programId, 'security')}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Security metadata <ArrowUpRight size={13} />
                  </a>
                  <a href={solscanAddress(AUDREN.programId)} target="_blank" rel="noreferrer">
                    Program account <ArrowUpRight size={13} />
                  </a>
                  <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer">
                    Post-Quantum Security Guide <ArrowUpRight size={13} />
                  </a>
                  <a href={AUDREN.engineeringReviewUrl} target="_blank" rel="noreferrer">
                    Engineering &amp; Scaling Review <ArrowUpRight size={13} />
                  </a>
                </div>
              </div>
            </div>
          </div>

          <div className={styles.asideStack}>
            <aside className={styles.trustAside}>
              <h3>Early pre-audit release: know the real risks</h3>
              <p>
                Audren is Apache-2.0 open source and currently pre-audit: no independent security
                audit has been published yet, one operator key can still upgrade the Solana BPF
                program binary directly with no native BPF loader timelock (while Pool #0 admin
                governance enforces on-chain selective timelocks), and while Phase 1 uses the public
                Zcash BLS12-381 Powers of Tau (87 contributions plus Bitcoin beacon #88), the
                circuit-specific Phase-2 setup currently includes only Audren&rsquo;s own
                contributions (upgradeable in place via <code>RotateVk</code> once community
                contributors join). Token issuers (like Circle for USDC) keep their normal freeze
                controls. Start with small amounts you&rsquo;re comfortable testing, or try
                everything free on Devnet first.
              </p>
              <Link href="/architecture">
                Read the full security model &amp; technical spec <ArrowRight size={14} />
              </Link>
            </aside>

            <aside className={styles.trustAside}>
              <h3>Quantum readiness: what is protected today</h3>
              <p>
                Hash-based note ownership, hybrid post-quantum confidentiality for supported
                recipient memos, and classical BLS12-381 spend soundness. Note ownership,
                commitments, nullifiers, and the unified H = 26 forest (plus parallel SHA-256
                migration frontier) are 100% hash-based; third-party recipient memos use 1-tx hybrid
                post-quantum X-Wing (ML-KEM-768 + X25519), static self-owned memos and{' '}
                <code>audren-bearer/v2</code> (<code>audb1…</code>) bearer memos use symmetric
                nk-keyed ChaCha20-Poly1305, past Groth16 proofs satisfy formal zero-knowledge with
                fresh CSPRNG randomness, and hosted endpoints enforce TLS 1.3 minimum with hybrid
                post-quantum X25519MLKEM768 preferred. Classical boundaries remain on interim
                BLS12-381 proof soundness and Solana L1 Ed25519 signatures, guarded on-chain by
                per-mint VaultGuard outflow caps, PoolGuardian hard-freeze, selective timelocks,
                in-place RotateVk, permissionless TripSoundnessCanary, and ArchiveRoot SHA-256
                checkpoints for future STARK cutover.
              </p>
              <div className={styles.trustAsideLinks}>
                <Link href="/architecture#quantum-readiness">
                  Primitive readiness matrix <ArrowRight size={14} />
                </Link>
                <Link href="/faq">
                  Quantum FAQ <ArrowRight size={14} />
                </Link>
              </div>
            </aside>
          </div>
          </div>
        </section>

        {/* CLOSING BAND */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Try Audren free in your browser, or build with our SDKs.</h2>
              <p>
                Test private transfers and live zero-knowledge proofs of holdings on Devnet with no
                wallet required, connect Phantom on Mainnet, or integrate Audren into your own app
                with our Rust, TypeScript, Swift, and Kotlin SDKs.
              </p>
            </div>
            <div className={styles.actions}>
              <Link href="/demo" className="btn-paper">
                Open App
              </Link>
              <Link href="/developers" className={styles.buildLink}>
                Developer docs &amp; SDKs <ArrowRight size={15} />
              </Link>
              <Link href="/gateways" className={styles.buildLink}>
                Deploy a Gateway <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="home" />
    </div>
  )
}
