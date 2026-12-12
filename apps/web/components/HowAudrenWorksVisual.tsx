'use client'

import { useState } from 'react'
import Link from 'next/link'
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  Pause,
  Play,
  RefreshCw,
} from 'lucide-react'
import { AUDREN, solscanAddress, solscanTx } from '@/lib/protocol'
import { AttackSimulator } from '@/components/motion/AttackSimulator'
import { ProgressTrack } from '@/components/motion/SceneControls'
import { StealthDemo } from '@/components/motion/StealthDemo'
import { ViewTagScanner } from '@/components/motion/ViewTagScanner'
import { useAutoStepper, useInView } from '@/components/motion/hooks'

type FlowId =
  | 'public-to-private'
  | 'private-to-private'
  | 'private-swap'
  | 'prove-holdings'
  | 'prove-or-exit'

interface FlowStep {
  actor: string
  title: string
  shortLabel: string
  packetLabel: string
  detail: string
  cryptoTag: string
}

interface SolscanField {
  label: string
  visibility: 'hidden' | 'visible' | 'verified'
  badge: string
  value: string
}

interface FlowDefinition {
  id: FlowId
  tabTitle: string
  tabSub: string
  exampleHeadline: string
  exampleNote: string
  txHref: string
  txLabel: string
  demoHref: string
  demoLabel: string
  steps: [FlowStep, FlowStep, FlowStep, FlowStep]
  solscan: SolscanField[]
}

const FLOWS: FlowDefinition[] = [
  {
    id: 'public-to-private',
    tabTitle: 'Public → Private',
    tabSub: 'Shield SOL, USDC, or supported tokens',
    exampleHeadline: 'Alice shields 500 USDC into a private aud1… address from her regular Phantom wallet',
    exampleNote:
      'Deposits require zero proofs and no Audren account: just sign a normal Solana transaction with Phantom, Solflare, or Backpack. Works with native SOL, USDC, classic SPL tokens, and supported Token-2022 tokens.',
    txHref: solscanTx(AUDREN.mainnet.depositTx, 'mainnet'),
    txLabel: 'Inspect real Mainnet deposit',
    demoHref: '/demo',
    demoLabel: 'Shield in the Wallet App',
    steps: [
      {
        actor: 'Public Solana wallet',
        title: 'Any Solana wallet, supported tokens',
        shortLabel: 'Pick 500 USDC and enter a private audpq1… / aud1… address',
        packetLabel: '500 USDC + audpq1… / aud1…',
        detail:
          'Choose SOL, USDC, or any supported Solana token and enter a reusable audpq1… (zero-RPC full PQ) or compact aud1… address. No zero-knowledge proof is needed to deposit: your wallet simply signs one standard Solana transaction and pays normal network fees plus small permanent storage rent.',
        cryptoTag: '1 standard wallet signature · Zero ZK proof needed',
      },
      {
        actor: 'One-time stealth key',
        title: 'Fresh private receiver & encrypted note',
        shortLabel: 'Creates a one-time receiving key for this deposit only',
        packetLabel: 'Sealed note + encrypted memo',
        detail:
          'Combining the recipient’s spend and hybrid PQ X-Wing KEM public keys with fresh randomness, the deposit derives a brand-new, one-time stealth owner that nobody else can link back to the reusable audpq1… / aud1… address, and encrypts the token and amount into a 106-byte memo plus 1,120-byte X-Wing capsule only the receiver can read (self-deposits encrypt directly with your post-quantum symmetric nk key).',
        cryptoTag: 'Fresh one-time stealth address · End-to-end encrypted memo',
      },
      {
        actor: 'Shared Solana pool',
        title: 'Tokens enter the shared vault; ready immediately',
        shortLabel: '500 USDC enters shared vault · pool updates inline',
        packetLabel: 'Shared multi-asset pool',
        detail:
          'Solana moves the real tokens directly into the shared program vault (native SOL wraps automatically, with no Audren IOU token) and updates the pool’s live history right inside the same transaction so there is zero waiting period.',
        cryptoTag: 'Real SOL & SPL tokens · Instant root update · Zero cranks',
      },
      {
        actor: 'Your private balance',
        title: 'Found directly from Solana RPC with no indexer',
        shortLabel: 'Your browser decrypts only notes addressed to you',
        packetLabel: '+500 USDC Private',
        detail:
          'Your device scans public pool pages directly from ordinary Solana RPC, skips stranger memos with a quick 2-byte tag check, and verifies every decrypted note against Solana so forged memos can never fake a balance. Your funds are spendable the moment the transaction confirms.',
        cryptoTag: 'Ordinary Solana RPC · Zero indexer · Spendable immediately',
      },
    ],
    solscan: [
      {
        label: 'Sender (Alice)',
        visibility: 'visible',
        badge: 'Visible at entry',
        value: '7mQ2…9xRa deposited 500 USDC into the shared Audren pool',
      },
      {
        label: 'Recipient (You)',
        visibility: 'hidden',
        badge: 'Not directly linked',
        value: 'A fresh one-time key is published instead of your audpq1… / aud1… address (note: deposit amount and timing are public)',
      },
      {
        label: 'Link to other payments',
        visibility: 'hidden',
        badge: 'Fresh key',
        value: 'Every payment uses a unique one-time key, never your reusable address',
      },
      {
        label: 'Later private transfers',
        visibility: 'hidden',
        badge: 'Hidden input',
        value: 'Future spends hide which deposit funded them; timing and matching amounts can still create clues',
      },
    ],
  },
  {
    id: 'private-to-private',
    tabTitle: 'Private → Private',
    tabSub: 'Send without showing your wallet',
    exampleHeadline: 'You send 500 USDC privately to Bob’s audpq1… / aud1… address',
    exampleNote:
      'When sent through an optional fee-paying Gateway, Solana observers cannot see which balance you spent, who sent it, who received it, which token moved, or how much. Gateways still see your IP and transaction timing (or you can self-pay directly).',
    txHref: solscanTx(AUDREN.mainnet.transferTx, 'mainnet'),
    txLabel: 'Inspect a Mainnet private send (0 user signers)',
    demoHref: '/demo',
    demoLabel: 'Try Private Send live',
    steps: [
      {
        actor: 'Proof built on your device',
        title: 'Prove ownership without pointing to your deposit',
        shortLabel: '192-byte proof built locally in ~4 seconds',
        packetLabel: 'Local ZK Proof',
        detail:
          'Your browser builds a tiny 192-byte zero-knowledge proof locally in ~4 seconds proving you own unspent funds somewhere in the shared pool without ever revealing which deposit they came from. Your spending key never leaves your device.',
        cryptoTag: 'Local browser proving · ~4s · Keys stay on device',
      },
      {
        actor: 'Hidden token & amount',
        title: 'Solana checks the math without seeing the numbers',
        shortLabel: 'Proves inputs equal outputs with zero counterfeit coins',
        packetLabel: 'Hidden Token & Amount',
        detail:
          'The proof guarantees that the token type matches across inputs and outputs, no tokens are created out of thin air, and every output amount is non-negative, while keeping the token mint and exact amounts completely sealed.',
        cryptoTag: 'Exact value conservation · Hidden token & amounts',
      },
      {
        actor: 'Optional Audren Gateway',
        title: 'Gateway pays network fees so your wallet never signs',
        shortLabel: '1 Solana transaction · Zero user wallet signatures',
        packetLabel: 'Relayed Solana Tx',
        detail:
          'Send the finished proof through any open Audren Gateway (or self-pay with your own wallet or a burner wallet). Gateways cannot alter your recipient or amount, and can sponsor free transfers, accept subscriptions, or collect a small fee.',
        cryptoTag: 'Optional Gateway · 0 user signers · Cannot alter outputs',
      },
      {
        actor: 'Bob’s private balance',
        title: 'Settles in one transaction with optional encrypted memo',
        shortLabel: 'Bob receives 500 USDC + private invoice ref or P2P note (≤ 14 B)',
        packetLabel: 'Bob +500 · Encrypted Memo',
        detail:
          'Solana verifies the proof in a single transaction, blocks double-spending, updates the pool root immediately, and delivers sealed balances to Bob and your change address. Any optional private note or order ID (like "INV-1042" or "Split dinner", up to 14 bytes) stays end-to-end encrypted inside the payment so only Bob (or a merchant’s read-only accounting key) can read it.',
        cryptoTag: 'Verified on Solana · Private encrypted note · Instant spendability',
      },
    ],
    solscan: [
      {
        label: 'Sender wallet',
        visibility: 'hidden',
        badge: 'Absent when relayed',
        value: 'When using a Gateway, only the Gateway pays Solana fees and your wallet never appears on-chain',
      },
      {
        label: 'Recipient (Bob)',
        visibility: 'hidden',
        badge: 'Hidden',
        value: 'Delivered to a fresh one-time key; Bob’s aud1… address and public wallet never appear',
      },
      {
        label: 'Token, amount & note',
        visibility: 'hidden',
        badge: 'Encrypted',
        value: 'Which token moved, how much, and any attached invoice reference or P2P note stay encrypted and unreadable on Solscan',
      },
      {
        label: 'Link to past deposits',
        visibility: 'hidden',
        badge: 'Shared pool',
        value: 'Proof spans the whole pool history; timing and outside metadata still matter',
      },
    ],
  },
  {
    id: 'private-swap',
    tabTitle: 'Shielded DeFi',
    tabSub: 'Swap, lend & earn in 1 tx',
    exampleHeadline: 'Swap tokens or supply to Kamino Lending straight from your private balance',
    exampleNote:
      'One atomic transaction routes your shielded funds through a shared temporary escrow into live Solana DeFi (Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute swaps, Kamino Lending, Kamino Yield Vaults, JitoSOL, or JLP) and seals what comes back into a fresh private balance. The DeFi trade itself (protocol, tokens, amounts) is public, while your main wallet stays off the trade.',
    txHref: solscanTx(AUDREN.mainnet.swapTx, 'mainnet'),
    txLabel: 'Inspect a Mainnet private swap (0 user signers)',
    demoHref: '/demo',
    demoLabel: 'Try Shielded DeFi live',
    steps: [
      {
        actor: 'Private proof',
        title: 'Lock in your route, slippage floor & fee',
        shortLabel: 'Your proof commits to the exact DeFi route & minimum output',
        packetLabel: 'Route-Bound ZK Proof',
        detail:
          'Your browser proves you own the input funds and cryptographically locks in the exact DeFi program, accounts, minimum acceptable output, and any Gateway fee so nobody can redirect your trade or steal slippage.',
        cryptoTag: 'Route-bound proof · Protected slippage floor',
      },
      {
        actor: 'Shared temporary escrow',
        title: 'Program moves funds into a neutral shared escrow',
        shortLabel: 'Shared pool escrow signs the trade, never your wallet',
        packetLabel: 'Token A → Shared Escrow',
        detail:
          'Solana verifies your proof, locks the spent note, and moves the exact trade amount into one of 16 shared temporary escrow accounts. Only the shared escrow interacts with the DeFi app; your main wallet never appears.',
        cryptoTag: '16 shared escrow shards · Strict pre/post safety checks',
      },
      {
        actor: 'Live Solana DeFi',
        title: 'Executes on unmodified Solana liquidity',
        shortLabel: 'DEX swaps, Kamino Lending, yield vaults, or liquid staking',
        packetLabel: 'Live Fill ≥ Minimum',
        detail:
          'In the exact same transaction, the escrow executes the swap, lending supply, or vault deposit against real Mainnet liquidity. If the output falls below your minimum floor or the external app behaves unexpectedly, the entire transaction reverts safely.',
        cryptoTag: 'Live Mainnet liquidity · All-or-nothing atomic safety',
      },
      {
        actor: 'Reshielded automatically',
        title: 'Net proceeds land straight back in a fresh private balance',
        shortLabel: 'Exact received output sealed to your new one-time key',
        packetLabel: 'Private Output Balance',
        detail:
          'Audren measures the exact net tokens received by the vault, handles any Gateway fee or partial-fill refund automatically, and seals the proceeds into a brand-new private note only your wallet can see and spend.',
        cryptoTag: 'Exact measured output · Automatically reshielded',
      },
    ],
    solscan: [
      {
        label: 'DeFi app, tokens & amounts',
        visibility: 'visible',
        badge: 'Public',
        value: 'The external DeFi program, token pair, input amount, and received output are visible on Solana',
      },
      {
        label: 'Your main wallet',
        visibility: 'hidden',
        badge: 'Absent',
        value: 'The Gateway pays Solana fees and the shared escrow executes the trade; your main wallet never signs',
      },
      {
        label: 'Extra unshield step',
        visibility: 'hidden',
        badge: 'None, 1 tx',
        value: 'Spend, DeFi execution, and reshielding all settle atomically in one transaction',
      },
      {
        label: 'Output safety',
        visibility: 'verified',
        badge: 'Enforced on-chain',
        value: 'Solana verifies exact net output ≥ your minimum floor or reverts cleanly',
      },
      {
        label: 'Who owns the new balance',
        visibility: 'hidden',
        badge: 'Owner private',
        value: 'Output lands under a fresh one-time key; who owns it and how it is spent later stay private',
      },
    ],
  },
  {
    id: 'prove-holdings',
    tabTitle: 'Prove Holdings',
    tabSub: 'Prove ≥ X or asset (no wallet)',
    exampleHeadline: 'Prove you hold ≥ 20 SOL (or own a token) without showing your wallet or exact balance',
    exampleNote:
      'Zero-knowledge proofs of holdings run 100% off-chain with zero Solana transaction fees, zero wallet connect, and zero risk to your funds. Great for VIP tiers, OTC counterparties, DAOs, holder gates, or fee-free VIP Gateways. Try verifying real sample proofs right now with no wallet needed.',
    txHref: '/demo/?mode=verify&sample=vip-sol',
    txLabel: 'Try verifying a ≥ 20 SOL sample proof',
    demoHref: '/demo/?mode=verify',
    demoLabel: 'Open Proof Verifier (no wallet)',
    steps: [
      {
        actor: 'Pick your claim',
        title: 'Choose a minimum threshold or token ownership',
        shortLabel: 'e.g. ≥ 20 SOL, ≥ 10,000 USDC, or “owns token” (amount hidden)',
        packetLabel: 'Threshold or Asset Claim',
        detail:
          'Pick the minimum amount you want to prove (like ≥ 20 SOL), prove you simply own a token without revealing whether you hold $5 or $500,000, or combine multiple tokens into a portfolio bundle. Bind the proof to the verifier’s domain and expiry window.',
        cryptoTag: 'Domain-bound · Expiry window · Single token or portfolio',
      },
      {
        actor: 'Prove locally (~4s)',
        title: 'Generate a free proof on your device',
        shortLabel: 'Zero Solana fees · Your funds never move',
        packetLabel: 'Portable Proof / Header',
        detail:
          'Your browser builds a BLS12-381 Groth16 zero-knowledge proof locally in ~4 seconds using the exact same cryptographic circuit, domain-separated off-chain so nobody can ever replay it as an on-chain spend. Your funds stay untouched in your vault.',
        cryptoTag: 'Free off-chain proof · Unspendable on Solana · Zero fees',
      },
      {
        actor: 'Live verification (~30ms)',
        title: 'Anyone verifies live against Solana',
        shortLabel: 'Pure JS math check + 1 Solana RPC call (no WASM)',
        packetLabel: 'Live Unspent Verified',
        detail:
          'Any website, OTC desk, Discord bot, or Audren Gateway checks the proof in ~30 ms in pure JavaScript plus a single Solana RPC batch confirming the pool root is genuine and the backing funds have not already been spent.',
        cryptoTag: '~30 ms pure JS verify · 1 Solana RPC check · Zero WASM',
      },
      {
        actor: 'Exact balance stays secret',
        title: 'Zero wallet doxxing & zero screenshots',
        shortLabel: 'Hides exact balance, wallet address & deposit history',
        packetLabel: 'Verified · Balance Hidden',
        detail:
          'The verifier knows for certain you currently control at least your claimed amount on Solana right now, without ever seeing your real balance, public wallet, or other holdings. (Tip: make a quick private transfer to yourself afterward if you don’t want the verifier noticing when you spend that note later.)',
        cryptoTag: 'Exact amount hidden · Optional self-transfer rotation',
      },
    ],
    solscan: [
      {
        label: 'On-chain transaction',
        visibility: 'hidden',
        badge: 'None (off-chain)',
        value: 'Zero Solana transaction is broadcast and zero transaction fees or rent are paid',
      },
      {
        label: 'Exact balance & wallet',
        visibility: 'hidden',
        badge: 'Hidden from verifier',
        value: 'Verifier sees only your chosen threshold (e.g. ≥ 20 SOL), never your real 42.8 SOL balance or public wallet',
      },
      {
        label: 'Proven claim & freshness',
        visibility: 'verified',
        badge: 'Live on Solana',
        value: 'Verifier confirms the proof is bound to their site, unexpired, and backed by live unspent pool notes',
      },
      {
        label: 'Spend mark caveat',
        visibility: 'visible',
        badge: 'Shared with verifier',
        value: 'Checking live unspentness shares the note spend mark with the verifier; self-transfer afterward to isolate future spends',
      },
    ],
  },
  {
    id: 'prove-or-exit',
    tabTitle: 'Exit, Receipts & Sessions',
    tabSub: 'Withdraw, audit receipts, or 0-SOL sessions',
    exampleHeadline: 'Withdraw to any wallet (even 0-SOL), export a receipt, or fund a fresh DeFi session',
    exampleNote:
      'Exit straight to native SOL or any SPL token (paying fees out of the payout so brand-new 0-SOL wallets work in 1 step), export a single-payment receipt or read-only viewing key for accounting, or spin up disposable session wallets for borrowing and perps.',
    txHref: solscanTx(AUDREN.mainnet.withdrawTx, 'mainnet'),
    txLabel: 'Inspect a Mainnet self-paying withdrawal',
    demoHref: '/demo/?mode=sandbox',
    demoLabel: 'Test Receipts & Exits Free',
    steps: [
      {
        actor: 'Single-payment receipts',
        title: 'Prove one payment without leaking your private note',
        shortLabel: 'Verify 1 payment’s token & amount while private memo text & vault stay hidden',
        packetLabel: 'Mode 1 Receipt',
        detail:
          'Need to prove to a merchant, employer, or accountant that a specific payment happened? Export a single-payment receipt (works even after the balance is spent) and verify it live against Solana with no wallet needed. It reveals only token and amount while keeping your private payment note and all other balances invisible.',
        cryptoTag: 'Mode 1 Receipt · Hides private note · Zero keys shared',
      },
      {
        actor: 'Read-only viewing key',
        title: 'Private merchant checkout, payroll & audit reconciliation',
        shortLabel: 'Auto-matches encrypted invoice IDs & spend history with zero spend keys',
        packetLabel: 'Mode 2 Viewing Key',
        detail:
          'Publish one static aud1… address (or isolate a dedicated Merchant or Payroll sub-account from your vault seed) and hand your backend or accountant a read-only viewing key. It automatically decrypts incoming amounts, private invoice references, and spend status with zero ability to move funds.',
        cryptoTag: 'Mode 2 Viewing Key · Auto-matches invoice IDs · Sub-accounts',
      },
      {
        actor: 'Self-paying withdrawal',
        title: 'Withdraw native SOL to any wallet (even 0 SOL)',
        shortLabel: 'Fees deducted from payout · Full exits stay open during soft pause (within asset limits)',
        packetLabel: 'Direct Native SOL',
        detail:
          'Withdraw straight to any Solana address, exchange, or brand-new 0-SOL wallet: native SOL unwraps automatically, Gateway fees come right out of the withdrawal, and full withdrawals remain open during operational soft pauses within each asset’s VaultGuard per-transaction limit.',
        cryptoTag: 'Atomic WSOL → SOL unwrap · Soft-pause full exits (within VaultGuard limits)',
      },
      {
        actor: 'Fresh DeFi sessions',
        title: 'Recoverable session wallets for perps/borrowing & 0-dust sweep',
        shortLabel: 'Derived from your vault seed · Trade normally, then sweep 100% back',
        packetLabel: '0-Dust Session Sweep',
        detail:
          'For lending borrows or perp margin accounts that need a persistent public signer, derive a deterministic session wallet from your vault seed (so closing your browser never loses an open position), fund it from your private balance, and sweep 100% of remaining SOL back into the pool in 1 click with zero dust left behind.',
        cryptoTag: 'Seed-recoverable sessions · 1-click zero-dust reshield',
      },
    ],
    solscan: [
      {
        label: 'Exit recipient, token & amount',
        visibility: 'visible',
        badge: 'Public at exit',
        value: 'The destination wallet, token, and payout amount are public; which earlier deposit funded it is hidden',
      },
      {
        label: 'Rest of your balance',
        visibility: 'hidden',
        badge: 'Hidden',
        value: 'A single-payment receipt opens only the one payment you choose; your other notes stay private',
      },
      {
        label: '0-SOL wallet bootstrap',
        visibility: 'verified',
        badge: '1 tx, self-paying',
        value: 'A Gateway can take its fee from the withdrawal while delivering native SOL to an empty wallet',
      },
      {
        label: 'Session wallet positions',
        visibility: 'visible',
        badge: 'Public on DeFi app',
        value: 'Borrow, collateral, and perp positions opened by a session wallet are public on that protocol',
      },
      {
        label: 'Permissionless exit',
        visibility: 'verified',
        badge: 'Open during soft pause',
        value: 'Full withdrawals (including native SOL unwrap) stay executable during PAUSE_SOFT within each asset’s VaultGuard per-transaction cap; halted only under PAUSE_HARD_FREEZE',
      },
    ],
  },
]

interface SoundnessItem {
  tag: string
  question: string
  verdict: string
  answer: string
  primitive: string
}

const SOUNDNESS_PILLARS: SoundnessItem[] = [
  {
    tag: 'Double-spend',
    question: 'Can anyone spend the same private balance twice?',
    verdict: 'Blocked permanently on Solana',
    answer:
      'Each private note produces one unique spend mark (nullifier) derived from your nullifier key (shareable in a read-only viewing key), its bundle leaf, and its slot inside the bundle. The first time you spend it, Solana creates a permanent on-chain record for that mark. Any replay attempt sees the record already exists and rejects the transaction immediately.',
    primitive: 'Unique per-note spend marks · Verified on-chain by Solana',
  },
  {
    tag: 'Conservation',
    question: 'Can anyone mint fake tokens or spend negative amounts?',
    verdict: 'Enforced by zero-knowledge math',
    answer:
      'Every spend must satisfy one minimal zero-knowledge circuit guaranteeing that total inputs exactly equal total outputs plus any public withdrawal or fee, the token type matches throughout, and no amount can ever wrap around below zero.',
    primitive: '27,166-constraint BLS12-381 Groth16 · Native Solana verification',
  },
  {
    tag: 'Setup & audit',
    question: 'What is the cryptographic setup and audit status?',
    verdict: 'Open source · Pre-audit release',
    answer:
      'Audren uses one frozen BLS12-381 Groth16 circuit built on the Zcash Powers of Tau (phase1radix2m15, 87 public contributions plus Bitcoin beacon #88) and Audren’s three-contribution BGM17 Phase-2 setup (upgradeable in place via timelocked RotateVk once community contributors join). Until independent Phase-2 contributors join and an external audit is completed, Phase-2 soundness depends on Audren having discarded its setup secrets and the program upgrade authority remains mutable. Full transcripts and verification tools are public on GitHub.',
    primitive: 'Zcash PPoT + BGM17 Phase 2 · In-place RotateVk · Reproducible build',
  },
  {
    tag: 'Stealth privacy',
    question: 'Can anyone look up my balance from my aud1… address?',
    verdict: 'Fresh one-time stealth keys',
    answer:
      'Your reusable aud1… address is never written on Solana. Every incoming payment derives a brand-new one-time stealth key and an encrypted memo that only your device can detect. Note that public deposit/withdrawal amounts and timing can still create clues.',
    primitive: 'One-time stealth keys · End-to-end encrypted memos',
  },
  {
    tag: 'Self-custody',
    question: 'Can Audren, a Gateway, or a viewing-key holder take my funds?',
    verdict: 'Keys stay on device · Full exits open',
    answer:
      'Your spending key never leaves your device. Gateways can only submit the exact transaction you proved (never alter recipients, amounts, or DeFi slippage), viewing keys are strictly read-only, full withdrawals remain open during operational soft pauses within each asset’s VaultGuard per-transaction cap, and on-chain VaultGuard outflow rate caps plus a permissionless provably unsatisfiable BLS12-381 soundness canary protect the vault in cryptographic emergencies. Separate risks: token issuers keep normal mint controls (such as USDC freeze authority), and the Solana BPF program upgrade authority is currently held directly by the operator (planned for hardware multisig; selective on-chain timelocks govern Pool #0 admin actions) during pre-audit.',
    primitive: 'Zero-custody Gateways · Soft-pause full exits (within VaultGuard caps)',
  },
  {
    tag: 'DeFi safety',
    question: 'Can an external DeFi app hijack the escrow or drain slippage?',
    verdict: 'Atomic escrow firewall',
    answer:
      'Before calling any external Solana DeFi app, Audren snapshots every escrow account’s owner, permissions, and SOL balance, verifies nothing was tampered with afterward, enforces your minimum output floor, and measures the exact tokens that actually landed in the vault or reverts the entire transaction.',
    primitive: 'Route-bound proof · Exact net output · All-or-nothing revert',
  },
  {
    tag: 'Quantum readiness',
    question: 'What is already quantum-safe today, and what remains classical?',
    verdict: 'Hybrid PQ X-Wing memos · Classical interim BLS12-381',
    answer:
      'Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. All note ownership (spend_pk, nk), commitments, nullifiers, and the unified H = 26 forest (plus parallel 4-ary SHA-256 mirror) are 100% hash-based; third-party recipient memos use 1-tx hybrid post-quantum X-Wing (ML-KEM-768 + X25519 + SHA3-256); static self-owned deposit/change memos and audren-bearer/v2 (audb1...) bearer memos use symmetric nk-keyed ChaCha20-Poly1305; local caches use nk-pq1 AES-256-GCM; past 192 B Groth16 proofs satisfy formal zero-knowledge with fresh CSPRNG randomness; and hosted endpoints enforce TLS 1.3 minimum with hybrid PQ X25519MLKEM768 preferred. Interim BLS12-381 proof soundness and Solana L1 Ed25519 signatures remain classical today.',
    primitive: 'Poseidon2 & HKDF-SHA256 · 1-tx X-Wing KEM · TLS 1.3 X25519MLKEM768',
  },
  {
    tag: 'Soundness break',
    question: 'What protects funds if BLS12-381 pairings are ever broken?',
    verdict: 'VaultGuard caps · Timelock · Canary · SHA-256 STARK cutover',
    answer:
      'BLS12-381 is treated explicitly as an interim curve: per-mint VaultGuard token-bucket outflow caps bound single-window drain on configured mints (tightening immediately, loosening via timelock); PoolGuardian or pool authority can engage PAUSE_HARD_FREEZE in one transaction; UpdatePool(RotateVk) rotates verifying keys in place; and anyone presenting a forged BLS12-381 proof over the provably unsatisfiable audren/pq1/canary statement can permissionlessly trigger TripSoundnessCanary (0x18). Because note ownership is hash-based and ArchiveRoot (0x19) permanently archives the parallel 32 B sha256_root in 128 B RootCheckpoints, honest depositors can prove unspent ownership into a future post-quantum STARK verifier.',
    primitive: 'VaultGuard · PoolGuardian · RotateVk · TripSoundnessCanary (0x18)',
  },
]

const STEP_DURATION_MS = 4800
const ADDRESS_PARTS = ['prefix', 'spend', 'view'] as const

export function HowAudrenWorksVisual() {
  const [activeFlowId, setActiveFlowId] = useState<FlowId>('public-to-private')
  const [copiedSample, setCopiedSample] = useState<boolean>(false)
  const [hoverPart, setHoverPart] = useState<number | null>(null)

  const [addrRef, addrInView] = useInView<HTMLDivElement>()
  // One guided pass (prefix → spend key → view key), then the whole address rests.
  const addrStepper = useAutoStepper({ count: 4, durations: 2600, active: addrInView, loop: false })
  const focusIdx = hoverPart ?? (addrStepper.reduced || addrStepper.step === 3 ? null : addrStepper.step)
  const addrFocus = focusIdx === null ? 'none' : ADDRESS_PARTS[focusIdx]

  const [theaterRef, theaterInView] = useInView<HTMLDivElement>()
  const flowStepper = useAutoStepper({
    count: 4,
    durations: STEP_DURATION_MS,
    active: theaterInView,
    resetKey: activeFlowId,
  })
  const activeStep = flowStepper.step
  const autoPlay = flowStepper.playing

  const flow = FLOWS.find((f) => f.id === activeFlowId) ?? FLOWS[0]
  const currentStep = flow.steps[activeStep] ?? flow.steps[0]

  const selectFlow = (id: FlowId) => {
    setActiveFlowId(id)
    flowStepper.goTo(0)
  }

  const selectStep = (idx: number) => flowStepper.select(idx)
  const stepPrev = () => flowStepper.select((activeStep + 3) % 4)
  const stepNext = () => flowStepper.select((activeStep + 1) % 4)

  const copySampleAddress = () => {
    const sample =
      'aud1qg9n42kf44uc53l9m6q4vzfewm04uctv0h7zxx43ng9q3pw7h9wnwvm3gtz95fczkvuk6mws85k84x3utx0r6gnr5n6un8x73juc8ce0wxxd8s'
    navigator.clipboard?.writeText(sample).catch(() => {})
    setCopiedSample(true)
    window.setTimeout(() => setCopiedSample(false), 1600)
  }

  const activeCenterPct = 12.5 + activeStep * 25
  const fillWidthPct = (activeStep / 3) * 75

  return (
    <>
      {/* ================================================================
          SECTION 1: YOUR aud1... ADDRESS AND ANIMATED FLOWS
         ================================================================ */}
      <section className="section" id="how-it-works" style={{ paddingTop: 52 }}>
        <div className="container">
          {/* PART A: YOUR REUSABLE PRIVATE ADDRESS ANATOMY */}
          <div
            ref={addrRef}
            className="aud-addr-card"
            data-focus={addrFocus}
            onMouseLeave={() => setHoverPart(null)}
          >
            <div className="aud-addr-head">
              <div className="aud-addr-title-wrap">
                <h3>
                  Share one reusable <code>audpq1…</code> (zero-RPC) or compact <code>aud1…</code>{' '}
                  address to receive through fresh one-time keys.
                </h3>
              </div>
              <span className="mono" style={{ fontSize: 12, color: '#55574e' }}>
                BIP-350 Bech32m (114 chars) · 65-byte payload (0x02 | spend_pk | kem_key_hash) + checksum
              </span>
            </div>

            <div className="aud-addr-specimen">
              <div className="aud-addr-string mono" aria-label="Anatomy of an Audren BIP-350 Bech32m private address">
                <span className="aud-seg is-prefix" data-part="prefix" title="BIP-350 Bech32m human-readable prefix (hrp = aud) and separator">
                  aud1
                </span>
                <span className="aud-seg is-spend" data-part="spend" title="Version 0x02 + 32-byte BLS12-381 Poseidon2 Spend Public Key (5-bit Bech32m; final boundary char also carries 1 MSB of kem_key_hash)">
                  qg9n42kf44uc53l9m6q4vzfewm04uctv0h7zxx43ng9q3pw7h9wnw
                </span>
                <span className="aud-seg is-view" data-part="view" title="32-byte SHA-256 X-Wing KEM Key Hash (resolved via KemKeyRegistry or carried inline in full audpq1… addresses)">
                  vm3gtz95fczkvuk6mws85k84x3utx0r6gnr5n6un8x73juc8ce0
                </span>
                <span className="aud-seg is-prefix" data-part="prefix" title="6-character BIP-350 Bech32m typo-detecting checksum">
                  wxxd8s
                </span>
              </div>
              <button
                type="button"
                className="aud-addr-copy"
                style={{ letterSpacing: 0 }}
                onClick={copySampleAddress}
                aria-label="Copy example aud1 address format"
              >
                {copiedSample ? (
                  <>
                    <Check size={12} /> Copied format
                  </>
                ) : (
                  'Copy example'
                )}
              </button>
            </div>

            <div className="aud-addr-legend">
              <div
                className="aud-legend-item"
                data-part="prefix"
                onPointerEnter={(e) => e.pointerType === 'mouse' && setHoverPart(0)}
              >
                <div>
                  <h4
                    className="mono"
                    style={{
                      margin: '0 0 6px',
                      fontSize: '0.82rem',
                      fontWeight: 500,
                      letterSpacing: 0,
                      color: 'var(--ink)',
                    }}
                  >
                    aud1 + checksum · BIP-350 Bech32m
                  </h4>
                  <p>
                    114-character lowercase Bech32m encoding (<code>hrp = &quot;aud&quot;</code>,
                    version <code>0x02</code>) with a built-in 6-character typo-detecting checksum
                    (plus zero-RPC full <code>audpq1…</code> addresses carrying the 1,216 B X-Wing key inline).
                    Unlike a normal Solana pubkey, explorers cannot look up balances from it.
                  </p>
                </div>
              </div>
              <div
                className="aud-legend-item"
                data-part="spend"
                onPointerEnter={(e) => e.pointerType === 'mouse' && setHoverPart(1)}
              >
                <div>
                  <h4
                    className="mono"
                    style={{
                      margin: '0 0 6px',
                      fontSize: '0.82rem',
                      fontWeight: 500,
                      letterSpacing: 0,
                      color: 'var(--vault)',
                    }}
                  >
                    S · Spend public key (32 B)
                  </h4>
                  <p>
                    Senders combine <code>S</code> with fresh randomness to lock funds into a
                    one-time stealth box that only your private spend key can ever unlock.
                  </p>
                </div>
              </div>
              <div
                className="aud-legend-item"
                data-part="view"
                onPointerEnter={(e) => e.pointerType === 'mouse' && setHoverPart(2)}
              >
                <div>
                  <h4
                    className="mono"
                    style={{
                      margin: '0 0 6px',
                      fontSize: '0.82rem',
                      fontWeight: 500,
                      letterSpacing: 0,
                      color: '#7c5b1e',
                    }}
                  >
                    K · X-Wing KEM key hash (32 B)
                  </h4>
                  <p>
                    SHA-256 commitment to your 1,216 B hybrid PQ X-Wing public key (ML-KEM-768 +
                    X25519), resolved via on-chain <code>KemKeyRegistry</code> or carried inline in
                    full <code>audpq1…</code> addresses so senders encrypt memos quantum-safely.
                  </p>
                </div>
              </div>
            </div>
          </div>

          <StealthDemo />

          {/* PART B: ANIMATED INTERACTIVE FLOW THEATER */}
          <div
            ref={theaterRef}
            className="flow-theater"
            aria-label="Animated step-by-step walkthrough of Audren privacy flows"
          >
            {/* 5 Flow Tabs */}
            <div className="flow-tabs" role="tablist" aria-label="Choose a payment or swap flow">
              {FLOWS.map((item) => {
                const isActive = item.id === flow.id
                return (
                  <button
                    key={item.id}
                    id={`flow-tab-${item.id}`}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    aria-controls="flow-theater-panel"
                    className={`flow-tab-btn ${isActive ? 'is-active' : ''}`}
                    onClick={() => selectFlow(item.id)}
                  >
                    <span className="flow-tab-title">{item.tabTitle}</span>
                    <span className="flow-tab-sub">{item.tabSub}</span>
                  </button>
                )
              })}
            </div>

            <div id="flow-theater-panel" role="tabpanel" aria-labelledby={`flow-tab-${flow.id}`}>
            {/* Scenario Header + Playback Controls */}
            <div className="flow-bar">
              <div className="flow-bar-copy">
                <p className="flow-bar-headline">{flow.exampleHeadline}</p>
                <p className="flow-bar-note">{flow.exampleNote}</p>
              </div>
              <div className="flow-controls">
                <button
                  type="button"
                  className="flow-ctrl-btn"
                  style={{ letterSpacing: 0 }}
                  onClick={flowStepper.togglePlay}
                  aria-label={autoPlay ? 'Pause animation' : 'Auto-play animation'}
                >
                  {autoPlay ? (
                    <>
                      <Pause size={12} /> Pause
                    </>
                  ) : (
                    <>
                      <Play size={12} /> Play
                    </>
                  )}
                </button>
                <button
                  type="button"
                  className="flow-ctrl-btn"
                  onClick={stepPrev}
                  aria-label="Previous step"
                >
                  ←
                </button>
                <span className="flow-step-counter mono">
                  {activeStep + 1} / 4
                </span>
                <button
                  type="button"
                  className="flow-ctrl-btn"
                  onClick={stepNext}
                  aria-label="Next step"
                >
                  →
                </button>
                <button
                  type="button"
                  className="flow-ctrl-btn"
                  onClick={flowStepper.restart}
                  aria-label="Replay flow"
                  title="Replay flow"
                >
                  <RefreshCw size={12} />
                </button>
              </div>
            </div>

            {/* Visual Stage: Animated Packet Rail + 4 Clickable Nodes */}
            <div className="flow-stage">
              <div className="flow-rail-wrap" aria-hidden="true">
                <div className="flow-rail-track">
                  <div className="flow-rail-base" />
                  <div
                    className="flow-rail-fill"
                    style={{ width: `${fillWidthPct}%` }}
                  />
                  {[0, 1, 2, 3].map((dotIdx) => (
                    <span
                      key={dotIdx}
                      className={`flow-rail-dot ${dotIdx === activeStep ? 'is-current' : ''} ${dotIdx < activeStep ? 'is-done' : ''}`}
                      style={{ left: `${12.5 + dotIdx * 25}%` }}
                    />
                  ))}
                  <div
                    className="flow-packet mono"
                    style={{ left: `${activeCenterPct}%`, letterSpacing: 0, border: 'none' }}
                  >
                    <span key={currentStep.packetLabel} className="flow-packet-label">
                      {currentStep.packetLabel}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flow-nodes">
                {flow.steps.map((step, idx) => {
                  const isCurrent = idx === activeStep
                  const isDone = idx < activeStep
                  return (
                    <button
                      key={step.actor}
                      type="button"
                      className={`flow-node ${isCurrent ? 'is-current' : ''} ${isDone ? 'is-done' : ''}`}
                      onClick={() => selectStep(idx)}
                      aria-current={isCurrent ? 'step' : undefined}
                    >
                      <ProgressTrack
                        state={isCurrent ? 'current' : isDone ? 'done' : 'todo'}
                        animate={isCurrent && autoPlay}
                        running={flowStepper.running}
                        duration={flowStepper.duration}
                        resetKey={`${flowStepper.cycle}-${autoPlay}`}
                      />
                      <div className="flow-node-top">
                        <span
                          className="flow-node-num mono"
                          aria-hidden="true"
                          style={{ fontSize: 10, fontWeight: 500 }}
                        >
                          {isDone ? <Check size={11} /> : idx + 1}
                        </span>
                        <span className="flow-node-actor" style={{ letterSpacing: 0 }}>
                          {step.actor}
                        </span>
                      </div>
                      <h4 className="flow-node-title">{step.title}</h4>
                      <p className="flow-node-short">{step.shortLabel}</p>
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Synchronized Spotlight: What Happens Now vs. What Solscan Sees */}
            <div className="flow-compare-split">
              <div className="flow-detail-pane">
                <div className="flow-pane-head" style={{ letterSpacing: 0 }}>
                  <span style={{ fontWeight: 500 }}>What actually happens</span>
                  <span className="flow-pane-actor">{currentStep.actor}</span>
                </div>
                <div key={`${flow.id}-${activeStep}`} className="flow-detail-swap">
                  <h4 className="flow-detail-title">{currentStep.title}</h4>
                  <p className="flow-detail-body">{currentStep.detail}</p>
                </div>
                <div className="flow-crypto-strip mono">
                  <span>{currentStep.cryptoTag}</span>
                </div>
              </div>

              <div className="flow-solscan-pane">
                <div className="flow-pane-head" style={{ letterSpacing: 0 }}>
                  <span style={{ fontWeight: 500 }}>
                    {flow.id === 'prove-holdings'
                      ? 'What the verifier & Solana see'
                      : 'What an observer sees on Solscan'}
                  </span>
                  <span>
                    {flow.id === 'prove-holdings' ? 'Off-chain proof + 1 RPC check' : 'Public ledger view'}
                  </span>
                </div>

                <div key={flow.id} className="flow-solscan-rows">
                  {flow.solscan.map((row, rowIdx) => (
                    <div
                      key={row.label}
                      className={`flow-solscan-row is-${row.visibility}`}
                      style={{ animationDelay: `${rowIdx * 70}ms` }}
                    >
                      <div className="flow-solscan-meta">
                        <span className="flow-solscan-label" style={{ fontWeight: 500 }}>
                          {row.label}
                        </span>
                        <span
                          className={`flow-vis-badge is-${row.visibility}`}
                          style={{ letterSpacing: 0, border: 'none', fontWeight: 500 }}
                        >
                          {row.badge}
                        </span>
                      </div>
                      <p className="flow-solscan-val">{row.value}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Theater Footer */}
            <div className="flow-theater-footer">
              {flow.txHref.startsWith('http') ? (
                <a href={flow.txHref} target="_blank" rel="noreferrer" className="slip-link">
                  {flow.txLabel} <ArrowUpRight size={13} />
                </a>
              ) : (
                <Link href={flow.txHref} className="slip-link">
                  {flow.txLabel} <ArrowRight size={13} />
                </Link>
              )}
              <Link href={flow.demoHref} className="slip-link is-strong" style={{ fontWeight: 500 }}>
                {flow.demoLabel} <ArrowRight size={12} />
              </Link>
            </div>
            </div>
          </div>

          {/* Full-Width Carbon Ink Demo Band */}
          <div className="ink-callout">
            <div className="ink-callout-copy">
              <h3>Run these flows yourself on Mainnet or Devnet.</h3>
              <p>
                Connect Phantom, Solflare, or Backpack to deposit, send to any <code>aud1…</code>{' '}
                address, run shielded DeFi CPIs, and fund deterministic session wallets, or run the
                free Devnet sandbox without installing a wallet.
              </p>
            </div>
            <div className="ink-callout-actions">
              <Link href="/demo" className="btn-paper">
                Open the live app <ArrowRight size={15} />
              </Link>
              <a
                href={solscanAddress(AUDREN.programId, 'mainnet')}
                target="_blank"
                rel="noreferrer"
                className="btn-rule-light"
              >
                Inspect Mainnet program <ArrowUpRight size={14} />
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================
          SECTION 2: ZERO-INDEXER WALLET DISCOVERY
         ================================================================ */}
      <section className="section section-ruled" id="discovery">
        <div className="container">
          <div className="section-head-split">
            <div>
              <h2>How your wallet finds its own payments.</h2>
            </div>
            <p className="section-sub">
              Nobody keeps a list of who received what. Your device reads the same public pages
              as everyone else and recognises its own notes locally, using ordinary Solana RPC and
              no indexer.
            </p>
          </div>
          <ViewTagScanner />
        </div>
      </section>

      {/* ================================================================
          SECTION 3: CRYPTOGRAPHIC SOUNDNESS AND ON-CHAIN CHECKS
         ================================================================ */}
      <section className="section section-ruled" id="security">
        <div className="container">
          <div className="section-head-split">
            <div>
              <h2>What the program checks before a spend.</h2>
            </div>
            <p className="section-sub">
              The program verifies ownership, value conservation, range proofs, and nullifier
              uniqueness on-chain. These checks do not prove resistance to metadata analysis or
              establish an independent solvency audit. Audren is pre-audit and upgradeable.
            </p>
          </div>

          <AttackSimulator />

          <div className="soundness-grid">
            {SOUNDNESS_PILLARS.map((item) => (
              <article key={item.tag} className="soundness-cell">
                <div className="soundness-top">
                  <span className="soundness-num" style={{ letterSpacing: 0 }}>
                    {item.tag}
                  </span>
                  <span
                    className="soundness-verdict"
                    style={{
                      letterSpacing: 0,
                      border: 'none',
                      background: 'transparent',
                      padding: 0,
                      fontWeight: 500,
                    }}
                  >
                    {item.verdict}
                  </span>
                </div>
                <h3>{item.question}</h3>
                <p>{item.answer}</p>
                <div className="soundness-primitive mono" style={{ letterSpacing: 0 }}>
                  {item.primitive}
                </div>
              </article>
            ))}
          </div>

          <div className="soundness-footnote">
            <p style={{ letterSpacing: 0 }}>
              Pre-audit · Upgradeable deployment · Program <code>{AUDREN.programId}</code> ·
              Apache-2.0
            </p>
            <Link href="/architecture" className="text-link" style={{ fontWeight: 500 }}>
              Read full cryptographic proof and wire spec <ArrowRight size={14} />
            </Link>
          </div>
        </div>
      </section>
    </>
  )
}
