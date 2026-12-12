'use client'

import { useState, type CSSProperties } from 'react'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ArrowUpRight, Eye, EyeOff } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import styles from '@/components/SubpageShell.module.css'
import m from '@/components/motion/motion.module.css'

type ModeId = 'transfer' | 'holdings' | 'entry-exit' | 'swap'

interface ComparisonRow {
  method: string
  sub: string
  highlight?: boolean
  senderRecipient: { text: string; state: 'hidden' | 'public' | 'partial' }
  token: { text: string; state: 'hidden' | 'public' | 'partial' }
  amount: { text: string; state: 'hidden' | 'public' | 'partial' }
  assets: string
}

const MODE_META: Record<
  ModeId,
  { label: string; headline: string; note: string; col5Header: string; rows: ComparisonRow[] }
> = {
  transfer: {
    label: 'Private transfer',
    headline: 'What a public Solana observer sees on a peer-to-peer transfer',
    note: 'Transaction metadata and the fee payer remain public in every model. A separate relayer keeps your own wallet off the fee-payer field without removing network or timing metadata. Audren defaults to 2 nullifiers (padding a dummy second nullifier on 1-input spends so 1-in vs 2-in arity is hidden) with 1 to 3 positive-amount encrypted outputs appended into one unified H = 26 forest (2 on sponsored transfers with change, 3 when paying a shielded gateway fee). Output count and the fee-payer account remain visible on-chain.',
    col5Header: 'Asset scope',
    rows: [
      {
        method: 'Ordinary Solana',
        sub: 'Standard SPL / SOL transfer',
        senderRecipient: { text: 'Public accounts', state: 'public' },
        token: { text: 'Public mint', state: 'public' },
        amount: { text: 'Public', state: 'public' },
        assets: 'SOL & all tokens',
      },
      {
        method: 'Confidential Balances',
        sub: 'Native Token-2022 extension',
        senderRecipient: { text: 'Public accounts', state: 'public' },
        token: { text: 'Public mint', state: 'public' },
        amount: { text: 'Encrypted', state: 'hidden' },
        assets: 'Configured Token-2022 mints only; an optional issuer auditor key can decrypt amounts',
      },
      {
        method: 'Helius Privacy Rings',
        sub: 'Helius (third-party protocol, not native Solana) · default ring',
        senderRecipient: { text: 'Public in the live default ring; anonymous Custom Rings still in audit', state: 'partial' },
        token: { text: 'Encrypted', state: 'hidden' },
        amount: { text: 'Encrypted', state: 'hidden' },
        assets: 'SOL, classic SPL, Token-2022',
      },
      {
        method: 'Audren',
        sub: 'Private Transfer inside the shared pool + encrypted 14 B payment memo',
        highlight: true,
        senderRecipient: { text: 'Spent note hidden among all pool notes · one-time stealth owner (sender hidden when relayed)', state: 'hidden' },
        token: { text: 'Hidden inside commitment', state: 'hidden' },
        amount: { text: 'Hidden inside commitment + AEAD 14 B invoice/P2P memo', state: 'hidden' },
        assets: 'SOL, classic SPL, transferable Token-2022 · HD sub-accounts & private merchant checkout',
      },
    ],
  },
  holdings: {
    label: 'Prove holdings & receipts',
    headline: 'Proving you hold an asset or minimum balance (≥ X) without doxxing your wallet',
    note: 'Mode 3 live zero-knowledge proofs of holdings let you prove ownership of a chosen token (≥ 1 unit, exact amount hidden) or a minimum balance (such as ≥ 20 SOL or ≥ 10,000 USDC) off-chain with zero Solana transaction fees and zero spending risk: verified in pure JS (~30 ms, no WASM) plus 1 Solana RPC check confirming the backing notes are still unspent. Privacy caveat: checking live unspentness shares the backing note spend marks (nullifiers) with the verifier, so rotating the note via a private self-transfer later isolates future spends.',
    col5Header: 'Verification & capabilities',
    rows: [
      {
        method: 'Ordinary Solana',
        sub: 'Sign-in with Solana / public wallet lookup',
        senderRecipient: { text: 'Full wallet address & history exposed', state: 'public' },
        token: { text: 'All portfolio tokens exposed', state: 'public' },
        amount: { text: 'Exact balance exposed', state: 'public' },
        assets: 'Public RPC balance check; exposes entire net worth & tx history',
      },
      {
        method: 'Confidential Balances',
        sub: 'Native Token-2022 extension',
        senderRecipient: { text: 'Public wallet exposed', state: 'public' },
        token: { text: 'Public mint', state: 'public' },
        amount: { text: 'Encrypted (issuer auditor key decrypts exact amount)', state: 'partial' },
        assets: 'No built-in user-driven ≥ X threshold proof for third-party apps or SOL/SPL',
      },
      {
        method: 'Helius Privacy Rings',
        sub: 'Helius (third-party protocol)',
        senderRecipient: { text: 'Public in default ring', state: 'partial' },
        token: { text: 'Requires custom app circuit', state: 'partial' },
        amount: { text: 'Requires custom app circuit', state: 'partial' },
        assets: 'No standardized off-chain threshold proof header across SOL/SPL/Token-2022',
      },
      {
        method: 'Audren',
        sub: 'Mode 3 Live ZK Holdings & Portfolio Proofs + Mode 1 Receipts + Mode 2 Viewing Key',
        highlight: true,
        senderRecipient: { text: 'Wallet, deposit source & other tokens stay hidden (spend marks shared with verifier)', state: 'partial' },
        token: { text: 'Only proven token(s) shown', state: 'partial' },
        amount: { text: 'Exact balance hidden (≥ 1, ≥ X, or multi-asset portfolio)', state: 'hidden' },
        assets: 'Zero tx fees · ~30 ms pure-JS verify + 1 RPC batch · Mode 1 hides 14 B memo text; Mode 2 decrypts memos for accounting',
      },
    ],
  },
  'entry-exit': {
    label: 'Deposit & withdraw',
    headline: 'Public entry and exit boundaries, nullifier cost, and pause behavior',
    note: 'Deposits and withdrawals touch ordinary Solana accounts by design. Concealing the spent note on withdrawal does not prevent timing, public amounts, or outside information from creating links. Helius Privacy Rings charges a default 5,000-lamport fee per state tree an instruction updates, and its pause_tree halts withdrawals; Audren charges zero protocol fee, pays permanent nullifier and page rent on-chain (~0.00037 to 0.0082 SOL/tx under active SIMD-0437-3 rent, tracking SysvarRent automatically), and keeps full 100% withdrawals (including atomic WSOL unwrap) available during operational PAUSE_SOFT (subject to per-mint VaultGuard caps; halted under cryptographic PAUSE_HARD_FREEZE).',
    col5Header: 'Assets, rent & pause',
    rows: [
      {
        method: 'Ordinary Solana',
        sub: 'Direct wallet movement',
        senderRecipient: { text: 'Public accounts', state: 'public' },
        token: { text: 'Public mint', state: 'public' },
        amount: { text: 'Public', state: 'public' },
        assets: 'SOL & all tokens; standard tx fee',
      },
      {
        method: 'Confidential Balances',
        sub: 'Deposit / withdraw confidential balance',
        senderRecipient: { text: 'Public owner account', state: 'public' },
        token: { text: 'Public mint', state: 'public' },
        amount: { text: 'Public at boundary', state: 'public' },
        assets: 'Configured Token-2022 mints; issuer mint controls apply',
      },
      {
        method: 'Helius Privacy Rings',
        sub: 'Helius (third-party protocol) · public SPL boundary',
        senderRecipient: { text: 'Public SPL boundary; default ring exposes participants', state: 'partial' },
        token: { text: 'Public at entry & exit', state: 'public' },
        amount: { text: 'Public at entry & exit', state: 'public' },
        assets: 'SOL, classic SPL, Token-2022 · 5,000-lamport fee per state tree updated · pause_tree halts exits',
      },
      {
        method: 'Privacy Cash',
        sub: 'Asset-specific Groth16 Merkle pools',
        senderRecipient: { text: 'Public depositor / destination; Merkle proof hides which deposit is spent', state: 'partial' },
        token: { text: 'Public pool asset', state: 'public' },
        amount: { text: 'Public at entry & exit', state: 'public' },
        assets: 'Supported pool assets; separate Merkle tree per asset',
      },
      {
        method: 'Audren',
        sub: 'Unified Deposit (0x12) · Transact Exit (0x14)',
        highlight: true,
        senderRecipient: { text: 'Depositor wallet and exit recipient public; the exit proof hides which note was spent', state: 'partial' },
        token: { text: 'Public at entry & exit', state: 'public' },
        amount: { text: 'Public at entry & exit (change hidden)', state: 'public' },
        assets: 'SOL (WSOL), classic SPL, transferable Token-2022 · zero protocol fee · issuer freeze / pausable-mint controls apply to the shared vault (Token-2022 PermanentDelegate mints are rejected on-chain and NonTransferable mints are rejected by Token-2022 and SDK preflight) · permanent rent ~0.00037 to 0.0082 SOL/tx (SIMD-0437-3) · full exits incl. atomic WSOL unwrap bypass PAUSE_SOFT (subject to per-mint VaultGuard token-bucket caps; halted under PAUSE_HARD_FREEZE)',
      },
    ],
  },
  swap: {
    label: 'Shielded DeFi',
    headline: 'Composing with live Solana DeFi vs. custom per-app circuits',
    note: 'Two architectural paths exist for shielded DeFi on Solana. Helius Privacy Rings requires each app to build custom ZK proofs for private DeFi CPI (where amounts and prices stay hidden), while public withdraw → swap → deposit flows lack a built-in sharded-escrow measured-delta CPI (its public deposit takes a fixed amount and its live default ring exposes wallets). Audren takes the permissionless, protocol-agnostic path: atomic ExecViaEscrow (0x15) composes with any compatible Solana program in one Transaction v1 (720k base budget + router CPI <= 1.4M CU), paired with #![no_std] audren-cpi for inbound Solana program CPIs. Reference Mainnet integrations include 6-aggregator swap routing via AudrenSwapRouter (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute) plus Kamino Lending (USDC ⇄ cUSDC) and Kamino Prime USDC Yield Vault, keeping external DeFi legs public while hiding which pool note funded them (plus zero-dust DefiSessionKeypair sessions for stateful borrowing or perps).',
    col5Header: 'Liquidity & execution',
    rows: [
      {
        method: 'Ordinary Solana',
        sub: 'Direct wallet swap via aggregator / AMM',
        senderRecipient: { text: 'Your public wallet signs', state: 'public' },
        token: { text: 'Public pair', state: 'public' },
        amount: { text: 'Public trade size', state: 'public' },
        assets: 'All live Solana DEX & DeFi liquidity',
      },
      {
        method: 'Confidential Balances',
        sub: 'Must withdraw to public balance first',
        senderRecipient: { text: 'Your public wallet signs', state: 'public' },
        token: { text: 'Public pair', state: 'public' },
        amount: { text: 'Public trade size', state: 'public' },
        assets: 'Public SPL liquidity after unwrapping',
      },
      {
        method: 'Helius Privacy Rings',
        sub: 'Helius (third-party protocol) · per-app custom ZK CPIs',
        senderRecipient: { text: 'Public in the live default ring; anonymous Custom Rings in audit', state: 'partial' },
        token: { text: 'Can stay private inside custom app-specific ZK programs', state: 'hidden' },
        amount: { text: 'Can stay private inside custom app-specific ZK programs', state: 'hidden' },
        assets: 'Custom ZK circuits required for private CPI; public swap composition lacks built-in sharded-escrow measured-delta reshielding',
      },
      {
        method: 'Privacy Cash',
        sub: 'Withdraw to ephemeral wallet → Jupiter → reshield',
        senderRecipient: { text: 'Ephemeral wallet trades (primary wallet hidden)', state: 'partial' },
        token: { text: 'Public pair', state: 'public' },
        amount: { text: 'Public trade size', state: 'public' },
        assets: 'Multi-tx ephemeral Jupiter route on supported pool assets',
      },
      {
        method: 'Audren',
        sub: 'Atomic ExecViaEscrow (0x15) + Self-Paying DeFi Sessions (0x14 + 0x12)',
        highlight: true,
        senderRecipient: { text: 'Pool proof hides the funding note · shared escrow signs (or DefiSessionKeypair) · fresh stealth note', state: 'partial' },
        token: { text: 'Public external DeFi mints', state: 'public' },
        amount: { text: 'Public external DeFi amounts (optional hidden change)', state: 'public' },
        assets: 'Single-tx Transaction v1 arbitrary program CPI (finalized live on Mainnet for Jupiter/Meteora swaps and 4 Kamino Lending & Vault flows; SDK adapters for 6 DEX aggregators, JitoSOL, and JLP; 720k base + route <= 1.4M CU) + inbound #![no_std] audren-cpi + zero-dust DefiSessionKeypair sessions',
      },
    ],
  },
}

interface PeerComparison {
  tag: string
  name: string
  lead: string
  comparisons: ReadonlyArray<{ label: string; text: string }>
  sources: ReadonlyArray<{ label: string; href: string }>
}

const PEER_COMPARISONS: readonly PeerComparison[] = [
  {
    tag: 'Third-party ring protocol',
    name: 'Audren vs. Helius Privacy Rings',
    lead: 'Helius Privacy Rings is a third-party Helius protocol (not native Solana). Both shield existing SOL, SPL, and Token-2022 assets, while diverging sharply on default privacy, infrastructure dependencies, DeFi composability, and soft-pause full exits.',
    comparisons: [
      {
        label: 'Default visibility',
        text: 'Helius’s live default ring encrypts token and amount while leaving sender and recipient wallets public; anonymous Custom Rings remain in audit. Audren hides spent notes, stealth recipient, token, and amount by default today across one shared pool.',
      },
      {
        label: 'Proving & state discovery',
        text: 'Helius Privacy Rings depends on a Photon indexer (self-hostable), a permissioned Forester for tree maintenance, and local or remote GPU proving. Audren proves locally from one frozen BLS12-381 key (8.11 MB compressed / 16.21 MB uncompressed) and syncs directly from ordinary Solana RPC with zero indexer and zero Forester (at the cost of downloading full pages as the pool grows).',
      },
      {
        label: 'DeFi composability',
        text: 'Helius Privacy Rings requires each DeFi app to add custom ZK proofs for private DeFi CPI (where trade amounts stay hidden), while public withdraw → swap → deposit flows lack a built-in sharded-escrow measured-delta CPI and the live default ring exposes wallets. Audren’s atomic ExecViaEscrow composes permissionlessly in one transaction with unmodified Mainnet liquidity across six DEX aggregators via AudrenSwapRouter (Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute) plus JitoSOL, JLP, Kamino Lending, and Kamino Prime USDC Vault (keeping the external DeFi leg public).',
      },
      {
        label: 'Balance & holdings proofs',
        text: 'Helius Privacy Rings has no standardized off-chain threshold proof across SOL, SPL, and Token-2022 without building a custom circuit. Audren ships built-in Mode 3 live zero-knowledge proofs of holdings (≥ X or token ownership with amount hidden) verified in ~30 ms in pure JS plus one Solana RPC check, alongside Mode 1 receipts and Mode 2 read-only viewing keys.',
      },
      {
        label: 'Fees, instant spendability & exits',
        text: 'Helius Privacy Rings charges a default 5,000-lamport fee per state tree updated and pausing a tree halts withdrawals (and Helius announced accelerated PQ work on Dec 9, 2026 alongside broader Solana PQ efforts). Audren charges zero protocol fee, pays standard Solana storage rent (~0.00037 to 0.0082 SOL/tx under SIMD-0437-3), ships live BLS12-381 + 1-tx hybrid PQ X-Wing memos today, updates pool roots inline so funds are spendable immediately on confirmation with zero background cranks, and keeps full 100% withdrawals open during operational PAUSE_SOFT (subject to per-mint VaultGuard caps; halted under PAUSE_HARD_FREEZE).',
      },
      {
        label: 'Review & maturity',
        text: 'Helius’s program and circuits have published audits by Certora, zkSecurity, and OtterSec and a 15-contribution trusted setup per circuit. Audren is Apache-2.0 open source with a verified Mainnet Docker build (verify.osec.io), an independent audit pending, and a Phase-2 setup with only Audren’s contributions so far.',
      },
    ],
    sources: [
      { label: 'Helius encryption modes', href: 'https://www.helius.dev/docs/privacy/concepts/encryption' },
      { label: 'Helius architecture', href: 'https://www.helius.dev/docs/privacy/concepts/architecture' },
      { label: 'Helius security evidence', href: 'https://www.helius.dev/docs/privacy/security' },
      { label: 'Helius deployments', href: 'https://www.helius.dev/docs/privacy/addresses' },
    ],
  },
  {
    tag: 'Per-asset Merkle pools',
    name: 'Audren vs. Privacy Cash',
    lead: 'Both use local Groth16 proofs for existing Solana assets, while Audren uses BLS12-381 proofs with 1-tx X-Wing PQ recipient memos and unifies all assets into one forest with atomic DeFi CPIs.',
    comparisons: [
      {
        label: 'Anonymity pool scope',
        text: 'Privacy Cash separates liquidity into one Merkle tree per supported asset. Audren merges SOL, classic SPL, and transferable Token-2022 into one unified H = 26 Regular Redundant Binary Forest (100.66M bundle capacity) so activity across assets shares one global pool.',
      },
      {
        label: 'DeFi execution',
        text: 'Privacy Cash withdraws to an ephemeral wallet, trades on Jupiter, and reshields across multiple transactions. Audren settles aggregator swaps, Kamino Lending supply/redeem, and Kamino Yield Vault deposit/withdraw atomically in one Transaction v1 via ExecViaEscrow (720k base budget + route <= 1.4M CU), plus deterministic DefiSessionKeypair session wallets with zero-dust sweeps for stateful protocols.',
      },
      {
        label: 'Balance & holdings proofs',
        text: 'Privacy Cash focuses on shielded deposits and withdrawals without a built-in standardized threshold-balance proof protocol. Audren adds free off-chain Mode 3 live holdings proofs (≥ X or token ownership with amount hidden, verified against live Solana state in ~30 ms) plus single-payment receipts and read-only viewing keys.',
      },
      {
        label: 'Sync & local state',
        text: 'Audren syncs directly from ordinary Solana RPC over fixed <= 10 KiB pages (~1.28 MB persisted subroots at 10M pool notes, paired with a bounded <= 25.60 MB in-memory SubrootMerkleCache delivering 5.8 to 7.1 ms warm TS sync at 8.39M bundles) with no dedicated indexer. A cold seed-only restore still downloads full history pages (~750 MB at 1M mixed ops), so cold restore bandwidth grows with pool history.',
      },
      {
        label: 'Review & maturity',
        text: 'Privacy Cash has published independent audits (including HashCloak). Audren is Apache-2.0 open source with a reproducible Mainnet build verified via OtterSec’s verify.osec.io (bytecode matches source; not an audit) and a Phase-2 ceremony with only Audren’s contributions so far; no independent audit yet.',
      },
    ],
    sources: [
      { label: 'Privacy Cash flows', href: 'https://privacycash.mintlify.app/' },
      { label: 'HashCloak audit study', href: 'https://hashcloak.com/case-studies/privacy-cash-audit-case-study' },
    ],
  },
  {
    tag: 'Dedicated privacy L1s',
    name: 'Audren vs. Monero & Zcash',
    lead: 'Monero and Zcash are battle-tested standalone privacy networks; Audren brings shielded pool proofs directly to native Solana assets and live DeFi without bridging.',
    comparisons: [
      {
        label: 'Assets & bridging',
        text: 'Monero and Zcash run on dedicated L1s and cannot shield native Solana SOL, USDC, or Token-2022 without wrapping or bridging. Audren shields original Solana assets in place inside unified WSOL and SPL custody vaults (wrapping and unwrapping native SOL atomically).',
      },
      {
        label: 'DeFi liquidity',
        text: 'Dedicated privacy chains have limited on-chain DeFi. Audren composes atomically in one transaction with live Solana DEX aggregators, Kamino Lending, and Kamino Yield Vaults via ExecViaEscrow, and with stateful protocols through zero-dust deterministic session wallets.',
      },
      {
        label: 'Proof system & setup',
        text: 'Monero uses ring signatures with no trusted setup and Zcash Orchard uses Halo 2 with no trusted setup. Audren uses one frozen 27,166-R1CS BLS12-381 Groth16 circuit (Zcash phase1radix2m15 with 87 contributors plus Bitcoin beacon #88 + Audren’s three-contribution BGM17 Phase 2, upgradeable in place via RotateVk) so proofs stay 192 B and verify natively on Solana with BLS12-381 syscalls.',
      },
      {
        label: 'Production track record',
        text: 'Monero and Zcash carry years of adversarial review and production history. Audren is a newer Solana protocol and does not claim stronger privacy assurance than dedicated privacy L1s.',
      },
    ],
    sources: [
      { label: 'Monero specs', href: 'https://docs.getmonero.org/technical-specs/' },
      { label: 'Zcash protocol spec', href: 'https://zips.z.cash/protocol/protocol.pdf' },
      { label: 'Halo 2 (ZIP-224)', href: 'https://zips.z.cash/zip-0224' },
    ],
  },
  {
    tag: 'Enclaves and MPC',
    name: 'Audren vs. Nimbus & Arcium',
    lead: 'Enclave and MPC systems target general confidential compute; Audren narrows scope to client-side ZK proofs so no hardware enclave or MPC committee sits in the custody path.',
    comparisons: [
      {
        label: 'Trust assumptions',
        text: 'Nimbus relies on enclave hardware and attester assumptions, with an operator-free escape hatch that pays out after a delay. Arcium’s Cerberus MPC is dishonest-majority (privacy holds if one cluster node is honest) but detect-and-abort, so liveness needs every node. Audren verifies every spend purely in on-chain BLS12-381 Groth16 math with spending keys remaining strictly on your device.',
      },
      {
        label: 'Compute scope',
        text: 'Enclave and MPC networks can execute arbitrary private programs beyond payment pools. Audren intentionally freezes one minimal payment and escrow-handoff circuit (ExecViaEscrow) to keep local WASM proving compact and on-chain behavior deterministic.',
      },
      {
        label: 'Liveness & emergency exits',
        text: 'Enclave and MPC execution depends on attester or committee availability and separate emergency-exit mechanisms. Audren syncs over ordinary Solana RPC and keeps full 100% withdrawals (including atomic WSOL unwrap) directly executable on Solana during operational PAUSE_SOFT (halted only under cryptographic PAUSE_HARD_FREEZE).',
      },
    ],
    sources: [
      { label: 'Nimbus assumptions', href: 'https://docs.nimbusprivacy.xyz/security/assumptions' },
      { label: 'Nimbus exits', href: 'https://docs.nimbusprivacy.xyz/security/liveness' },
      { label: 'Arcium MPC model', href: 'https://docs.arcium.com/multi-party-execution-environments-mxes/mpc-protocols' },
    ],
  },
] as const

type Visibility = ComparisonRow['token']

const VIS_CLASS = {
  hidden: styles.visHidden,
  public: styles.visPublic,
  partial: styles.visPartial,
} as const

/**
 * A field cell. In observer view an ink bar covers what a chain explorer
 * cannot read (hatched where it depends on the mode or ring).
 */
function VisCell({ cell, observer, delayMs }: { cell: Visibility; observer: boolean; delayMs: number }) {
  return (
    <span className={VIS_CLASS[cell.state]}>
      <span
        className={m.redact}
        data-on={observer && cell.state !== 'public' ? 'true' : 'false'}
        data-partial={cell.state === 'partial' ? 'true' : 'false'}
        style={{ '--redact-delay': `${delayMs}ms` } as CSSProperties}
      >
        {cell.text}
      </span>
      {observer && cell.state !== 'public' ? (
        <span className={m.visuallyHidden}>
          {cell.state === 'hidden' ? ' (hidden from observers)' : ' (partly hidden)'}
        </span>
      ) : null}
    </span>
  )
}

export function CompareExperience() {
  const [mode, setMode] = useState<ModeId>('transfer')
  const [observer, setObserver] = useState(false)
  const active = MODE_META[mode]

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="compare" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={12} /> audren.xyz
          </Link>
          <div className={styles.heroGrid}>
            <div>
              <h1>How Audren compares to other privacy models.</h1>
              <p className={styles.heroLead}>
                Compare Audren side by side against Solana and dedicated-L1 privacy architectures
                across on-chain visibility, private balance proofs, native asset support, DeFi
                composability, proving overhead, rent, and trust assumptions.
              </p>
            </div>
            <div className={styles.diagramStagePaper}>
              <div className={styles.stageHead}>
                <div className={styles.stageTitle}>Audren vs. Confidential Balances</div>
                <span>Token-2022 extension</span>
              </div>
              <p className={styles.cellLead} style={{ marginBottom: 12 }}>
                Solana’s native Confidential Balances encrypt transfer amounts on configured
                Token-2022 mints while leaving sender, recipient, and mint public. In relayed private
                transfers, Audren hides all four fields across SOL, classic SPL, and transferable
                Token-2022 inside one shared pool, and adds free off-chain proofs of holdings.
              </p>
              <a
                className={styles.textLink}
                style={{ fontSize: 14 }}
                href="https://solana.com/docs/tokens/extensions/confidential-transfer/integration-guide"
                target="_blank"
                rel="noreferrer"
              >
                Read Solana’s integration guide <ArrowUpRight size={13} />
              </a>
            </div>
          </div>
          </div>
        </section>

        {/* INTERACTIVE VISIBILITY MATRIX */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Compare by transaction type.</h2>
            </div>
            <p>
              Privacy boundaries change between internal transfers, public deposits or withdrawals,
              and external DeFi CPIs or session wallets. Switch views below to compare every field directly.
            </p>
          </div>

          <div className={styles.tabBar} role="tablist" aria-label="Choose transaction flow to compare">
            {(Object.keys(MODE_META) as ModeId[]).map((id) => {
              const m = MODE_META[id]
              return (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  onClick={() => setMode(id)}
                  className={`${styles.tabBtn} ${mode === id ? styles.tabBtnActive : ''}`}
                >
                  {m.label}
                </button>
              )
            })}
          </div>

          <div className={styles.observerBar}>
            <button
              type="button"
              className={styles.observerToggle}
              aria-pressed={observer}
              onClick={() => setObserver((o) => !o)}
            >
              {observer ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
              {observer
                ? 'Back to field details'
                : mode === 'holdings'
                  ? 'See it as a verifier'
                  : 'See it as a chain observer'}
            </button>
            <span className={styles.observerLegend} aria-hidden="true">
              <span aria-hidden="true" data-kind="solid" /> hidden
              <span aria-hidden="true" data-kind="hatch" /> partly hidden
            </span>
          </div>

          <div className={styles.tableWrap}>
            <table
              className={`${styles.table} ${styles.compareMatrixTable}`}
              data-observer={observer ? 'true' : 'false'}
            >
              <thead>
                <tr>
                  <th>Model</th>
                  <th>{mode === 'holdings' ? 'Wallet / holder' : 'Sender / recipient'}</th>
                  <th>Token</th>
                  <th>Amount</th>
                  <th>{active.col5Header}</th>
                </tr>
              </thead>
              <tbody key={mode}>
                {active.rows.map((row, rowIdx) => (
                  <tr
                    key={row.method}
                    className={styles.matrixRow}
                    style={row.highlight ? { background: '#e8efe8' } : undefined}
                  >
                    <td>
                      <span className={styles.tableLead} style={{ display: 'block' }}>
                        {row.method}
                      </span>
                      <span style={{ fontSize: 13, color: '#5d6056' }}>{row.sub}</span>
                    </td>
                    <td data-label={mode === 'holdings' ? 'Wallet / holder' : 'Sender / recipient'}>
                      <VisCell cell={row.senderRecipient} observer={observer} delayMs={rowIdx * 90} />
                    </td>
                    <td data-label="Token">
                      <VisCell cell={row.token} observer={observer} delayMs={rowIdx * 90 + 70} />
                    </td>
                    <td data-label="Amount">
                      <VisCell cell={row.amount} observer={observer} delayMs={rowIdx * 90 + 140} />
                    </td>
                    <td data-label={active.col5Header}>{row.assets}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className={styles.editorialNote}>
            <span className={styles.noteLead}>{active.headline}.</span> {active.note}
          </p>
          </div>
        </section>

        {/* HEAD-TO-HEAD COMPARISONS */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Audren compared head to head.</h2>
              </div>
              <p>
                Every privacy architecture makes concrete tradeoffs across anonymity, proving
                overhead, DeFi composability, cost, and trust assumptions. Compare Audren directly
                against each approach below.
              </p>
            </div>

            <div className={`${styles.ledger2} ${styles.ledgerTop}`}>
              {PEER_COMPARISONS.map((peer) => (
                <article key={peer.name} className={styles.ledgerCell}>
                  <span className={styles.cellIndex}>{peer.tag}</span>
                  <h3>{peer.name}</h3>
                  <p className={styles.cellLead}>{peer.lead}</p>
                  <ul className={styles.compareList}>
                    {peer.comparisons.map((item) => (
                      <li key={item.label}>
                        <span className={styles.compareLabel}>{item.label}</span>
                        {item.text}
                      </li>
                    ))}
                  </ul>
                  <div className={styles.cellFoot}>
                    {peer.sources.map((src) => (
                      <a
                        key={src.href}
                        href={src.href}
                        target="_blank"
                        rel="noreferrer"
                        className={styles.textLink}
                      >
                        {src.label} <ArrowUpRight size={12} />
                      </a>
                    ))}
                  </div>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* DESIGNED BOUNDARIES VS MEASURED PRIVACY */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Separate designed boundaries from measured privacy.</h2>
            </div>
            <p>
              Evaluate chain-observer privacy, provider visibility, custody and upgrade controls,
              recovery, and independent review separately. Successful transactions do not establish
              a tracing-resistance benchmark.
            </p>
          </div>

          <div className={styles.ledger4}>
            <div className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Anonymity set</span>
              <h3>Global tree ≠ automatic privacy</h3>
              <p className={styles.cellLead}>
                One shared multi-asset pool avoids decoy-ring selection leaks, but timing, public
                entry/exit amounts, and choosing economy 1-input mode over default uniform padding
                still shape effective anonymity.
              </p>
            </div>
            <div className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Liquidity</span>
              <h3>TVL ≠ privacy</h3>
              <p className={styles.cellLead}>
                More independently owned, plausible activity may help. Raw dollars or TVL alone do
                not establish stronger anonymity.
              </p>
            </div>
            <div className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Accounting</span>
              <h3>Vault assets ≠ solvency</h3>
              <p className={styles.cellLead}>
                Inspectable WSOL and SPL vault accounts show held assets. They do not independently
                reveal or verify all private liabilities.
              </p>
            </div>
            <div className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Assurance</span>
              <h3>Ceremony &amp; audit</h3>
              <p className={styles.cellLead}>
                Audren freezes one minimal 27,166-R1CS BLS12-381 circuit anchored to the Zcash
                Powers of Tau (phase1radix2m15, 87 contributions plus beacon #88) and Audren’s
                three-contribution BGM17 Phase-2 ceremony; future community ceremonies can rotate
                the verifying key in place via <code>RotateVk</code>, and an independent audit is pending.
              </p>
            </div>
          </div>
          </div>
        </section>

        {/* WHAT AUDREN KEEPS SMALL */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>What Audren keeps small.</h2>
              </div>
              <p>
                One minimal frozen BLS12-381 Groth16 circuit, 1-tx hybrid PQ X-Wing recipient memos,
                ordinary Solana RPC discovery with zero mandatory indexer, and 10 single-transaction
                instructions (<code>0x10..=0x19</code>, including permissionless{' '}
                <code>ArchiveRoot</code> <code>0x19</code>). These choices minimize infrastructure
                without claiming unconditional anonymity.
              </p>
            </div>

            <div className={styles.ledger3}>
              <div className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Assets</span>
                <h3>Existing assets</h3>
                <p className={styles.cellLead}>
                  Original SOL (wrapped atomically to WSOL), classic SPL, and transferable
                  Token-2022 enter unified canonical <code>vault_auth</code> ATAs without an
                  Audren-issued wrapper token or bridge.
                </p>
              </div>
              <div className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Proving</span>
                <h3>One frozen BLS12-381 proving key</h3>
                <p className={styles.cellLead}>
                  One frozen 27,166-R1CS circuit (8.11 MB compressed / 16.21 MB uncompressed proving
                  key) generates 192 B BLS12-381 Groth16 proofs locally in browser Web
                  Workers and native SDKs, with no remote prover in the path.
                </p>
              </div>
              <div className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Discovery</span>
                <h3>Ordinary Solana RPC only</h3>
                <p className={styles.cellLead}>
                  <code>CompactWalletStore</code> runs a 2-pass sync over{' '}
                  <code>SubrootPage</code>, full 9,824 B <code>MemoPage</code>s, and unconditional{' '}
                  <code>NullifierPage</code> streaming via ordinary{' '}
                  <code>getMultipleAccounts</code>, padding referenced{' '}
                  <code>KemEnvelopePage</code>, <code>SiblingPage</code>, and <code>BundlePage</code>{' '}
                  reads with fresh per-sync CSPRNG Rendezvous (HRW) decoys in default{' '}
                  <code>strict</code> mode with no Photon indexer or Forester. Cold-sync bandwidth
                  still grows with the pool.
                </p>
              </div>
              <div className={styles.ledgerCell}>
                <span className={styles.cellIndex}>DeFi and exits</span>
                <h3>Live DeFi &amp; soft-pause full exits</h3>
                <p className={styles.cellLead}>
                  Send uniformly padded private transfers with 1-tx hybrid PQ X-Wing recipient memos,
                  batch up to 2 sequential 2 → 1 private <code>Transact</code> merges per Solana
                  Transaction v1, execute DEX swaps, Kamino Lending, and Kamino Yield Vault calls
                  atomically via <code>ExecViaEscrow</code> (720k base budget + route &le; 1.4M CU),
                  fund zero-dust deterministic session wallets, or exit 100% (including atomic WSOL
                  unwrap) even during <code>PAUSE_SOFT</code> (while <code>PAUSE_HARD_FREEZE</code>{' '}
                  and <code>VaultGuard</code> rate caps protect the pool in a cryptographic emergency).
                </p>
              </div>
              <div className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Openness</span>
                <h3>Permissionless on-chain IDL</h3>
                <p className={styles.cellLead}>
                  Call the Apache-2.0 on-chain program directly from its published Codama and
                  Anchor IDLs with any client, drop in our optional Rust/TS/Swift/Kotlin SDKs for
                  convenience, or submit directly, use a funded one-time burner wallet (funded
                  externally or via a one-time funding tx) for subsequent zero-gateway spends, or
                  self-host an open-source Gateway from <code>audren-xyz/gateway</code> without an
                  Audren account.
                </p>
              </div>
              <div className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Tradeoffs</span>
                <h3>Pre-audit &amp; permanent rent</h3>
                <p className={styles.cellLead}>
                  Audren remains pre-audit with mutable direct operator BPF upgrade authority
                  (planned for hardware multisig; Pool #0 governance actions use selective on-chain
                  timelocks; hash-based note ownership, hybrid post-quantum confidentiality for
                  supported recipient memos, and classical BLS12-381 spend soundness; upgrade
                  authority stays mutable while Pool #0 verifies interim classical BLS12-381 proofs
                  so emergency freeze and future STARK cutover stay possible). Each spend pays
                  permanent nullifier and page rent (tracking <code>SysvarRent</code>), and shared
                  per-token vaults mean issuer freeze or pausable-mint controls reach every holder of
                  that token (Token-2022 <code>PermanentDelegate</code> mints are rejected on-chain,
                  and <code>NonTransferable</code> mints are rejected by Token-2022 and SDK preflight).
                </p>
                <div className={styles.cellFoot}>
                  <Link href="/faq" className={styles.textLink}>
                    Read the FAQ <ArrowRight size={13} />
                  </Link>
                  <Link href="/architecture#quantum-readiness" className={styles.textLink}>
                    Quantum readiness <ArrowRight size={13} />
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Follow the cryptography step by step.</h2>
              <p>
                See how one reusable <code>aud1…</code> address derives fresh one-time stealth keys,
                blinds amounts, and composes with Solana DeFi protocols and deterministic sessions.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/how-it-works" className="btn-paper">
                See how it works
              </Link>
              <Link href="/demo" className={styles.closingLink}>
                Open the live app <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="compare" />
    </div>
  )
}
