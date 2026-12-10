import type { Metadata } from 'next'
import Link from 'next/link'
import { ArrowLeft } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { HowAudrenWorksVisual } from '@/components/HowAudrenWorksVisual'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'
import styles from '@/components/SubpageShell.module.css'

export const metadata: Metadata = {
  title: 'How Solana Shielded Transfers & Stealth Addresses Work',
  description:
    'See how reusable audpq1.../aud1... stealth addresses, 1-tx X-Wing hybrid PQ memos, local BLS12-381 Groth16 proofs, zero-indexer RPC sync, and ExecViaEscrow DeFi CPIs work in one Solana MASP.',
  alternates: pageAlternates('https://audren.xyz/how-it-works/'),
  openGraph: {
    title: 'How Solana Shielded Transfers & Stealth Addresses Work · Audren',
    description:
      'Step through reusable audpq1.../aud1... stealth addresses, 1-tx X-Wing hybrid PQ memos, local BLS12-381 Groth16 proofs, zero-indexer RPC sync, and atomic shielded DeFi settlement on Solana.',
    url: 'https://audren.xyz/how-it-works/',
    siteName: 'Audren',
    type: 'article',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'How Audren Solana Shielded Transfers Work' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'How Solana Shielded Transfers & Stealth Addresses Work · Audren',
    description:
      'Follow existing Solana assets through reusable aud1... stealth addresses, local Groth16 proofs, and atomic shielded DeFi settlement.',
    images: ['/og-image.png'],
  },
}

const HOW_IT_WORKS_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'How It Works', url: 'https://audren.xyz/how-it-works/' },
    ]),
    {
      '@type': 'HowTo',
      name: 'How Private Transfers and Shielded DeFi Work on Solana with Audren',
      description:
        'Four-stage lifecycle of a shielded note in Audren: deposit existing SOL/SPL/Token-2022 assets, transfer privately to reusable aud1... stealth addresses, execute atomic DeFi CPIs via ExecViaEscrow, and withdraw or prove receipts.',
      step: [
        {
          '@type': 'HowToStep',
          position: 1,
          name: 'Deposit existing SOL, SPL, or Token-2022 assets',
          text: 'Deposit native SOL (wrapped atomically as WSOL), classic SPL, or transferable Token-2022 tokens into the shared vault via Deposit (0x12) with zero ZK proof and instant inline GlobalRootHistory update.',
        },
        {
          '@type': 'HowToStep',
          position: 2,
          name: 'Send privately to a reusable audpq1... or aud1... stealth address',
          text: 'Generate a local 192 B BLS12-381 Groth16 proof in WASM or native FFI to spend prior notes and create 1-tx hybrid PQ X-Wing encrypted memos hiding spent note, recipient, asset, and amount.',
        },
        {
          '@type': 'HowToStep',
          position: 3,
          name: 'Run single-transaction shielded DeFi via ExecViaEscrow',
          text: 'Route Native SOL, SPL, or Token-2022 liquidity through unmodified Solana programs (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute, CLOBs with lossless AUDQRFD1 partial-fill refunds, stake pools, Kamino) inside one Transaction v1 and reshield the measured net output.',
        },
        {
          '@type': 'HowToStep',
          position: 4,
          name: 'Withdraw with soft-pause-safe full exits or prove live holdings and receipts',
          text: 'Exit to any public wallet (including atomic WSOL unwrap to native SOL), export a Mode 1 SelectiveDisclosureProof, or generate a Mode 3 live ZK proof of holdings (>= X or token ownership with exact balance hidden) verified in pure JS + 1 RPC batch without revealing exact balances or sharing spend_sk.',
        },
      ],
    },
  ],
})

export default function HowItWorksPage() {
  return (
    <div className={`page-shell ${styles.page}`}>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: HOW_IT_WORKS_JSON_LD }}
      />
      <SiteHeader current="how-it-works" />
      <main>
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Public assets. Private ownership.</h1>
            <p className={styles.heroLead}>
              The shared pool holds original Solana assets while your device holds the spending key.
              Step through reusable <code>audpq1…</code> / <code>aud1…</code> addresses, five
              real-world flows (including live proofs of holdings), and the checks Solana enforces
              before any spend settles.
            </p>
          </div>
          <div className={styles.heroMetaStrip}>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Receiving address</span>
              <span className={styles.heroMetaValue}>
                Reusable <code>audpq1…</code> (zero-RPC) or compact <code>aud1…</code> → stealth payments
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Local proofs</span>
              <span className={styles.heroMetaValue}>
                Built on your device in ~4s; keys never leave
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Wallet sync</span>
              <span className={styles.heroMetaValue}>Direct Solana RPC · Zero mandatory indexer</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Public boundaries</span>
              <span className={styles.heroMetaValue}>
                Deposits, external DeFi legs, withdrawals &amp; fee payer
              </span>
            </div>
          </div>
          </div>
        </section>

        <HowAudrenWorksVisual />
      </main>
      <SiteFooter current="how-it-works" />
    </div>
  )
}
