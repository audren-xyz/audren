import type { Metadata } from 'next'
import { CompareExperience } from '@/components/CompareExperience'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Compare Solana Privacy: Audren vs Token-2022 & Rings',
  description:
    'Compare Solana privacy protocols side by side: Audren MASP vs Token-2022 Confidential Balances, Helius Privacy Rings, Privacy Cash, and Nimbus/Arcium.',
  alternates: pageAlternates('https://audren.xyz/compare/'),
  openGraph: {
    title: 'Compare Solana Privacy: Audren vs Token-2022 & Rings · Audren',
    description:
      'Side-by-side comparison of Solana privacy models across hidden fields, supported assets, indexer/Forester dependencies, DeFi atomicity, fees, and trust assumptions.',
    url: 'https://audren.xyz/compare/',
    siteName: 'Audren',
    type: 'article',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Compare Solana privacy protocols' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Compare Solana Privacy: Audren vs Token-2022 & Rings · Audren',
    description:
      'Compare Solana privacy architectures across hidden fields, SOL/SPL/Token-2022 support, zero-indexer sync, atomic DeFi CPIs, and trust assumptions.',
    images: ['/og-image.png'],
  },
}

const COMPARE_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Compare Solana Privacy Models', url: 'https://audren.xyz/compare/' },
    ]),
    {
      '@type': 'TechArticle',
      headline: 'Solana Privacy Protocol Comparison: Audren vs Token-2022 Confidential Balances, Privacy Rings, Privacy Cash & Nimbus/Arcium',
      url: 'https://audren.xyz/compare/',
      dateModified: '2026-12-11',
      author: { '@id': 'https://audren.xyz/#organization' },
      publisher: { '@id': 'https://audren.xyz/#organization' },
      about: [
        'Solana privacy protocols',
        'Multi-Asset Shielded Pool',
        'Token-2022 Confidential Balances',
        'BLS12-381 Groth16 zero-knowledge proofs',
        'X-Wing hybrid post-quantum memos',
      ],
    },
  ],
})

export default function ComparePage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: COMPARE_JSON_LD }}
      />
      <CompareExperience />
    </>
  )
}
