import type { Metadata } from 'next'
import { ArchitectureExperience } from '@/components/ArchitectureExperience'
import { AUDREN } from '@/lib/protocol'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Solana MASP Specification: BLS12-381 Groth16, X-Wing & sBPFv3',
  description:
    `Audren ${AUDREN.releaseTag} Solana MASP spec: unified H = 26 forest, 27,166-R1CS BLS12-381 Groth16 (zero BN254), 1-tx X-Wing KEM memos, 10 tags (0x10..=0x19), and measured CU budgets.`,
  alternates: pageAlternates('https://audren.xyz/architecture/'),
  openGraph: {
    title: 'Solana MASP Specification: BLS12-381 Groth16, X-Wing & sBPFv3 · Audren',
    description:
      'Formal binary layouts, unified H = 26 MASP equations, 1-tx X-Wing memos, inline GlobalRootHistory, Transaction v1 execution, measured CU benchmarks, and security invariants.',
    url: 'https://audren.xyz/architecture/',
    siteName: 'Audren',
    type: 'article',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Solana MASP Protocol Specification' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Solana MASP Specification: BLS12-381 Groth16, X-Wing & sBPFv3 · Audren',
    description:
      'Formal binary layout, 27,166-R1CS BLS12-381 Groth16 circuit, 1-tx X-Wing KEM memos, inline GlobalRootHistory, 10 instruction tags, and security invariants on Solana.',
    images: ['/og-image.png'],
  },
}

const ARCHITECTURE_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Protocol Specification', url: 'https://audren.xyz/architecture/' },
    ]),
    {
      '@type': 'TechArticle',
      headline: `Audren ${AUDREN.releaseTag} Solana Multi-Asset Shielded Pool (MASP) Specification`,
      url: 'https://audren.xyz/architecture/',
      dateModified: '2026-12-08',
      author: { '@id': 'https://audren.xyz/#organization' },
      publisher: { '@id': 'https://audren.xyz/#organization' },
      about: [
        'BLS12-381 Groth16',
        'X-Wing hybrid post-quantum KEM',
        'Solana sBPFv3 Pinocchio program',
        'Regular Redundant Binary Forest',
        'GlobalRootHistory',
        'ExecViaEscrow DeFi CPI',
        'Post-quantum cryptographic resilience',
      ],
    },
  ],
})

export default function ArchitecturePage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: ARCHITECTURE_JSON_LD }}
      />
      <ArchitectureExperience />
    </>
  )
}
