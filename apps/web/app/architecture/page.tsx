import type { Metadata } from 'next'
import { ArchitectureExperience } from '@/components/ArchitectureExperience'
import { AUDREN } from '@/lib/protocol'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Solana MASP Specification: BN254 Groth16 & sBPFv3',
  description:
    `Formal Audren ${AUDREN.releaseTag} specification: 4-ary Depth-20 MASP, 17,861-R1CS BN254 Groth16 circuit, inline GlobalRootHistory, 11 instruction tags (10 live on Mainnet ${AUDREN.deployedReleaseTag} + ArchiveRoot in ${AUDREN.releaseTag} source), and CU limits.`,
  alternates: pageAlternates('https://audren.xyz/architecture/'),
  openGraph: {
    title: 'Solana MASP Specification: BN254 Groth16 & sBPFv3 · Audren',
    description:
      'Formal binary layouts, 4-ary Depth-20 MASP equations, inline GlobalRootHistory, Transaction v1 execution, measured CU benchmarks, and security invariants.',
    url: 'https://audren.xyz/architecture/',
    siteName: 'Audren',
    type: 'article',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Solana MASP Protocol Specification' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Solana MASP Specification: BN254 Groth16 & sBPFv3 · Audren',
    description:
      'Formal binary layout, 17,861-R1CS BN254 Groth16 circuit, inline GlobalRootHistory, 11 instruction tags, and security invariants on Solana.',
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
      author: { '@id': 'https://audren.xyz/#organization' },
      publisher: { '@id': 'https://audren.xyz/#organization' },
      about: [
        'BN254 Groth16',
        'Solana sBPFv3 Pinocchio program',
        '4-ary Depth-20 Merkle tree',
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
