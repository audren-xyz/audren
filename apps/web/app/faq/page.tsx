import type { Metadata } from 'next'
import { FaqExperience } from '@/components/FaqExperience'
import { FAQS } from '@/lib/faq-data'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Solana Privacy FAQ: Pools, DeFi, Quantum & Audits',
  description:
    'Direct technical answers on Solana shielded pool anonymity sets, zero-indexer RPC sync, ExecViaEscrow DeFi CPIs, post-quantum readiness, viewing keys, and audits.',
  alternates: pageAlternates('https://audren.xyz/faq/'),
  openGraph: {
    title: 'Solana Privacy FAQ: Pools, DeFi, Quantum Readiness & Audits · Audren',
    description:
      'Technical and institutional answers on Audren shielded pools, ExecViaEscrow DeFi CPIs, post-quantum readiness, zero-indexer RPC scanning, selective disclosure, and audit status.',
    url: 'https://audren.xyz/faq/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Solana Privacy FAQ' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Solana Privacy FAQ: Pools, DeFi, Quantum Readiness & Audits · Audren',
    description:
      'Direct technical answers on Audren shielded pools, ExecViaEscrow DeFi CPIs, post-quantum readiness, RPC scanning, viewing keys, and pre-audit disclosures.',
    images: ['/og-image.png'],
  },
}

const FAQ_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'FAQ', url: 'https://audren.xyz/faq/' },
    ]),
    {
      '@type': 'FAQPage',
      url: 'https://audren.xyz/faq/',
      dateModified: '2026-12-09',
      mainEntity: FAQS.map((item) => ({
        '@type': 'Question',
        name: item.q,
        acceptedAnswer: {
          '@type': 'Answer',
          text: item.a,
        },
      })),
    },
  ],
})

export default function FaqPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: FAQ_JSON_LD }}
      />
      <FaqExperience />
    </>
  )
}
