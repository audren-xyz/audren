import type { Metadata } from 'next'
import { FaqExperience } from '@/components/FaqExperience'
import { FAQS } from '@/lib/faq-data'

export const metadata: Metadata = {
  title: 'FAQ',
  description:
    'Technical and institutional questions about Audren multi-asset shielded pools, protocol-agnostic ExecViaEscrow DeFi CPIs, deterministic DeFi sessions, Solana Transaction v1 (4,096 B) single-tx execution, standard RPC scanning, and auditability.',
  alternates: { canonical: 'https://audren.xyz/faq/' },
  openGraph: {
    title: 'FAQ · Audren',
    description:
      'Technical and institutional questions about Audren multi-asset shielded pools, ExecViaEscrow DeFi CPIs, RPC scanning, and auditability.',
    url: 'https://audren.xyz/faq/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren FAQ' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'FAQ · Audren',
    description:
      'Technical and institutional questions about Audren multi-asset shielded pools, ExecViaEscrow DeFi CPIs, RPC scanning, and auditability.',
    images: ['/og-image.png'],
  },
}

const FAQ_JSON_LD = JSON.stringify({
  '@context': 'https://schema.org',
  '@type': 'FAQPage',
  url: 'https://audren.xyz/faq/',
  mainEntity: FAQS.map((item) => ({
    '@type': 'Question',
    name: item.q,
    acceptedAnswer: {
      '@type': 'Answer',
      text: item.a,
    },
  })),
}).replace(/</g, '\\u003c')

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
