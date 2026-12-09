import type { Metadata } from 'next'
import { PrivacyExperience } from '@/components/PrivacyExperience'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Privacy Model, Vault Encryption & Metadata Boundaries',
  description:
    'Exact Audren privacy boundaries: AES-256-GCM nk-pq1 local scan storage, Rendezvous HRW RPC privacy, public deposit/exit/DeFi legs, and Gateway metadata.',
  alternates: pageAlternates('https://audren.xyz/privacy/'),
  openGraph: {
    title: 'Privacy Model, Vault Encryption & Metadata Boundaries · Audren',
    description:
      'Local AES-256-GCM nk-pq1 storage, public transaction boundaries, and RPC/aggregator/Gateway metadata disclosures for Audren on Solana.',
    url: 'https://audren.xyz/privacy/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Privacy Model & Boundaries' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Privacy Model, Vault Encryption & Metadata Boundaries · Audren',
    description:
      'Exact local storage encryption, public transaction boundaries, and provider metadata when using Audren on Solana.',
    images: ['/og-image.png'],
  },
}

const PRIVACY_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Privacy Model & Notice', url: 'https://audren.xyz/privacy/' },
    ]),
    {
      '@type': 'WebPage',
      name: 'Audren Privacy Model, Local Vault Encryption & Metadata Boundaries',
      url: 'https://audren.xyz/privacy/',
      publisher: { '@id': 'https://audren.xyz/#organization' },
    },
  ],
})

export default function PrivacyPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: PRIVACY_JSON_LD }}
      />
      <PrivacyExperience />
    </>
  )
}
