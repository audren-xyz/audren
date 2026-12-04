import type { Metadata } from 'next'
import { DevnetDemoExperience } from '@/components/DevnetDemoExperience'
import { AUDREN } from '@/lib/protocol'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Private Solana Wallet & Free Devnet Sandbox (WASM)',
  description:
    'Shield SOL, SPL, and Token-2022, send privately, run 6-aggregator shielded DeFi swaps, generate or verify Mode 3 live ZK proofs of holdings, or test the free no-wallet Devnet Sandbox.',
  alternates: pageAlternates('https://audren.xyz/demo/'),
  openGraph: {
    title: 'Private Solana Wallet & Free Devnet Sandbox (WASM) · Audren',
    description:
      'Connect a Solana wallet on Mainnet or Devnet, or run the free no-wallet Devnet Sandbox with local browser BN254 Groth16 proofs.',
    url: 'https://audren.xyz/demo/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Private Solana Wallet & Devnet Sandbox' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Private Solana Wallet & Free Devnet Sandbox (WASM) · Audren',
    description:
      'Shield SOL/SPL/Token-2022 on Mainnet or try the free no-wallet Devnet Sandbox with local browser Groth16 proofs.',
    images: ['/og-image.png'],
  },
}

const DEMO_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Wallet App & Devnet Sandbox', url: 'https://audren.xyz/demo/' },
    ]),
    {
      '@type': 'WebApplication',
      name: 'Audren Private Solana Wallet & Devnet Sandbox',
      url: 'https://audren.xyz/demo/',
      applicationCategory: 'FinanceApplication',
      browserRequirements: 'Modern browser with WebAssembly and WebCrypto',
      softwareVersion: AUDREN.deployedReleaseTag.replace(/^v/, ''),
      offers: {
        '@type': 'Offer',
        price: '0',
        priceCurrency: 'USD',
      },
      publisher: { '@id': 'https://audren.xyz/#organization' },
    },
  ],
})

export default function DemoPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: DEMO_JSON_LD }}
      />
      <DevnetDemoExperience />
    </>
  )
}
