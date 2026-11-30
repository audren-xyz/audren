import type { Metadata } from 'next'
import { DevnetDemoExperience } from '@/components/DevnetDemoExperience'

export const metadata: Metadata = {
  title: 'Wallet App & Devnet Sandbox',
  description:
    'Connect a Solana wallet on Mainnet (default) or switch to Devnet, or run the free Devnet sandbox without installing a wallet: deposit, send privately, run shielded 5-aggregator DeFi swaps, fund DeFi sessions, and verify Mode 1 selective receipts.',
  alternates: { canonical: 'https://audren.xyz/demo/' },
  openGraph: {
    title: 'Wallet App & Devnet Sandbox · Audren',
    description:
      'Connect a Solana wallet on Mainnet or Devnet, or run the free no-wallet Devnet sandbox with local browser Groth16 proofs.',
    url: 'https://audren.xyz/demo/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Wallet App & Devnet Sandbox' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Wallet App & Devnet Sandbox · Audren',
    description:
      'Connect a Solana wallet on Mainnet or Devnet, or run the free no-wallet Devnet sandbox with local browser Groth16 proofs.',
    images: ['/og-image.png'],
  },
}

export default function DemoPage() {
  return <DevnetDemoExperience />
}
