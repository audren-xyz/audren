import type { Metadata } from 'next'
import { IBM_Plex_Mono, Instrument_Sans, Newsreader } from 'next/font/google'
import { AUDREN } from '@/lib/protocol'
import './globals.css'

const serif = Newsreader({
  subsets: ['latin'],
  variable: '--font-serif',
  weight: ['400', '500'],
  style: ['normal'],
})

const sans = Instrument_Sans({
  subsets: ['latin'],
  variable: '--font-sans',
  weight: ['400', '500'],
})

const mono = IBM_Plex_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  weight: ['400', '500'],
})

const SITE_JSON_LD = JSON.stringify({
  '@context': 'https://schema.org',
  '@graph': [
    {
      '@type': 'Organization',
      '@id': 'https://audren.xyz/#organization',
      name: 'Audren',
      url: 'https://audren.xyz',
      logo: {
        '@type': 'ImageObject',
        url: 'https://audren.xyz/og-image.png',
        width: 1280,
        height: 640,
      },
      sameAs: [
        AUDREN.githubOrg,
        AUDREN.githubCore,
        AUDREN.githubGateway,
        AUDREN.githubExamples,
        'https://www.npmjs.com/package/@audren-xyz/sdk',
      ],
      contactPoint: {
        '@type': 'ContactPoint',
        contactType: 'security',
        email: AUDREN.securityEmail,
        url: 'https://audren.xyz/.well-known/security.txt',
      },
    },
    {
      '@type': 'WebSite',
      '@id': 'https://audren.xyz/#website',
      url: 'https://audren.xyz',
      name: 'Audren',
      description:
        'Open-source, permissionless, zero-crank Multi-Asset Shielded Pool (MASP) protocol on Solana for private transfers, atomic shielded DeFi swaps, optional audren-gateway/v1 fee-payers, and selective disclosure receipts.',
      publisher: { '@id': 'https://audren.xyz/#organization' },
      inLanguage: 'en-US',
    },
    {
      '@type': 'SoftwareSourceCode',
      '@id': 'https://audren.xyz/#protocol',
      name: 'Audren Protocol',
      version: AUDREN.version,
      description:
        'Permissionless BN254 Groth16 Multi-Asset Shielded Pool (4^20 capacity) on Solana supporting native SOL (WSOL), classic SPL, and transferable Token-2022 assets with zero mandatory indexers, inline GlobalRootHistory spendability, pause-immune full exits, and atomic ExecViaEscrow DeFi CPIs.',
      codeRepository: AUDREN.githubCore,
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      programmingLanguage: ['Rust', 'TypeScript', 'Swift', 'Kotlin'],
      runtimePlatform: ['Solana sBPFv3', 'WebAssembly', 'Node.js', 'iOS', 'Android', 'JVM'],
      author: { '@id': 'https://audren.xyz/#organization' },
    },
    {
      '@type': 'SoftwareApplication',
      '@id': 'https://audren.xyz/#app',
      name: 'Audren Wallet & Devnet Sandbox',
      applicationCategory: 'FinanceApplication',
      operatingSystem: 'Web, iOS, Android, macOS, Linux',
      url: 'https://audren.xyz/demo/',
      softwareVersion: AUDREN.version,
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      offers: {
        '@type': 'Offer',
        price: '0',
        priceCurrency: 'USD',
      },
      publisher: { '@id': 'https://audren.xyz/#organization' },
    },
  ],
}).replace(/</g, '\\u003c')

export const metadata: Metadata = {
  metadataBase: new URL('https://audren.xyz'),
  title: {
    default: 'Audren · Permissionless Private Payments & Shielded DeFi on Solana',
    template: '%s · Audren',
  },
  description:
    'Open-source (Apache-2.0), zero-crank Multi-Asset Shielded Pool on Solana for SOL, SPL, and Token-2022. Local BN254 Groth16 proofs, zero mandatory indexers, atomic ExecViaEscrow DeFi swaps across 5 aggregators, optional open Gateways, and 4 verified SDKs.',
  keywords: [
    'Solana privacy protocol',
    'Solana shielded pool',
    'Multi-Asset Shielded Pool',
    'MASP Solana',
    'BN254 Groth16 Solana',
    'private payments Solana',
    'shielded DeFi Solana',
    'Token-2022 privacy',
    'zero-indexer Solana privacy',
    'Audren',
    'audren-gateway',
    'selective disclosure Solana',
  ],
  authors: [{ name: 'Audren', url: 'https://audren.xyz' }],
  creator: 'Audren',
  publisher: 'Audren',
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      'max-snippet': -1,
      'max-image-preview': 'large',
      'max-video-preview': -1,
    },
  },
  alternates: {
    canonical: '/',
    types: {
      'text/plain': [
        { url: 'https://audren.xyz/llms.txt', title: 'Audren LLM & AI Agent Index' },
        { url: 'https://audren.xyz/llms-full.txt', title: 'Audren Complete AI Agent Reference' },
      ],
    },
  },
  openGraph: {
    title: 'Audren · Permissionless Private Payments & Shielded DeFi on Solana',
    description:
      'Zero-crank Multi-Asset Shielded Pool on Solana for SOL, SPL, and Token-2022. Local Groth16 proofs, ordinary RPC sync, atomic DeFi swaps, and optional Gateways.',
    url: 'https://audren.xyz',
    siteName: 'Audren',
    type: 'website',
    images: [
      {
        url: '/og-image.png',
        width: 1280,
        height: 640,
        alt: 'Audren: Permissionless private payments and shielded DeFi on Solana in one shared pool.',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Audren · Permissionless Private Payments & Shielded DeFi on Solana',
    description:
      'Apache-2.0 Multi-Asset Shielded Pool on Solana. Local Groth16 proofs, zero indexers, 5-aggregator shielded swaps, optional Gateways, and 4 verified SDKs.',
    images: ['/og-image.png'],
  },
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en" className={`${serif.variable} ${sans.variable} ${mono.variable}`}>
      <body>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: SITE_JSON_LD }}
        />
        {children}
      </body>
    </html>
  )
}
