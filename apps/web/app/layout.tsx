import type { Metadata } from 'next'
import { IBM_Plex_Mono, Instrument_Sans, Newsreader } from 'next/font/google'
import { AUDREN } from '@/lib/protocol'
import { pageAlternates } from '@/lib/seo'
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
      alternateName: ['Audren Protocol', 'Audren MASP'],
      url: 'https://audren.xyz',
      logo: {
        '@type': 'ImageObject',
        url: 'https://audren.xyz/logo.png',
        width: 1024,
        height: 1024,
      },
      sameAs: [
        AUDREN.githubOrg,
        AUDREN.githubCore,
        AUDREN.githubGateway,
        AUDREN.githubExamples,
        'https://www.npmjs.com/package/@audren-xyz/sdk',
        'https://www.npmjs.com/package/@audren-xyz/gateway-core',
        'https://www.npmjs.com/package/@audren-xyz/gateway-conformance',
        'https://www.npmjs.com/package/@audren-xyz/gateway-screening-publisher',
        `https://verify.osec.io/status/${AUDREN.programId}`,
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
      alternateName: 'Audren Protocol',
      description:
        'Open-source, permissionless, zero-crank Multi-Asset Shielded Pool (MASP) protocol on Solana for private transfers with 1-tx hybrid PQ X-Wing memos, audren-bearer/v2 claim links, atomic shielded DeFi swaps, optional audren-gateway/v1 fee-payers, selective disclosure receipts, and Mode 3 live BLS12-381 ZK proofs of holdings.',
      publisher: { '@id': 'https://audren.xyz/#organization' },
      dateModified: '2026-12-11',
      inLanguage: 'en-US',
    },
    {
      '@type': 'SoftwareSourceCode',
      '@id': 'https://audren.xyz/#protocol',
      name: 'Audren Protocol',
      identifier: AUDREN.programId,
      version: AUDREN.version,
      description:
        'Permissionless BLS12-381 Groth16 Multi-Asset Shielded Pool (unified H = 26 Regular Redundant Binary Forest, 100.66M bundle capacity) on Solana supporting native SOL (WSOL), classic SPL, and transferable Token-2022 assets with 1-tx X-Wing hybrid PQ recipient memos, zero mandatory indexers, inline GlobalRootHistory spendability, permanent ArchiveRoot SHA-256 checkpoints, #![no_std] audren-cpi program CPI, soft-pause full exits with on-chain VaultGuard rate caps, selective timelock, in-place RotateVk, permissionless soundness canary, and atomic ExecViaEscrow DeFi CPIs.',
      codeRepository: AUDREN.githubCore,
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      programmingLanguage: ['Rust', 'TypeScript', 'Swift', 'Kotlin'],
      runtimePlatform: ['Solana sBPFv3', 'WebAssembly', 'Node.js', 'iOS', 'Android', 'JVM'],
      keywords:
        'Solana privacy protocol, Multi-Asset Shielded Pool, MASP, BLS12-381 Groth16, X-Wing post-quantum KEM, zero-indexer, Token-2022 privacy, ExecViaEscrow, shielded DeFi, audren-bearer, Mode 3 ZK balance proof, selective disclosure, audren-cpi',
      author: { '@id': 'https://audren.xyz/#organization' },
    },
    {
      '@type': 'SoftwareSourceCode',
      '@id': 'https://audren.xyz/#sdk',
      name: '@audren-xyz/sdk',
      version: AUDREN.publishedSdkVersion,
      description:
        'Apache-2.0 TypeScript ESM SDK for Audren on Solana, including local BLS12-381 Groth16 WASM proving (@audren-xyz/sdk/prover and @audren-xyz/sdk/worker), 1-tx X-Wing hybrid PQ recipient memos, audren-bearer/v2 portable bearer notes with PQ-symmetric memos (audb1), pure-JS BLS12-381 Mode 3 live ZK holdings proof verification, ordinary-RPC CompactWalletStore sync, 6-aggregator AudrenSwapRouter, and Codama/Anchor IDLs (@audren-xyz/sdk/idl). Companion native Rust (audren-client, audren-cpi), Swift (AudrenSDK), and Kotlin (xyz.audren.sdk) SDKs live in audren-xyz/audren.',
      codeRepository: AUDREN.githubCore,
      url: 'https://www.npmjs.com/package/@audren-xyz/sdk',
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      programmingLanguage: ['TypeScript', 'Rust', 'Swift', 'Kotlin'],
      runtimePlatform: ['Browser WebAssembly', 'Node.js 22+', 'Cloudflare Workers', 'iOS 15+', 'Android API 24+'],
      author: { '@id': 'https://audren.xyz/#organization' },
    },
    {
      '@type': 'SoftwareSourceCode',
      '@id': 'https://audren.xyz/#gateway',
      name: 'Audren Gateway v1 (audren-gateway/v1)',
      version: AUDREN.gatewayCoreVersion,
      description:
        `Standalone open-source Cloudflare Workers reference implementation, @audren-xyz/gateway-core@${AUDREN.gatewayCoreVersion} (Node/Bun/Deno), language-agnostic OpenAPI 3.1 specification, 24-check conformance CLI (@audren-xyz/gateway-conformance), and Ed25519 OFAC screening publisher (@audren-xyz/gateway-screening-publisher) for optional Solana privacy fee-payer Gateways.`,
      codeRepository: AUDREN.githubGateway,
      url: 'https://audren.xyz/gateways/',
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      programmingLanguage: ['TypeScript'],
      runtimePlatform: ['Cloudflare Workers', 'Node.js', 'Bun', 'Deno'],
      author: { '@id': 'https://audren.xyz/#organization' },
    },
    {
      '@type': 'SoftwareSourceCode',
      '@id': 'https://audren.xyz/#examples',
      name: 'Audren 4-Language SDK Examples',
      version: AUDREN.publishedSdkVersion,
      description:
        '12 runnable integration examples across Rust, TypeScript, Swift (iOS/macOS), and Kotlin (Android/JVM) covering quickstarts with byte-for-byte 4-language parity, portable bearer notes with PQ-symmetric memos, encrypted merchant invoicing, Mode 3 ZK holdings proofs, ordinary-RPC scanning, 6-aggregator private swaps, and Kamino private DeFi.',
      codeRepository: AUDREN.githubExamples,
      url: AUDREN.githubExamples,
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      programmingLanguage: ['Rust', 'TypeScript', 'Swift', 'Kotlin'],
      author: { '@id': 'https://audren.xyz/#organization' },
    },
    {
      '@type': 'SoftwareApplication',
      '@id': 'https://audren.xyz/#app',
      name: 'Audren Wallet & Devnet Sandbox',
      applicationCategory: 'FinanceApplication',
      operatingSystem: 'Web',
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
    default: 'Audren · Private Payments, DeFi & Balance Proofs on Solana',
    template: '%s · Audren',
  },
  description:
    'Send SOL, SPL, and Token-2022 privately on Solana, run atomic shielded DeFi swaps, share #audb1 claim links, and prove holdings (>= X) with zero-knowledge.',
  icons: {
    icon: [
      { url: '/favicon.ico', sizes: 'any' },
      { url: '/icon.svg', type: 'image/svg+xml' },
    ],
    apple: [{ url: '/apple-touch-icon.png', sizes: '180x180', type: 'image/png' }],
  },
  manifest: '/manifest.webmanifest',
  keywords: [
    'Solana privacy protocol',
    'Solana shielded pool',
    'Multi-Asset Shielded Pool',
    'MASP Solana',
    'Solana ZK SDK',
    '@audren-xyz/sdk',
    'BLS12-381 Groth16 Solana',
    'X-Wing post-quantum Solana',
    'Solana private transfers',
    'shielded DeFi Solana',
    'Solana private swap',
    'Token-2022 privacy',
    'zero-indexer Solana privacy',
    'Solana stealth addresses',
    'Solana privacy relayer',
    'audren-gateway',
    'selective disclosure Solana',
    'Audren',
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
  alternates: pageAlternates('https://audren.xyz/'),
  openGraph: {
    title: 'Audren · Private Payments, DeFi & Balance Proofs on Solana',
    description:
      'Send SOL, USDC, and supported Solana tokens privately, swap and earn yield on live Solana DeFi, and prove holdings (>= X or token ownership with amount hidden) without exposing your wallet.',
    url: 'https://audren.xyz/',
    siteName: 'Audren',
    type: 'website',
    images: [
      {
        url: '/og-image.png',
        width: 1280,
        height: 640,
        alt: 'Audren: Private payments, shielded DeFi, and zero-knowledge proofs of holdings on Solana.',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Audren · Private Payments, DeFi & Balance Proofs on Solana',
    description:
      'Private payments, live Solana DeFi, and zero-knowledge balance proofs (>= X SOL/USDC or token ownership with amount hidden) with your existing Solana tokens.',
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
