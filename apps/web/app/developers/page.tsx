import type { Metadata } from 'next'
import { DevelopersExperience } from '@/components/DevelopersExperience'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Solana Privacy SDKs: TypeScript, Rust, Swift & Kotlin',
  description:
    'Integrate private SOL, SPL, and Token-2022 transfers, shielded DeFi, and Mode 3 live ZK proofs of holdings with @audren-xyz/sdk, Rust, Swift, Kotlin, WASM Groth16, and Codama IDLs.',
  alternates: pageAlternates('https://audren.xyz/developers/'),
  openGraph: {
    title: 'Solana Privacy SDKs: TypeScript, Rust, Swift & Kotlin · Audren',
    description:
      'Apache-2.0 TypeScript (@audren-xyz/sdk), Rust, Swift, and Kotlin SDKs with local BN254 Groth16 proving, zero-indexer RPC sync, and Codama/Anchor IDLs.',
    url: 'https://audren.xyz/developers/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Solana Privacy SDKs & IDLs' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Solana Privacy SDKs: TypeScript, Rust, Swift & Kotlin · Audren',
    description:
      'npm install @audren-xyz/sdk plus Rust, Swift, and Kotlin SDKs verified against one cross-language conformance spec. Zero custom indexers required.',
    images: ['/og-image.png'],
  },
}

const DEVELOPERS_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Developers & SDKs', url: 'https://audren.xyz/developers/' },
    ]),
    {
      '@type': 'HowTo',
      name: 'Integrate Private Payments & Shielded DeFi on Solana with @audren-xyz/sdk',
      description:
        'Install @audren-xyz/sdk, sync CompactWalletStore over ordinary Solana RPC with zero custom indexers, generate local BN254 Groth16 proofs, and submit directly or through any optional audren-gateway/v1 fee-payer.',
      tool: [
        { '@type': 'HowToTool', name: '@audren-xyz/sdk (npm)' },
        { '@type': 'HowToTool', name: 'Ordinary Solana RPC endpoint' },
      ],
      step: [
        {
          '@type': 'HowToStep',
          position: 1,
          name: 'Install the SDK and derive reusable aud1... keys',
          text: 'Install @audren-xyz/sdk (or Rust audren-client, Swift AudrenSDK, Kotlin xyz.audren.sdk) and derive a reusable BIP-350 Bech32m aud1... receiving address and read-only FullViewingKey locally.',
        },
        {
          '@type': 'HowToStep',
          position: 2,
          name: 'Sync CompactWalletStore over ordinary Solana RPC',
          text: 'Run syncCompactStoreWithRpc over standard getMultipleAccounts calls until !res.incomplete, with zero custom indexer or Forester infrastructure.',
        },
        {
          '@type': 'HowToStep',
          position: 3,
          name: 'Prove locally with BN254 Groth16 and submit',
          text: 'Reconstruct witnesses via reconstructWitnessesForNotes, generate a 192 B Groth16 proof in AudrenWasmProver, and submit via Direct Self-Pay, a funded burner wallet, or any optional audren-gateway/v1 endpoint.',
        },
      ],
    },
  ],
})

export default function DevelopersPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: DEVELOPERS_JSON_LD }}
      />
      <DevelopersExperience />
    </>
  )
}
