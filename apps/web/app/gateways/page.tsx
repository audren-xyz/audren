import type { Metadata } from 'next'
import { GatewaysExperience } from '@/components/GatewaysExperience'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'

export const metadata: Metadata = {
  title: 'Deploy a Solana Privacy Gateway on Cloudflare Workers',
  description:
    'Deploy an Audren Gateway v1 fee-payer on Cloudflare Workers, Rust, Go, or Node with 4 fee models, OFAC/GeoIP/JWT/Mode 3 VIP hooks, and 24-check CLI.',
  alternates: pageAlternates('https://audren.xyz/gateways/'),
  openGraph: {
    title: 'Deploy a Solana Privacy Gateway on Cloudflare Workers · Audren',
    description:
      'Operate a custom Audren Gateway v1 with composable compliance and Mode 3 ZK VIP hooks, 4 commercial fee models, zero swap API keys, and zero background protocol cranks.',
    url: 'https://audren.xyz/gateways/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Deploy a Solana Privacy Gateway' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Deploy a Solana Privacy Gateway on Cloudflare Workers · Audren',
    description:
      'Configure your own Audren Gateway policy, deploy to Cloudflare Workers in a few clicks, and verify with the 24-check conformance CLI.',
    images: ['/og-image.png'],
  },
}

const GATEWAYS_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Audren Gateways', url: 'https://audren.xyz/gateways/' },
    ]),
    {
      '@type': 'HowTo',
      name: 'Deploy an Audren Gateway v1 Fee-Payer on Cloudflare Workers',
      description:
        'Deploy a standalone audren-gateway/v1 fee-payer with optional GeoIP, JWKS JWT auth, Ed25519-signed OFAC screening, Mode 3 ZK holdings gates, and 4 commercial fee models.',
      step: [
        {
          '@type': 'HowToStep',
          position: 1,
          name: 'Configure policy and fee model',
          text: 'Clone audren-xyz/gateway or generate wrangler.prod.jsonc in the visual policy builder choosing free, onchain, offchain, or hybrid billing plus optional GeoIP, JWT, signed R2 screening, and Mode 3 ZK holdings hooks.',
        },
        {
          '@type': 'HowToStep',
          position: 2,
          name: 'Provision optional R2 screening snapshot and deploy Worker',
          text: 'If enabling signed OFAC screening, create the R2 bucket and upload screening/ofac-solana.json first, then run wrangler deploy --config wrangler.prod.jsonc.',
        },
        {
          '@type': 'HowToStep',
          position: 3,
          name: 'Fund dedicated hot fee-payer and attach Worker secrets',
          text: 'Generate a dedicated Solana keypair outside the repo, fund ~0.25 SOL (above the 0.02 SOL LOW_BALANCE cutoff), and attach RPC_URL and RELAYER_SECRETS_JSON via wrangler secret put --config wrangler.prod.jsonc.',
        },
        {
          '@type': 'HowToStep',
          position: 4,
          name: 'Verify 24/24 audren-gateway/v1 conformance',
          text: 'Run npx @audren-xyz/gateway-conformance against your live Gateway URL (passing --api-key, --bearer, or --holdings-proof if gated) to verify all 15 Core Firewall invariants and HTTP endpoints.',
        },
      ],
    },
  ],
})

export default function GatewaysPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: GATEWAYS_JSON_LD }}
      />
      <GatewaysExperience />
    </>
  )
}
