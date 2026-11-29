import type { Metadata } from 'next'
import { GatewaysExperience } from '@/components/GatewaysExperience'

export const metadata: Metadata = {
  title: 'Operate an Audren Gateway',
  description:
    'Deploy your own non-opinionated Audren Gateway in Cloudflare Workers, Rust, Go, or Node. Pick your own compliance rules, fee schedule, and landing RPC, or transact without any gateway.',
  alternates: { canonical: 'https://audren.xyz/gateways/' },
  openGraph: {
    title: 'Operate an Audren Gateway · Audren',
    description:
      'Deploy your own Audren Gateway with composable compliance hooks, native on-chain or off-chain fee models, and zero background protocol cranks.',
    url: 'https://audren.xyz/gateways/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Operate an Audren Gateway' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Operate an Audren Gateway · Audren',
    description:
      'Configure your own Audren Gateway policy, deploy to Cloudflare Workers in a few clicks, and verify with the 24-check conformance CLI.',
    images: ['/og-image.png'],
  },
}

export default function GatewaysPage() {
  return <GatewaysExperience />
}
