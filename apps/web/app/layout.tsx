import type { Metadata, Viewport } from "next";
import { IBM_Plex_Mono, Instrument_Sans, Newsreader } from "next/font/google";
import { AUDREN } from "@/lib/protocol";
import { BASE_KEYWORDS, OG_IMAGE, SITE_URL } from "@/lib/metadata";
import { RouteScrollReset } from "@/components/RouteScrollReset";
import "./globals.css";

const newsreader = Newsreader({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  style: ["normal", "italic"],
  variable: "--font-serif",
  display: "swap",
});

const instrumentSans = Instrument_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-sans",
  display: "swap",
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  applicationName: "Audren",
  title: {
    default: "Audren — Private Payments on Solana",
    template: "%s · Audren",
  },
  description:
    "Send compatible SOL, SPL, and Token-2022 assets privately on Solana, share Claim Links, pay for everyday purchases with a Spending Card, connect to Solana DeFi through isolated escrows, and share scoped balance proofs.",
  keywords: BASE_KEYWORDS,
  authors: [{ name: "Audren Contributors", url: AUDREN.githubCore }],
  creator: "Audren",
  publisher: "Audren",
  category: "Finance",
  manifest: "/manifest.webmanifest",
  icons: {
    icon: [
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
    apple: [{ url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" }],
    shortcut: ["/icon.svg"],
  },
  alternates: {
    canonical: "/",
    types: {
      "text/plain": [
        { url: "/llms.txt", title: "Audren LLMs Summary" },
        { url: "/llms-full.txt", title: "Audren Complete Technical Reference for LLMs" },
      ],
    },
  },
  openGraph: {
    title: "Audren — Private Payments on Solana",
    description:
      "Private payments, Claim Links, Everyday Spending Cards, composable DeFi escrows, and scoped zero-knowledge balance proofs on Solana.",
    url: `${SITE_URL}/`,
    siteName: "Audren",
    locale: "en_US",
    type: "website",
    images: [OG_IMAGE],
  },
  twitter: {
    card: "summary_large_image",
    title: "Audren — Private Payments on Solana",
    description:
      "Private payments, Claim Links, Everyday Spending Cards, composable DeFi, and scoped balance proofs on Solana — open-source with no trusted setup.",
    images: [OG_IMAGE.url],
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-image-preview": "large",
      "max-snippet": -1,
      "max-video-preview": -1,
    },
  },
  other: {
    "llms-txt": `${SITE_URL}/llms.txt`,
    "llms-full-txt": `${SITE_URL}/llms-full.txt`,
    "solana-program-id": AUDREN.programId,
    "protocol-version": String(AUDREN.protocolVersion),
  },
};

export const viewport: Viewport = {
  themeColor: "#f4f1ea",
  colorScheme: "light",
};

const JSON_LD = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": `${SITE_URL}/#organization`,
      name: "Audren",
      url: `${SITE_URL}/`,
      logo: {
        "@type": "ImageObject",
        url: `${SITE_URL}/icon-512.png`,
        width: 512,
        height: 512,
      },
      sameAs: [
        "https://github.com/audren-xyz",
        AUDREN.githubCore,
        AUDREN.githubGateway,
        AUDREN.githubExamples,
        "https://www.npmjs.com/package/@audren-xyz/sdk",
      ],
    },
    {
      "@type": "WebSite",
      "@id": `${SITE_URL}/#website`,
      name: "Audren",
      url: `${SITE_URL}/`,
      inLanguage: "en",
      publisher: { "@id": `${SITE_URL}/#organization` },
      description:
        "Open-source private payments protocol on Solana featuring a Shielded Vault, Claim Links, Everyday Spending Cards, composable DeFi escrows, and Proof Permissions.",
    },
    {
      "@type": "SoftwareApplication",
      "@id": `${SITE_URL}/#application`,
      name: "Audren",
      applicationCategory: "FinanceApplication",
      operatingSystem: "Web",
      url: `${SITE_URL}/`,
      image: `${SITE_URL}/og-image.png`,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      softwareVersion: AUDREN.version,
      offers: {
        "@type": "Offer",
        price: "0",
        priceCurrency: "USD",
      },
      publisher: { "@id": `${SITE_URL}/#organization` },
      description:
        "Open-source private payments protocol on Solana featuring a Multi-Asset Shielded Pool, Everyday Spending Cards, isolated DeFi escrow swaps, and scoped zero-knowledge Proof Permissions.",
      featureList: [
        "Private SOL, SPL, and Token-2022 payments using hash-based zero-knowledge proofs with zero trusted setup",
        "Shareable Claim Links (audb1…) that let anyone receive private funds without prior wallet setup",
        "Everyday Spending Cards settling in a single Solana transaction (1,024 taps/card, SOL, SPL & Token-2022, cold-seed reclaim)",
        "Composable two-way Solana DeFi & program CPI (isolated outbound escrows with automatic partial-fill re-shielding + #![no_std] inbound CPI)",
        "Scoped, expiring, recurring, and revocable Proof Permissions verified directly against Solana RPC (zero on-chain transaction)",
        "Direct Solana RPC seed recovery with no required indexer, SDK, or Gateway",
      ],
    },
    {
      "@type": "SoftwareSourceCode",
      "@id": `${SITE_URL}/#source`,
      name: "Audren Protocol & SDKs",
      codeRepository: AUDREN.githubCore,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      programmingLanguage: ["Rust", "TypeScript", "Swift", "Kotlin", "WebAssembly"],
      runtimePlatform: "Solana sBPFv3, Browser WebAssembly, Node.js 22+, Cloudflare Workers, iOS, Android",
      version: AUDREN.version,
      creator: { "@id": `${SITE_URL}/#organization` },
    },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${newsreader.variable} ${instrumentSans.variable} ${ibmPlexMono.variable}`}
    >
      <head>
        <link rel="alternate" type="text/plain" title="Audren LLMs Summary" href="/llms.txt" />
        <link
          rel="alternate"
          type="text/plain"
          title="Audren Complete Technical Reference for LLMs"
          href="/llms-full.txt"
        />
        <link rel="author" href="https://github.com/audren-xyz" />
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(JSON_LD) }}
        />
      </head>
      <body>
        <RouteScrollReset />
        {children}
      </body>
    </html>
  );
}
