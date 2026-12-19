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
    default: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
    template: "%s · Audren",
  },
  description:
    "Send USDC, SOL, SPL, and Token-2022 assets privately on Solana, tap to pay in 1 transaction with an Everyday Spending Card, swap through DeFi without exposing your vault, and share scoped balance proofs — built without elliptic-curve spend proofs or trusted setup ceremonies.",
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
    title: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
    description:
      "Post-quantum private payments, 1-TX Everyday Spending Cards, per-nullifier escrow DeFi swaps, and scoped zero-knowledge Proof Permissions on Solana.",
    url: `${SITE_URL}/`,
    siteName: "Audren",
    locale: "en_US",
    type: "website",
    images: [OG_IMAGE],
  },
  twitter: {
    card: "summary_large_image",
    title: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
    description:
      "Zero elliptic-curve spend proofs, 0 B setup browser proving, 1-TX Everyday Spending Cards, DeFi escrow swaps, and Proof Permissions on Solana.",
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
        "Open-source post-quantum privacy protocol on Solana featuring a Shielded Vault, 1-TX Everyday Spending Cards, per-nullifier escrow DeFi, and Proof Permissions.",
    },
    {
      "@type": "SoftwareApplication",
      "@id": `${SITE_URL}/#application`,
      name: "Audren",
      applicationCategory: "FinanceApplication",
      operatingSystem: "Web, iOS, Android, macOS, Linux",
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
        "Open-source post-quantum privacy protocol on Solana featuring an O(1) 889M-note Multi-Asset Shielded Pool (0 B setup SmallWood+GKR), 1-TX Everyday Spending Cards (tweaked-SHA-256 WOTS+), zero-dust DeFi escrow swaps, and scoped zero-knowledge Proof Permissions.",
      featureList: [
        "Pure hash-based 100% Perfect-ZK SmallWood+GKR spend proofs over Plonky3 Poseidon2-KoalaBear-t32 (0 B trusted setup)",
        "1-TX Everyday Spending Cards authorized by tweaked-SHA-256 WOTS+ (1,024 taps/card, SPL & Token-2022, 576 B stateless cold reclaim)",
        "Zero-dust DeFi escrow CPI (ExecViaEscrowMasp & 2-TX ~1.33M CU Heavy-DeFi Ticket) supporting SPL and Token-2022 assets",
        "Scoped, expiring, recurring, revocable Proof Permissions verified directly against Solana MaspPool, ImtShard, and SysvarClock",
        "100% pure Solana getMultipleAccounts recovery (LeafPage + NullifierPage) with zero required indexer, SDK, or Gateway",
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
