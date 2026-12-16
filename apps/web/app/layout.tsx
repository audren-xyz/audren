import type { Metadata, Viewport } from "next";
import { IBM_Plex_Mono, Instrument_Sans, Newsreader } from "next/font/google";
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
  metadataBase: new URL("https://audren.xyz"),
  title: {
    default: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
    template: "%s · Audren",
  },
  description:
    "Send USDC, SOL, and SPL tokens privately on Solana, tap to pay in 1 transaction with an Everyday Spending Card, swap through DeFi without exposing your vault, and share scoped balance proofs — built without elliptic-curve spend proofs or trusted setup ceremonies.",
  openGraph: {
    title: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
    description:
      "Post-quantum private payments, 1-TX Everyday Spending Cards, shared-escrow DeFi swaps, and zero-knowledge balance proofs on Solana.",
    url: "https://audren.xyz",
    siteName: "Audren",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "Audren — Private Payments on Solana",
    description:
      "Private payments, 1-TX Everyday Spending Cards, atomic DeFi swaps, and zero-setup browser proving on Solana.",
  },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  themeColor: "#f4f1ea",
};

const JSON_LD = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "Audren",
  applicationCategory: "FinanceApplication",
  operatingSystem: "Web, iOS, Android, macOS, Linux",
  url: "https://audren.xyz",
  license: "https://www.apache.org/licenses/LICENSE-2.0",
  softwareVersion: "1.0.0",
  description:
    "Open-source post-quantum privacy protocol on Solana featuring a shielded Vault, 1-TX Everyday Spending Cards, shared-escrow DeFi swaps, and zero-knowledge proof of holdings.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${newsreader.variable} ${instrumentSans.variable} ${ibmPlexMono.variable}`}
    >
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(JSON_LD) }}
        />
      </head>
      <body>{children}</body>
    </html>
  );
}
