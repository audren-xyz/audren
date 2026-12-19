import type { Metadata } from "next";
import { AUDREN } from "./protocol";

export const SITE_URL = "https://audren.xyz";

export const OG_IMAGE = {
  url: "/og-image.png",
  width: 1200,
  height: 630,
  alt: "Audren — Post-quantum private payments, 1-TX Everyday Spending Cards, DeFi escrow swaps, and Proof Permissions on Solana",
} as const;

export const BASE_KEYWORDS: string[] = [
  "Audren",
  "Solana privacy",
  "post-quantum privacy",
  "SmallWood+GKR",
  "zero trusted setup",
  "hash-based zero-knowledge proofs",
  "KoalaBear Poseidon2",
  "Everyday Spending Card",
  "WOTS+ post-quantum signatures",
  "X-Wing KEM",
  "Proof Permissions",
  "proof of holdings",
  "Solana DeFi privacy",
  "Token-2022 privacy",
  "zero-indexer Solana",
  "audren-gateway",
];

export function buildPageMetadata(opts: {
  title?: string;
  absoluteTitle?: string;
  description: string;
  path: string;
  keywords?: string[];
  ogType?: "website" | "article";
}): Metadata {
  const canonicalPath = opts.path === "/" ? "/" : opts.path.endsWith("/") ? opts.path : `${opts.path}/`;
  const canonicalUrl = `${SITE_URL}${canonicalPath}`;
  const fullTitle = opts.absoluteTitle ?? (opts.title ? `${opts.title} · Audren` : "Audren — Private Payments, Everyday Cards & DeFi on Solana");

  return {
    ...(opts.absoluteTitle ? { title: { absolute: opts.absoluteTitle } } : opts.title ? { title: opts.title } : {}),
    description: opts.description,
    keywords: opts.keywords ? [...BASE_KEYWORDS, ...opts.keywords] : BASE_KEYWORDS,
    alternates: {
      canonical: canonicalPath,
      types: {
        "text/plain": [
          { url: "/llms.txt", title: "Audren LLMs Summary" },
          { url: "/llms-full.txt", title: "Audren Complete Technical Reference for LLMs" },
        ],
      },
    },
    openGraph: {
      title: fullTitle,
      description: opts.description,
      url: canonicalUrl,
      siteName: "Audren",
      locale: "en_US",
      type: opts.ogType ?? "website",
      images: [OG_IMAGE],
    },
    twitter: {
      card: "summary_large_image",
      title: fullTitle,
      description: opts.description,
      images: [OG_IMAGE.url],
    },
    other: {
      "llms-txt": `${SITE_URL}/llms.txt`,
      "llms-full-txt": `${SITE_URL}/llms-full.txt`,
      "solana-program-id": AUDREN.programId,
      "protocol-version": String(AUDREN.protocolVersion),
    },
  };
}
