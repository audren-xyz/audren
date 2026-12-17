import { ArchitectureExperience } from "@/components/ArchitectureExperience";
import { buildPageMetadata, SITE_URL } from "@/lib/metadata";
import { AUDREN } from "@/lib/protocol";

export const metadata = buildPageMetadata({
  title: "Protocol Architecture",
  description:
    "Complete technical specification of Audren: SmallWood+GKR post-quantum spend proofs (0 B setup), Depth-31 commitment tree, Depth-30 SHA-256 IMT, RFC 8554 LMS_H10 Spending Cards, all 9 account layouts, and all 22 instructions (0x01–0x16).",
  path: "/architecture/",
  ogType: "article",
  keywords: ["Audren architecture", "Depth-31 Merkle tree", "Depth-30 IMT", "Solana sBPFv3", "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De"],
});

const ARCHITECTURE_JSON_LD = {
  "@context": "https://schema.org",
  "@type": "TechArticle",
  headline: "Audren Protocol Architecture & On-Chain Specification (v1.0.0)",
  description:
    "Technical specification of Audren on Solana: SmallWood+GKR spend proofs, Depth-31 commitment tree, Depth-30 SHA-256 IMT, RFC 8554 LMS_H10 Spending Cards, 16-shard DeFi escrow, and all 22 instructions.",
  url: `${SITE_URL}/architecture/`,
  version: AUDREN.version,
  license: "https://www.apache.org/licenses/LICENSE-2.0",
  author: { "@id": `${SITE_URL}/#organization` },
  publisher: { "@id": `${SITE_URL}/#organization` },
  about: [
    "SmallWood+GKR",
    "KoalaBear Poseidon2",
    "RFC 8554 LMS_SHA256_M32_H10",
    "IETF X-Wing KEM",
    "Solana sBPFv3",
  ],
};

export default function ArchitecturePage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(ARCHITECTURE_JSON_LD) }}
      />
      <ArchitectureExperience />
    </>
  );
}
