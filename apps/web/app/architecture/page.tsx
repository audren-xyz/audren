import { ArchitectureExperience } from "@/components/ArchitectureExperience";
import { buildPageMetadata, SITE_URL } from "@/lib/metadata";
import { AUDREN } from "@/lib/protocol";

export const metadata = buildPageMetadata({
  title: "Protocol Architecture",
  description:
    "Complete technical specification of Audren: zero-conjecture hash-based SmallWood+GKR spend proofs over Plonky3 Poseidon2-KoalaBear-t32, 3-tier split viewing keys, O(1) 889M-note MASP forest, CheckpointRing, 256-shard Depth-30 IMT + NullifierPage, tweaked-SHA-256 WOTS+ Spending Cards, all 16 account layouts, and all 22 instructions (0x01–0x16).",
  path: "/architecture/",
  ogType: "article",
  keywords: ["Audren architecture", "O(1) MASP forest", "Depth-30 IMT", "Solana sBPFv3", "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"],
});

const ARCHITECTURE_JSON_LD = {
  "@context": "https://schema.org",
  "@type": "TechArticle",
  headline: "Audren Protocol Architecture & On-Chain Specification (v1.0.0)",
  description:
    "Technical specification of Audren on Solana: zero-conjecture SmallWood+GKR spend proofs, 3-tier viewing keys, O(1) 889M-note MASP forest, CheckpointRing, 256-shard Depth-30 IMT, tweaked-SHA-256 WOTS+ Spending Cards, zero-dust DeFi escrow, and all 22 instructions.",
  url: `${SITE_URL}/architecture/`,
  version: AUDREN.version,
  license: "https://www.apache.org/licenses/LICENSE-2.0",
  author: { "@id": `${SITE_URL}/#organization` },
  publisher: { "@id": `${SITE_URL}/#organization` },
  about: [
    "SmallWood+GKR",
    "Plonky3 Poseidon2-KoalaBear-t32",
    "Tweaked-SHA-256 WOTS+ Spending Card",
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
