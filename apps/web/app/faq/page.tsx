import { FaqExperience } from "@/components/FaqExperience";
import { buildPageMetadata, SITE_URL } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "FAQ",
  description:
    "Plain-language answers on Audren costs, seed vs encrypted-backup device recovery, post-quantum security, DeFi escrow, Proof Permissions, pause rules, and optional Gateways.",
  path: "/faq/",
  keywords: ["Audren FAQ", "Solana privacy questions", "seed recovery", "post-quantum Solana FAQ"],
});

const FAQ_JSON_LD = {
  "@context": "https://schema.org",
  "@type": "FAQPage",
  url: `${SITE_URL}/faq/`,
  mainEntity: [
    {
      "@type": "Question",
      name: "What is Audren in plain English?",
      acceptedAnswer: {
        "@type": "Answer",
        text: "Audren is an open-source post-quantum privacy protocol on Solana built around three independent capabilities from one recovery seed: a Shielded Vault (control your money privately and access DeFi), Everyday Spending Cards (spend from a separate pocket balance in 1 Solana transaction), and Proof Permissions (control who can verify your holdings, for what purpose, how often, and for how long—without sharing your keys).",
      },
    },
    {
      "@type": "Question",
      name: "Does Audren require a trusted setup ceremony or elliptic-curve spend proofs?",
      acceptedAnswer: {
        "@type": "Answer",
        text: "No. Audren's Shielded Vault uses pure hash-based 100% Perfect-ZK SmallWood+GKR proofs over official Plonky3 Poseidon2-KoalaBear-t32 with a 0 B proving key and zero elliptic-curve spend proofs. Everyday Spending Cards use 1,024-tap tweaked-SHA-256 WOTS+ hash-based signatures (supporting both Classic SPL and Token-2022). First-contact memos use hybrid post-quantum X-Wing (ML-KEM-768 + X25519), and Solana's outer transaction envelope transitions to ML-DSA-44 under SIMD-0759.",
      },
    },
    {
      "@type": "Question",
      name: "Do I have to use Audren's SDK or Gateway?",
      acceptedAnswer: {
        "@type": "Answer",
        text: "No. Audren is a permissionless, neutral Solana protocol. You can submit directly on Solana (Direct Self-Pay), read state via standard Solana RPC getMultipleAccounts with zero indexer, operate your own independent zero-database Gateway, or encode raw Solana instructions directly from the published Anchor and Codama IDLs.",
      },
    },
    {
      "@type": "Question",
      name: "If I lose my device, can I recover my money?",
      acceptedAnswer: {
        "@type": "Answer",
        text: "Yes. Your 32-byte recovery seed alone deterministically re-derives your Vault keys and Spending Card sweep rights and restores spendable Vault balances and spent marks directly from Solana RPC with zero indexer. An optional encrypted backup additionally preserves saved outgoing contact channels, receipts, labels, pending operation records, Proof Permissions, and local Card counters.",
      },
    },
    {
      "@type": "Question",
      name: "How do Proof Permissions work without sharing a viewing key?",
      acceptedAnswer: {
        "@type": "Answer",
        text: "Proof Permissions separate snapshot time, proof expiration, and permission duration across 10 modes (one-time, expiring, scheduled, historical, recurring, limited uses, recipient-specific, purpose-specific, revocable, and ongoing). Each check generates a fresh SmallWood+GKR proof with zero Solana transactions and can be verified directly against Solana MaspPool, ImtShard, and SysvarClock via RPC with zero Gateway.",
      },
    },
  ],
};

export default function FaqPage() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(FAQ_JSON_LD) }}
      />
      <FaqExperience />
    </>
  );
}
