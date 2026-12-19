import { FaqExperience } from "@/components/FaqExperience";
import { FAQ_ENTRIES } from "@/lib/faq-data";
import { buildPageMetadata, SITE_URL } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "FAQ",
  description:
    "Plain-language answers on Audren costs, device recovery, Proof Permissions, private DeFi swaps, post-quantum security, emergency pauses, and optional Gateways.",
  path: "/faq/",
  keywords: ["Audren FAQ", "Solana privacy questions", "seed recovery", "Solana private payments FAQ"],
});

const FAQ_JSON_LD = {
  "@context": "https://schema.org",
  "@type": "FAQPage",
  url: `${SITE_URL}/faq/`,
  mainEntity: FAQ_ENTRIES.map((item) => ({
    "@type": "Question",
    name: item.q,
    acceptedAnswer: {
      "@type": "Answer",
      text: item.a,
    },
  })),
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
