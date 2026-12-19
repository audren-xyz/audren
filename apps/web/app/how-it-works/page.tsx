import { HowItWorksExperience } from "@/components/HowItWorksExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "How It Works",
  description:
    "Interactive walkthrough of Audren private payments, 1-TX Everyday Spending Cards, 24-bit view-tag recovery, one-time per-nullifier DeFi escrow, and on-chain safety invariants.",
  path: "/how-it-works/",
  keywords: ["how Audren works", "24-bit view tag", "shielded payments walkthrough", "Spending Card recovery"],
});

export default function HowItWorksPage() {
  return <HowItWorksExperience />;
}
