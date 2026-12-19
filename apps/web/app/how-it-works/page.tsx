import { HowItWorksExperience } from "@/components/HowItWorksExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "How It Works",
  description:
    "Interactive walkthrough of Audren private payments, Everyday Spending Cards, direct seed recovery, isolated DeFi swaps, and on-chain safety checks on Solana.",
  path: "/how-it-works/",
  keywords: ["how Audren works", "24-bit view tag", "shielded payments walkthrough", "Spending Card recovery"],
});

export default function HowItWorksPage() {
  return <HowItWorksExperience />;
}
