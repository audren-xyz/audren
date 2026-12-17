import { CompareExperience } from "@/components/CompareExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Compare",
  description:
    "Side-by-side comparison of Public Solana, Centralized Exchanges, Classical Curve Privacy Pools, Multi-TX STARKs, and Audren across proof setup, post-quantum posture, DeFi, and cost.",
  path: "/compare/",
  keywords: ["Solana privacy comparison", "SmallWood vs Groth16", "STARK vs Audren", "post-quantum comparison"],
});

export default function ComparePage() {
  return <CompareExperience />;
}
