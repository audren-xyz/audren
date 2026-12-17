import { LandingExperience } from "@/components/LandingExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  absoluteTitle: "Audren — Private Payments, Everyday Cards & DeFi on Solana",
  description:
    "Send USDC, SOL, SPL, and Token-2022 assets privately on Solana, tap to pay in 1 transaction with an Everyday Spending Card, swap through DeFi without exposing your vault, and share scoped balance proofs — built without elliptic-curve spend proofs or trusted setup ceremonies.",
  path: "/",
});

export default function HomePage() {
  return <LandingExperience />;
}
