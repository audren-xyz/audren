import { LandingExperience } from "@/components/LandingExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  absoluteTitle: "Audren — Private Payments on Solana",
  description:
    "Send SOL, USDC, SPL, and Token-2022 assets privately on Solana, pay for everyday purchases with a Spending Card, swap through DeFi without exposing your vault, and share scoped balance proofs.",
  path: "/",
});

export default function HomePage() {
  return <LandingExperience />;
}
