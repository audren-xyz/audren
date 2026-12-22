import { LandingExperience } from "@/components/LandingExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  absoluteTitle: "Audren — Private Payments on Solana",
  description:
    "Send SOL or tokens between Audren vaults while keeping the recipient and amount private on Solana. Try a sample payment in your browser without a wallet.",
  path: "/",
});

export default function HomePage() {
  return <LandingExperience />;
}
