import { DevelopersExperience } from "@/components/DevelopersExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Developers & SDKs",
  description:
    "Integrate Audren with @audren-xyz/sdk (TypeScript), Rust, Swift, Kotlin, zero-allocation #![no_std] Solana Program CPI, or raw Solana RPC using published Anchor & Codama IDLs.",
  path: "/developers/",
  keywords: ["@audren-xyz/sdk", "audren-cpi", "AudrenSDK", "Solana Anchor IDL", "Codama IDL", "raw Solana privacy"],
});

export default function DevelopersPage() {
  return <DevelopersExperience />;
}
