import { GatewaysExperience } from "@/components/GatewaysExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Operate a Gateway",
  description:
    "Deploy an independent, zero-database audren-gateway/v1 relay on Cloudflare Workers (207.66 KiB, SIMD-0759 ML-DSA-44 ready) or Node 22+ with zero manual ATAs or ProofBuffer setup using the interactive Policy Builder.",
  path: "/gateways/",
  keywords: ["audren-gateway/v1", "Cloudflare Workers Solana relay", "zero-database gateway", "Solana privacy relayer"],
});

export default function GatewaysPage() {
  return <GatewaysExperience />;
}
