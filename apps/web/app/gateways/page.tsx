import { GatewaysExperience } from "@/components/GatewaysExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Operate a Gateway",
  description:
    "Deploy an independent, zero-database Audren Gateway on Cloudflare Workers or Node 22+ with automatic fee token accounts and zero manual buffer setup.",
  path: "/gateways/",
  keywords: ["audren-gateway/v1", "Cloudflare Workers Solana relay", "zero-database gateway", "Solana privacy relayer"],
});

export default function GatewaysPage() {
  return <GatewaysExperience />;
}
