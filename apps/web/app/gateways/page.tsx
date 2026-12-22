import { GatewaysExperience } from "@/components/GatewaysExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Operate a Gateway",
  description:
    "Deploy an independent Audren Gateway on Cloudflare Workers or Node 22+: no database or indexer to run, automatic fee token accounts, and no manual buffer setup.",
  path: "/gateways/",
  keywords: ["audren-gateway/v1", "Cloudflare Workers Solana relay", "Solana private payments gateway", "Solana privacy relayer"],
});

export default function GatewaysPage() {
  return <GatewaysExperience />;
}
