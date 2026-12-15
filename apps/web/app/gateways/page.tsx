import { GatewaysExperience } from "@/components/GatewaysExperience";

export const metadata = {
  title: "Operate a Gateway",
  description:
    "Deploy a zero-database Audren Gateway on Cloudflare Workers or Node 22+ using the interactive Policy Builder.",
};

export default function GatewaysPage() {
  return <GatewaysExperience />;
}
