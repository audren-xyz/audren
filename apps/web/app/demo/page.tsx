import { DemoExperience } from "@/components/DemoExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "Live App & Sandbox",
  description:
    "Run a live 0 B-setup post-quantum WebAssembly proof, use the Mainnet/Devnet Shielded Wallet Vault, test an isolated 1-TX Everyday Spending Card tap, try hybrid PQ Contact Channels, and issue scoped Proof Permissions in your browser.",
  path: "/demo/",
  keywords: ["Audren app", "WASM prover sandbox", "Solana shielded wallet", "Proof Permissions workbench"],
});

export default function DemoPage() {
  return <DemoExperience />;
}
