import { DemoExperience } from "@/components/DemoExperience";

export const metadata = {
  title: "Live App & Sandbox",
  description:
    "Run a live 0 B-setup post-quantum WebAssembly proof, test an isolated 1-TX Everyday Spending Card tap, try hybrid PQ contact channels, and verify scoped Proof Permissions in your browser.",
};

export default function DemoPage() {
  return <DemoExperience />;
}
