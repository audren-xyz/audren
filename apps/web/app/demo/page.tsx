import { DemoExperience } from "@/components/DemoExperience";

export const metadata = {
  title: "Live App & Sandbox",
  description:
    "Run a live 0 B-setup post-quantum WebAssembly proof, sign a $0.001 Everyday Spending Card tap, test hybrid PQ contact channels, and verify proof of holdings in your browser.",
};

export default function DemoPage() {
  return <DemoExperience />;
}
