import { Suspense } from "react";
import { DemoExperience } from "@/components/DemoExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "App & Sandbox",
  description:
    "Shield any SOL, SPL, or Token-2022 asset on Solana, send privately, use an Everyday Spending Card, swap through Jupiter, share scoped balance proofs, or try the local browser sandbox.",
  path: "/demo/",
  keywords: ["Audren app", "Solana private wallet", "Solana Spending Card", "Proof Permissions", "WASM sandbox"],
});

export default function DemoPage() {
  return (
    <Suspense fallback={<div className="page-shell demo-page" aria-busy="true" />}>
      <DemoExperience />
    </Suspense>
  );
}
