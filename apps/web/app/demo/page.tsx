import { Suspense } from "react";
import { SiteHeader } from "@/components/SiteHeader";
import { DemoExperience } from "@/components/DemoExperience";
import { buildPageMetadata } from "@/lib/metadata";

export const metadata = buildPageMetadata({
  title: "App & Sandbox",
  description:
    "Shield any compatible SOL, SPL, or Token-2022 asset on Solana, send privately, share Claim Links, use an Everyday Spending Card, run private DeFi swaps, share scoped balance proofs, or try the local browser sandbox.",
  path: "/demo/",
  keywords: ["Audren app", "Solana private wallet", "Solana Spending Card", "Proof Permissions", "WASM sandbox"],
});

export default function DemoPage() {
  return (
    <Suspense
      fallback={
        <div className="page-shell demo-page">
          <SiteHeader current="demo" />
          <main id="main" tabIndex={-1} aria-busy="true">
            <div className="container">
              <div className="demo-header">
                <div>
                  <h1>Opening Audren…</h1>
                  <noscript>Enable JavaScript to use the wallet and browser sandbox.</noscript>
                </div>
              </div>
            </div>
          </main>
        </div>
      }
    >
      <DemoExperience />
    </Suspense>
  );
}
