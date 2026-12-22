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

// This fallback has to work even when the framework itself failed to load.
// The worker includes this fixed, input-free script in the document CSP hashes.
// A suspended React tree can intercept events before they reach the button.
// Listen in the capture phase only when the fallback is still on screen.
const offerReload = `setTimeout(() => {
  const help = document.getElementById("opening-retry");
  if (!help) return;
  help.hidden = false;
  function retry(event) {
    if (!help.isConnected) window.removeEventListener("click", retry, true);
    else if (event.target === help.querySelector("button")) window.location.reload();
  }
  window.addEventListener("click", retry, true);
}, 5000);`;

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
                  <div id="opening-retry" hidden>
                    <p>Taking longer than expected? Check your connection and try again.</p>
                    <button type="button" className="btn-secondary" style={{ marginTop: 14 }}>Reload</button>
                  </div>
                  <script dangerouslySetInnerHTML={{ __html: offerReload }} />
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
