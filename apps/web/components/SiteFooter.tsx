import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash, solscanAccountHref } from "@/lib/protocol";
import { SiteBrand, type SiteNavProps } from "@/components/SiteHeader";
import { appHref, sampleHref } from "@/lib/payment-example";

export function SiteFooter({ current, sandboxHref = sampleHref(), cluster }: SiteNavProps) {
  return (
    <footer className="site-footer">
      <div className="container footer-grid">
        <div className="footer-brand-col">
          <SiteBrand home={current === "home"} />
          <p className="footer-tagline">
            Open-source private payments, Claim Links, Spending Cards, composable DeFi, and scoped balance proofs on Solana.
          </p>
          <CopyableId
            prefix="Solana Program"
            value={AUDREN.programId}
            display={shortHash(AUDREN.programId, 8, 6)}
            href={solscanAccountHref(AUDREN.programId)}
            linkTitle={`Inspect Audren program ${AUDREN.programId} on Solscan`}
            copyLabel="Copy Audren Solana program ID"
            className="footer-program-link"
          />
        </div>

        <div className="footer-links-group">
          <h2>Product</h2>
          <Link href={appHref("/demo/", cluster)}>
            {current === "demo" || current === "permissions" ? "Wallet overview" : "Open App"}
          </Link>
          <Link href={appHref(sandboxHref, cluster)}>Try a payment</Link>
          <Link href={appHref("/demo/?tab=links#actions", cluster)}>Claim Links</Link>
          <Link href={appHref("/demo/?tab=card#actions", cluster)}>Everyday Spending Card</Link>
          <Link href={appHref("/demo/?tab=defi#actions", cluster)}>Private DeFi</Link>
          <Link href={appHref("/demo/?mode=permissions", cluster)} aria-current={current === "permissions" ? "page" : undefined}>
            Proof Permissions
          </Link>
          <Link href="/how-it-works/" aria-current={current === "how-it-works" ? "page" : undefined}>
            How it works
          </Link>
          <Link href="/compare/" aria-current={current === "compare" ? "page" : undefined}>
            Compare
          </Link>
          <Link href="/faq/" aria-current={current === "faq" ? "page" : undefined}>
            FAQ
          </Link>
        </div>

        <div className="footer-links-group">
          <h2>Developers</h2>
          <Link href="/developers/" aria-current={current === "developers" ? "page" : undefined}>
            Start building (4 SDKs)
          </Link>
          <Link href="/gateways/" aria-current={current === "gateways" ? "page" : undefined}>
            Operate a Gateway
          </Link>
          <Link href="/architecture/" aria-current={current === "architecture" ? "page" : undefined}>
            Protocol specification
          </Link>
          <a href={AUDREN.githubCore} target="_blank" rel="noreferrer">
            Protocol source <ArrowUpRight size={12} />
          </a>
          <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer">
            Gateway reference <ArrowUpRight size={12} />
          </a>
          <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer">
            SDK examples <ArrowUpRight size={12} />
          </a>
          <a href="/llms.txt">llms.txt (AI agents)</a>
          <a href="/llms-full.txt">llms-full.txt (full spec)</a>
        </div>

        <div className="footer-links-group">
          <h2>SDKs &amp; Runtime</h2>
          <Link href="/developers/#typescript">TypeScript (@audren-xyz/sdk)</Link>
          <Link href="/developers/#rust">Rust &amp; Program CPI</Link>
          <Link href="/developers/#swift">Swift (iOS / macOS)</Link>
          <Link href="/developers/#kotlin">Kotlin (Android / JVM)</Link>
          <Link href="/developers/#raw">Raw Solana (Zero SDK)</Link>
          <Link href="/architecture/#wasm">Browser WASM Prover</Link>
          <Link href="/gateways/#builder">Cloudflare Workers Gateway</Link>
        </div>

        <div className="footer-links-group">
          <h2>Trust &amp; Legal</h2>
          <Link href="/privacy/" aria-current={current === "privacy" ? "page" : undefined}>
            Privacy
          </Link>
          <Link href="/terms/" aria-current={current === "terms" ? "page" : undefined}>
            Terms &amp; register
          </Link>
          <Link href="/architecture/#quantum-readiness">Security &amp; cryptography</Link>
          <a href={`${AUDREN.githubCore}/blob/main/SECURITY.md`} target="_blank" rel="noreferrer">
            Security policy <ArrowUpRight size={12} />
          </a>
          <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer">
            Post-Quantum Guide <ArrowUpRight size={12} />
          </a>
          <a href="/.well-known/security.txt">security.txt</a>
        </div>
      </div>

      <div className="container footer-bottom">
        <span>Audren Protocol · Apache-2.0</span>
        <span>Open-source · Pre-audit release</span>
      </div>
    </footer>
  );
}
