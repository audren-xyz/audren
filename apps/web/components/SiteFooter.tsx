import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash, solscanAccountHref } from "@/lib/protocol";
import type { SiteNavProps } from "@/components/SiteHeader";
import { sampleHref } from "@/lib/payment-example";

export function SiteFooter({ current, sandboxHref = sampleHref() }: SiteNavProps) {
  return (
    <footer className="site-footer">
      <div className="container footer-grid">
        <div className="footer-brand-col">
          <Link className="brand-mark" href="/" aria-label="Audren home">
            <svg className="brand-glyph" viewBox="0 0 28 28" fill="none" aria-hidden="true">
              <rect width="28" height="28" rx="2" fill="#121210" />
              <path d="M14 5.5L21 21.5H17.3L14 13.7L10.7 21.5H7L14 5.5Z" fill="#F4F1EA" />
              <rect x="11.5" y="19.2" width="5" height="2" fill="#B8332A" />
            </svg>
            <span className="brand-name">Audren</span>
          </Link>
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
          <Link href="/demo/" aria-current={current === "demo" ? "page" : undefined}>
            Open App
          </Link>
          <Link href={sandboxHref}>Try a payment</Link>
          <Link href="/demo/?tab=links#actions">Claim Links</Link>
          <Link href="/demo/?tab=card#actions">Everyday Spending Card</Link>
          <Link href="/demo/?tab=defi#actions">Private DeFi</Link>
          <Link href="/demo/?mode=permissions" aria-current={current === "permissions" ? "page" : undefined}>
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
