import Link from 'next/link'
import { ArrowUpRight } from 'lucide-react'
import { AUDREN, explorerAddress, shortHash, solscanAddress } from '@/lib/protocol'
import type { NavSection } from '@/components/SiteHeader'

export function SiteFooter({ current }: { current?: NavSection }) {
  return (
    <footer className="site-footer">
      <div className="container footer-grid">
        <div className="footer-brand-col">
          <Link className="brand-mark" href="/" aria-label="Audren home">
            <svg
              className="brand-glyph"
              viewBox="0 0 28 28"
              fill="none"
              aria-hidden="true"
            >
              <rect width="28" height="28" rx="2" fill="#121210" />
              <path d="M14 5.5L21 21.5H17.3L14 13.7L10.7 21.5H7L14 5.5Z" fill="#F4F1EA" />
              <rect x="11.5" y="19.2" width="5" height="2" fill="#C83E2B" />
            </svg>
            <span className="brand-name">Audren</span>
          </Link>
          <p className="footer-tagline">
            Composable shielded primitives on Solana: private transfers, arbitrary DeFi CPI,
            on-chain program CPI, and live ZK proofs of holdings. Self-custodial, Apache-2.0 open
            source.
          </p>
          <a
            href={solscanAddress(AUDREN.programId, 'mainnet')}
            target="_blank"
            rel="noreferrer"
            className="footer-program-link mono"
          >
            {shortHash(AUDREN.programId, 10, 8)} <ArrowUpRight size={12} />
          </a>
        </div>

        <div className="footer-links-group">
          <h4>Product</h4>
          <Link href="/demo" aria-current={current === 'demo' ? 'page' : undefined}>
            Open App (Wallet &amp; Sandbox)
          </Link>
          <Link href="/demo/?mode=verify">Verify holdings proof</Link>
          <Link href="/how-it-works" aria-current={current === 'how-it-works' ? 'page' : undefined}>
            How it works
          </Link>
          <Link href="/compare" aria-current={current === 'compare' ? 'page' : undefined}>
            Compare
          </Link>
          <Link href="/faq" aria-current={current === 'faq' ? 'page' : undefined}>
            FAQ
          </Link>
        </div>

        <div className="footer-links-group">
          <h4>Developers</h4>
          <Link href="/developers" aria-current={current === 'developers' ? 'page' : undefined}>
            Start building (SDKs)
          </Link>
          <Link href="/gateways" aria-current={current === 'gateways' ? 'page' : undefined}>
            Operate a Gateway
          </Link>
          <Link href="/architecture" aria-current={current === 'architecture' ? 'page' : undefined}>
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
          <h4>On-Chain Accounts</h4>
          <a href={explorerAddress(AUDREN.programId, 'verified-build')} target="_blank" rel="noreferrer">
            Verified Program ({AUDREN.deployedReleaseTag}) <ArrowUpRight size={12} />
          </a>
          <a href={`https://www.npmjs.com/package/@audren-xyz/sdk/v/${AUDREN.publishedSdkVersion}`} target="_blank" rel="noreferrer">
            TypeScript SDK (v{AUDREN.publishedSdkVersion}) <ArrowUpRight size={12} />
          </a>
          <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer">
            Program IDL <ArrowUpRight size={12} />
          </a>
          <a href={explorerAddress(AUDREN.programId, 'security')} target="_blank" rel="noreferrer">
            Security metadata <ArrowUpRight size={12} />
          </a>
          <a href={solscanAddress(AUDREN.pool0Pda, 'mainnet')} target="_blank" rel="noreferrer">
            Mainnet Pool #0 <ArrowUpRight size={12} />
          </a>
          <a href={solscanAddress(AUDREN.programId, 'devnet')} target="_blank" rel="noreferrer">
            Devnet Program <ArrowUpRight size={12} />
          </a>
        </div>

        <div className="footer-links-group">
          <h4>Trust &amp; Legal</h4>
          <Link href="/privacy" aria-current={current === 'privacy' ? 'page' : undefined}>
            Privacy
          </Link>
          <Link href="/terms" aria-current={current === 'terms' ? 'page' : undefined}>
            Terms &amp; register
          </Link>
          <a href={`${AUDREN.githubCore}/blob/main/SECURITY.md`} target="_blank" rel="noreferrer">
            Security policy <ArrowUpRight size={12} />
          </a>
          <Link href="/architecture#quantum-readiness">Quantum readiness</Link>
          <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer">
            Post-Quantum Guide <ArrowUpRight size={12} />
          </a>
          <a href={AUDREN.engineeringReviewUrl} target="_blank" rel="noreferrer">
            Engineering Review <ArrowUpRight size={12} />
          </a>
          <a href={`${AUDREN.githubCore}/blob/main/ceremony/transcript.json`} target="_blank" rel="noreferrer">
            Ceremony transcript <ArrowUpRight size={12} />
          </a>
          <a href="/.well-known/security.txt">security.txt</a>
        </div>
      </div>

      <div className="container footer-bottom">
        <span>Audren Protocol · Apache-2.0</span>
        <span>Pre-audit · Upgradeable deployment</span>
      </div>
    </footer>
  )
}
