import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import s from "@/components/SubpageShell.module.css";

export const metadata = {
  title: "Privacy",
  description: "How audren.xyz handles network metadata, local proving, RPC requests, and browser storage.",
};

export default function PrivacyPage() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="privacy" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Privacy &amp; network metadata.</h1>
              <p className={s.heroLead}>
                Audren is non-custodial client-side software. Your spending keys, viewing keys, and private proofs are
                computed locally on your device—never transmitted to any central server.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.ledger2}>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>What stays on your device</span>
                <h3>Keys, notes &amp; proofs</h3>
                <ul className={s.dashList}>
                  <li>Your 32-byte recovery seed, spending key, viewing key, and Spending Card keys remain strictly inside local browser or app memory.</li>
                  <li>All WebAssembly proof generation (SmallWood+GKR) and 24-bit view-tag scanning execute locally.</li>
                  <li>No analytics trackers, advertising cookies, or third-party session replay scripts are loaded.</li>
                </ul>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>What network peers can observe</span>
                <h3>RPC, Gateway &amp; Solana</h3>
                <ul className={s.dashList}>
                  <li>Any Solana RPC node or Gateway you connect to can see your IP address and timing of requests unless you use a VPN, Tor, or self-hosted Gateway.</li>
                  <li>On-chain deposits, full withdrawals, DeFi swap amounts, and Spending Card checkouts are public on Solana.</li>
                  <li>Private Vault transfers hide sender, recipient, token, and amount; timing and spent marks remain public.</li>
                </ul>
              </article>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="privacy" />
    </div>
  );
}
