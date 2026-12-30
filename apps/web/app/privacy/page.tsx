import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { buildPageMetadata } from "@/lib/metadata";
import s from "@/components/SubpageShell.module.css";

export const metadata = buildPageMetadata({
  title: "Privacy & Network Metadata",
  description:
    "How audren.xyz handles local browser storage, WebAssembly proving, RPC and Gateway metadata across payment modes, and hosted edge analytics.",
  path: "/privacy/",
});

export default function PrivacyPage() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="privacy" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Privacy &amp; network metadata.</h1>
              <p className={s.heroLead}>
                Audren is non-custodial client-side software. Your spending keys and viewing keys stay on your device
                and proofs are generated locally—only the public zero-knowledge proof bytes, encrypted memos, and
                transaction instructions leave your device when you submit to a Gateway or Solana RPC.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.ledger2}>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>What stays on your device</span>
                <h3>Keys, notes &amp; browser storage</h3>
                <ul className={s.dashList}>
                  <li>When you open the Wallet or Permissions modes in the hosted web app, your 32-byte recovery seed, saved contacts, unclaimed bearer links, open DeFi ticket recovery metadata, and local Spending Card counters are kept on your device and never sent to any server. They are written to browser <code>localStorage</code> only in encrypted form, under blinded entry names. The encryption key is stored wrapped by a WebCrypto key that the browser holds in IndexedDB and does not hand to page scripts.</li>
                  <li>That keeps wallet secrets out of plain page storage and away from scripts or extensions that only read <code>localStorage</code>. It is not protection against someone who can read the browser profile on disk (the browser keeps that key there), nor against code running inside this site&apos;s origin. The optional passphrase under Seed &amp; backup narrows the first case: when it is set, the wallet data is sealed again under a new key, and a profile copied from then on does not open without the passphrase (PBKDF2-SHA-256, 600,000 iterations). Whoever holds such a copy can try passphrases without limit, so the protection is as strong as the passphrase. A profile copied before the passphrase was set still opens the data as it was then, including the same seed. Clearing site data erases the key, so keep your own backup. Where the browser offers no WebCrypto or IndexedDB, nothing is written and the seed lives in memory for that tab only. Sandbox mode stays strictly in memory with zero browser storage reads or writes and zero wallet-extension access.</li>
                  <li>All WebAssembly proof generation and 24-bit view-tag scanning execute locally on your device; generated proof bytes and encrypted memos are then submitted to your chosen Gateway (or directly to Solana RPC in Direct Self-Pay).</li>
                  <li>Exported encrypted backups let you move your recovery seed, saved contacts, and local Spending Card counters to another device; your recovery seed alone restores spendable Vault balances, spent marks, and Spending Card reclaim rights directly from Solana RPC.</li>
                  <li>
                    <strong>Hosted site telemetry disclosure:</strong> No advertising cookies, cross-site trackers, or
                    session-replay scripts are loaded. However, the hosted <code>audren.xyz</code> Cloudflare zone
                    currently injects Cloudflare’s cookie-free Web Analytics beacon (
                    <code>static.cloudflareinsights.com/beacon.min.js</code>) into HTML responses at the edge for basic
                    aggregate page-load metrics. Self-hosting <code>apps/web</code> or running the SDK omits that
                    beacon completely.
                  </li>
                </ul>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>What network peers can observe</span>
                <h3>RPC, Gateway &amp; Solana visibility</h3>
                <ul className={s.dashList}>
                  <li>
                    <strong>RPC &amp; Gateway metadata:</strong> The hosted <code>audren.xyz</code> web app routes
                    Solana RPC requests through its hosted <code>/api/rpc</code> proxy (with no custom RPC input inside
                    the hosted UI). At the protocol level, self-hosting <code>apps/web</code> or using any SDK / raw
                    client connects directly to your chosen Solana RPC. Any RPC node or Gateway you call can see your IP
                    address and request timing unless you use a VPN, Tor, or self-hosted endpoint. Paying an{" "}
                    <code>aud1…</code> or Solana address looks up its directory entry on the RPC, which shows the recipient to the RPC; a full{" "}
                    <code>audpq1…</code> address avoids the lookup. Opening the Card tab reads your Card’s own
                    address. While the wallet is open and visible, it reads the state of the pool about every 30
                    seconds, a request that is the same for every wallet. A refresh, which also runs by itself when
                    the pool has moved on, asks the RPC for the balances and the directory entry of the connected
                    Solana account. After a gateway has sent a Card payment, or a withdrawal or Card load that leaves
                    no change in your Vault, the wallet reads that transaction to confirm it, so the RPC can tell that
                    it is yours.
                  </li>
                  <li>
                    <strong>Published receiving address:</strong> Publishing an <code>aud1…</code> address is optional. The
                    entry is public and permanent: it names your Solana address and the receiving keys of your vault, signed
                    by your wallet. Anyone can see that this Solana address uses Audren, but not what the vault receives.
                    Revoking the entry stops payments to it and does not erase it. A full <code>audpq1…</code> address needs
                    no entry.
                  </li>
                  <li>
                    <strong>Direct Self-Pay Vault Transfer:</strong> In local-signer SDK flows, your signer is the
                    public Solana fee payer; in the hosted browser wallet (injected wallets like Phantom/Solflare), your
                    connected wallet signs one public funding transfer to a temporary local signer that submits and pays
                    the proof-upload and settlement fees (sweeping unused SOL back afterward). Sender note, recipient,
                    token, and transfer amount inside the pool stay hidden with zero token-fee leg. The browser wallet
                    keeps the keys of past temporary signers, so SOL that arrives late is not lost. On later refreshes it
                    asks the RPC about up to three of them, one request each. From your IP address and the timing, the
                    RPC can guess that these payments came from the same browser.
                  </li>
                  <li>
                    <strong>Token-Fee Gateway Vault Transfer:</strong> The Gateway is the SOL fee payer; sender,
                    recipient, and transfer amount stay hidden, while the <strong>fee token mint, fee amount, and
                    Gateway fee token account are public on Solana</strong>.
                  </li>
                  <li>
                    <strong>Sponsored Gateway Vault Transfer:</strong> The Gateway pays SOL fees with{" "}
                    <code>fee = 0</code>, avoiding any public token-fee transfer leg.
                  </li>
                  <li>
                    <strong>Spending Card, Deposits, Exits &amp; DeFi:</strong> Spending Card checkouts (amount, token,
                    Card PDA, merchant), Deposits, Full Exits, and DeFi escrow swaps (one-time escrow PDA, router, tokens,
                    amounts) are public on Solana. The Card account also stores its reclaim destination in plain form.
                    The wallet app sets it to your connected wallet (or that wallet’s token account), which links the
                    Card to that wallet. Even when cryptographic linkage is hidden, timing and exact-amount
                    patterns can still correlate adjacent actions.
                  </li>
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
