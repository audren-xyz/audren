"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { LivePricingBar } from "@/components/LivePricingBar";
import { StealthDemo } from "@/components/motion/StealthDemo";
import { ViewTagScanner } from "@/components/motion/ViewTagScanner";
import { AttackSimulator } from "@/components/motion/AttackSimulator";
import { EscrowRail } from "@/components/motion/EscrowRail";
import { DataBoundaryMap } from "@/components/motion/DataBoundaryMap";
import { formatUsdcFee, useLiveGatewayPricing } from "@/lib/live-pricing";
import s from "./SubpageShell.module.css";

export function HowItWorksExperience() {
  const { pricing, rawPricing, loading, expired, unavailable, refresh } = useLiveGatewayPricing();
  const cardQuote = pricing?.cardPayUsdc ? formatUsdcFee(pricing.cardPayUsdc) : null;
  const repeatQuote = pricing?.repeatSendUsdc ? formatUsdcFee(pricing.repeatSendUsdc) : null;
  const firstQuote = pricing?.firstContactSendUsdc ? formatUsdcFee(pricing.firstContactSendUsdc) : null;

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="how-it-works" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>How Audren keeps payments private—and fast enough for coffee.</h1>
              <p className={s.heroLead}>
                Audren combines a shielded Savings Vault with an optional Everyday Spending Card, both derived from one
                recovery seed. Watch each step below to see what stays on your device, what travels across the network,
                and what lands on Solana.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>Everyday tap (Card)</span>
                <span>
                  1 TX ·{" "}
                  {cardQuote
                    ? `${cardQuote} (live Gateway quote)`
                    : loading
                      ? "Loading live quote…"
                      : expired
                        ? "Quote expired — refresh"
                        : "Solana base fee or live quote"}
                </span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Vault repeat payment</span>
                <span>
                  {repeatQuote
                    ? `${repeatQuote} · 44 B encrypted memo`
                    : loading
                      ? "Loading live quote… · 44 B memo"
                      : expired
                        ? "Quote expired · 44 B memo"
                        : "44 B encrypted memo · live quote"}
                </span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Browser proving</span>
                <span>~0.3–1 s desktop · slower on mobile · 0 B setup</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Device recovery</span>
                <span>Seed restores balances · backup saves contacts</span>
              </div>
            </div>
            <div style={{ marginTop: 14 }}>
              <LivePricingBar
                pricing={pricing}
                rawPricing={rawPricing}
                loading={loading}
                expired={expired}
                unavailable={unavailable}
                onRefresh={refresh}
                compact
              />
            </div>
          </div>
        </section>

        {/* SAVINGS VAULT + EVERYDAY CARD */}
        <section className={s.section}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Savings Vault + Everyday Card, one seed.</h2>
              <p>
                Different payments need different economics. Audren separates long-term private balances from quick
                everyday purchases while keeping one backup phrase.
              </p>
            </div>
            <div className={s.ledger2}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>01 · Shielded Vault</span>
                <h3>Private payments, DeFi swaps &amp; savings</h3>
                <p className={s.cellLead}>
                  Hold SOL, USDC, SPL, and Token-2022 assets inside a shared pool. During Sponsored (0-fee) relays and
                  Direct Self-Pay transfers, sender, recipient, token, and amount inside the pool stay hidden; when
                  paying a Gateway relay fee in a token on-chain, the fee token mint, fee amount, and Gateway fee
                  account are public while recipient and transfer amount stay hidden.
                </p>
                <ul className={s.dashList}>
                  <li>Post-quantum hash-based proofs with zero trusted setup and zero elliptic curves.</li>
                  <li>
                    First payment to a new contact attaches a one-time hybrid PQ setup ({firstQuote ? `${firstQuote} live quote` : "higher one-time rent"}); repeat payments reuse the channel ({repeatQuote ? `${repeatQuote} live quote` : "lower repeat fee"}). Restoring from seed alone without an encrypted backup loses saved outgoing channels, so the next send re-establishes one.
                  </li>
                  <li>Supports zero-dust DeFi swaps through one-time per-nullifier escrows (~1.33M CU free) and offline minimum-balance proofs.</li>
                </ul>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>02 · Everyday Spending Card</span>
                <h3>1-TX coffee &amp; micropayments</h3>
                <p className={s.cellLead}>
                  Top up a Spending Card from your private Vault whenever you want pocket money. Checkout taps are
                  public on Solana (amount, token, Card address, merchant), while your main Vault balance stays
                  unlinked.
                </p>
                <ul className={s.dashList}>
                  <li>
                    Settles in 1 Solana transaction using tweaked-SHA-256 WOTS+ hash signatures (1,024 taps per card, SPL &amp; Token-2022) for
                    the Solana base fee (self-paid) or {cardQuote ? `${cardQuote} (live Gateway quote)` : "a live Gateway quote"}.
                  </li>
                  <li>Zero pool ledger growth per tap and ~96% compute budget free (~1.34M CU) for 1-TX swaps.</li>
                  <li>Lost-phone safe: your backup seed sweeps unused card funds straight back into your Vault.</li>
                </ul>
              </article>
            </div>
          </div>
        </section>

        {/* ONE ADDRESS, UNIQUE STEALTH NOTES */}
        <section className={s.sectionAlt} id="addresses">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Share one address. Receive unlinkable payments.</h2>
              <p>
                Posting a public Solana wallet exposes every payment you ever receive. With Audren, one reusable
                address derives fresh one-time commitments on every payment—and automatically switches repeat senders
                into ultra-compact contact channels.
              </p>
            </div>
            <StealthDemo />
          </div>
        </section>

        {/* 24-BIT VIEW-TAG SCANNER */}
        <section className={s.section} id="recovery">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Restore balances on a new phone from one seed.</h2>
              <p>
                With your recovery seed alone, your wallet reads compact 10 KB pages directly from any Solana RPC (no
                indexer required; zero transaction fee, with download and scan time scaling with ledger history) to
                restore spendable Vault balances, incoming notes, spent marks, and Spending Card sweep rights. A 24-bit
                (3-byte) view tag skips ~99.999994% of strangers’ memos before local decryption. Save an encrypted wallet
                backup if you also want to carry over outgoing contact channels, receipts, labels, pending operation records,
                proof permissions, and local Card signing counters.
              </p>
            </div>
            <ViewTagScanner />
          </div>
        </section>

        {/* ON-CHAIN ATTACK SIMULATOR */}
        <section className={s.sectionAlt} id="safety">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Watch how Solana stops invalid spends.</h2>
              <p>
                The deployed program binds recipients, amounts, fees, and DeFi expectations inside the proof’s{" "}
                <code>ctx_hash</code>—verified on-chain in LiteSVM negative tests so a Gateway or router cannot alter a
                signed spend without rejection. Threat-model note: Audren is pre-audit with upgrade authority currently
                retained during beta, and on-chain checks do not eliminate network-level IP metadata, exact-amount or
                timing correlation, or public token-fee visibility when paying a Gateway in a token. The interactive
                selector below illustrates each on-chain check.
              </p>
            </div>
            <AttackSimulator />
          </div>
        </section>

        {/* DEFI ESCROW RAIL */}
        <section className={s.section} id="defi">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Use Solana DeFi without exposing your main wallet.</h2>
              <p>
                Audren routes trades through one-time per-nullifier escrows into external Solana routers (Jupiter verified end-to-end;
                DFlow, OKX, Titan, bloXroute, and Kamino provided as SDK integration templates), enforcing
                your minimum output atomically before re-shielding proceeds and any partial fill back into an unlinkable note. The pool does not
                disclose which shielded note funded a trade or owns the output; however, exact amounts, token pairs,
                adjacent timing, and fee payers can still create side-channel correlation.
              </p>
            </div>
            <EscrowRail />
          </div>
        </section>

        {/* DATA BOUNDARIES */}
        <section className={s.sectionAlt} id="boundaries">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Clear boundaries: what stays local vs. what is public.</h2>
              <p>
                Good privacy starts with honest boundaries. Trace what stays pinned to your device, what a gateway can
                see, and what lands on Solana—including the public fee mint, fee amount, and Gateway fee account when a
                relay fee is paid in a token rather than sponsored or self-paid.
              </p>
            </div>
            <DataBoundaryMap />
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>Run a real proof and test a Spending Card live.</h2>
              <p>Everything runs locally in WebAssembly—zero setup download, zero wallet connection required.</p>
            </div>
            <div className={s.closingActions}>
              <Link href="/demo/" className="btn-paper">
                Open App <ArrowRight size={15} />
              </Link>
              <Link href="/architecture/" className={s.closingLink}>
                Read full protocol spec <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="how-it-works" />
    </div>
  );
}
