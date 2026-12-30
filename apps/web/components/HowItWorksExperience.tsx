"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { StealthDemo } from "@/components/motion/StealthDemo";
import { ViewTagScanner } from "@/components/motion/ViewTagScanner";
import { AttackSimulator } from "@/components/motion/AttackSimulator";
import { EscrowRail } from "@/components/motion/EscrowRail";
import { DataBoundaryMap } from "@/components/motion/DataBoundaryMap";
import s from "./SubpageShell.module.css";

export function HowItWorksExperience() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="how-it-works" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>What stays private when you pay?</h1>
              <p className={s.heroLead}>
                A private Vault payment hides the recipient’s address and the amount on Solana. A Spending Card
                purchase is public, including the merchant and the amount. The rest of your Vault balance stays private.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>Spending Card</span>
                <span>One public transaction per purchase</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Private Vault send</span>
                <span>Reuses saved connections on repeat sends</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Browser proving</span>
                <span>Proofs run locally with no proving key</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Device recovery</span>
                <span>Seed restores balances · backup saves contacts &amp; cards</span>
              </div>
            </div>
          </div>
        </section>

        {/* SAVINGS VAULT + EVERYDAY CARD */}
        <section className={s.section}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Savings Vault + Everyday Card, one seed.</h2>
              <p>
                Different payments need different trade-offs. Audren separates long-term private balances from quick
                everyday purchases while keeping one recovery seed or encrypted backup.
              </p>
            </div>
            <div className={s.ledger2}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>01 · Shielded Vault</span>
                <h3>Private payments, Claim Links, DeFi &amp; savings</h3>
                <p className={s.cellLead}>
                  Deposit SOL, SPL or compatible Token-2022 assets into a shared pool. The deposit amount and owner
                  key are public. When you send privately, Solana still shows the fee payer. Pay in SOL yourself and
                  your wallet appears. Use a gateway and its address appears instead. Paying the gateway in tokens
                  reveals the fee token and fee amount. Paying directly or using a sponsor keeps the payment token private.
                </p>
                <ul className={s.dashList}>
                  <li>Hash-based zero-knowledge proofs with no trusted setup ceremony and no proving-key download.</li>
                  <li>
                    The first payment to a new recipient sets up a private encrypted connection; repeat payments reuse
                    it at a fraction of the cost—or share a single Claim Link (<code>audb1…</code>) when the recipient
                    has no wallet ready yet.
                  </li>
                  <li>
                    Works with any compatible Solana program or DEX via isolated escrows, lets other Solana programs
                    deposit directly into the pool, and supports offline minimum-balance proofs.
                  </li>
                </ul>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>02 · Everyday Spending Card</span>
                <h3>Fast coffee &amp; everyday checkout</h3>
                <p className={s.cellLead}>
                  Top up a Spending Card from your private Vault whenever you want pocket money. Checkout taps are
                  public on Solana (amount, token, Card address, merchant), while your main Vault balance stays
                  separate. The Card account also stores its reclaim destination in plain form. The wallet app sets it to
                  your connected wallet (or that wallet’s token account), which links the Card to that wallet.
                </p>
                <ul className={s.dashList}>
                  <li>
                    Settles in a single Solana transaction (up to 1,024 taps per card across SOL, SPL, and compatible
                    Token-2022 assets) for Solana’s tiny base fee or a sponsored gateway tap.
                  </li>
                  <li>Zero pool ledger growth per tap and ~90–96% compute headroom left free for direct card swaps (plain public payout or atomic 1-TX MASP re-shield).</li>
                  <li>
                    Lost-phone safe: each active Card taps from one device at a time, and your recovery seed sweeps
                    unused funds back to your reclaim destination in one transaction (minus any Token-2022 transfer fee
                    and a tiny permanent closed-card marker; excess account deposit refunds to the fee payer) so you can
                    open a fresh Card immediately.
                  </li>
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
                into compact encrypted connections.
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
                With your recovery seed alone, your wallet reads compact 8–10 KB pages directly from Solana (no indexer
                required; zero transaction fee, with download and scan time growing with ledger history) to restore
                spendable Vault balances, incoming notes, spent marks, and Spending Card reclaim rights. Compact 24-bit
                view tags skip ~99.999994% of strangers’ memos before local decryption. Export an encrypted backup to
                also carry over saved contacts and local Card counters.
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
                The deployed program cryptographically locks recipients, amounts, fees, and DeFi expectations inside
                every spend proof—verified by automated security tests so a Gateway or router cannot alter a signed
                spend without rejection. Threat-model note: Audren is pre-audit with upgrade authority currently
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
              <h2>Use any compatible Solana program without exposing your main wallet.</h2>
              <p>
                Audren routes funds through temporary one-time escrows into any compatible Solana program—DEX
                aggregators, lending markets, yield vaults, or custom contracts—enforcing your minimum output before
                shielding proceeds and any partial fill back into a new private note. You can cancel a two-step swap at any
                time and get the input back into your vault. The app defaults to Auto routing
                across configured aggregators (using Jupiter out of the box when no extra provider keys are added,
                alongside selectable bloXroute public testing and plug-in keys for Titan, DFlow, or OKX), while the SDK
                ships executable multi-aggregator adapters (Jupiter, bloXroute, Titan, DFlow, OKX, Bedrock, or custom
                routers) plus Kamino and Jupiter Lend integration examples. The pool does not
                disclose which shielded note funded an action or owns the output; however, exact amounts, token pairs,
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
                see, and what lands on Solana—including the public fee token, fee amount, and gateway account when a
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
              <p>Everything runs locally in WebAssembly—no setup download, no wallet connection required.</p>
            </div>
            <div className={s.closingActions}>
              <Link href="/demo/?mode=sandbox" className="btn-paper">
                Try Browser Sandbox <ArrowRight size={15} />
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
