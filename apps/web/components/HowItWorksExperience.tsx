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
                <span>Everyday tap</span>
                <span>1 TX · ~$0.001 (Spending Card)</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Vault repeat payment</span>
                <span>~$0.08 · 13 B encrypted memo</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Browser proving</span>
                <span>~0.3 s · 0 B setup download</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Device recovery</span>
                <span>One seed · reads Solana directly</span>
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
                Different payments need different economics. Audren separates long-term private balances from quick
                everyday purchases while keeping one backup phrase.
              </p>
            </div>
            <div className={s.ledger2}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>01 · Shielded Vault</span>
                <h3>Private payments, DeFi swaps &amp; savings</h3>
                <p className={s.cellLead}>
                  Hold SOL, USDC, SPL, and Token-2022 assets inside a shared pool. Sender, recipient, token, and amount
                  stay hidden during private transfers.
                </p>
                <ul className={s.dashList}>
                  <li>Post-quantum hash-based proofs with zero trusted setup and zero elliptic curves.</li>
                  <li>First payment to a new contact establishes a private hybrid PQ channel; every payment after drops to ~$0.08.</li>
                  <li>Supports atomic DeFi swaps through 16 shared escrows and offline minimum-balance proofs.</li>
                </ul>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>02 · Everyday Spending Card</span>
                <h3>$5 coffee &amp; micropayments for ~$0.001</h3>
                <p className={s.cellLead}>
                  Top up a Spending Card from your private Vault whenever you want pocket money. Your main Vault stays
                  completely unlinked from merchant checkouts.
                </p>
                <ul className={s.dashList}>
                  <li>Settles in 1 Solana transaction using post-quantum hash-based one-time signatures (1,024 spends per card).</li>
                  <li>Zero pool ledger growth per tap and ~93% compute budget free for 1-TX swaps.</li>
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
              <h2>Restore everything on a new phone from one seed.</h2>
              <p>
                Your wallet reads compact 10 KB pages directly from any Solana RPC—no centralized backend required. A
                24-bit view tag skips 99.999994% of strangers’ memos before decrypting yours locally.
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
                No gateway, relayer, or router can steal funds or alter your destination. Pick any attack below to see
                which on-chain check rejects it.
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
                Audren routes trades through 16 shared escrows into Jupiter, Kamino Lending, and yield vaults, enforcing
                your minimum output atomically before shielding proceeds back into a fresh note.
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
                see, and what lands permanently on Solana.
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
                Open Live Sandbox <ArrowRight size={15} />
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
