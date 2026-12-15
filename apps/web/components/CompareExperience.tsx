"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import s from "./SubpageShell.module.css";

const ROWS = [
  {
    feature: "Hidden sender, recipient & amount",
    publicSol: { label: "Public", tone: "public" as const, note: "Visible to everyone forever" },
    cex: { label: "Custodian sees all", tone: "partial" as const, note: "Exchange tracks full graph" },
    curvePool: { label: "Hidden", tone: "hidden" as const, note: "Relies on classical curves" },
    starkOnly: { label: "Hidden", tone: "hidden" as const, note: "Heavy per-payment cost" },
    audren: { label: "Hidden", tone: "hidden" as const, note: "Vault hides all; Card unlinks vault" },
  },
  {
    feature: "$5 coffee / everyday micropayment",
    publicSol: { label: "~$0.001 (1 TX)", tone: "hidden" as const, note: "Exposes whole wallet" },
    cex: { label: "Slow / custodial", tone: "partial" as const, note: "Withdrawal fees & delays" },
    curvePool: { label: "Costly / rent", tone: "partial" as const, note: "Per-spend accounts grow" },
    starkOnly: { label: "15–30 TXs", tone: "public" as const, note: "Impractical at checkout" },
    audren: { label: "~$0.001 (1 TX)", tone: "hidden" as const, note: "Hash-locked Spending Card" },
  },
  {
    feature: "Zero elliptic-curve spend proofs",
    publicSol: { label: "No (Ed25519)", tone: "public" as const, note: "Elliptic curve" },
    cex: { label: "Database", tone: "partial" as const, note: "Custodial IOU" },
    curvePool: { label: "No (BN254/BLS)", tone: "public" as const, note: "Vulnerable to Shor / ECC breaks" },
    starkOnly: { label: "Yes (hash-based)", tone: "hidden" as const, note: "Post-quantum sound" },
    audren: { label: "Yes (hash-based)", tone: "hidden" as const, note: "SmallWood+GKR + LMS_H10" },
  },
  {
    feature: "Zero trusted setup ceremony",
    publicSol: { label: "N/A", tone: "hidden" as const, note: "No ZK circuit" },
    cex: { label: "N/A", tone: "partial" as const, note: "Trust exchange operator" },
    curvePool: { label: "No (8–16 MB key)", tone: "public" as const, note: "Requires ceremony & big key download" },
    starkOnly: { label: "Yes (0 B key)", tone: "hidden" as const, note: "Transparent setup" },
    audren: { label: "Yes (0 B key)", tone: "hidden" as const, note: "Instant ~421 KB WASM load" },
  },
  {
    feature: "Atomic Solana DeFi swaps & lending",
    publicSol: { label: "Yes (public)", tone: "partial" as const, note: "Links main wallet" },
    cex: { label: "No on-chain DeFi", tone: "public" as const, note: "Closed orderbook" },
    curvePool: { label: "Varies", tone: "partial" as const, note: "Often lacks escrow isolation" },
    starkOnly: { label: "Tight CU budget", tone: "public" as const, note: "Verifier eats >1.1M CU" },
    audren: { label: "Yes (16 escrows)", tone: "hidden" as const, note: "~80–93% CU free for Jupiter/Kamino" },
  },
  {
    feature: "Independent phone recovery (no indexer)",
    publicSol: { label: "Yes", tone: "hidden" as const, note: "Standard RPC" },
    cex: { label: "Account login", tone: "public" as const, note: "Custodial risk" },
    curvePool: { label: "Often needs indexer", tone: "partial" as const, note: "Slow or centralized sync" },
    starkOnly: { label: "Often needs indexer", tone: "partial" as const, note: "Large state scans" },
    audren: { label: "Yes (direct RPC)", tone: "hidden" as const, note: "Compact pages + 24-bit view tags" },
  },
  {
    feature: "Proof permissions & holdings (offline)",
    publicSol: { label: "Reveals full wallet", tone: "public" as const, note: "Zero privacy" },
    cex: { label: "PDF / statement", tone: "public" as const, note: "Not cryptographic" },
    curvePool: { label: "Rare", tone: "partial" as const, note: "Usually classical SNARK" },
    starkOnly: { label: "Rare", tone: "partial" as const, note: "Large proofs" },
    audren: { label: "First-class (10 modes)", tone: "hidden" as const, note: "Scoped, expiring, revocable · 0 tx" },
  },
] as const;

function pillClass(tone: "hidden" | "partial" | "public") {
  if (tone === "hidden") return s.visHidden;
  if (tone === "partial") return s.visPartial;
  return s.visPublic;
}

export function CompareExperience() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="compare" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>How Audren compares to other ways of paying on Solana.</h1>
              <p className={s.heroLead}>
                Every privacy approach makes trade-offs across cost, everyday usability, DeFi composability, and
                post-quantum resilience. Here is an honest side-by-side comparison.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.tableWrap}>
              <table className={s.table}>
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Public Solana</th>
                    <th>Centralized Exchange</th>
                    <th>Classical Curve Pool</th>
                    <th>Multi-TX STARK Only</th>
                    <th>Audren (Vault + Card)</th>
                  </tr>
                </thead>
                <tbody>
                  {ROWS.map((row) => (
                    <tr key={row.feature}>
                      <td className={s.tableLead}>{row.feature}</td>
                      {[row.publicSol, row.cex, row.curvePool, row.starkOnly, row.audren].map((cell, i) => (
                        <td key={i}>
                          <span className={pillClass(cell.tone)}>{cell.label}</span>
                          <div style={{ fontSize: 13, color: "var(--ink-subtle)", marginTop: 4 }}>{cell.note}</div>
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className={s.editorialNote}>
              <span className={s.noteLead}>Honest note on Solana’s base layer:</span>{" "}
              Today, Solana validators still authenticate outer transactions with Ed25519 signatures. Audren removes
              all elliptic curves from shielded spend proofs, Everyday Spending Cards, and repeat contact channels—so
              the protocol itself requires no curve migration when Solana activates native post-quantum signers.
            </p>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>When to use the Vault vs. a Spending Card.</h2>
              <p>Both live under the exact same recovery seed—pick the lane that fits the moment.</p>
            </div>
            <div className={s.ledger3}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>Use the Shielded Vault</span>
                <h3>Savings, payroll, private transfers &amp; DeFi</h3>
                <p className={s.cellLead}>
                  Whenever you want the recipient, token, and amount hidden on Solana—or want to swap into JitoSOL or
                  supply Kamino Lending without exposing your primary wallet.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use a Spending Card</span>
                <h3>$5 coffee, retail checkout &amp; high-frequency taps</h3>
                <p className={s.cellLead}>
                  Load a capped allowance once from your Vault, then settle checkout payments in 1 transaction for
                  ~$0.001 with instant confirmation and zero Vault linkage.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use Proof Permissions</span>
                <h3>OTC desks, gated venues &amp; scoped compliance</h3>
                <p className={s.cellLead}>
                  Control who can verify your balance, how often (once, daily, scheduled, or until revoked), and how
                  long each proof stays valid—without ever sharing a permanent viewing key.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>See the speed and ergonomics firsthand.</h2>
              <p>Test the live 0 B-setup browser prover and Spending Card signer in seconds.</p>
            </div>
            <div className={s.closingActions}>
              <Link href="/demo/" className="btn-paper">
                Open App <ArrowRight size={15} />
              </Link>
              <Link href="/developers/" className={s.closingLink}>
                SDKs &amp; Raw Protocol <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="compare" />
    </div>
  );
}
