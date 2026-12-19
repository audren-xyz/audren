"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { LivePricingBar } from "@/components/LivePricingBar";
import { formatUsdcFee, useLiveGatewayPricing, type LivePricingSnapshot } from "@/lib/live-pricing";
import s from "./SubpageShell.module.css";

function buildRows(pricing: LivePricingSnapshot | null) {
  const cardLive = pricing?.cardPayUsdc
    ? `${formatUsdcFee(pricing.cardPayUsdc)} (1 TX)`
    : "5,000 lamports base (1 TX)";
  const solBaseNote = pricing?.impliedSolUsd
    ? `5,000 lamports base ≈ $${((5_000 / 1e9) * pricing.impliedSolUsd).toFixed(5)} at ~$${pricing.impliedSolUsd.toFixed(0)}/SOL + priority; exposes wallet`
    : "5,000 lamports base + optional priority (solana.com/developers/docs/core/fees); exposes wallet";

  return [
    {
      feature: "Hidden sender, recipient & amount",
      publicSol: { label: "Public", tone: "public" as const, note: "Visible to everyone forever" },
      cex: { label: "Custodian sees all", tone: "partial" as const, note: "Exchange tracks full graph" },
      curvePool: { label: "Hidden", tone: "hidden" as const, note: "Classical ECC spend proofs (e.g. BN254/BLS12-381 Groth16)" },
      starkOnly: { label: "Hidden", tone: "hidden" as const, note: "Heavy per-payment upload overhead" },
      audren: {
        label: "Hidden (mode-dependent)",
        tone: "hidden" as const,
        note: "Vault hides sender/recipient/amount; token relay fee exposes fee mint/amount/ATA (0-fee sponsored & self-pay hide mint); Card taps are public",
      },
    },
    {
      feature: "$5 coffee / everyday micropayment",
      publicSol: { label: "5,000 lamports (1 TX)", tone: "hidden" as const, note: solBaseNote },
      cex: { label: "Slow / custodial", tone: "partial" as const, note: "Custodial withdrawal fees & delays" },
      curvePool: { label: "Varies / rent", tone: "partial" as const, note: "Nullifier PDA rent grows per spend in classic designs" },
      starkOnly: {
        label: "18–30 TXs (2026 builds)",
        tone: "public" as const,
        note: "e.g. Aspis ZK (55.8 KB / 18 TXs), Anza Ed25519-PoKoS (65.6 KB / ~28 TXs), Blueshift STARKraft (107–110 KB / ~30 TXs) as of Dec 2026",
      },
      audren: {
        label: cardLive,
        tone: "hidden" as const,
        note: "Hash-locked Spending Card (1 TX, 0 B pool page growth; public checkout; Gateway fee vs network base fee)",
      },
    },
    {
      feature: "Zero elliptic-curve spend proofs (vs. Solana L1 Ed25519)",
      publicSol: { label: "No (Ed25519)", tone: "public" as const, note: "Elliptic-curve account signatures" },
      cex: { label: "Database", tone: "partial" as const, note: "Custodial ledger entry" },
      curvePool: { label: "No (BN254 / BLS12-381)", tone: "public" as const, note: "Classical pairing curves (e.g. Helius Privacy Rings BN254 Groth16)" },
      starkOnly: { label: "Yes (hash-based)", tone: "hidden" as const, note: "Post-quantum spend proof; outer Solana tx still Ed25519 today" },
      audren: {
        label: "Yes (hash-based proofs)",
        tone: "hidden" as const,
        note: "SmallWood+GKR (Plonky3 Poseidon2-KB-t32) & WOTS+ Spending Cards use 0 curves; outer Solana tx envelope transitions to ML-DSA-44 under SIMD-0759",
      },
    },
    {
      feature: "Zero trusted setup ceremony & proving key",
      publicSol: { label: "N/A", tone: "hidden" as const, note: "No ZK circuit" },
      cex: { label: "N/A", tone: "partial" as const, note: "Trust exchange operator" },
      curvePool: {
        label: "No (multi-MB key)",
        tone: "public" as const,
        note: "Groth16 JoinSplit circuits typically require a multi-party ceremony and ~8–16 MB proving-key download",
      },
      starkOnly: { label: "Yes (0 B key)", tone: "hidden" as const, note: "Transparent hash-based setup" },
      audren: { label: "Yes (0 B key)", tone: "hidden" as const, note: "617 KiB integrity-checked WASM prover; 0 B proving key; 11.4–15.0 KB proofs" },
    },
    {
      feature: "Atomic Solana DeFi swaps & lending",
      publicSol: { label: "Yes (public)", tone: "partial" as const, note: "Links main wallet directly" },
      cex: { label: "No on-chain DeFi", tone: "public" as const, note: "Closed orderbook" },
      curvePool: { label: "Varies", tone: "partial" as const, note: "Depends on escrow isolation & CU margin" },
      starkOnly: {
        label: "Tight CU budget",
        tone: "public" as const,
        note: "e.g. Aspis devnet STARK verifier measured 1.15M CU / 1.4M cap on Dec 10, 2026",
      },
      audren: {
        label: "Yes (Zero-Dust Escrow · ~1.33M CU free)",
        tone: "hidden" as const,
        note: "0x05 ExecViaEscrowMasp & 2-TX Heavy-DeFi Ticket (0x0D/0x0E, ~1.33M CU free) + 0x12 CardSwap (~1.34M CU free); trade pair/amounts public, subject to timing side channels",
      },
    },
    {
      feature: "Independent wallet recovery (no mandatory indexer)",
      publicSol: { label: "Yes", tone: "hidden" as const, note: "Standard Solana RPC" },
      cex: { label: "Account login", tone: "public" as const, note: "Custodial risk" },
      curvePool: { label: "Often uses indexer", tone: "partial" as const, note: "Large history scans without compact pages" },
      starkOnly: { label: "Often uses indexer", tone: "partial" as const, note: "Large proof/state scans" },
      audren: {
        label: "Yes (100% pure gMA RPC)",
        tone: "hidden" as const,
        note: "Seed restores Forest + all 256 IMT shards via LeafPage, NullifierPage & 44 B memos (zero indexer); backup preserves outgoing contact channels & Card counters",
      },
    },
    {
      feature: "Proof permissions & holdings (offline)",
      publicSol: { label: "Reveals full wallet", tone: "public" as const, note: "Zero privacy" },
      cex: { label: "PDF / statement", tone: "public" as const, note: "Not cryptographic" },
      curvePool: { label: "Rare", tone: "partial" as const, note: "Usually classical SNARK" },
      starkOnly: { label: "Rare", tone: "partial" as const, note: "Large proofs" },
      audren: {
        label: "First-class (10 modes)",
        tone: "hidden" as const,
        note: "Scoped, expiring, revocable · verified directly against Solana MaspPool, ImtShard & SysvarClock (0 tx, 0 Gateway)",
      },
    },
  ] as const;
}

function pillClass(tone: "hidden" | "partial" | "public") {
  if (tone === "hidden") return s.visHidden;
  if (tone === "partial") return s.visPartial;
  return s.visPublic;
}

export function CompareExperience() {
  const { pricing, rawPricing, loading, expired, unavailable, refresh } = useLiveGatewayPricing(true);
  const rows = buildRows(pricing);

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
                post-quantum resilience. Representative public implementations, sources, and live Mainnet Gateway quotes
                are cited below.
              </p>
              <LivePricingBar
                pricing={pricing}
                rawPricing={rawPricing}
                loading={loading}
                expired={expired}
                unavailable={unavailable}
                onRefresh={refresh}
              />
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <p className={s.tableScrollCue} aria-hidden="true">
              Swipe or scroll horizontally to compare all columns →
            </p>
            <div
              className={s.tableWrap}
              tabIndex={0}
              role="region"
              aria-label="Comparison of Solana privacy and payment options (horizontally scrollable)"
            >
              <table className={`${s.table} ${s.compareMatrixTable}`}>
                <thead>
                  <tr>
                    <th scope="col">Capability</th>
                    <th scope="col">Public Solana</th>
                    <th scope="col">Centralized Exchange</th>
                    <th scope="col">Classical Curve Pool</th>
                    <th scope="col">Multi-TX STARK Only</th>
                    <th scope="col">Audren (Vault + Card)</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.feature}>
                      <th scope="row" className={s.tableLead}>{row.feature}</th>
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
              <span className={s.noteLead}>Methodology &amp; Solana base-layer note:</span>{" "}
              Solana’s base fee is 5,000 lamports per signature plus optional prioritization fees ({" "}
              <a
                href="https://solana.com/developers/docs/core/fees"
                target="_blank"
                rel="noreferrer"
                className={s.textLink}
              >
                Solana Fees docs
              </a>
              ). Multi-TX STARK comparisons cite public December 2026 Solana prototypes (Aspis ZK, Anza Ed25519-PoKoS,
              Blueshift STARKraft) whose statements differ from Audren’s JoinSplit circuit and are illustrative rather
              than lower bounds. Today, Solana validators still authenticate outer transactions with Ed25519; Audren
              removes elliptic curves from its own shielded spend proofs, Spending Cards, and repeat contact channels.
            </p>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>When to use the Vault vs. a Spending Card.</h2>
              <p>Both derive from the same recovery seed—pick the lane that fits the moment.</p>
            </div>
            <div className={s.ledger3}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>Use the Shielded Vault</span>
                <h3>Savings, payroll, private transfers &amp; DeFi</h3>
                <p className={s.cellLead}>
                  Whenever you want the recipient and transfer amount hidden on Solana (and the token mint hidden under
                  Direct Self-Pay or sponsored 0-fee relays), or want to swap via one-time per-nullifier escrows without signing from
                  your primary wallet.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use a Spending Card</span>
                <h3>$5 coffee, retail checkout &amp; high-frequency taps</h3>
                <p className={s.cellLead}>
                  Load a capped allowance once from your Vault, then settle public checkout payments in 1 transaction
                  ({pricing?.cardPayUsdc ? `live Gateway quote ${formatUsdcFee(pricing.cardPayUsdc)}` : "5,000 lamports base Solana fee + optional priority/operator fee"})
                  without exposing your main Vault balance on-chain.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use Proof Permissions</span>
                <h3>OTC desks, gated venues &amp; scoped compliance</h3>
                <p className={s.cellLead}>
                  Control who can verify your balance, how often (once, daily, scheduled, or until revoked), and how
                  long each proof stays valid—checked directly against Solana MaspPool, ImtShard, and SysvarClock with zero
                  Gateway and without sharing a permanent viewing key.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>See the ergonomics and proofs firsthand.</h2>
              <p>Test the local 0 B-setup browser prover and isolated Spending Card signer right in your browser.</p>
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

