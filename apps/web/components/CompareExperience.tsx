"use client";

import Link from "next/link";
import { useEffect, useRef } from "react";
import { ArrowLeft, ArrowRight, ChevronDown } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { chooseExample, useExampleSearch } from "./useExampleSearch";
import { keepVisibleOnRotation } from "./keepVisibleOnRotation";
import { BASE_FEE_SOL, GATEWAY_EXAMPLE, sampleHref } from "@/lib/payment-example";
import s from "./SubpageShell.module.css";

const OPTIONS = [
  { id: "audren", label: "Audren" },
  { id: "publicSol", label: "Public Solana" },
  { id: "cex", label: "Centralized exchange" },
  { id: "curvePool", label: "Classical curve pool" },
  { id: "starkOnly", label: "Multi-tx STARK pool" },
] as const;

const ALTERNATIVES = OPTIONS.slice(1);

const COMPARE_ROWS = [
  {
    feature: "Payment privacy",
    publicSol: { label: "Public", tone: "public" as const, note: "Visible to everyone forever" },
    cex: { label: "Custodian sees all", tone: "partial" as const, note: "Exchange tracks full history" },
    curvePool: { label: "Hidden", tone: "hidden" as const, note: "Classical elliptic-curve proofs" },
    starkOnly: { label: "Hidden", tone: "hidden" as const, note: "Heavy per-payment upload overhead" },
    audren: {
      label: "Private Vault sends",
      tone: "hidden" as const,
      note: "The initial deposit is public. A vault payment hides the recipient and amount. Solana shows the fee payer and any token fee. Card purchases are public.",
    },
  },
  {
    feature: "Fee to send 30 USDC",
    audren: {
      label: "Gateway example",
      tone: "partial" as const,
      note: (
        <>
          About {GATEWAY_EXAMPLE.firstFee} USDC to pay Bob the first time or {GATEWAY_EXAMPLE.repeatFee} USDC to pay him again, quoted {GATEWAY_EXAMPLE.date}. Fees vary. You can also pay directly in SOL.
          <br />
          <Link href={sampleHref()} prefetch={false} className={s.textLink}>Try a sample payment <ArrowRight size={14} aria-hidden="true" /></Link>
        </>
      ),
    },
    publicSol: {
      label: "Network fees",
      tone: "partial" as const,
      note: `${BASE_FEE_SOL} SOL per signature plus any priority fee. Creating a token account can also require rent.`,
    },
    cex: { label: "Exchange quote", tone: "partial" as const, note: "Check the withdrawal fee for USDC on Solana. An internal transfer can have a different price." },
    curvePool: { label: "Pool quote", tone: "partial" as const, note: "Check the pool’s network costs, any relayer fee and account rent." },
    starkOnly: { label: "Several transactions", tone: "partial" as const, note: "Include each proof upload and the final settlement when comparing network fees." },
  },
  {
    feature: "$5 coffee / everyday checkout",
    publicSol: {
      label: "Network fee",
      tone: "hidden" as const,
      note: "One transaction with a network fee. Your wallet and the amount are public.",
    },
    cex: { label: "Slow / custodial", tone: "partial" as const, note: "Custodial withdrawal fees & delays" },
    curvePool: { label: "Varies / rent", tone: "partial" as const, note: "Permanent per-spend nullifier rent grows over time" },
    starkOnly: {
      label: "Multi-transaction",
      tone: "public" as const,
      note: "Large hash-based proofs typically require chunked proof uploads across many transactions on 4 kB Solana",
    },
    audren: {
      label: "Single transaction",
      tone: "hidden" as const,
      note: "A prepaid Spending Card settles in one transaction. The checkout amount is public. A sponsor can cover the network fee.",
    },
  },
  {
    feature: "If you lose your device",
    publicSol: { label: "Wallet backup", tone: "hidden" as const, note: "Restore access with your wallet’s recovery method." },
    cex: { label: "Account recovery", tone: "partial" as const, note: "Sign in on a new device. If you lost your second factor, follow the exchange’s recovery process." },
    curvePool: { label: "Often uses indexer", tone: "partial" as const, note: "Large history scans without compact pages" },
    starkOnly: { label: "Often uses indexer", tone: "partial" as const, note: "Large proof and state scans" },
    audren: {
      label: "Recovery seed",
      tone: "hidden" as const,
      note: "Your recovery seed restores vault balances from Solana. An encrypted backup also saves outgoing contact channels and card counters.",
    },
  },
  {
    feature: "Shareable Claim Links (no recipient setup)",
    publicSol: { label: "Separate escrow app", tone: "partial" as const, note: "Publicly links funder & claimer" },
    cex: { label: "Platform account only", tone: "public" as const, note: "Requires exchange login" },
    curvePool: { label: "Rare", tone: "partial" as const, note: "Usually requires recipient keys upfront" },
    starkOnly: { label: "Rare", tone: "partial" as const, note: "Usually requires recipient keys upfront" },
    audren: {
      label: "Built-in (audb1…)",
      tone: "hidden" as const,
      note: "Ask Bob for his Audren address. If he doesn’t have one, send him a Claim Link privately. Anyone with the link can redeem it.",
    },
  },
  {
    feature: "Scoped balance proofs (offline)",
    publicSol: { label: "Reveals full wallet", tone: "public" as const, note: "Zero privacy" },
    cex: { label: "PDF / statement", tone: "public" as const, note: "Not cryptographic" },
    curvePool: { label: "Rare", tone: "partial" as const, note: "Usually classical SNARK" },
    starkOnly: { label: "Rare", tone: "partial" as const, note: "Large proofs" },
    audren: {
      label: "Built-in",
      tone: "hidden" as const,
      note: "Recipient-bound, expiring, revocable threshold proofs verified directly against Solana with zero on-chain transactions",
    },
  },
  {
    feature: "Two-way Solana DeFi & program CPI",
    publicSol: { label: "Yes (public)", tone: "partial" as const, note: "Links main wallet directly" },
    cex: { label: "No on-chain DeFi", tone: "public" as const, note: "Closed orderbook" },
    curvePool: { label: "Varies", tone: "partial" as const, note: "Depends on escrow isolation & compute margin" },
    starkOnly: {
      label: "Tight compute budget",
      tone: "public" as const,
      note: "On-chain STARK verification leaves limited room for multi-hop routers inside one transaction",
    },
    audren: {
      label: "Outbound + Inbound CPI",
      tone: "hidden" as const,
      note: "Spend privately into any compatible Solana program via isolated escrow (leaving ~93% of Solana's per-tx compute budget free on 2-step swaps, plus direct Card swaps), or deposit directly from another Solana program; trade pairs & amounts remain public",
    },
  },
  {
    feature: "Elliptic-curve-free spend proofs",
    publicSol: { label: "No (Ed25519)", tone: "public" as const, note: "Elliptic-curve account signatures" },
    cex: { label: "Database", tone: "partial" as const, note: "Custodial ledger entry" },
    curvePool: { label: "No (pairing curves)", tone: "public" as const, note: "Classical pairing-curve spend proofs" },
    starkOnly: { label: "Yes (hash-based)", tone: "hidden" as const, note: "Post-quantum spend proofs; outer Solana tx still Ed25519 today" },
    audren: {
      label: "Yes (hash-based)",
      tone: "hidden" as const,
      note: "Vault proofs and Spending Cards use zero elliptic curves today; outer Solana envelopes still use Ed25519 pending base-layer PQ upgrades",
    },
  },
  {
    feature: "No trusted setup or setup file download",
    publicSol: { label: "N/A", tone: "hidden" as const, note: "No ZK circuit" },
    cex: { label: "N/A", tone: "partial" as const, note: "Trust exchange operator" },
    curvePool: {
      label: "Multi-MB proving key",
      tone: "public" as const,
      note: "Groth16 pools require a setup ceremony and multi-megabyte client proving keys",
    },
    starkOnly: { label: "Yes", tone: "hidden" as const, note: "Transparent hash-based setup" },
    audren: {
      label: "Yes",
      tone: "hidden" as const,
      note: "Integrity-checked 637 KiB browser prover with no proving-key download",
    },
  },
] as const;

function pillClass(tone: "hidden" | "partial" | "public") {
  if (tone === "hidden") return s.visHidden;
  if (tone === "partial") return s.visPartial;
  return s.visPublic;
}

export function CompareExperience() {
  const selected = new URLSearchParams(useExampleSearch()).get("with");
  const alternative = ALTERNATIVES.find(({ id }) => id === selected)?.id ?? "publicSol";
  const isOther = (id: string) => id !== "audren" && id !== alternative;
  const body = useRef<HTMLTableSectionElement>(null);

  useEffect(() => {
    // On phones the alternatives stack in portrait and sit side by side in
    // landscape. Remember the row under the reader before the table reflows.
    if (!body.current) return;
    let row: Element | null = null;
    function rememberRow() {
      const { innerWidth, innerHeight, scrollY } = window;
      row = scrollY > 0 && Math.min(innerWidth, innerHeight) <= 520
        ? document.elementFromPoint(innerWidth / 2, innerHeight / 2)?.closest("tr") ?? null
        : null;
    }
    const stop = keepVisibleOnRotation(Array.from(body.current.rows), () => row, "center");
    rememberRow();
    window.addEventListener("scroll", rememberRow, { passive: true });
    return () => {
      window.removeEventListener("scroll", rememberRow);
      stop();
    };
  }, []);

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="compare" />
      <main id="main" tabIndex={-1}>
        <section className={`${s.hero} ${s.compareIntro}`}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Compare payments on Solana.</h1>
              <p className={s.heroLead}>
                See what a 30 USDC payment reveals, what it costs and how to recover access.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <label className={s.comparePicker}>
              Compare Audren with
              <span>
                <select value={alternative} onChange={(event) => chooseExample("with", event.target.value)}>
                  {ALTERNATIVES.map(({ id, label }) => <option key={id} value={id}>{label}</option>)}
                </select>
                <ChevronDown size={16} aria-hidden="true" />
              </span>
            </label>
            <div className={s.tableWrap}>
              <table className={`${s.table} ${s.compareMatrixTable}`} aria-label="Payment options on Solana">
                <thead>
                  <tr>
                    <th scope="col">Capability</th>
                    {OPTIONS.map(({ id, label }) => (
                      <th key={id} scope="col" data-other={isOther(id)}>{label}</th>
                    ))}
                  </tr>
                </thead>
                <tbody ref={body}>
                  {COMPARE_ROWS.map((row) => (
                    <tr key={row.feature}>
                      <th scope="row" className={s.tableLead}>{row.feature}</th>
                      {OPTIONS.map(({ id, label }) => (
                        <td key={id} data-other={isOther(id)}>
                          <span className={s.compareName}>{label}</span>
                          <span className={pillClass(row[id].tone)}>{row[id].label}</span>
                          <div className={s.compareDetail}>{row[id].note}</div>
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className={s.editorialNote}>
              <Link href="/faq/#costs" className={s.textLink}>How the payment fees were calculated</Link>.{" "}
              The gateway example uses one private note with change and excludes rent for extra storage on Solana.{" "}
              Solana’s base fee is {BASE_FEE_SOL} SOL per signature plus optional priority fees (
              <a
                href="https://solana.com/developers/docs/core/fees"
                target="_blank"
                rel="noreferrer"
                className={s.textLink}
              >
                Solana Fees docs
              </a>
              ). Today, Solana validators still authenticate outer transactions with Ed25519; Audren removes elliptic
              curves from its own shielded spend proofs, Spending Cards, and repeat contact channels. For exact compute
              units, proof byte sizes, and measured test benchmarks, see the{" "}
              <Link href="/architecture/" className={s.textLink}>
                Protocol Architecture
              </Link>
              .
            </p>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>When to use the Vault vs. a Spending Card.</h2>
              <p>Your spending card and vault share one recovery seed. The amount visible at checkout depends on how you pay.</p>
            </div>
            <div className={s.ledger3}>
              <article className={`${s.ledgerCell} ${s.ledgerCellHighlight}`}>
                <span className={s.cellIndex}>Use the Shielded Vault</span>
                <h3>Savings, private sends, Claim Links &amp; DeFi</h3>
                <p className={s.cellLead}>
                  Whenever you want the recipient and transfer amount hidden on Solana (and the token hidden under
                  Direct Self-Pay or sponsored 0-fee relays), share Claim Links with recipients who do not have a wallet
                  yet, or interact with compatible Solana programs through a temporary one-time escrow.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use a Spending Card</span>
                <h3>$5 coffee, retail checkout &amp; high-frequency taps</h3>
                <p className={s.cellLead}>
                  Load a capped allowance once from your Vault, then settle public checkout payments in a single Solana
                  transaction for fractions of a cent without exposing your main Vault balance on-chain.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Use Proof Permissions</span>
                <h3>OTC desks, gated venues &amp; scoped compliance</h3>
                <p className={s.cellLead}>
                  Control who can verify your balance, how often (once, daily, scheduled, or until revoked), and how
                  long each proof stays valid—checked directly against Solana with zero gateway and without sharing a
                  permanent viewing key.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>Try the 30 USDC payment.</h2>
              <p>See what Bob receives and what appears on Solana. The sample runs in your browser without a wallet or real funds.</p>
            </div>
            <div className={s.closingActions}>
              <Link href={sampleHref()} prefetch={false} className="btn-paper">
                Try a payment <ArrowRight size={15} aria-hidden="true" />
              </Link>
              <Link href="/demo/" className={s.closingLink}>
                Open App <ArrowRight size={15} aria-hidden="true" />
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
