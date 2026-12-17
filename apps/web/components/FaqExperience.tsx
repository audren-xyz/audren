"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ChevronDown } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { LivePricingBar } from "@/components/LivePricingBar";
import { formatUsdcFee, useLiveGatewayPricing } from "@/lib/live-pricing";
import s from "./SubpageShell.module.css";

interface FaqEntry {
  id: string;
  category: string;
  q: string;
  a: string;
}

function buildFaqs(liveQuotes: {
  cardPay: string;
  exit: string;
  repeatSend: string;
  firstContact: string;
  swap: string;
}): readonly FaqEntry[] {
  return [
    {
      id: "what-is-audren",
      category: "Basics",
      q: "What is Audren in plain English?",
      a: "Audren is an open-source privacy protocol on Solana built around three independent capabilities from one recovery seed: a Shielded Vault (control your money privately and access DeFi), Everyday Spending Cards (spend from a separate pocket balance in 1 Solana transaction), and Proof Permissions (control who can verify your holdings, for what purpose, how often, and for how long—without ever sharing your keys).",
    },
    {
      id: "permissions",
      category: "Permissions",
      q: "How do Proof Permissions control expiration, recurring checks, and revocation?",
      a: "Audren separates three decisions cleanly: snapshot time (live or authenticated historical Solana slot), proof expiration (e.g., valid for 5 minutes and single-use), and permission duration (one-time, scheduled, daily for 30 days, limited uses, or ongoing until revoked). Every check binds recipient, purpose, dates, and snapshot roots into a fresh SmallWood+GKR proof with zero Solana transactions. Any verifier can check timestamps, expiry, and current or historical roots directly against Solana’s on-chain PoolState and SysvarC1ock via RPC—with zero Gateway trust required—so an expired or altered envelope is rejected automatically. Revoking stops all future answers immediately, though a proof someone already saved remains mathematically verifiable against its original historical snapshot; that is why Audren never distributes a permanent viewing key for temporary checks.",
    },
    {
      id: "costs",
      category: "Costs",
      q: "How much does a payment actually cost?",
      a: `Costs depend on seven separate pieces: (1) Solana base + priority fees, (2) temporary refundable proof-buffer and ticket rent (returned on close/settle), (3) permanent ledger/KEM page or new recipient token-account rent, (4) optional Gateway service fee (or $0 when an operator sponsors gas), (5) optional DEX swap fees/slippage, (6) mint-configured Token-2022 transfer fees (withheld on-chain by Token-2022 mints on deposits, exits, and escrow payouts, including Direct Self-Pay), and (7) live SOL/token market prices. Direct self-pay transactions avoid Gateway service fees while still paying Solana network fees, rent, and any Token-2022 mint transfer fees. When relayed via the reference Mainnet Gateway (gateway.audren.xyz, cost-recovery), current live USDC quotes are: Spending Card tap ${liveQuotes.cardPay}, Vault full exit ${liveQuotes.exit}, repeat Vault transfer ${liveQuotes.repeatSend}, DeFi escrow swap ${liveQuotes.swap}, and first-contact Vault transfer ${liveQuotes.firstContact} (which pays one-time hybrid PQ channel setup so repeat payments to that contact drop to the lower repeat quote). Note: if you restore from seed alone without an encrypted backup, saved outgoing contact channels are lost and the next send to that contact re-establishes a channel.`,
    },
    {
      id: "recovery",
      category: "Recovery",
      q: "If I lose my phone or close my browser, can I recover my money?",
      a: "Yes—with a clear split between your recovery seed and an optional encrypted backup. With your 32-byte recovery seed alone, Audren deterministically re-derives your Vault keys, viewing key, and Spending Card sweep rights, reads compact 10 KB ledger pages directly from any Solana RPC (no indexer needed, zero transaction fee; bandwidth and scan time scale with ledger history), and restores spendable Vault balances and spent marks (executing 0x16 EmergencySweepCard to sweep an unused Card back into your Vault is a signed Solana transaction). An encrypted wallet backup is additionally needed to carry over saved outgoing contact channels (to avoid re-paying first-contact setup), payment receipts, labels, pending operation records, Proof Permissions, and local Card signing counters.",
    },
    {
      id: "quantum",
      category: "Post-Quantum",
      q: "Why does Audren avoid elliptic-curve spend proofs and trusted setup ceremonies?",
      a: "Classical elliptic-curve zero-knowledge systems rely on pairings threatened by future quantum computers (and potential classical cryptanalysis breakthroughs) and require multi-megabyte ceremony proving keys. Audren uses pure hash-based SmallWood+GKR proofs (SW128-DB, 20-bit PoW, 0 B setup download) for the Vault and RFC 8554 §5.1 LMS_SHA256_M32_H10 + LMOTS_SHA256_N32_W4 hash signatures for Spending Cards, paired with the IETF Internet-Draft X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-11: ML-KEM-768 + X25519) for first-contact memos. Solana’s outer transaction envelopes still use Ed25519 today; Audren introduces zero elliptic-curve spend-proof dependencies.",
    },
    {
      id: "defi",
      category: "DeFi",
      q: "How do private swaps and Kamino Lending work?",
      a: "Audren routes the tokens you want to trade through one of 16 shared escrow accounts into external Solana routers—Jupiter swap execution is verified end-to-end on Mainnet via 0x0A ExecViaEscrow, while DFlow, OKX, Titan, Bedrock, bloXroute, and Kamino are provided as SDK quote/integration templates for integrators to validate before production—checks your exact minimum output on-chain, and immediately shields the returned tokens into a fresh private note. The pool does not disclose which shielded note funded the trade or owns the output; however, the escrow shard, router, token pair, exact amounts, timing, and fee payer are public on Solana and can still correlate adjacent actions.",
    },
    {
      id: "gateways",
      category: "Gateways",
      q: "Do I have to trust a Gateway? Can a Gateway steal my funds?",
      a: "No. Gateways are optional, non-custodial, and completely replaceable—you can also self-pay directly with your own Solana wallet. Your spend proof binds every recipient, output amount, and fee inside ctx_hash; if a gateway modifies a single byte, Solana rejects the transaction. Privacy note: when you pay a Gateway relay fee in a token (such as USDC), the fee token mint, fee amount, and Gateway fee token account are public on Solana; Sponsored (0-fee) relays and Direct Self-Pay avoid that public token-fee leg. Anyone can run their own zero-database Gateway on Cloudflare Workers or Node 22+.",
    },
    {
      id: "pause",
      category: "Safety",
      q: "What happens if the pool enters an emergency pause?",
      a: "Audren has two distinct on-chain pause modes (the escalation-only PoolGuardian can escalate to PAUSE_SOFT or PAUSE_HARD_FREEZE; only the pool authority can lower pause or unpause). Under PAUSE_SOFT (1), new deposits, internal private transfers, escrow DeFi, and 0x15 CardSweepClose are blocked while whole-note 0x0B Exit (subject to each asset’s per-mint VaultGuard single-tx and fixed 150-slot window outflow caps—for example, Mainnet WSOL is configured at 100 SOL per transaction / 500 SOL per fixed 150-slot window, and USDC at 25,000 USDC / 100,000 USDC) and 0x16 EmergencySweepCard (which does not check VaultGuard) stay open. Because 0x0B Exit withdraws an entire note with zero private change, a single note exceeding its mint’s per-transaction VaultGuard cap cannot exit in full while soft pause is active until the authority lifts pause or raises the cap. Under PAUSE_HARD_FREEZE (2), Vault flows, exits, CardSweepClose, and EmergencySweepCard are halted until the pool authority unpauses (already-funded Everyday Spending Cards keep working via 0x13 CardPay and 0x14 CardSwap because those instructions do not check pool pause state). Note that Audren is pre-audit and currently retains upgrade authority during beta.",
    },
  ];
}

export function FaqExperience() {
  const [openId, setOpenId] = useState<string>("what-is-audren");
  const { pricing, rawPricing, loading, expired, unavailable, refresh } = useLiveGatewayPricing();
  const fallback = loading
    ? "(loading live quote…)"
    : expired
      ? "(quote expired — refresh)"
      : "(live quote unavailable)";
  const faqs = buildFaqs({
    cardPay: pricing?.cardPayUsdc ? formatUsdcFee(pricing.cardPayUsdc) : fallback,
    exit: pricing?.exitUsdc ? formatUsdcFee(pricing.exitUsdc) : fallback,
    repeatSend: pricing?.repeatSendUsdc ? formatUsdcFee(pricing.repeatSendUsdc) : fallback,
    firstContact: pricing?.firstContactSendUsdc ? formatUsdcFee(pricing.firstContactSendUsdc) : fallback,
    swap: pricing?.swapUsdc ? formatUsdcFee(pricing.swapUsdc) : fallback,
  });

  useEffect(() => {
    if (typeof window === "undefined") return;
    const validIds = new Set(faqs.map((f) => f.id));
    const syncHash = () => {
      const hash = window.location.hash.replace(/^#/, "");
      if (hash && validIds.has(hash)) {
        setOpenId(hash);
      }
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="faq" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Frequently asked questions.</h1>
              <p className={s.heroLead}>
                Plain-language answers on privacy boundaries, live costs, device recovery, post-quantum security,
                emergency pause limits, and running your own gateway.
              </p>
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

        <section className={s.section}>
          <div className="container">
            <div className={s.faqList}>
              {faqs.map((item) => {
                const isOpen = openId === item.id;
                return (
                  <article key={item.id} id={item.id} className={s.faqItem}>
                    <button
                      type="button"
                      className={s.faqQ}
                      aria-expanded={isOpen}
                      onClick={() => setOpenId(isOpen ? "" : item.id)}
                    >
                      <span>
                        <span className={s.faqCatTag}>{item.category}</span> {item.q}
                      </span>
                      <ChevronDown
                        size={18}
                        className={s.faqChevron}
                        style={{ transform: isOpen ? "rotate(180deg)" : "none" }}
                        aria-hidden="true"
                      />
                    </button>
                    {isOpen ? (
                      <div className={s.faqA}>
                        <p>{item.a}</p>
                      </div>
                    ) : null}
                  </article>
                );
              })}
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="faq" />
    </div>
  );
}
