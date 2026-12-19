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
      a: "Audren separates three decisions cleanly: snapshot time (live or authenticated historical Solana slot), proof expiration (e.g., valid for 5 minutes and single-use), and permission duration (one-time, scheduled, daily for 30 days, limited uses, or ongoing until revoked). Every check binds recipient, purpose, dates, and snapshot roots into a fresh SmallWood+GKR proof with zero Solana transactions. Any verifier can check timestamps, expiry, and current or historical roots directly against Solana’s on-chain MaspPool, ImtShard, and SysvarC1ock via RPC—with zero Gateway trust required—so an expired or altered envelope is rejected automatically. Revoking stops all future answers immediately, though a proof someone already saved remains mathematically verifiable against its original historical snapshot; that is why Audren never distributes a permanent viewing key for temporary checks.",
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
      a: "Yes—with a clear split between your recovery seed and an optional encrypted backup. With your 32-byte recovery seed alone, Audren deterministically re-derives your Vault keys, viewing key, and stateless 576 B Spending Card reclaim proof, reads sequential LeafPage, NullifierPage, CompactMemoPage, and CiphertextPage accounts directly from any Solana RPC via getMultipleAccounts (zero indexer required), and restores spendable Vault balances, DeFi swap outputs, and spent nullifiers (closing an unused Card back to your wallet via 0x11 CardReclaim is a single 1-TX Solana transaction). An encrypted wallet backup additionally carries over saved outgoing contact channels (avoiding first-contact X-Wing setup), payment receipts, Proof Permissions, and local Card tap counters.",
    },
    {
      id: "quantum",
      category: "Post-Quantum",
      q: "Why does Audren avoid elliptic-curve spend proofs and trusted setup ceremonies?",
      a: "Classical elliptic-curve zero-knowledge systems rely on pairings threatened by future quantum computers and require multi-megabyte ceremony proving keys. Audren uses pure hash-based 100% Perfect-ZK SmallWood+GKR proofs over official Plonky3 Poseidon2-KoalaBear-t32 (0 B setup download; 15.0 KB zero-conjecture Union default and 11.4 KB Express reaching 1 TX at 12 kB) for the Vault and 1,024-tap tweaked-SHA-256 WOTS+ hash signatures (SLH-DSA / SPHINCS+ family) for Spending Cards, paired with the IETF Internet-Draft X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-11: ML-KEM-768 + X25519) for first-contact memos. Solana’s outer transaction envelopes transition from Ed25519 to ML-DSA-44 under SIMD-0759; Audren introduces zero elliptic-curve spend-proof dependencies today.",
    },
    {
      id: "defi",
      category: "DeFi",
      q: "How do private swaps and Kamino Lending work?",
      a: "Audren routes the tokens you want to trade through a one-time per-nullifier escrow PDA into external Solana routers via 0x05 ExecViaEscrowMasp (single-step) or 0x0D OpenDefiEscrow + 0x0E SettleDefiEscrow (2-TX Heavy-DeFi Ticket leaving ~1.33M CU free for complex 5-hop Jupiter/Kamino routes), enforces your signed minimum output on-chain, handles Token-2022 transfer fees without dust, and automatically re-shields both swap outputs and any partial-fill leftover tokens to unlinkable ephemeral keys recoverable from your seed. The pool does not disclose which shielded note funded the trade or owns the output; however, the escrow PDA, router, token pair, trade amounts, timing, and fee payer are public on Solana and can still correlate adjacent actions.",
    },
    {
      id: "gateways",
      category: "Gateways",
      q: "Do I have to trust a Gateway? Can a Gateway steal my funds?",
      a: "No. Gateways are optional, non-custodial, and completely replaceable—you can also self-pay directly with your own Solana wallet. Your spend proof binds every recipient, output amount, memo hash, and fee inside domain_ctx; if a gateway modifies a single byte, Solana rejects the transaction. Privacy note: when you pay a Gateway relay fee in a token, the fee token mint, fee amount, and Gateway fee destination are public on Solana; Sponsored (0-fee) relays and Direct Self-Pay avoid that public token-fee leg. Anyone can run their own zero-database, zero-buffer-lockup Gateway on Cloudflare Workers or Node 22+.",
    },
    {
      id: "pause",
      category: "Safety",
      q: "What happens if the pool enters an emergency pause?",
      a: "Audren has two distinct on-chain pause modes. The escalation-only PoolGuardian is strictly capped at PAUSE_SOFT (1) — it can NEVER hard-freeze exits. Under PAUSE_SOFT (1), new deposits, internal private transfers, and DeFi escrows are blocked while full public exits via 0x04 SpendMasp (zero private change, subject to each asset’s dual-cap VaultGuard net and gross outflow limits) stay open. Only the timelocked pool authority can enter PAUSE_HARD (2) or unpause, and already-funded Everyday Spending Cards continue operating independently via 0x0F CardPay, 0x11 CardReclaim, and 0x12 CardSwap.",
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
