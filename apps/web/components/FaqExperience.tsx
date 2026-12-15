"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowLeft, ChevronDown } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import s from "./SubpageShell.module.css";

const FAQS = [
  {
    id: "what-is-audren",
    category: "Basics",
    q: "What is Audren in plain English?",
    a: "Audren is an open-source privacy protocol on Solana built around three independent capabilities from one recovery seed: a Shielded Vault (control your money privately and access DeFi), Everyday Spending Cards (spend $5 for coffee in 1 transaction for ~$0.001), and Proof Permissions (control who can verify your holdings, for what purpose, how often, and for how long—without ever sharing your keys).",
  },
  {
    id: "permissions",
    category: "Permissions",
    q: "How do Proof Permissions control expiration, recurring checks, and revocation?",
    a: "Audren separates three decisions cleanly: snapshot time (live or authenticated historical slot), proof expiration (e.g., valid for 5 minutes and single-use), and permission duration (one-time, scheduled, daily for 30 days, limited uses, or ongoing until revoked). Every check binds recipient, purpose, dates, and snapshot roots into a fresh SmallWood+GKR proof with zero Solana transactions. Expiration and single-use are enforced by cooperating verifiers, and revoking stops all future answers immediately—though a copied proof remains verifiable against its original historical snapshot, which is why Audren never distributes a permanent viewing key for temporary checks.",
  },
  {
    id: "costs",
    category: "Costs",
    q: "How much does a payment actually cost?",
    a: "An Everyday Spending Card tap settles in 1 Solana transaction for ~$0.001 with zero pool page growth. Inside the Shielded Vault, a deposit or full exit costs ~$0.03, and a repeat payment to an existing contact (or an atomic DeFi swap) costs ~$0.08. Paying a brand-new stranger for the very first time establishes a hybrid post-quantum contact channel (~$0.68 once), after which every subsequent payment drops to ~$0.08.",
  },
  {
    id: "recovery",
    category: "Recovery",
    q: "If I lose my phone or close my browser, can I recover my money?",
    a: "Yes—as long as you saved your 32-byte recovery seed. On any new phone or browser, Audren deterministically re-derives your Vault keys, viewing key, contact channels, and Spending Cards, reads compact 10 KB ledger pages directly from Solana RPC, and restores every unspent note automatically. Even an unused Everyday Spending Card can be swept straight back into your Vault using your backup seed.",
  },
  {
    id: "quantum",
    category: "Post-Quantum",
    q: "Why does Audren avoid elliptic-curve spend proofs and trusted setup ceremonies?",
    a: "Classical elliptic-curve zero-knowledge systems rely on pairings that quantum computers (and future classical cryptanalysis breakthroughs) threaten, and they require heavy ceremony proving keys. Audren uses pure hash-based SmallWood+GKR proofs (0 B setup download) for the Vault and RFC 8554 LMS_H10 hash signatures for Spending Cards, paired with IETF X-Wing hybrid encryption for first-contact memos. Solana’s outer transaction envelopes still use Ed25519 today, and Audren is ready for native post-quantum Solana signers with zero protocol redesign.",
  },
  {
    id: "defi",
    category: "DeFi",
    q: "How do private swaps and Kamino Lending work?",
    a: "Audren routes the tokens you want to trade through one of 16 shared escrow accounts into supported aggregators (Jupiter, DFlow, OKX, Titan, bloXroute) or Kamino Lending/Vaults, checks your exact minimum output on-chain, and immediately shields the returned tokens into a fresh private note. Observers see the public trade on Solana, but never which shielded note funded it or who owns the proceeds.",
  },
  {
    id: "gateways",
    category: "Gateways",
    q: "Do I have to trust a Gateway? Can a Gateway steal my funds?",
    a: "No. Gateways are optional, non-custodial, and completely replaceable. Your spend proof binds every recipient, output amount, and fee cryptographically—if a gateway modifies a single byte, Solana rejects the transaction. Anyone can run their own zero-database Gateway on Cloudflare Workers or Node 22+ in minutes.",
  },
  {
    id: "pause",
    category: "Safety",
    q: "What happens if the pool enters an emergency soft pause?",
    a: "A soft pause halts new deposits and internal transfers while keeping full exits open so users can withdraw their notes within each asset’s safety limits. Per-mint VaultGuards also cap single-transaction and rolling-window outflows.",
  },
] as const;

export function FaqExperience() {
  const [openId, setOpenId] = useState<string>(FAQS[0].id);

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
                Plain-language answers on privacy boundaries, everyday costs, device recovery, post-quantum security,
                and running your own gateway.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.faqList}>
              {FAQS.map((item) => {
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
