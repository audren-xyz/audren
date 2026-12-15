"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { AUDREN } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

type LangId = "typescript" | "rust" | "swift" | "kotlin" | "cpi";

const VALID_LANGS: readonly LangId[] = ["typescript", "rust", "swift", "kotlin", "cpi"];

const SNIPPETS: Record<LangId, { label: string; install: string; file: string; code: string }> = {
  typescript: {
    label: "TypeScript",
    install: "pnpm add @audren-xyz/sdk",
    file: "quickstart.ts",
    code: `import {
  AudrenWallet, CommitmentTree, SW_MODE, WSOL_MINT,
  decodeDepositMemo, deriveAssetIdKb, digestToBytes, encodeDepositMemo, randomDummyInput, zeroDigestAt,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

// 1. Deterministic wallet from one 32-byte seed (Vault + Spending Cards + X-Wing)
const seed32 = crypto.getRandomValues(new Uint8Array(32));
const alice = AudrenWallet.fromSeed(seed32);
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(2));
console.log("Shareable address:", alice.view.compactAddress);

// 2. Build a local Depth-31 commitment tree and prove in zero-setup WASM (0 B proving key)
const assetId = deriveAssetIdKb(WSOL_MINT);
const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array(8), alice.view.spendPk, assetId, 2_000_000_000n);
const dec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [assetId], true)!;
const tree = new CommitmentTree();
tree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));

const prover = await AudrenWasmProver.fromUrl(\`/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}\`);
const proof = prover.prove({
  mode: SW_MODE.SW128_DB,
  spendSk: alice.spendSk,
  txAssetId: assetId,
  cmRoot: tree.root(),
  inputs: [
    { eph: dec.eph, amount: dec.amount, blind4: dec.blind4, leafIdx: 0, merkleSiblings: tree.path(0), isDummy: false },
    randomDummyInput(),
  ],
  outputs: [
    { recipientPk: bob.view.spendPk, amount: 1_250_000_000n, blind: alice.view.spendPk },
    { recipientPk: alice.view.spendPk, amount: 750_000_000n, blind: bob.view.spendPk },
    { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
  ],
  pubOut: 0n,
  fee: 0n,
  ctxHash: new Uint8Array(32).fill(7),
});
console.log("Verified locally:", prover.verify(proof.proofBytes, proof.pubInputsBytes, SW_MODE.SW128_DB));`,
  },
  rust: {
    label: "Rust",
    install: 'audren-client = { git = "https://github.com/audren-xyz/audren.git" }',
    file: "main.rs",
    code: `use audren_client::AudrenWallet;
use audren_prover::lms::verify_lms_h10;

let alice = AudrenWallet::from_seed(master_seed);
println!("Compact address: {}", alice.view.compact_address());

// Derive Everyday Spending Card #0 (1,024 one-time RFC 8554 LMS_H10 spends + 2-step recovery)
let (card_kp, _rec_close, _rec_sweep, _rec_hash) = alice.derive_spending_card(0);
let sig = card_kp.sign(0, &card_pay_message, randomizer_c32).expect("q < 1024");
assert!(verify_lms_h10(&card_kp.root(), &card_kp.lms_i, 0, &card_pay_message, &sig));`,
  },
  swift: {
    label: "Swift (iOS / macOS)",
    install: '.package(url: "https://github.com/audren-xyz/audren.git", from: "1.0.0") // path: packages/swift',
    file: "Quickstart.swift",
    code: `import AudrenSDK

let wallet = try deriveWalletFromSeed(masterSeed: masterSeedData)
print("Compact address:", wallet.compactAddress)

// Sign an instant $5 coffee tap on Everyday Spending Card #0
let card = try deriveSpendingCardFfi(masterSeed: masterSeedData, cardNonce: 0)
let sig = try lmsCardSignPay(
    cardSeed: card.cardSeed,
    lmsI: card.lmsI,
    q: 0,
    cardPdaB58: cardPda,
    cardAtaB58: srcAta,
    dstAtaB58: merchantAta,
    amount: 5_000_000,
    nonceCOpt: nil
)`,
  },
  kotlin: {
    label: "Kotlin (Android / JVM)",
    install: '/* packages/kotlin — UniFFI native bridge over audren-ffi */',
    file: "Quickstart.kt",
    code: `import xyz.audren.sdk.*

val wallet = deriveWalletFromSeed(masterSeed)
println("Compact address: \${wallet.compactAddress}")

// Sign an instant $5 coffee tap on Everyday Spending Card #0
val card = deriveSpendingCardFfi(masterSeed, 0uL)
val sig = lmsCardSignPay(
    card.cardSeed, card.lmsI, 0u,
    cardPda, srcAta, merchantAta,
    5_000_000uL, null
)`,
  },
  cpi: {
    label: "Solana Program CPI",
    install: 'audren-cpi = { git = "https://github.com/audren-xyz/audren.git" } # #![no_std], zero-alloc Pinocchio',
    file: "lib.rs",
    code: `#![no_std]
use audren_cpi::{cpi_deposit_simple, encode_deposit_fixed};

// Deposit directly from your own Solana program into Audren with zero heap allocations
let ix_data = encode_deposit_fixed(
    flags,
    &stealth_pk_32,
    &blind4_16,
    amount,
    &compact_memo_21,
);
cpi_deposit_simple(
    audren_program_id,
    depositor,
    pool,
    src_ata,
    mint,
    vault_ata,
    token_program,
    ledger_cur,
    system_program,
    &ix_data,
    signer_seeds,
)?;`,
  },
};

export function DevelopersExperience() {
  const [lang, setLang] = useState<LangId>("typescript");
  const [copied, setCopied] = useState(false);
  const current = SNIPPETS[lang];

  useEffect(() => {
    const syncFromHash = () => {
      if (typeof window === "undefined") return;
      const hash = window.location.hash.replace(/^#/, "") as LangId;
      if ((VALID_LANGS as readonly string[]).includes(hash)) {
        setLang(hash);
      }
    };
    syncFromHash();
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  async function copyCode() {
    try {
      await navigator.clipboard.writeText(current.code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // clipboard unavailable
    }
  }

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="developers" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Build private payments &amp; DeFi in your language.</h1>
              <p className={s.heroLead}>
                Four Apache-2.0 SDKs (TypeScript, Rust, Swift, Kotlin) plus a zero-allocation <code>#![no_std]</code>{" "}
                Solana Program CPI crate—all verified byte-for-byte against one canonical test-vector suite.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>TypeScript / Web</span>
                <code>@audren-xyz/sdk</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>Rust &amp; CPI</span>
                <code>audren-client · audren-cpi</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>Mobile (UniFFI)</span>
                <code>AudrenSDK (Swift) · xyz.audren.sdk</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>Canonical Program ID</span>
                <code style={{ fontSize: 12, wordBreak: "break-all" }}>{AUDREN.programId}</code>
              </div>
            </div>
          </div>
        </section>

        <section className={s.section} id="sdks">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Quickstart across all five targets.</h2>
              <p>Pick your stack below. Every SDK shares identical Bech32m addresses, Poseidon2 hashes, X-Wing handshakes, and LMS Spending Card math.</p>
            </div>

            <div className={s.tabBar} role="tablist" aria-label="SDK languages">
              {VALID_LANGS.map((id) => (
                <button
                  key={id}
                  id={id}
                  type="button"
                  role="tab"
                  aria-selected={lang === id}
                  className={`${s.tabBtn} ${lang === id ? s.tabBtnActive : ""}`}
                  onClick={() => {
                    setLang(id);
                    if (typeof window !== "undefined") window.history.replaceState(null, "", `#${id}`);
                  }}
                >
                  {SNIPPETS[id].label}
                </button>
              ))}
            </div>

            <div className={s.codePanel}>
              <div className={s.codeBar}>
                <span>
                  {current.file} · <code>{current.install}</code>
                </span>
                <button type="button" className={s.copyBtn} onClick={copyCode}>
                  {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? "Copied" : "Copy"}
                </button>
              </div>
              <pre className={s.codePre}>
                <code>{current.code}</code>
              </pre>
            </div>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Built-in DeFi &amp; wallet building blocks.</h2>
              <p>Integrate private swaps, lending, and non-custodial gateway routing without reinventing protocol plumbing.</p>
            </div>
            <div className={s.ledger3}>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>DeFi Routing</span>
                <h3>Jupiter CPI + Protocol-Agnostic Escrows</h3>
                <p className={s.cellLead}>
                  <code>AudrenSwapRouter.fetchJupiterSwapRoute()</code> compiles executable Jupiter swap instructions
                  automatically excluding CPI-incompatible venues, alongside quote planners for DFlow, OKX, Titan,
                  Bedrock, bloXroute, and Kamino.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Published IDLs</span>
                <h3>Codama v1.8 &amp; Anchor v0.31+</h3>
                <p className={s.cellLead}>
                  Import <code>@audren-xyz/sdk/idl</code> for deterministic, zero-drift Codama and Anchor IDLs covering
                  all 22 instructions, 9 account types, and 25 error codes, paired with typed Tx v1 (<code>0x81</code>)
                  builders for every instruction.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>AI Agent Discovery</span>
                <h3><code>llms.txt</code> &amp; Runnable Examples</h3>
                <p className={s.cellLead}>
                  Point coding agents at <a href="/llms-full.txt">/llms-full.txt</a> or clone{" "}
                  <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer">
                    audren-xyz/examples
                  </a>{" "}
                  for tested Rust, TypeScript, Swift, and Kotlin starter apps.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>Inspect the protocol specification or run the examples.</h2>
              <p>Every instruction tag, account offset, and cryptographic primitive is documented cleanly.</p>
            </div>
            <div className={s.closingActions}>
              <Link href="/architecture/" className="btn-paper">
                Protocol Architecture <ArrowRight size={15} />
              </Link>
              <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className={s.closingLink}>
                Browse 4-language examples <ArrowUpRight size={15} />
              </a>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="developers" />
    </div>
  );
}
