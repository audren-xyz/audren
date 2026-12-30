"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy } from "lucide-react";
import { useCopyText } from "./useCopyText";
import { CopyableId } from "@/components/CopyableId";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { selectTabWithKey } from "@/components/tabKeys";
import { AUDREN, shortHash, solscanAccountHref } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

type LangId = "typescript" | "rust" | "swift" | "kotlin" | "cpi" | "raw";

const VALID_LANGS: readonly LangId[] = ["typescript", "rust", "swift", "kotlin", "cpi", "raw"];

const SNIPPETS: Record<LangId, { label: string; install: string; file: string; code: string }> = {
  typescript: {
    label: "TypeScript",
    install: "pnpm add @audren-xyz/sdk",
    file: "quickstart.ts",
    code: `import {
  AudrenWallet, RedundantForestClient, SUITE_1IN_UNION,
  deriveNativeSolAssetId, digestFromSeed, sealSelfBackupRandom,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

// 1. Deterministic wallet from one 32-byte seed (Vault + Spending Cards + Stealth Mail + Claim Links)
// Ephemeral demo seeds only — never use static or predictable byte arrays for real funds!
const alice = AudrenWallet.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
const bob = AudrenWallet.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
console.log("Shareable address:", alice.fullAddress());

// 2. Append a note to the shared pool and generate a browser proof (0 B proving-key download)
const assetId = deriveNativeSolAssetId(); // a token: deriveAssetId(mint, decimals)
const dep = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 2_000_000_000n, assetId);
const forest = new RedundantForestClient();
const pos = forest.append(dep.cm);

// Browser: serve node_modules/@audren-xyz/sdk/wasm/audren_prover.wasm at /wasm/audren_prover.wasm
const prover = await AudrenWasmProver.fromUrl(\`/wasm/audren_prover.wasm?v=${AUDREN.wasmSha256.slice(0, 8)}\`);
const chg = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 750_000_000n, assetId);
const bobRho = digestFromSeed("AUDR-DEMO-BOB-RHO|", crypto.getRandomValues(new Uint8Array(32)));
const proved = prover.proveSpend({
  suiteId: SUITE_1IN_UNION,
  forestRoots: forest.forestRoots(),
  forestBasePos: forest.forestBasePos(),
  domainCtx: new Uint8Array(32).fill(7),
  in1: forest.witnessFor(alice.spendSk, alice.nk, dep.rho, 2_000_000_000n, assetId, pos),
  chgOwnerPk: alice.ownerPk,
  chgRho: chg.rho,
  chgAmount: 750_000_000n,
  hasChg: true,
  bobOwnerPk: bob.ownerPk,
  bobRho,
  bobAmount: 1_250_000_000n,
  hasBob: true,
});
console.log("Proof bytes:", proved.proofBytes.length, "ms:", proved.proveMs.toFixed(1));`,
  },
  rust: {
    label: "Rust",
    install: `audren-client = { git = "https://github.com/audren-xyz/audren", tag = "v${AUDREN.version}" }`,
    file: "main.rs",
    code: `use audren_client::audren_core::{ASSET_SPL_TOKEN, CLUSTER_ID_MAINNET, DEFAULT_PROGRAM_ID};
use audren_client::audren_stark_core::sha_backend::HostSha256;
use audren_client::audren_stark_core::wallet::card_pq::{verify_card_reclaim_sig, verify_card_sig};
use audren_client::{AudrenWallet, CardTap, CardTerms};

fn main() {
    // Example seed only — generate CSPRNG 32-byte seeds for real funds!
    let alice = AudrenWallet::from_seed([0x42u8; 32]);
    println!("Full address: {}", alice.full_address());

    // A new 1,024-tap Spending Card with a random number. The seed finds it again on Solana.
    // Its terms are fixed for good and bound by every signature, so nothing signed here is valid on another cluster.
    let mut card = alice.new_spending_card(&CardTerms {
        program_id: &DEFAULT_PROGRAM_ID,
        cluster_id: &CLUSTER_ID_MAINNET, // CLUSTER_ID_DEVNET on Devnet
        asset_kind: ASSET_SPL_TOKEN,     // or ASSET_NATIVE_SOL with a zero mint, or ASSET_TOKEN_2022
        mint: &[0x11u8; 32],
        reclaim_dest: &[0x22u8; 32],
        inactivity_slots: 216_000,
    }).expect("new card");
    println!("Card address: {}", card.address());

    // One leaf signs exactly one payment: the closure receives leaf_idx + 1 and must store it durably
    // before it returns. When fee == 0 and bind_payer (flags & 2) == 0, relayer MUST be all-zero on-chain!
    let tap = CardTap {
        leaf_idx: card.next_tap(),
        expiry_slot: 500_000_000, // set to current_slot + 150 from Solana RPC
        recipient: &[0x44u8; 32],
        relayer: &[0u8; 32],
        amount: 5_000_000,
        fee: 0,
        flags: 0,
    };
    let proof = card.sign_tap(&tap, |next| -> Result<(), ()> { let _ = next; Ok(()) }).expect("tap < 1024");
    assert!(verify_card_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), &tap, &proof).is_ok());

    // Deterministic stateless 576 B cold-seed reclaim, always to the Card's own reclaim_dest
    let sig = card.sign_reclaim();
    assert!(verify_card_reclaim_sig(HostSha256, card.card_id(), card.config_hash(), card.recovery_root(), card.reclaim_dest(), &sig).is_ok());
}`,
  },
  swift: {
    label: "Swift (iOS / macOS)",
    install: '.package(path: "../audren/packages/swift") // clone audren-xyz/audren & build audren-ffi',
    file: "Quickstart.swift",
    code: `import Foundation
import AudrenSDK

func quickstart(
    masterSeedData: Data,
    mintData: Data,
    reclaimDestPubkey: String,
    merchantAtaPubkey: String,
    currentSlot: UInt64
) throws {
    let wallet = try audrenWalletFromSeed(masterSeed: masterSeedData)
    print("Full address:", wallet.fullAddress)

    // assetKind: 0 = SOL, 1 = SPL, 2 = Token-2022. These terms are part of the card's address.
    let terms = FfiCardTerms(
        programId: "${AUDREN.programId}", cluster: "mainnet-beta",
        assetKind: 1, mintBytes: mintData,
        reclaimDest: reclaimDestPubkey, inactivitySlots: 432_000
    )
    // A new card gets a random number. audrenFindSpendingCards finds the card again from the seed.
    let card = try audrenCardDerive(masterSeed: masterSeedData, terms: terms)
    // persistedNextTap is the tap counter your app stored durably for this card: store leafIdx + 1 before
    // sending the tap, because one leaf signs exactly one payment.
    let tap = FfiCardTap(leafIdx: 0, recipient: merchantAtaPubkey, amount: 5_000_000, expirySlot: currentSlot + 150)
    let proof = try audrenCardSignTap(
        masterSeed: masterSeedData, cardNumber: card.cardNumber, terms: terms, persistedNextTap: 0, tap: tap
    )
    print("Card:", card.cardPda, "signature bytes:", proof.count)
}`,
  },
  kotlin: {
    label: "Kotlin (Android / JVM)",
    install: '/* packages/kotlin — UniFFI native bridge over audren-ffi */',
    file: "Quickstart.kt",
    code: `import xyz.audren.sdk.*

fun quickstart(
    masterSeed: ByteArray,
    mintBytes: ByteArray,
    reclaimDestPubkey: String,
    merchantAtaPubkey: String,
    currentSlot: ULong,
) {
    val wallet = audrenWalletFromSeed(masterSeed)
    println("Full address: \${wallet.fullAddress}")

    // assetKind: 0u = SOL, 1u = SPL, 2u = Token-2022. These terms are part of the card's address.
    val terms = FfiCardTerms(
        programId = "${AUDREN.programId}", cluster = "mainnet-beta",
        assetKind = 1u, mintBytes = mintBytes,
        reclaimDest = reclaimDestPubkey, inactivitySlots = 432_000uL,
    )
    // A new card gets a random number. audrenFindSpendingCards finds the card again from the seed.
    val card = audrenCardDerive(masterSeed, terms)
    // persistedNextTap is the tap counter your app stored durably for this card: store leafIdx + 1 before
    // sending the tap, because one leaf signs exactly one payment.
    val tap = FfiCardTap(leafIdx = 0u, recipient = merchantAtaPubkey, amount = 5_000_000uL, expirySlot = currentSlot + 150uL)
    val proof = audrenCardSignTap(masterSeed, card.cardNumber, terms, persistedNextTap = 0u, tap = tap)
    println("Card: \${card.cardPda}, signature bytes: \${proof.size}")
}`,
  },
  cpi: {
    label: "Solana Program CPI",
    install: `audren-cpi = { git = "https://github.com/audren-xyz/audren", tag = "v${AUDREN.version}" }\npinocchio = "0.12"`,
    file: "lib.rs",
    code: `#![no_std]
use audren_cpi::cpi::cpi_deposit_token;
use pinocchio::{account::AccountView, cpi::Signer, error::ProgramError, Address};

// Deposit directly from your own Solana program into Audren's O(1) 889M MASP (<= 1 hash, 42k-74k CU)
// The helper refuses any audren_program_id but Audren's own, so a caller cannot redirect the deposit.
#[allow(clippy::too_many_arguments)]
pub fn shield_from_program(
    audren_program_id: &Address,
    depositor: &AccountView, masp_pool: &AccountView, root_history: &AccountView,
    pool_config: &AccountView, asset_vault: &AccountView, vault_auth: &AccountView,
    sys_prog: &AccountView, user_ata: &AccountView, vault_ata: &AccountView,
    mint: &AccountView, token_program: &AccountView, leaf_page: &AccountView,
    compact_memo_page: &AccountView, gross_amount: u64,
    owner_pk_32: &[u8; 32], rho_32: &[u8; 32], view_tag_3: &[u8; 3], self_backup_55: &[u8; 55],
    signer_seeds: &[Signer<'_, '_>],
) -> Result<(), ProgramError> {
    cpi_deposit_token(
        audren_program_id, depositor, masp_pool, root_history, pool_config, asset_vault,
        vault_auth, sys_prog, user_ata, vault_ata, mint, token_program, leaf_page,
        Some(compact_memo_page), gross_amount, owner_pk_32, rho_32,
        Some((view_tag_3, self_backup_55)), signer_seeds,
    )
}`,
  },
  raw: {
    label: "Raw Solana (Zero SDK)",
    install: "Zero Audren SDK & Zero Gateway — standard Solana RPC + published Anchor/Codama IDLs",
    file: "raw-solana.mjs",
    code: `// Talk directly to Audren on Solana without the Audren SDK or a gateway.
// Instruction tags (0x01..=0x17), 19 PDA seeds, and 16 account layouts are published in
// idl/audren.codama.json, idl/audren.anchor.json, and docs/WIRE_STABILITY.md;
// canonical byte-field offsets live in crates/audren-core/src/lib.rs.

const PROGRAM_ID = "${AUDREN.programId}";
const MASP_POOL_PDA = "${AUDREN.maspPoolPda}";

// 1. Read Epoch 0 MaspPool directly from any standard Solana JSON-RPC endpoint
const res = await fetch("https://api.mainnet-beta.solana.com", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "getAccountInfo",
    params: [MASP_POOL_PDA, { encoding: "base64" }],
  }),
});
const { result } = await res.json();
const pool = Buffer.from(result.value.data[0], "base64");
console.log("Magic:", pool.subarray(0, 8).toString("ascii")); // "AUDRMSP2"
console.log("Notes (next_seq):", pool.readUInt32LE(16));
console.log("Nullifiers (nf_count):", pool.readUInt32LE(32));

// 2. Encode raw 0x0B InitLeafPage (epoch=0, page_id=1) with zero external packages:
const bump = 255; // canonical PDA bump for ["audren2_leaf", epoch=0, page_id=1]
const initLeafData = Buffer.alloc(10);
initLeafData[0] = 0x0b;           // tag: InitLeafPage
initLeafData.writeUInt32LE(0, 1); // epoch: u32 LE
initLeafData.writeUInt32LE(1, 5); // page_id: u32 LE
initLeafData[9] = bump;           // PDA bump

// Note: ZK settlement instructions (0x04 SpendMasp, 0x05 ExecViaEscrowMasp, 0x0D OpenDefiEscrow,
// 0x13 StartResumableSpend, 0x14 FinishResumableSpend) require a 256 KiB (262,144 B) heap frame via Tx v1 config heapSize=262144 (or RequestHeapFrame).
// Submit with @solana/kit, @solana/web3.js, solana-sdk, or any custom client!`,
  },
};

export function DevelopersExperience() {
  const [lang, setLang] = useState<LangId>("typescript");
  const current = SNIPPETS[lang];

  useEffect(() => {
    const syncFromHash = () => {
      if (typeof window === "undefined") return;
      const hash = window.location.hash.replace(/^#/, "") as LangId;
      if ((VALID_LANGS as readonly string[]).includes(hash)) {
        setLang(hash);
      }
    };
    const handleDocClick = (event: MouseEvent) => {
      const anchor = (event.target as HTMLElement | null)?.closest?.('a[href*="/developers/#"]');
      if (!anchor) return;
      const href = anchor.getAttribute("href") ?? "";
      const hash = href.split("#")[1] as LangId | undefined;
      if (hash && (VALID_LANGS as readonly string[]).includes(hash)) {
        setLang(hash);
      }
    };
    syncFromHash();
    window.addEventListener("hashchange", syncFromHash);
    window.addEventListener("popstate", syncFromHash);
    document.addEventListener("click", handleDocClick);
    return () => {
      window.removeEventListener("hashchange", syncFromHash);
      window.removeEventListener("popstate", syncFromHash);
      document.removeEventListener("click", handleDocClick);
    };
  }, []);

  const { status: copyStatus, copy: copyCode } = useCopyText(current.code);
  const copied = copyStatus === "copied";

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="developers" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Build on a neutral protocol—your way.</h1>
              <p className={s.heroLead}>
                Audren never locks you into an SDK or a gateway. Talk directly to the Solana program using published
                Codama &amp; Anchor IDLs and raw transactions, invoke via zero-allocation <code>#![no_std]</code> CPI,
                or pick any of four optional Apache-2.0 SDKs covering private payments, shareable Claim Links
                (<code>audb1…</code>), Everyday Spending Cards, composable DeFi escrows, and Proof Permissions.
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
                <CopyableId
                  value={AUDREN.programId}
                  display={shortHash(AUDREN.programId, 10, 8)}
                  href={solscanAccountHref(AUDREN.programId)}
                  copyLabel="Copy Audren Program ID"
                  linkTitle={`Inspect ${AUDREN.programId} on Solscan`}
                />
              </div>
            </div>
          </div>
        </section>

        <section className={s.section} id="sdks">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Quickstart across all six targets.</h2>
              <p>Use an optional ergonomic SDK, invoke via CPI, or call Solana directly with zero SDK and zero gateway.</p>
            </div>

            <div className={s.tabBar} role="tablist" aria-label="SDK languages">
              {VALID_LANGS.map((id) => (
                <button
                  key={id}
                  id={id}
                  type="button"
                  role="tab"
                  aria-selected={lang === id}
                  aria-controls="dev-quickstart-panel"
                  tabIndex={lang === id ? 0 : -1}
                  className={`${s.tabBtn} ${lang === id ? s.tabBtnActive : ""}`}
                  onKeyDown={selectTabWithKey}
                  onClick={() => {
                    setLang(id);
                    if (typeof window !== "undefined") window.history.replaceState(null, "", `#${id}`);
                  }}
                >
                  {SNIPPETS[id].label}
                </button>
              ))}
            </div>

            <div className={s.codePanel} id="dev-quickstart-panel" role="tabpanel" aria-labelledby={lang}>
              <div className={s.codeBar}>
                <span style={{ whiteSpace: "pre-wrap" }}>
                  {current.file} · <code>{current.install}</code>
                </span>
                <button type="button" className={s.copyBtn} onClick={copyCode}>
                  {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? "Copied" : "Copy"}
                </button>
              </div>
              {copyStatus === "manual" && (
                <p role="status" style={{ padding: "12px 20px 0", color: "var(--paper)", fontSize: 14 }}>
                  Clipboard blocked. Select the example below and copy it manually.
                </p>
              )}
              <pre className={s.codePre} tabIndex={0}>
                <code>{current.code}</code>
              </pre>
            </div>
            <p className="mono" style={{ marginTop: 14, fontSize: 12, color: "var(--muted)", lineHeight: 1.55 }}>
              <strong>Runtime &amp; WASM asset notes:</strong> Tested on Node.js 22+ ESM, modern browsers (WebAssembly +
              Web Workers), Rust 1.97+, Swift 5.10+ (iOS 15+/macOS 13+), and Kotlin/JVM (JDK 21). For browser apps, serve{" "}
              <code>node_modules/@audren-xyz/sdk/wasm/audren_prover.wasm</code> ({AUDREN.wasmBytes.toLocaleString()} B,
              verified against <code>CANONICAL_WASM_SHA256</code> on load) from <code>/wasm/</code>. Cross-SDK parity is
              enforced in CI via <code>spec/test-vectors.json</code> across Rust, TypeScript, Swift, and Kotlin. Never
              use static or example seeds for real funds.
            </p>
          </div>
        </section>

        <section className={s.sectionAlt} id="primitives">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Every capability—exact entrypoints &amp; raw opcodes.</h2>
              <p>
                Whether you integrate via <code>@audren-xyz/sdk</code>, Rust/Swift/Kotlin, <code>audren-cpi</code>, or
                raw Solana instructions with zero SDK, every protocol primitive maps cleanly below.
              </p>
            </div>
            <div className={s.tableWrap} tabIndex={0}>
              <table className={s.table}>
                <thead>
                  <tr>
                    <th>Primitive</th>
                    <th>Optional SDK Entrypoints</th>
                    <th>On-Chain Opcodes</th>
                    <th>Runnable Example</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className={s.tableLead}>Shielded Vault &amp; Private Send</td>
                    <td>
                      <code>AudrenWallet</code> · <code>ixDepositMasp</code> · <code>ixSpendMasp</code> ·{" "}
                      <code>lookupReceivingKeys</code> · <code>sendFirstContact</code> · <code>ContactChannel</code>
                    </td>
                    <td><code>0x02</code> · <code>0x03</code> · <code>0x04</code> · <code>0x06</code> · <code>0x13</code>–<code>0x14</code></td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/quickstart.mjs`} target="_blank" rel="noreferrer">
                        quickstart.mjs
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Shareable Claim Links (<code>audb1…</code>)</td>
                    <td>
                      <code>reserveSenderBearerClaimLink</code> · <code>sealBearerFundingMemo</code> ·{" "}
                      <code>inspectBearerClaimLink</code> · <code>scanSenderBearerLinks</code>
                    </td>
                    <td><code>0x04</code> / <code>0x14</code> (<code>55 B</code> memo)</td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/bearer-notes.mjs`} target="_blank" rel="noreferrer">
                        bearer-notes.mjs
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>1-TX Everyday Spending Cards</td>
                    <td>
                      <code>deriveSpendingCard</code> · <code>ixInitSpendingCard</code> ·{" "}
                      <code>signTapPersisted</code> · <code>ixCardPay</code> · <code>ixCardSwap</code> ·{" "}
                      <code>computeCardSwapReshieldDst</code> · <code>ixCardReclaim</code>
                    </td>
                    <td><code>0x0C</code> · <code>0x0F</code> · <code>0x11</code> · <code>0x12</code></td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/spending-card.mjs`} target="_blank" rel="noreferrer">
                        spending-card.mjs
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Private DeFi &amp; Custom Escrow CPI</td>
                    <td>
                      <code>AudrenSwapRouter</code> · <code>planArbitraryEscrowCpi</code> ·{" "}
                      <code>checkDefiSettlementTxFit</code> · <code>KaminoPrivateClient</code> ·{" "}
                      <code>JupiterLendPrivateClient</code>
                    </td>
                    <td><code>0x05</code> · <code>0x0D</code>–<code>0x0E</code> (<code>~1.3M CU</code> free)</td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/custom-escrow-cpi.mjs`} target="_blank" rel="noreferrer">
                        custom-escrow-cpi.mjs
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Inbound Solana Program CPI</td>
                    <td>
                      <code>audren_cpi::cpi::cpi_deposit_sol</code> · <code>cpi_deposit_token</code> ·{" "}
                      <code>cpi_deposit_sol_defi_dst</code> · <code>cpi_deposit_token_defi_dst</code> (<code>#![no_std]</code>) ·{" "}
                      <code>deriveDefiEphemeral</code>
                    </td>
                    <td><code>0x03</code> (plain / <code>0x04</code> DeFi-dst)</td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubCore}/tree/main/crates/audren-cpi`} target="_blank" rel="noreferrer">
                        crates/audren-cpi
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Scoped View Keys &amp; Proof Permissions</td>
                    <td>
                      <code>encodeTxViewKey</code> (<code>audtx1…</code>) · <code>createSelectiveDisclosureBundle</code> ·{" "}
                      <code>proveFvk</code> · <code>verifyAudrenDisclosure</code> · <code>WalletPermissionController</code>
                    </td>
                    <td><code>0 TX</code> (direct RPC verify)</td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/holdings-proof.mjs`} target="_blank" rel="noreferrer">
                        holdings-proof.mjs
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>One-Call Portfolio Recovery &amp; Zero-SDK</td>
                    <td>
                      <code>recoverWalletPortfolio</code> · <code>AudrenLedgerState.syncFromRpc</code> ·{" "}
                      <code>scanLedgerWithFvk</code> / <code>scanLedgerWithIvk</code>
                    </td>
                    <td>Pure <code>gMA</code> (zero indexer)</td>
                    <td>
                      <a className={s.textLink} href={`${AUDREN.githubExamples}/blob/main/typescript/examples/raw-zero-sdk.mjs`} target="_blank" rel="noreferrer">
                        raw-zero-sdk.mjs
                      </a>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className={s.section} id="agents">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Built for AI agents &amp; machine-readable integration.</h2>
              <p>
                Point coding agents directly at our single-file technical reference, published Codama &amp; Anchor IDLs,
                Gateway OpenAPI 3.1 schema, and cross-language test vectors. CI checks them against the code.
              </p>
            </div>
            <div className={s.ledger4}>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Single-File Agent Reference</span>
                <h3><code>/llms-full.txt</code></h3>
                <p className={s.cellLead}>
                  All 23 opcodes, 19 PDA seeds, 16 account magics, 43 error codes, byte offsets, copy-paste SDK/Zero-SDK
                  recipes, and fail-closed guardrails in one file.
                </p>
                <div style={{ marginTop: 10 }}>
                  <CopyableId
                    value="https://audren.xyz/llms-full.txt"
                    display="audren.xyz/llms-full.txt"
                    href="/llms-full.txt"
                    copyLabel="Copy llms-full.txt URL"
                  />
                </div>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Site &amp; Doc Index</span>
                <h3><code>/llms.txt</code></h3>
                <p className={s.cellLead}>
                  Concise directory of every live route, specification document, on-chain PDA, npm package, and reference
                  Gateway endpoint.
                </p>
                <div style={{ marginTop: 10 }}>
                  <CopyableId
                    value="https://audren.xyz/llms.txt"
                    display="audren.xyz/llms.txt"
                    href="/llms.txt"
                    copyLabel="Copy llms.txt URL"
                  />
                </div>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Program IDLs (On-Chain + GitHub)</span>
                <h3>Codama &amp; Anchor</h3>
                <p className={s.cellLead}>
                  Deterministic IDLs published on-chain at PDA <code>EeUffY…V7Xk4</code> and mirrored in{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/idl/audren.codama.json`} target="_blank" rel="noreferrer">
                    <code>audren.codama.json</code>
                  </a>{" "}
                  and{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/idl/audren.anchor.json`} target="_blank" rel="noreferrer">
                    <code>audren.anchor.json</code>
                  </a>
                  .
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>HTTP Schema &amp; Test Vectors</span>
                <h3>OpenAPI 3.1 &amp; KATs</h3>
                <p className={s.cellLead}>
                  Complete Gateway schema in{" "}
                  <a href={`${AUDREN.githubGateway}/blob/main/spec/openapi.json`} target="_blank" rel="noreferrer">
                    <code>openapi.json</code>
                  </a>{" "}
                  plus cross-language vectors in{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/spec/test-vectors.json`} target="_blank" rel="noreferrer">
                    <code>test-vectors.json</code>
                  </a>{" "}
                  verified byte-for-byte in CI.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Two-way Solana composability &amp; open specifications.</h2>
              <p>
                Compose Audren with any Solana program in both directions—outbound via isolated escrows, or inbound via{" "}
                <code>#![no_std]</code> CPI—or bypass every SDK and talk straight to Solana from the published IDLs.
              </p>
            </div>
            <div className={s.ledger3}>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Outbound Escrow CPI (0x05 · 0x0D–0x0E · 0x12)</span>
                <h3>Call Any Compatible Solana Program</h3>
                <p className={s.cellLead}>
                  Route shielded funds through a temporary one-time escrow into any DEX aggregator, lending market,
                  yield vault, or custom CPI contract with ~1.3M CU free on 2-step tickets and automatic partial-fill
                  re-shielding—or compose mutable-signer Anchor programs via a seed-derived disposable signer (noting
                  that burner address, target program, token pair, amounts, and timing remain public on Solana). Ships
                  executable adapters for Jupiter, bloXroute (Blox), Titan, DFlow, OKX, Bedrock, and custom routers
                  (<code>AudrenSwapRouter</code>), plus Kamino (<code>KLend</code> direct CPI + <code>KVault</code>{" "}
                  planning) and Jupiter Lend Earn SDK integration helpers.
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>Inbound Program CPI &amp; Zero-SDK IDLs</span>
                <h3><code>audren-cpi</code> + Codama v1.8 &amp; Anchor</h3>
                <p className={s.cellLead}>
                  Shield Native SOL, Classic SPL, or compatible Token-2022 tokens straight from your Solana program with
                  zero heap allocation, or build raw transactions directly from{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/idl/audren.codama.json`} target="_blank" rel="noreferrer">
                    <code>audren.codama.json</code>
                  </a>{" "}
                  /{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/idl/audren.anchor.json`} target="_blank" rel="noreferrer">
                    <code>audren.anchor.json</code>
                  </a>{" "}
                  (all 23 instructions, 16 accounts, and 43 errors).
                </p>
              </article>
              <article className={s.ledgerCell}>
                <span className={s.cellIndex}>One-Call Recovery, Docs &amp; AI Agents</span>
                <h3>Portfolio Discovery, <code>llms.txt</code> &amp; Examples</h3>
                <p className={s.cellLead}>
                  Recover Vault balances, active Spending Cards, outbound Claim
                  Links, open DeFi escrows (matched locally with zero nullifiers sent to RPC), and incoming Contact
                  Channels from one 32-byte seed via <code>recoverWalletPortfolio</code> (plus per-recipient outgoing
                  channel recovery via <code>recoverOutgoingContactChannel</code>, or raw Solana RPC with zero SDK). Read
                  the{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/docs/INTEGRATION_GUIDE.md`} target="_blank" rel="noreferrer">
                    Integrator Guide &amp; SDK Matrix
                  </a>{" "}
                  and{" "}
                  <a href={`${AUDREN.githubCore}/blob/main/docs/COSTS_AND_ECONOMICS.md`} target="_blank" rel="noreferrer">
                    Measured Costs
                  </a>
                  , point agents at <a href="/llms-full.txt">/llms-full.txt</a>, or clone{" "}
                  <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer">
                    audren-xyz/examples
                  </a>{" "}
                  for tested Rust, TypeScript (incl. zero-SDK &amp; portfolio recovery), Swift, and Kotlin apps.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>Inspect the protocol specification or run the examples.</h2>
              <p>Instruction tags, account layouts, PDA seeds, and cryptographic primitives are documented across the spec and <code>crates/audren-core</code>.</p>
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
