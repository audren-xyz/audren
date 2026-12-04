'use client'

import { useState } from 'react'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Copy } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { AUDREN, explorerAddress } from '@/lib/protocol'
import styles from '@/components/SubpageShell.module.css'
import { IntegrationPipeline } from '@/components/motion/IntegrationPipeline'

type SnippetId = 'ts' | 'holdings' | 'rust' | 'swift' | 'kotlin'

const SNIPPETS: Record<SnippetId, { tab: string; file: string; code: string }> = {
  ts: {
    tab: 'TypeScript (Web / Node)',
    file: `packages/sdk · @audren-xyz/sdk@${AUDREN.publishedSdkVersion} on npm (source v${AUDREN.sdkVersion} on main; zero-WASM core + BN254 Groth16 WASM prover)`,
    code: `import {
  AUDREN_DEFAULT_GATEWAY_URL,
  AudrenGatewayClient,
  CompactWalletStore,
  WSOL_MINT,
  buildAudrenPaymentUri,
  createSolanaRpcBatchFetcher,
  deriveDefiSessionKeypair,
  deriveKeysFromSeed,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveSubaccountKeys,
  encodePaymentId,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  exportSubaccountFullViewingKey,
  fetchGlobalRootHistory,
  filterNotesByMint,
  parseAudrenPaymentUri,
  reconstructWitnessesForNotes,
  syncCompactStoreWithRpc,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

// 1. Keys: reusable aud1… address, isolated sub-account, read-only viewing keys, session B_0
const seed32   = crypto.getRandomValues(new Uint8Array(32)); // load from encrypted backup in production
const rpcUrl   = 'https://your-solana-rpc.example.com';
const keys     = deriveKeysFromSeed(seed32);
const merchant = deriveSubaccountKeys(seed32, 2); // isolated #2 Merchant sub-account
const fvk      = exportFullViewingKey(keys);
const merchFvk = exportSubaccountFullViewingKey(seed32, 2); // watch-only backend (auto-decrypts payment_id)
const session  = deriveDefiSessionKeypair(seed32, 0); // public when it touches external DeFi

// 2. Private checkout invoice URI + 14 B encrypted payment_id (stored inside 106 B AEAD memo)
const invoiceUri = buildAudrenPaymentUri({
  address: merchant.address,
  paymentId: 'INV-2026-0042', // UTF-8 <= 14 B or 28-char hex
});
const parsed = parseAudrenPaymentUri(invoiceUri);
const paymentId14 = parsed.paymentIdBytes ?? encodePaymentId('INV-2026-0042'); // pass to encryptNoteMemo(..., paymentId14)

// 3. Canonical PDAs (15 audren_* seeds in v1.7.0 source / 14 live on Mainnet v1.6.0)
const poolPda  = derivePoolPdaSync(0).address;
const rootsPda = deriveRootsPdaSync(0).address;

// 4. Zero-indexer sync over ordinary Solana RPC (loop until !res.incomplete)
const fetchBatch = createSolanaRpcBatchFetcher(rpcUrl);
const store = new CompactWalletStore(0);
let synced = false;
for (let i = 0; i < 10_000; i++) {
  const res = await syncCompactStoreWithRpc({ store, fvk, fetchBatch });
  if (!res.incomplete) { synced = true; break; }
}
if (!synced) throw new Error('Wallet sync incomplete; do not display balance or spend');

// Match paid invoices by encrypted payment_id using your read-only Mode 2 viewing key (or merchFvk on a merchant store)
const paidNotes = store.notesByPaymentId(paymentId14, { includeSpent: true });
console.log(keys.address, merchFvk.spendPk.length, poolPda, rootsPda, session.pubkeyBase58, paidNotes.length);

// 5. Same-asset note selection + GlobalRootHistory + decoy-padded witnesses + Mode 1 receipt
const notes = filterNotesByMint(store.unspentNotes(), WSOL_MINT).slice(0, 2);
const { history, snapshot } = await fetchGlobalRootHistory({ poolId: 0, rpcUrl, requiredNotes: notes });
if (notes.length > 0) {
  const { paths, superRoot } = await reconstructWitnessesForNotes({
    fetchBatch, poolId: 0, notes, rootHistory: history, rootSnapshot: snapshot, nk: fvk.nk,
  });
  // Mode 1 receipt proves exact token + amount against SubtreePage without exposing private payment_id
  const receipt = exportSelectiveDisclosureProof(notes[0]!);
  console.log(superRoot, paths.length, receipt.leafIndex);
}

// 6. Local Groth16 prover (browser: serve wasm & 3.93 MB PK; Node: omit URLs) + optional Gateway
const prover = await AudrenWasmProver.init({
  wasmUrl: '/wasm/audren_circuits.wasm',
  pkUrl: '/wasm/audren_joinsplit.pk',
});
const gateway = new AudrenGatewayClient(AUDREN_DEFAULT_GATEWAY_URL, {
  bearerToken: undefined, // optional JWT, apiKey, or Mode 3 holdingsProof for gated operator gateways
});`,
  },
  holdings: {
    tab: 'Mode 3 Holdings & Portfolio',
    file: `packages/sdk · @audren-xyz/sdk@${AUDREN.publishedSdkVersion} on npm (pure-JS @noble/curves/bn254 verifier, zero WASM) + @audren-xyz/sdk/prover`,
    code: `import {
  AudrenGatewayClient,
  WSOL_MINT,
  generateBalanceProofChallenge,
  verifyHoldings,
  verifyPortfolioHoldings,
} from '@audren-xyz/sdk';
import {
  proveHoldings,
  proveHoldingsForGateway,
  provePortfolioHoldings,
} from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

// 1. Single-asset proof (client-side, 1 call using keys/store/prover from Tab 1):
//    Prove live unspent >= 20 SOL (omit minThreshold or pass 1n for hidden-asset ownership)
const challenge = generateBalanceProofChallenge(); // or verifier-issued 32-byte challenge
const { header } = await proveHoldings(prover, {
  keys,
  store,
  rpcUrl: process.env.SOLANA_RPC_URL!,
  mint: WSOL_MINT,
  minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example',
  challenge,
  expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
});

// 2. Verifier (server / browser / Cloudflare Worker: zero WASM, 1 batched Solana RPC call):
const verified = await verifyHoldings(
  header, // accepts compact X-Audren-Holdings-Proof header, JSON string, or ThresholdBalanceProof
  {
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n,
    verifierDomain: 'myapp.example',
    challenge,
    requireExpiry: true,
  },
  { rpcUrl: process.env.SOLANA_RPC_URL! },
);
console.log('Verified live unspent >=', verified.provenThreshold, 'lamports');

// 3. Multi-asset portfolio proof under ONE challenge + ONE batched Solana RPC verification:
const portfolio = await provePortfolioHoldings(prover, {
  keys,
  store,
  rpcUrl: process.env.SOLANA_RPC_URL!,
  verifierDomain: 'otc.example',
  challenge,
  claims: [
    { mint: WSOL_MINT, minThreshold: 20_000_000_000n },  // >= 20 SOL
    { mint: USDC_MINT, minThreshold: 10_000_000_000n },  // >= 10,000 USDC
  ],
});
const portfolioVerified = await verifyPortfolioHoldings(
  portfolio.proofs,
  {
    verifierDomain: 'otc.example',
    challenge,
    claims: [
      { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
      { mint: USDC_MINT, minThreshold: 10_000_000_000n },
    ],
  },
  { rpcUrl: process.env.SOLANA_RPC_URL! },
);
console.log('Verified portfolio assets:', portfolioVerified.claims.length);

// 4. 1-call VIP Gateway auto-discovery (reads policy.holdingsGate from /v1/info & proves):
const vipGateway = new AudrenGatewayClient('https://gateway.myapp.example');
const { header: vipHeader } = await proveHoldingsForGateway(prover, vipGateway, {
  keys,
  store,
  rpcUrl: process.env.SOLANA_RPC_URL!,
});
const authedGateway = new AudrenGatewayClient('https://gateway.myapp.example', {
  holdingsProof: vipHeader,
});`,
  },
  rust: {
    tab: 'Rust (Cargo)',
    file: 'crates/client · audren-client (git dependency) + solana-address',
    code: `use audren_client::{
    audren_core::AUDREN_PROGRAM_ID,
    keys::AudrenKeys,
    pda::{derive_pool_pda, derive_roots_pda},
    prover::AudrenProver,
    router::DEFAULT_GATEWAY_URL,
    scanner::{sync_compact_store_with_batch_status, SyncOptions},
    store::CompactWalletStore,
};
use solana_address::Address;

// 1. Keys: reusable aud1… address, sub-account, read-only viewing key, session wallet B_0
let alice   = AudrenKeys::from_seed(&seed_32);
let trading = AudrenKeys::from_seed_subaccount(&seed_32, 1);
let fvk     = alice.full_viewing_key();
let session = AudrenKeys::derive_defi_session_keypair(&seed_32, 0); // public on external DeFi
println!("{}", alice.address().encode()?);

// 2. Canonical PDAs (15 audren_* seeds in v1.7.0 source / 14 live on Mainnet v1.6.0)
let pid = Address::new_from_array(AUDREN_PROGRAM_ID);
let (pool_pda, _)  = derive_pool_pda(&pid, 0);
let (roots_pda, _) = derive_roots_pda(&pid, 0);

// 3. Sync over ordinary Solana RPC (strict privacy mode by default, looping until !incomplete);
//    rpc_get_multiple_accounts is your getMultipleAccounts closure
let mut store = CompactWalletStore::new(0, 0);
loop {
    let status = sync_compact_store_with_batch_status(
        &mut store,
        &fvk,
        &rpc_get_multiple_accounts,
        &pid,
        SyncOptions::default(),
    )?;
    if !status.incomplete {
        break;
    }
}

// 4. Mode 1 receipt for one note (a verifier checks it against the on-chain SubtreePage leaf)
if let Some(note) = store.unspent_notes(None).first() {
    let receipt = note.selective_disclosure_proof();
    println!("leaf {} in lane {}", receipt.leaf_index, receipt.lane_id);
}

// 5. Native BN254 Groth16 prover
let prover = AudrenProver::from_canonical_pk();
println!("Pool: {pool_pda} · Gateway: {DEFAULT_GATEWAY_URL}");`,
  },
  swift: {
    tab: 'Swift (iOS / macOS)',
    file: 'packages/swift · AudrenSDK via UniFFI over crates/audren-ffi',
    code: `import AudrenSDK
import Foundation

// 1. Keys: reusable aud1… address, sub-account, viewing key (primary account), session B_0
let alice   = try deriveKeysFromSeed(seed: seed32)
let trading = try deriveSubaccountKeys(seed: seed32, accountIndex: 1)
let fvk     = try exportFullViewingKey(seed: seed32)
let session = try deriveDefiSessionKeypair(seed: seed32, sessionIndex: 0)
print(alice.address)

// 2. Canonical PDAs (15 audren_* seeds in v1.7.0 source / 14 live on Mainnet v1.6.0)
let pool  = try derivePoolPda(programId: canonicalProgramId(), poolId: 0)
let roots = try deriveRootsPda(programId: canonicalProgramId(), poolId: 0)

// 3. Open one memo you fetched over RPC (106 B MemoPage entry + its SubtreePage leaf)
if let note = try decryptAndVerifyMemoEntry(fvk: fvk, memo106: memo106, onchainCommitment: leafCm) {
    print(note.amount)
}

// 4. Verify a Mode 1 receipt someone sent you against the on-chain leaf
let valid = try verifySelectiveDisclosureProof(proof: receivedReceipt, onchainSubtreeLeaf: leafCm)

// 5. Prove natively from a 4,611 B witness (wallet sync and witness building: Rust or TS SDK)
let proof = try proveJoinsplitWitnessBytes(witness4611: witnessData, seed32: rngSeed32)`,
  },
  kotlin: {
    tab: 'Kotlin (Android / JVM)',
    file: 'packages/kotlin · xyz.audren.sdk via UniFFI + JNA over crates/audren-ffi',
    code: `import xyz.audren.sdk.*

// 1. Keys: reusable aud1… address, sub-account, viewing key (primary account), session B_0
val alice   = deriveKeysFromSeed(seed32)
val trading = deriveSubaccountKeys(seed32, 1u)
val fvk     = exportFullViewingKey(seed32)
val session = deriveDefiSessionKeypair(seed32, 0u)
println(alice.address)

// 2. Canonical PDAs (15 audren_* seeds in v1.7.0 source / 14 live on Mainnet v1.6.0)
val pool  = derivePoolPda(canonicalProgramId(), 0u)
val roots = deriveRootsPda(canonicalProgramId(), 0u)

// 3. Open one memo you fetched over RPC (106 B MemoPage entry + its SubtreePage leaf)
decryptAndVerifyMemoEntry(fvk, memo106, leafCm)?.let { println(it.amount) }

// 4. Verify a Mode 1 receipt someone sent you against the on-chain leaf
val valid = verifySelectiveDisclosureProof(receivedReceipt, leafCm)

// 5. Prove natively from a 4,611 B witness (wallet sync and witness building: Rust or TS SDK)
val proof = proveJoinsplitWitnessBytes(witness4611, rngSeed32)`,
  },
}

const PIPELINE_STEPS = [
  {
    tag: '1. Sync',
    title: 'CompactWalletStore',
    line1: 'getMultipleAccounts RPC',
    line2: 'Freeze sealed siblings, drop pages',
    foot: '~1.28 MB kept @ 10M notes',
  },
  {
    tag: '2. Prove',
    title: 'BN254 Groth16 locally',
    line1: '17,861 R1CS · 192 B proof',
    line2: 'Bind ctx_hash and router accounts',
    foot: 'spend_sk stays on device',
  },
  {
    tag: '3. Submit',
    title: 'One transaction',
    line1: 'Gateway / Tx v1 client: 0x81 (4,096 B)',
    line2: 'Browser wallet: v0 + Auto-OpenPage',
    foot: '75k–285k CU tight budgets',
  },
  {
    tag: '4. Settle',
    title: 'Confirm and verify',
    line1: 'NullifierPage marks spends',
    line2: 'Mode 1 receipt · Mode 2 FVK · Mode 3 holdings',
    foot: 'Encrypted seed backup',
  },
] as const

export function DevelopersExperience() {
  const [tab, setTab] = useState<SnippetId>('ts')
  const [copied, setCopied] = useState(false)
  const snippet = SNIPPETS[tab]

  const copyCode = () => {
    navigator.clipboard?.writeText(snippet.code).catch(() => {})
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1600)
  }

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="developers" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={12} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Build your own way in.</h1>
            <p className={styles.heroLead}>
              No Audren account, API gate, or mandatory indexer. Call the program directly via its
              published Codama and Anchor IDLs, or use four optional Apache-2.0 SDKs (Rust,
              TypeScript with WASM Groth16 prover, Swift for iOS, and Kotlin for Android), verified
              byte-for-byte against <code>spec/test-vectors.json</code> on every CI run.
            </p>
          </div>

          <div className={styles.heroMetaStrip}>
            <div className={styles.heroMetaCell}>
              <span>Program ID ({AUDREN.deployedReleaseTag})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={explorerAddress(AUDREN.programId, 'verified-build')} target="_blank" rel="noreferrer">
                  {AUDREN.programId.slice(0, 12)}…{AUDREN.programId.slice(-6)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Published IDLs</span>
              <span className={styles.heroMetaValue}>
                <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer">
                  Codama 1.8.0 &amp; Anchor <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>4 standardized SDKs</span>
              <span className={styles.heroMetaValue}>Rust · TypeScript · Swift · Kotlin</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Conformance and license</span>
              <span className={styles.heroMetaValue}>
                <a
                  href={`${AUDREN.githubCore}/blob/main/spec/test-vectors.json`}
                  target="_blank"
                  rel="noreferrer"
                >
                  spec/test-vectors.json <ArrowUpRight size={11} />
                </a>{' '}
                · Apache-2.0
              </span>
            </div>
          </div>
          </div>
        </section>

        {/* INTEGRATION PIPELINE */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Zero-indexer integration with explicit responsibilities.</h2>
            </div>
            <p>
              Ordinary Solana RPC keeps infrastructure minimal, while wallet recovery, encrypted
              local persistence, confirmation handling, and privacy disclosures remain core
              application responsibilities.
            </p>
          </div>

          <div className={styles.diagramStage}>
            <div className={styles.stageHead}>
              <div className={styles.stageTitle}>End-to-end client integration pipeline</div>
              <span>Ordinary Solana RPC · Local Groth16 proving · Optional Gateway</span>
            </div>
            <IntegrationPipeline steps={PIPELINE_STEPS} />
          </div>
          </div>
        </section>

        {/* FOUR STANDARDIZED SDKS */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Four standardized SDKs with zero cryptographic drift.</h2>
              </div>
              <p>
                Rust, TypeScript (+ WASM), Swift, and Kotlin share the exact same Circom BN254
                Poseidon parameters, 17,861-R1CS Groth16 circuit, versioned 72 B ChaCha20-Poly1305
                AEAD memos (106 B SoA wire entries), BIP-350 Bech32m <code>aud1…</code> addresses,
                and 15 canonical <code>audren_*</code> PDAs (14 live on Mainnet{' '}
                <code>{AUDREN.deployedReleaseTag}</code> + <code>audren_root_cp</code> in{' '}
                <code>{AUDREN.releaseTag}</code> source), verified byte-for-byte in CI against{' '}
                <code>spec/test-vectors.json</code>.
              </p>
            </div>

            <div className={styles.ledger2}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Rust · Services and CLIs</span>
                <h3><code>crates/client</code> &amp; <code>crates/audren-circuits</code></h3>
                <p className={styles.cellLead}>
                  Canonical native proving client, frozen R1CS circuit, and zero-indexer{' '}
                  <code>CompactWalletStore</code>. Pin directly via git in <code>Cargo.toml</code>.
                </p>
                <ul className={styles.dashList}>
                  <li>HKDF-SHA256 spend and view keys (Poseidon <code>spend_pk</code> and <code>nk</code>, X25519 view key), sub-accounts &amp; read-only FVK</li>
                  <li>Native BN254 Groth16 proving over the 4-ary depth-20 global pool</li>
                  <li>All 11 instruction builders + exact <code>ctx_hash</code> transcripts + <code>#![no_std]</code> <code>audren-cpi</code> crate</li>
                  <li>Full LiteSVM &amp; adversarial DeFi regression test suite included</li>
                  <li>Not on crates.io yet: add <code>audren-client</code> as a git dependency pinned to a release tag, plus <code>solana-address</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/crates/client`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Read crates/client on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>TypeScript · Web, Node 22+, and Workers</span>
                <h3><code>@audren-xyz/sdk</code> + <code>@audren-xyz/sdk/prover</code></h3>
                <p className={styles.cellLead}>
                  Zero-WASM pure-TS root entrypoint (runs natively in Cloudflare Workers) paired
                  with the exact Rust-compiled <code>audren_circuits.wasm</code> Groth16 prover.
                </p>
                <ul className={styles.dashList}>
                  <li><code>@audren-xyz/sdk</code>: zero-WASM pure-TS BN254 Poseidon, ChaCha20-Poly1305 AEAD (+ PQ self-memos), BIP-350 Bech32m <code>aud1…</code>, <code>CompactWalletStore</code>, Mode 3 live ZK holdings verifier (<code>@noble/curves/bn254</code>), Transaction v1, <code>AudrenSwapRouter</code> (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute + auto best-price racing) &amp; optional <code>AudrenGatewayClient</code> (IDLs on <code>@audren-xyz/sdk/idl</code>; source v{AUDREN.sdkVersion} on <code>main</code> adds <code>@audren-xyz/sdk/worker</code>, <code>scanRecentNotesTip</code>, <code>planProactiveOpenPages</code>, <code>excludeNullifiers</code>, and <code>RootCheckpoint</code> / <code>ArchiveRoot</code> pending npm publish)</li>
                  <li><code>@audren-xyz/sdk/prover</code>: the Rust prover compiled to <code>audren_circuits.wasm</code>, producing the same 192 B proof as native Rust for the same witness and seed</li>
                  <li>Published on npm: install with <code>pnpm add @audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code> (upgrade anytime via <code>pnpm update @audren-xyz/sdk --latest</code>; source v{AUDREN.sdkVersion} on <code>main</code> awaits npm publish alongside the {AUDREN.releaseTag} Mainnet upgrade)</li>
                  <li>Cross-SDK LiteSVM tests verify TS WASM proofs directly on sBPFv3 <code>audren.so</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/sdk`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/sdk on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Swift · iOS 15+ and macOS 13+</span>
                <h3><code>packages/swift</code> (<code>AudrenSDK</code>)</h3>
                <p className={styles.cellLead}>
                  Native Swift Package generated via UniFFI directly over{' '}
                  <code>crates/audren-ffi</code> so iOS wallets inherit the exact Rust Groth16
                  prover with zero re-implementation drift.
                </p>
                <ul className={styles.dashList}>
                  <li>Native local BN254 Groth16 proving on Apple Silicon &amp; iPhone ARM64</li>
                  <li>103 zero-panic UniFFI exports (87 fallible + 16 infallible): keys, FVK, 15 PDAs, full <code>CompactWalletStore</code> page ingestion/pruning/witness/1-call JoinSplit proving, HRW decoys, 106 B X25519 + PQ self-memo &amp; <code>AUD1RFD1</code> decryption, coin-selection / <code>planMultiNoteSpendFfi</code> (+ <code>excludeNullifiers</code>), Token-2022 helpers, Mode 1 receipt, native 1-call Mode 3 single &amp; multi-asset portfolio ZK holdings proving/verification (+ <code>RootCheckpoint</code>) &amp; 11 ix builders</li>
                  <li>Build the <code>XCFramework</code> locally with <code>scripts/build-mobile-sdks.sh ios</code>; no remote SwiftPM release yet</li>
                  <li>Verified in CI via <code>swift test</code> against <code>spec/test-vectors.json</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/swift`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/swift on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Kotlin · Android API 24+ and JVM 21+</span>
                <h3><code>packages/kotlin</code> (<code>xyz.audren.sdk</code>)</h3>
                <p className={styles.cellLead}>
                  Native Kotlin SDK generated via UniFFI + JNA over{' '}
                  <code>crates/audren-ffi</code> for Android wallets and JVM backend services.
                </p>
                <ul className={styles.dashList}>
                  <li>Native local BN254 Groth16 proving on Android ARM64 / x86_64 &amp; JVM 21+</li>
                  <li>Same 103-export FFI surface as Swift: keys, 15 PDAs, full <code>CompactWalletStore</code> page ingestion/pruning/witness/1-call JoinSplit proving, HRW decoys, X25519 + PQ self-memo &amp; <code>AUD1RFD1</code> decryption, coin-selection / <code>planMultiNoteSpendFfi</code> (+ <code>excludeNullifiers</code>), Token-2022 helpers, Mode 1 receipt, native 1-call Mode 3 single &amp; multi-asset portfolio ZK holdings proving/verification (+ <code>RootCheckpoint</code>) &amp; 11 ix builders</li>
                  <li>Build Android <code>jniLibs</code> locally with <code>scripts/build-mobile-sdks.sh android</code>; no Maven artifact yet</li>
                  <li>Verified in CI via <code>gradle test</code> against <code>spec/test-vectors.json</code></li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={`${AUDREN.githubCore}/tree/main/packages/kotlin`}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Inspect packages/kotlin on GitHub <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* COPYABLE CODE WORKBENCH (ALL 4 LANGUAGES) */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Same primitives in every language.</h2>
            </div>
            <p>
              TypeScript and Rust run the full flow: keys → PDAs → ordinary-RPC{' '}
              <code>CompactWalletStore</code> sync → Mode 1/2/3 disclosure &amp; holdings proofs →
              local Groth16 prover. Swift and Kotlin expose 103 zero-panic UniFFI exports including
              keys, PDAs, memo decryption, Mode 1 receipt verification, native 1-call Mode 3
              holdings proving &amp; verification, instruction builders, and native proving from a
              prepared witness; RPC sync stays in your app or embedded Rust layer.
            </p>
          </div>

          <div className={styles.tabBar} role="tablist" aria-label="SDK code snippets">
            {(Object.keys(SNIPPETS) as SnippetId[]).map((id) => {
              const s = SNIPPETS[id]
              return (
                <button
                  key={id}
                  id={`sdk-tab-${id}`}
                  type="button"
                  role="tab"
                  aria-selected={tab === id}
                  aria-controls={`sdk-panel-${id}`}
                  onClick={() => {
                    setTab(id)
                    setCopied(false)
                  }}
                  className={`${styles.tabBtn} ${tab === id ? styles.tabBtnActive : ''}`}
                >
                  {s.tab}
                </button>
              )
            })}
          </div>

          <div
            id={`sdk-panel-${tab}`}
            role="tabpanel"
            aria-labelledby={`sdk-tab-${tab}`}
            className={styles.codePanel}
          >
            <div className={styles.codeBar}>
              <span>{snippet.file}</span>
              <button type="button" className={styles.copyBtn} onClick={copyCode}>
                {copied ? <Check size={12} /> : <Copy size={12} />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className={styles.codePre}>
              <code>{snippet.code}</code>
            </pre>
          </div>
          </div>
        </section>

        {/* DEPLOY YOUR OWN GATEWAY */}
        <section className={styles.sectionAlt} id="deploy-gateway">
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Deploy your own Audren Gateway in ~45 seconds.</h2>
              </div>
              <p>
                Gateways are optional third-party Solana fee payers implementing the open{' '}
                <code>audren-gateway/v1</code> HTTP spec and 15-invariant Core Firewall. Deploy the
                standalone Mainnet Cloudflare Workers reference in one click or customize fee
                models, compliance hooks, and Mode 3 VIP holder gating visually.
              </p>
            </div>

            <div className={styles.ledger2}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Zero-friction Mainnet starter</span>
                <h3>One-click Cloudflare Workers deploy</h3>
                <p className={styles.cellLead}>
                  <code>audren-xyz/gateway/tree/main/cloudflare</code> ships pre-configured for
                  Solana Mainnet (<code>CLUSTER=mainnet</code>, working public Mainnet RPC,{' '}
                  <code>FEE_MODEL=hybrid</code>, bounded onboarding sponsorship, all compliance
                  hooks off). Paste a single hot fee-payer private key into{' '}
                  <code>RELAYER_SECRETS_JSON</code> (Phantom Base58, <code>solana-keygen</code>{' '}
                  JSON, or base64 array), fund it with ~0.05–0.25 SOL, and your Gateway is live.
                </p>
                <div className={styles.cellFoot} style={{ alignItems: 'center' }}>
                  <a
                    href={AUDREN.cloudflareDeployGatewayUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="btn-ink"
                  >
                    Deploy to Cloudflare Workers <ArrowUpRight size={15} />
                  </a>
                  <Link href="/gateways" className={styles.textLink}>
                    Open visual Policy Builder &amp; keygen <ArrowRight size={14} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Spec &amp; 24-check verification</span>
                <h3>Verify any Gateway implementation</h3>
                <p className={styles.cellLead}>
                  Run the open-source 24-check conformance CLI against your Cloudflare Worker or
                  any custom Rust, Go, Node.js, or Bun implementation of{' '}
                  <code>audren-gateway/v1</code>.
                </p>
                <div className={styles.codePanel} style={{ marginBottom: 16 }}>
                  <pre className={styles.codePre} style={{ padding: '14px 16px' }}>
                    <code>{`npx --yes @audren-xyz/gateway-conformance \\
  --url https://your-gateway.workers.dev \\
  --cluster mainnet`}</code>
                  </pre>
                </div>
                <div className={styles.cellFoot}>
                  <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className={styles.textLink}>
                    audren-xyz/gateway repository <ArrowUpRight size={13} />
                  </a>
                  <Link href="/gateways#hooks" className={styles.textLink}>
                    Inspect 4 typed hooks + Mode 3 VIP gate <ArrowRight size={13} />
                  </Link>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* EXAMPLES & CHECKLIST */}
        <section className={styles.section}>
          <div className="container">
            <div className={styles.ledger2}>
              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Examples and escrow DeFi CPI</span>
                <h3>Runnable examples across all four languages</h3>
                <p className={styles.cellLead}>
                  <code>audren-xyz/examples</code> mirrors the core Audren flows (keys,
                  sub-accounts, encrypted 14 B payment memos &amp; merchant invoicing (
                  <code>merchant-invoicing</code>), pseudonymous DeFi Sessions (<code>B₀, B₁…</code>
                  ), local WASM/native Groth16 proving, Mode 1/2/3 disclosure &amp; live ZK single
                  and portfolio holdings proofs (<code>holdings-proof</code>,{' '}
                  <code>institutional-audit</code>), and <code>ExecViaEscrow</code> instruction
                  building) across Rust, TypeScript, Swift, and Kotlin, with full ordinary-RPC{' '}
                  <code>CompactWalletStore</code> sync and Mainnet/Devnet submission examples in
                  Rust and TypeScript.
                </p>
                <ul className={styles.dashList}>
                  <li><code>ExecViaEscrow</code> (Tag 6) supports any compatible PDA-signing Native SOL, SPL, or Token-2022 Solana program CPI (including lossless partial-fill <code>AUD1RFD1</code> refunds via <code>EXEC_FLAG_REFUND_LEFTOVER</code>, zero-output actions via <code>EXEC_FLAG_ZERO_OUTPUT</code>, direct native SOL legs via <code>EXEC_FLAG_NATIVE_SOL_IN</code> / <code>EXEC_EXT_FLAG_NATIVE_SOL_OUT</code>, separate <code>TransferHook</code> accounts via <code>EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS</code>, and input/output gateway fees via <code>EXEC_FLAG_FEE_ON_OUTPUT</code>) with strict pre/post escrow integrity checks.</li>
                  <li>In v1.7.0 source on <code>main</code> (pending the Mainnet v1.7.0 program upgrade; Mainnet Pool #0 currently runs {AUDREN.deployedReleaseTag}), Solana programs can CPI directly into Audren via the zero-allocation <code>#![no_std]</code> <code>audren-cpi</code> crate using <code>Deposit</code> flags <code>DEPOSIT_FLAG_SEPARATE_RENT_PAYER</code> (<code>0x10</code>, enabling 0-lamport PDA depositors) and <code>DEPOSIT_FLAG_DYNAMIC_MEMO</code> (<code>0x20</code>, stamping net post-fee amounts on-chain into <code>AUD1DYN1</code> memos), and anyone can permanently anchor live roots via permissionless <code>ArchiveRoot</code> (Tag 10, 64 B <code>AUD1CP01</code> <code>RootCheckpoint</code>) for durable Mode 3 holdings proofs.</li>
                  <li>TypeScript apps on v1.7.0 source (awaiting npm publish; live npm latest is <code>@audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code>) get zero-boilerplate browser proving via <code>@audren-xyz/sdk/worker</code>, fast tip sync via <code>scanRecentNotesTip</code>, proactive <code>planProactiveOpenPages</code> lookahead, and pending-spend exclusion via <code>excludeNullifiers</code>. Runtime-agnostic gateway embedding is available from source in <code>audren-xyz/gateway/packages/gateway-core/</code> (<code>@audren-xyz/gateway-core</code>, pending npm publish).</li>
                  <li>Self-paying <code>Transact</code> (Tag 5) supports atomic <code>WITHDRAW_FLAG_UNWRAP_WSOL</code> to fund 0-SOL wallets or session keypairs (plus up to 4 parallel 2 → 1 merges per Solana Transaction v1 via direct Transaction v1 self-pay or on Gateways with FVK, free, or offchain batch-private support), paired with unified zero-dust <code>Deposit(DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT)</code> sweeps.</li>
                  <li>All four example suites import the official SDKs directly with zero duplicated cryptography.</li>
                </ul>
                <div className={styles.cellFoot}>
                  <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Explore audren-xyz/examples <ArrowUpRight size={13} />
                  </a>
                  <Link href="/demo" className={styles.textLink}>
                    Try the live app <ArrowRight size={13} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Checklist</span>
                <h3>Read before integrating</h3>
                <p className={styles.cellLead}>
                  Audren verifies proofs under the Hermez Perpetual Powers of Tau (54 contributions plus a beacon) plus
                  a BGM17 Phase-2 ceremony that so far has only Audren’s two contributions (
                  <code>ceremony/transcript.json</code>), and remains pre-audit with mutable upgrade authority pending independent security
                  review.
                </p>
                <ul className={styles.dashList}>
                  <li>Persist <code>CompactWalletStore</code> locally (IndexedDB / mobile disk) with an optional birthday slot so recovery skips pages closed before the wallet existed.</li>
                  <li>Back up the encrypted 32-byte master seed (PBKDF2-SHA256 600k + AES-256-GCM); lost spend keys cannot be recovered by any operator, and portable backups preserve access across future Solana PQ wallet migrations.</li>
                  <li>Use v1.6.0 post-quantum symmetric self-memos (<code>encryptSelfNoteMemo</code> / <code>prepareDynamicSelfNoteMemo</code>) for all self-owned deposits, change, swap outputs, and refunds, keep default <code>strict</code> <code>nk</code>-keyed HRW decoys enabled, and wire <code>VaultGuard</code> / <code>PoolGuardian</code> / <code>TripSoundnessCanary</code> handling per <code>docs/CRYPTOGRAPHIC_RESPONSE.md</code>.</li>
                  <li>Surface clear UX notices that deposits, withdrawals, DeFi CPI legs, and session wallet positions remain public on Solana.</li>
                  <li>Fetch <code>GlobalRootHistory</code> via <code>fetchGlobalRootHistory({'{'} poolId: 0, rpcUrl, requiredNotes: notes {'}'})</code> (finalized-first with confirmed fallback for instant spendability upon confirmation, target ~150ms under Alpenglow; or call <code>selectRootSnapshotForNotes</code> on decoded history), and prepend <code>buildAutoOpenPageInstructions</code> on direct transactions with calibrated tight CU limits.</li>
                  <li>Gateways (<code>audren-gateway/v1</code>) are strictly optional: submit via Direct Self-Pay, fund a one-time burner wallet (from an external SOL source or a one-time <code>WITHDRAW_FLAG_UNWRAP_WSOL</code> withdrawal paid by an already-funded wallet or Gateway) for subsequent zero-gateway spends, or deploy your own Gateway with custom monetization and compliance hooks.</li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/gateways" className={styles.textLink}>
                    Operate a Gateway <ArrowRight size={13} />
                  </Link>
                  <Link href="/architecture" className={styles.textLink}>
                    Protocol specification <ArrowRight size={13} />
                  </Link>
                  <Link href="/architecture#quantum-readiness" className={styles.textLink}>
                    Quantum readiness <ArrowRight size={13} />
                  </Link>
                  <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Post-Quantum Security Guide <ArrowUpRight size={13} />
                  </a>
                  <Link href="/compare" className={styles.textLink}>
                    Privacy comparison <ArrowRight size={13} />
                  </Link>
                  <Link href="/faq" className={styles.textLink}>
                    FAQ <ArrowRight size={13} />
                  </Link>
                  <a href="/llms-full.txt" className={styles.textLink}>
                    AI agent handbook (llms-full.txt) <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Inspect the on-chain specification.</h2>
              <p>
                Exact fixed ≤10 KiB account layouts, 17,861-R1CS BN254 Groth16 constraints, and
                measured sBPFv3 Compute Units.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/architecture" className="btn-paper">
                Protocol specification
              </Link>
              <a href={AUDREN.githubCore} target="_blank" rel="noreferrer" className={styles.closingLink}>
                Apache-2.0 source <ArrowUpRight size={15} />
              </a>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="developers" />
    </div>
  )
}
