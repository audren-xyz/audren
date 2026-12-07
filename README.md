<p>
  <a href="https://audren.xyz">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/brand/audren-wordmark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="assets/brand/audren-wordmark-light.svg" />
      <img alt="Audren — Private money on Solana" src="assets/brand/audren-wordmark-light.svg" height="52" />
    </picture>
  </a>
</p>

<p>
  <a href="https://github.com/audren-xyz/audren/actions/workflows/ci.yml"><img src="https://github.com/audren-xyz/audren/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/audren-xyz/audren/releases/tag/v1.7.0"><img src="https://img.shields.io/badge/Mainnet-v1.7.0-121210" alt="Mainnet Release v1.7.0" /></a>
  <a href="https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/verified-build"><img src="https://img.shields.io/badge/Solana%20Verified%20Build-sBPFv3-184433" alt="Solana Verified Build" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-434039" alt="Apache-2.0 License" /></a>
  <a href="https://audren.xyz"><img src="https://img.shields.io/badge/app-audren.xyz-C83E2B" alt="audren.xyz" /></a>
</p>

**Private payments, live shielded DeFi, and zero-knowledge proofs of holdings on Solana.**

Audren is an open-source, self-custodial, zero-indexer privacy protocol on Solana (`Program ID: AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`). Native SOL, Classic SPL tokens, and transferable Token-2022 mints share one unified Multi-Asset Shielded Pool with no wrapper tokens, no protocol fee, and instant spendability on confirmation (zero background cranks).

- **Private Payments, Payment URIs & Portable PQ Bearer Links (`audren-bearer/v1`):** Send SOL, USDC, or supported Solana tokens to reusable `aud1...` stealth addresses (or isolated HD sub-accounts) with hidden sender (when relayed), recipient, token, amount, and an AEAD-encrypted `14 B` memo/invoice reference (`payment_id`). Publish one static `aud1...` address and `audren:` payment URI across all 4 SDKs for private merchant checkout, P2P notes, or payroll reconciliation with a read-only Mode 2 `FullViewingKey` (`store.notesByPaymentId`), while Mode 1 `SelectiveDisclosureProof` receipts prove exact amount and mint against `SubtreePage` without exposing private memo text. To pay someone who does not yet have a wallet, `aud1...` address, or SOL, send a self-custodial **`audb1...` portable bearer link** (`audren:claim#audb1...` or `https://<app>/claim#audb1...`, `#fragment`-only transport, PQ symmetric `nk`-keyed ChaCha20-Poly1305 static memos and `nk`-derived `AUD1DYN1` dynamic deposit XOR masks with zero recipient X25519 HNDL, deterministic HRW decoy inspection, and 0-SOL claims via `Transact` or `ExecViaEscrow` + `EXEC_FLAG_FEE_ON_OUTPUT`).
- **Live Composable Solana DeFi:** Run 1-transaction swaps (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute via `AudrenSwapRouter`), Kamino Lending, Kamino Yield Vaults, JitoSOL, and JLP through isolated `ExecViaEscrow` (`Tag 6`) PDAs, or fund zero-dust session wallets for stateful borrowing and perps.
- **Mode 3 Live ZK Proofs of Holdings & Portfolios (`>= X` or Token Ownership):** Prove live, currently-unspent ownership of a disclosed token (`>= 1` unit, exact balance hidden), a minimum threshold (`>= 20 SOL`, `>= 300 USDC`), or a multi-asset portfolio (`provePortfolioHoldings` / `verifyPortfolioHoldings`) under one challenge—plus 1-call `proveHoldingsForGateway` VIP auto-discovery—with zero on-chain tx, zero Solana transaction fees, and **pure-JS verification (~30 ms, zero WASM)** + 1 batched Solana RPC call.
- **Self-Custodial & Zero Lock-In:** Local `192 B` BN254 Groth16 proofs (`17,861` R1CS, inline `GlobalRootHistory` `AUD1RT01`), ordinary Solana RPC sync (`CompactWalletStore`), and strictly optional [`audren-gateway/v1`](https://github.com/audren-xyz/gateway) fee payers.

## Mode 3: Live ZK Proof of Holdings (`audren-balance-proof/v1`)

Prove you hold an asset or meet a minimum threshold (for VIP/fee-exempt gateways, OTC/credit checks, token-gated communities, or proof of reserves) without revealing your wallet, exact balance, deposit history, or other assets:

```ts
import { AudrenGatewayClient, WSOL_MINT, generateBalanceProofChallenge, verifyHoldings } from '@audren-xyz/sdk';
import { proveHoldings } from '@audren-xyz/sdk/prover';

const challenge = generateBalanceProofChallenge();

// 1. Prover (browser/mobile/CLI): prove >= 20 SOL (or omit minThreshold for token ownership >= 1, amount hidden)
const { header } = await proveHoldings(prover, {
  keys, store, rpcUrl: process.env.SOLANA_RPC_URL!,
  mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge,
});

// 2. Verifier (server/browser/Cloudflare Worker — zero WASM, 1 Solana RPC call)
const verified = await verifyHoldings(
  header,
  { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge, requireExpiry: true },
  { rpcUrl: process.env.SOLANA_RPC_URL! },
);

// 3. Optional: pass directly to any Mode 3-gated Audren Gateway
const gateway = new AudrenGatewayClient('https://gateway.myapp.com', { holdingsProof: header });
```

## Privacy, ceremony, and accounting boundaries

- **Groth16 Ceremony & Pre-audit Status:** Audren's `vk_id = 0` parameters are derived from the official Hermez Perpetual Powers of Tau (`powersOfTau28_hez_final_15.ptau`, **54 public contributions plus a beacon**) plus Audren's verifiable BGM17 Phase-2 ceremony (`ceremony/transcript.json`, two Audren-generated contributions + live drand Quicknet `#34194203` & Solana Mainnet finalized slot `472705896` blockhash beacon, SHA-256 `2b22603e...7ee4`). Until an independent contributor joins, Phase-2 soundness relies on Audren having destroyed its contribution secrets. Additional independent Phase-2 contributions remain open via [`ceremony/README.md`](ceremony/README.md) (a new contribution takes effect only when a program upgrade adopts its verifying key), and no independent third-party security audit has been published yet. The BPF upgrade authority stays mutable during pre-audit releases; any decision to revoke it will be announced separately.
- **Public boundaries:** Unified deposits (`Tag 3 Deposit`), public withdrawals (`Tag 5 Transact` with `ASSET_MODE_PUBLIC`), external DeFi CPI calls (`Tag 6 ExecViaEscrow`), and stateful positions opened by deterministic session wallets (`DefiSessionKeypair`) are public boundaries on Solana. Cryptographic proofs enforce global pool unlinkability within the active note set; timing, amount matching, asset choice, and network metadata remain operational factors.
- **Permissionless optional gateways (`audren-gateway/v1`):** Using any Gateway is strictly optional. Users can submit directly with their own wallet, fund a one-time burner wallet (from an external SOL source or a one-time `WITHDRAW_FLAG_UNWRAP_WSOL` withdrawal paid by an already-funded wallet or Gateway) to pay Solana transaction fees, priority fees, and rent on subsequent transactions with zero gateway involvement, or route through any operator's Audren Gateway ([`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) · [`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)) with custom fee schedules, authentication, and opt-in compliance middlewares. Gateways hold no user spend or viewing keys, relay only `Transact` (`Tag 5`) and `ExecViaEscrow` (`Tag 6`) spends (auto-prepending idempotent `OpenPage` `Tag 2` pre-instructions inline on rollover or `>= 90%` lookahead with zero background cranks), and observe IP/request metadata and the fee token. Direct submission exposes its fee payer. See [`ARCHITECTURE.md`](ARCHITECTURE.md#5-privacy-boundaries-and-effective-anonymity).
- **Post-Quantum Security & Cryptographic Resilience (`v1.7.0` / SDK `v1.7.4`):** Note ownership (`spend_sk`, `spend_pk = Poseidon2`, `nk = Poseidon2`), stealth owners, commitments, nullifiers, and the Depth-20 Merkle tree are already 100% hash-based (zero ECC spend keys); static self-owned deposits, change, and `audren-bearer/v1` (`audb1...`) portable bearer memos use symmetric `nk`-keyed ChaCha20-Poly1305 (`encryptSelfNoteMemo` / `prepareBearerNote`, confidentiality independent of recipient X25519 ECDH; dynamic swap outputs, partial-fill refunds, and `0x20` dynamic deposits via `prepareDynamicSelfNoteMemo` / `prepareDynamicBearerDeposit` use `nk`-derived `AUD1DYN1`/`AUD1RFD1` XOR masks stamped on-chain); strict HRW RPC decoys and Web Vault IndexedDB caches (`nk-v2` AES-256-GCM) are hash/symmetric; past `192 B` Groth16 proofs satisfy formal zero-knowledge relative to public transaction fields with fresh unpredictable 32-byte CSPRNG proving randomness (expanded via ChaCha20 for 128-bit post-quantum seed security, leaking no witness secrets beyond the public statement); and all 4 hosted domains enforce Minimum TLS Version `1.3` with hybrid post-quantum `X25519MLKEM768` preferred for supporting clients (classical `X25519` TLS 1.3 fallback permitted for legacy clients; IETF RFC 10024, `TLS 1.2` `kRSA` disabled, `Always Use HTTPS` enabled) over Let's Encrypt `YE2` `P-384` CA chains (clearing Chrome's March 15, 2027 `P-256` CA distrust deadline). Classical boundaries remain on BN254 Groth16 soundness, third-party recipient X25519 memos (confidentiality only, never spend authority), automated Cloudflare edge leaf keys (90-day `ECDSA P-256` until Cloudflare rolls out `P-384` / Merkle Tree Certificates), and Solana L1 `Ed25519` signatures — guarded on-chain by 7 active Mainnet `VaultGuard` outflow rate caps on configured mints, escalation-only `PoolGuardian`, 1-tx `PAUSE_HARD_FREEZE = 2`, and permissionless `TripSoundnessCanary` (`Tag 9`), preserving a hash-based Merkle recovery path (from an authenticated pre-break snapshot, spent nullifier set, and available collateral) into a future post-quantum Audren v2. Read the continuously reviewed [Post-Quantum Security & Cryptographic Response Guide (`docs/CRYPTOGRAPHIC_RESPONSE.md`)](docs/CRYPTOGRAPHIC_RESPONSE.md) for user/institutional checklists, Solana L1 vs. Audren roadmap, operator playbooks, and primary-source updates.

## Audren Ecosystem Repositories

| Repository | Purpose |
|---|---|
| **[`audren-xyz/audren`](https://github.com/audren-xyz/audren)** *(this repo)* | Core `#![no_std]` sBPFv3 Solana program (`program/`), BN254 Groth16 circuit & WASM prover, Codama & Anchor IDLs, 4 official Apache-2.0 SDKs (`Rust`, published npm [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk), `Swift iOS/macOS`, `Kotlin Android/JVM`), and `audren.xyz` web app + `/gateways/` policy builder |
| **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)** | Standalone, non-opinionated **Audren Gateway v1** (`audren-gateway/v1`) spec & OpenAPI 3.1 contract, 1-click Cloudflare Workers reference implementation (`4` fee models, `4` opt-in compliance/auth/audit hooks, `6` operator recipes), 24-check conformance CLI (`@audren-xyz/gateway-conformance`), and signed OFAC screening publisher (`@audren-xyz/gateway-screening-publisher`) |
| **[`audren-xyz/examples`](https://github.com/audren-xyz/examples)** | Runnable 6-building-block examples across Rust, TypeScript (`@audren-xyz/sdk` + `AudrenSwapRouter`), Swift, and Kotlin verified for byte-for-byte canonical stdout parity in CI |

## How Audren fits together

```text
  Rust / TypeScript (WASM) / Swift (iOS) / Kotlin (Android) SDK
    │  1. Syncs SubtreePage, MemoPage (10,240 B, 96 memos) & NullifierPage via ordinary Solana RPC
    │  2. Persists CompactWalletStore locally (freezes 384 B intra-subtree siblings; discards raw pages)
    │  3. Selects dual-ring GlobalRootHistory snapshot (`finalized`-first, `confirmed`-fallback) & proves 192 B Groth16 locally
    ▼
  Optional Pluggable Audren Gateway (`audren-xyz/gateway`, `audren.xyz/gateways`)
    │  4a. Relayed: auto-prepends idempotent OpenPage & submits single Solana Transaction v1 (`0x81`, <= 4,096 B)
    │  4b. Zero-Gateway (Direct Self-Pay or funded burner wallet): submits v0 (`<= 1,232 B` w/ ALT) or v1 directly via RPC
    ▼
  Audren sBPFv3 Program (`program/`, AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3)
       • `#![no_std]` Pinocchio 0.12.0 (SIMD-0449 `program_entrypoint_with_r2!`) zero-copy entrypoint & disjoint SBF heap arenas
       • Verifies 192 B BN254 Groth16 via `groth16-solana` + `alt_bn128` syscall (`~116k–217k` CU; tight budgets `165k–255k` CU, `295k` T22 Hook)
       • Inline `GlobalRootHistory` (`AUD1RT01`, 10,216 B): 128-entry recent ring (64–128 active slots) + 89-entry stable epoch ring (instant spendability on confirmation, target `~150ms` under Alpenglow, 0 cranks)
       • 16-lane-capable 4-ary Poseidon Merkle tree (4 active lanes on Pool #0, expanding sequentially up to 16)
       • Unified canonical `vault_auth` ATAs (SOL=WSOL), NullifierPDA + NullifierPage, ExecViaEscrow firewall & atomic WSOL unwrap
```

## Official SDKs (4 Languages, 1 Shared Conformance Spec) + `#![no_std]` Program CPI

All four official Audren SDKs follow a **2-tier unopinionated architecture** — deterministic low-level protocol primitives (`keys, Bech32m aud1... addresses & audren: payment URIs`, `audren-bearer/v1 PQ portable bearer notes (audb1...)`, `15 PDAs & zero-copy decoders`, `GlobalRootHistory` snapshot selection, `auto-OpenPage` planning & tight CU helpers, `BN254 Groth16 prover & 11 instruction builders`, and `Mode 1 receipts, Mode 2 FVK & Mode 3 live ZK holdings proofs`) paired with opt-in wallet/DeFi planners (`selectInputNotes` / `planMultiNoteSpend` coin selection & multi-note consolidation with `excludeNullifiers`, `AudrenSwapRouter` + `discoverIntermediateEscrowAtas`) without imposing a fixed wallet UX, RPC vendor, or gateway — and are verified byte-for-byte in CI against [`spec/test-vectors.json`](spec/test-vectors.json). External Solana programs can CPI directly into Audren via the zero-allocation `#![no_std]` [`crates/audren-cpi/`](crates/audren-cpi/README.md) crate (`Deposit` `0x10 SEPARATE_RENT_PAYER` & `0x20 DYNAMIC_MEMO`, `OpenPage`, `Transact` Tag 5, `ArchiveRoot` Tag 10). Rust and TypeScript additionally ship the full batched ordinary-RPC `CompactWalletStore` sync engine & `nk`-rooted Rendezvous (HRW) decoy-padded Merkle witness builder; TypeScript (`@audren-xyz/sdk@1.7.4` live on npm) also ships the pure-JS `@noble/curves/bn254` Mode 3 holdings verifier (zero WASM, with `RootCheckpoint` support), `@audren-xyz/sdk/worker` browser prover client, `scanRecentNotesTip`, `planProactiveOpenPages`, HTTP `AudrenGatewayClient`, and Solana Transaction v1 (`0x81`) compiler, while Swift and Kotlin expose `118` zero-panic UniFFI exports — including `isValidAudrenAddress`, `audren:` payment URIs, `audren-bearer/v1` portable PQ bearer notes, offline `CompactWalletStore` lane/subroot/nullifier ingestion, pruning, summaries, and witness extraction, 1-call store JoinSplit proving (`compactStoreProveJoinsplitFfi`) alongside prepared `4,611 B` witness proving, 1-call Mode 3 store proving, and multi-asset portfolio verification:

| Language | Package Path | Engine | Target Runtime | Local Proof Speed (`17,861` R1CS) |
|---|---|---|---|---|
| **Rust** | [`crates/client/`](crates/client/README.md) | Native `audren-circuits` (`ark-groth16`) | Services, CLIs, bots, validators | ~90–140 ms |
| **Rust Program CPI** | [`crates/audren-cpi/`](crates/audren-cpi/README.md) | `#![no_std]` zero-alloc wire encoders + Pinocchio CPI | Solana sBPFv3 programs | N/A (`Deposit` / `OpenPage` / `Transact` / `ArchiveRoot`) |
| **TypeScript** | [`packages/sdk/`](packages/sdk/README.md) (`@audren-xyz/sdk@1.7.4` + `/prover` + `/worker` + `/idl`) | Zero-WASM pure-TS Poseidon core + `audren_circuits.wasm` (`2.4 MB`) | Browsers, Node 22+, Cloudflare Workers | ~2.0 s |
| **Swift (iOS / macOS)** | [`packages/swift/`](packages/swift/README.md) (`AudrenSDK`) | UniFFI (`118` exports) over `crates/audren-ffi` (`audren-client`) | iOS 15+, macOS 13+ (`XCFramework` / SwiftPM) | ~120 ms |
| **Kotlin (Android / JVM)** | [`packages/kotlin/`](packages/kotlin/README.md) (`xyz.audren.sdk`) | UniFFI + JNA (`118` exports) over `crates/audren-ffi` (`audren-client`) | Android API 24+ (`jniLibs`), JVM 21+ | ~120 ms |

Runnable examples for all 4 languages live in [`audren-xyz/examples`](https://github.com/audren-xyz/examples).

## Repository layout

```text
program/                On-chain sBPFv3 Solana program (#![no_std], pinocchio 0.12.0, groth16-solana; see program/AGENTS.md)
crates/audren-core/     #![no_std] account layouts, 15 PDA seeds, 11 tags, tight CU budgets & 34 AudrenError codes
crates/audren-cpi/      #![no_std] zero-alloc wire encoders & Pinocchio CPI wrappers for Solana programs
crates/audren-circuits/ BN254 Groth16 JoinSplit4AryCircuit (17,861 R1CS), VK codegen, ceremony CLI & wasm32 prover
crates/client/          Rust SDK (prover, CompactWalletStore, RPC scanner, Mode 3 holdings, audren-bearer/v1, ExecViaEscrow, 25 LiteSVM E2E suites)
crates/audren-ffi/      UniFFI native FFI layer (118 zero-panic exports) backing Swift & Kotlin + cross-SDK LiteSVM harness
packages/sdk/           TypeScript SDK (@audren-xyz/sdk zero-WASM core + /idl + /prover WASM prover + /worker browser client; see packages/sdk/AGENTS.md)
packages/swift/         Swift SDK (AudrenSDK SwiftPM package + iOS XCFramework; see packages/swift/AGENTS.md)
packages/kotlin/        Kotlin SDK (xyz.audren.sdk Gradle/JVM + Android jniLibs; see packages/kotlin/AGENTS.md)
ceremony/               Verifiable BGM17 Phase-2 transcript (`transcript.json`), open `vk_id = 1` ceremony runbook & verification guide
spec/                   Canonical cross-language conformance vectors (`spec/test-vectors.json`)
idl/                    Published Codama v1.8.0 & Anchor v0.30+ IDLs, `security.json`, generator & zero-drift verifier
apps/relay/             Bundled multi-cluster Cloudflare Worker relayer (standalone operators clone audren-xyz/gateway; see apps/relay/AGENTS.md)
apps/web/               Next.js 16 + Cloudflare Worker landing page, /gateways/ builder, Wallet Vault & WASM Sandbox (see apps/web/AGENTS.md)
tests/mock-router/      Isolated Pinocchio sBPFv3 mock router for adversarial ExecViaEscrow tests
tests/mock-hook/        Isolated Pinocchio sBPFv3 TransferHook mock for Token-2022 solvency tests
tests/mock-cpi-caller/  Isolated Pinocchio sBPFv3 CPI caller verifying audren-cpi Deposit (0x10/0x20), Transact & ArchiveRoot
scripts/                Deterministic sBPFv3 build helper, cluster upgrade/audit, live E2E & mobile SDK scripts (see scripts/README.md)
assets/brand/           Canonical Audren SVG/PNG logos, README wordmarks, and social preview cards
docs/                   Gateway guide (`DEPLOY_YOUR_OWN_RELAY.md`), deployments (`DEPLOYMENTS.md`), wire stability (`WIRE_STABILITY.md`) & PQ Guide (`CRYPTOGRAPHIC_RESPONSE.md`)
.github/                CI, Production Verification, CD workflows, Dependabot config, and PR/Issue templates
AGENTS.md               Master agent & operations handbook (frozen invariants, WASM/sBPFv3 builds, CI/CD, debugging)
ARCHITECTURE.md         Account byte layouts, BN254 Groth16 equations, and security specification
SECURITY.md             Responsible disclosure policy (`security@audren.xyz`)
CONTRIBUTING.md         Contributor workflow and zero-drift verification checklist
CODE_OF_CONDUCT.md      Community code of conduct
```

## Instruction set (`0x00..=0x0A`)

| Tag | Instruction | Measured CU / Budget | Description |
| --- | --- | --- | --- |
| `0x00` | `InitPool` | `10,433` / `45,000` | Create `PoolState` (`128 B`) and `GlobalRootHistory` (`10,216 B`, `AUD1RT01`), cache `vault_auth` bump, and configure `root_epoch_interval` (`default 32`, `1..=256`) & rent caps |
| `0x01` | `InitLane` | `36,665` / `75,000` | Initialize append lane `0..15` (`LaneTreeState` `1,824 B` + `LaneRentVault` + initial pages); on-chain enforces sequential `lane_id == active_lanes` (`+1` up to `16`; Pool #0 scales `4 -> 8 -> 16` operationally) |
| `0x02` | `OpenPage` | `13,514` / `40,000` | Permissionlessly allocate next `SubtreePage`, `SubtreeRootPage`, `MemoPage`, or `NullifierPage` funded by `LaneRentVault`; auto-prepended inline by wallets & relayers at rollover or `>= 90%` lookahead |
| `0x03` | `Deposit` | `53,971–55,590` / `75,000` (`67,117` / `140,000` T22 Hook) | Unified Native SOL (`DEPOSIT_FLAG_NATIVE_SOL` + atomic `SyncNative` WSOL, optional `DEPOSIT_FLAG_FEE_FROM_AMOUNT`) and SPL / Token-2022 net vault delta solvency + safe `TransferHook` execution + `v1.7.0` CPI flags `0x10 DEPOSIT_FLAG_SEPARATE_RENT_PAYER` & `0x20 DEPOSIT_FLAG_DYNAMIC_MEMO` (`AUD1DYN1`) + inline `GlobalRootHistory` update (`0` ZK proof) |
| `0x04` | `InitRootHistory` | `17,169` (4 lanes) – `41,755` (16 lanes) / `75,000` | Authority-gated one-shot initialization of `GlobalRootHistory` (`10,216 B`, `AUD1RT01`, PDA `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7`) from live active lane roots on existing pools |
| `0x05` | `Transact` | `115,691–121,091` / `165,000` Full Exit; `144,813–217,442` / `255,000` Withdraw (`231,828` / `295,000` T22 Hook); `204,906` / `235,000` Private 2in/3out | 2-in/3-out global MASP private transfer (`ASSET_MODE_PRIVATE`) or public withdrawal (`ASSET_MODE_PUBLIC`, `192 B` Groth16, `WITHDRAW_FLAG_UNWRAP_WSOL`, `PAUSE_SOFT` bypass & read-only `GlobalRootHistory` on `output_mask == 0` full exit, per-mint `VaultGuard` rolling outflow cap) |
| `0x06` | `ExecViaEscrow` | `164,563–237,889` / `285,000` base + router CPI | Protocol-neutral SPL / Token-2022 / Native-SOL DeFi CPI via isolated `escrow` shard (`0..16`) with `EXEC_FLAG_FEE_ON_OUTPUT`, lossless `EXEC_FLAG_REFUND_LEFTOVER` (`AUD1RFD1`), `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_EXT_FLAG_NATIVE_SOL_OUT`, `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`, per-mint `VaultGuard` net outflow check (crediting atomic refunds), inline `GlobalRootHistory` update & `72 B` `AUD1DYN1` dynamic XOR-masked memo |
| `0x07` | `SetPaused` | `< 10,000` / `25,000` *(recommended)* | Tri-state emergency circuit breaker (`PAUSE_OPEN = 0`, `PAUSE_SOFT = 1` keeping 100% full exits open, `PAUSE_HARD_FREEZE = 2` halting all outflows); pool authority or delegated `PoolGuardian` may engage soft/hard pause, only pool authority can unpause |
| `0x08` | `UpdatePool` | `< 10,000` / `25,000` *(recommended)* | Update mutable pool rent caps (`note_rent_fee`, `nf_rent_fee`; `root_epoch_interval` is immutable), 2-step authority transfer (`propose` -> `accept`), permanent authority renouncement (forbidden while paused), `SetGuardian` (`PoolGuardian` `AUD1GD01`), and `SetVaultGuard` (`VaultGuard` `AUD1VG01` per-mint rolling outflow caps) |
| `0x09` | `TripSoundnessCanary` | `81,345` / `165,000` | Permissionless cryptographic circuit breaker: anyone presenting a valid BN254 Groth16 proof for the hash-derived canary sentinel public input (`mask_to_fr_be(SHA256("audren/v1/soundness_canary" || program_id || pool_id_le4 || vk_id_u8))`, which has no known witness) immediately forces `PoolState.paused = PAUSE_HARD_FREEZE (2)` |
| `0x0A` | `ArchiveRoot` | `7,639` standalone (`8,191` CPI) / `35,000` | Permissionless, pause-exempt archival of any live `GlobalRootHistory` `super_root` into a permanent `64 B` `RootCheckpoint` PDA (`AUD1CP01`) with read-only `GlobalRootHistory`, O(1) ring hint + full ring scan fallback, and idempotent no-op re-invocation for durable Mode 3 holdings proofs |

## Quickstart: Verification, Build & Testing

Requires Rust `1.97.1` (`rust-toolchain.toml`), Python `>= 3.11`, Node `22+`, and `pnpm 10` (plus JDK `21` + Gradle `9.7.1` for Kotlin, and macOS 13+ / Swift `5.10` for Swift). See [`AGENTS.md`](AGENTS.md) for the complete operational handbook.

```bash
# 1. Verify IDLs, 4-language SDKs, WASM/PK pins, docs & zero-drift invariants
python3 idl/verify-idl.py

# 2. Rust isolated program manifests, circuits, host workspace & canonical conformance tests
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo test --manifest-path program/Cargo.toml
cargo clippy --manifest-path tests/mock-router/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-hook/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-cpi-caller/Cargo.toml -- -D warnings
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
cargo clippy --workspace --tests -- -D warnings
cargo test -p audren-core
cargo test -p audren-circuits --release
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-ffi --release --test conformance_ffi

# 3. TypeScript SDK (local dist/ required by cross_sdk_litesvm & cluster scripts)
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test

# 4. Privacy Relayer & Web App (consume published @audren-xyz/sdk from npm)
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web check && pnpm --dir apps/web e2e:audit

# 5. Mobile SDKs (bindings are already committed; build native libaudren_ffi only)
cargo build -p audren-ffi --release
(cd packages/swift && swift test)     # macOS 13+ / Swift 5.10
(cd packages/kotlin && gradle test)   # JDK 21 + Gradle 9.7.1 (no wrapper)

# 6. Deterministic sBPFv3 ELFs & full LiteSVM + Cross-SDK suites (requires packages/sdk built in step 3)
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
