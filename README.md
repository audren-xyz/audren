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
  <a href="https://github.com/audren-xyz/audren/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Protocol-v2.0.0-121210" alt="Protocol v2.0.0" /></a>
  <a href="https://explorer.solana.com/address/AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3/verified-build"><img src="https://img.shields.io/badge/Solana%20Verified%20Build-sBPFv3-184433" alt="Solana Verified Build" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-434039" alt="Apache-2.0 License" /></a>
  <a href="https://audren.xyz"><img src="https://img.shields.io/badge/app-audren.xyz-C83E2B" alt="audren.xyz" /></a>
</p>

**Private payments, live shielded DeFi, and zero-knowledge proofs of holdings on Solana.**

Audren v2 (`v2.0.0`, `PROTOCOL_VERSION = 2`) is an open-source, self-custodial, zero-indexer privacy protocol on Solana (`Program ID: AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`). Native SOL, Classic SPL tokens, and transferable Token-2022 mints share one unified Multi-Asset Shielded Pool with zero wrapper tokens, zero protocol fee, instant spendability on confirmation, and **zero BN254** across every production crate, binary, SDK, and production lockfile (`program/Cargo.lock`, `packages/sdk/pnpm-lock.yaml`; note root workspace `Cargo.lock` includes `ark-bn254` strictly as a transitive `litesvm` dev-test runtime dependency).

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

- **1-Tx Hybrid Post-Quantum Payments, Dual Addresses & Portable Bearer Links (`audren-bearer/v2`):** Send SOL, USDC, or supported Solana tokens in a single Solana Transaction v1 (`0x81`, `<= 4,096 B`) using hybrid post-quantum **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768` + `X25519`) third-party envelopes archived into `KemEnvelopePage` (`AUDQKM01`), plus optional constant-shape dummy capsule padding (`encryptSelfChangeWithXWingPadding`). Share either a compact `aud1...` address backed by on-chain `KemKeyRegistry` (`0x13 RegisterKemKey`) or a full zero-RPC `audpq1...` address carrying the `1,216 B` X-Wing public key directly. For recipients without a wallet or SOL, send a self-custodial `#audb1...` portable bearer link with PQ-symmetric memos (`#fragment`-only transport, PQ symmetric `nk` memos, 0-SOL claims via `Transact` or `ExecViaEscrow` + `EXEC_FLAG_FEE_ON_OUTPUT`).
- **Live Composable Solana DeFi (`ExecViaEscrow` `0x15`):** Run 1-transaction swaps (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute via `AudrenSwapRouter`), Kamino Lending, Kamino Yield Vaults, JitoSOL, and JLP through isolated sharded escrow PDAs with lossless `EXEC_FLAG_REFUND_LEFTOVER` (`AUDQRFD1`), Token-2022 `TransferHook` separation, or zero-dust deterministic session wallets.
- **Mode 3 Live ZK Proofs of Holdings & Portfolios (`audren-balance-proof/v2`):** Prove live, currently-unspent ownership (`>= 1` unit, exact balance hidden), a minimum threshold (`>= 20 SOL`, `>= 300 USDC`), or a multi-asset portfolio under one challenge (up to 8 subproofs, `<= 16,384 B` header) with zero on-chain transaction, pure-JS BLS12-381 verification (`@noble/curves/bls12-381`, zero WASM), retired-VK fail-closed rejection, and 1 batched Solana RPC call (supporting permanent `ArchiveRoot` `RootCheckpoint` PDAs).
- **Zero-BN254 Unified `H = 26` Forest & Interim Curve Discipline:** Local `192 B` **BLS12-381** Groth16 proofs (`27,166` R1CS, `2^15` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars via Solana `SIMD-0388`), HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, unified `H = 26` Regular Redundant Binary Forest (`100,663,295` bundle capacity, zero lane fragmentation), incremental `A_global` + CoW `stable_peaks`, parallel 4-ary depth-14 `SHA-256` frontier archived in `128 B` `RootCheckpoint` (`AUDQCP01`), per-mint `VaultGuard` rolling caps, selective on-chain timelock, tested in-place `RotateVk` (`0x17` action `9`), escalation-only `PoolGuardian`, and permissionless provably unsatisfiable `TripSoundnessCanary` (`0x18`).

## Mode 3: Live ZK Proof of Holdings (`audren-balance-proof/v2`)

```ts
import {
  AudrenGatewayClient,
  WSOL_MINT,
  decodeBalanceProofHeader,
  encodeBalanceProofHeader,
  verifyThresholdBalanceProofEndToEnd,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const challenge = crypto.getRandomValues(new Uint8Array(32));
const prover = await AudrenWasmProver.init();

// 1. Prover (browser/mobile/CLI): prove >= 20 SOL (or 1n for >= 1 ownership)
const proof = prover.proveThresholdBalanceFromStore({
  keys, store, treeRaw, rootHistory,
  mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge,
  expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
});
const header = encodeBalanceProofHeader(proof);

// 2. Verifier (server/browser/Cloudflare Worker — pure JS BLS12-381, zero WASM, 1 RPC call)
const verified = await verifyThresholdBalanceProofEndToEnd({
  rpcUrl: process.env.SOLANA_RPC_URL!,
  proof: decodeBalanceProofHeader(header),
  expect: { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge, requireExpiry: true },
});

// 3. Optional: pass directly to any Mode 3-gated Audren Gateway
const gateway = new AudrenGatewayClient('https://gateway.myapp.com', { holdingsProof: header });
```

## Privacy, ceremony, and cryptographic boundaries

- **Radical Cryptographic Honesty:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. `BLS12-381` is treated explicitly as an interim classical curve bounded by per-mint `VaultGuard` rolling outflow caps, selective timelock, escalation-only `PoolGuardian`, tested in-place `RotateVk`, permissionless provably unsatisfiable `TripSoundnessCanary`, and pause-exempt `ArchiveRoot` `SHA-256` checkpoints until Solana L1 supports single-transaction post-quantum proof verification and Native Recovery Keys (targeted Q1 2027). Read the continuously reviewed [Post-Quantum Security & Cryptographic Response Guide (`docs/CRYPTOGRAPHIC_RESPONSE.md`)](docs/CRYPTOGRAPHIC_RESPONSE.md).
- **BLS12-381 Ceremony & Pre-audit Status:** `vk_id = 0` is derived from the official **Zcash Powers of Tau** (`phase1radix2m15`, 87 public contributors + #88 Bitcoin beacon, SHA-256 `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933`) plus Audren's verifiable BGM17 Phase-2 ceremony (`ceremony/transcript.json`, 3 contributions + live drand Quicknet `#34658371` & Solana Mainnet finalized slot `479205145` beacon). Because the initial `vk_id = 0` Phase-2 contributions ran inside the Audren release environment, Phase-2 toxic-waste security relies on Audren having destroyed those contribution secrets until an independent multi-party community ceremony is adopted in place via timelocked `UpdatePool(RotateVk)` (`ceremony/README.md`). No independent third-party audit has been published yet; the Solana BPF Loader program upgrade authority stays mutable under the direct operator keypair (planned for hardware multisig, NOT timelocked by Solana's BPF Loader), while `PoolState` admin actions enforce selective on-chain timelocks.
- **Public boundaries & optional gateways (`audren-gateway/v1`):** Deposits (`0x12`), public withdrawals (`0x14` `ASSET_MODE_PUBLIC`), external DeFi CPI calls (`0x15`), and deterministic session wallets (`DefiSessionKeypair`) are observable on Solana. Using any Gateway is strictly optional — users can submit directly with Transaction v1 (`0x81`) self-pay or route through any operator's Gateway ([`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)). See [`ARCHITECTURE.md`](ARCHITECTURE.md#5-privacy-boundaries-and-effective-anonymity).

## Audren Ecosystem Repositories

| Repository | Purpose |
|---|---|
| **[`audren-xyz/audren`](https://github.com/audren-xyz/audren)** *(this repo)* | Core `#![no_std]` sBPFv3 Solana program (`program/`), BLS12-381 Groth16 circuit & WASM prover, Codama & Anchor IDLs, Artifact-Level Zero-BN254 CI Gate, 4 official Apache-2.0 SDKs (`Rust`, [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk), `Swift`, `Kotlin`), and `audren.xyz` web app + `/gateways/` policy builder |
| **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)** | Standalone, non-opinionated **Audren Gateway v1** (`audren-gateway/v1`) spec, Cloudflare Workers reference implementation (`@audren-xyz/gateway-core@2.0.0`), 24-check conformance CLI (`@audren-xyz/gateway-conformance`), and signed OFAC screening publisher |
| **[`audren-xyz/examples`](https://github.com/audren-xyz/examples)** | Runnable examples across Rust, TypeScript (`@audren-xyz/sdk` + `AudrenSwapRouter`), Swift, and Kotlin verified in CI |

## Official SDKs (4 Languages, 1 Shared Conformance Spec) + `#![no_std]` Program CPI

All four official Audren SDKs share a 2-tier unopinionated design verified byte-for-byte against [`spec/test-vectors.json`](spec/test-vectors.json) (`audren-test-vectors/v2`), including all 3 official IETF `draft-connolly-cfrg-xwing-kem-11` KATs:

| Language | Package Path | Engine | Target Runtime | Local Proof Speed (`27,166` R1CS BLS12-381) |
|---|---|---|---|---|
| **Rust** | [`crates/client/`](crates/client/README.md) | Native `audren-circuits` (`ark-groth16` BLS12-381) | Services, CLIs, bots | ~150–250 ms *(measured)* |
| **Rust Program CPI** | [`crates/audren-cpi/`](crates/audren-cpi/README.md) | `#![no_std]` zero-alloc wire encoders + Pinocchio CPI | Solana sBPFv3 programs | N/A (`Deposit` / `OpenPage` / `Transact` / `ArchiveRoot`) |
| **TypeScript** | [`packages/sdk/`](packages/sdk/README.md) (`@audren-xyz/sdk@2.0.0` + `/prover` + `/worker` + `/idl`) | Zero-WASM pure-TS Poseidon2 + X-Wing + `audren_circuits.wasm` (`880 KiB`) + `.upk` | Browsers, Node 22+, Cloudflare Workers | ~3.7 s warm / 104.6 MiB linear mem *(measured)* |
| **Swift (iOS / macOS)** | [`packages/swift/`](packages/swift/README.md) (`AudrenSDK`) | UniFFI (`124` zero-panic exports) over `crates/audren-ffi` | iOS 15+, macOS 13+ | Native Rust speed |
| **Kotlin (Android / JVM)** | [`packages/kotlin/`](packages/kotlin/README.md) (`xyz.audren.sdk`) | UniFFI + JNA (`124` zero-panic exports) over `crates/audren-ffi` | Android API 24+, JVM 21+ | Native Rust speed |

## Instruction set (`0x10..=0x19`)

Legacy v1 tags `0x00..=0x0A` fail closed with `InvalidInstruction (6000)`.

| Tag | Instruction | Description |
| :-: | --- | --- |
| `0x10` | `InitPool` | Create `PoolState` (`AUDQPL01`), `RentVault`, `TreeState` (`H = 26` forest), `GlobalRootHistory` (`AUDQRT01`), and initial page `0`s with separate `payer` and `authority` |
| `0x11` | `OpenPage` | Idempotent `RentVault`-funded allocation for `BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, or `NullifierPage` |
| `0x12` | `Deposit` | Unified Native SOL (`SyncNative`) / SPL / Token-2022 deposit with optional `1,120 B` X-Wing capsule (`0x40`), `SEPARATE_RENT_PAYER` (`0x10`), and `DYNAMIC_MEMO` (`0x20`, `AUDQDYN1`) |
| `0x13` | `RegisterKemKey` | Permissionless on-chain registration of a `1,216 B` X-Wing public key in `KemKeyRegistry` (`AUDQKR01`, `1,248 B`) |
| `0x14` | `Transact` | 2-in/3-out `192 B` BLS12-381 Groth16 private transfer (0/1/2 X-Wing capsules in 1 Tx v1), public withdrawal, or atomic WSOL unwrap (`0x08`) |
| `0x15` | `ExecViaEscrow` | Protocol-neutral DeFi CPI via 16 sharded escrows with `AUDQDYN1`/`AUDQRFD1` memos, `REFUND_LEFTOVER`, `ZERO_OUTPUT`, `NATIVE_SOL_IN`/`OUT`, and `SEPARATE_HOOK_ACCOUNTS` |
| `0x16` | `SetPaused` | Tri-state emergency circuit breaker (`PAUSE_OPEN = 0`, `PAUSE_SOFT = 1`, `PAUSE_HARD_FREEZE = 2`) with instant pause escalation and timelocked unpause |
| `0x17` | `UpdatePool` | Fees, 2-step authority transfer, permanent renounce, `PoolGuardian`, `VaultGuard`, selective timelock queue/cancel, and tested in-place `RotateVk = 9` (`<= 600k CU`, `554,058 CU` measured) |
| `0x18` | `TripSoundnessCanary` | Permissionless BLS12-381 Groth16 circuit breaker against provably unsatisfiable `audren/pq1/canary` -> forces `PAUSE_HARD_FREEZE = 2` |
| `0x19` | `ArchiveRoot` | Permissionless, pause-exempt archival of any live `GlobalRootHistory` entry into a permanent `128 B` `RootCheckpoint` (`AUDQCP01` with `a_global` + `sha256_root`) |

## Quickstart: Verification, Build & Testing

Requires Rust `1.97.1`, Python `>= 3.11`, Node `22+`, and `pnpm 10` (plus JDK `21` + Gradle `9.7.1` for Kotlin, and macOS 13+ / Swift `5.10` for Swift). See [`AGENTS.md`](AGENTS.md) for the complete operational handbook.

```bash
# 1. Verify IDLs, 4-language SDKs, frozen BLS12-381 artifacts & Artifact-Level Zero-BN254 CI Gate
python3 idl/verify-idl.py

# 2. Rust isolated program manifests, circuits, host workspace & canonical conformance tests
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo test --manifest-path program/Cargo.toml
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
cargo clippy --workspace --tests -- -D warnings
cargo test -p audren-core
cargo test -p audren-circuits --release
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-ffi --release --test conformance_ffi

# 3. TypeScript SDK, Relay & Web
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test
pnpm --dir apps/relay install --frozen-lockfile && pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/web install --frozen-lockfile && pnpm --dir apps/web check && pnpm --dir apps/web e2e:audit

# 4. Mobile SDKs
cargo build -p audren-ffi --release
(cd packages/swift && swift test)
(cd packages/kotlin && gradle test)

# 5. Deterministic sBPFv3 ELFs & full LiteSVM + Cross-SDK suites
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --features test-vk-rotation --sbf-out-dir target/deploy-vk-rot
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
