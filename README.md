# Audren — Private Payments on Solana

[![CI](https://github.com/audren-xyz/audren/actions/workflows/ci.yml/badge.svg)](https://github.com/audren-xyz/audren/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) is an open-source, neutral protocol for **private payments built natively into Solana**. From one recovery seed, users can keep SOL, SPL, and compatible Token-2022 assets in a shared shielded pool, send privately or via shareable Claim Links (`audb1…`), load an Everyday Spending Card for fast retail checkout, interact with compatible Solana apps and DeFi programs via isolated escrows, and share scoped zero-knowledge balance proofs—without trusting a custodian, indexer, or gateway.

> **Cryptographic Posture:** Spend proofs (`125.99 b` 1-in / `126.07 b` 2-in combined classical per-attempt union bound; `133.60 b` DECS decoding and `127.47 b` opening via `r = 0, s = 26, A = 48`, zero proximity-gap conjecture), nullifier checks, and Spending Card signatures are hash-based with no trusted setup and no elliptic-curve spend proofs. First-contact recipient memos use hybrid post-quantum `X-Wing` (`ML-KEM-768 + X25519`), and repeat memos use compact `55 B` symmetric channels. Outer Solana transaction envelopes still use Ed25519 at the validator layer today and align with Solana's planned `SIMD-0759` `ML-DSA-44` upgrade.

- **Web App & Sandbox:** [https://audren.xyz](https://audren.xyz) · [Wallet Vault](https://audren.xyz/demo/) · [Claim Links](https://audren.xyz/demo/?tab=links) · [Proof Permissions](https://audren.xyz/demo/?mode=permissions) · [Gateways](https://audren.xyz/gateways/)
- **Program ID (Mainnet & Devnet):** `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt` ([OtterSec Verified Build](https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt))
- **Standalone Gateway (`audren-gateway/v1`):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (`@audren-xyz/gateway-core@2.1.0`, `@audren-xyz/gateway-conformance@2.1.0`)
- **4-Language Examples:** [`audren-xyz/examples`](https://github.com/audren-xyz/examples) (Rust, TypeScript, Swift, Kotlin — incl. zero-SDK raw Solana integration)

---

## Key Capabilities

| Capability | Overview |
|---|---|
| **Shielded Multi-Asset Pool** | Unified `889,192,448`-note/epoch `O(1)` pool (unlimited epochs) holding Native SOL, Classic SPL, and compatible Token-2022 (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`) together; single-transaction deposits (`42k–74k CU`) and optional user-set proof expiry (`validUntilSlot`). |
| **Zero-Setup Spend Proofs** | Zero-conjecture hash-based `SmallWood+GKR` (`eta = 26` base-field DECS repetitions, `125.99 b` 1-in / `126.07 b` 2-in combined classical per-attempt union bound) verified directly on Solana with no proving key (`SUITE_1IN_UNION` 1-in single-stage and `SUITE_2IN_UNION` 2-in/2-out via 2-stage resumable verification). |
| **Direct RPC Recovery (No Indexer)** | Shared on-chain commitment, nullifier, and memo pages readable directly via `getMultipleAccounts` from a 32-byte recovery seed or watch-only `FullViewingKey` (`audfvk1…`), with zero per-spend nullifier PDA rent. |
| **Encrypted Contact Channels & Claim Links** | First contact establishes a rotatable `55 B` symmetric channel (`24-bit` view tags, `~83%` lower repeat memo rent, encrypted 88-bit `inv_ref`); shareable bearer Claim Links (`audb1…`) work even when the recipient has no Audren address yet. |
| **Everyday Spending Cards** | Disposable 1,024-tap cards settling in a single Solana transaction across SOL, SPL, and compatible Token-2022 (`0x0F CardPay`, `0x12 CardSwap` with optional 1-TX atomic MASP re-shielding `CARD_FLAG_RE_SHIELD = 0x04`), with stateless cold-seed reclaim back to your configured wallet. A Card belongs to one cluster, and the seed finds it again from the chain alone. |
| **Two-Way Solana Composability** | **Outbound Escrow CPI (`0x05` / `0x0D`–`0x0E` / `0x12`):** invoke any compatible Solana program, DEX, aggregator, or vault (`~1.3M CU` free on 2-step `0x0D`/`0x0E` tickets and 1-TX `0x12 CardSwap`; compact single-step swaps on `0x05`), partial-fill re-shielding, and router firewall (`AudrenSwapRouter` supports Jupiter, bloXroute, Titan, DFlow, OKX, Bedrock, and custom routers; plus Kamino & Jupiter Lend helpers). **Inbound Program CPI (`#![no_std]` `audren-cpi` + `0x03 DepositMasp` `DEP_FLAG_HAS_DEFI_DST = 0x04`):** any Solana program or trading vault can swap and deposit exact variable output proceeds straight into the shielded pool in the **same 1 transaction**, automatically recoverable from the recipient's cold seed. |
| **Scoped View Keys & Proof Permissions** | Scoped Single-TX View Keys (`audtx1…`), Multi-TX Audit Bundles (`audren-disclosure-bundle/v1`), 10-mode revocable balance Proof Permissions (`audren-permission/v2`), and 3-tier viewing keys (`audfvk1…` / `audivk1…`)—`0` Solana transactions. |
| **Neutral Protocol (Zero Lock-In)** | Integrate directly from raw Solana RPC + published Codama/Anchor IDLs ([Zero-SDK Guide](docs/INTEGRATION_GUIDE.md#9-zero-sdk-raw-solana-integration-direct-rpc--published-idls)), or optionally use our Rust, TypeScript (`@audren-xyz/sdk@2.1.0`), Swift, Kotlin, `#![no_std]` `audren-cpi`, or self-hosted Gateway packages. |

---

## Repository Layout

| Path | Description |
|---|---|
| `program/` | Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 Solana program (`23` instructions `0x01..=0x17`, `43` errors `7101..=7151`, `19` PDA seeds, `16` account magics). |
| `crates/audren-core/` | Zero-dependency `#![no_std]` wire, PDA, account layout, and error-code SSOT. |
| `crates/audren-stark-core/` | `#![no_std]` Plonky3 `Poseidon2-KoalaBear-t32`, zero-conjecture SmallWood+GKR (`SUITE_1IN_UNION`, `SUITE_2IN_UNION`), nullifier shards, `O(1)` Forest, and WOTS+ Spending Card math. |
| `crates/audren-prover/` | Native + `wasm32-unknown-unknown` prover (`audren_prover.wasm`, `654,245 B`, no proving key). |
| `crates/audren-cpi/` | `#![no_std]` zero-allocation Solana program CPI SDK (`pinocchio` + `--no-default-features`). |
| `crates/audren-client/` | Native Rust SDK, `AudrenWallet`, `FullViewingKey`/`IncomingViewingKey`, `ContactChannel`, DeFi escrow instruction builders (`0x05`/`0x0D`/`0x0E`), and LiteSVM E2E suite. |
| `crates/audren-ffi/` | Zero-panic UniFFI `0.32.2` native bridge for Swift & Kotlin (`<REDACTED>` secret types). |
| `packages/sdk/` | TypeScript ESM SDK (`@audren-xyz/sdk@2.1.0`, `/idl`, `/prover`, `/worker`). |
| `packages/swift/` | Native Swift SDK (`AudrenSDK`, iOS 15+ / macOS 13+). |
| `packages/kotlin/` | Native Kotlin SDK (`xyz.audren.sdk`, Android / JVM 21). |
| `apps/web/` | Static-exported Next.js 16 + Cloudflare Worker web app, Wallet Vault, Permissions, Sandbox & Gateways Builder (`https://audren.xyz`). |
| `idl/` | Deterministic Codama `v1.8.0` & Anchor `v0.31+` IDLs, `security.json`, and zero-drift verifier `verify-idl.py`. |
| `scripts/` | Deterministic Docker `solana-verify` release pipeline, cluster bootstrapper, and live Devnet/Mainnet E2E harness. |
| `docs/` | Architecture, Economics, Cryptographic Response, Integration Guide, Wire Stability, Deployments, Verifier Assurance, and Engineering Review. |

---

## Quick Verification

```bash
python3 idl/verify-idl.py
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --workspace --all-features --tests -- -D warnings
cargo test -p audren-core --release
cargo test -p audren-stark-core --release --features prover,wallet
cargo test -p audren-prover --release
# Build sBPFv3 ELFs once before running LiteSVM E2E tests (requires Solana CLI / cargo-build-sbf):
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
