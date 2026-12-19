# Audren — Post-Quantum Privacy Protocol on Solana

[![CI](https://github.com/audren-xyz/audren/actions/workflows/ci.yml/badge.svg)](https://github.com/audren-xyz/audren/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`) is a neutral, open-source, post-quantum privacy protocol on Solana. It combines **zero-elliptic-curve shielded spend proofs**, **`O(1)` `<= 1`-hash unified multi-asset pool deposits**, **`$0` per-spend nullifier rent** (256-shard Depth-30 SHA-256 IMT + pure-`gMA` zero-indexer recovery), **hybrid post-quantum X-Wing + 24-bit view-tag Contact Channels**, **zero-dust private DeFi CPI** (1-step & 2-TX Heavy-DeFi Ticket), **1-TX Everyday Spending Cards** (1,024-tap tweaked-SHA-256 WOTS+), and **Zero-TX Proof Permissions**.

> **Honest Cryptographic Posture:** Zero elliptic curves in spend soundness, nullifier membership, or Spending Card signing. `0 B` proving key and zero trusted setup. Hybrid post-quantum confidentiality (`X-Wing` = `ML-KEM-768 + X25519` + `44 B` ChaCha20-Poly1305 symmetric channels). Outer Solana L1 transaction signatures are authenticated by Ed25519 today and upgrade cleanly to `SIMD-0759` `ML-DSA-44` on Solana's roadmap.

- **Web App & Live Sandbox:** [https://audren.xyz](https://audren.xyz) · [Wallet & Sandbox](https://audren.xyz/demo/) · [Proof Permissions](https://audren.xyz/demo/?mode=permissions) · [Gateways](https://audren.xyz/gateways/)
- **Program ID (Mainnet & Devnet):** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`
- **Standalone Gateway (`audren-gateway/v1`):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (`@audren-xyz/gateway-core@1.6.2`, `@audren-xyz/gateway-conformance@1.3.0`)
- **4-Language Examples:** [`audren-xyz/examples`](https://github.com/audren-xyz/examples) (Rust, TypeScript, Swift, Kotlin)

---

## Key Capabilities

| Capability | Design & Empirical Specs |
|---|---|
| **Unified Multi-Asset Shielded Pool** | `889,192,448` notes per epoch (unlimited epochs), `O(1)` `<= 1`-hash deposits (`~41.8k–71.9k CU`, **1 TX today & 1 TX under `ML-DSA-44`**), Native SOL, Classic SPL & Token-2022 in one shared anonymity set. |
| **Zero-Curve Spend Proofs (`0 B` Setup)** | 100% Perfect-ZK `SmallWood+GKR` over official Plonky3 `Poseidon2-KoalaBear-t32`: `SUITE_1IN_UNION` (`~15.0 KB`, `1,257,516 CU` worst-case Depth-30 IMT, zero proximity-gap conjecture default), `SUITE_1IN_COMPACT` (`~11.4 KB`, `935,368 CU`, **1 TX @ `12 kB`**), `SUITE_2IN_COMPACT` (`~14.1 KB`, `1,214,426 CU`, 2-in/2-out merge). |
| **Zero Per-Spend Nullifier Rent & Zero Indexer** | `256`-shard Depth-30 SHA-256 IMT (`ImtShard`) + sequential `LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage`. Reconstruct full Forest + all 256 IMT shards purely from `getMultipleAccounts` (`gMA`) using only a 32-byte seed. |
| **Hybrid PQ Mail & 44 B Contact Channels** | First-contact `1,155 B` X-Wing (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`) establishes a forward-secure rotatable `44 B` Contact Channel with `24-bit` view tags (`99.999994%` skip rate). |
| **Everyday PQ Spending Cards (`1 TX` Today)** | `1,024`-tap tweaked-SHA-256 WOTS+ (`~48.4k CU`, `1,309 B` v1, **`0.157 ms` WASM**, **1 TX today & 1 TX under `ML-DSA-44`**), canonical `card_ata` PDA, stateless `576 B` cold-seed reclaim, and permanent `16 B` `AUDRCDCL` tombstone. |
| **Zero-Dust Private DeFi CPI** | Ephemeral unlinkable DeFi keys + mandatory `146 B` `DefiRecBundle` cold recovery + `funded_delta` dust immunity + full router firewall. Supports 1-step `0x05 ExecViaEscrowMasp` and 2-TX `0x0D`/`0x0E` Heavy-DeFi Ticket leaving **`~1.33M CU` free** for Jupiter/Kamino (`64` router accounts). |
| **Zero-TX Proof Permissions & Disclosures** | Mode 1 (payment receipts), Mode 2 (separated `ReadOnlyViewKey`), Mode 3 (`>= $X` unspent threshold proofs), and 10-mode Proof Permissions (`audren-permission/v2`) — `0` Solana transactions, `$0` gas. |
| **Neutral Protocol** | Integrate via our Rust, TypeScript (`@audren-xyz/sdk@1.14.3`), Swift, Kotlin, or `#![no_std]` `audren-cpi` SDKs — or directly from raw Codama/Anchor IDLs without any SDK or Gateway dependency. |

---

## Repository Layout

| Path | Description |
|---|---|
| `program/` | Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 Solana program (`18` instructions `0x01..=0x12`, `36` errors `7101..=7144`, `17` PDA seeds, `14` account magics). |
| `crates/audren-core/` | Zero-dependency `#![no_std]` wire, PDA, account layout, and error-code SSOT. |
| `crates/audren-stark-core/` | `#![no_std]` Plonky3 `Poseidon2-KoalaBear-t32`, 100% Perfect-ZK SmallWood+GKR verifier/prover, Depth-30 IMT, `O(1)` Forest, and WOTS+ Spending Card math. |
| `crates/audren-prover/` | Native + `wasm32-unknown-unknown` SmallWood+GKR prover (`audren_prover.wasm`, `632,236 B`, `0 B` proving key). |
| `crates/audren-cpi/` | `#![no_std]` zero-allocation Solana program CPI SDK (`pinocchio` + `--no-default-features`). |
| `crates/audren-client/` | Native Rust SDK, `AudrenWallet`, `ContactChannel`, `AudrenSwapRouter`, and LiteSVM E2E suite. |
| `crates/audren-ffi/` | Zero-panic UniFFI `0.32.2` native bridge for Swift & Kotlin (`<REDACTED>` secret types). |
| `packages/sdk/` | TypeScript ESM SDK (`@audren-xyz/sdk@1.14.3`, `/idl`, `/prover`, `/worker`). |
| `packages/swift/` | Native Swift SDK (`AudrenSDK`, iOS 15+ / macOS 13+). |
| `packages/kotlin/` | Native Kotlin SDK (`xyz.audren.sdk`, Android / JVM 21). |
| `apps/web/` | Static-exported Next.js 16 + Cloudflare Worker web app, Wallet Vault, Permissions, Sandbox & Gateways Builder (`https://audren.xyz`). |
| `idl/` | Deterministic Codama `v1.8.0` & Anchor `v0.31+` IDLs, `security.json`, and zero-drift verifier `verify-idl.py`. |
| `scripts/` | Deterministic Docker `solana-verify` release pipeline, cluster bootstrapper, and live Devnet/Mainnet E2E harness. |
| `docs/` | Architecture, Economics, Cryptographic Response, Integration Guide, Wire Stability, Deployments, and Engineering Review. |

---

## Quick Verification

```bash
python3 idl/verify-idl.py
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --workspace --all-features --tests -- -D warnings
cargo test -p audren-core --release
cargo test -p audren-stark-core --release --features prover
cargo test -p audren-prover --release
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web check
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
