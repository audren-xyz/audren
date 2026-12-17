# Audren

**Open-source post-quantum private payments, 1-TX Everyday Spending Cards, atomic Solana DeFi, and scoped zero-knowledge proof of holdings.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-184433.svg)](LICENSE)
[![Protocol: v1.0.0](https://img.shields.io/badge/protocol-v1.0.0-121210.svg)](idl/audren.codama.json)
[![Proving Key: 0 B](https://img.shields.io/badge/trusted%20setup-0%20B%20transparent-184433.svg)](docs/CRYPTOGRAPHIC_RESPONSE.md)

> **Cryptographic Posture (Radical Honesty):** Pure hash-based note ownership (`Poseidon2-KB`), pure hash-based spend soundness (`SmallWood+GKR`, `0 B` trusted setup, zero elliptic curves, zero lattices), pure hash-based Everyday Spending Cards (`RFC 8554 LMS_H10`), hybrid post-quantum first-contact confidentiality (`IETF X-Wing`), and post-quantum symmetric repeat Contact Channels (`13 B` memos). Solana’s outer transaction envelope currently uses Ed25519 until L1 activates native post-quantum signers.

---

## Why Audren

Audren is a **neutral, permissionless Solana protocol**—you never have to use our web app, our SDKs, or any gateway. Every instruction (`0x01..=0x16`), PDA seed, and account offset is published via deterministic Codama & Anchor IDLs so any wallet, program, or raw client can integrate directly; our four SDKs and zero-database Gateways exist purely as optional ergonomic accelerators.

Audren delivers three independent capabilities derived deterministically from **one 32-byte recovery seed**:

1. **Shielded Vault (`0x02`, `0x08`–`0x0B`):** Hold SOL, USDC, SPL, and supported Token-2022 assets inside a shared pool (`Depth 31` = `536,870,912` 4-leaf bundles, `14.7 years` at `100,000` ops/day). Private transfers hide sender, recipient, token, and amount (note: when paying a Gateway relay fee in a token on-chain, the fee mint, fee amount, and Gateway fee ATA are public; Sponsored 0-fee relays and Direct Self-Pay avoid that leg); repeat payments reuse compact `13 B` PQ Contact Channels; and atomic swaps & Kamino Lending route through 16 shared escrows (`0x0A ExecViaEscrow`).
2. **Everyday, Single-Use & `N`-Use Spending Cards (`0x12`–`0x16`):** Load pocket money once from your private Vault, then pay for coffee or execute small swaps in **1 Solana transaction** (`89k–114k CU`, `0 B` pool page growth, `1,024` RFC 8554 §5.1 `LMS_SHA256_M32_H10` one-time spends per card, Solana base fee when self-paid or live Gateway quote; delegate leaf `q = 1023` for an on-chain-enforced single-use burner card or `q = 1024-N..1023` for an `N`-use card, and reclaim leftover balance + 100% of Card ATA rent privately to your Vault in 1 TX via `0x16 EmergencySweepCard`; checkout taps are public on Solana while unlinked from your main Vault).
3. **Zero-KEM Portable Bearer Claim Links (`audb1…`):** Create and fund a shareable claim link privately from your Vault (`0x09`, `0 B` `KemPage` rent — `86%` cheaper than first-contact X-Wing sends) or in 1 TX (`0x02`), share via URL `#fragment`, and let any recipient—even with zero prior Audren account and `0 SOL`—claim privately into their Vault or directly to any Solana address (`0x0B Exit`).
4. **Proof Permissions (`audren-permission/v1`):** Control what others can verify about your balance, who can verify it, how often, and for how long—separating **snapshot time**, **proof expiration**, and **permission duration** across one-time, expiring, scheduled, historical as-of-slot, recurring, limited-use, recipient-specific, purpose-specific, revocable, and ongoing grants without sharing your viewing key or sending Solana transactions, verifiable directly against Solana `PoolState` + `SysvarC1ock` via RPC (no Gateway required).
5. **Direct Solana RPC Recovery:** With your 32-byte recovery seed alone, wallets read compact `10,240 B` on-chain ledger pages directly via standard Solana `getMultipleAccounts` (`gMA`) and filter records with 24-bit view tags (`1 in 16.7M` filter)—restoring spendable Vault balances, spent marks, and Card sweep rights (executing `0x16 EmergencySweepCard` is a signed Solana transaction) with zero proprietary indexer (bandwidth/CPU scale with ledger history). An encrypted wallet backup additionally preserves saved outgoing contact channels, receipts, labels, pending operation records, Proof Permissions, and local Card signing counters.

---

## Measured Compute (`audren.so` · sBPFv3 · LiteSVM) & Live Pricing

Solana network fees and Gateway relay quotes move with live SOL/token prices, priority fees, and account rent—check live Mainnet quotes at `https://gateway.audren.xyz/v1/quote` (`cost-recovery` or `subsidized` `$0` user fee), or self-pay Solana network fees directly with zero Gateway. For exact measured Mainnet rent tables, first-contact vs repeat-contact breakdowns, break-even thresholds, and integrator recipes, see **[`docs/COSTS_AND_ECONOMICS.md`](docs/COSTS_AND_ECONOMICS.md)** and **[`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md)**.

| Operation | Transactions | Measured Full-TX Compute | On-Chain Rent / Notes |
|---|---:|---:|---|
| Everyday Spending Card tap (`0x13 CardPay`) | 1 TX | `89k–114k CU` | RFC 8554 `LMS_H10`, `0 B` ledger growth |
| Everyday Spending Card swap (`0x14 CardSwap`) | 1 TX | `102k–116k CU` | `~92%` CU free for DEX routes |
| Vault Deposit (`0x02 Deposit`) | 1 TX | `145k–229k CU` | Native SOL, USDC, SPL, Token-2022 (`54 B` ledger record) |
| Vault Full Exit (`0x0B Exit`) | Chunked + 1 | `1,127,180 CU` | Atomic WSOL unwrap; stays open under `PAUSE_SOFT` within `VaultGuard` caps |
| Private Vault Transfer (`0x09 Transact`, repeat contact) | Chunked + 1 | `214k–223k CU` | `13 B` encrypted memo (`0 B` extra KEM; first contact adds `1,129 B` KEM entry [`1,120 B` X-Wing CT]) |
| Atomic DeFi Escrow Swap (`0x0A ExecViaEscrow`) | Chunked + 1 | `217k–284k CU` | 16 escrow shards, `~80%` CU free for Jupiter/Kamino |
| PQ Proof Verification (`0x08 VerifyAndMintTicket`) | Tail + verify | `1,074,942 CU` | Depth-31 `SmallWood+GKR` (`0 B` setup, `325k CU` headroom) |

---

## Repository Architecture

| Path | Description |
|---|---|
| [`program/`](program/) | `#![no_std]` Pinocchio sBPFv3 Solana program (`521,240 B` OtterSec-verified Docker ELF, embedded `.security.txt`, `0` curve syscalls, 22 instructions `0x01..=0x16`, Program ID `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`) |
| [`crates/audren-core/`](crates/audren-core/) | Zero-dependency `#![no_std]` wire SSOT (`PROTOCOL_VERSION = 1`, 12 `audren_*` seeds, 9 `AUDR*` magics, 25 error codes) |
| [`crates/audren-stark-core/`](crates/audren-stark-core/) | `#![no_std]` KoalaBear `Poseidon2-KB(t=16)`, `SmallWood+GKR` (`SW128-DB`, `TREE_DEPTH = 31`), and Depth-30 SHA-256 IMT |
| [`crates/audren-prover/`](crates/audren-prover/) | Native + deterministic `420,792 B` `audren_prover.wasm` (`0 B` proving key), `LMS_H10`, IETF X-Wing, Bech32m |
| [`crates/audren-cpi/`](crates/audren-cpi/) | Zero-allocation `#![no_std]` Solana Program CPI crate (`pinocchio` default + `--no-default-features` wire encoders) |
| [`crates/audren-client/`](crates/audren-client/) | Official Rust SDK (`AudrenWallet`, direct `gMA` scanner, Mode 1/2/3 disclosure, LiteSVM E2E suites) |
| [`crates/audren-ffi/`](crates/audren-ffi/) | Zero-panic UniFFI `0.32.2` native bridge with `<REDACTED>` secret debug protection |
| [`packages/sdk/`](packages/sdk/) | TypeScript ESM SDK (`@audren-xyz/sdk@1.12.0`, `/prover`, `/idl`, `/worker`, dynamic `4/8/12 kB` proof chunking, `SIMD-0759` TxV2 `0x82` FIPS 204 `ML-DSA-44` signers, dynamic wallet & pool asset discovery for any SPL/Token-2022, Direct Self-Pay Vault settlement, warm incremental `gMA` sync, Intelligent Payment Planner, One-Way Escrow Payouts, Zero-KEM Bearer Claim Links, Delegated Single-Use/`N`-Use Spending Cards, Contact Reuse, Encrypted Vault Backup, Mode 1 Post-Spend Receipts, Proof Permissions, Jupiter + DeFi templates) |
| [`packages/swift/`](packages/swift/) | Native Swift SDK (`AudrenSDK` for iOS / macOS) |
| [`packages/kotlin/`](packages/kotlin/) | Native Kotlin SDK (`xyz.audren.sdk` for Android / JVM) |
| [`apps/web/`](apps/web/) | Static-export Next.js 16 + Cloudflare Worker landing page, animated guides, `/gateways/` builder & live WASM `/demo/` |
| [`idl/`](idl/) | Deterministic Codama v1.8.0 & Anchor v0.31+ IDL generator, `security.json`, and zero-drift CI verifier |
| [`spec/test-vectors.json`](spec/test-vectors.json) | Canonical `audren-test-vectors/v1` verified byte-for-byte across Rust, UniFFI, TypeScript, Swift, and Kotlin |

## Companion Repositories

- **Standalone Zero-Database Gateway (`audren-gateway/v1`):** [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (Cloudflare Workers `147.83 KiB` raw / `50.99 KiB` gzipped, dynamic `4/8/12 kB` chunking & `SIMD-0759` ML-DSA-44 TxV2 ready, zero manual ATAs/buffers, any-mint SPL/Token-2022 inspection + Node 22+ + `@audren-xyz/gateway-conformance@1.2.5`)
- **Runnable Four-Language Examples:** [`audren-xyz/examples`](https://github.com/audren-xyz/examples) (Rust, TypeScript, Swift, Kotlin)

---

## Cold-Start Verification

```bash
python3 idl/verify-idl.py
cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings
cargo +1.97.1 clippy --workspace --tests -- -D warnings
cargo +1.97.1 test -p audren-core
cargo +1.97.1 test -p audren-stark-core --release --features prover
cargo +1.97.1 test -p audren-prover --release
cargo +1.97.1 test --manifest-path crates/audren-cpi/Cargo.toml
cargo +1.97.1 test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo +1.97.1 test -p audren-client --release --test conformance_vectors
cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo +1.97.1 test -p audren-ffi --release --test conformance_ffi
cargo +1.97.1 test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check
(cd packages/swift && swift test)
(cd packages/kotlin && gradle test)
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE). Security disclosures: [SECURITY.md](SECURITY.md).
