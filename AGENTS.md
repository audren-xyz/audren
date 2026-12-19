# Audren — Master Repository Agent & Operations Handbook

Standalone Apache-2.0 repository for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`) — the post-quantum Solana privacy protocol featuring 100% Perfect-ZK `SmallWood+GKR` over official Plonky3 `Poseidon2-KoalaBear-t32` (`0 B` proving key), `889,192,448`-note/epoch `O(1)` MASP forest, `256`-shard Depth-30 SHA-256 IMT (`$0` per-spend nullifier rent), pure-`gMA` zero-indexer recovery (`LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage`), hybrid PQ X-Wing + 24-bit view-tag `44 B` Contact Channels, zero-dust private DeFi CPI (`0x05` & `0x0D`/`0x0E` 2-TX Heavy-DeFi Ticket), `1,024`-tap tweaked-SHA-256 WOTS+ Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`), Zero-TX Proof Permissions, four SDKs (Rust, TypeScript `@audren-xyz/sdk@1.14.2`, Swift, Kotlin), `#![no_std]` `audren-cpi`, and the Web App (`https://audren.xyz`).

Subsystem guides:
- On-chain sBPFv3 program: [`program/AGENTS.md`](program/AGENTS.md)
- IDLs & zero-drift gate: [`idl/README.md`](idl/README.md) · [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)
- Architecture & Economics: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/COSTS_AND_ECONOMICS.md`](docs/COSTS_AND_ECONOMICS.md) · [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md)
- Post-Quantum Readiness & Engineering Review: [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) · [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md)
- Cluster Deployments & Scripts: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) · [`scripts/README.md`](scripts/README.md) · [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md)
- TypeScript, Swift, Kotlin SDKs & Web App: [`packages/sdk/README.md`](packages/sdk/README.md) · [`packages/swift/README.md`](packages/swift/README.md) · [`packages/kotlin/README.md`](packages/kotlin/README.md) · [`apps/web/AGENTS.md`](apps/web/AGENTS.md)

---

## 1. Canonical Protocol Constants & Workspace Boundaries

- **Program ID (Mainnet & Devnet):** `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`
- **Protocol SSOT (`crates/audren-core/`):** Zero-dependency `#![no_std]` crate defining `PROTOCOL_VERSION = 1`, **18 instructions (`0x01..=0x12`)**, **36 `AudrenError` codes (`7101..=7144`)**, **17 `audren_*` PDA seeds**, and **14 `AUDR*` account magics**.
- **Crypto Core (`crates/audren-stark-core/`):** `#![no_std]` official Plonky3 `Poseidon2-KoalaBear-t32` (two-round SHA-256 tweaks `AUDREN-P2-TWEAK|`), 100% Perfect-ZK SmallWood+GKR (`SUITE_1IN_UNION = 1`, `SUITE_1IN_COMPACT = 2`, `SUITE_2IN_COMPACT = 4`), `O(1)` 4-ary `16×16` Forest, Depth-30 SHA-256 IMT, and 1,024-tap WOTS+ Spending Card math.
- **WASM Prover (`crates/audren-prover/`):** Compiled to `audren_prover.wasm` (`632,236 B`, SHA-256 `8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c`, `0 B` proving key), byte-identical across `packages/sdk/wasm/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm`.
- **On-Chain Program (`program/`):** Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 manifest (`audren.so`, `557,200 B`, Docker raw SHA-256 `a9b54b64cfb5d9ea3600a0375a0087e4de87a83bd064cfa6286cd58940c25716`, `solana-verify` hash `73d6886f4da92a92beee7770eaae3d45858ffa6632b21670eb2f8ba5206b14b7`, verified commit `4cbc18302f4b12b50a3d763ef8cfc681419f6dc2`, OtterSec `is_verified: true`), excluded from the root Cargo workspace. Always run clippy/check on both manifests.
- **CPI Crate (`crates/audren-cpi/`):** `#![no_std]` zero-allocation Solana CPI crate (`pinocchio` default + `--no-default-features`), E2E tested with `tests/mock-cpi-caller/`.
- **TypeScript SDK (`packages/sdk/`):** Published as **`@audren-xyz/sdk@1.14.2`** (`@audren-xyz/sdk`, `/idl`, `/prover`, `/worker`).
- **Standalone Gateway (`audren-xyz/gateway`):** Published as **`@audren-xyz/gateway-core@1.6.1`** and **`@audren-xyz/gateway-conformance@1.3.0`**. Zero-lockup ephemeral `0x09` `ProofBuf` per proof (auto-closed back to relayer on every settlement).

---

## 2. Pinned Toolchain Matrix

| Component | Pin | Source of Truth |
|---|---|---|
| Rust host toolchain | `1.97.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) | `rust-toolchain.toml`, `.github/workflows/ci.yml` |
| Solana / Agave CLI & `cargo-build-sbf` | `4.3.0`, platform-tools `v1.57`, `--arch v3` | `scripts/build-sbf.py`, `scripts/upgrade-program.sh` |
| Verifiable Build Docker image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` | `scripts/upgrade-program.sh`, `.github/workflows/ci.yml` |
| `solana-verify` CLI | `v0.5.2` | `scripts/upgrade-program.sh` |
| Program Metadata CLI | `@solana-program/program-metadata@0.11.0` | `scripts/upgrade-program.sh` |
| Node.js & pnpm | Node `22+`, **`pnpm 10`** (`CI=1 npx --yes pnpm@10 ...`) | `.github/workflows/*.yml` |
| Kotlin / JVM | JDK `21` (Temurin) + Gradle `9.7.1` | `packages/kotlin/build.gradle.kts` |
| Swift | Swift `5.10` on macOS 13+ / Xcode | `packages/swift/Package.swift` |

---

## 3. Mandatory Protocol Invariants

1. **Zero Elliptic-Curve Spend Verification & Zero Proving Keys:** Enforced by `python3 idl/verify-idl.py` across manifests, lockfiles, WASM, and `audren.so`. Zero `.pk`/`.upk` ceremony files anywhere.
2. **Neutral Protocol & Zero Hardcoded Assets:** Never force users or integrators to use our SDK or hosted Gateway. Dynamically discover connected-wallet SPL/Token-2022 assets and on-chain `AssetVault` accounts across Wallet, Card, Swap, Withdraw, Gateways, and Proof Permissions.
3. **Pure-`gMA` Zero-Indexer Guarantee:** Every commitment (`LeafPage`), spent nullifier (`NullifierPage`), compact memo (`CompactMemoPage`), and X-Wing mail (`CiphertextPage`) is stored in deterministic sequential on-chain pages.
4. **Custody Isolation & Exit Safety:** IMT nullifiers are inserted before external CPI; ephemeral per-swap `audren_esca` PDA signs; all program PDAs and vault accounts are blocked from `router_accounts`; `PAUSE_SOFT = 1` keeps whole-note exits, DeFi timeout refunds, and Spending Card taps/reclaims open; reclaimed Spending Cards shrink permanently to a `16 B` `AUDRCDCL` tombstone.
5. **Open-Source Credential Hygiene (MANDATORY):** Never commit, print, or document internal credential paths, secret filenames, publisher accounts, private RPC URLs, Cloudflare `account_id`s, or operator keypairs in tracked files. Supply credentials strictly via env vars (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`, `AUDREN_ENV_FILE`). **NEVER run `solana program close` on `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`.**

---

## 4. Cold-Start Verification Commands

```bash
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/bootstrap-cluster.mjs && node --check scripts/live-cluster-e2e.mjs
cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings
cargo +1.97.1 clippy --workspace --all-features --tests -- -D warnings
cargo +1.97.1 test -p audren-core --release
cargo +1.97.1 test -p audren-stark-core --release --features prover
cargo +1.97.1 test -p audren-prover --release
cargo +1.97.1 test -p audren-cpi --release && cargo +1.97.1 test -p audren-cpi --no-default-features --release
cargo +1.97.1 test -p audren-client --release --lib
cargo +1.97.1 test -p audren-client --release --test conformance_vectors
cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo +1.97.1 test -p audren-ffi --release --test conformance_ffi
cargo +1.97.1 test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
cargo +1.97.1 build -p audren-ffi --release && (cd packages/swift && swift test) && (cd packages/kotlin && gradle test)
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk build && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check && CI=1 npx --yes pnpm@10 --dir apps/web deploy:dry-run
```
