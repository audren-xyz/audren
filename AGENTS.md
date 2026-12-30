# Audren — Master Repository Agent & Operations Handbook

Standalone Apache-2.0 repository for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) — the post-quantum Solana privacy protocol featuring zero-knowledge, zero-conjecture `SmallWood+GKR` (`eta = 26`) over official Plonky3 `Poseidon2-KoalaBear-t32` (`0 B` proving key), Scoped Single-TX View Keys (`audtx1…`) + in-circuit split viewing keys (`audfvk1…` / `audivk1…`), 2-stage resumable verification (`0x13`/`0x14`), user-set on-chain proof slot expiry (`validUntilSlot` on `0x04`/`0x05`/`0x13`/`0x14`; `expirySlot` on `0x0D`), `889,192,448`-note/epoch `O(1)` MASP forest + `CheckpointRing` (`0x16`), `64` nullifier shards that concurrent spends cannot invalidate (`$0` per-spend nullifier rent, `0x17 FoldNullifiers`), pure-`gMA` zero-indexer recovery (`LeafPage`, `NullifierPage`, `CompactMemoPage`, `CiphertextPage` with rolling SHA-256 history authentication in `PoolConfig`), hybrid PQ X-Wing (`1,166 B`) + 24-bit view-tag `55 B` Contact Channels with encrypted 88-bit `inv_ref`, seed-recoverable portable Bearer Claim Links (`audb1…`), zero-dust private DeFi CPI (`0x05` & `0x0D`/`0x0E` 2-TX Heavy-DeFi Ticket + `0x03 DepositMasp` `DEP_FLAG_HAS_DEFI_DST = 0x04` 1-TX inbound DeFi-to-MASP settlement), `1,024`-tap tweaked-SHA-256 WOTS+ Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`, including `0x12 CardSwap` `CARD_FLAG_RE_SHIELD = 0x04` 1-TX atomic MASP re-shielding), Zero-TX Proof Permissions & Multi-TX Selective Disclosure Bundles, four SDKs (Rust, TypeScript `@audren-xyz/sdk@2.1.0`, Swift, Kotlin), `#![no_std]` `audren-cpi`, and the Web App (`https://audren.xyz`).

Subsystem guides:
- On-chain sBPFv3 program: [`program/AGENTS.md`](program/AGENTS.md)
- IDLs & zero-drift gate: [`idl/README.md`](idl/README.md) · [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)
- Architecture & Economics: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/COSTS_AND_ECONOMICS.md`](docs/COSTS_AND_ECONOMICS.md) · [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md)
- Post-Quantum Readiness, Engineering Review & Verifier Assurance: [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) · [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md) · [`docs/VERIFIER_ASSURANCE.md`](docs/VERIFIER_ASSURANCE.md)
- Cluster Deployments & Scripts: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) · [`scripts/README.md`](scripts/README.md) · running a relay: [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)
- TypeScript, Swift, Kotlin SDKs & Web App: [`packages/sdk/README.md`](packages/sdk/README.md) · [`packages/swift/README.md`](packages/swift/README.md) · [`packages/kotlin/README.md`](packages/kotlin/README.md) · [`apps/web/AGENTS.md`](apps/web/AGENTS.md)

---

## 1. Canonical Protocol Constants & Workspace Boundaries

- **Program ID (Mainnet & Devnet):** `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`
- **Protocol SSOT (`crates/audren-core/`):** Zero-dependency `#![no_std]` crate defining `PROTOCOL_VERSION = 2`, **23 instructions (`0x01..=0x17`)**, **43 `AudrenError` codes (`7101..=7151`)**, **19 `audren2_*` PDA seeds**, and **16 `AUDR*` account magics**.
- **Crypto Core (`crates/audren-stark-core/`):** `#![no_std]` official Plonky3 `Poseidon2-KoalaBear-t32` (two-round SHA-256 tweaks `AUDREN-P2-TWEAK|`), zero-knowledge, zero-conjecture SmallWood+GKR (`SUITE_1IN_UNION = 1`, `SUITE_2IN_UNION = 3`), in-circuit split viewing keys (`pk = H_PK(spend_sk, nk)`, `nf = H_NF(nk, rho, pos)`), `O(1)` 4-ary `16×16` Forest, the nullifier shard (Depth-30 SHA-256 IMT + root ring + claim log), and 1,024-tap WOTS+ Spending Card math.
- **WASM Prover (`crates/audren-prover/`):** Compiled to `audren_prover.wasm` (`654,245 B`, SHA-256 `e7fc2efa6d02c98bcc2519505ff62aa55754133ba18d3c467cc9d41d44fe6043`, `0 B` proving key), byte-identical across `packages/sdk/wasm/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm`.
- **On-Chain Program (`program/`):** Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 manifest (`audren.so`, `641,600 B`, Docker raw SHA-256 `281c5e70ec9afab49d3e766d3f8be40ee61b936ac5973dcb102d5ab6f3945434`, `solana-verify` hash `b6eaaacb5f6d16b76acd2be6cde80991a855692a6e7a2ea1dfba39f06a7499ef`, verified commit `1d5aa3e766f686b959a2a7448ad550eae9ddd7e1`, OtterSec `is_verified: true`), excluded from the root Cargo workspace. Always run clippy/check on both manifests.
- **CPI Crate (`crates/audren-cpi/`):** `#![no_std]` zero-allocation Solana CPI crate (`pinocchio` default + `--no-default-features`), E2E tested with `tests/mock-cpi-caller/`.
- **TypeScript SDK (`packages/sdk/`):** Published as **`@audren-xyz/sdk@2.1.0`** (`@audren-xyz/sdk`, `/idl`, `/prover`, `/worker`).
- **Standalone Gateway (`audren-xyz/gateway`):** Published as **`@audren-xyz/gateway-core@2.1.0`** and **`@audren-xyz/gateway-conformance@2.1.0`**. Pre-upload WASM proof verification (`AudrenWasmProver`), zero-lockup ephemeral `0x09` `ProofBuf` + `0x13`/`0x14` resumable `ProofState` (auto-closed back to relayer on every settlement) + fail-fast `validUntilSlot` expiry check + permissionless `0x16 PinCheckpoint` + `2s`-cached `GET /v1/ledger/pages` (`snapshotNextSeq` + `snapshotId` + `409`) + `0x12 CardSwap` `CARD_FLAG_RE_SHIELD = 0x04` relay validation.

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
4. **Custody Isolation & Exit Safety:** IMT nullifiers are inserted before external CPI; ephemeral per-swap `audren2_esca` PDA signs; all program PDAs and the token accounts of the swap's own vaults are blocked from `router_accounts` (no vault authority signs the router CPI, so any other vault's token account can only receive; the exception is `dst_vault_ata` in `0x12 CardSwap` with `CARD_FLAG_RE_SHIELD = 0x04`, where `dst_vauth` never signs the router CPI, the router cannot re-enter Audren, and credited notes are computed strictly from the verified post-fee balance delta); after the router CPI of `0x12` the Card's token account must still have its size and SOL (`7125`); `PoolGuardian` can pause up to `PAUSE_SOFT = 1` (keeping whole-note exits within per-mint caps, DeFi refunds and cancels, and Spending Card taps/reclaims open), while `Pool Authority` retains instant `PAUSE_HARD = 2` emergency pause (`0x10 action=0`) with timelocked unpausing/config changes; reclaimed Spending Cards shrink permanently to a `16 B` `AUDRCDC2` tombstone, which no program payout may credit (`7112`). A vault's `deposit_attester` co-signs everything that enters it from outside: `0x03`, the re-shield of `0x12`, the swap outputs of `0x05`, `0x0D` and `0x0E mode=0`, and a leftover of `0x05` or `0x0E mode=0` (signed by the source vault's attester). Notes for leftovers and refunds never exceed what the vault put into the escrow.
5. **Nothing an Operator Says Is Trusted:** A client takes no key, token, decimals, balance or card address from an RPC or a gateway on trust. Receiving keys are bound to the address (`key_id`) or to the owner's signature in the directory; the token's decimals are part of `asset_id`; a Card signer computes what it signs from the Card's own terms, which name the cluster; a viewing key carries the proof that its spend detection is right; every swap route is simulated before it is proven. Do not add an API that takes one of these from outside.
6. **Open-Source Credential Hygiene (MANDATORY):** Never commit, print, or document internal credential paths, secret filenames, publisher accounts, private RPC URLs, Cloudflare `account_id`s, or operator keypairs in tracked files. Supply credentials strictly via env vars (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`, `AUDREN_ENV_FILE`). **NEVER run `solana program close` on `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`.**

---

## 4. Cold-Start Verification Commands

```bash
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/bootstrap-cluster.mjs && node --check scripts/live-cluster-e2e.mjs
cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings
cargo +1.97.1 test --manifest-path program/Cargo.toml
cargo +1.97.1 clippy --workspace --all-features --tests -- -D warnings
cargo +1.97.1 test -p audren-core --release
cargo +1.97.1 test -p audren-stark-core --release --features prover,wallet
cargo +1.97.1 test -p audren-prover --release
cargo +1.97.1 test -p audren-cpi --release && cargo +1.97.1 test -p audren-cpi --no-default-features --release
cargo +1.97.1 test -p audren-client --release --lib
cargo +1.97.1 test -p audren-client --release --test conformance_vectors
# Build sBPFv3 ELFs once before LiteSVM E2E tests (requires Solana CLI / cargo-build-sbf):
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo +1.97.1 test -p audren-ffi --release --test conformance_ffi
cargo +1.97.1 test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
cargo +1.97.1 build -p audren-ffi --release && (cd packages/swift && swift test) && (cd packages/kotlin && gradle test)
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk build && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check && CI=1 npx --yes pnpm@10 --dir apps/web deploy:dry-run
```
