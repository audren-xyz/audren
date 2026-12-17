# Audren — Master Repository Agent & Operations Handbook

Standalone open-source repository for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`) — the post-quantum, zero-trusted-setup Solana shielded protocol, 1-TX Everyday Spending Card (`RFC 8554 LMS_H10`), `#![no_std]` `audren-cpi` program CPI crate, `SmallWood+GKR` native & WASM prover (`0 B` setup), published IDLs, four Apache-2.0 SDKs (Rust, TypeScript, Swift, Kotlin), and Web App. The standalone Gateway reference (`audren-gateway/v1`) lives in [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway).

> **Cryptographic Posture (Radical Honesty):** Hash-based note ownership (`Poseidon2-KB`), pure hash-based spend soundness (`SmallWood+GKR`, `0 B` setup, zero curves, zero lattices), pure hash-based Everyday Spending Cards (`RFC 8554 LMS_H10`), hybrid post-quantum first-contact confidentiality (`IETF X-Wing`), and post-quantum symmetric repeat Contact Channels (`13 B` memos). Solana’s outer transaction signature currently uses Ed25519 until L1 enables native PQ signers.

Consult subsystem guides before touching specialized areas:

- **Costs, Rent & Economics (Measured on Mainnet):** [`docs/COSTS_AND_ECONOMICS.md`](docs/COSTS_AND_ECONOMICS.md)
- **Integrator Guide (Zero-SDK, Claim Links, Swaps, Single-Use Cards & CPI):** [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md)
- On-chain sBPFv3 program: [`program/AGENTS.md`](program/AGENTS.md)
- Wire layout & stability: [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)
- Architecture & state geometry: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Cryptographic & Post-Quantum Response Guide: [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md)
- Engineering & Empirical Review: [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md)
- Gateway deployment guide: [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md)
- Release, verifiable build & artifact register: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) · [`scripts/README.md`](scripts/README.md) · [`idl/README.md`](idl/README.md)
- TypeScript SDK (`@audren-xyz/sdk@1.12.0`): [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md) · [`packages/sdk/README.md`](packages/sdk/README.md)
- Web App (`audren.xyz`): [`apps/web/AGENTS.md`](apps/web/AGENTS.md) · [`apps/web/README.md`](apps/web/README.md)

---

## 1. Workspace Boundaries

- **`crates/audren-core/`** — `#![no_std]`, zero dependencies, single source of truth for `PROTOCOL_VERSION = 1`, `TREE_DEPTH = 31`, `IMT_DEPTH = 30`, 12 canonical `audren_*` PDA seeds, 9 `AUDR*` account magics, 22 contiguous instruction tags (`0x01..=0x16`), `audren/pq/*` domain separators, and 25 `AudrenError` codes (`7000..=7047`).
- **`crates/audren-stark-core/`** — `#![no_std]` KoalaBear (`p = 2^31 - 2^24 + 1`) field arithmetic, `Poseidon2-KB(t=16)`, full-ZK `SmallWood+GKR` (`SW128-DB`, `TREE_DEPTH = 31`, `95 <= 96` packed lanes, `0 B` setup), and Depth-30 SHA-256 Indexed Nullifier Merkle Tree (`IMT_ZEROS`).
- **`crates/audren-prover/`** — Native + `wasm32-unknown-unknown` `SmallWood+GKR` prover (`audren_prover.wasm`, `420,792 B`, SHA-256 `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999`), `RFC 8554 LMS_H10`, IETF X-Wing, `21 B` / `13 B` 24-bit view-tag memos, and BIP-350 Bech32m (`aud1...`, `audpq1...`, `audb1...`).
- **`crates/audren-cpi/`** — `#![no_std]` zero-allocation Solana program CPI crate (`pinocchio` default + `--no-default-features` pure wire encoders), tested end-to-end via `tests/mock-cpi-caller/`.
- **`program/`** — Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 program manifest (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`, `audren.so`, `521,240 B` Docker verifiable ELF, raw SHA-256 `ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072`, `solana-verify` executable hash `a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6`, OtterSec `verify.osec.io` verified on commit `3681140beaefb771737c60e4e77e5b83b68e2823`, embedded `.security.txt`, on-chain Program Metadata `idl` `AeLHpaeFFKsomEGS2fJK277iEWsUoJoA765ya9Zs782h` & `security` `CBwehmeNbMVqhRzV2nALq98RkojehutTusdUWnZQEdQ6`, `0` curve syscalls, Mainnet slot `482734744` & Devnet slot `534172730`). Always check both root and `program/` Cargo manifests.
- **`crates/audren-client/`** — Official Rust SDK (`AudrenWallet`, `ReadOnlyViewKey`, direct `gMA` scanner, Mode 1/2/3 selective disclosure + first-class Proof Permissions `audren-permission/v1`, and 8-suite LiteSVM E2E & adversarial matrix).
- **`crates/audren-ffi/`** — Zero-panic UniFFI `0.32.2` native mobile bridge (`<REDACTED>` debug protection) generating Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) SDKs plus `cross_sdk_litesvm`.
- **`packages/sdk/`** — Official optional TypeScript ESM SDK (`@audren-xyz/sdk@1.12.0`, `.`, `/prover`, `/idl`, `/worker`, dynamic `4/8/12 kB` chunking, `SIMD-0759` TxV2 `0x82` FIPS 204 `ML-DSA-44` signers, dynamic wallet/pool asset discovery for any SPL & Token-2022 mint, Direct Self-Pay Vault executor, warm incremental `gMA` sync, Intelligent Payment Planner, One-Way Escrow Payouts, Zero-KEM Bearer Claim Links, Delegated Single-Use/`N`-Use Spending Cards, Contact-Channel Reuse, Encrypted Vault Backup, Mode 1 Post-Spend Receipts, `WalletPermissionController` & `PermissionProofVerifier`, `AudrenSwapRouter`, `AudrenGatewayClient` targeting `audren-gateway/v1`).
- **`apps/web/`** — Next.js 16 static export + Cloudflare Worker (`audren.xyz`) built on the Swiss Private Ledger Design System, with interactive animated walkthroughs, `/gateways/` Policy Builder, and live `0 B`-setup browser WASM `/demo/`.

---

## 2. Pinned Toolchain Matrix

| Component | Pin | Source of Truth |
|---|---|---|
| Rust host toolchain | `1.97.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) | `rust-toolchain.toml` |
| Solana / Agave CLI & `cargo-build-sbf` | `4.3.0`, platform-tools `v1.57`, `--arch v3` | `scripts/build-sbf.py`, `scripts/upgrade-program.sh` |
| Verifiable Build Docker image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` | `scripts/upgrade-program.sh`, `.github/workflows/ci.yml`, `.github/workflows/verifiable-build.yml` |
| `solana-verify` CLI | `v0.5.2` | `scripts/upgrade-program.sh` |
| Solana Program Metadata CLI | `@solana-program/program-metadata@0.11.0` | `scripts/upgrade-program.sh`, `.github/workflows/verify-production.yml` |
| Python | `>= 3.11` | `scripts/build-sbf.py`, `idl/*.py` |
| Node.js & pnpm | Node `22+`, **`pnpm 10`** (`CI=1 npx --yes pnpm@10 ...`) | `package.json`, `.github/workflows/*.yml` |
| Kotlin / JVM | JDK `21` + Gradle `9.7.1` | `packages/kotlin/build.gradle.kts` |
| Swift | Swift `5.10+` on macOS | `packages/swift/Package.swift` |

---

## 3. Mandatory Protocol Invariants

1. **Zero Elliptic-Curve Spend Proofs & `0 B` Setup:** Enforced mechanically by `python3 idl/verify-idl.py` across manifests, lockfiles, `audren_prover.wasm`, and `audren.so`. Never add `ark-bls12-381`, `ark-bn254`, `groth16-solana`, `blst`, or `.pk`/`.upk` ceremony files.
2. **sBPFv3 Release Profile Discipline:** Keep `overflow-checks = false` in `program/Cargo.toml` `[profile.release]` (using explicit `checked_add`/`checked_sub` on every financial and index operation) to stay cleanly within Solana CU caps (`~521 KB` ELF).
3. **Escrow Custody Isolation (`0x0A ExecViaEscrow`):** Nullifiers insert into the Depth-30 IMT before external router CPI; only the active system-owned `audren_escrow` shard (`0..16`) signs; all vault custody accounts and program PDAs are blocked from `router_accounts`; exact vault delta + `VaultGuard` + Token-2022 `PermanentDelegate`/`CpiGuard` checks enforced.
4. **Byte-for-Byte Cross-Language Parity:** `spec/test-vectors.json` (`audren-test-vectors/v1`) MUST pass across Rust (`audren-client`), UniFFI (`audren-ffi`), TypeScript (`@audren-xyz/sdk`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`).
5. **WASM Mirror Parity:** `target/wasm32-unknown-unknown/release/audren_prover.wasm`, `packages/sdk/wasm/audren_prover.wasm`, and `apps/web/public/wasm/audren_prover.wasm` MUST stay byte-identical and match `CANONICAL_WASM_BYTES` / `CANONICAL_WASM_SHA256` pins.
6. **Governance & Exit Safety:** Never renounce pool authority while finite `VaultGuard` caps remain active (`ActiveGuardsBlockRenounce = 7042` enforced on-chain). Whole-note exits (`0x0B Exit`) remain open during `PAUSE_SOFT = 1` within per-mint `VaultGuard` limits (`0x15 CardSweepClose` is blocked; `0x16 EmergencySweepCard` remains open without a `VaultGuard` check).
7. **Neutral Protocol & Usefulness-First Ergonomics (PERMANENT PRODUCT PRINCIPLE):**
   - **Neutrality first:** Audren is a permissionless Solana protocol—users and developers MUST NEVER be forced to use our SDKs, our web app, or any Gateway. Always keep raw Solana instructions, published Codama/Anchor IDLs, `docs/WIRE_STABILITY.md`, direct wallet self-pay, custom gateway URLs, and direct `#![no_std]` CPI as first-class paths alongside our optional SDKs and Gateways.
   - **Usefulness-first UI/UX:** Move work from the user to the system. Auto-sync live pool state on load, cluster switch, seed change, and post-transaction (NEVER force users to click a manual "Sync" button or learn internal jargon like `gMA`); auto-quote fees; silently warm WASM; pre-fill smart defaults; and use progressive disclosure (`<details>` / calm drawers) so power controls stay reachable without adding clicks or cognitive load to first-time users.
   - **Swiss Private Ledger craft:** Keep the landing page and `/demo/` calm, editorial, outcome-led, visually crisp (`.demo-page` / `.lv-shell` / `.lv-workspace` / `DemoPrivacyLens`), and scannable across both non-technical and technical audiences.

---

## 4. Deterministic WASM Prover Rebuild Checklist

The canonical release binary (`audren_prover.wasm`, `420,792 B`, SHA-256 `d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999`) is built with pinned Rust `1.97.1` on `aarch64-apple-darwin` (verified byte-for-bit on every push by the `macos-15` CI job via `python3 idl/verify-idl.py`; Linux `x86_64` produces a functionally identical WASM verified for byte-for-bit `SmallWood+GKR` proof-output parity and zero-curve hygiene in CI):

```bash
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_EFF}=/cargo --remap-path-prefix=$(pwd)=/audren" \
  cargo +1.97.1 build -p audren-prover --target wasm32-unknown-unknown --release --no-default-features --features wasm
cp target/wasm32-unknown-unknown/release/audren_prover.wasm packages/sdk/wasm/audren_prover.wasm
cp target/wasm32-unknown-unknown/release/audren_prover.wasm apps/web/public/wasm/audren_prover.wasm
```

After updating the binary, update the SHA-256 and byte-size pins in:
- `packages/sdk/src/constants.ts`
- `apps/web/public/wasm/prover-worker.js`
- `apps/web/lib/protocol.ts`
- `apps/web/public/llms-full.txt`
- `docs/DEPLOYMENTS.md` and `AGENTS.md`

---

## 5. Open-Source Hygiene & Credential Boundaries (MANDATORY)

- **NEVER** commit, print, or document maintainer credential paths, operator keypairs, private RPC URLs, Cloudflare `account_id`s, or production secrets in tracked files.
- Supply deployment secrets strictly via environment variables or gitignored `wrangler.prod.jsonc` / `.dev.vars`.

---

## 6. Cold-Start Verification Gate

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
./scripts/build-mobile-sdks.sh
cargo +1.97.1 test -p audren-ffi --release --test conformance_ffi
cargo +1.97.1 test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
(cd packages/swift && swift test)
(cd packages/kotlin && gradle test)
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk build && CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check && CI=1 npx --yes pnpm@10 --dir apps/web deploy:dry-run
```
