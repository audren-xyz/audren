# `scripts/` — Build, Cluster Upgrade, Live E2E & Mobile SDK Runbook

Operational runbook for every script in `scripts/`. All four scripts are syntax-checked in CI (`Zero-Drift & Docs Verification`), and toolchain pins in `build-sbf.py` and `upgrade-program.sh` are cross-checked by `python3 idl/verify-idl.py`.

---

## 1. `scripts/build-sbf.py` — Deterministic Local sBPFv3 Builder & ELF Auditor

Builds isolated `#![no_std]` Solana programs (`program/`, `tests/mock-router/`, `tests/mock-hook/`, `tests/mock-cpi-caller/`) with pinned **Agave `4.3.0`**, **platform-tools `v1.57`**, **`--arch v3`**, and **Rust `1.97.1`**, and verifies ELF64 sBPFv3 headers (`e_machine = 247` / `0xF7` `EM_BPF`, `e_flags = 3`).

- **Prerequisites:** Python `>= 3.11` (`tomllib` stdlib). Installs pinned `cargo-build-sbf 4.3.0` automatically into gitignored `.scratch/sbf/4.3.0/`.
- **Ambient-env safety trap:** `build-sbf.py` intentionally refuses to run if any of `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_TARGET`, `CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS`, or `CARGO_PROFILE_*` are set in the shell environment (to guarantee deterministic compiler flags). Unset them before invoking.
- **Local vs Mainnet output path:** `build-sbf.py` targets `target/deploy/*.so` for LiteSVM and Devnet testing. Mainnet verifiable releases MUST use Docker via `./scripts/upgrade-program.sh build-verifiable` (outputs `program/target/deploy/audren.so` + `audren.verifiable.json`).

```bash
# Build all four sBPFv3 programs for LiteSVM E2E
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy

# Audit an existing ELF64 sBPFv3 binary
python3 scripts/build-sbf.py --check-elf target/deploy/audren.so

# Other flags: --offline, --jobs <N>, --version, --check <ELF>
```

---

## 2. `scripts/upgrade-program.sh` — Full Release, Upgrade, Metadata & OtterSec Verifier

Single authoritative entrypoint for building verifiable Mainnet binaries, upgrading Devnet/Mainnet, running idempotent `[1c]` Pool #0 `InitRootHistory`, syncing on-chain Solana Program Metadata (`idl` + `security`), submitting & polling OtterSec Verified Builds (`verify.osec.io`), cutting immutable `v<version>` GitHub Releases, and auditing live clusters.

- **Prerequisite for `devnet`/`mainnet` (unless `SKIP_INIT_ROOT_HISTORY=1`) and `check <devnet|mainnet>`:** `packages/sdk/dist/` must be built first (`pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build`) because `upgrade-program.sh` runs a preflight check on `@audren-xyz/sdk` + `@noble/curves` before executing step `[1c]` `InitRootHistory` and imports `packages/sdk/dist/index.js` during `check` step `2b`.
- **Credentials:** Reads standard environment variables (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`), or sources an operator-supplied env file when `AUDREN_ENV_FILE` is set. Never prints secrets.

### Subcommands (All 9)

| Subcommand | What It Does |
|---|---|
| `build-verifiable` | Runs digest-pinned `solanafoundation/solana-verifiable-build` Docker container (`Agave 4.3.0`, `v1.57`, `sBPFv3`) -> writes `program/target/deploy/audren.so` and stamps `audren.verifiable.json` with `head_commit`, `elf_sha256`, `program_tree`, `core_tree`, `version`, `worktree_clean` |
| `devnet` | Runs `idl/verify-idl.py`, deploys `audren.so` to Devnet, runs `[1c]` `InitRootHistory` on Pool #0, publishes & round-trip verifies on-chain `security` & `idl` Program Metadata |
| `mainnet [--commit <sha>]` | Requires clean, pushed commit + green GitHub Actions `CI` (`require_commit_ci_green`, overridable via `ALLOW_UNVERIFIED_CI=1`) + matching `audren.verifiable.json`; two-step RPC buffer deploy -> `[1c]` `InitRootHistory` -> Program Metadata (`security` + `idl`) -> OtterSec Verify PDA + `verify.osec.io` remote poll -> annotated immutable `v<version>` tag + GitHub Release |
| `metadata <devnet\|mainnet>` | Publishes & round-trip verifies both `security` and `idl` Program Metadata accounts |
| `idl <devnet\|mainnet>` | Publishes & round-trip verifies `idl` (`5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn`) only |
| `security <devnet\|mainnet>` | Publishes & round-trip verifies `security` (`GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj`) only |
| `verify <mainnet\|devnet> [--commit <sha>]` | Updates Otter Verify PDA (`FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt`) and polls `verify.osec.io` |
| `release [--commit <sha>]` | Requires green GitHub Actions `CI` (`require_commit_ci_green`); cuts annotated `v<version>` tag and publishes GitHub Release with `audren.so`, `.sha256`, `audren_joinsplit.pk`, `transcript.json`, IDLs, `security.json`, and (when `AUDREN_XCFRAMEWORK_ZIP` or `packages/swift/AudrenFFI.xcframework` is present) `AudrenFFI.xcframework.zip` + `AudrenFFI.xcframework.zip.sha256` |
| `check <devnet\|mainnet>` | Read-only audit (requires `packages/sdk/dist/`): checks deployed executable hash, on-chain `idl` & `security` Program Metadata parity, step `2b` live Pool #0 PDA verification (`PoolState`, `GlobalRootHistory`, `PoolGuardian`, and WSOL/USDC `VaultGuard`), OtterSec `is_verified: true`, `apps/web/lib/protocol.ts` / `docs/DEPLOYMENTS.md` parity, and (on Mainnet) GitHub Release `v<version>` asset & `audren.so.sha256` parity + org/repo metadata |

### Environment Variables

| Variable | Default / Purpose |
|---|---|
| `AUDREN_ENV_FILE` | Optional path to a local shell env file to source before execution |
| `MAINNET_RPC_URL` | Required for Mainnet subcommands |
| `DEVNET_RPC_URL` | Required for Devnet subcommands |
| `AUDREN_KEYPAIR_PATH` | Upgrade authority / fee-payer keypair JSON (default: `~/.config/solana/id.json`) |
| `AUDREN_PROGRAM_ID` | Target program ID (default: `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`) |
| `AUDREN_SO_PATH` | Optional explicit path to sBPFv3 `.so` binary |
| `AUDREN_XCFRAMEWORK_ZIP` | Optional path to a prebuilt `AudrenFFI.xcframework.zip` to attach (with `AudrenFFI.xcframework.zip.sha256`) to the GitHub Release (otherwise auto-zips `packages/swift/AudrenFFI.xcframework` if present) |
| `AUDREN_SOLANA_BIN` | Optional explicit path to `solana` CLI binary |
| `SOLANA_PRIORITY_FEE_MICROLAMPORTS` | Priority fee for deploy/metadata txs (default: `50000`) |
| `SOLANA_DEPLOY_TWO_STEP` | Force two-step `write-buffer --use-rpc` + `deploy --buffer --use-rpc` (enabled by default on Mainnet) |
| `SKIP_INIT_ROOT_HISTORY` | Set `1` to skip step `[1c]` idempotent Pool #0 `InitRootHistory` |
| `ALLOW_UNVERIFIED_DEPLOY` | Set `1` to bypass clean-pushed Docker verification guard (Devnet/emergency only; never for Mainnet releases) |
| `ALLOW_UNVERIFIED_CI` | Set `1` to bypass `require_commit_ci_green` guard on `mainnet` / `release` (default `0`; never for standard releases) |
| `AUDREN_SUBMIT_REMOTE` | Set `1` to also submit a remote `verify.osec.io` job on `devnet` (always submitted on `mainnet`; default `0`) |
| `AUDREN_VERIFY_POLL_ATTEMPTS` | Max polling attempts waiting for OtterSec remote attestation |
| `ALLOW_RELEASE_RETARGET` | Override existing tag guard during `release` (blocked on GitHub by zero-bypass tag ruleset `28192228`) |
| `ALLOW_CROSS_COMMIT_RELEASE` | Allow cutting release from a commit different from current `HEAD` |

---

## 3. `scripts/live-cluster-e2e.mjs` — Live Cluster Pool Bootstrap, ALT Creator & E2E Suite

Runs real Solana Transaction v1 (`0x81`) flows against Devnet or Mainnet using `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (WASM). Requires `packages/sdk` built (`dist/`) and reads `DEVNET_RPC_URL` / `MAINNET_RPC_URL` and `AUDREN_KEYPAIR_PATH` (default: `~/.config/solana/id.json`; optionally set `AUDREN_ENV_FILE` to load a local env file).

| Flag / Env Var | Purpose |
|---|---|
| `--cluster <devnet\|mainnet>` | Target Solana cluster (default: `devnet`) |
| `--init-only` | Run idempotent `InitPool`, `InitLane` (`0..=3`), `InitRootHistory`, and `vault_auth` WSOL ATA creation only |
| `--init-root-history` | Run idempotent `InitRootHistory` (Tag 4) migration on Pool #0 (invoked automatically by `upgrade-program.sh`) |
| `--init-guards` | Configure Pool #0 `PoolGuardian` and WSOL/USDC `VaultGuard` (`UpdatePool` Tag 8 actions 4 & 5); companion flags: `--guardian <pubkey>`, `--guard-window-slots <u64>`, `--wsol-max-outflow <u64>`, `--wsol-max-single-tx <u64>`, `--usdc-max-outflow <u64>`, `--usdc-max-single-tx <u64>`, `--disable-guards`, `--reset-guard-used` |
| `--create-pool0-alt` | Create, extend in `<= 25`-address batches, and permanently freeze the canonical 73-entry Pool #0 ALT |
| `--root-epoch-interval <u64>` | Custom `root_epoch_interval` for new pool initialization (default: `32`) |
| `--with-swap` (or `AUDREN_E2E_SWAP=1`) | Execute live Mainnet `ExecViaEscrow` Jupiter swap (also accepts `AUDREN_E2E_SWAP_OUT_MINT`, `JUPITER_API_KEY`, `JUPITER_API_URL`) |
| `--spl-mint <pubkey>` / `--spl-amount <u64>` | Also test a live SPL / Token-2022 `Deposit` (env equivalents: `AUDREN_E2E_SPL_MINT`, `AUDREN_E2E_SPL_AMOUNT`; optional `AUDREN_PROGRAM_ID` override) |

```bash
# Example: check syntax or run full Devnet E2E
node --check scripts/live-cluster-e2e.mjs
node scripts/live-cluster-e2e.mjs --cluster devnet
```

---

## 4. `scripts/build-mobile-sdks.sh` — UniFFI Binding Regeneration & Mobile Packaging

Maintainer script for regenerating Swift & Kotlin bindings from `crates/audren-ffi` and building cross-compiled mobile binaries.

> **Important:** Swift and Kotlin bindings are **already committed** in git. To run `swift test` or `gradle test` without editing `crates/audren-ffi`, run `cargo build -p audren-ffi --release` instead of `bindings`.

| Subcommand | Purpose & Prerequisites |
|---|---|
| `./scripts/build-mobile-sdks.sh bindings` | Builds `audren-ffi` (`--release`), runs `uniffi-bindgen` for Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`), and **automatically applies idempotent `<REDACTED>` secret-redaction overrides** to all 20 secret-bearing structs (`FfiAudrenKeys`, `FfiDefiSessionKeypair`, `FfiFullViewingKey`, `FfiProveHoldingsParams`, `FfiEncryptedMemo`, `FfiDynamicMemoPrep`, `FfiDynamicDepositPrep`, `FfiDecryptedMemo`, `FfiDepositParams`, `FfiExecCtxHashParams`, `FfiExecViaEscrowParams`, `FfiIngestLanePagesResult`, `FfiIngestNullifierPagesResult`, `FfiJoinSplitOutputSpec`, `FfiProveJoinSplitFromStoreParams`, `FfiEncodeBearerNoteParams`, `FfiDecodedBearerNote`, `FfiPreparedBearerNote`, `FfiPreparedDynamicBearerDeposit`, `FfiInspectedBearerNote`) in both `audren_ffi.kt` (`toString()`) and `AudrenSDK.swift` (`CustomStringConvertible` & `CustomDebugStringConvertible`). Verified automatically by `python3 idl/verify-idl.py`. |
| `./scripts/build-mobile-sdks.sh ios` | macOS + Xcode (`lipo`, `xcodebuild`) + rustup targets `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` -> outputs `packages/swift/AudrenFFI.xcframework`. |
| `./scripts/build-mobile-sdks.sh android` | Android NDK + `cargo install cargo-ndk` + rustup targets `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android` -> outputs `packages/kotlin/src/main/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libaudren_ffi.so`. |
