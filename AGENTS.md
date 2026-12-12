# Audren — Master Repository Agent & Operations Handbook

Standalone open-source repository for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`) — the zero-crank Solana shielded protocol, `#![no_std]` `audren-cpi` program CPI crate, BLS12-381 Groth16 circuit & WASM prover, published IDLs, four Apache-2.0 SDKs (Rust, TypeScript, Swift, Kotlin), and Web App (the canonical standalone Gateway v1 reference lives in [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) including published `@audren-xyz/gateway-core` on npm).

> **Cryptographic Posture (Radical Honesty):** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

Use this handbook first for any investigation, bug fix, dependency update, documentation change, or production deployment, then consult the subsystem guide for the area you are touching:

- On-chain sBPFv3 program: [`program/AGENTS.md`](program/AGENTS.md)
- Core layouts & wire SSOT: [`crates/audren-core/README.md`](crates/audren-core/README.md) · [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)
- `#![no_std]` Solana program CPI SDK: [`crates/audren-cpi/README.md`](crates/audren-cpi/README.md)
- BLS12-381 Groth16 circuit, ceremony & WASM prover: [`crates/audren-circuits/README.md`](crates/audren-circuits/README.md) · [`ceremony/README.md`](ceremony/README.md)
- Rust SDK & LiteSVM E2E: [`crates/client/README.md`](crates/client/README.md)
- UniFFI native mobile bridge: [`crates/audren-ffi/README.md`](crates/audren-ffi/README.md)
- TypeScript SDK (`@audren-xyz/sdk@2.0.30`, `/idl`, `/prover`, `/worker`): [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md) · [`packages/sdk/README.md`](packages/sdk/README.md)
- Swift SDK (`AudrenSDK`): [`packages/swift/AGENTS.md`](packages/swift/AGENTS.md) · [`packages/swift/README.md`](packages/swift/README.md)
- Kotlin SDK (`xyz.audren.sdk`): [`packages/kotlin/AGENTS.md`](packages/kotlin/AGENTS.md) · [`packages/kotlin/README.md`](packages/kotlin/README.md)
- Standalone Audren Gateway v1 (`audren-gateway/v1`, [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)): [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md)
- Landing Page, `/gateways/` Policy Builder & Web Vault (`audren.xyz`): [`apps/web/AGENTS.md`](apps/web/AGENTS.md) · [`apps/web/README.md`](apps/web/README.md)
- Build, upgrade, E2E & mobile packaging scripts: [`scripts/README.md`](scripts/README.md)
- Canonical cluster addresses, tx evidence & release register: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) · [`idl/README.md`](idl/README.md)
- Empirical Scalability, Contention, Rent & Solana PQ Engineering Review (**institutional design record — read before proposing architecture changes**): [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md)
- Post-Quantum Security & Cryptographic Response Guide (**MUST be researched, reviewed & synced on every security/protocol/release pass — see Section 10**): [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md)

---

## 1. Frozen Protocol & Ceremony Artifacts (DO NOT MODIFY casually)

Never modify these files unless executing an explicit, planned on-chain protocol upgrade or new BLS12-381 Phase-2 ceremony adoption:

- **`program/src/**` & `program/Cargo.toml` (plus `crates/audren-core` wire inputs & `program/Cargo.lock`)** — Audren `v2.0.0` sBPFv3 binary (`303,792 B` verified Docker build on commit `92dac860c69c33acc36a5ca159749d59fa2877d6`, SHA-256 `d16b022a27dae5fc2ee3683fd71f2201708d6f88ef778f538ec15cf319d557d2`, `solana-verify` hash `a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd`, deployed on Solana Mainnet slot `479,478,184`). Never enable `--features test-vk-rotation` on production builds.
- **`crates/audren-circuits/params/audren_joinsplit.pk`** (and its byte-identical mirrors at `packages/sdk/wasm/audren_joinsplit.pk` and `apps/web/public/wasm/audren_joinsplit.pk`) — Frozen BLS12-381 BGM17 Phase-2 compressed proving key (`8,105,136 B`, SHA-256 `1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6`).
- **`packages/sdk/wasm/audren_joinsplit.upk`** (and its byte-identical mirror at `apps/web/public/wasm/audren_joinsplit.upk`) — Frozen uncompressed proving key (`16,210,224 B`, SHA-256 `4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09`) enabling fast single-threaded WASM loading.
- **`program/src/vk_generated.rs` & `ceremony/transcript.json`** — Frozen release assets (`VK_IS_CEREMONY_FROZEN = true`, `vk_generated_rs_sha256 = 4341cc94e0b899b420a1d817b809d478c635215506228ca8ab60b29925d1a622`, `transcript.json` SHA-256 `a3c3210fee77c24dcd8c1a02f102b236cddaa792b942d3aadbe7d079f5de0c6c`, anchored to Zcash `phase1radix2m15` SHA-256 `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933`). Enforced by both `ceremony verify` and `idl/verify-idl.py`. Never overwrite `vk_generated.rs` unless running a full ceremony replacement or `RotateVk` adoption.

---

## 2. Workspace Boundaries

- **`crates/audren-core/`** is `#![no_std]` with zero dependencies and is the single source of truth for `PROTOCOL_VERSION = 2`, all 18 canonical `audren_pq1_*` PDA seeds, 14 fixed-size `AUDQ*` accounts (`<= 10,240 B`), 10 instruction tags `0x10..=0x19` (failing closed on unrecognized tags), tight `CU_LIMIT_*` constants (incl. `CU_LIMIT_ROTATE_VK = 600_000`), `audren/pq1/*` domain separators, and 42 `AudrenError` codes (`6000..=6041`).
- **`crates/audren-cpi/`** is a `#![no_std]` zero-allocation Solana program CPI crate (`pinocchio` default feature + `--no-default-features` pure wire encoders) for `OpenPage`, `Deposit` (incl. `0x10 SEPARATE_RENT_PAYER`, `0x20 DYNAMIC_MEMO`, `0x40 DEPOSIT_FLAG_KEM_CAPSULE`), `RegisterKemKey`, `Transact`, and `ArchiveRoot`, tested end-to-end via `tests/mock-cpi-caller/`.
- **`crates/audren-circuits/`** owns the frozen BLS12-381 Groth16 `JoinSplitRedundantForestCircuit` (`27,166` R1CS, `2^15 = 32,768` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars, HorizenLabs `POSEIDON2_BLS_3_PARAMS`), `ceremony` CLI, and the `wasm32-unknown-unknown` `extern "C"` prover compiled to `audren_circuits.wasm` (`880,349 B`, SHA-256 `b40616d40ad0c1da20fe466fcdfeff2faa7de3797778bc856ed1e5401e828072`).
- **`program/`** is an isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 program manifest excluded from the root Cargo workspace (native Solana BLS12-381 syscalls + radix-2^29 `Poseidon2(t=3)`). Always check both manifests independently.
- **`tests/mock-router/`**, **`tests/mock-hook/`**, and **`tests/mock-cpi-caller/`** are isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 programs used by `litesvm_e2e`.
- **`crates/client/`** provides the Rust SDK (native BLS12-381 Groth16 prover, X-Wing `draft-connolly-cfrg-xwing-kem-11`, dual Bech32m `aud1...` compact + `audpq1...` full addresses, `KemKeyRegistry`, PQ symmetric `nk` self-memos, `audren-bearer/v2`, `CompactWalletStore`, `GlobalRootHistory` snapshot selection, zero-crank auto-`OpenPage`, selective timelock + `RotateVk` + `TripSoundnessCanary` + `ArchiveRoot` builders, Mode 1/2/3 disclosures, and LiteSVM E2E suites).
- **`crates/audren-ffi/`** is the zero-panic UniFFI `0.32.2` native FFI facade (`138` zero-panic exports, `23` `<REDACTED>` sensitive structs) over `crates/client` generating Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) mobile SDKs plus `cross_sdk_litesvm`.
- **`spec/test-vectors.json`** (`audren-test-vectors/v2`) is the canonical cross-language conformance suite verified byte-for-byte by Rust, UniFFI, TypeScript (plus all 3 official IETF `draft-connolly-cfrg-xwing-kem-11` KATs), Swift, and Kotlin.
- **`idl/`** owns deterministic Codama v1.8.0 and Anchor v0.31+ IDL generation (`idl/generate-idl.py`), `idl/security.json` version alignment, and the zero-drift CI verifier (`idl/verify-idl.py`).
- **`packages/sdk/`** is the unified TypeScript ESM SDK published on npm as **`@audren-xyz/sdk@2.0.30`** (`@audren-xyz/sdk`, `/idl`, `/prover`, `/worker`, pure-JS `@noble/curves/bls12-381`, X-Wing, `AudrenSwapRouter`, `AudrenGatewayClient`). See [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md#3-publishing--upgrading-audren-xyzsdk-on-npm).
- **`apps/web/`** is the Next.js 16 static export + Cloudflare Worker landing page, `/gateways/` policy builder, Mainnet-first Wallet Vault (Tx v1 `0x81` Direct Self-Pay, PQ self-memos + X-Wing recipient memos + `KemKeyRegistry`, `nk-pq1` encrypted IndexedDB storage), browser WASM Sandbox, and AI-agent discovery docs (`apps/web/public/llms*.txt`).

---

## 3. Pinned Toolchain Matrix

| Component | Pin | Source of Truth |
|---|---|---|
| Rust host toolchain | `1.97.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) | `rust-toolchain.toml`, `.github/workflows/ci.yml` |
| Solana / Agave CLI & `cargo-build-sbf` | `4.3.0`, platform-tools `v1.57`, `--arch v3` | `scripts/build-sbf.py`, `scripts/upgrade-program.sh`, `program/Cargo.toml` |
| Verifiable Build Docker image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` | `scripts/upgrade-program.sh`, `.github/workflows/ci.yml` |
| `solana-verify` CLI | `v0.5.2` | `scripts/upgrade-program.sh` |
| Program Metadata CLI | `@solana-program/program-metadata@0.11.0` | `scripts/upgrade-program.sh` |
| Python | `>= 3.11` | `scripts/build-sbf.py`, `idl/*.py` |
| Node.js & pnpm | Node `22+`, **`pnpm 10`** (`CI=1 npx --yes pnpm@10 ...` on pnpm 11 hosts) | `.github/workflows/*.yml`, `package.json` |
| Kotlin / JVM | JDK `21` (Temurin) + Gradle `9.7.1` | `packages/kotlin/build.gradle.kts`, `.github/workflows/ci.yml` |
| Swift | Swift `5.10` on macOS 13+ / Xcode | `packages/swift/Package.swift`, `.github/workflows/ci.yml` |

---

## 4. Mandatory Protocol Invariants

1. **Pure BLS12-381 Supply-Chain & Byte-for-Byte Wire Parity:** Enforced mechanically by `idl/verify-idl.py` across production manifests, production lockfiles (`program/Cargo.lock`, `packages/sdk/pnpm-lock.yaml`, `apps/web/pnpm-lock.yaml`), source, `audren_circuits.wasm`, and `audren.so`. Keep `JUPITER_CPI_EXCLUDED_DEXES` synced verbatim across Rust, SDK, and Web. Keep `audren_circuits.wasm` (2 copies), `audren_joinsplit.pk` (3 copies), and `audren_joinsplit.upk` (2 copies) byte-identical.
2. **Escrow custody isolation (`ExecViaEscrow` `0x15`) & atomic WSOL unwrap (`Transact` `0x14`):** `NullifierPDA` created before external CPI; only the active system-owned zero-data `audren_pq1_escrow` shard (`0..16`) signs; all program-owned `audren_pq1_*` PDAs, `vault_auth`/`unwrap` PDAs, vault custody ATAs, `vault_guard_in`, and relayer `fee_ata` are blocked from `router_accounts`; canonical ATA + exact vault delta + anti-aliasing + Token-2022 `TransferFeeConfig`/`TransferHook` isolation enforced.
3. **Unified `H = 26` forest, `A_global`, X-Wing memos & interim-curve safeguards:** Unified `H = 26` forest (`52` peaks + `17` direct scalars = `69` public inputs, `100,663,295` bundles), inline `GlobalRootHistory` (`AUDQRT01`), 1-tx X-Wing (`draft-connolly-cfrg-xwing-kem-11`) capsules in `KemEnvelopePage`, selective timelock (`PoolState.timelock_delay_slots`), tested in-place `RotateVk` (`<= 600k CU`, `554,062 CU` measured on `test-vk-rotation`), escalation-only `PoolGuardian`, per-mint `VaultGuard`, provably unsatisfiable `TripSoundnessCanary` (`0x18`), and pause-exempt `128 B` `ArchiveRoot` (`0x19`) anchoring `sha256_root_32B`.
4. **Solana Transaction v1 (`0x81`, `4,096 B`) & sBPFv3 Discipline:** Standard single-instruction flows (including 2-capsule X-Wing private transfers + 4 simultaneous `OpenPage` rollovers) fit in a single `4,096 B` Tx v1; rare extreme combinations (e.g., 2-capsule unwrap + 4 rollovers or 2 paid X-Wing `cm2` merges) pre-open rollover pages separately or execute 1 paid merge per tx (see [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)). See [`program/AGENTS.md`](program/AGENTS.md) for heap arena, 4 KiB stack frame, pure-`u128` rent, and `>= 1` lamport zero-rent floor rules.

### Architectural Decisions & Empirical Boundaries (Do Not Re-Litigate Without Trigger)

Full measurements, commands, and trade-off proofs live in [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md). Do **not** propose sharding, multi-tx proof upload staging, or modifying the frozen `v2.0.0` ELF (`d16b022a...`) unless a concrete trigger below is hit:

- **Unopinionated protocol primitive first:** Audren's core surface is shielded notes/transfers (`0x12`/`0x14`), outbound arbitrary CPI (`ExecViaEscrow` `0x15` via 16 sharded escrows), inbound `#![no_std]` program CPI (`crates/audren-cpi`), Mode 1/2/3 selective disclosure, and optional replaceable gateways (`audren-xyz/gateway`). Aggregator swaps (`AudrenSwapRouter`), Kamino Lending/Vaults, and the `audren.xyz` Web Vault are live Mainnet reference integrations — never couple core program, SDK, or gateway invariants to a specific DEX or lender.
- **Single-tx BLS12-381 interim discipline & `SIMD-0742` / `SIMD-0759` wire math:** Keeping normal settlement strictly 1-tx on interim `BLS12-381` Groth16 is intentional. Even after `SIMD-0742` (`8,192 B` Tx v1, merged Nov 30, 2026, activation unscheduled), pairing a `3,582 B` 2-capsule X-Wing transfer with a draft `SIMD-0759` `3,734 B` ML-DSA-44 v2 signer leaves only `1,132 B` (`872 B` w/ 4 `OpenPage`s) for a replacement proof (`~4,802 B` w/ Ed25519 or `3,301 B` / `3,041 B` w/ 4 `OpenPage`s under a hypothetical future `1,565 B` Falcon-512 signer). Wait for both `SIMD-0579` (merged Nov 27, 2026, `Idea` status) and practical single-tx PQ proof budgets before building a STARK verifier.
- **Single-pool contention & Agave `4.5.0` dynamic reconciliation:** All `Deposit`, `Transact` (incl. Full Exits), and `ExecViaEscrow` write `TreeState` + `RentVault`; 16 escrow shards isolate DeFi custody and escrow ATA locks rather than bypassing `TreeState`. Controlled Agave `4.5.0-rc.1` runs proved `57.6M > 40M` single-slot dynamic CU reconciliation (`64/64` Exits, `50/50` Private `Transact`, `64/64` Deposits) and 16-gateway `24/24` 1-KEM bursts (`max 9/slot`, `9` zero-reprove `KemPageFull` retries since `ctx_hash` excludes page PDAs), modeling `~75–110` mixed Mainnet TPS and **`3.24 years`** of `H = 26` (`100,663,295`) forest life at `100k` ops/day (`32.4 years` at `10k/day`).
- **Client scaling & `SIMD-0437-3` rent:** Slab-shared byte-verified `SubrootMerkleCache` (`<= 25.60 MB` packed slabs) cuts `8.39M`-bundle warm sync to `5.84–7.05 ms` (TS) and `9.76–10.24 ms` (Swift UniFFI). Cold seed-only restoration at `1M` mixed ops reads `~750.3 MB` decoded account data (`~1,000.6 MB` base64 before JSON framing/compression across `>= 820` RPC calls; Rust `18.2 s` vs JS `5.4 min` X-Wing CPU). Live `SIMD-0437-3` (`2,575` lpb) auto-clamped Pool `#0` rent (`0.00037–0.0082 SOL`).
- **Governance & exit safety invariants:** Under `PAUSE_SOFT = 1` or at `MAX_BUNDLES`, a single note exceeding its mint's `VaultGuard.max_single_tx` (e.g., `> 100 SOL` on Mainnet WSOL) cannot exit in full (`6033`) and cannot emit change (`6027`/`6034`) — **never call `RenounceAuthority` while finite `VaultGuard` caps remain active**. On PDA smart-account authority handoff (e.g., Squads PQ / Blueshift Vector), remember `AcceptAuthority` increments `authority_epoch` and auto-revokes the prior `PoolGuardian`, so always rehearse guardian reinstallation immediately after acceptance.
- **Revisit triggers (only re-open on-chain scaling / next-gen forest design when hit):** cumulative utilization `>= 25%` (`25M` bundles), sustained appends `>= 250k` bundles/day, sustained X-Wing bursts `> 20` capsules/sec, or Solana L1 activation of both `SIMD-0579` and a single-tx PQ proof budget.

---

## 5. Deterministic WASM Prover Rebuild & Pin Checklist

Whenever `crates/audren-circuits` changes (never change the R1CS constraints without a new ceremony!), rebuild on **Linux `amd64`** (matching CI `ubuntu-latest` for canonical byte-for-bit release output; macOS `arm64` produces a functional local build that differs by 1 byte from Linux `amd64`), verify the SHA-256 digest before copying to the two mirrors, and update all pin/cache-buster sites enforced by `python3 idl/verify-idl.py`:

```bash
# Run on Linux amd64 (e.g. ubuntu-latest / Linux container) for canonical release bytes:
rustup target add wasm32-unknown-unknown
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_EFF}=/cargo --remap-path-prefix=$(pwd)=/audren" \
  cargo build -p audren-circuits --target wasm32-unknown-unknown --release --no-default-features --features wasm
sha256sum target/wasm32-unknown-unknown/release/audren_circuits.wasm
# Only after verifying the Linux amd64 digest, update both mirrors:
cp target/wasm32-unknown-unknown/release/audren_circuits.wasm packages/sdk/wasm/audren_circuits.wasm
cp target/wasm32-unknown-unknown/release/audren_circuits.wasm apps/web/public/wasm/audren_circuits.wasm
```

Update pins:
- `packages/sdk/src/constants.ts` (`CANONICAL_WASM_BYTES`, `CANONICAL_WASM_SHA256`, `CANONICAL_UPK_BYTES`, `CANONICAL_UPK_SHA256`, `CANONICAL_PK_BYTES`, `CANONICAL_PK_SHA256`)
- `apps/web/public/wasm/prover-worker.js` (constants + `?v=<wasm8>` & `?v=<upk8>`)
- `apps/web/lib/audren-prover.ts` (`WASM_SHA`, `?v=<wasm8>` & `?v=<upk8>`)
- `apps/web/lib/prover-worker-client.ts` (`PROVER_WORKER_URL` `?v=<worker8>`)
- `apps/web/public/llms-full.txt`, `docs/DEPLOYMENTS.md`, `AGENTS.md`

---

## 6. On-Chain Upgrade & Compliance Continuity (2-Commit Mainnet Release Pattern)

1. **Deterministic sBPFv3 binary & zero-drift parity:** Align the 13 version manifests (12 core/protocol/mobile/app manifests at `2.0.0`, plus `packages/sdk/package.json` at `@audren-xyz/sdk@2.0.30`), run `python3 idl/generate-idl.py && python3 idl/verify-idl.py`, build `packages/sdk`, and publish `@audren-xyz/sdk` (refreshing downstream lockfiles under `pnpm 10`) before pushing Commit 1.
2. **Commit 1 -> 4/4 CI Green -> Docker Verifiable Build -> Devnet -> Mainnet -> Commit 2:**
   - Push clean Commit 1 to `origin/main` and wait for all 4 GitHub Actions `CI` jobs to pass `completed / success`.
   - Build Docker verifiable ELF via `./scripts/upgrade-program.sh build-verifiable`.
   - Deploy Devnet first (`./scripts/upgrade-program.sh devnet` + `node scripts/live-cluster-e2e.mjs --cluster devnet --init-guards`), then Mainnet (`./scripts/upgrade-program.sh mainnet` — auto-extends `ProgramData`, deploys buffer, initializes Pool `#0` + guards, publishes & verifies `security`/`idl` Program Metadata, runs OtterSec `verify.osec.io` remote attestation — followed by `node scripts/live-cluster-e2e.mjs --cluster mainnet --init-guards` and `./scripts/upgrade-program.sh release --commit <COMMIT_1_SHA>` to cut the `v2.0.0` tag and GitHub Release).
   - **Commit 2:** Update `apps/web/lib/protocol.ts`, `docs/DEPLOYMENTS.md`, `AGENTS.md`, `program/AGENTS.md`, and `apps/web/public/llms*.txt` with Commit 1's SHA, Docker ELF SHA-256, `solana-verify` hash, and live tx signatures; deploy `apps/web` (`https://audren.xyz`) and standalone `audren-xyz/gateway` (`gateway.audren.xyz` & `devnet-gateway.audren.xyz`); sync `audren-xyz/examples` & `audren-xyz/.github`; confirm green per-job GitHub Actions CI/CD & Production Verification on `audren-xyz/audren`, CI & deploy checks on `audren-xyz/gateway`, 4-language parity CI on `audren-xyz/examples`, and clean content/revision sync on `audren-xyz/.github`.

---

## 7. CI/CD Workflows & Cross-Repo Verification Gate

- **`.github/workflows/ci.yml`:** 4 required jobs (`Zero-Drift & Docs Verification`, `Rust Circuits, sBPFv3, SDK, FFI & Kotlin (Android/JVM)`, `Swift (iOS/macOS) SDK Conformance`, `TypeScript SDK & Web App Build`) verifying Zcash `phase1radix2m15` + full ceremony, both production and `test-vk-rotation` sBPFv3 ELFs, bit-for-bit WASM rebuild, `litesvm_e2e`, `cross_sdk_litesvm`, Kotlin/Swift conformance, `.upk` web mirror, and zero-slop web gate.
- **`.github/workflows/deploy.yml`** & **`.github/workflows/verify-production.yml`:** Verify live `audren.xyz` (`audren_circuits.wasm`, `audren_joinsplit.pk`, `audren_joinsplit.upk`, `prover-worker.js`, `security.txt`), live `gateway.audren.xyz` / `devnet-gateway.audren.xyz` (v2 `rootsPda = CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY`), and OtterSec `verify.osec.io` parity.
- Always inspect per-job GitHub Actions conclusions across the 3 code repos (`audren-xyz/audren` CI/CD & Production Verification, `audren-xyz/gateway` CI & deploy checks, `audren-xyz/examples` 4-language parity CI), validate `audren-xyz/.github` docs/revisions, and verify live `https://audren.xyz` in a real browser + live `@audren-xyz/gateway-conformance` before calling any release done.

---

## 8. Open-Source Hygiene & Credential Boundaries (MANDATORY)

- **NEVER commit, print, or document internal maintainer credential paths, secret filenames, publisher accounts, private RPC URLs, Cloudflare `account_id`s, custom domain routes, or operator keypairs in tracked files.**
- Supply cluster credentials strictly via environment variables (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`, `AUDREN_ENV_FILE`, `NPM_CONFIG_USERCONFIG`) and gitignored `wrangler.prod.jsonc` / `.dev.vars`.
- **NEVER run `solana program close` on `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`.**

---

## 9. Cold-Start Verification Commands

```bash
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/live-cluster-e2e.mjs
cargo check --manifest-path program/Cargo.toml && cargo clippy --manifest-path program/Cargo.toml -- -D warnings && cargo test --manifest-path program/Cargo.toml
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
cargo clippy --workspace --tests -- -D warnings
cargo test -p audren-core && cargo test -p audren-circuits --release && cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors && cargo test -p audren-ffi --release --test conformance_ffi
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
CI=1 npx --yes pnpm@10 --dir apps/web install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir apps/web check && CI=1 npx --yes pnpm@10 --dir apps/web e2e:audit
cargo build -p audren-ffi --release && (cd packages/swift && swift test) && (cd packages/kotlin && gradle test)
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --features test-vk-rotation --sbf-out-dir target/deploy-vk-rot
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture
```

---

## 10. Mandatory Cryptographic & Post-Quantum Readiness Review Gate (NEVER SKIP)

Every protocol, SDK, circuit, web, or Gateway security review or release MUST re-verify primary sources across NIST/NSA/IETF, Solana L1 PQ milestones, Cloudflare WebPKI, and pairing/PQ-ZK cryptanalysis, update `**Last reviewed:**` and Section 6 in [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md), enforce radical cryptographic honesty (*"Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness."*), and synchronize all 14 user-facing surfaces enumerated in [`docs/CRYPTOGRAPHIC_RESPONSE.md#6-primary-source-research-ledger--review-policy`](docs/CRYPTOGRAPHIC_RESPONSE.md#6-primary-source-research-ledger--review-policy) across `audren-xyz/audren`, `audren-xyz/gateway`, `audren-xyz/examples`, and `audren-xyz/.github` with zero internal PRD jargon and passing the web zero-slop HTML/CSS gate.
