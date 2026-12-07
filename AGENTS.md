# Audren — Master Repository Agent & Operations Handbook

Standalone open-source repository for the **Audren** zero-crank Solana shielded protocol (`v1.7.0` deployed on Mainnet & Devnet, `PROTOCOL_VERSION = 1`), `#![no_std]` `audren-cpi` program CPI crate, BN254 Groth16 circuit & WASM prover, published IDLs, four Apache-2.0 SDKs (Rust, TypeScript, Swift, Kotlin), Web App, and bundled multi-cluster relayer (the canonical standalone Gateway v1 reference lives in [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) including published `@audren-xyz/gateway-core@1.1.1` on npm).

Use this handbook first for any investigation, bug fix, dependency update, documentation change, or production deployment, then consult the subsystem guide for the area you are touching:

- On-chain sBPFv3 program: [`program/AGENTS.md`](program/AGENTS.md)
- Core layouts & wire SSOT: [`crates/audren-core/README.md`](crates/audren-core/README.md) · [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md)
- `#![no_std]` Solana program CPI SDK: [`crates/audren-cpi/README.md`](crates/audren-cpi/README.md)
- BN254 Groth16 circuit, ceremony & WASM prover: [`crates/audren-circuits/README.md`](crates/audren-circuits/README.md) · [`ceremony/README.md`](ceremony/README.md)
- Rust SDK & LiteSVM E2E: [`crates/client/README.md`](crates/client/README.md)
- UniFFI native mobile bridge: [`crates/audren-ffi/README.md`](crates/audren-ffi/README.md)
- TypeScript SDK (`@audren-xyz/sdk`, `@audren-xyz/sdk/idl`, `@audren-xyz/sdk/prover`, `@audren-xyz/sdk/worker` since `v1.7.0`): [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md) · [`packages/sdk/README.md`](packages/sdk/README.md)
- Swift SDK (`AudrenSDK`): [`packages/swift/AGENTS.md`](packages/swift/AGENTS.md) · [`packages/swift/README.md`](packages/swift/README.md)
- Kotlin SDK (`xyz.audren.sdk`): [`packages/kotlin/AGENTS.md`](packages/kotlin/AGENTS.md) · [`packages/kotlin/README.md`](packages/kotlin/README.md)
- Standalone Audren Gateway v1 (`audren-gateway/v1`, [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)): [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md) · Bundled multi-cluster worker (`apps/relay/`): [`apps/relay/AGENTS.md`](apps/relay/AGENTS.md)
- Landing Page, `/gateways/` Policy Builder & Web Vault (`audren.xyz`): [`apps/web/AGENTS.md`](apps/web/AGENTS.md) · [`apps/web/README.md`](apps/web/README.md)
- Build, upgrade, E2E & mobile packaging scripts: [`scripts/README.md`](scripts/README.md)
- Canonical cluster addresses, tx evidence & release register: [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) · [`idl/README.md`](idl/README.md)
- Post-Quantum Security & Cryptographic Response Guide (**MUST be researched, reviewed & synced on every security/protocol/release pass — see Section 11**): [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md)

---

## 1. Frozen Protocol & Ceremony Artifacts (DO NOT MODIFY casually)

Never modify these files unless executing an explicit, planned on-chain protocol upgrade or new Groth16 Phase-2 ceremony adoption:

- **`program/src/**` & `program/Cargo.toml` (plus `crates/audren-core` wire inputs & `program/Cargo.lock`)** — Frozen deployed `v1.7.0` sBPFv3 binary (`203,792 B`, ELF SHA-256 `b4d2fe776326e09d9a11211c352582ee4dd5ce9a70e9305aa21eaf8f4eff6c34`, `solana-verify` hash `d1953ccc875084900609c1a0553ee497f2121211492a08853521f01bc53a0e0e`, OtterSec verified commit `b932f8c520f78a1beb4468f5e8c1f071e307330a`).
- **`crates/audren-circuits/params/audren_joinsplit.pk`** (and its byte-identical mirrors at `packages/sdk/wasm/audren_joinsplit.pk` and `apps/web/public/wasm/audren_joinsplit.pk`) — Frozen BGM17 Phase-2 proving key (`3,927,280 B`, SHA-256 `2b22603e466c79b6710e01898dc8b458b09a3ee905b25db996f0c59e76187ee4`).
- **`program/src/vk_generated.rs` & `ceremony/transcript.json`** — Frozen release assets (note: `ceremony/README.md` documents the erratum explaining why the frozen transcript header says `71+` while verified Hermez Phase 1 has `54` contributions + beacon). **Critical footgun:** `ceremony/transcript.json` pins `vk_generated_rs_sha256` (`a93911a19ea782bf276f8325e9e97f21fd4004372919bf3ca2a38a9851e668e8`), enforced by both `ceremony verify` and `idl/verify-idl.py`. Writing over `program/src/vk_generated.rs` via `gen_vk` (without `--dump-ts-poseidon`) or `ceremony export --out-vk program/src/vk_generated.rs` rewrites comment headers and immediately breaks both verifiers. Never overwrite `vk_generated.rs` unless running a full ceremony replacement.

---

## 2. Workspace Boundaries

- **`crates/audren-core/`** is `#![no_std]` with zero dependencies and is the single source of truth for `PROTOCOL_VERSION = 1`, all 15 canonical PDA seeds (`audren_*`, including `audren_roots` -> `249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7` bump `254`, `audren_guardian`, `audren_guard`, `audren_root_cp`), 11 account layouts (`AUD1*`, including `GlobalRootHistory` `AUD1RT01` `10,216 B`, `PoolGuardian` `AUD1GD01` `64 B`, `VaultGuard` `AUD1VG01` `96 B`, `RootCheckpoint` `AUD1CP01` `64 B`), 11 instruction tags (`0x00..=0x0A`, `Tag 4 = InitRootHistory`, `Tag 9 = TripSoundnessCanary`, `Tag 10 = ArchiveRoot`), 13 calibrated tight `CU_LIMIT_*` constants (incl. `CU_LIMIT_ARCHIVE_ROOT = 35_000`), proof/memo wire lengths (`192 B` Groth16, `72 B` versioned ciphertext / `106 B` SoA memo = `34 B` header/AAD + `72 B` ciphertext, `96` notes/page = `10,240 B`), `audren/v1/*` domain separators, and 34 `AudrenError` codes (`6000..=6033`; `6007 = InvalidRootRing`, `6008 = RootIndexOutOfBounds`, `6009 = RootHistoryMismatch`, `6033 = OutflowCapExceeded`).
- **`crates/audren-cpi/`** is a `#![no_std]` zero-allocation Solana program CPI crate (`pinocchio` default feature + `--no-default-features` pure wire encoders) enabling external on-chain programs to CPI into Audren `Deposit` (including `v1.7.0` `0x10 DEPOSIT_FLAG_SEPARATE_RENT_PAYER` for 0-lamport PDA depositors and `0x20 DEPOSIT_FLAG_DYNAMIC_MEMO` for on-chain `AUD1DYN1` amount stamping), `OpenPage`, `Transact` (`Tag 5`), and `ArchiveRoot` (`Tag 10`), tested end-to-end via `tests/mock-cpi-caller/`.
- **`crates/audren-circuits/`** owns the frozen BN254 Groth16 `JoinSplit4AryCircuit` (`17,861` R1CS, `2^15` FFT domain, 4-ary Depth-20 global MASP, 16-lane-capable), deterministic `gen_vk` (`--dump-ts-poseidon`) / `ceremony` binaries, and the `wasm32-unknown-unknown` `extern "C"` prover compiled to `audren_circuits.wasm` (`2,440,431 B`, SHA-256 `1f9c110f87e4a5f530f5fc391e6465b912d64316b0978ae17e4e2c98eb981963`).
- **`program/`** is an isolated `#![no_std]` `pinocchio 0.12.0` (SIMD-0449 `program_entrypoint_with_r2!`) sBPFv3 program manifest excluded from the root Cargo workspace so sBPFv3 dependencies never collide with host crates (`ark-groth16`, `litesvm`). Always check both manifests independently.
- **`tests/mock-router/`**, **`tests/mock-hook/`**, and **`tests/mock-cpi-caller/`** are isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 programs used by `litesvm_e2e` to test adversarial `ExecViaEscrow` target routers, Token-2022 `TransferHook` execution, and external `audren-cpi` program CPI callers.
- **`crates/client/`** provides the Rust SDK (native Groth16 prover, BIP-350 Bech32m `aud1...` addresses rejecting non-canonical `spend_pk` and low-order X25519 `view_pk` points, `is_valid_audren_address` / `build_audren_payment_uri` / `parse_audren_payment_uri`, `bearer` module implementing `audren-bearer/v1` portable PQ bearer notes, PQ symmetric `nk`-keyed self-memos, zero-indexer `CompactWalletStore`, unopinionated coin selection & multi-note consolidation planners `select_input_notes`/`plan_consolidation_pairs`/`plan_multi_note_spend`, `nk`-keyed Rendezvous HRW privacy-first ordinary Solana RPC scanner, `GlobalRootHistory` snapshot selection & uniform batched witness reconstruction, zero-crank auto-`OpenPage` planning, fallible `try_build_*` builders for Tags `0..=6` + builders for Tags `7..=10` including `PoolGuardian`/`VaultGuard`/`TripSoundnessCanary`/`ArchiveRoot`, calibrated CU helpers, deterministic `DefiSessionKeypair`, Mode 1 `SelectiveDisclosureProof`, Mode 2 `FullViewingKey`, Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v1` live ZK proof of holdings & `>= X` threshold reusing `vk_id = 0` off-chain), and 25 LiteSVM suites). Note: HTTP gateway calls (`AudrenGatewayClient`) and Solana Transaction v1 (`0x81`) serialization live in TypeScript (`packages/sdk`), not Rust (`crates/client` has zero HTTP dependencies).
- **`crates/audren-ffi/`** is the zero-panic UniFFI `0.32.2` native FFI facade (`118` zero-panic exports, including `is_valid_audren_address`, `build_audren_payment_uri`/`parse_audren_payment_uri`, `audren-bearer/v1` portable PQ bearer notes (`audb1...` codec, `#fragment`-only claim URIs, HRW decoy inspection planning, offline PQ verification & sender recovery), `CompactWalletStore` lane/subroot/nullifier ingestion, pruning, summaries, Mode 1 receipt export, offline witness extraction, 1-call store JoinSplit proving, HRW decoy selection, multi-asset portfolio holdings verification, PQ self-memos, `Deposit` `0x10`/`0x20` & `ArchiveRoot` `Tag 10` / `RootCheckpoint` `AUD1CP01`, `VaultGuard`/`PoolGuardian`/`TripSoundnessCanary`, `decayed_vault_guard_used`, `plan_multi_note_spend_ffi` / planners with `exclude_nullifiers`, native 1-call Mode 3 holdings proving/planning/verification/challenge/header codecs, Token-2022 self-pay/hook helpers, and protocol-neutral `ExecViaEscrow` flags) over `crates/client` generating the Swift (`packages/swift/`) and Kotlin (`packages/kotlin/`) mobile SDKs with zero cryptographic re-implementation drift, plus the real-sBPFv3 cross-SDK LiteSVM integration suite (`cross_sdk_litesvm`).
- **`spec/test-vectors.json`** is the single canonical cross-language conformance suite verified byte-for-byte by Rust (`audren-client` & `audren-ffi`), TypeScript (`@audren-xyz/sdk` & `@audren-xyz/sdk/prover`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`) on every CI run. Regenerate only intentionally via `AUDREN_REGEN_VECTORS=1 cargo test -p audren-client --release --test conformance_vectors`.
- **`idl/`** owns deterministic Codama v1.8.0 and Anchor v0.30+ IDL generation (`idl/generate-idl.py`), `idl/security.json` version alignment, and the 20-check repo-wide zero-drift verifier (`idl/verify-idl.py`, including `llms.txt`/`llms-full.txt` source-parity and Post-Quantum Security Guide review-date/structure checks), mirrored into `packages/sdk/`.
- **`packages/sdk/`** is the unified TypeScript ESM SDK published publicly on npm as **`@audren-xyz/sdk`** (`@audren-xyz/sdk` zero-WASM `"sideEffects": false` core + `@audren-xyz/sdk/idl` + `@audren-xyz/sdk/prover` WASM Groth16 prover + `@audren-xyz/sdk/worker` browser prover client since `v1.7.0`, exposing `AudrenSwapRouter` across Jupiter/DFlow/OKX/Titan/Bedrock/bloXroute, `AudrenGatewayClient`, `AUDREN_DEFAULT_GATEWAY_URL`, and `AUDREN_DEFAULT_DEVNET_GATEWAY_URL`). `apps/web`, `apps/relay`, standalone `audren-xyz/gateway`, and `audren-xyz/examples` consume the published npm package; local gitignored `packages/sdk/dist/` is still built for `cross_sdk_litesvm`, `scripts/live-cluster-e2e.mjs`, and `scripts/upgrade-program.sh`. See [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md#3-publishing--upgrading-audren-xyzsdk-on-npm) for the full npm publish & downstream upgrade workflow.
- **`packages/swift/`** (`AudrenSDK`, iOS 15+ / macOS 13+, `swift-tools-version: 5.10`) and **`packages/kotlin/`** (`xyz.audren:audren-sdk-kotlin`, Android API 24+ / JVM 21+, Gradle `9.7.1`) are the native mobile SDKs backed by `crates/audren-ffi`.
- **`apps/relay/`** is an un-deployed open-source multi-cluster Cloudflare Worker template (retired from live production in favor of standalone **`audren-xyz/gateway`** at `gateway.audren.xyz` & `devnet-gateway.audren.xyz`); independent operators deploy the standalone **`audren-xyz/gateway`** repository (`audren-gateway/v1`, single-cluster per deployment, 4 fee models, 4 opt-in hooks, zero swap API keys required, 24-check `@audren-xyz/gateway-conformance`). See [`apps/relay/AGENTS.md`](apps/relay/AGENTS.md) and [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md).
- **`apps/web/`** is the Next.js 16 static export + Cloudflare Worker landing page, `/gateways/` interactive policy builder, Mainnet-first Wallet Vault (with `nk-v2` encrypted IndexedDB/`localStorage` persistence in `apps/web/lib/vault-storage.ts`), browser WASM Sandbox, Schema.org JSON-LD, and AI-agent discovery docs (`apps/web/public/llms.txt`, `apps/web/public/llms-full.txt`). See [`apps/web/AGENTS.md`](apps/web/AGENTS.md) and [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md).

---

## 3. Pinned Toolchain Matrix

Always match CI toolchain pins to avoid non-deterministic builds or lockfile drift:

| Component | Pin | Source of Truth |
|---|---|---|
| Rust host toolchain | `1.97.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`) | `rust-toolchain.toml`, `.github/workflows/ci.yml` |
| Solana / Agave CLI & `cargo-build-sbf` | `4.3.0`, platform-tools `v1.57`, `--arch v3` | `scripts/build-sbf.py`, `scripts/upgrade-program.sh`, `program/Cargo.toml` |
| Verifiable Build Docker image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` | `scripts/upgrade-program.sh`, `.github/workflows/ci.yml` |
| `solana-verify` CLI | `v0.5.2` (`--git https://github.com/solana-foundation/solana-verifiable-build --tag v0.5.2 --locked`) | `scripts/upgrade-program.sh` |
| Program Metadata CLI | `@solana-program/program-metadata@0.11.0` | `scripts/upgrade-program.sh` |
| Python | `>= 3.11` (`tomllib` stdlib required by `scripts/build-sbf.py`) | `scripts/build-sbf.py`, `idl/*.py` |
| Node.js & pnpm | Node `22+`, **`pnpm 10`** (CI enforces `--frozen-lockfile` under pnpm 10; if host has pnpm 11, run `CI=1 npx --yes pnpm@10 ...` when updating lockfiles) | `.github/workflows/{ci,deploy,verify-production}.yml`, `{packages/sdk,apps/web,apps/relay}/package.json` |
| Kotlin / JVM | JDK `21` (Temurin) + Gradle `9.7.1` (no `gradlew` wrapper) | `packages/kotlin/build.gradle.kts`, `.github/workflows/ci.yml` |
| Swift | Swift `5.10` on macOS 13+ / Xcode (`Darwin` modulemap) | `packages/swift/Package.swift`, `.github/workflows/ci.yml` |

---

## 4. Mandatory Protocol Invariants

1. **Byte-for-byte wire parity across all layers:** Any change to account offsets, PDA seeds, transcript domain separators, instruction tags, CU limit constants, or proof/memo layouts in `crates/audren-core/` or `program/src/` must match `idl/` (re-run `python3 idl/generate-idl.py && python3 idl/verify-idl.py`), `crates/client/`, `packages/sdk/`, `apps/relay/src/solana/`, and `apps/web/lib/`. Keep `JUPITER_CPI_EXCLUDED_DEXES` (8 venues) synced verbatim across `crates/client/src/router.rs`, `packages/sdk/src/swap.ts`, `apps/relay/src/aggregators/jupiter.ts`, and `apps/web/worker/index.ts`. Keep `packages/sdk/wasm/audren_circuits.wasm` == `apps/web/public/wasm/audren_circuits.wasm` AND `crates/audren-circuits/params/audren_joinsplit.pk` == `packages/sdk/wasm/audren_joinsplit.pk` == `apps/web/public/wasm/audren_joinsplit.pk` byte-identical.
2. **Escrow custody isolation (`ExecViaEscrow`, Tag 6) & atomic WSOL unwrap (`Transact`, Tag 5):**
   - `NullifierPDA` is created before the external DeFi CPI and appended to `NullifierPage`.
   - `program_id`, `pool_id`, `vk_id`, `out_lane_id`, `escrow_shard`, `change_mask`, `asset_in`, `amount_in`, `asset_out`, `router_prog`, `router_accounts` hash (normalized with Solana transaction-wide writability promotion across `escrow_pda`, `relayer_fee_recipient`, and `extra_writable_pubkeys`), `router_ix_len` + `router_ix_data`, `relayer_fee`, `fee_on_output`, `relayer_fee_recipient`, `min_amount_out`, `out_stealth_owner`, `out_blinding`, `34 B` `dyn_memo_head`, `72 B` `dyn_mask_72` XOR keystream mask (which masks `AUD1DYN1 || actual_out || out_mint` on-chain after CPI), `change_memos`, and protocol-neutral flags (`EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_FLAG_EXTENDED` + `EXEC_EXT_FLAG_NATIVE_SOL_OUT` / `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`) are bound inside the prefix-free SHA-256 `ctx_hash`.
   - `vault_auth` and `payer` are never signers on the external CPI; only the selected `escrow` shard PDA (`0..16`) signs.
   - No Audren program, `PoolState`, `GlobalRootHistory`, `LaneTreeState`, pages, `NullifierPDA`, or custody vault may appear in `router_accounts`.
   - `escrow` and canonical escrow token accounts (`validate_canonical_ata`) pass pre- and post-CPI owner, delegate, `close_authority`, lamport non-drain, and net slippage (`actual_out >= min_amount_out`) checks; in default non-refund mode, discrete-lot CLOB ExactIn rounding dust (`0 < leftover_in <= max(100, funded_in_delta / 1_000)`, i.e. 10 bps cap) is swept atomically from `escrow_in_ata -> vault_in_ata` while larger leftovers or 0-spend no-op CPIs revert with `EscrowNotDrained (6022)`; with `EXEC_FLAG_REFUND_LEFTOVER`, ANY positive `leftover_in < funded_in_delta` is swept losslessly into a fresh shielded `AUD1RFD1` refund note for the user; `EXEC_FLAG_ZERO_OUTPUT` supports 0-output repayments/burns with read-only `GlobalRootHistory` when no notes are emitted; `EXEC_FLAG_NATIVE_SOL_IN` unwraps WSOL into raw SOL on the escrow PDA via a 1-shot `audren_unwrap` PDA; `EXEC_EXT_FLAG_NATIVE_SOL_OUT` wraps raw SOL proceeds atomically via `SyncNative` (including `EXEC_FLAG_FEE_ON_OUTPUT` into the relayer's WSOL ATA); `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS` separates Token-2022 `TransferHook` accounts from `router_accounts`; `EXEC_FLAG_FEE_ON_OUTPUT` deducts relayer fee atomically from output proceeds after CPI. Both `!unwrap_wsol` `Transact` withdrawals and `ExecViaEscrow` input legs enforce post-transfer vault validation, exact outflow delta checks, and anti-aliasing rejecting `recipient`/`relayer_fee_recipient` collisions with `nf0`/`nf1`/`vault_ata` or `vault_auth`-owned ATAs.
   - `Transact` (`Tag 5`, `ASSET_MODE_PUBLIC`) with `WITHDRAW_FLAG_UNWRAP_WSOL` initializes an ephemeral 1-shot `audren_unwrap` PDA (`["audren_unwrap", pool_id_le4, nf0_32]`), transfers WSOL from `vault_auth`'s canonical WSOL ATA, closes `audren_unwrap` atomically to `payer` (refunding temporary rent + WSOL lamports), and transfers exact `amount_out` SOL to `recipient` and optional `relayer_fee` SOL to `fee_recipient` in the same instruction (preserving `PAUSE_SOFT` full-exit bypass and read-only `GlobalRootHistory` at account `[2]`; halted only under `PAUSE_HARD_FREEZE`).
3. **Unified SOL=WSOL custody, Token-2022 solvency & hook isolation:** Unified `Deposit` (`Tag 3`) handles both Native SOL (`DEPOSIT_FLAG_NATIVE_SOL` via `SyncNative` into the canonical `vault_auth` WSOL ATA) and SPL / Token-2022 deposits. Both `Deposit` and `ExecViaEscrow` enforce canonical vault ATAs and commit the measured net vault balance delta (`after - before > 0`) so fee-on-transfer (`TransferFeeConfig`) deposits are never credited above the measured net receipt. Token-2022 TLV inspection is gated strictly on `TOKEN_2022_ID`, and transfer-hook mints execute safely with `is_signer` cleared and Audren custody accounts filtered from trailing accounts (preserving `SYSTEM_PROGRAM_ID` in economy 1-input mode).
4. **16-lane-capable global MASP, inline `GlobalRootHistory`, zero-crank auto-`OpenPage`, archival & blast-radius protection (`Tag 1` / `Tag 2` / `Tag 4` / `Tag 7` / `Tag 8` / `Tag 9` / `Tag 10`):** The frozen `JoinSplit4AryCircuit` supports 16 lanes (`DEPTH = 20`, 4-ary). On-chain, `InitPool` starts `active_lanes = 0` and each `InitLane` appends sequentially (`lane_id == cfg.active_lanes`, `+1` up to `16`); Pool #0 launches operationally with `DEFAULT_INITIAL_LANES = 4` active lanes and scales `4 -> 8 -> 16` without modifying the circuit or breaking historical `GlobalRootHistory` spendability. Every note-appending `Deposit`, `Transact` (`output_mask != 0`), and `ExecViaEscrow` write-locks `GlobalRootHistory` (`accounts[2]`, `10,216 B`, `AUD1RT01`, dual ring: `128`-entry recent `slot_ring` retaining `64–128` active slots / `~13.8s–27.5s` at `~215ms` target slots or `~25.6s–51.2s` at `400ms` slots under saturation + `89`-entry stable `epoch_ring` retaining `2,816–2,848` active slots / `~9.4–10.2m` at `~200–215ms` target slots or `~18.8–19.0m` at `400ms` slots under continuous activity at `epoch_interval = 32` with zero idle wall-clock expiry) inline for instant spendability on confirmation (target `~150ms` under Alpenglow) with zero cranks (`InvalidRootRing = 6007`, `RootIndexOutOfBounds = 6008`, `RootHistoryMismatch = 6009`); `Transact` full exits (`output_mask == 0`) lock `GlobalRootHistory` read-only with zero global write-lock contention. `InitRootHistory` (`Tag 4`) performs authority-gated one-shot migration on existing pools. Wallets and relayers prepend idempotent `LaneRentVault`-funded `OpenPage` (`Tag 2`) pre-instructions at rollover or `>= 90%` lookahead. `SetPaused` (`Tag 7`) enforces tri-state `PAUSE_OPEN = 0`, `PAUSE_SOFT = 1`, and `PAUSE_HARD_FREEZE = 2` (pool authority or `PoolGuardian` may engage soft/hard pause; only pool authority can unpause). `UpdatePool` (`Tag 8`) keeps `root_epoch_interval` immutable after initialization, updates `note_rent_fee` / `nf_rent_fee`, supports 2-step authority transfer (rejecting `AcceptAuthority` once renounced), allows permanent authority renouncement (forbidden while paused), configures `PoolGuardian` (`AUD1GD01`), and configures per-mint `VaultGuard` (`AUD1VG01`) rolling outflow caps (`OutflowCapExceeded = 6033`). `TripSoundnessCanary` (`Tag 9`) lets anyone presenting a valid Groth16 proof for the unsatisfiable canary public input force `PAUSE_HARD_FREEZE = 2`.
5. **Solana Transaction Version 1 (`0x81`, `4,096 B`) & Calibrated Tight CU Limits:** Every instruction fits in a single Solana Transaction v1 (`0x81`) with inline `TransactionConfig` and calibrated tight `CU_LIMIT_*` budgets (`45k` InitPool, `75k` InitLane / InitRootHistory, `40k` OpenPage, `75k` Deposit / `140k` T22 Hook, `165k` Full Exit / TripSoundnessCanary, `255k` Withdraw / `295k` T22 Hook, `235k` Private 2in/3out, `285k` base `ExecViaEscrow` + router CPI, `35k` ArchiveRoot [`7,639` CU standalone / `8,191` CU CPI]; `SetPaused`/`UpdatePool` recommend `25k`).
6. **sBPFv3 runtime & Pinocchio discipline:** See [`program/AGENTS.md`](program/AGENTS.md) for the exact `#![no_std]` Pinocchio `0.12.0` rules, 32 KiB disjoint SBF heap arenas, 4 KiB stack frame (`#[inline(never)]`) discipline, pure-`u128` IEEE-754 `SysvarRent` emulation, `>= 1` lamport zero-rent floor, and `<= 10,240 B` zero-`realloc` account ceilings.

---

## 5. Deterministic WASM Prover Rebuild & Pin Checklist

Whenever `crates/audren-circuits` changes (never change the R1CS constraints without a new ceremony!), CI checks bit-for-bit equality against a fresh host-path-free build. Rebuild with exact path remapping and update all pin/cache-buster sites:

```bash
rustup target add wasm32-unknown-unknown
CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_EFF}=/cargo --remap-path-prefix=$(pwd)=/audren" \
  cargo build -p audren-circuits --target wasm32-unknown-unknown --release --no-default-features --features wasm
cp target/wasm32-unknown-unknown/release/audren_circuits.wasm packages/sdk/wasm/audren_circuits.wasm
cp target/wasm32-unknown-unknown/release/audren_circuits.wasm apps/web/public/wasm/audren_circuits.wasm
sha256sum packages/sdk/wasm/audren_circuits.wasm
```

Then update the exact artifact pins that depend on each changed file (automatically enforced by `python3 idl/verify-idl.py`):
- **When `audren_circuits.wasm` changes (`<wasm8>` = first 8 hex of its SHA-256):**
  1. `packages/sdk/src/constants.ts` (`CANONICAL_WASM_BYTES`, `CANONICAL_WASM_SHA256`; then rebuild `packages/sdk`)
  2. `apps/web/public/wasm/prover-worker.js` (`CANONICAL_WASM_BYTES`, `CANONICAL_WASM_SHA256`, `DEFAULT_WASM_URL` `?v=<wasm8>`)
  3. `apps/web/lib/audren-prover.ts` (`WASM_URL` `?v=<wasm8>`)
  4. `apps/web/scripts/e2e-full-audit.ts` & `apps/web/scripts/e2e-web-ui.ts` (`?v=<wasm8>`)
  5. `apps/web/public/llms-full.txt` (WASM SHA-256) & `AGENTS.md`
- **When `apps/web/public/wasm/prover-worker.js` changes (including after step 2 above):**
  6. Recompute `sha256sum apps/web/public/wasm/prover-worker.js | cut -c1-8` and update `PROVER_WORKER_URL` `?v=` in `apps/web/lib/prover-worker-client.ts`.
- **When `audren_joinsplit.pk` changes (full ceremony replacement ONLY):**
  7. Sync all 3 copies (`crates/audren-circuits/params/`, `packages/sdk/wasm/`, `apps/web/public/wasm/`) and update `CANONICAL_PK_*` / `?v=<pk8>` across `crates/audren-circuits/src/lib.rs`, `packages/sdk/src/constants.ts`, `apps/web/public/wasm/prover-worker.js` (then re-run step 6 for `apps/web/lib/prover-worker-client.ts`), `apps/web/lib/audren-prover.ts`, `apps/web/lib/protocol.ts`, `apps/web/public/llms-full.txt`, `docs/DEPLOYMENTS.md`, `ceremony/transcript.json`, `program/src/vk_generated.rs`, and `AGENTS.md`.

---

## 6. On-Chain Upgrade & Compliance Continuity (2-Commit Mainnet Release Pattern)

Every program change, release, and cluster upgrade MUST keep all six trust surfaces strictly synchronized with zero drift — never run raw `solana program deploy` without carrying forward metadata, build attestation, GitHub Release, and web register parity:

1. **Deterministic sBPFv3 binary, `.security.txt` & Mainnet Ceremony VK:** `program/`, `tests/mock-router/`, `tests/mock-hook/`, and `tests/mock-cpi-caller/` keep `[lib] name` explicitly set and `[workspace.metadata.cli] solana` pinned to `scripts/build-sbf.py` / `scripts/upgrade-program.sh` (`4.3.0`). `program/src/lib.rs` and `tests/mock-router/src/lib.rs` embed `.security.txt` (`email:security@audren.xyz`, `env!("CARGO_PKG_VERSION")`). Mainnet builds MUST use Docker via `./scripts/upgrade-program.sh build-verifiable`.
2. **Zero-drift local parity across 14 manifests, IDLs, 4 SDKs, WASM prover, Relayer, Web & Docs:** For on-chain protocol releases, align all 14 version manifests (`Cargo.toml` workspace, `program/Cargo.toml`, `crates/{audren-core,audren-cpi,audren-circuits,client,audren-ffi}/Cargo.toml`, `tests/{mock-router,mock-hook,mock-cpi-caller}/Cargo.toml`, `packages/sdk/package.json`, `apps/{relay,web}/package.json`, `packages/kotlin/build.gradle.kts`) plus `apps/relay/src/index.ts` (`RELAY_VERSION`), `apps/web/lib/protocol.ts` (`version`/`sdkVersion`/`publishedSdkVersion`/`releaseTag`/`deployedReleaseTag`/`githubRelease`), `apps/web/scripts/e2e-full-audit.ts` version assertion, and `README.md` release badge. **Independent TypeScript SDK patch exception:** `@audren-xyz/sdk` (`packages/sdk/package.json`) may publish independent `MAJOR.MINOR.PATCH` releases (`1.7.x` >= program `1.7.0`, enforced by `idl/verify-idl.py`) without bumping `program/Cargo.toml` or touching frozen on-chain artifacts. Run `python3 idl/generate-idl.py && python3 idl/verify-idl.py`; rebuild `packages/sdk` before running `upgrade-program.sh`; run `./scripts/build-mobile-sdks.sh bindings` only when `crates/audren-ffi` exports change.
3. **Commit 1 -> CI Green -> Deploy -> Verify -> Tag -> Release (2-Commit Choreography):**
   - **Commit 1:** Clean source + 14 manifests pushed to `origin/main` (required because OtterSec remote attestation clones the pushed commit). **Wait until all 4 GitHub Actions `CI` jobs on Commit 1 are `completed / success` BEFORE deploying Mainnet or cutting any immutable `v*` tag** (`scripts/upgrade-program.sh mainnet` enforces this automatically via `require_commit_ci_green`).
   - Run `pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build` (and publish `@audren-xyz/sdk` to npm if bumping SDK version).
   - Run `./scripts/upgrade-program.sh build-verifiable` (produces `program/target/deploy/audren.so` + `audren.verifiable.json` stamped with `HEAD`).
   - Run `./scripts/upgrade-program.sh devnet` first, then `./scripts/upgrade-program.sh mainnet` (deploys Docker ELF, auto-runs `[1c]` `InitRootHistory` if needed, publishes & round-trip verifies on-chain Program Metadata `security` `GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj` and `idl` `5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn` under `ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`, updates Otter Verify PDA `FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt` under `verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`, polls `verify.osec.io`, cuts an annotated `v<version>` tag, and publishes the GitHub Release attaching `audren.so`, `audren.so.sha256`, `audren_joinsplit.pk`, `transcript.json`, `audren.codama.json`, `audren.anchor.json`, and `security.json`).
   - **Warning:** GitHub tag ruleset `"Protect release tags"` (`id: 28192228`) locks `refs/tags/v*` with **zero bypass actors** — once pushed, a `v*` tag is permanently immutable.
   - **Commit 2:** Update `apps/web/lib/protocol.ts`, `docs/DEPLOYMENTS.md`, `AGENTS.md`, `program/AGENTS.md`, and `apps/web/public/llms*.txt` with Commit 1's SHA, ELF size/SHA-256, `solana-verify` executable hash, and deployment slot (plus upgrade `apps/{web,relay}` to published `@audren-xyz/sdk` under `CI=1 npx --yes pnpm@10`); run `python3 idl/verify-idl.py`; push to `main`; deploy `apps/web` (and standalone `audren-xyz/gateway` Mainnet/Devnet workers); audit live parity with `./scripts/upgrade-program.sh check mainnet` and confirm 100% green GitHub Actions CI/CD everywhere.

---

## 7. CI/CD Workflows, GitHub Rulesets & Dependabot

- **`.github/workflows/ci.yml` (`CI`):** Runs on `push` to `main`, `tags: ['v*']`, `pull_request`, and `workflow_dispatch` (with `cancel-in-progress` enabled only on `pull_request` so `main` pushes and release tags are never cancelled). All **4 jobs** are required status checks under branch ruleset `"Protect main branch"` (`id: 28192225`, blocks deletion & force-push):
  1. `Zero-Drift & Docs Verification` (`python3 idl/verify-idl.py` + `bash -n` / `py_compile` / `node --check` on `scripts/`).
  2. `Rust Circuits, sBPFv3, SDK, FFI & Kotlin (Android/JVM)` (clippy `-D warnings` across all 6 Cargo manifests incl. `audren-cpi` & `mock-cpi-caller`, unit/circuit/ceremony/conformance tests, bit-for-bit WASM rebuild check, Docker `solana-verifiable-build` sBPFv3 builds with zero `Stack offset of` warnings + 25-suite `litesvm_e2e` + `cross_sdk_litesvm`, Kotlin `gradle test`).
  3. `Swift (iOS/macOS) SDK Conformance` (`macos-latest`, `cargo build -p audren-ffi --release`, `swift test`).
  4. `TypeScript SDK, Relayer & Web App Build` (`packages/sdk` + `npm pack --dry-run`, `apps/relay` + `wrangler deploy --dry-run`, `apps/web` `check` + `e2e:audit` + static discovery assets + 3-copy WASM/PK/prover-worker SHA-256 parity + **zero-slop/SEO HTML/CSS audit** + `wrangler deploy --dry-run`).
- **`.github/workflows/deploy.yml` (`CD (Deploy Production)`):** Runs automatically after `CI` succeeds on `main` (checking out `workflow_run.head_sha`), or via `workflow_dispatch` (`target: web`). Uses the `main`-locked GitHub **`production` environment** secrets (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `WRANGLER_WEB_PROD_CONFIG`). On `workflow_run`, emits a warning and skips if `CLOUDFLARE_API_TOKEN` is unset (operators deploy locally via `pnpm deploy:prod`); on `workflow_dispatch`, fails loudly if credentials are missing. Runs post-deploy live verification (version, WASM, PK, prover-worker, `security.txt`) immediately.
- **`.github/workflows/verify-production.yml` (`Production Verification`):** Runs automatically after `CD (Deploy Production)` completes on `main` (checking out `workflow_run.head_sha`), every 6 hours (`0 */6 * * *`), and via `workflow_dispatch`. Audits live `https://audren.xyz` (`e2e:api`, `e2e:ui`, `/.well-known/security.txt`, live WASM/PK/prover-worker SHA-256 == repo copies), live standalone Gateways (`gateway.audren.xyz` & `devnet-gateway.audren.xyz`), and live Solana Mainnet OtterSec `verify.osec.io` hash AND commit parity against `apps/web/lib/protocol.ts`.
- **Mandatory Cross-Repo Verification, Freshness & Deployment Gate (NEVER SKIP):**
  - On **every** protocol, SDK, Gateway, or docs release, verify **all 4 repositories** (`audren-xyz/audren`, `audren-xyz/gateway`, `audren-xyz/examples`, `audren-xyz/.github`) and **all live deployments** (`https://audren.xyz`, `https://gateway.audren.xyz`, `https://devnet-gateway.audren.xyz`) by observed behavior — never assume a clean diff, green compile, or HTTP 200 proves truthfulness or end-to-end usability.
  - **Per-job GitHub Actions check:** Always inspect **per-job conclusions** (`gh run view <run-id> --repo <owner/repo> --json jobs --jq '.jobs[] | {name, status, conclusion}'`) across all affected repos — NEVER mistake a green `CD (Deploy Production)` workflow where `deploy-web` was `skipped` (due to missing `production` secrets) for an actual live Cloudflare deployment! If CD skipped, deploy explicitly via `pnpm --dir apps/web deploy:prod` (using `wrangler.prod.jsonc`, never bare `wrangler deploy`) AND confirm live endpoints + `Production Verification` pass green.
  - **Prebuilt binary & ABI truthfulness check:** Whenever `crates/audren-ffi` adds or changes UniFFI exports, explicitly verify that all iOS/Swift docs (`packages/swift/README.md`, `packages/swift/AGENTS.md`, `apps/web/components/DevelopersExperience.tsx`, `apps/web/public/llms*.txt`, `audren-xyz/.github/profile/README.md`) distinguish an older release's prebuilt `AudrenFFI.xcframework.zip` ABI from newer bindings requiring `./scripts/build-mobile-sdks.sh ios` until an updated XCFramework asset is published.
  - **Empirical runtime & browser verification:** On releases touching `apps/web`, `audren-xyz/gateway`, or `audren-xyz/examples`, empirically verify live `https://audren.xyz` in a real browser (layout, console errors, interactive controls, rendered versions/dates), run `@audren-xyz/gateway-conformance` live against `gateway.audren.xyz` and `devnet-gateway.audren.xyz`, and run all 4 language examples (`Rust == TypeScript == Swift == Kotlin` `diff -u` parity) plus standalone SDK examples.
  - **Independent adversarial review before push:** For cross-repo or public-facing releases, run at least one independent read-only peer review (`codex` / `claude`) focused on finding factual misstatements, stale counts, over/understatements, ABI traps, and broken examples, then verify and fix every valid finding.
  - **Commit-1 CI Green Gate before Mainnet / immutable `v*` tag:** Never run `./scripts/upgrade-program.sh mainnet` or push an immutable `v*` tag until all 4 required `CI` jobs on Commit 1 are `completed / success` (`scripts/upgrade-program.sh` enforces this automatically via `require_commit_ci_green`).
  - **macOS runner queue recovery:** If `Swift (iOS/macOS) SDK Conformance` sits queued on `macos-latest` for >20 minutes without starting, check GitHub Actions status or re-run the stuck job (`gh run rerun <run-id> --failed`); never bypass required branch checks.
- **`.github/dependabot.yml`:** Weekly grouped minor/patch updates across Cargo (`/`), npm (`/packages/sdk`, `/apps/relay`, `/apps/web`), and `github-actions`; ignores all `version-update:semver-major` bumps globally and ignores pinned `litesvm`, `agave-feature-set`, & `solana-address`. Isolated sBPFv3/CPI manifests (`program/`, `crates/audren-cpi/`, `tests/mock-router/`, `tests/mock-hook/`, `tests/mock-cpi-caller/`) are intentionally excluded from Dependabot.
- **Cross-repo sync order:** When updating `audren`, always: (1) execute the **Mandatory Cryptographic & Post-Quantum Readiness Review Gate** (Section 11) whenever security posture, cryptographic dependencies, Solana/NIST/NSA/Cloudflare PQ status, or user-facing security docs are affected, (2) verify & push `audren` `main` (and wait for 4/4 `CI` green before Mainnet deploy / publishing `@audren-xyz/sdk` on npm), (3) deploy Cloudflare `apps/web` (`https://audren.xyz`) and verify in a real browser + `e2e:api` / `e2e:ui`, (4) upgrade `audren-xyz/gateway` (`cloudflare/`, `packages/gateway-core/`, `spec/conformance/` under `pnpm 10`), verify tests & `< 150 KiB` gzipped bundle, redeploy live Mainnet (`gateway.audren.xyz`) & Devnet (`devnet-gateway.audren.xyz`) workers, and run 24-check `@audren-xyz/gateway-conformance` live against both, (5) sync `audren-xyz/examples` (`cargo update` Rust + `pnpm 10` `@audren-xyz/sdk`), empirically run all 4 languages (`Rust == TS == Swift == Kotlin`) + standalone examples, and push, (6) sync & keep crisp `audren-xyz/.github` (`profile/README.md`, `CONTRIBUTING.md`, `SECURITY.md`), (7) watch and validate **100% green per-job GitHub Actions runs across ALL 4 repositories** (`audren`, `gateway`, `examples`, `.github`) plus live `Production Verification`.

---

## 8. Open-Source Hygiene & Credential Boundaries (MANDATORY)

- **Public repository boundary:** This repository is 100% public open source. **NEVER commit, print, or document internal maintainer credential paths, local secret filenames, internal publisher usernames, token expiry dates, private RPC URLs, Cloudflare `account_id`s, custom domain routes, private service bindings, or operator keypairs in tracked files.**
- **Local operator configuration stays strictly outside version control:** Supply cluster RPC URLs, Solana keypair paths, and npm publish auth purely through standard environment variables (`MAINNET_RPC_URL`, `DEVNET_RPC_URL`, `AUDREN_KEYPAIR_PATH`, optional `AUDREN_ENV_FILE`, `NPM_CONFIG_USERCONFIG` / `npm login`) and gitignored local overrides (`apps/relay/wrangler.prod.jsonc`, `apps/web/wrangler.prod.jsonc`, `apps/relay/.dev.vars`, `apps/web/.dev.vars`).
- **GitHub Actions `production` environment secrets (separate from local disk):** `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `WRANGLER_WEB_PROD_CONFIG`.
- Public tracked `wrangler.jsonc` files must remain 100% self-hostable (checked by `idl/verify-idl.py`: zero `account_id`, zero `routes`, zero private RPC hostnames).
- Never hardcode or fall back to throttled public Solana RPC endpoints.
- Never run `solana program close` on `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`.

---

## 9. Quick Debugging & Triage Index

| Symptom / Area | Where to Look First |
|---|---|
| `idl/verify-idl.py` failure | Run `python3 idl/verify-idl.py`; check stale IDL (`python3 idl/generate-idl.py`), broken relative markdown links, forbidden tokens, WASM/PK/worker `?v=` pin mismatch, or missing Swift/Kotlin UniFFI exports/redaction. |
| `cross_sdk_litesvm`, `scripts/live-cluster-e2e.mjs`, or `scripts/upgrade-program.sh` fails with missing local SDK build | Build `packages/sdk/dist/` first: `pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build`. (`apps/web` and `apps/relay` install published `@audren-xyz/sdk` from npm.) |
| `program/` stack overflow, heap panic, or CU regression | See [`program/AGENTS.md`](program/AGENTS.md); rebuild ELFs with `scripts/build-sbf.py` and run `cargo test -p audren-client --release --test litesvm_e2e -- --nocapture`. |
| Browser WASM prover fails (`rc=-6`, hash mismatch, stale cached `.wasm`) | See [`apps/web/AGENTS.md`](apps/web/AGENTS.md) & [`packages/sdk/AGENTS.md`](packages/sdk/AGENTS.md); check the `?v=` / SHA-256 pin checklist in Section 5 and `public/_headers` immutable cache rule. |
| Landing page CI fails HTML/CSS gate | See [`apps/web/AGENTS.md`](apps/web/AGENTS.md); check zero-slop rules (no `<strong>`, no em-dash `—`, no `font-weight >= 600`, no `italic`, no `text-transform: uppercase`, `og:url` + `twitter:card`). |
| Gateway / Relayer returns `400`, `402`, `409`, `429`, `502`, or `503` | See [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (`spec/gateway-v1.md`) or [`apps/relay/AGENTS.md`](apps/relay/AGENTS.md) error-code triage matrix (`FIREWALL_REJECTED`, `FEE_REQUIRED`, `REVERT_BURN_CIRCUIT_BREAKER`, `SLOT_SKEW`, `LANE_ROLLOVER_BUSY`, `BROADCAST_AMBIGUOUS`). |
| `pnpm install --frozen-lockfile` fails locally with `ERR_PNPM_IGNORED_BUILDS` | Host has pnpm 11 while CI pins pnpm 10; run `CI=1 npx --yes pnpm@10 ...`. |
| Swift / Kotlin test fails with `UnsatisfiedLinkError` or missing `libaudren_ffi` | Run `cargo build -p audren-ffi --release` (no need to run `bindings` unless `crates/audren-ffi` changed); set `AUDREN_FFI_LIB_DIR` if using a custom target dir. |

---

## 10. Cold-Start Verification Commands (Local Checklist)

```bash
# 1. Zero-drift verifier & script syntax checks (check each shell script individually!)
python3 idl/verify-idl.py
for s in scripts/upgrade-program.sh scripts/build-mobile-sdks.sh; do bash -n "$s"; done
python3 -m py_compile scripts/build-sbf.py idl/generate-idl.py idl/verify-idl.py
node --check scripts/live-cluster-e2e.mjs

# 2. Rust isolated program manifests + host workspace (check, clippy -D warnings, tests, ceremony)
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --manifest-path program/Cargo.toml --features no-entrypoint -- -D warnings
cargo test --manifest-path program/Cargo.toml
cargo clippy --manifest-path tests/mock-router/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-hook/Cargo.toml -- -D warnings
cargo clippy --manifest-path tests/mock-cpi-caller/Cargo.toml -- -D warnings
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
cargo clippy --workspace --tests -- -D warnings
cargo test -p audren-core
cargo test -p audren-circuits --release
cargo run -p audren-circuits --release --bin ceremony -- verify \
  --transcript ceremony/transcript.json \
  --pk crates/audren-circuits/params/audren_joinsplit.pk \
  --vk-rs program/src/vk_generated.rs
cargo test -p audren-client --release --lib
cargo test -p audren-client --release --test conformance_vectors
cargo test -p audren-ffi --release --test conformance_ffi

# 3. TypeScript SDK (local dist/ required by cross_sdk_litesvm, scripts/live-cluster-e2e.mjs, and scripts/upgrade-program.sh)
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test

# 4. Privacy Relayer & Web App (consume published @audren-xyz/sdk from npm; with wrangler bundle dry-runs)
pnpm --dir apps/relay install --frozen-lockfile
pnpm --dir apps/relay typecheck && pnpm --dir apps/relay test
pnpm --dir apps/relay exec wrangler deploy --dry-run --outdir /tmp/wrangler-relay-dry && rm -rf /tmp/wrangler-relay-dry

pnpm --dir apps/web install --frozen-lockfile
pnpm --dir apps/web check && pnpm --dir apps/web e2e:audit
pnpm --dir apps/web exec wrangler deploy --dry-run --outdir /tmp/wrangler-web-dry && rm -rf /tmp/wrangler-web-dry

# 5. Deterministic sBPFv3 ELFs & full LiteSVM + Cross-SDK suites (CI uses Docker solana-verifiable-build)
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture

# 6. Mobile SDKs & 4-Language Examples (set AUDREN_REPO_DIR & AUDREN_EXAMPLES_DIR for cross-repo examples)
cargo build -p audren-ffi --release
(cd packages/swift && swift test)     # macOS 13+ / Swift 5.10
(cd packages/kotlin && gradle test)   # JDK 21 + Gradle 9.7.1

# 7. Cross-repo 4-language quickstart parity (Rust uses git main; TS uses npm; Swift/Kotlin use AUDREN_REPO_DIR)
export AUDREN_REPO_DIR="$PWD"
EXAMPLES_DIR="${AUDREN_EXAMPLES_DIR:-../examples}"
cargo run --release --quiet --manifest-path "$EXAMPLES_DIR/rust/Cargo.toml" -p audren-example-quickstart
pnpm --dir "$EXAMPLES_DIR/typescript" install --frozen-lockfile && pnpm --dir "$EXAMPLES_DIR/typescript" --silent quickstart
(cd "$EXAMPLES_DIR/swift/quickstart" && swift run -q)
(cd "$EXAMPLES_DIR/kotlin/quickstart" && gradle -q run --no-daemon)
```

---

## 11. Mandatory Cryptographic & Post-Quantum Readiness Review Gate (NEVER SKIP)

Cryptographic security and post-quantum readiness are **living, mission-critical surfaces** — never treat [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) or any web/repo quantum guidance as static boilerplate.

**When this gate triggers (mandatory on EVERY occurrence):**
- Any protocol, SDK, circuit, WASM prover, web app, or Gateway security review or release.
- Any change to on-chain pause states, `PoolGuardian`, `VaultGuard`, upgrade authority, TLS/edge config, authentication modes, or memo/storage encryption.
- Any new cryptanalysis result, government/standards advisory, Cloudflare PQC feature rollout, or Solana SIMD/post-quantum milestone.
- Any user request touching security posture, audits, quantum readiness, or incident response.

### 11.1 Mandatory Primary-Source Research Checklist (Do NOT Rely on Memory)

Before updating or shipping any cryptographic or quantum-readiness guidance, actively verify current primary sources across all **4 external tracks**:

1. **Standards & Government Advisories (NIST / NSA / IETF):**
   - NIST PQC standards status (`FIPS 203` ML-KEM, `FIPS 204` ML-DSA, `FIPS 205` SLH-DSA, `FIPS 206` FN-DSA/Falcon finalization status) and `NIST IR 8547` / `SP 800-131A` deprecation timelines.
   - NSA CNSA 2.0 & CISA advisories (e.g., `PP-26-4956` on 256-bit ECC, `EdDSA`, pairing-based cryptography, `RSA-3072` / `P-384` interim stopgaps, and `RFC 10024` hybrid TLS).
2. **Solana Foundation / Anza / Firedancer Post-Quantum Roadmap:**
   - Native Recovery Keys program (`Falcon-512`, `ML-DSA-44`, `SLH-DSA-128s`) activation status on Devnet/Testnet/Mainnet.
   - `SIMD-0579` (`sol_keccak_p1600`) lifecycle status (`Idea` -> `Draft` -> `Review` -> `Accept` -> `Implement` -> `Active`) and any new PQ precompiles/syscalls.
   - `Quantumglow` (`Ax` hash-based consensus) and `Ed25519-PoKoS` wallet migration milestones.
3. **Edge Transport & WebPKI (Cloudflare / Browsers):**
   - Live `TLS 1.3 + X25519MLKEM768` (`RFC 10024`) status across `audren.xyz`, `www.audren.xyz`, `gateway.audren.xyz`, and `devnet-gateway.audren.xyz`.
   - Cloudflare inbound post-quantum WebPKI certificates (Merkle Tree Certificates / `ML-DSA`) and origin PQC status.
4. **Cryptanalysis & Post-Quantum ZK Research:**
   - Updated Shor's algorithm logical-qubit / Toffoli-gate estimates for 256-bit ECC (`secp256k1`, `Curve25519`, `P-256`) and pairing-friendly curves (`BN254` / `BLS12-381`), classical NFS/TNFS advances on BN254, and practical Solana-verifiable post-quantum proof systems (STARKs / hash-based / lattice ZK).

### 11.2 Complete Synchronized Surface Inventory (Zero Drift Across All Repos)

Never update one quantum/cryptographic file and leave others stale. Every review MUST audit and synchronize **all 13 canonical surfaces** across all 4 repositories together (`idl/verify-idl.py` mechanically checks `Last reviewed` date parity across `docs/CRYPTOGRAPHIC_RESPONSE.md` and its 3 in-repo web/discovery mirrors — `ArchitectureExperience.tsx`, `llms.txt`, `llms-full.txt` — plus guide references across repo docs; surfaces #11–#13 in sibling repos are verified in the cross-repo sweep):

| # | Surface | Role & Required Parity |
|---|---|---|
| 1 | [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) | **Canonical Single Source of Truth** — update `**Last reviewed:** \`YYYY-MM-DD\``, update all posture/roadmap/playbook facts, and append new verified evidence to Section 6 (Primary-Source Research Ledger). |
| 2 | [`ARCHITECTURE.md`](ARCHITECTURE.md) | Section 5 post-quantum security & cryptographic migration boundary matches SSOT. |
| 3 | [`SECURITY.md`](SECURITY.md) | On-chain safeguards, PQ boundaries, and link to `docs/CRYPTOGRAPHIC_RESPONSE.md` stay exact. |
| 4 | [`README.md`](README.md) | Top-level cryptographic resilience summary & docs map stay accurate. |
| 5 | [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) & [`docs/DEPLOY_YOUR_OWN_RELAY.md`](docs/DEPLOY_YOUR_OWN_RELAY.md) | Live `PoolGuardian`/`VaultGuard` registers, Gateway TLS `RFC 10024`, `AUTH_MODE="apikey"`, and Solana PQ Recovery Keys guidance match SSOT. |
| 6 | SDK READMEs: [`crates/client/README.md`](crates/client/README.md), [`packages/sdk/README.md`](packages/sdk/README.md), [`packages/swift/README.md`](packages/swift/README.md), [`packages/kotlin/README.md`](packages/kotlin/README.md) | Post-quantum self-memo, decoy, and classical boundary notes match SSOT across all 4 languages. |
| 7 | [`apps/web/components/ArchitectureExperience.tsx`](apps/web/components/ArchitectureExperience.tsx) | `QUANTUM_MATRIX`, `#quantum-readiness` cards, and displayed `Last reviewed:` date stay **byte-for-byte date-synced** with `docs/CRYPTOGRAPHIC_RESPONSE.md` (enforced by `idl/verify-idl.py`). |
| 8 | [`apps/web/lib/faq-data.ts`](apps/web/lib/faq-data.ts) | `quantum-readiness` and `quantum-user-action` FAQs match SSOT in plain English (zero PRD jargon). |
| 9 | [`apps/web/components/PrivacyExperience.tsx`](apps/web/components/PrivacyExperience.tsx), [`apps/web/components/DevelopersExperience.tsx`](apps/web/components/DevelopersExperience.tsx), [`apps/web/components/GatewaysExperience.tsx`](apps/web/components/GatewaysExperience.tsx), [`apps/web/components/LandingExperience.tsx`](apps/web/components/LandingExperience.tsx), [`apps/web/components/SiteFooter.tsx`](apps/web/components/SiteFooter.tsx) & [`apps/web/app/terms/page.tsx`](apps/web/app/terms/page.tsx) | Local storage (`nk-v2`), PQ self-memo HNDL boundaries, operator/developer security guidance, site-wide footer links, mutable upgrade authority, and `PoolGuardian`/`VaultGuard`/`PAUSE_HARD_FREEZE` disclosures match SSOT. |
| 10 | [`apps/web/public/llms.txt`](apps/web/public/llms.txt) & [`apps/web/public/llms-full.txt`](apps/web/public/llms-full.txt) | AI-agent summary, Section 9 cryptographic/PQ boundaries, and `Last reviewed:` date match SSOT (enforced by `idl/verify-idl.py`). |
| 11 | `audren-xyz/gateway/SECURITY.md` & `audren-xyz/gateway/AGENTS.md` | Gateway TLS `1.3 + X25519MLKEM768` (`RFC 10024`), `AUTH_MODE="apikey"` SHA-256 guidance, `VaultGuard` pre-flight, and SSOT link stay synchronized. |
| 12 | `audren-xyz/examples/README.md` | Example post-quantum readiness & encrypted seed backup note matches SSOT. |
| 13 | `audren-xyz/.github/SECURITY.md` & `audren-xyz/.github/profile/README.md` | Org-wide security policy and org README stay aligned with SSOT. |

### 11.3 User-First Presentation Standard (No PRD Smell)

- **Write for users first, operators second:** Put plain-English posture (*"What is quantum-safe today vs. what is still classical"*) and role-based action checklists (*Wallet Users*, *Institutions & Verifiers*, *Gateway Operators*) at the top; place operator playbooks, CLI commands, and research ledgers cleanly below.
- **Zero internal PRD formatting in public docs:** Never use `P0`/`P1`/`P2` headings, `"Standby"` titles, or `"Pre-Approved User Communication Templates"` in public-facing security guides (`idl/verify-idl.py` enforces this mechanically on `docs/CRYPTOGRAPHIC_RESPONSE.md`).
- **Radical cryptographic honesty:** Never imply BN254 Groth16 soundness is post-quantum, never imply wrapping a PQ signature inside a BN254 SNARK fixes outer soundness, never claim Solana L1 PQ upgrades solve Audren's SNARK boundary, and never present an `Idea`-stage SIMD or in-development FIPS standard as shipped.
- **Zero-slop web gate:** All updates to `apps/web` (`ArchitectureExperience.tsx`, `faq-data.ts`, `PrivacyExperience.tsx`, `terms/page.tsx`) MUST pass `pnpm --dir apps/web check`, `e2e:audit`, and the zero-slop HTML/CSS gate (zero `<strong>`, zero rendered em-dashes `—`, zero bold/italic/uppercase CSS).

