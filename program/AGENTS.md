# `program/` — On-Chain Solana sBPFv3 Program Agent Rules

Read the root [`AGENTS.md`](../AGENTS.md) first. This directory holds the isolated `#![no_std]` Solana sBPFv3 program (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `pinocchio 0.12.0` SIMD-0449 `r2` entrypoint, `groth16-solana`).

## 1. Frozen Release & Isolated Workspace Boundaries

- **Frozen on-chain binary:** Do **not** modify `program/src/lib.rs`, `program/Cargo.toml`, or `program/src/vk_generated.rs` unless executing a deliberate, audited protocol upgrade (see [`docs/DEPLOYMENTS.md`](../docs/DEPLOYMENTS.md)). The currently deployed Mainnet & Devnet binary is `194,496 B` (`v1.6.0`, OtterSec verified commit `ae01c9b67cff9e58e99866b6652665e070bd4318`, `solana-verify` hash `6dd997851e9b9b7331405c8f82816458eb00f1d9f3358038c1d56b32527f8d99`).
- **Frozen `vk_generated.rs` SHA-256 pin:** `ceremony/transcript.json` pins `vk_generated_rs_sha256` (`a93911a19ea782bf276f8325e9e97f21fd4004372919bf3ca2a38a9851e668e8`), enforced by `ceremony verify` and `idl/verify-idl.py`. Never regenerate `program/src/vk_generated.rs` with `gen_vk` or `ceremony export` unless adopting a brand-new ceremony.
- **Excluded from root workspace:** `program/` has its own `Cargo.toml` and `Cargo.lock` (isolated from host `ark-groth16`/`litesvm` dependencies and intentionally excluded from `.github/dependabot.yml`). Always pass `--manifest-path program/Cargo.toml` when running `cargo check`, `cargo clippy`, or `cargo test`.
- **Metadata pins checked by `idl/verify-idl.py`:** Keep `[lib] name = "audren"`, `[workspace.metadata.cli] solana = "4.3.0"`, and the embedded `.security.txt` (`link_section = ".security.txt"`, `email:security@audren.xyz`, `env!("CARGO_PKG_VERSION")`).
- **Cryptographic & Post-Quantum Readiness Sync (root `AGENTS.md` Section 11):** Any change to `SetPaused`, `PoolGuardian`, `VaultGuard`, `TripSoundnessCanary`, BN254 verifier keys, upgrade authority, or Solana L1 PQ syscall/precompile adoption MUST trigger a full primary-source review and synchronized update of [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../docs/CRYPTOGRAPHIC_RESPONSE.md) and all listed ecosystem surfaces.

## 2. Source Layout

- `program/src/lib.rs` — Pinocchio entrypoint, instruction dispatcher (`0x00..=0x0A`, incl. `v1.7.0` `Deposit` `0x10 SEPARATE_RENT_PAYER` / `0x20 DYNAMIC_MEMO` and `Tag 10 ArchiveRoot` with ring hint + scan fallback), PDA/ATA/Token-2022 TLV validation, `SysvarRent` pure-integer emulation, disjoint SBF heap arenas, `GlobalRootHistory` inline updater, `PoolGuardian` / `VaultGuard` / `TripSoundnessCanary` blast-radius protection, `ExecViaEscrow` `WatchedEscrowBuf` firewall, atomic `audren_unwrap`, and `.security.txt`.
- `program/src/state.rs` — Zero-copy byte-slice views over all 11 `AUD1*` accounts (`PoolState`, `LaneRentVault`, `LaneTreeState`, `SubtreePage`, `SubtreeRootPage`, `MemoPage`, `NullifierPage`, `GlobalRootHistory`, `PoolGuardian`, `VaultGuard`, `RootCheckpoint`).
- `program/src/poseidon.rs` — On-chain Circom BN254 Poseidon wrapper over Solana's `sol_poseidon` syscall (plus host-test fallback).
- `program/src/verifier.rs` — `192 B` BN254 Groth16 verification via `groth16-solana` + `alt_bn128` syscall.
- `program/src/vk_generated.rs` — Frozen BGM17 verifying key constants (`vk_id = 0`).

## 3. Hard sBPFv3 Runtime & Safety Constraints

1. **Zero allocator & disjoint 32 KiB SBF heap arenas (`pinocchio::no_allocator!()`):**
   - `[ 0 ..  8 KiB)`: `WatchedEscrowBuf` (`5,640 B`) — pre/post-CPI escrow account snapshot table for `ExecViaEscrow`.
   - `[ 8 .. 12 KiB)`: `RouterAccsHashBuf` (`2,112 B`) — normalized `router_accounts` writability-promoted hash buffer.
   - `[16 .. 20 KiB)`: `InstructionAccount` metas (`<= 4 KiB`).
   - `[20 .. 32 KiB)`: `CpiAccount` views (`<= 12 KiB`).
   - Never overlap offsets, never remove compile-time size/alignment `const _: () = assert!(...)` guards, and never introduce `liballoc` / `serde` / `bincode` / `core::fmt`.
2. **4,096 B stack-frame ceiling:** Keep large CPI/verifier/Merkle scratch buffers `#[inline(never)]` and out of shared caller frames; verify every binary via `python3 scripts/build-sbf.py --check-elf <so>` and full LiteSVM tests (watch for compiler `Stack offset ... exceeded max offset of 4096` warnings).
3. **Pure-`u128` IEEE-754 `SysvarRent` emulation & `>= 1` lamport zero-rent floor:** Never use floating-point ops in `program/`; keep `compute_rent_minimum_balance` reading raw `SysvarRent` bytes and keep `required.max(1)` on `create_pda_safe` and `OpenPage` so PDAs and `NullifierPDA`s cannot be reaped on zero-rent clusters.
4. **Zero `realloc` & `<= 10,240 B` CPI allocation limit:** Every fixed account (`SubtreePage` `8,256 B`, `SubtreeRootPage` `9,664 B`, `MemoPage` `10,240 B`, `NullifierPage` `9,664 B`, `GlobalRootHistory` `10,216 B`) must remain `<= 10,240 B`.

## 4. Build, Check & LiteSVM Verification Commands

```bash
# Host checks, clippy, and unit tests (both default and no-entrypoint builds)
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --manifest-path program/Cargo.toml --features no-entrypoint -- -D warnings
cargo test --manifest-path program/Cargo.toml

# Local deterministic sBPFv3 ELF builds for LiteSVM & Devnet (`target/deploy/*.so`)
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy

# Full LiteSVM E2E (24 suites) & cross-SDK LiteSVM (requires packages/sdk built first)
pnpm --dir packages/sdk install --frozen-lockfile && pnpm --dir packages/sdk build
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture

# Mainnet Docker verifiable build (`program/target/deploy/audren.so` + `audren.verifiable.json`)
./scripts/upgrade-program.sh build-verifiable
```
