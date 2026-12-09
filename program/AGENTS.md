# `program/` — On-Chain Solana sBPFv3 Program Agent Rules

Read the root [`AGENTS.md`](../AGENTS.md) first. This directory holds the isolated `#![no_std]` zero-BN254 Audren v2 Solana sBPFv3 program (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `pinocchio 0.12.0` SIMD-0449 `r2` entrypoint, Solana `SIMD-0388` BLS12-381 syscalls, radix-2^29 HorizenLabs `Poseidon2(t=3)`).

## 1. Frozen Release & Isolated Workspace Boundaries

- **Frozen ceremony verifying key:** `program/src/vk_generated.rs` (`VK_IS_CEREMONY_FROZEN = true`, SHA-256 `4341cc94e0b899b420a1d817b809d478c635215506228ca8ab60b29925d1a622`) is pinned in `ceremony/transcript.json` and enforced by both `ceremony verify` and `idl/verify-idl.py`. Never overwrite `vk_generated.rs` unless executing a deliberate ceremony adoption or `RotateVk` table addition.
- **Artifact-Level Zero-BN254 Gate:** `program/Cargo.toml`, `program/Cargo.lock`, `program/src/**`, and the compiled `audren.so` binary MUST contain ZERO references to `bn254`, `alt_bn128`, or `sol_poseidon` (enforced mechanically by `python3 idl/verify-idl.py`).
- **Excluded from root workspace:** `program/` has its own `Cargo.toml` and `Cargo.lock` (isolated from host `ark-groth16`/`litesvm` dependencies). Always pass `--manifest-path program/Cargo.toml` for `cargo check`, `cargo clippy`, and `cargo test`.
- **Metadata pins checked by `idl/verify-idl.py`:** Keep `[lib] name = "audren"`, `[workspace.metadata.cli] solana = "4.3.0"`, and the embedded `.security.txt` (`link_section = ".security.txt"`, `email:security@audren.xyz`, `env!("CARGO_PKG_VERSION")`).
- **Test-only feature `test-vk-rotation`:** NEVER enable `--features test-vk-rotation` for Devnet or Mainnet production deploys! Production ELFs (`program/target/deploy/audren.so`, `303,792 B`, verified Docker SHA-256 `d16b022a27dae5fc2ee3683fd71f2201708d6f88ef778f538ec15cf319d557d2`, `solana-verify` `a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd` at commit `92dac860c69c`) are built with zero extra features; `target/deploy-vk-rot/audren.so` is built separately only for the LiteSVM `RotateVk` test suite.

## 2. Source Layout

- `program/src/lib.rs` — Pinocchio entrypoint, instruction dispatcher (`0x10..=0x19`; legacy v1 `0x00..=0x0A` fail closed with `Custom(6000)`), disjoint SBF heap arenas, `KemEnvelopePage`/`KemKeyRegistry`, selective timelock + `RotateVk`, `PoolGuardian` / `VaultGuard` / provably unsatisfiable `TripSoundnessCanary`, `128 B` `ArchiveRoot`, `ExecViaEscrow` firewall, atomic `audren_pq1_unwrap`, and `.security.txt`.
- `program/src/state.rs` — Zero-copy byte-slice views over all 14 `AUDQ*` accounts (`PoolState`, `RentVault`, `TreeState`, `BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, `KemKeyRegistry`, `NullifierPage`, `GlobalRootHistory`, `PoolGuardian`, `VaultGuard`, `RootCheckpoint`).
- `program/src/custody.rs` — Canonical PDA/ATA derivation & validation, Token-2022 TLV inspection (`TransferFeeConfig`/`TransferHook`), pure-`u128` IEEE-754 `SysvarRent` emulation, and SPL/Token-2022 transfer CPI helpers.
- `program/src/forest.rs` — Unified `H = 26` Regular Redundant Binary Forest updater, incremental BLS12-381 `A_global` G1 peak accumulation, CoW `stable_peaks` snapshot management, and parallel 4-ary depth-14 `SHA-256` migration frontier.
- `program/src/poseidon.rs` — Constant-stack radix-2^29 HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr` with strict `< r` canonical checks.
- `program/src/verifier.rs` — `192 B` BLS12-381 Groth16 verifier using Solana `SIMD-0388` syscalls checking exact `576 B` `GT` equality against pre-accumulated `A_global` + 17 direct scalars.
- `program/src/vk_generated.rs` — Frozen BLS12-381 BGM17 verifying key constants (`vk_id = 0`, `VK_IS_CEREMONY_FROZEN = true`).
- `program/src/vk_rotation_test.rs` — Test-only (`#[cfg(feature = "test-vk-rotation")]`) secondary verifying key used exclusively by `litesvm_e2e` to exercise in-place `RotateVk`.

## 3. Hard sBPFv3 Runtime & Safety Constraints

1. **Zero allocator & disjoint 32 KiB SBF heap arenas (`pinocchio::no_allocator!()`):** Never overlap heap arena offsets, never remove compile-time size/alignment `const _: () = assert!(...)` guards, and never introduce `liballoc` / `serde` / `bincode` / `core::fmt`.
2. **4,096 B stack-frame ceiling:** Keep large CPI/verifier/forest scratch buffers `#[inline(never)]` and out of shared caller frames; compile via `python3 scripts/build-sbf.py` (which fails on any `Stack offset ... exceeded max offset of 4096` compiler diagnostic) and verify artifact identity/headers via `python3 scripts/build-sbf.py --check-elf <so>`.
3. **Pure-`u128` IEEE-754 `SysvarRent` emulation & `>= 1` lamport zero-rent floor:** Never use floating-point ops in `program/`; keep `required.max(1)` on PDA creation so PDAs and `NullifierPDA`s cannot be reaped on zero-rent clusters.
4. **Zero `realloc` & `<= 10,240 B` CPI allocation limit:** Every fixed account must remain `<= 10,240 B`.

## 4. Build, Check & LiteSVM Verification Commands

```bash
# Host checks, clippy, and unit tests
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo clippy --manifest-path program/Cargo.toml --features no-entrypoint -- -D warnings
cargo test --manifest-path program/Cargo.toml

# Local deterministic sBPFv3 ELF builds (production + RotateVk test binary + mocks)
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --features test-vk-rotation --sbf-out-dir target/deploy-vk-rot
python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-hook/Cargo.toml --sbf-out-dir target/deploy
python3 scripts/build-sbf.py --manifest-path tests/mock-cpi-caller/Cargo.toml --sbf-out-dir target/deploy

# Full LiteSVM E2E & cross-SDK LiteSVM (requires packages/sdk built first)
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile && CI=1 npx --yes pnpm@10 --dir packages/sdk build
cargo test -p audren-client --release --test litesvm_e2e -- --nocapture
cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture

# Mainnet Docker verifiable build
./scripts/upgrade-program.sh build-verifiable
```
