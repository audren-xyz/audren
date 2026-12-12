# `audren` (`program/`) — On-Chain Solana sBPFv3 Program

Standalone `#![no_std]` `pinocchio 0.12.0` sBPFv3 program (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`, `PROTOCOL_VERSION = 2`, release `v2.0.0`) implementing Audren's unified multi-asset shielded pool, native Solana BLS12-381 Groth16 verifier, constant-stack radix-2^29 HorizenLabs `Poseidon2(t=3)`, unified `H = 26` Regular Redundant Binary Forest with incremental `A_global` pre-accumulation, 4-ary depth-14 `SHA-256` migration frontier, 1-tx hybrid post-quantum X-Wing envelope storage, `ExecViaEscrow` (`0x15`) 16-shard DeFi CPI firewall, selective governance timelocks, tested in-place `RotateVk`, `PoolGuardian`, per-mint `VaultGuard`, permissionless `TripSoundnessCanary` (`0x18`), and pause-exempt `ArchiveRoot` (`0x19`).

> **Frozen Mainnet `v2.0.0` Binary:** `303,792 B` Docker verifiable Linux/x86_64 ELF (`SHA-256` `d16b022a27dae5fc2ee3683fd71f2201708d6f88ef778f538ec15cf319d557d2`, OtterSec `solana-verify` `a5eb26d4351727f308f4655a4b8b178ad7fd55ba7cb01c73aec954623b8f6bbd`, deployed on Mainnet slot `479,478,184`). Do **not** modify `program/src/**` unless executing a planned protocol upgrade or new BLS12-381 Phase-2 ceremony adoption.

## Auditor & Maintainer Reading Map

- **sBPFv3 runtime engineering, heap arena, 4 KiB stack frame & build rules:** [`program/AGENTS.md`](./AGENTS.md)
- **Full state machine, 18 `audren_pq1_*` PDAs & 14 `AUDQ*` layouts:** [`ARCHITECTURE.md`](../ARCHITECTURE.md) · [`crates/audren-core/README.md`](../crates/audren-core/README.md) · [`docs/WIRE_STABILITY.md`](../docs/WIRE_STABILITY.md)
- **Empirical LiteSVM CU matrix, compiled Tx v1 lock matrix, Agave `4.5.0` saturation & scaling boundaries:** [`docs/ENGINEERING_REVIEW.md`](../docs/ENGINEERING_REVIEW.md)
- **Canonical Mainnet & Devnet addresses, `VaultGuard` register & finalized tx receipts:** [`docs/DEPLOYMENTS.md`](../docs/DEPLOYMENTS.md)
- **Post-quantum posture, threat playbooks & STARK cutover runbook:** [`docs/CRYPTOGRAPHIC_RESPONSE.md`](../docs/CRYPTOGRAPHIC_RESPONSE.md)
- **Inbound `#![no_std]` Solana program CPI crate (`OpenPage`, `Deposit`, `RegisterKemKey`, `Transact`, `ArchiveRoot`):** [`crates/audren-cpi/README.md`](../crates/audren-cpi/README.md)

## Local Checks & Deterministic sBPFv3 Build

```bash
cargo check --manifest-path program/Cargo.toml
cargo check --manifest-path program/Cargo.toml --features no-entrypoint
cargo clippy --manifest-path program/Cargo.toml -- -D warnings
cargo test --manifest-path program/Cargo.toml
python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy
```
