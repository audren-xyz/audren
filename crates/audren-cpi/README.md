# `audren-cpi` (`crates/audren-cpi`)

Zero-allocation `#![no_std]` Solana program CPI SDK for Audren (`v2.0.0`, `PROTOCOL_VERSION = 2`, Program ID `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Feature Modes

- **`default = ["pinocchio"]`** — Zero-allocation `pinocchio 0.12.0` CPI helpers (`audren_cpi::pinocchio_cpi`) for `OpenPage` (`0x11`), `Deposit` (`0x12`, including 0-lamport read-only PDA deposits via `DEPOSIT_FLAG_SEPARATE_RENT_PAYER` `0x10`, on-chain dynamic memo stamping via `DEPOSIT_FLAG_DYNAMIC_MEMO` `0x20`, and optional inline `1,120 B` X-Wing capsule via `DEPOSIT_FLAG_KEM_CAPSULE` `0x40`), `RegisterKemKey` (`0x13`), `Transact` (`0x14`), and `ArchiveRoot` (`0x19`), plus all 18 `audren_pq1_*` PDA derivations, `canonical_ata`, and `verify_root_checkpoint`.
- **`--no-default-features`** — Pure wire encoders for any `#![no_std]` / Anchor / native Solana runtime.

## Verification

```bash
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
```
