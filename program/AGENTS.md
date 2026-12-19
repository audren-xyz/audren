# `program/` — Solana sBPFv3 Program Handbook

Isolated `#![no_std]` `pinocchio 0.12.0` sBPFv3 program manifest (`audren.so`, Program ID `AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`).

## Hard Invariants

1. **Zero Elliptic-Curve Syscalls:** Never invoke `sol_alt_bn128*` or `sol_curve_pairing*` or depend on curve/pairing crates. Enforced by `python3 idl/verify-idl.py --require-elf target/deploy/audren.so`.
2. **18 Canonical Instructions (`0x01..=0x12`), 36 Errors (`7101..=7144`), 17 PDA Seeds, 14 Account Magics:** Single source of truth in `crates/audren-core/src/lib.rs`. Fail closed on unknown instruction tags, non-canonical KoalaBear limbs, or mismatched PDA bumps.
3. **Release Profile & Stack Discipline:** Keep `overflow-checks = false` in `program/Cargo.toml` `[profile.release]` (with explicit `checked_add`/`checked_sub` on all balance, fee, and index math) and keep every sBPFv3 stack frame strictly under Solana's `4,096 B` frame limit (zero `Stack offset of` warnings, explicit scratch arena, `no_allocator!()`).
4. **Custody & CPI Isolation (`0x05 ExecViaEscrowMasp`, `0x0D`/`0x0E` Heavy-DeFi Ticket):** Always insert Depth-30 IMT nullifiers (`AUDRIM30`) and append `NullifierPage` (`AUDRNFP1`) before any external CPI; only an ephemeral per-swap `audren_esca` PDA signs; block all program-owned PDAs and vault custody accounts from `router_accounts`; enforce `funded_delta` dust immunity and Token-2022 forbidden-extension rejection (`PermanentDelegate`, `NonTransferable`, `DefaultFrozen`).
5. **Verification:** Always run `cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings`, `python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy`, `python3 idl/verify-idl.py --require-elf target/deploy/audren.so`, and `cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture`.
