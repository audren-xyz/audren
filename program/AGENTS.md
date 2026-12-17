# `program/` — Solana sBPFv3 Program Handbook

Isolated `#![no_std]` `pinocchio 0.12.0` program manifest (`audren.so`, `521,240 B` Docker verifiable ELF, raw SHA-256 `ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072`, `solana-verify` executable hash `a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6`, OtterSec `verify.osec.io` verified at commit `3681140beaefb771737c60e4e77e5b83b68e2823`).

## Hard Invariants

1. **Zero Elliptic-Curve Syscalls:** Never invoke `sol_alt_bn128*` or `sol_curve_pairing*` or depend on curve/pairing crates. Enforced by `python3 idl/verify-idl.py`.
2. **Release Profile:** Keep `overflow-checks = false` in `program/Cargo.toml` `[profile.release]` (with explicit `checked_add`/`checked_sub` on all balance, fee, and index math) to keep CU and ELF size within Solana bounds.
3. **Stack Discipline:** Keep every sBPFv3 stack frame under Solana’s `4,096 B` frame limit; pass explicit scratch buffers rather than heap allocations (`no_allocator!()`).
4. **Custody & CPI Isolation:** Always insert IMT nullifiers before invoking any external CPI in `0x0A ExecViaEscrow` and reject all program PDAs / vault ATAs from `router_accounts`.
5. **Verification:** Always run `cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings`, `python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy`, and `cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture`.
