# `program/` — Solana sBPFv3 Program Handbook

Isolated `#![no_std]` `pinocchio 0.12.0` program manifest (`audren.so`, `520,840 B`, SHA-256 `0ba9079a8dcfe36e95d8f56f898c3f9ee22acbb5ef28721a2720bf7db693fe70`).

## Hard Invariants

1. **Zero Elliptic-Curve Syscalls:** Never invoke `sol_alt_bn128*` or `sol_curve_pairing*` or depend on curve/pairing crates. Enforced by `python3 idl/verify-idl.py`.
2. **Release Profile:** Keep `overflow-checks = false` in `program/Cargo.toml` `[profile.release]` (with explicit `checked_add`/`checked_sub` on all balance, fee, and index math) to keep CU and ELF size within Solana bounds.
3. **Stack Discipline:** Keep every sBPFv3 stack frame under Solana’s `4,096 B` frame limit; pass explicit scratch buffers rather than heap allocations (`no_allocator!()`).
4. **Custody & CPI Isolation:** Always insert IMT nullifiers before invoking any external CPI in `0x0A ExecViaEscrow` and reject all program PDAs / vault ATAs from `router_accounts`.
5. **Verification:** Always run `cargo +1.97.1 clippy --manifest-path program/Cargo.toml -- -D warnings`, `python3 scripts/build-sbf.py --manifest-path program/Cargo.toml --sbf-out-dir target/deploy`, and `cargo +1.97.1 test -p audren-client --release --test litesvm_e2e -- --nocapture`.
