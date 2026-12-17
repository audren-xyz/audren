# Audren Post-Quantum Security & Cryptographic Response Guide

Audren `v1.0.0` (`PROTOCOL_VERSION = 1`) uses zero elliptic-curve zero-knowledge spend proofs, zero pairing-friendly curves, and zero trusted setup ceremonies.

## 1. Primitive Readiness Matrix

| Layer | Primitive | Posture | Security Basis |
|---|---|---|---|
| Note ownership & nullifiers | `Poseidon2-KB(t=16)` over KoalaBear | Post-Quantum | Symmetric sponge / hash preimage |
| Shielded Vault spend proofs | `SmallWood+GKR` (`SW128-DB`, `pow_bits = 20`, `0 B` setup) | Post-Quantum | Hash-based DECS/LVCS + sumcheck |
| Everyday Spending Cards | `RFC 8554 §5.1 LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` | Post-Quantum | Hash-based stateful Merkle signatures (`1,024` spends/card, `2,496 B` sig) |
| First-contact recipient memos | `IETF Internet-Draft X-Wing` (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`) | Hybrid PQ | Secure if either ML-KEM-768 or X25519 holds (note: currently an IETF Internet-Draft, not yet an RFC) |
| Repeat contacts & self-memos | SHA-256 stream + 24-bit view tags | Post-Quantum | Symmetric PRF |
| Nullifier tree | Depth-30 SHA-256 IMT | Post-Quantum | Collision-resistant SHA-256 |
| Solana L1 outer tx signature | Solana Ed25519 envelope | Solana L1 | Awaits native Solana PQ signers (`SIMD-0759`) |

## 2. Automated Supply-Chain & Artifact Parity Check (Scope & Limits)

`python3 idl/verify-idl.py` runs in CI as a deterministic regression check (not a formal cryptographic audit or binary disassembly). Specifically, it checks:
- **Known pairing/SNARK dependency blocklist:** Scans a fixed token list (`ark-bls12-381`, `ark-bn254`, `ark-groth16`, `groth16-solana`, `blstrs`, `blst`, `solana-bn254`, `sol_alt_bn128`, `sol_curve_pairing`, `@noble/curves/bls12-381`, `@noble/curves/bn254`) across production crate `Cargo.toml` files (excluding `[dev-dependencies]`), `program/Cargo.lock`, `packages/sdk/package.json`, `packages/sdk/pnpm-lock.yaml`, `apps/web/package.json`, and `apps/web/pnpm-lock.yaml`.
- **Binary substring check:** Checks 5 literal symbol substrings (`sol_alt_bn128`, `sol_curve_pairing`, `ark_bls12_381`, `ark_bn254`, `groth16_solana`) in present `audren.so` and `audren_prover.wasm` artifacts.
- **Zero ceremony key files:** Asserts no `*.pk` or `*.upk` files exist under `packages/sdk`, `apps/web`, or `crates`.
- **WASM mirror & pin parity:** Asserts `packages/sdk/wasm/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm` are byte-identical and match `CANONICAL_WASM_SHA256` / `CANONICAL_WASM_BYTES` and `prover-worker.js`.
- **Explicit limitations:** It does not decompile binaries, does not scan workspace-root `Cargo.lock`, does not forbid every conceivable curve library outside the blocklist (and X25519 is intentionally used inside hybrid X-Wing first-contact KEMs), and skips `target/deploy/audren.so` until compiled.

## 3. Incident, Governance & Emergency Safeguards

- **Pre-Audit Upgrade Posture:** Audren is currently pre-audit and retains on-chain program upgrade authority during beta hardening.
- **Two-Level Emergency Pause (`0x10 SetPaused`):**
  - Escalation-only `PoolGuardian` can escalate pause levels (`0 -> 1`, `1 -> 2`, or directly `0 -> 2` hard freeze); only the pool authority can lower pause or unpause (verified in `crates/audren-client/tests/litesvm_e2e.rs`).
  - `PAUSE_SOFT = 1`: halts `Deposit`, `Transact`, `ExecViaEscrow`, and `0x15 CardSweepClose` while keeping whole-note `0x0B Exit` (subject to per-mint `VaultGuard` caps) and `0x16 EmergencySweepCard` (not subject to `VaultGuard`) open. Because `Exit` emits zero private change, a single note larger than its mint’s `VaultGuard.max_single_tx` cannot exit during soft pause until pause is lifted or the cap is adjusted.
  - `PAUSE_HARD_FREEZE = 2`: halts Vault flows, `0x0B Exit`, `0x15 CardSweepClose`, and `0x16 EmergencySweepCard` until pool authority unpauses (already-funded Everyday Spending Cards keep working via `0x13 CardPay` and `0x14 CardSwap`, which do not check pool pause state).
- **Per-Mint `VaultGuard` (`0x0F`):** Enforces single-tx and fixed 150-slot window outflow ceilings on every Vault withdrawal and escrow leg (`program/src/token.rs` resets window usage to `0` once `150` slots elapse).
- **Lost-Phone Spending Card Sweep (`0x16 EmergencySweepCard`):** Allows the holder of the master recovery seed to sweep unused card balances directly back into the Vault without needing the lost device’s OTS counter state.
