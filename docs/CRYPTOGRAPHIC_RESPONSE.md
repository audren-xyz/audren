# Audren Post-Quantum Security & Cryptographic Response Guide

Audren is designed from day one without elliptic-curve zero-knowledge spend proofs, without pairing-friendly curves, and without trusted setup ceremonies.

## 1. Primitive Readiness Matrix

| Layer | Primitive | Posture | Security Basis |
|---|---|---|---|
| Note ownership & nullifiers | `Poseidon2-KB(t=16)` over KoalaBear | Post-Quantum | Symmetric sponge / hash preimage |
| Shielded Vault spend proofs | `SmallWood+GKR` (`SW128-DB`, `0 B` setup) | Post-Quantum | Hash-based DECS/LVCS + sumcheck |
| Everyday Spending Cards | `RFC 8554 LMS_H10` (SHA-256) | Post-Quantum | Hash-based stateful Merkle signatures |
| First-contact recipient memos | `IETF X-Wing` (`ML-KEM-768 + X25519`) | Hybrid PQ | Secure if either ML-KEM-768 or X25519 holds |
| Repeat contacts & self-memos | SHA-256 stream + 24-bit view tags | Post-Quantum | Symmetric PRF |
| Nullifier tree | Depth-30 SHA-256 IMT | Post-Quantum | Collision-resistant SHA-256 |
| Solana L1 outer tx signature | Solana Ed25519 envelope | Solana L1 | Awaits native Solana PQ signers (`SIMD-0759`) |

## 2. Supply-Chain & Binary Enforcement

`python3 idl/verify-idl.py` mechanically inspects production `Cargo.toml`, `Cargo.lock`, `package.json`, `pnpm-lock.yaml`, `audren_prover.wasm`, and `audren.so` to guarantee:
- Zero pairing/elliptic-curve SNARK libraries or syscalls enter the production dependency tree.
- Zero ceremony proving key files (`.pk` / `.upk`) are packaged or downloaded.
- All WASM prover mirrors remain byte-identical across SDK and Web assets.

## 3. Incident & Emergency Safeguards

- **Escalation-Only Guardian Soft Pause (`0x10 SetPaused`):** Halts new deposits and transfers while leaving `0x0B Exit` open for users.
- **Per-Mint `VaultGuard` (`0x0F`):** Enforces single-tx and 150-slot rolling outflow ceilings on every withdrawal and escrow leg.
- **Lost-Phone Spending Card Sweep (`0x16 EmergencySweepCard`):** Allows the holder of the master recovery seed to sweep unused card balances directly back into the Vault without needing the lost device’s OTS counter state.
