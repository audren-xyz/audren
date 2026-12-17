# Audren Post-Quantum Security & Cryptographic Response Guide

Audren `v1.0.0` (`PROTOCOL_VERSION = 1`) uses zero elliptic-curve zero-knowledge spend proofs, zero pairing-friendly curves, and zero trusted setup ceremonies.

## 1. Primitive Readiness Matrix

| Layer | Primitive | Posture | Security Basis |
|---|---|---|---|
| Note ownership & nullifiers | `Poseidon2-KB(t=16)` over KoalaBear | Post-Quantum | Symmetric sponge / hash preimage |
| Shielded Vault spend proofs | `SmallWood+GKR` (`SW128-DB`, `pow_bits = 20`, `0 B` setup) | Post-Quantum | Hash-based DECS/LVCS + sumcheck |
| Everyday, Single-Use & `N`-Use Spending Cards | `RFC 8554 §5.1 LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` | Post-Quantum | Hash-based stateful Merkle signatures (`1,024` spends/card, `2,496 B` sig) |
| First-contact recipient memos | `IETF Internet-Draft X-Wing` (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`) | Hybrid PQ | Secure if either ML-KEM-768 or X25519 holds (IETF Internet-Draft, not yet an RFC) |
| Repeat contacts, self-memos & Bearer Claim Links | SHA-256 stream + 24-bit view tags | Post-Quantum | Symmetric PRF (`0 B` `KemPage` growth) |
| Nullifier tree | Depth-30 SHA-256 IMT | Post-Quantum | Collision-resistant SHA-256 |
| Solana L1 outer tx signature & finality | Ed25519 today → **FIPS 204 `ML-DSA-44` TxV2 (`0x82`, `SIMD-0759`) + PQ Finality (`SIMD-0772`)** | Solana L1 (**SDK & Gateway ready**) | `SIMD-0759` merged Dec 17, 2026; `@audren-xyz/sdk@1.11.0` & `@audren-xyz/gateway-core@1.5.0` ship full `0x82` ML-DSA-44 signing & dynamic `8 kB`/`12 kB` chunking today |

---

## 2. Solana L1 Accelerated Post-Quantum Roadmap (Anza Dec 17, 2026 Update)

On December 17, 2026, Anza accelerated Solana Mainnet’s post-quantum transaction signing and finality roadmap from March to **January–February 2027**:

| Milestone | Target | Proposal / PR | Status (2026-12-17) | Direct Effect on Frozen `audren.so` (`v1.0.0`) |
|---|---|---|---|---|
| **8,192 B TxV1** (`+128` locks) | **Jan 2027** | `SIMD-0742` (`+SIMD-0743`) | **Merged** (Draft; feature gate TBD) | **Zero program changes needed.** Frozen `program/src/buffers.rs` has no hardcoded chunk-size cap — cuts Vault spends from `9–10 TX` → **`4–5 TX`** via dynamic chunking (`MAX_TX_SIZE=8192`). |
| **12,288 B Transactions** | **Feb 2027** | Announced by Anza | Announced (SIMD PR pending) | **Zero program changes needed.** Cuts Ed25519 Vault spends to **`3 TX` Exit / `4 TX` Send & Swap**, and gives ML-DSA-44 signers `~8.5 KB` of message space so **full Jupiter `0x0A` swaps & `0x14 CardSwap` fit in 1 ML-DSA-44 TxV2**. |
| **Typed Transaction Signers (`TxV2 0x82`, ML-DSA-44)** | **Feb 2027** | `SIMD-0759` | **Merged** (Dec 17, 2026; Idea; feature gate TBD) | **Zero program changes needed** (`SIMD-0759` preserves exact ABI, PDAs, and signer privileges). Closes the last classical Ed25519 fee-payer/buffer-griefing layer (`3,734 B` = `1 B` scheme `0x01` + `1 B` bump + `1,312 B` pk + `2,420 B` FIPS 204 sig, `5,000` lamports). Vault spends run in **`4 TX` Exit / `5 TX` Send & Swap (100% end-to-end PQ)**. |
| **Post-Quantum Consensus Safety** | **Feb 2027** | `SIMD-0772` | **Open PR `#772`** | Opt-in ML-DSA-44 validator finalization votes over Alpenglow (`>= 60%` admitted stake in epochs `E` and `E+1`; finality safety signal; future hash-based "Quantumglow" noted for full PQ liveness). |
| **Shred Pipeline Scaling** | **Agave v5.0** | `agave#14918` (merged) · `agave#12870` (open) | Merged / In review | Dedicated shred recovery thread + optional RocksDB WAL disable to absorb larger ML-DSA-44 blocks. |

### Ready Today in `@audren-xyz/sdk@1.11.0` & `@audren-xyz/gateway-core@1.5.0`
- **Zero-redeploy compatibility:** Both `@audren-xyz/sdk` (`computeProofUploadPlan`, `executeDirectSelfPayVault`, `createMlDsa44Signer`, `buildAndSignV2Transaction`, `parseV2Transaction`, `verifyV2Transaction`) and `@audren-xyz/gateway-core` (`MAX_TX_SIZE`, `RELAYER_SIGNER_SCHEME=ml-dsa-44`, dynamic quote scaling) implement the exact `SIMD-0742` and `SIMD-0759` specifications today while defaulting safely to `4,096 B` TxV1 Ed25519 until feature gates activate on Solana Devnet/Mainnet.
- **Exact `SIMD-0759` derivation parity:** Uses `xi = sha256("solana-ml-dsa-44-key-derive-v1" || seed32)` → `ML-DSA.KeyGen_internal(xi)`, System Program off-curve PDA `["typed-signer", 0x01, sha256(pk), bump]`, FIPS 204 `ctx = address`, and raw signature entry leaves (never assuming 64-byte Ed25519 signatures).

---

## 3. Automated Supply-Chain & Artifact Parity Check (Scope & Limits)

`python3 idl/verify-idl.py` runs in CI as a deterministic regression check (not a formal cryptographic audit or binary disassembly). Specifically, it checks:
- **Known pairing/SNARK dependency blocklist:** Scans a fixed token list (`ark-bls12-381`, `ark-bn254`, `ark-groth16`, `groth16-solana`, `blstrs`, `blst`, `solana-bn254`, `sol_alt_bn128`, `sol_curve_pairing`, `@noble/curves/bls12-381`, `@noble/curves/bn254`) across production crate `Cargo.toml` files (excluding `[dev-dependencies]`), `program/Cargo.lock`, `packages/sdk/package.json`, `packages/sdk/pnpm-lock.yaml`, `apps/web/package.json`, and `apps/web/pnpm-lock.yaml`.
- **Binary substring check:** Checks 5 literal symbol substrings (`sol_alt_bn128`, `sol_curve_pairing`, `ark_bls12_381`, `ark_bn254`, `groth16_solana`) in present `audren.so` and `audren_prover.wasm` artifacts.
- **Zero ceremony key files:** Asserts no `*.pk` or `*.upk` files exist under `packages/sdk`, `apps/web`, or `crates`.
- **WASM mirror & pin parity:** Asserts `packages/sdk/wasm/audren_prover.wasm` and `apps/web/public/wasm/audren_prover.wasm` are byte-identical and match `CANONICAL_WASM_SHA256` / `CANONICAL_WASM_BYTES` and `prover-worker.js`.
- **Explicit limitations:** It does not decompile binaries, does not scan workspace-root `Cargo.lock`, does not forbid every conceivable curve library outside the blocklist (and X25519 is intentionally used inside hybrid X-Wing first-contact KEMs), and skips `target/deploy/audren.so` until compiled.

---

## 4. Incident, Governance & Emergency Safeguards

- **Pre-Audit Upgrade Posture:** Audren is currently pre-audit and retains on-chain program upgrade authority during beta hardening.
- **Two-Level Emergency Pause (`0x10 SetPaused`):**
  - Escalation-only `PoolGuardian` can escalate pause levels (`0 -> 1`, `1 -> 2`, or directly `0 -> 2` hard freeze); only the pool authority can lower pause or unpause (verified in `crates/audren-client/tests/litesvm_e2e.rs`).
  - `PAUSE_SOFT = 1`: halts `Deposit`, `Transact`, `ExecViaEscrow`, and `0x15 CardSweepClose` while keeping whole-note `0x0B Exit` (subject to per-mint `VaultGuard` caps) and `0x16 EmergencySweepCard` (not subject to `VaultGuard`) open. Because `Exit` emits zero private change, a single note larger than its mint’s `VaultGuard.max_single_tx` cannot exit during soft pause until pause is lifted or the cap is adjusted.
  - `PAUSE_HARD_FREEZE = 2`: halts Vault flows, `0x0B Exit`, `0x15 CardSweepClose`, and `0x16 EmergencySweepCard` until pool authority unpauses (already-funded Everyday Spending Cards keep working via `0x13 CardPay` and `0x14 CardSwap`, which do not check pool pause state).
- **Per-Mint `VaultGuard` (`0x0F`):** Enforces single-tx and fixed 150-slot window outflow ceilings on every Vault withdrawal and escrow leg (`program/src/token.rs` resets window usage to `0` once `150` slots elapse).
- **Lost-Phone & Post-Exhaustion Spending Card Sweep (`0x16 EmergencySweepCard`):** Allows the holder of the master recovery seed (or an untrusted scheduled expiry keeper holding only `rec_close` and `owner_spend_pk`) to sweep unused card balances + 100% of Card ATA rent privately back into the Vault in 1 TX (`439,205 CU`, budget `500,000 CU`) without needing the device’s OTS counter state — even after `next_q == 1024`.
