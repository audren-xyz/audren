# Audren BLS12-381 Groth16 Trusted Setup Ceremony

This directory publishes the verifiable transcript and frozen artifacts for the **Audren** `JoinSplitRedundantForestCircuit` (unified `H = 26` Regular Redundant Binary Forest, `52` pre-accumulated peaks + `17` direct scalars = `69` public inputs, `27,166` R1CS constraints, `27,146` witnesses, `70` instance variables, `2^15 = 32,768` BLS12-381 FFT domain, `192 B` compressed Groth16 proof).

## Cryptographic Provenance & Honest Disclosure

Audren's BLS12-381 Groth16 proving and verifying keys are derived from a two-phase BGM17 ceremony over official Zcash Powers of Tau:

| Phase | Source / Parameters | Integrity Digest |
|---|---|---|
| **Phase 1 (Universal Powers of Tau)** | Official **Zcash Powers of Tau** (`phase1radix2m15`, **87 public contributors + #88 Bitcoin block beacon**, `18,874,656 B`) | BLAKE2b-512: `6b28393195ebe14391e1e4f5d250b8321bb9d05b0ebabd5762494e68172ceaea4aaeea10e93d3cc036da12d6a813c3533e70576b2cc22f9cdd52446fdf8707db`<br/>SHA-256: `90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933` |
| **Frozen Circuit R1CS** | `JoinSplitRedundantForestCircuit` (`27,166` constraints, `27,146` witnesses, `70` instance vars, `N = 32,768`) | R1CS Matrix SHA-256: `9ea788f7ca2770a5a2b462ecc8455f638bf4ec9dd8db05c2eab963888694d2cd` |
| **Phase 2 Init (`phase2_0000.pk`)** | Deterministic `ark-groth16 0.5.0` QAP mapping from `phase1radix2m15` over frozen circuit | SHA-256: `bc8ce553f82a42936033536cbdeb564a26157a7393af58775381b1e3827048ae` |
| **Phase 2 Step #1** | `audren_v2_contributor_1` (OS CSPRNG + entropy file, branchless Fermat point normalization, hedged Schnorr PoK + BLS12-381 pairings) | SHA-256: `47bd2996760434538d0290816604532bfb3d55ff8f009ec98033454f90882eae` |
| **Phase 2 Step #2** | `audren_v2_contributor_2` (OS CSPRNG + entropy file, branchless Fermat point normalization, hedged Schnorr PoK + BLS12-381 pairings) | SHA-256: `454ee840b438b4e4b8312b28b8265ad95a9102976230dac9649542165b6023ca` |
| **Phase 2 Step #3** | `audren_v2_contributor_3` (OS CSPRNG + entropy file, branchless Fermat point normalization, hedged Schnorr PoK + BLS12-381 pairings) | SHA-256: `0af2190e5864ec23028949a6c46237d8a29522826e0847142935b8d0819693bf` |
| **Phase 2 Final Beacon** | Live **drand Quicknet** round `#34658371` (RFC 9380 BLS12-381 signature verified offline) + **Solana Mainnet** finalized slot `479205145` (`9UVQFJECE1pqSw3yTZptdzhkh8ykW6ahqxr4ZVAwLzEk`) + `2^20` (`1,048,576`) sequential SHA-256 delay iterations | Compressed `audren_joinsplit.pk` (`8,105,136 B`):<br/>`1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6`<br/>Uncompressed `audren_joinsplit.upk` (`16,210,224 B`):<br/>`4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09` |

> **Radical Cryptographic Honesty:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Phase 1 inherits toxic-waste security from the 87 public contributors + #88 Bitcoin beacon in Zcash Powers of Tau. The initial `vk_id = 0` Phase-2 contributions were generated inside the Audren release environment with volatile secret zeroization; Phase-2 toxic-waste security therefore relies on Audren having destroyed those contribution secrets until an independent multi-party community Phase-2 ceremony is adopted in place via timelocked `UpdatePool(RotateVk)` (`vk_id = 0 -> 1`).

## Canonical Frozen Artifacts

All artifacts below are pinned in `ceremony/transcript.json` and cross-checked by `python3 idl/verify-idl.py` and `scripts/upgrade-program.sh`:

- **Compressed Proving Key (`8,105,136 B`, SHA-256 `1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6`)**:
  - `crates/audren-circuits/params/audren_joinsplit.pk` (embedded in native Rust, Swift, and Kotlin binaries)
  - `packages/sdk/wasm/audren_joinsplit.pk`
  - `apps/web/public/wasm/audren_joinsplit.pk`
- **Uncompressed Proving Key (`16,210,224 B`, SHA-256 `4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09`)** (near-instant ~260 ms single-threaded WASM loading with zero decompression square roots):
  - `packages/sdk/wasm/audren_joinsplit.upk`
  - `apps/web/public/wasm/audren_joinsplit.upk`
- **On-Chain Verifying Key (`program/src/vk_generated.rs`, SHA-256 `4341cc94e0b899b420a1d817b809d478c635215506228ca8ab60b29925d1a622`)**: declares `pub const VK_IS_CEREMONY_FROZEN: bool = true;` and embeds 8 BLS12-381 verifying-key tables (6 on-chain `VkSlot` verification tables: `VK_GAMMA_G2_UNCOMPRESSED`, `VK_DELTA_G2_UNCOMPRESSED`, `VK_E_NEG_ALPHA_BETA_GT`, `VK_IC_0_UNCOMPRESSED`, `VK_IC_PEAKS_UNCOMPRESSED`, `VK_IC_DIRECT_UNCOMPRESSED`, plus `VK_ALPHA_G1_UNCOMPRESSED` and `VK_BETA_G2_UNCOMPRESSED` for off-chain parity verification).
- **Transcript (`ceremony/transcript.json`, SHA-256 `a3c3210fee77c24dcd8c1a02f102b236cddaa792b942d3aadbe7d079f5de0c6c`)**: complete `audren-ceremony/v2` transcript with all Schnorr PoKs, G1/G2 deltas, drand Quicknet BLS12-381 signature, and final artifact digests.

## Independently Verify the Full Phase-1 + Phase-2 Ceremony

Anyone can independently reproduce the frozen R1CS matrix, verify `phase1radix2m15` (BLAKE2b-512, SHA-256, FFT root of unity, and 32,768-point RLC pairings), verify every Phase-2 Schnorr PoK & BLS12-381 pairing transition, verify the drand Quicknet BLS12-381 threshold signature & beacon inversion, verify both `.pk` and `.upk` byte-for-byte, verify `program/src/vk_generated.rs` byte-for-byte, and run a live BLS12-381 Groth16 prove/verify round-trip:

```bash
curl -fLo phase1radix2m15 https://download.z.cash/downloads/powersoftau/phase1radix2m15
shasum -a 256 phase1radix2m15
# Expected: 90a4fdbad4714f3126cd3665f6e229d935813c6d60f990c8e9b879ed16ddf933

cargo run --release -p audren-circuits --bin ceremony -- verify \
  --phase1 phase1radix2m15 \
  --transcript ceremony/transcript.json \
  --pk crates/audren-circuits/params/audren_joinsplit.pk \
  --upk packages/sdk/wasm/audren_joinsplit.upk \
  --vk-rs program/src/vk_generated.rs \
  --expected-r1cs-sha256 9ea788f7ca2770a5a2b462ecc8455f638bf4ec9dd8db05c2eab963888694d2cd
```

## Community Multi-Party In-Place `vk_id = 1` Rotation Runbook

Audren supports **in-place timelocked verifying key rotation** (`UPDATE_POOL_ROTATE_VK = 9` / `UpdatePoolAction::RotateVk { new_vk_id: 1 }`, `TIMELOCK_KIND_ROTATE_VK = 4`) without creating a new pool or forcing user exits:

1. Each external contributor builds `ceremony` from source on an air-gapped machine, verifies the incoming appendable prefix (`ceremony verify-prefix --phase1 phase1radix2m15 --initial phase2_0000.pk --steps ... --expected-r1cs-sha256 9ea788f7ca2770a5a2b462ecc8455f638bf4ec9dd8db05c2eab963888694d2cd`), and applies their contribution using an entropy file (`ceremony contribute --in prev.pk --out next.pk --attestation att.json --name "<handle>" --entropy-file <path> --expected-prev-sha256 <prev_sha>`).
2. Announce a future drand Quicknet round and Solana Mainnet slot in advance, then apply `ceremony beacon` and `ceremony finalize`.
3. Upgrade the program with the newly embedded `vk_id = 1` table alongside `vk_id = 0`, queue `TIMELOCK_KIND_ROTATE_VK`, wait the mandatory timelock delay, and execute `UpdatePool(RotateVk)` (`<= 600,000 CU` worst-case saturated 104-G1-mul recomputation of `A_global` over all 52 live + 52 stable peaks).
