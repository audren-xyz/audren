# Post-Quantum Security & Cryptographic Response Guide

Audren is engineered from the ground up for radical cryptographic honesty across every security layer.

## 1. Layer-by-Layer Cryptographic Posture

| Security Property | Audren Primitive | Quantum Resistance | Trusted Setup |
|---|---|---|---|
| **Spend Soundness (`0x04`/`0x05`/`0x0D`)** | 100% Perfect-ZK `SmallWood+GKR` over official Plonky3 `Poseidon2-KoalaBear-t32` (`SUITE_1IN_UNION` 0-conjecture default, `SUITE_1IN_COMPACT`, `SUITE_2IN_COMPACT`) | **Post-quantum hash-based** (zero curves, zero lattices) | **`0 B` (None)** |
| **Note Ownership & Commitments** | `Poseidon2-KoalaBear-t32` with two-round SHA-256 tweaks (`AUDREN-P2-TWEAK\|`) | **Post-quantum hash-based** | None |
| **Nullifier Set (`ImtShard`)** | `256`-shard Depth-30 SHA-256 Indexed Merkle Tree | **Post-quantum hash-based** | None |
| **Everyday Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`)** | `1,024`-tap tweaked-SHA-256 WOTS+ (`576 B` cold-seed reclaim + permanent `16 B` `AUDRCDCL` tombstone) | **Post-quantum hash-based** | None |
| **First-Contact Recipient Mail (`CiphertextPage`)** | Hybrid IETF `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`) + ChaCha20-Poly1305 | **Hybrid Post-Quantum** (secure if either `ML-KEM-768` or `X25519` holds) | None |
| **Self-Backups & Repeat Contact Channels (`CompactMemoPage`)** | `ChaCha20-Poly1305` + `SHA-256` key derivation + `24-bit` view tags + forward-secure key rotation | **Post-quantum symmetric (256-bit)** | None |
| **Solana L1 Outer Transaction Signatures** | Ed25519 today -> Solana `SIMD-0759` `ML-DSA-44` on Solana roadmap | Upgrading at Solana L1 (outer gas signature cannot redirect shielded funds) | N/A |

## 2. Solana Roadmap Alignment (`8 kB` -> `12 kB` -> `ML-DSA-44`)

- **Today (`4 kB` Solana Tx v1):** Deposits (`624 B`) and Spending Card taps (`1,309 B`) are **`1 TX` today**. Vault spends stream automatically via `0x09 WriteProofChunk` (`4–5 TX`) with auto-closing `ProofBuf`.
- **`SIMD-0742` (`8 kB` transactions):** Vault spends automatically drop to **`2 TX`** with zero program or proof format changes.
- **`12 kB` transactions & `SIMD-0759` (`ML-DSA-44`, `3,734 B` signer):**
  - `0x03 DepositMasp` (`4,294 B` w/ `ML-DSA-44`) and `0x0F CardPay` (`4,979 B` w/ `ML-DSA-44`) remain **`1 TX` even with `ML-DSA-44` fee-payers**.
  - `SUITE_1IN_COMPACT` (`~11.4 KB`) fits in **`1 TX` at `12 kB`** (or `2 TX` with an `ML-DSA-44` fee-payer).

## 3. Threat Model & Operational Safeguards

- **Proximity-Gap Conjecture Isolation:** `SUITE_1IN_UNION` (`eta = 26`, `136.99`-bit union bound, `256`-bit `leaf_rand`) requires zero proximity-gap conjecture and is the default wallet suite. `SUITE_1IN_COMPACT` and `SUITE_2IN_COMPACT` are independently gated by `PoolConfig.allow_compact_suite` and can be toggled via timelocked governance (`0x10 AdminControl`).
- **Cryptographic vs. Network Metadata Boundaries:** Zero-knowledge proofs hide which note funded a spend, asset identity inside private transfers, and change amounts. Public deposits, public exits, DeFi swaps, timing correlation, and public RPC IP addresses remain observable metadata unless mitigated by a gateway, private RPC, or delayed execution.
- **Emergency Pause & Exit Safety:** `PoolGuardian` can only tighten caps or pause up to `PAUSE_SOFT = 1` (whole-note public exits, DeFi timeout refunds, and Spending Card taps/reclaims remain open). Governance changes enforce a `[50, 14d]` timelock with a `24h` grace window and 2-step authority transfer.
- **Copied Historical Proofs:** Mode 3 Proof Permissions enforce expiration, cadence, and revocation across cooperating verifiers; already-copied proofs remain mathematically verifiable against their historical snapshot, which is why Audren never distributes permanent viewing keys for temporary verification.
