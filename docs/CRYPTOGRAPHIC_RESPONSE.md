# Post-Quantum Security & Cryptographic Response Guide

Audren is designed to be explicit about what is protected today, what remains observable on-chain, and what depends on Solana L1 upgrades.

## 1. Layer-by-Layer Cryptographic Posture

| Security Property | Audren Primitive | Quantum Resistance | Trusted Setup |
|---|---|---|---|
| **Spend Soundness (`0x04`/`0x05`/`0x0D`/`0x13`/`0x14`)** | Zero-conjecture hash-based `SmallWood+GKR` (`eta = 26`, `SUITE_1IN_UNION` & `SUITE_2IN_UNION`) over official Plonky3 `Poseidon2-KoalaBear-t32` | **Post-quantum hash-based** (zero curves, zero lattices, zero proximity-gap conjecture) | **`0 B` (None)** |
| **Note Ownership & Split Viewing Keys** | `pk = H_PK(spend_sk, nk)`, `nf = H_NF(nk, rho, pos)` over `Poseidon2-KoalaBear-t32` (`AUDREN-P2-TWEAK\|`) | **Post-quantum hash-based** | None |
| **Nullifier Set (`ImtShard`)** | `256`-shard Depth-30 SHA-256 Indexed Merkle Tree | **Post-quantum hash-based** | None |
| **Everyday Spending Cards (`0x0C`/`0x0F`/`0x11`/`0x12`)** | `1,024`-tap tweaked-SHA-256 WOTS+ (`576 B` cold-seed reclaim + permanent `16 B` `AUDRCDCL` tombstone) | **Post-quantum hash-based** | None |
| **First-Contact Recipient Mail (`CiphertextPage`)** | Hybrid IETF `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`, `1,166 B`) + ChaCha20-Poly1305 | **Hybrid Post-Quantum** (secure if either `ML-KEM-768` or `X25519` holds) | None |
| **Self-Backups & Repeat Contact Channels (`CompactMemoPage`)** | `ChaCha20-Poly1305` (`55 B` incl. 88-bit `inv_ref`) + `SHA-256` key derivation + `24-bit` view tags + forward-secure key rotation (one-way hash ratchet: a leaked channel key cannot decrypt EARLIER payments on that channel, but it does derive every LATER key, so a channel whose key has leaked must be replaced; the wallet seed re-derives all channels) | **Post-quantum symmetric (256-bit)** | None |
| **Solana L1 Outer Transaction Signatures** | Ed25519 today -> Solana `SIMD-0759` `ML-DSA-44` on Solana roadmap | Upgrading at Solana L1 (outer gas signature cannot redirect shielded funds) | N/A |

## 2. Solana Roadmap Alignment (`8 kB` -> `12 kB` -> `ML-DSA-44`)

- **Today (`4 kB` Solana Tx v1):** Deposits (`579 B` Native SOL / `711 B` SPL & T22) and Spending Card taps (`1,173 B` SOL / `1,272 B` SPL & T22) are **`1 TX` today**. Zero-conjecture `SUITE_1IN_UNION` vault spends stream automatically via `0x09 WriteProofChunk` (`5 TX`), and `SUITE_2IN_UNION` 2-in merges settle via 2-stage resumable verification (`0x13` -> `0x14`, `7 TX`) with auto-closing `ProofBuf` and `ProofState`.
- **`SIMD-0742` (`8 kB` transactions):** Under Ed25519 fee-payers, `SUITE_1IN_UNION` drops to **`2 TX`** (`SUITE_2IN_UNION` to `5 TX`); under `ML-DSA-44` (`3,734 B` signer) at `8 kB`, `SUITE_1IN_UNION` takes `4 TX` (`SUITE_2IN_UNION` `7 TX`) — with zero program or proof format changes.
- **Planned `12 kB` transactions & `SIMD-0759` (`ML-DSA-44`, `3,734 B` signer, draft Solana proposals):**
  - `0x03 DepositMasp` (`4,249 B` SOL / `4,381 B` SPL & T22 w/ `ML-DSA-44`) and `0x0F CardPay` (`4,843 B` SOL / `4,942 B` SPL & T22 w/ `ML-DSA-44`) remain **`1 TX` even with `ML-DSA-44` fee-payers**.
  - `SUITE_1IN_UNION` stays **`2 TX`** under both Ed25519 and `ML-DSA-44` fee-payers (`SUITE_2IN_UNION` drops to `4 TX` Ed25519 / `5 TX` `ML-DSA-44`).

## 3. Threat Model & Operational Safeguards

- **Zero Proximity-Gap Conjecture Everywhere:** Every active proof suite (`SUITE_1IN_UNION = 1` and `SUITE_2IN_UNION = 3`) uses `eta = 26` in `KoalaBear^4` (`136.99b` decoding union bound, `128.30b` opening bound, `~126b` full proof union bound summed across all stages, `256`-bit `leaf_rand`) with no speculative proximity-gap assumption.
- **3-Tier Viewing Key Isolation:** Sharing a watch-only `FullViewingKey` (`audfvk1…`) lets an auditor or watch-only wallet verify every balance and spentness without `spend_sk` (cannot forge a spend); sharing an `IncomingViewingKey` (`audivk1…`) lets a merchant detect incoming payments and encrypted 88-bit `inv_ref` without seeing change or spentness.
- **Deposit-Burst DoS Immunity (`CheckpointRing`):** Even if an adversary floods hundreds of deposits in a single slot to evict `RootHistory`, `0x16 PinCheckpoint` maintains 6 time-spaced active-peaks snapshots so in-flight proofs still verify cleanly without re-proving.
- **Cryptographic vs. Network Metadata Boundaries:** Zero-knowledge proofs hide which note funded a spend, asset identity inside private transfers, and change amounts. Public deposits (`0x03 DepositMasp`, which includes recipient `owner_pk` in instruction data), public exits, DeFi swaps, timing correlation, and public RPC IP addresses remain observable metadata unless mitigated by a gateway, private RPC, or delayed execution. Token-2022 mints are constrained to a safe 7-extension allowlist (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`), and every spend/DeFi proof supports user-set on-chain `validUntilSlot` expiry bound into Fiat-Shamir `domain_ctx`.
- **Emergency Pause, TVL Caps & Exit Safety:** `PoolGuardian` can only trigger instant `PAUSE_SOFT = 1` (whole-note public exits within per-mint caps, DeFi timeout refunds, Spending Card taps/reclaims, and `0x16 PinCheckpoint` remain open; cap and governance changes are authority-only). **Pool Authority** retains an instant emergency `PAUSE_HARD = 2` circuit breaker (halting pool deposits, spends, and escrow opens, while Spending Cards and DeFi timeout refunds `0x0E mode=1` remain exempt) until authority is transferred to a hardened multisig or renounced; unpausing, cap changes, and governance/authority updates enforce a `[100, 14d]` timelock (at `432,000` slots/day at ~200 ms/slot) with a `24h` grace window and 2-step authority transfer. Per-asset `vault_tvl_cap` and optional `deposit_attester` bound exposure on freezable/custodial assets.
- **Copied Historical Proofs:** Mode 3 Proof Permissions enforce expiration, cadence, and revocation across cooperating verifiers; already-copied proofs remain mathematically verifiable against their historical snapshot, which is why Audren never distributes permanent viewing keys for temporary verification.
