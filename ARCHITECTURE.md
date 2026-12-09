# Audren v2 Protocol Architecture & Cryptographic Specification

This specification documents the Audren v2 (`PROTOCOL_VERSION = 2`, release `2.0.0`) zero-BN254 on-chain state machine, account byte layouts, unified `H = 26` Regular Redundant Binary Forest with incremental BLS12-381 G1 pre-accumulation (`A_global`), HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, 1-transaction hybrid post-quantum **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`) recipient memos, `ExecViaEscrow` custody isolation, selective governance timelocks, tested in-place `RotateVk`, provably unsatisfiable `TripSoundnessCanary`, permanent `128 B` `ArchiveRoot` `SHA-256` checkpoints, zero-indexer wallet synchronization, and sBPFv3 runtime engineering implemented by `program/` (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).

> **Cryptographic Posture:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

---

## 1. Accounts, PDAs & Binary Layouts

All v2 accounts use clean `audren_pq1_*` PDA seeds (never colliding with retired v1 `audren_*` accounts or reusing `audren_v2_*`), fixed offsets, little-endian integers, 8-byte ASCII magics (`AUDQ*`), and zero `realloc` so every account stays within Solana's `10,240 B` CPI allocation limit (`MAX_CPI_ACCOUNT_ALLOC`) and remains compatible with Agave Account Data Direct Mapping.

### PDA Derivation Table (18 Canonical `audren_pq1_*` PDAs)

| Account | Seeds | Size | Magic / Role |
|---|---|---:|---|
| `PoolState` | `["audren_pq1_pool", pool_id_le4]` | `256 B` | `AUDQPL01` — Authority, pending authority, tri-state `paused` (`0/1/2`), `authority_epoch`, `vk_id`, `vault_auth_bump`, immutable `root_epoch_interval` (`default 64`), `timelock_delay_slots`, `timelock_action_hash` / `timelock_eta_slot`, `note_rent_fee`, `nf_rent_fee`, & `kem_rent_fee` caps |
| `RentVault` | `["audren_pq1_rent_vault", pool_id_le4]` | `16 B` | `AUDQRV01` — Self-funding SOL reserve paying permissionless inline `OpenPage` allocations |
| `vault_auth` | `["audren_pq1_vault_auth", pool_id_le4]` | `0 B` | Unified PDA owner of all canonical SPL / Token-2022 custody ATAs, including canonical WSOL ATA for Native SOL (`SyncNative`) |
| `TreeState` | `["audren_pq1_tree", pool_id_le4]` | `4,816 B` | `AUDQTR01` — Unified `H = 26` Regular Redundant Binary Forest (`52` live peaks, `52` CoW `stable_peaks`, `next_bundle`, `next_sibling`, `next_memo`, `next_kem`, `nf_count`, `subroot_count`, and 4-ary depth-14 `SHA-256` migration frontier) |
| `GlobalRootHistory` | `["audren_pq1_roots", pool_id_le4]` | `10,144 B` | `AUDQRT01` — Single inline dual-ring root history (`slot_ring[104]` + `epoch_ring[44]` storing `48 B` compressed `A_global`, `32 B` `sha256_root`, `slot`, `vk_id`) |
| `BundlePage` | `["audren_pq1_bundle", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQBN01` — `318` append-only `32 B` `Poseidon2` bundle leaves per page |
| `SiblingPage` | `["audren_pq1_sibling", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQSB01` — `53` on-chain verified `192 B` intra-bundle sibling records per page |
| `SubrootPage` | `["audren_pq1_subroot", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQSR01` — `318` finalized `256`-bundle (`32 B`) subtree roots per page for stateless witness reconstruction |
| `MemoPage` | `["audren_pq1_memo", pool_id_le4, seq_le8]` | `9,824 B` | `AUDQMM01` — `80` Structure-of-Arrays encrypted memos (`2 B` view tags, `32 B` ephemeral salts, `72 B` ChaCha20-Poly1305 ciphertexts or `AUDQDYN1`/`AUDQRFD1` dynamic XOR payloads, `16 B` metadata) |
| `KemEnvelopePage` | `["audren_pq1_kem", pool_id_le4, seq_le8]` | `10,144 B` | `AUDQKM01` — `9` hybrid post-quantum **X-Wing** ciphertexts (`1,120 B` each, `draft-connolly-cfrg-xwing-kem-11`) per page |
| `KemKeyRegistry` | `["audren_pq1_kemkey", kem_pk_hash_32]` | `1,248 B` | `AUDQKR01` — Permissionless on-chain registry storing a recipient's `1,216 B` X-Wing public key for compact `aud1...` addresses |
| `NullifierPage` | `["audren_pq1_nf_page", pool_id_le4, seq_le8]` | `9,664 B` | `AUDQNF01` — `600` sequential `16 B` nullifier prefixes per page for zero-indexer outbound spend detection |
| `NullifierPDA` | `["audren_pq1_nf", pool_id_le4, nf_32]` | `0 B` | Permanent anti-double-spend sentinel (existence = spent; `>= 1` lamport zero-rent floor) |
| `escrow` | `["audren_pq1_escrow", pool_id_le4, shard_u8]` | `0 B` | Isolated CPI signer shard (`0..16`) for `ExecViaEscrow` (`0x15`) |
| `unwrap_pda` | `["audren_pq1_unwrap", pool_id_le4, nf0_32]` | `165 B` (ephemeral) | 1-shot WSOL token account created & closed atomically during `Transact(UNWRAP_WSOL)` and `ExecViaEscrow(NATIVE_SOL_IN)` |
| `PoolGuardian` | `["audren_pq1_guardian", pool_id_le4]` | `64 B` | `AUDQGD01` — Delegated pause-only rapid-response guardian bound to `authority_epoch` (`0 -> 1 -> 2` escalation only) |
| `VaultGuard` | `["audren_pq1_guard", pool_id_le4, mint_32]` | `96 B` | `AUDQVG01` — Per-mint rolling token-bucket outflow cap (`OutflowCapExceeded = 6033`); tightening instant, loosening timelocked |
| `RootCheckpoint` | `["audren_pq1_root_cp", pool_id_le4, checkpoint_seed_32]` | `128 B` | `AUDQCP01` — Permanent, pause-exempt archived checkpoint storing `root_slot`, `a_global` (`48 B` compressed G1), `sha256_root` (`32 B`), `archived_slot`, `vk_id`, and `ring_kind` |

> For complete field-by-field byte offsets of all 14 accounts and 10 instruction tags (`0x10..=0x19`), see [`crates/audren-core/src/layout.rs`](crates/audren-core/src/layout.rs), [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md), and [`idl/audren.codama.json`](idl/audren.codama.json).

---

## 2. Cryptographic Construction (Zero BN254 — BLS12-381 Groth16 + Poseidon2 + X-Wing)

Audren v2 eliminates `BN254` (`alt_bn128`) completely (verified at the binary, WASM, manifest, and lockfile level by `idl/verify-idl.py`). All proofs verify on-chain via Solana's active `SIMD-0388` **BLS12-381** syscalls (`bls12_381_g1_addition`, `bls12_381_g1_multiplication`, `bls12_381_pairing_map`, checking exact `576 B` `GT` target equality), and all hash trees use HorizenLabs **`POSEIDON2_BLS_3_PARAMS`** (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`, `MAT_DIAG_M1 = [1, 1, 2]`, implemented on-chain in constant-stack radix-2^29 arithmetic with strict `< r` canonical checks):

- **Domain-separated Poseidon2 compression:** `P2(a, b, c) = Perm(a, b, c)[0] + a` where fixed domain tags are `> 2^240` and always placed in the 3rd lane, strictly disjoint from all canonical inputs and packed Deposit fields (`amount | (bundle_index << 64) | (0xD1 << 128) < 2^200`) so Deposit bundles can never collide with Transact/Exec bundles or internal Merkle nodes.
- **Key derivation & dual Bech32m addresses (`aud1...` & `audpq1...`):**
  - `spend_sk = HKDF-SHA256(seed, "audren/pq1/root", "audren/pq1/spend_sk")` (reduced modulo BLS12-381 `Fr`)
  - `spend_pk = P2(spend_sk, 0, DOMAIN_PK)`, `nk = P2(spend_sk, 0, DOMAIN_NK)` (100% hash-based, zero elliptic curves)
  - X-Wing KEM keypair (`draft-connolly-cfrg-xwing-kem-11`): `xwing_seed` derived deterministically via `HKDF-SHA256(seed, "audren/pq1/root", "audren/pq1/xwing_seed")`, expanding to `1,216 B` `xwing_pk` (`ML-KEM-768` EK `1,184 B` || `X25519` PK `32 B`).
  - **Compact `aud1...` address:** Bech32m encoding `spend_pk` + `kem_key_hash` (`SHA-256("audren/pq1/kem_key_hash" || xwing_pk)`), resolving the full `1,216 B` X-Wing public key via `KemKeyRegistry` (`AUDQKR01`).
  - **Full `audpq1...` address:** Bech32m encoding `spend_pk` + full `1,216 B` `xwing_pk` directly for zero-RPC recipient privacy.
- **Unified `H = 26` Regular Redundant Binary Forest & Incremental `A_global` Pre-Accumulation:**
  - Single global tree (`FOREST_HEIGHT = 26`, `TOTAL_PEAKS = 52`, `100,663,295` bundle capacity) eliminates multi-lane fragmentation while keeping peak updates to `<= 2` BLS12-381 G1 scalar multiplications per bundle insertion.
  - `JoinSplitRedundantForestCircuit` (`27,166` R1CS, `2^15 = 32,768` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars) lets the on-chain verifier reuse pre-accumulated `A_global` (stored compressed as `48 B` in `GlobalRootHistory` and decompressed to `96 B` in-memory for G1 syscalls), cutting `Transact` (`0x14`) measured on-chain verification cost to **`123k–144k CU`**!
  - In-place timelocked `RotateVk` (`0x17` action `9`) recomputes `A_global` over all 52 live + 52 stable peaks under a new VK in `<= 600,000 CU` (empirically measured `554,058 CU`).
- **Hybrid PQ X-Wing & PQ Symmetric Memos:**
  - Third-party recipient outputs attach a `1,120 B` X-Wing ciphertext stored in `KemEnvelopePage` (`AUDQKM01`), bound into the `ChaCha20-Poly1305` AAD (`audren/pq1/*` KDF) without binding mutable shared-state indices (`bundle_index` / `kem_slot_idx`) that would cause transaction-race griefing.
  - Self-owned deposits, change notes, dynamic `AUDQDYN1`/`AUDQRFD1` outputs, and `audren-bearer/v2` notes use PQ symmetric `nk`-keyed encryption (zero X-Wing capsule rent unless constant-shape padding via `encryptSelfChangeWithXWingPadding` is opted in).
- **Parallel 4-ary Depth-14 `SHA-256` Migration Frontier:**
  - Updated inline on every bundle insertion and archived permanently into `128 B` `RootCheckpoint` (`AUDQCP01`) via `ArchiveRoot` (`0x19`), anchoring future Phase 5 post-quantum STARK migrations.

---

## 3. Zero-Indexer Wallet Synchronization (`CompactWalletStore`) & Zero-Crank Auto-`OpenPage`

Wallets synchronize directly against any ordinary Solana RPC endpoint via batched `getMultipleAccounts`:
1. Fetch `PoolState`, `TreeState`, and `GlobalRootHistory` atomically.
2. Stream new `MemoPage`, `KemEnvelopePage` (when X-Wing capsules are present), `BundlePage`, `SiblingPage`, `SubrootPage`, and `NullifierPage` accounts in uniform decoy-padded batches (`nk`-keyed Rendezvous HRW decoys in default `'strict'` mode).
3. Decrypt matching memos (PQ symmetric `nk` branch + X-Wing decapsulation branch) and **mandatorily** authenticate every discovered note against `GlobalRootHistory` (`authenticateNotesWithFvk`) verifying `A_global`, full catch-up, FVK ownership, commitment opening, and full `H = 26` forest witness before surfacing it in `unspentNotes()` / `balances()`.
4. Prepend idempotent `RentVault`-funded `OpenPage` (`0x11`) pre-instructions inline on rollover or `>= 90%` lookahead — zero background cranks.

---

## 4. `ExecViaEscrow` Custody Isolation, Governance Timelocks & Optional Gateways

1. `NullifierPDA` creation and `NullifierPage` append execute **before** external router CPI; only `escrow` shard (`0..16`) signs.
2. Canonical ATAs (`validate_canonical_ata`), escrow firewall (rejecting all `audren_pq1_*` PDAs and vault custody ATAs from `router_accounts`), pre/post-CPI owner/delegate/close-authority/lamport/slippage checks, exact vault delta checks, and Token-2022 `TransferFeeConfig`/`TransferHook` isolation enforce strict solvency.
3. Selective on-chain timelock (`PoolState.timelock_delay_slots <= 216,000`) requires queueing and waiting before unpausing, loosening `VaultGuard` caps, transferring/renouncing authority, or executing `RotateVk`, while keeping defensive actions (`SetPaused` escalation, `VaultGuard` tightening, permissionless `TripSoundnessCanary`) instant.
4. `crates/audren-ffi` exposes `124` zero-panic UniFFI exports (`21` `<REDACTED>` sensitive FFI types across Rust/Swift/Kotlin). Standalone `audren-xyz/gateway` (`@audren-xyz/gateway-core@2.0.0`) enforces v2 `audren_pq1_*` firewalls, lifted v2 CU budgets (`<= 1,400,000 CU`), and 2-capsule X-Wing `cm2` fee verification.

---

## 5. Privacy Boundaries and Effective Anonymity

- **Public boundaries:** Deposits (`0x12`), public withdrawals (`0x14` `ASSET_MODE_PUBLIC`), external DeFi CPI calls (`0x15`), deterministic `DefiSessionKeypair` positions, fee payers, and optional 1-vs-2-capsule X-Wing transfer shape (unless `encryptSelfChangeWithXWingPadding` is used) or compact `aud1...` `KemKeyRegistry` RPC lookups (unless `audpq1...` is used) remain observable boundaries.
- **Mode 1 / Mode 2 / Mode 3 disclosures:** Mode 1 (`SelectiveDisclosureProof`) verifies a single note against `BundlePage`; Mode 2 (`FullViewingKey`) exports read-only accounting (including X-Wing decryption) without spend capability; Mode 3 (`ThresholdBalanceProof`, `audren-balance-proof/v2`) reuses the active BLS12-381 Groth16 VK off-chain (`<= 8` subproofs, `<= 16,384 B` header, rejecting retired VKs fail-closed) under domain `"audren/pq1/balance_proof"` with pure-JS `@noble/curves/bls12-381` verification and permanent `RootCheckpoint` support.
- **Post-quantum security boundary:** Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) for the full analysis, Q1 2027 key inventory, and Phase 5 STARK cutover runbook.
