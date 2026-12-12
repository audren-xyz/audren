# Audren Protocol Architecture & Cryptographic Specification

This specification documents the Audren (`PROTOCOL_VERSION = 2`, release `2.0.0`) on-chain state machine, account byte layouts, unified `H = 26` Regular Redundant Binary Forest with incremental BLS12-381 G1 pre-accumulation (`A_global`), HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, 1-transaction hybrid post-quantum **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`) recipient memos, `ExecViaEscrow` custody isolation, selective governance timelocks, tested in-place `RotateVk`, provably unsatisfiable `TripSoundnessCanary`, permanent `128 B` `ArchiveRoot` `SHA-256` checkpoints, zero-indexer wallet synchronization, and sBPFv3 runtime engineering implemented by `program/` (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

---

## 1. Accounts, PDAs & Binary Layouts

All accounts use canonical `audren_pq1_*` PDA seeds, fixed offsets, little-endian integers, 8-byte ASCII magics (`AUDQ*`), and zero `realloc` so every account stays within Solana's `10,240 B` CPI allocation limit (`MAX_CPI_ACCOUNT_ALLOC`) and remains compatible with Agave Account Data Direct Mapping.

### PDA Derivation Table (18 Canonical `audren_pq1_*` PDAs)

| Account | Seeds | Size | Magic / Role |
|---|---|---:|---|
| `PoolState` | `["audren_pq1_pool", pool_id_le4]` | `256 B` | `AUDQPL01` — Authority, pending authority, tri-state `paused` (`0/1/2`), `authority_epoch`, `vk_id`, `vault_auth_bump`, immutable `root_epoch_interval` (`default 64`), `timelock_delay_slots`, `timelock_action_hash` / `timelock_eta_slot`, `note_rent_fee`, `nf_rent_fee`, & `kem_rent_fee` caps |
| `RentVault` | `["audren_pq1_rent_vault", pool_id_le4]` | `16 B` | `AUDQRV01` — Self-funding SOL reserve paying permissionless inline `OpenPage` allocations |
| `vault_auth` | `["audren_pq1_vault_auth", pool_id_le4]` | `0 B` | Unified PDA owner of all canonical SPL / Token-2022 custody ATAs, including canonical WSOL ATA for Native SOL (`SyncNative`) |
| `TreeState` | `["audren_pq1_tree", pool_id_le4]` | `4,816 B` | `AUDQTR01` — Unified `H = 26` Regular Redundant Binary Forest (`52` live peaks, `52` CoW `stable_peaks`, `next_bundle`, `next_sibling`, `next_memo`, `next_kem`, `nf_count`, `subroot_count`, and 4-ary depth-14 `SHA-256` migration frontier) |
| `GlobalRootHistory` | `["audren_pq1_roots", pool_id_le4]` | `10,144 B` | `AUDQRT01` — Single inline dual-ring root history: header stores active `vk_id`, `latest_slot`, `stable_epoch_id`, `stable_slot`, and `latest_sha256_root`; `slot_ring[104]` stores `56 B` entries (`48 B` compressed `A_global` + `8 B` `slot`); `epoch_ring[44]` stores `96 B` entries (`48 B` compressed `A_global` + `32 B` `sha256_root` + `8 B` `slot` + `8 B` zero padding) |
| `BundlePage` | `["audren_pq1_bundle", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQBN01` — `318` append-only `32 B` `Poseidon2` bundle leaves per page |
| `SiblingPage` | `["audren_pq1_sibling", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQSB01` — `53` on-chain verified `192 B` intra-bundle sibling records per page |
| `SubrootPage` | `["audren_pq1_subroot", pool_id_le4, seq_le8]` | `10,240 B` | `AUDQSR01` — `318` finalized `256`-bundle (`32 B`) subtree roots per page for stateless witness reconstruction |
| `MemoPage` | `["audren_pq1_memo", pool_id_le4, seq_le8]` | `9,824 B` | `AUDQMM01` — `80` Structure-of-Arrays encrypted memos (`2 B` view tags, `32 B` ephemeral salts, `72 B` ChaCha20-Poly1305 ciphertexts or `AUDQDYN1`/`AUDQRFD1` dynamic XOR payloads, `16 B` metadata) |
| `KemEnvelopePage` | `["audren_pq1_kem", pool_id_le4, seq_le8]` | `10,144 B` | `AUDQKM01` — `9` hybrid post-quantum **X-Wing** ciphertexts (`1,120 B` each, `draft-connolly-cfrg-xwing-kem-11`) per page |
| `KemKeyRegistry` | `["audren_pq1_kemkey", kem_pk_hash_32]` | `1,248 B` | `AUDQKR01` — Permissionless on-chain registry storing a recipient's `1,216 B` X-Wing public key for compact `aud1...` addresses |
| `NullifierPage` | `["audren_pq1_nf_page", pool_id_le4, seq_le8]` | `9,664 B` | `AUDQNF01` — `600` sequential `16 B` nullifier prefixes per page for zero-indexer outbound spend detection |
| `NullifierPDA` | `["audren_pq1_nf", pool_id_le4, nf_32]` | `0 B` | Permanent anti-double-spend sentinel (spent if and only if the derived zero-data account is owned by `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` at the required commitment; `>= 1` lamport zero-rent floor; prefunded system-owned accounts are unspent) |
| `escrow` | `["audren_pq1_escrow", pool_id_le4, shard_u8]` | `0 B` | Isolated CPI signer shard (`0..16`) for `ExecViaEscrow` (`0x15`) |
| `unwrap_pda` | `["audren_pq1_unwrap", pool_id_le4, nf0_32]` | `165 B` (ephemeral) | 1-shot WSOL token account created & closed atomically during `Transact(UNWRAP_WSOL)` and `ExecViaEscrow(NATIVE_SOL_IN)` |
| `PoolGuardian` | `["audren_pq1_guardian", pool_id_le4]` | `64 B` | `AUDQGD01` — Delegated pause-only rapid-response guardian bound to `authority_epoch` (`0 -> 1 -> 2` escalation only) |
| `VaultGuard` | `["audren_pq1_guard", pool_id_le4, mint_32]` | `96 B` | `AUDQVG01` — Per-mint rolling token-bucket outflow cap (`OutflowCapExceeded = 6033`); tightening instant, loosening timelocked |
| `RootCheckpoint` | `["audren_pq1_root_cp", pool_id_le4, checkpoint_seed_32]` | `128 B` | `AUDQCP01` — Permanent, pause-exempt archived checkpoint storing `root_slot`, `a_global` (`48 B` compressed G1), `sha256_root` (`32 B`), `archived_slot`, `vk_id`, and `ring_kind` |

> For complete field-by-field byte offsets of all 14 accounts and 10 instruction tags (`0x10..=0x19`), see [`crates/audren-core/src/layout.rs`](crates/audren-core/src/layout.rs), [`docs/WIRE_STABILITY.md`](docs/WIRE_STABILITY.md), and [`idl/audren.codama.json`](idl/audren.codama.json).

---

## 2. Cryptographic Construction (BLS12-381 Groth16 + Poseidon2 + X-Wing)

All proofs verify on-chain via Solana's native **BLS12-381** syscalls (`sol_curve_decompress`, `sol_curve_group_op` `GROUP_OP_ADD`/`GROUP_OP_MUL`, and `sol_curve_pairing_map` over `BLS12_381_*_BE`, checking exact `576 B` `GT` target equality), and all hash trees use HorizenLabs **`POSEIDON2_BLS_3_PARAMS`** (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`, `MAT_DIAG_M1 = [1, 1, 2]`, implemented on-chain in constant-stack radix-2^29 arithmetic with strict `< r` canonical checks):

- **Domain-separated Poseidon2 compression:** `P2(a, b, c) = Perm(a, b, c)[0] + a` where fixed domain tags are `> 2^240` and always placed in the 3rd lane, strictly disjoint from all canonical inputs and packed Deposit fields (`amount | (bundle_index << 64) | (0xD1 << 128) < 2^200`) so Deposit bundles can never collide with Transact/Exec bundles or internal Merkle nodes.
- **Key derivation & dual Bech32m addresses (`aud1...` & `audpq1...`):**
  - `spend_sk = mask_to_fr_be(HKDF-SHA256(seed, "audren/pq1/root", "audren/pq1/spend_sk"))` (clears top 2 bits `bytes[0] &= 0x3F`, mapping all-zero to `1` — do **not** use `% r`)
  - `spend_pk = P2(spend_sk, 0, DOMAIN_PK)`, `nk = P2(spend_sk, 0, DOMAIN_NK)` (100% hash-based, zero elliptic curves)
  - X-Wing KEM keypair (`draft-connolly-cfrg-xwing-kem-11`): `xwing_seed` derived deterministically via `HKDF-SHA256(seed, "audren/pq1/root", "audren/pq1/xwing_sk")`, expanding to `1,216 B` `xwing_pk` (`ML-KEM-768` EK `1,184 B` || `X25519` PK `32 B`).
  - **Compact `aud1...` address:** Bech32m encoding `65 B` (`0x02 || spend_pk[32] || kem_key_hash[32]`, where `kem_key_hash = SHA-256(xwing_pk)` with no domain prefix), resolving the full `1,216 B` X-Wing public key via `KemKeyRegistry` (`AUDQKR01`) using 7-decoy batched lookups (`planKemKeyRegistryLookup`).
  - **Full `audpq1...` address:** Bech32m encoding `1,249 B` (`0x02 || spend_pk[32] || xwing_pk[1,216]`) directly for zero-RPC recipient privacy.
- **Unified `H = 26` Regular Redundant Binary Forest, `GlobalRootHistory` & Incremental `A_global` Pre-Accumulation:**
  - Single global tree (`FOREST_HEIGHT = 26` height slots `0..=25` / up to `25` binary steps, `TOTAL_PEAKS = 52`, `100,663,295` bundle capacity) eliminates multi-lane fragmentation while keeping peak updates to `<= 1` `Poseidon2` merge and `1..=4` BLS12-381 G1 scalar multiplications per bundle insertion.
  - `GlobalRootHistory` (`AUDQRT01`) maintains a dual ring: `slot_ring[104]` records bundle insertions for instant spendability on confirmation (coalescing multiple insertions that execute in the same Solana slot in place), while `epoch_ring[44]` snapshots on the next bundle insertion once `root_epoch_interval` slots (`default 64`) have elapsed for long-lived witnesses. `ArchiveRoot` (`0x19`) permanently archives either the latest `slot_ring` tip or any retained `epoch_ring` entry into a `128 B` `RootCheckpoint` (`AUDQCP01`).
  - `JoinSplitRedundantForestCircuit` (`27,166` R1CS, `2^15 = 32,768` FFT, `69` public inputs = `52` pre-accumulated peaks + `17` direct scalars) lets the on-chain verifier reuse pre-accumulated `A_global` (stored compressed as `48 B` in `GlobalRootHistory` and decompressed to `96 B` in-memory for G1 syscalls), keeping Full Exit (`output_mask == 0`, no append) and 0-merge `Transact` (`0x14`) consumption at **`123k–163k CU`**, and steady-state 1-merge Private/Withdraw `Transact` (including 1 on-chain `Poseidon2(t=3)` forest merge) at **`372k–402k CU`** (full LiteSVM & Agave `4.5.0-rc.1` contention/saturation benchmarks in [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md)). Note that all `Deposit`, `Transact` (including Full Exits), and `ExecViaEscrow` operations acquire exclusive writable locks on `TreeState` and `RentVault`; the 16 `swap_escrow` shards isolate DeFi custody and escrow ATA locks rather than bypassing `TreeState`.
  - In-place timelocked `RotateVk` (`0x17` action `9`) recomputes `A_global` over all 52 live + 52 stable peaks under a new VK in `<= 600,000 CU` (empirically measured `554,062 CU` on the `test-vk-rotation` sBPFv3 build).
- **Hybrid PQ X-Wing & PQ Symmetric Memos (`56 B` v2 plaintext):**
  - Static AEAD memos encrypt `56 B` (`ver=2 (1 B) || amount_u64 (8 B LE) || mint_32 (32 B) || payment_id_14 (14 B) || reserved=0 (1 B)`) with `ChaCha20-Poly1305` (`72 B` ciphertext + tag, `34 B` AAD). Third-party recipient outputs attach a `1,120 B` X-Wing ciphertext stored in `KemEnvelopePage` (`AUDQKM01`), bound into the AEAD AAD (`audren/pq1/*` KDF) without binding mutable shared-state indices (`bundle_index` / `kem_slot_idx`) that would cause transaction-race griefing.
  - Self-owned deposits, change notes, dynamic `AUDQDYN1`/`AUDQRFD1` outputs, and `audren-bearer/v2` notes use PQ symmetric `nk`-keyed encryption (zero X-Wing capsule rent unless constant-shape padding via `encryptSelfChangeWithXWingPadding` is opted in).
- **Note Nullifier & Parallel 4-ary Depth-14 `SHA-256` Migration Frontier:**
  - Every note nullifier is derived as `nf = P2(nk, P2(bundle_leaf, slot_in_bundle, DOMAIN_NF_INNER), DOMAIN_NF)` (zero elliptic curves; dummy inputs use `P2(nk, r, DOMAIN_DUMMY_NF)` or `0` when omitted).
  - The parallel 4-ary depth-14 `SHA-256` migration frontier updates inline on every bundle insertion and archives permanently into `128 B` `RootCheckpoint` (`AUDQCP01`) via `ArchiveRoot` (`0x19`), anchoring future post-quantum STARK cutover.

---

## 3. Zero-Indexer Wallet Synchronization (`CompactWalletStore`) & Zero-Crank Auto-`OpenPage`

Wallets synchronize directly against any ordinary Solana RPC endpoint via batched `getMultipleAccounts`:
1. Fetch `PoolState`, `TreeState`, and `GlobalRootHistory` atomically.
2. Stream new `MemoPage`, `KemEnvelopePage` (when X-Wing capsules are present), `BundlePage`, `SiblingPage`, `SubrootPage`, and `NullifierPage` accounts in uniform decoy-padded batches (fresh per-sync CSPRNG Rendezvous HRW decoy batches of up to `8` pages sorted by ascending `pageSeq` in default `'strict'` mode; compact `KemKeyRegistry` lookups sort by 32-byte PDA address).
3. Decrypt matching memos (PQ symmetric `nk` branch + X-Wing decapsulation branch) and **mandatorily** authenticate every discovered note against `GlobalRootHistory` (`authenticateNotesWithFvk`) verifying `A_global`, full catch-up, FVK ownership, commitment opening, and full `H = 26` forest witness before surfacing it in `unspentNotes()` / `balances()`.
4. Prepend idempotent `RentVault`-funded `OpenPage` (`0x11`) pre-instructions inline on rollover or at the exact on-chain lookahead thresholds (`286/318` bundle & subroot, `47/53` sibling, `72/80` memo, `540/600` nullifier, `6/9` KEM) — zero background cranks.

---

## 4. `ExecViaEscrow` Custody Isolation, Governance Timelocks & Optional Gateways

1. `NullifierPDA` creation and `NullifierPage` append execute **before** external router CPI; only `escrow` shard (`0..16`) signs.
2. Canonical ATAs (`validate_canonical_ata`), escrow firewall (rejecting all `audren_pq1_*` PDAs and vault custody ATAs from `router_accounts`), pre/post-CPI owner/delegate/close-authority/lamport/slippage checks, exact vault delta checks, and Token-2022 extension rules (`TransferFeeConfig` measured net delta and sanitized `TransferHook` accounts supported; `PermanentDelegate` rejected on-chain with `AudrenError::InvalidTokenAccount` for shared vault solvency; `NonTransferable` rejected by Token-2022 and SDK preflight; restrictive account TLVs `ConfidentialTransferAccount` / `MemoTransfer` / `CpiGuard` checked on vault/escrow accounts and via `inspectToken2022SelfPaySafety` for Gateway self-pay) enforce strict solvency.
3. Selective on-chain timelock (`PoolState.timelock_delay_slots <= 216,000`) requires queueing and waiting before unpausing, loosening `VaultGuard` caps, transferring/renouncing authority, or executing `RotateVk`, while keeping defensive actions (`SetPaused` escalation, `VaultGuard` tightening, permissionless `TripSoundnessCanary`) instant.
4. `crates/audren-ffi` exposes `138` zero-panic UniFFI exports (`23` `<REDACTED>` sensitive FFI types across Rust/Swift/Kotlin, including `ExecViaEscrow` helpers). Standalone `audren-xyz/gateway` (`@audren-xyz/gateway-core@2.0.26`) enforces `audren_pq1_*` firewalls, protocol-neutral `TRUSTED_TARGET_PROGRAMS`, `policy.allowedPreIxRules` discovery, calibrated CU budgets (`<= 1,400,000 CU`), and 2-capsule X-Wing `cm2` fee verification.

---

## 5. Privacy Boundaries and Effective Anonymity

- **Public boundaries:** Deposits (`0x12`), public withdrawals (`0x14` `ASSET_MODE_PUBLIC`), external DeFi CPI calls (`0x15`), deterministic `DefiSessionKeypair` positions, fee payers, and optional 1-vs-2-capsule X-Wing transfer shape (unless `encryptSelfChangeWithXWingPadding` is used) or compact `aud1...` `KemKeyRegistry` RPC lookups (unless `audpq1...` is used) remain observable boundaries.
- **Mode 1 / Mode 2 / Mode 3 disclosures:** Mode 1 (`SelectiveDisclosureProof`) verifies a single note against `BundlePage` (and `SiblingPage` for multi-output bundles); Mode 2 (`FullViewingKey`) exports read-only accounting (including X-Wing decryption) without spend capability; Mode 3 (`ThresholdBalanceProof`, `audren-balance-proof/v2`) reuses the active BLS12-381 Groth16 VK off-chain (`<= 8` subproofs, `<= 16,384 B` header, rejecting retired VKs fail-closed) under domain `"audren/pq1/balance_proof"` with pure-JS `@noble/curves/bls12-381` verification and permanent `RootCheckpoint` support.
- **Post-quantum security boundary:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](docs/CRYPTOGRAPHIC_RESPONSE.md) for the full analysis, Q1 2027 key inventory, and STARK cutover runbook.

---

## 6. Empirical Scaling, Rent, Contention & Solana PQ Boundaries

All figures below are empirically measured against the frozen production sBPFv3 ELF (`d16b022a...`, [`docs/ENGINEERING_REVIEW.md`](docs/ENGINEERING_REVIEW.md)):

- **Contention & dynamic CU reconciliation:** Every `Deposit`, `Transact` (including Full Public Exit), and `ExecViaEscrow` write-locks `TreeState` and `RentVault`. Controlled Agave `4.5.0-rc.1` runs proved single-slot dynamic CU reconciliation (`64/64` Full Exits requesting `57.6M > 40M` CU, `50/50` Private `Transact`, `64/64` Deposits) and uncoordinated 16-gateway 1-KEM bursts (`max 9/slot` with `9` zero-reprove `KemPageFull` retries across `24/24` ops because `ctx_hash` excludes page PDAs), modeling `~75–110` mixed Mainnet TPS (`3.24 years` of `100,663,295`-bundle life at `100k` ops/day).
- **Zero-indexer client scaling (`SubrootMerkleCache`):** Both TypeScript (`@audren-xyz/sdk`) and Rust/UniFFI (`crates/client`) maintain a bounded, slab-shared, byte-verified in-memory `SubrootMerkleCache` (`<= 25.60 MB` packed slabs at `400k` subroots), cutting `8.39M`-bundle warm sync to `5.84–7.05 ms` (TS) and `9.76–10.24 ms` (Swift UniFFI). Cold seed-only restoration at `1M` mixed ops reads `~750.3 MB` decoded account data (`~1,000.6 MB` base64 before JSON framing/compression across `>= 820` RPC calls; Rust `20,993` vs JS `1,110` X-Wing caps/s).
- **Live `SIMD-0437-3` rent & `PAUSE_SOFT` / `MAX_BUNDLES` exit rule:** Under live Mainnet `SIMD-0437-3` (`2,575` lamports/byte), permanent storage cost is `~0.00037–0.0082 SOL` (`collect_rent_fee` auto-clamps Pool `#0` fees). Note that under `PAUSE_SOFT = 1` or at `MAX_BUNDLES`, a single note exceeding its mint's `VaultGuard.max_single_tx` (e.g., `> 100 SOL` on Mainnet WSOL) cannot exit in full (`6033`) and cannot emit change (`6027`/`6034`); governance must never call `RenounceAuthority` while finite `VaultGuard` caps remain active.
- **Solana L1 PQ wire headroom (`SIMD-0742` & `SIMD-0759`):** `program/` relies on Solana's runtime `is_signer()` checks rather than hardcoding Ed25519 verification, and already supports PDA smart-account authorities (such as Squads PQ or Blueshift Vector). Current SDKs and Gateways submit Transaction v1 with Ed25519 signatures; `SIMD-0742` (`8,192 B` Tx v1, merged Nov 30, 2026, activation unscheduled) and draft `SIMD-0759` (typed v2 signers: `Ed25519` + `ML-DSA-44` initially) remain proposals. Even at `8,192 B`, a `3,582 B` 2-capsule X-Wing transfer plus a draft `3,734 B` ML-DSA-44 v2 signer leaves `1,132 B` (`872 B` w/ 4 `OpenPage`s) for a replacement proof (`~4,802 B` w/ Ed25519 or `3,301 B` / `3,041 B` w/ 4 `OpenPage`s under a hypothetical future `1,565 B` Falcon-512 signer), reinforcing keeping `BLS12-381` interim until Solana L1 ships both `SIMD-0579` and practical single-tx PQ proof budgets.
