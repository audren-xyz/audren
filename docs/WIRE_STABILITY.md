# Audren Wire Stability & Protocol Compatibility Contract

This document defines Audren's binary wire stability guarantees for on-chain Solana programs, CPI callers (`audren-cpi`), SDKs (Rust, TypeScript, Swift, Kotlin), IDLs (Codama & Anchor), and Audren Gateways (`audren-gateway/v1`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

---

## 1. Frozen Core Guarantees (`PROTOCOL_VERSION = 2`)

- **Program ID:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3` (`v2.0.0`; unrecognized instruction tags fail closed with `InvalidInstruction = 6000`).
- **Namespace Isolation (`audren_pq1_*`, `AUDQ*`, `audren/pq1/*`):** Every PDA prefix begins with `audren_pq1_`, every KDF domain begins with `audren/pq1/`, and every stateful PDA account starts with an immutable 8-byte ASCII magic header (`AUDQPL01`, `AUDQRV01`, `AUDQTR01`, `AUDQBN01`, `AUDQSB01`, `AUDQSR01`, `AUDQMM01`, `AUDQKM01`, `AUDQKR01`, `AUDQNF01`, `AUDQRT01`, `AUDQGD01`, `AUDQVG01`, `AUDQCP01`). `NullifierPDA` sentinels remain `0 B` with no magic prefix; `AUDQDYN1`/`AUDQRFD1` are the dynamic memo plaintext magics.
- **Account Size Ceiling:** All 14 fixed-size stateful accounts remain `<= 10,240 B` (`MAX_CPI_ACCOUNT_ALLOC`) with zero `realloc`.
- **Canonical PDA Seed Table (18 Seeds — all `audren_pq1_*`):**
  - `audren_pq1_pool`, `audren_pq1_rent_vault`, `audren_pq1_vault_auth`, `audren_pq1_escrow`, `audren_pq1_unwrap`, `audren_pq1_tree`, `audren_pq1_bundle`, `audren_pq1_sibling`, `audren_pq1_subroot`, `audren_pq1_memo`, `audren_pq1_kem`, `audren_pq1_kemkey`, `audren_pq1_nf_page`, `audren_pq1_nf`, `audren_pq1_roots`, `audren_pq1_guardian`, `audren_pq1_guard`, `audren_pq1_root_cp`.
- **Unified `H = 26` Regular Redundant Binary Forest:** Single global tree (`FOREST_HEIGHT = 26`, `TOTAL_PEAKS = 52`, `TOTAL_PUBLIC_INPUTS = 69` = `52` pre-accumulated peaks + `17` direct scalars, `100,663,295` bundle capacity), zero multi-lane fragmentation, incremental `A_global` (`48 B` compressed BLS12-381 G1 accumulator) + CoW `stable_peaks`, and parallel 4-ary depth-14 `SHA-256` migration frontier.

---

## 2. Instruction Tag Allocation (`0x10..=0x19`)

Audren defines 10 canonical instructions (`0x10..=0x19`); unrecognized tags fail closed (`InvalidInstruction = 6000`):

| Tag | Instruction | Purpose & Key Wire Properties |
| :-: | :--- | :--- |
| `0x10` | `InitPool` | Separates `fee_payer` from `authority`; initializes `PoolState` (`AUDQPL01`, `256 B`), `RentVault` (`AUDQRV01`, `16 B`), `TreeState` (`AUDQTR01`, `4,816 B`), `GlobalRootHistory` (`AUDQRT01`, `10,144 B`), and initial page `0` accounts; sets immutable `root_epoch_interval` (`default 64`, `1..=256`) and `timelock_delay_slots` (`<= 216,000`) |
| `0x11` | `OpenPage` | `22 B` wire length; idempotent `RentVault`-funded page allocator for `BundlePage` (`0`), `SiblingPage` (`1`), `SubrootPage` (`2`), `MemoPage` (`3`), `KemEnvelopePage` (`4`), and `NullifierPage` (`5`) |
| `0x12` | `Deposit` | Unified Native SOL (`SyncNative` -> WSOL) / SPL / Token-2022 deposit with optional inline `1,120 B` X-Wing capsule (`DEPOSIT_FLAG_KEM_CAPSULE = 0x40`), separate rent payer (`0x10`), and on-chain `AUDQDYN1` dynamic memo stamping (`0x20`) |
| `0x13` | `RegisterKemKey` | `1,217 B` wire length; permissionless on-chain registration of a user's `1,216 B` X-Wing (`draft-connolly-cfrg-xwing-kem-11`) public key in `KemKeyRegistry` (`AUDQKR01`, `1,248 B`) |
| `0x14` | `Transact` | 2-in/3-out `192 B` BLS12-381 Groth16 private transfer, public withdraw, atomic WSOL unwrap (`0x08`), and 0-, 1-, or 2-capsule inline X-Wing hybrid PQ recipient envelopes (`kem_mask: u8`, popcount `<= 2`). All standard single-instruction private transfers (including 2-capsule X-Wing + 4 simultaneous `OpenPage` rollovers, measured `3,850 B`) and standard public withdrawals fit in one `4,096 B` Tx v1 (`0x81`). Rare extreme combinations (e.g., 2-in/3-out public WSOL unwrap + 2 capsules + distinct payout/fee recipients + 4 simultaneous rollovers at `4,106 B`, or 2 paid consolidation merges carrying two `cm2` capsules at `4,182 B`) pre-open rollover pages separately or execute 1 paid merge per transaction. |
| `0x15` | `ExecViaEscrow` | Protocol-neutral DeFi CPI via 16 sharded escrows, `192 B` BLS12-381 Groth16 proof, dynamic `AUDQDYN1`/`AUDQRFD1` self-memos, `EXEC_FLAG_OUT_KEM_CAPSULE`, `EXEC_FLAG_FEE_ON_OUTPUT`, `EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, and `EXEC_FLAG_EXTENDED` (`NATIVE_SOL_OUT` / `SEPARATE_HOOK_ACCOUNTS` / `NEXT_BUNDLE` / `NEXT_SIBLING` / `NEXT_KEM`) |
| `0x16` | `SetPaused` | Tri-state `PAUSE_OPEN = 0`, `PAUSE_SOFT = 1`, `PAUSE_HARD_FREEZE = 2` (authority or `PoolGuardian` escalates instantly; unpausing is authority-only and subject to `TIMELOCK_KIND_UNPAUSE` when delay > 0) |
| `0x17` | `UpdatePool` | 10 actions (`0..=9`): `UpdateParams` (`UPDATE_POOL_PARAMS = 0`), `ProposeAuthority`, `AcceptAuthority` (timelocked), `RenounceAuthority` (timelocked, forbidden while paused), `SetGuardian` (instant on initial guardian creation; timelocked when replacing or removing an active guardian), `SetVaultGuard` (tightening instant; loosening timelocked), `SetTimelockDelay` (reducing timelocked), `QueueTimelock`, `CancelTimelock`, and in-place **`RotateVk = 9`** (timelocked, recomputes `A_global` across all 52 live + 52 stable peaks in `<= 600,000 CU`) |
| `0x18` | `TripSoundnessCanary` | Permissionless BLS12-381 Groth16 soundness circuit breaker against the provably unsatisfiable `audren/pq1/canary` sentinel -> forces `PAUSE_HARD_FREEZE = 2` |
| `0x19` | `ArchiveRoot` | `87 B` wire length; permissionless, pause-exempt archival of the latest `slot_ring` tip or any retained `epoch_ring` `GlobalRootHistory` entry into an immutable `128 B` `RootCheckpoint` (`AUDQCP01`: `root_slot`, `a_global` `48 B`, `sha256_root` `32 B`, `archived_slot`, `vk_id`, `ring_kind`) |

---

## 3. Additive Flag Bit Allocation (Fail-Closed Reserved Bits)

Every instruction checks `(flags & !ALLOWED_FLAGS) == 0` fail-closed on-chain:

### `Deposit` (`0x12`)
- `0x01` (`DEPOSIT_FLAG_NEXT_BUNDLE`): Pre-allocated rollover `next_bundle` page present.
- `0x02` (`DEPOSIT_FLAG_NEXT_MEMO`): Pre-allocated rollover `next_memo` page present.
- `0x04` (`DEPOSIT_FLAG_FEE_FROM_AMOUNT`): Deduct note rent fee from deposited native SOL (requires `0x08` + `0x20`; excludes `0x10`).
- `0x08` (`DEPOSIT_FLAG_NATIVE_SOL`): Wrap native SOL via `SyncNative` into canonical WSOL vault ATA.
- `0x10` (`DEPOSIT_FLAG_SEPARATE_RENT_PAYER`): Separate writable system-owned signer `rent_payer` pays `note_rent_fee` so 0-lamport program PDAs can invoke `Deposit` via `audren-cpi`.
- `0x20` (`DEPOSIT_FLAG_DYNAMIC_MEMO`): On-chain program overwrites the 72-byte memo body with `(AUDQDYN1 || committed_amount_le8 || mint_32 || [0u8; 24]) XOR dyn_mask_72`.
- `0x40` (`DEPOSIT_FLAG_KEM_CAPSULE`): Attaches a `1,120 B` X-Wing ciphertext capsule archived into `KemEnvelopePage` (`AUDQKM01`).
- `0x80` (`DEPOSIT_FLAG_NEXT_KEM`): Pre-allocated rollover `next_kem` page present (requires `0x40`).

### `Transact` (`0x14`)
- `flags` byte: `0x01` (`TRANSACT_FLAG_NEXT_MEMO`), `0x02` (`TRANSACT_FLAG_NEXT_KEM`), `0x04` (`TRANSACT_FLAG_NEXT_NF`), `0x08` (`WITHDRAW_FLAG_UNWRAP_WSOL`), `0x10` (`TRANSACT_FLAG_NEXT_BUNDLE`), `0x20` (`TRANSACT_FLAG_NEXT_SIBLING`); bits `0x40..=0x80` reserved (`0`, rejected fail-closed).
- `kem_mask` byte: subset of `output_mask` (`0..=7`) with `popcount(kem_mask) <= 2`, attaching 0, 1, or 2 inline `1,120 B` X-Wing capsules.

### `ExecViaEscrow` (`0x15`)
- `flags` byte: `0x01` (`EXEC_FLAG_NEXT_MEMO`), `0x02` (`EXEC_FLAG_OUT_KEM_CAPSULE`), `0x04` (`EXEC_FLAG_NEXT_NF`), `0x08` (`EXEC_FLAG_FEE_ON_OUTPUT`), `0x10` (`EXEC_FLAG_REFUND_LEFTOVER`), `0x20` (`EXEC_FLAG_ZERO_OUTPUT`), `0x40` (`EXEC_FLAG_NATIVE_SOL_IN`), `0x80` (`EXEC_FLAG_EXTENDED`).
- `ext_flags` byte (present when `0x80` set): `0x01` (`EXEC_EXT_FLAG_NATIVE_SOL_OUT`), `0x02` (`EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`), `0x04` (`EXEC_EXT_FLAG_NEXT_BUNDLE`), `0x08` (`EXEC_EXT_FLAG_NEXT_SIBLING`), `0x10` (`EXEC_EXT_FLAG_NEXT_KEM`); `ext_flags == 0` and bits `0x20..=0x80` rejected fail-closed.

---

## 4. Root Selection, Token-2022 Custody & Verifying Key Rotation Policy

- **`GlobalRootHistory` dual-ring selection & `ArchiveRoot` tip rule:** `slot_ring[104]` records every bundle insertion for instant spendability on confirmation, while `epoch_ring[44]` snapshots every `root_epoch_interval` slots (`default 64`) for long-lived witnesses. `ArchiveRoot` (`0x19`) accepts the latest `slot_ring` tip or any retained `epoch_ring` entry (older non-tip `slot_ring` entries cannot be newly archived).
- **Token-2022 extension rules:** `TransferFeeConfig` (net vault delta accounting) and `TransferHook` (sanitized extra accounts) are supported; `PermanentDelegate` mints are rejected on-chain (`AudrenError::InvalidTokenAccount`) to preserve shared vault solvency; `NonTransferable` mints are rejected by Token-2022 and SDK preflight; restrictive account TLVs (`ConfidentialTransferAccount`, `MemoTransfer`, `CpiGuard`) are blocked on vault/escrow accounts and preflighted via `inspectToken2022SelfPaySafety`.
- **`vk_id = 0`:** Initial `JoinSplitRedundantForestCircuit` BLS12-381 BGM17 ceremony (`audren_joinsplit.pk` / `audren_joinsplit.upk`, Zcash `phase1radix2m15` + Audren Phase-2 transcript, frozen in `v2.0.0`).
- **`vk_id = 1+`:** In-place rotation path via **`UpdatePool(RotateVk = 9)`** (`TIMELOCK_KIND_ROTATE_VK = 4`, `CU_LIMIT_ROTATE_VK = 600_000`, empirically measured `554,062 CU` worst-case 104-G1-mul recomputation of `A_global` across all 52 live + 52 stable peaks on the `test-vk-rotation` sBPFv3 ELF). Retired VKs are rejected fail-closed both on-chain and in Mode 3 off-chain `ThresholdBalanceProof` verification.

---

## 5. Cross-Language & On-Chain Conformance Gates

Any wire change MUST pass all five automated gates before release:
1. `python3 idl/generate-idl.py && python3 idl/verify-idl.py` (zero-drift across Core, CPI, Program, Codama/Anchor IDLs, 4 SDKs, `135` UniFFI exports, `23` `<REDACTED>` sensitive FFI types, frozen BLS12-381 `.pk`/`.upk`/`.wasm`, mechanical 52-peak + 17-direct VerifyingKey parity, Docs, and Web).
2. `cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance` (default + `--no-default-features`).
3. `spec/test-vectors.json` (`audren-test-vectors/v2`) byte-for-byte conformance across Rust, UniFFI, TypeScript (including all 3 official IETF `draft-connolly-cfrg-xwing-kem-11` KATs), Swift, and Kotlin.
4. Real compiled sBPFv3 LiteSVM E2E (`litesvm_e2e` including saturated 104-G1-mul `RotateVk` + `cross_sdk_litesvm`) with zero `Stack offset of` compiler warnings.
5. Independent ceremony verification (`ceremony verify --phase1 phase1radix2m15 --transcript ceremony/transcript.json --pk ... --upk ... --vk-rs ...`).
