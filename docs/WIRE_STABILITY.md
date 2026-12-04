# Audren Wire Stability & Protocol Compatibility Contract

This document defines Audren's binary wire stability guarantees for on-chain Solana programs, CPI callers (`audren-cpi`), SDKs (Rust, TypeScript, Swift, Kotlin), IDLs (Codama & Anchor), and Audren Gateways (`audren-gateway/v1`).

---

## 1. Frozen Core Guarantees (`PROTOCOL_VERSION = 1`)

- **Program ID:** `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`
- **Account Magic Versioning (`AUD1*`):** Every PDA account starts with an immutable 8-byte ASCII magic header (`AUD1PL01`, `AUD1RT01`, `AUD1LN01`, `AUD1ST01`, `AUD1SR01`, `AUD1MM01`, `AUD1NF01`, `AUD1NL01`, `AUD1GD01`, `AUD1VG01`, `AUD1CP01`) followed by `version: u8 = 1`. Existing account byte offsets are never reassigned in place; new state is introduced strictly through new PDA seeds or explicitly versioned account magics.
- **Account Size Ceiling:** All program accounts remain `<= 10,240 B` (`MAX_PERMITTED_DATA_INCREASE`) with zero `realloc`.
- **Canonical PDA Seed Table (15 Seeds):**
  - `audren_pool`, `audren_roots`, `audren_vault_auth`, `audren_escrow`, `audren_unwrap`, `audren_lane`, `audren_lane_rent`, `audren_subtree`, `audren_subroot`, `audren_memo`, `audren_nf_page`, `audren_nf`, `audren_guardian`, `audren_guard`, `audren_root_cp` (`RootCheckpoint`, `v1.7.0`).

---

## 2. Instruction Tag Allocation (`0x00..=0x0A`)

Existing tags never change meaning or break previously signed wire layouts:

| Tag | Instruction | Wire Size | Notes |
| :-: | :--- | :--- | :--- |
| `0x00` | `InitPool` | `53 B` | Initializes `PoolState` (`AUD1PL01`, `128 B`) |
| `0x01` | `InitLane` | `10 B` | Activates lanes monotonically (`0..16`) |
| `0x02` | `OpenPage` | `26 B` | Idempotent `LaneRentVault`-funded page allocator |
| `0x03` | `Deposit` | `222 B` | Unified SOL / SPL / Token-2022 deposit; additive flags `0x01..=0x20` |
| `0x04` | `InitRootHistory` | `5 B` | Authority-gated one-shot `GlobalRootHistory` (`AUD1RT01`, `10,216 B`) setup |
| `0x05` | `Transact` | `380 B + N*106 B` | 2-in/3-out private transfer, public withdraw, atomic WSOL unwrap |
| `0x06` | `ExecViaEscrow` | `560 B [+1 ext] + router_ix + N*106 B` | Protocol-neutral CPI via 16 sharded escrows + dynamic `AUD1DYN1`/`AUD1RFD1` memos |
| `0x07` | `SetPaused` | `6 B` | Tri-state `PAUSE_OPEN=0`, `PAUSE_SOFT=1`, `PAUSE_HARD_FREEZE=2` |
| `0x08` | `UpdatePool` | `6 B + action payload` | Rent fees, 2-step authority transfer/renounce, `PoolGuardian`, `VaultGuard` |
| `0x09` | `TripSoundnessCanary` | `197 B` | Permissionless Groth16 soundness circuit breaker -> `PAUSE_HARD_FREEZE` |
| `0x0A` | `ArchiveRoot` | `39 B` (`v1.7.0`) | Permissionless, pause-exempt permanent `64 B` `RootCheckpoint` (`AUD1CP01`) archival |

---

## 3. Additive Flag Bit Allocation (Fail-Closed Reserved Bits)

Every instruction checks `(flags & !ALLOWED_FLAGS) == 0` fail-closed on-chain:

### `Deposit` (`Tag 0x03`, `flags` at offset `6`)
- `0x01` (`DEPOSIT_FLAG_NATIVE_SOL`): Wrap native SOL via `SyncNative` into canonical WSOL vault ATA.
- `0x02` (`DEPOSIT_FLAG_FEE_FROM_AMOUNT`): Deduct note rent fee from deposited native SOL (mutually exclusive with `0x10`).
- `0x04` (`DEPOSIT_FLAG_ROLL_SUBTREE`): Pre-allocated rollover `next_sub` + `next_sr` accounts present.
- `0x08` (`DEPOSIT_FLAG_ROLL_MEMO`): Pre-allocated rollover `next_memo` account present.
- `0x10` (`DEPOSIT_FLAG_SEPARATE_RENT_PAYER`, `v1.7.0`): Separate system-owned signer `rent_payer` at `accounts[14 + roll_cnt]` pays `note_rent_fee` so 0-lamport program PDAs can invoke `Deposit` via CPI (`depositor` need not be writable when `!native_sol`).
- `0x20` (`DEPOSIT_FLAG_DYNAMIC_MEMO`, `v1.7.0`): On-chain program overwrites the 72-byte memo body with `(AUD1DYN1 || committed_amount_le8 || mint_32 || [0u8; 24]) XOR dyn_mask_72`, making CPI deposits safe for Token-2022 fee-on-transfer mints and runtime-computed amounts.
- `0x40..=0x80`: Reserved (`0`, rejected fail-closed).

### `Transact` (`Tag 0x05`, `flags` at offset `9`)
- `0x01` (`WITHDRAW_FLAG_UNWRAP_WSOL`): Atomic 1-shot `audren_unwrap` PDA unwrap to native SOL.
- `0x02..=0x80`: Reserved (`0`, rejected fail-closed).

### `ExecViaEscrow` (`Tag 0x06`, `flags` at offset `9`, optional `ext_flags` at offset `560`)
- `0x01..=0x04`: Rollover accounts present (`ROLL_SUBTREE`, `ROLL_MEMO`, `ROLL_NF`).
- `0x08` (`EXEC_FLAG_FEE_ON_OUTPUT`): Deduct relayer fee from post-CPI output proceeds.
- `0x10` (`EXEC_FLAG_REFUND_LEFTOVER`): Shield unspent input dust/partial-fill into an `AUD1RFD1` refund note.
- `0x20` (`EXEC_FLAG_ZERO_OUTPUT`): Allow `0` output proceeds (loan repayments, burns) with RO `GlobalRootHistory` when no notes are emitted.
- `0x40` (`EXEC_FLAG_NATIVE_SOL_IN`): Unwrap WSOL to native SOL on escrow before CPI.
- `0x80` (`EXEC_FLAG_EXTENDED`): Enables trailing 1-byte `ext_flags`: `0x01` (`NATIVE_SOL_OUT`), `0x02` (`SEPARATE_HOOK_ACCOUNTS`).

---

## 4. Verifying Key Rotation Policy (`vk_id`)

- `vk_id = 0`: Initial `JoinSplit4AryCircuit` BGM17 ceremony (`audren_joinsplit.pk`, frozen in `v1.2.0`–`v1.7.0`).
- `vk_id = 1`: Reserved for the open community multi-party Phase-2 ceremony (`ceremony/README.md`). On adoption, `vk_id = 1` becomes the sole active on-chain verifying key and `vk_id = 0` is retired atomically across `program/src/vk_generated.rs`, `crates/client/src/balance_proof.rs`, and `packages/sdk/src/balance-proof.ts` (enforced byte-for-byte by `python3 idl/verify-idl.py`).

---

## 5. Cross-Language & On-Chain Conformance Gates

Any wire change MUST pass all four automated gates before release:
1. `python3 idl/generate-idl.py && python3 idl/verify-idl.py` (20+ zero-drift checks across Core, CPI, Program, Codama/Anchor IDLs, 4 SDKs, WASM/PK, VerifyingKey 576 B parity, Docs, and Web).
2. `cargo test -p audren-cpi --test golden_wire_conformance` (default + `--no-default-features`).
3. `spec/test-vectors.json` byte-for-byte conformance across Rust, UniFFI, TypeScript, Swift, and Kotlin.
4. Real compiled sBPFv3 LiteSVM E2E (`litesvm_e2e` 24 suites + `cross_sdk_litesvm`) with zero `Stack offset of` compiler warnings.
