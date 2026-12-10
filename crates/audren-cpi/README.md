# `audren-cpi` (`crates/audren-cpi`)

Zero-allocation `#![no_std]` Solana program CPI SDK for **Audren** (`v2.0.0`, `PROTOCOL_VERSION = 2`, Program ID `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

## Feature Modes & CPI Stack-Height Rules

- **`default = ["pinocchio"]`** — Zero-allocation `pinocchio 0.12.0` CPI helpers (`audren_cpi::pinocchio_cpi`) for `OpenPage` (`0x11`), `Deposit` (`0x12`), `RegisterKemKey` (`0x13`), `Transact` (`0x14`), and `ArchiveRoot` (`0x19`), plus all 18 canonical `audren_pq1_*` PDA derivations, `canonical_ata`, and `verify_root_checkpoint` / `verify_root_checkpoint_with_vk` (`MAX_CPI_ACCOUNTS = 36`).
- **`--no-default-features`** — Pure runtime-agnostic wire encoders (`audren_cpi::wire::encode_*_data` + `CpiAccountMeta`) usable from Anchor, `solana-program`, Pinocchio, or host tooling without dependency conflicts.
- **Why `ExecViaEscrow` (`0x15`) is excluded from nested CPI:** Solana enforces a maximum CPI stack height of `5`. Calling `OpenPage` / `Deposit` / `RegisterKemKey` / `Transact` / `ArchiveRoot` from a top-level program reaches at most height `4` (`Caller (1) -> Audren (2) -> Token-2022 (3) -> TransferHook (4)`), whereas nesting `ExecViaEscrow` (`Caller (1) -> Audren (2) -> Router (3) -> AMM (4) -> Token-2022 (5) -> TransferHook (6)`) exceeds Solana's ceiling.

## Pinocchio CPI Example (`0`-Lamport PDA Deposit + On-Chain `RootCheckpoint` Verification)

Key `Deposit` (`0x12`) CPI capabilities:
- `DEPOSIT_FLAG_SEPARATE_RENT_PAYER` (`0x10`): lets a `0`-lamport read-only program PDA sign as `depositor` while a separate writable signer pays `note_rent_fee`.
- `DEPOSIT_FLAG_DYNAMIC_MEMO` (`0x20`): on-chain `AUDQDYN1` memo stamping when the exact deposit amount is computed at runtime inside your program.
- `DEPOSIT_FLAG_KEM_CAPSULE` (`0x40`): optional inline `1,120 B` X-Wing capsule for third-party shielded recipients.

```rust
use audren_cpi::pinocchio_cpi::{
    deposit, verify_root_checkpoint_with_vk, DepositAccounts, DepositParams,
    AUDREN_PROGRAM_ADDRESS,
};
use pinocchio::cpi::Signer;

// 1. Deposit from a 0-lamport program PDA with a separate rent payer:
deposit(
    &AUDREN_PROGRAM_ADDRESS,
    &DepositAccounts {
        depositor: pda_signer_view,
        pool, roots, vault_auth, mint, source_account, vault_ata, token_program,
        tree, rent_vault, bundle, subroot, memo, system_program,
        kem_page: None,
        next_bundle: None, next_memo: None, next_kem: None,
        rent_payer: Some(fee_payer_view),
        hook_accounts: &[],
    },
    &DepositParams {
        pool_id: 0,
        amount,
        user_pre: &user_pre,
        memo_or_dynamic_input_106: &memo_106,
        kem_ct: None, // or Some(&xwing_ct_1120) with kem_page account
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo: true, // stamps AUDQDYN1 on-chain
    },
    &[Signer::from(&pda_seeds)],
)?;

// 2. Verify an archived RootCheckpoint PDA (pass Some(expected_vk_id) to reject retired VKs):
let cp = verify_root_checkpoint_with_vk(
    &AUDREN_PROGRAM_ADDRESS,
    checkpoint_account_view,
    0, // pool_id
    &checkpoint_seed_hash,
    &expected_a_global_48,
    &expected_sha256_root_32,
    Some(0), // expected_vk_id (use verify_root_checkpoint_any_vk or None ONLY for archival inspection)
)?;
```

## Runtime-Agnostic Wire Encoding (`--no-default-features`)

```rust
use audren_cpi::wire::{encode_deposit_data, DepositFlags, DEPOSIT_MAX_WIRE_LEN};

let flags = DepositFlags {
    separate_rent_payer: true,
    dynamic_memo: true,
    ..Default::default()
}
.encode()
.expect("valid Deposit flags");

let mut buf = [0u8; DEPOSIT_MAX_WIRE_LEN];
let len = encode_deposit_data(
    0, // pool_id
    flags,
    amount,
    &user_pre,
    &memo_106,
    None, // Option<&[u8; 1120]> X-Wing capsule
    &mut buf,
)
.expect("valid Deposit wire payload");
let ix_data = &buf[..len];
```

For a complete compiled sBPFv3 CPI caller covering `Deposit`, `Transact`, and `ArchiveRoot` + `verify_root_checkpoint_with_vk`, see [`tests/mock-cpi-caller/src/lib.rs`](../../tests/mock-cpi-caller/src/lib.rs).

## Verification

```bash
cargo test --manifest-path crates/audren-cpi/Cargo.toml --test golden_wire_conformance
cargo test --manifest-path crates/audren-cpi/Cargo.toml --no-default-features --test golden_wire_conformance
```
