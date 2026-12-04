//! Audren instruction tags (`0x00..=0x0A`), flags, modes, domain separators, and wire lengths.
//!
//! Single source of truth consumed by `program/`, `crates/audren-cpi`, `crates/client`,
//! `crates/audren-ffi`, `idl/generate-idl.py`, `idl/verify-idl.py`, `packages/sdk`,
//! `apps/relay`, and `apps/web`.

/// 1-byte instruction discriminators (`0x00..=0x0A`, 11 instructions total).
pub const TAG_INIT_POOL: u8 = 0x00;
pub const TAG_INIT_LANE: u8 = 0x01;
pub const TAG_OPEN_PAGE: u8 = 0x02;
pub const TAG_DEPOSIT: u8 = 0x03;
pub const TAG_INIT_ROOT_HISTORY: u8 = 0x04;
pub const TAG_TRANSACT: u8 = 0x05;
pub const TAG_EXEC_VIA_ESCROW: u8 = 0x06;
pub const TAG_SET_PAUSED: u8 = 0x07;
pub const TAG_UPDATE_POOL: u8 = 0x08;
pub const TAG_TRIP_SOUNDNESS_CANARY: u8 = 0x09;
pub const TAG_ARCHIVE_ROOT: u8 = 0x0A;

/// Total number of on-chain instructions.
pub const INSTRUCTION_COUNT: usize = 11;

/// `PoolState.paused` operational levels (`0..=2`).
/// - `PAUSE_OPEN` (0): normal operation.
/// - `PAUSE_SOFT` (1): blocks `Deposit`, `ExecViaEscrow`, and private/partial `Transact`;
///   full exits (`output_mask == 0 && public_amount_out > 0 && ASSET_MODE_PUBLIC`) remain open.
/// - `PAUSE_HARD_FREEZE` (2): cryptographic hard freeze blocking all `Deposit`, `ExecViaEscrow`,
///   and `Transact` including full exits (`OpenPage` remains open).
pub const PAUSE_OPEN: u8 = 0;
pub const PAUSE_SOFT: u8 = 1;
pub const PAUSE_HARD_FREEZE: u8 = 2;

/// Compressed BN254 Groth16 proof length: `(-A)_compressed[32] || B_be[128] || C_compressed[32]`.
pub const GROTH16_PROOF_LEN: usize = 192;

/// Default permissionless verifying key identifier (`JoinSplit4AryCircuit`, `DEPTH = 20`, `17,861` R1CS).
pub const VK_ID_DEFAULT: u8 = 0;

/// Page kinds accepted by `OpenPage` (`TAG_OPEN_PAGE`).
pub const OPEN_PAGE_KIND_SUBTREE: u8 = 0;
pub const OPEN_PAGE_KIND_SUBROOT: u8 = 1;
pub const OPEN_PAGE_KIND_MEMO: u8 = 2;
pub const OPEN_PAGE_KIND_NULLIFIER: u8 = 3;

/// `OpenPage` (`TAG_OPEN_PAGE`) body length after the 1-byte tag (`22 B`; total wire length `23 B`):
/// `page_kind(1) || pool_id(4) || lane_id(1) || page_seq(8) || max_payer_deficit(8)`.
pub const OPEN_PAGE_DATA_LEN: usize = 22;
pub const OPEN_PAGE_WIRE_LEN: usize = 1 + OPEN_PAGE_DATA_LEN;

/// Minimum current-page occupancy slot required before `OpenPage` permits pre-opening `cur_seq + 1`
/// (`>= 90%` full across all four page types; `cur_seq + 2` is unconditionally rejected).
pub const OPEN_PAGE_SUBTREE_LOOKAHEAD_SLOT: u64 = 230;
pub const OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT: u64 = 280;
pub const OPEN_PAGE_MEMO_LOOKAHEAD_SLOT: u64 = 86;
pub const OPEN_PAGE_NF_LOOKAHEAD_SLOT: u64 = 540;

/// `Deposit` (`TAG_DEPOSIT`) flag in `data[5]`: deduct deterministic per-note `LaneRentVault` fee
/// from `amount` (valid only when `DEPOSIT_FLAG_NATIVE_SOL` is set) for exact zero-dust SOL sweeps.
pub const DEPOSIT_FLAG_FEE_FROM_AMOUNT: u8 = 1 << 2;

/// `Deposit` (`TAG_DEPOSIT`) flag in `data[5]`: deposit Native SOL by transferring lamports to
/// the canonical WSOL `vault_ata` and invoking Classic SPL `SyncNative` atomically.
pub const DEPOSIT_FLAG_NATIVE_SOL: u8 = 1 << 3;

/// `Deposit` (`TAG_DEPOSIT`) flag in `data[5]`: supply a separate writable System-owned signer
/// `rent_payer` at `accounts[14 + roll_cnt]` (immediately after optional rollover pages and before
/// optional `TransferHook` accounts) to fund `LaneRentVault` lane rent. Allows SPL / Token-2022
/// `depositor` (`accounts[0]`) to be a 0-lamport read-only signer (PDA or sponsored-rent wallet).
/// Mutually exclusive with `DEPOSIT_FLAG_FEE_FROM_AMOUNT`.
pub const DEPOSIT_FLAG_SEPARATE_RENT_PAYER: u8 = 1 << 4;

/// `Deposit` (`TAG_DEPOSIT`) flag in `data[5]`: reinterpret `data[78..184]` (`106 B`) as
/// `dyn_memo_head[34] || dyn_mask_72[72]` and stamp `AUD1DYN1 || committed_amount_le8 || mint_32 || [0; 24]`
/// XOR `dyn_mask_72` on-chain into `MemoPage` (identical to `ExecViaEscrow` dynamic memos).
pub const DEPOSIT_FLAG_DYNAMIC_MEMO: u8 = 1 << 5;

/// `ArchiveRoot` (`TAG_ARCHIVE_ROOT`) body length after the 1-byte tag (`38 B`; total wire `39 B`):
/// `pool_id(4) || ring_kind(1) || ring_idx(1) || expected_super_root(32)`.
pub const ARCHIVE_ROOT_DATA_LEN: usize = 4 + 1 + 1 + 32;
pub const ARCHIVE_ROOT_WIRE_LEN: usize = 1 + ARCHIVE_ROOT_DATA_LEN;

/// `Transact` (`TAG_TRANSACT`) asset outflow modes (`data[7]`).
pub const ASSET_MODE_PRIVATE: u8 = 0;
pub const ASSET_MODE_PUBLIC: u8 = 1;

/// `Transact` (`TAG_TRANSACT`) flag in `data[8]`: when `ASSET_MODE_PUBLIC` with `mint == WSOL_MINT`
/// under Classic SPL Token, unwrap `public_amount_out` (and optional public `relayer_fee_amount`)
/// atomically through a 1-shot `audren_unwrap` PDA into Native SOL (`output_mask == 0` bypasses pause).
pub const WITHDRAW_FLAG_UNWRAP_WSOL: u8 = 1 << 3;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW`) flag in `data[8]`: pay `relayer_fee_amount` out of
/// `asset_out` directly from escrow before sweeping remaining net user proceeds into `vault_out`.
pub const EXEC_FLAG_FEE_ON_OUTPUT: u8 = 1 << 3;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW`) flag in `data[8]`: when a partial-fill CLOB, ExactOut
/// swap, or capped vault leaves `0 < leftover_in < funded_in_delta` in the input escrow conduit,
/// sweep `leftover_in` back to `vault_in_ata` and mint a lossless dynamic shielded refund note
/// (`DYN_REFUND_MAGIC`) in `asset_in` back to the caller.
pub const EXEC_FLAG_REFUND_LEFTOVER: u8 = 1 << 4;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW`) flag in `data[8]`: execute a zero-output DeFi action
/// (e.g., loan repayment, margin top-up, burn, invoice payment) without sweeping `asset_out` or
/// minting a dynamic output note (`min_amount_out == 0`, `!fee_on_output`, `!native_sol_out`).
pub const EXEC_FLAG_ZERO_OUTPUT: u8 = 1 << 5;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW`) flag in `data[8]`: unwrap `amount_in` WSOL via the
/// 1-shot `audren_unwrap` PDA (`in_leg[3]`) into Native SOL lamports on `escrow_acc` before CPI,
/// enabling Native-SOL-only DeFi protocols (StakePool, Marinade, Pump.fun, etc.).
pub const EXEC_FLAG_NATIVE_SOL_IN: u8 = 1 << 6;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW`) flag in `data[8]`: signals a 1-byte `ext_flags`
/// extension field immediately after `router_ix_len` (`ext_flags != 0`).
pub const EXEC_FLAG_EXTENDED: u8 = 1 << 7;

/// `ExecViaEscrow` extended flag (`ext_flags` bit 0, requires `EXEC_FLAG_EXTENDED`): external
/// protocol delivers Native SOL lamports directly to `escrow_acc` (`out_leg[3] == escrow_acc`),
/// which Audren wraps atomically via `SyncNative` into `vault_out_ata` (WSOL).
pub const EXEC_EXT_FLAG_NATIVE_SOL_OUT: u8 = 1 << 0;

/// `ExecViaEscrow` extended flag (`ext_flags` bit 1, requires `EXEC_FLAG_EXTENDED`): reads a
/// 1-byte `router_accounts_count` immediately after `ext_flags`, cleanly separating
/// `router_accounts` (forwarded to `router_prog`) from trailing Token-2022 `hook_accounts`.
pub const EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS: u8 = 1 << 1;

/// Maximum unrefunded `leftover_in` rounding dust swept into `vault_in_ata` when
/// `EXEC_FLAG_REFUND_LEFTOVER` is NOT set: `max(EXEC_MAX_DUST_SWEEP_ABS, funded_in_delta * 10 / 10_000)` (`10 bps`).
/// Larger unfilled balances revert with `EscrowNotDrained` unless `EXEC_FLAG_REFUND_LEFTOVER` is set.
pub const EXEC_MAX_DUST_SWEEP_BPS: u64 = 10;
pub const EXEC_MAX_DUST_SWEEP_ABS: u64 = 100;

/// `UpdatePool` (`TAG_UPDATE_POOL`) sub-actions (`data[4]`).
pub const UPDATE_POOL_PARAMS: u8 = 0;
pub const UPDATE_POOL_PROPOSE_AUTHORITY: u8 = 1;
pub const UPDATE_POOL_ACCEPT_AUTHORITY: u8 = 2;
pub const UPDATE_POOL_RENOUNCE_AUTHORITY: u8 = 3;
pub const UPDATE_POOL_SET_GUARDIAN: u8 = 4;
pub const UPDATE_POOL_SET_VAULT_GUARD: u8 = 5;

/// Canonical `audren/v1/*` domain tags for `asset_id`, `ctx_hash`, soundness canary, and memo KDFs.
pub const ASSET_ID_DOMAIN: &[u8] = b"audren/v1/asset";
pub const CTX_DOMAIN_TRANSACT: &[u8] = b"audren/v1/ctx";
pub const CTX_DOMAIN_EXEC_VIA_ESCROW: &[u8] = b"audren/v1/exec_ctx";
pub const CTX_DOMAIN_ROUTER_ACCOUNTS: &[u8] = b"audren/v1/router_accs";
pub const SOUNDNESS_CANARY_DOMAIN: &[u8] = b"audren/v1/soundness_canary";
pub const KDF_DOMAIN_VIEW_TAG: &[u8] = b"audren/v1/vt";
pub const KDF_DOMAIN_MEMO_KEY: &[u8] = b"audren/v1/key";
pub const KDF_DOMAIN_MEMO_NONCE: &[u8] = b"audren/v1/nonce";
pub const KDF_DOMAIN_TWEAK: &[u8] = b"audren/v1/tweak";
pub const KDF_DOMAIN_BLIND: &[u8] = b"audren/v1/blind";
pub const KDF_DOMAIN_DYN_TWEAK: &[u8] = b"audren/v1/dyn_tweak";
pub const KDF_DOMAIN_DYN_BLIND: &[u8] = b"audren/v1/dyn_blind";
pub const KDF_DOMAIN_DYN_MASK: &[u8] = b"audren/v1/dyn_mask";
pub const KDF_DOMAIN_REFUND_BLIND: &[u8] = b"audren/v1/refund_blind";
pub const KDF_DOMAIN_REFUND_MASK_0: &[u8] = b"audren/v1/refund_mask_0";
pub const KDF_DOMAIN_REFUND_MASK_1: &[u8] = b"audren/v1/refund_mask_1";
pub const KDF_DOMAIN_REFUND_MASK_2: &[u8] = b"audren/v1/refund_mask_2";
