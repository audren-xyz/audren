//! Audren v2 instruction tags (`0x10..=0x19`), flags, modes, domain separators, and wire lengths.
//!
//! Legacy v1 tags (`0x00..=0x0A`) are intentionally unassigned so legacy v1 SDKs and CPI callers
//! fail closed immediately with `AudrenError::InvalidInstruction (6000)`.

/// 1-byte v2 instruction discriminators (`0x10..=0x19`, 10 instructions total).
pub const TAG_INIT_POOL: u8 = 0x10;
pub const TAG_OPEN_PAGE: u8 = 0x11;
pub const TAG_DEPOSIT: u8 = 0x12;
pub const TAG_REGISTER_KEM_KEY: u8 = 0x13;
pub const TAG_TRANSACT: u8 = 0x14;
pub const TAG_EXEC_VIA_ESCROW: u8 = 0x15;
pub const TAG_SET_PAUSED: u8 = 0x16;
pub const TAG_UPDATE_POOL: u8 = 0x17;
pub const TAG_TRIP_SOUNDNESS_CANARY: u8 = 0x18;
pub const TAG_ARCHIVE_ROOT: u8 = 0x19;

/// Total number of on-chain v2 instructions.
pub const INSTRUCTION_COUNT: usize = 10;

/// `PoolState.paused` operational levels (`0..=2`).
pub const PAUSE_OPEN: u8 = 0;
pub const PAUSE_SOFT: u8 = 1;
pub const PAUSE_HARD_FREEZE: u8 = 2;

/// Compressed BLS12-381 Groth16 proof length: `(-A)_g1_48 || B_g2_96 || C_g1_48` (`192 B`).
pub const GROTH16_PROOF_LEN: usize = 192;

/// Default permissionless verifying key identifier (`JoinSplitRedundantForestCircuit`, `H = 26`).
pub const VK_ID_DEFAULT: u8 = 0;

/// Page kinds accepted by `OpenPage` (`TAG_OPEN_PAGE = 0x11`).
pub const OPEN_PAGE_KIND_BUNDLE: u8 = 0;
pub const OPEN_PAGE_KIND_SIBLING: u8 = 1;
pub const OPEN_PAGE_KIND_SUBROOT: u8 = 2;
pub const OPEN_PAGE_KIND_MEMO: u8 = 3;
pub const OPEN_PAGE_KIND_KEM: u8 = 4;
pub const OPEN_PAGE_KIND_NULLIFIER: u8 = 5;

/// `OpenPage` (`TAG_OPEN_PAGE`) body length after the 1-byte tag (`21 B`; total wire `22 B`):
/// `page_kind(1) || pool_id(4) || page_seq(8) || max_payer_deficit(8)`.
pub const OPEN_PAGE_DATA_LEN: usize = 21;
pub const OPEN_PAGE_WIRE_LEN: usize = 1 + OPEN_PAGE_DATA_LEN;

/// Minimum current-page occupancy slot required before `OpenPage` permits pre-opening `cur_seq + 1`
/// (`>= 90%` full for 53..600-slot pages; `6/9` for `KemEnvelopePage` so burst X-Wing txs never stall).
pub const OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT: u64 = 286; // of 318
pub const OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT: u64 = 47; // of 53
pub const OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT: u64 = 286; // of 318
pub const OPEN_PAGE_MEMO_LOOKAHEAD_SLOT: u64 = 72; // of 80
pub const OPEN_PAGE_KEM_LOOKAHEAD_SLOT: u64 = 6; // of 9
pub const OPEN_PAGE_NF_LOOKAHEAD_SLOT: u64 = 540; // of 600

/// `RegisterKemKey` (`TAG_REGISTER_KEM_KEY = 0x13`) body length (`1,216 B` X-Wing pk; total `1,217 B`).
pub const REGISTER_KEM_KEY_DATA_LEN: usize = crate::XWING_PK_LEN;
pub const REGISTER_KEM_KEY_WIRE_LEN: usize = 1 + REGISTER_KEM_KEY_DATA_LEN;

/// `Deposit` (`TAG_DEPOSIT = 0x12`) flags in `data[5]`:
/// - bit 0 (`0x01`): `DEPOSIT_FLAG_NEXT_BUNDLE` rollover page supplied (eliminates burst page-boundary races).
/// - bit 1 (`0x02`): `DEPOSIT_FLAG_NEXT_MEMO` rollover page supplied.
/// - bit 2 (`0x04`): deduct deterministic per-note `RentVault` fee from `amount` (requires `NATIVE_SOL` + `DYNAMIC_MEMO`, excludes `SEPARATE_RENT_PAYER`).
/// - bit 3 (`0x08`): deposit Native SOL via `SyncNative` into canonical WSOL `vault_ata`.
/// - bit 4 (`0x10`): supply separate writable System-owned signer `rent_payer` (enables 0-lamport read-only PDA depositor).
/// - bit 5 (`0x20`): dynamic memo (`AUDQDYN1 || committed_amount_le8 || mint_32 || [0; 24]` XOR `dyn_mask_72`).
/// - bit 6 (`0x40`): attach `1,120 B` X-Wing KEM capsule at end of instruction data + write `KemEnvelopePage`.
/// - bit 7 (`0x80`): `DEPOSIT_FLAG_NEXT_KEM` rollover page supplied (requires `DEPOSIT_FLAG_KEM_CAPSULE`).
pub const DEPOSIT_FLAG_NEXT_BUNDLE: u8 = 1 << 0;
pub const DEPOSIT_FLAG_NEXT_MEMO: u8 = 1 << 1;
pub const DEPOSIT_FLAG_FEE_FROM_AMOUNT: u8 = 1 << 2;
pub const DEPOSIT_FLAG_NATIVE_SOL: u8 = 1 << 3;
pub const DEPOSIT_FLAG_SEPARATE_RENT_PAYER: u8 = 1 << 4;
pub const DEPOSIT_FLAG_DYNAMIC_MEMO: u8 = 1 << 5;
pub const DEPOSIT_FLAG_KEM_CAPSULE: u8 = 1 << 6;
pub const DEPOSIT_FLAG_NEXT_KEM: u8 = 1 << 7;

/// `ArchiveRoot` (`TAG_ARCHIVE_ROOT = 0x19`) body length after the 1-byte tag (`86 B`; total `87 B`):
/// `pool_id(4) || ring_kind(1) || ring_idx(1) || expected_a_global(48) || expected_sha256_root(32)`.
pub const ARCHIVE_ROOT_DATA_LEN: usize = 4 + 1 + 1 + 48 + 32;
pub const ARCHIVE_ROOT_WIRE_LEN: usize = 1 + ARCHIVE_ROOT_DATA_LEN;

/// `Transact` (`TAG_TRANSACT = 0x14`) asset outflow modes.
pub const ASSET_MODE_PRIVATE: u8 = 0;
pub const ASSET_MODE_PUBLIC: u8 = 1;

/// `Transact` (`TAG_TRANSACT = 0x14`) rollover & withdraw flags:
/// - bit 0 (`0x01`): `TRANSACT_FLAG_NEXT_MEMO` rollover page supplied.
/// - bit 1 (`0x02`): `TRANSACT_FLAG_NEXT_KEM` rollover page supplied (requires `kem_mask != 0`).
/// - bit 2 (`0x04`): `TRANSACT_FLAG_NEXT_NF` rollover page supplied.
/// - bit 3 (`0x08`): `WITHDRAW_FLAG_UNWRAP_WSOL` (unwrap WSOL to Native SOL via 1-shot `audren_pq1_unwrap` PDA).
/// - bit 4 (`0x10`): `TRANSACT_FLAG_NEXT_BUNDLE` rollover page supplied.
/// - bit 5 (`0x20`): `TRANSACT_FLAG_NEXT_SIBLING` rollover page supplied.
pub const TRANSACT_FLAG_NEXT_MEMO: u8 = 1 << 0;
pub const TRANSACT_FLAG_NEXT_KEM: u8 = 1 << 1;
pub const TRANSACT_FLAG_NEXT_NF: u8 = 1 << 2;
pub const WITHDRAW_FLAG_UNWRAP_WSOL: u8 = 1 << 3;
pub const TRANSACT_FLAG_NEXT_BUNDLE: u8 = 1 << 4;
pub const TRANSACT_FLAG_NEXT_SIBLING: u8 = 1 << 5;
pub const TRANSACT_ALLOWED_FLAGS: u8 = TRANSACT_FLAG_NEXT_MEMO
    | TRANSACT_FLAG_NEXT_KEM
    | TRANSACT_FLAG_NEXT_NF
    | WITHDRAW_FLAG_UNWRAP_WSOL
    | TRANSACT_FLAG_NEXT_BUNDLE
    | TRANSACT_FLAG_NEXT_SIBLING;

/// `ExecViaEscrow` (`TAG_EXEC_VIA_ESCROW = 0x15`) flags:
/// - bit 0 (`0x01`): `EXEC_FLAG_NEXT_MEMO` rollover page supplied.
/// - bit 1 (`0x02`): `EXEC_FLAG_OUT_KEM_CAPSULE` (`1,120 B` X-Wing capsule for output slot 2).
/// - bit 2 (`0x04`): `EXEC_FLAG_NEXT_NF` rollover page supplied.
/// - bit 3 (`0x08`): `EXEC_FLAG_FEE_ON_OUTPUT`.
/// - bit 4 (`0x10`): `EXEC_FLAG_REFUND_LEFTOVER`.
/// - bit 5 (`0x20`): `EXEC_FLAG_ZERO_OUTPUT`.
/// - bit 6 (`0x40`): `EXEC_FLAG_NATIVE_SOL_IN`.
/// - bit 7 (`0x80`): `EXEC_FLAG_EXTENDED` (1-byte `ext_flags` follows `router_ix_len`).
pub const EXEC_FLAG_NEXT_MEMO: u8 = 1 << 0;
pub const EXEC_FLAG_OUT_KEM_CAPSULE: u8 = 1 << 1;
pub const EXEC_FLAG_NEXT_NF: u8 = 1 << 2;
pub const EXEC_FLAG_FEE_ON_OUTPUT: u8 = 1 << 3;
pub const EXEC_FLAG_REFUND_LEFTOVER: u8 = 1 << 4;
pub const EXEC_FLAG_ZERO_OUTPUT: u8 = 1 << 5;
pub const EXEC_FLAG_NATIVE_SOL_IN: u8 = 1 << 6;
pub const EXEC_FLAG_EXTENDED: u8 = 1 << 7;

/// `ExecViaEscrow` extended flags (`ext_flags`, requires `EXEC_FLAG_EXTENDED`):
/// - bit 0 (`0x01`): `EXEC_EXT_FLAG_NATIVE_SOL_OUT`
/// - bit 1 (`0x02`): `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`
/// - bit 2 (`0x04`): `EXEC_EXT_FLAG_NEXT_BUNDLE` rollover page supplied (NOT bound in `ctx_hash` — relayer-safe!)
/// - bit 3 (`0x08`): `EXEC_EXT_FLAG_NEXT_SIBLING` rollover page supplied (NOT bound in `ctx_hash`)
/// - bit 4 (`0x10`): `EXEC_EXT_FLAG_NEXT_KEM` rollover page supplied (requires `EXEC_FLAG_OUT_KEM_CAPSULE`, NOT bound in `ctx_hash`)
pub const EXEC_EXT_FLAG_NATIVE_SOL_OUT: u8 = 1 << 0;
pub const EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS: u8 = 1 << 1;
pub const EXEC_EXT_FLAG_NEXT_BUNDLE: u8 = 1 << 2;
pub const EXEC_EXT_FLAG_NEXT_SIBLING: u8 = 1 << 3;
pub const EXEC_EXT_FLAG_NEXT_KEM: u8 = 1 << 4;
pub const EXEC_EXT_ALLOWED_FLAGS: u8 = EXEC_EXT_FLAG_NATIVE_SOL_OUT
    | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS
    | EXEC_EXT_FLAG_NEXT_BUNDLE
    | EXEC_EXT_FLAG_NEXT_SIBLING
    | EXEC_EXT_FLAG_NEXT_KEM;
/// Only protocol-semantic bits of `ext_flags` are bound in `ctx_hash` so relayers can attach
/// rollover pages dynamically without invalidating the user's proof!
pub const EXEC_EXT_CTX_BOUND_MASK: u8 =
    EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS;

/// Maximum unrefunded `leftover_in` rounding dust swept into `vault_in_ata` when
/// `EXEC_FLAG_REFUND_LEFTOVER` is NOT set: `min(max(100, funded_in_delta * 10 / 10_000), funded_in_delta / 20)`
/// (`10 bps` with `100` base-unit floor, capped at `5%` for tiny 0-decimal mints).
pub const EXEC_MAX_DUST_SWEEP_BPS: u64 = 10;
pub const EXEC_MAX_DUST_SWEEP_ABS: u64 = 100;

/// `UpdatePool` (`TAG_UPDATE_POOL = 0x17`) sub-actions.
pub const UPDATE_POOL_PARAMS: u8 = 0;
pub const UPDATE_POOL_PROPOSE_AUTHORITY: u8 = 1;
pub const UPDATE_POOL_ACCEPT_AUTHORITY: u8 = 2;
pub const UPDATE_POOL_RENOUNCE_AUTHORITY: u8 = 3;
pub const UPDATE_POOL_SET_GUARDIAN: u8 = 4;
pub const UPDATE_POOL_SET_VAULT_GUARD: u8 = 5;
pub const UPDATE_POOL_SET_TIMELOCK_DELAY: u8 = 6;
pub const UPDATE_POOL_QUEUE_TIMELOCK: u8 = 7;
pub const UPDATE_POOL_CANCEL_TIMELOCK: u8 = 8;
pub const UPDATE_POOL_ROTATE_VK: u8 = 9;

/// Selective timelock pending action kinds stored in `PoolState.timelock_pending_kind`.
pub const TIMELOCK_KIND_NONE: u8 = 0;
pub const TIMELOCK_KIND_UNPAUSE: u8 = 1;
pub const TIMELOCK_KIND_LOOSEN_VAULT_GUARD: u8 = 2;
pub const TIMELOCK_KIND_REDUCE_DELAY: u8 = 3;
pub const TIMELOCK_KIND_ROTATE_VK: u8 = 4;
pub const TIMELOCK_KIND_SET_GUARDIAN: u8 = 5;
pub const TIMELOCK_KIND_ACCEPT_AUTHORITY: u8 = 6;
pub const TIMELOCK_KIND_RENOUNCE_AUTHORITY: u8 = 7;

/// Bundle kinds stamped into `MemoPage.metas` and opened in-circuit.
pub const BUNDLE_KIND_DEPOSIT: u8 = 0;
pub const BUNDLE_KIND_TRANSACT: u8 = 1;
pub const BUNDLE_KIND_EXEC: u8 = 2;

/// Memo metadata flag bits stamped on-chain into `MemoPage.metas[slot].flags`.
pub const MEMO_META_FLAG_DYNAMIC: u8 = 1 << 0;
pub const MEMO_META_FLAG_HAS_KEM: u8 = 1 << 1;
pub const MEMO_META_FLAG_HAS_SIBLING: u8 = 1 << 2;
pub const MEMO_META_FLAG_REFUND: u8 = 1 << 3;

/// Canonical `audren/pq1/*` domain tags (strictly separated from retired v1 `audren/v1/*`).
pub const ASSET_ID_DOMAIN: &[u8] = b"audren/pq1/asset";
pub const CTX_DOMAIN_TRANSACT: &[u8] = b"audren/pq1/ctx";
pub const CTX_DOMAIN_EXEC_VIA_ESCROW: &[u8] = b"audren/pq1/exec_ctx";
pub const CTX_DOMAIN_ROUTER_ACCOUNTS: &[u8] = b"audren/pq1/router_accs";
pub const KEM_ID_DOMAIN: &[u8] = b"audren/pq1/kem_id";
pub const SHA256_NODE_DOMAIN: &[u8] = b"audren/pq1/sha_node";
pub const CHECKPOINT_SEED_DOMAIN: &[u8] = b"audren/pq1/cp";
pub const TIMELOCK_ACTION_DOMAIN: &[u8] = b"audren/pq1/timelock";
pub const SOUNDNESS_CANARY_DOMAIN: &[u8] = b"audren/pq1/canary";
pub const XWING_NOTE_HKDF_SALT: &[u8] = b"audren/pq1/xwing-note";
pub const KDF_DOMAIN_VIEW_TAG: &[u8] = b"audren/pq1/vt";
pub const KDF_DOMAIN_MEMO_KEY: &[u8] = b"audren/pq1/key";
pub const KDF_DOMAIN_MEMO_NONCE: &[u8] = b"audren/pq1/nonce";
pub const KDF_DOMAIN_TWEAK: &[u8] = b"audren/pq1/tweak";
pub const KDF_DOMAIN_BLIND: &[u8] = b"audren/pq1/blind";
pub const KDF_DOMAIN_DYN_TWEAK: &[u8] = b"audren/pq1/dyn_tweak";
pub const KDF_DOMAIN_DYN_BLIND: &[u8] = b"audren/pq1/dyn_blind";
pub const KDF_DOMAIN_DYN_MASK: &[u8] = b"audren/pq1/dyn_mask";
pub const KDF_DOMAIN_REFUND_BLIND: &[u8] = b"audren/pq1/refund_blind";
pub const KDF_DOMAIN_REFUND_MASK_0: &[u8] = b"audren/pq1/refund_mask_0";
pub const KDF_DOMAIN_REFUND_MASK_1: &[u8] = b"audren/pq1/refund_mask_1";
pub const KDF_DOMAIN_REFUND_MASK_2: &[u8] = b"audren/pq1/refund_mask_2";
