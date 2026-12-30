//! `audren-core` — Zero-Dependency `#![no_std]` Single Source of Truth for **Audren** (`PROTOCOL_VERSION = 2`).
//!
//! Defines every canonical protocol constant shared verbatim across:
//! - On-chain sBPFv3 program (`program/`)
//! - `#![no_std]` CPI crate (`crates/audren-cpi/`)
//! - `SmallWood+GKR` prover, `O(1)` redundant forest, Depth-30 IMT, X-Wing & WOTS+ Spending Card (`crates/audren-stark-core/`, `crates/audren-prover/`)
//! - Rust, UniFFI, TypeScript (`@audren-xyz/sdk`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`) SDKs
//! - Codama & Anchor IDL generator (`idl/generate-idl.py`) and zero-drift CI verifier (`idl/verify-idl.py`)
//! - Standalone Zero-Indexer Gateway (`audren-xyz/gateway`)

#![no_std]
#![forbid(unsafe_code)]

// =============================================================================
// 1. Protocol Version, Forest & IMT Geometry
// =============================================================================

pub const PROTOCOL_VERSION: u8 = 2;
pub const PROTOCOL_VERSION_STR: &str = "2.0.0";

/// Canonical Audren Solana program ID (`AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`).
pub const DEFAULT_PROGRAM_ID_STR: &str = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
pub const DEFAULT_PROGRAM_ID: [u8; 32] = [
    140, 177, 233, 195, 58, 121, 12, 11, 164, 218, 173, 58, 109, 181, 220, 161,
    101, 123, 147, 195, 98, 231, 27, 142, 67, 140, 75, 119, 6, 185, 127, 137,
];

/// Genesis hashes (`getGenesisHash`). A pool stores the one of its cluster (`PoolConfig[256..288]`), and Spending Cards and
/// directory entries are bound to it, so nothing signed on one cluster is valid on another.
pub const CLUSTER_ID_MAINNET: [u8; 32] = [
    69, 41, 105, 152, 166, 248, 226, 167, 132, 219, 93, 159, 149, 225, 143, 194,
    63, 112, 68, 26, 16, 57, 68, 104, 1, 8, 152, 121, 176, 140, 126, 240,
];
pub const CLUSTER_ID_DEVNET: [u8; 32] = [
    206, 89, 219, 80, 128, 252, 44, 109, 59, 207, 124, 169, 7, 18, 211, 194,
    229, 230, 194, 143, 39, 240, 223, 187, 153, 83, 189, 176, 137, 76, 3, 171,
];

/// KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`.
pub const KB_P: u32 = 0x7f00_0001;
pub const MAX_NOTE_AMOUNT: u64 = u64::MAX;

/// `O(1)` `<= 1`-Hash Regular Redundant 4-ary `16 × 16` MASP Forest Geometry:
/// `212` sealed depth-11 subtrees (`4^11 = 4,194,304` notes each) + `44` active redundant peaks
/// = **`889,192,448` notes per epoch** (unbounded multi-epoch!).
pub const MERKLE_DEPTH_4ARY: usize = 11;
pub const FOREST_SUBTREES: usize = 256;
pub const FOREST_DIM: usize = 16;
pub const SUBTREE_CAPACITY: u32 = 1u32 << (2 * MERKLE_DEPTH_4ARY); // 4,194,304
pub const SEALED_SLOTS: usize = 212;
pub const ACTIVE_SLOT_BASE: usize = SEALED_SLOTS;
pub const ACTIVE_SLOTS: usize = MERKLE_DEPTH_4ARY * 4; // 44
pub const EPOCH_CAPACITY: u32 = SUBTREE_CAPACITY * (SEALED_SLOTS as u32); // 889,192,448
/// Canonical KoalaBear sentinel `< KB_P` strictly disjoint from all valid `global_pos ∈ [0, EPOCH_CAPACITY)`.
pub const UNOCCUPIED_BASE_POS: u32 = 1u32 << 30;

/// 64-shard, depth-30 SHA-256 indexed nullifier tree (no rent per spend): `2^30` nullifiers per shard, more than an epoch holds.
/// `shard = nullifier[0] & 63` (`imt_shard_of`).
pub const IMT_DEPTH: usize = 30;
pub const IMT_SHARDS: usize = 64;
pub const IMT_MAX_LEAVES_PER_SHARD: u32 = 1u32 << IMT_DEPTH;
/// Tree roots and claimed nullifiers a shard remembers. A witness stays usable while up to `IMT_RING - 1` other spends land in
/// its shard, less the nullifiers that already waited there when it was made.
pub const IMT_RING: usize = 32;

#[inline(always)]
pub const fn imt_shard_of(nullifier: &[u8; 32]) -> u8 {
    nullifier[0] & (IMT_SHARDS as u8 - 1)
}

/// Dual-Ring `RootHistory` capacities (`>= 168` appends guaranteed worst-case, up to `256` typical).
pub const HIST_OPS_CAP: usize = 256;
pub const HIST_MERGES_CAP: usize = 64;
pub const FOREST_UNDO_DELTA_LEN: usize = 148;

/// Supported Proof Suites (100% ZERO proximity-gap conjecture, Perfect-ZK SmallWood+GKR over verbatim Plonky3 `Poseidon2-KoalaBear-t32`):
/// - `SUITE_1IN_UNION` (`1`): 1-in/2-out zero-conjecture union bound (`eta = 26`, `sec_dec = 133.60b`, `sec_open = 127.47b` under `r = 0, s = 26, A = 48` bound; `125.99b` combined classical per-attempt union bound; single-TX verify `<= 1.4M CU`).
/// - `SUITE_2IN_UNION` (`3`): 2-in/2-out zero-conjecture direct payment, note merge & Mode 3 sum permission (`eta = 26`, `sec_dec = 133.60b`, `sec_open = 127.47b`; `126.07b` combined classical per-attempt union bound; 2-stage resumable verify via `ProofState` PDA).
pub const SUITE_1IN_UNION: u8 = 1;
pub const SUITE_2IN_UNION: u8 = 3;

/// Maximum router CPI accounts supported across `0x05`, `0x0D/0x0E`, and `0x12 CardSwap`.
pub const MAX_ROUTER_ACCOUNTS: usize = 64;

// =============================================================================
// 2. Canonical PDA Seeds (`audren_*`, 100% Disjoint)
// =============================================================================

pub const SEED_CFG: &[u8] = b"audren2_cfg";
pub const SEED_POOL: &[u8] = b"audren2_masp";
pub const SEED_HIST: &[u8] = b"audren2_hist";
pub const SEED_CKPT: &[u8] = b"audren2_ckpt";
pub const SEED_IMT: &[u8] = b"audren2_imt";
pub const SEED_VAULT: &[u8] = b"audren2_avlt";
pub const SEED_VAULT_AUTH: &[u8] = b"audren2_vauth";
pub const SEED_VAULT_ATA: &[u8] = b"audren2_vata";
pub const SEED_LEAF_PAGE: &[u8] = b"audren2_leaf";
pub const SEED_NF_PAGE: &[u8] = b"audren2_nfp";
pub const SEED_MEMO_PAGE: &[u8] = b"audren2_memo";
pub const SEED_CT_PAGE: &[u8] = b"audren2_ct";
pub const SEED_STEALTH_DIR: &[u8] = b"audren2_sdir";
pub const SEED_PROOF_BUF: &[u8] = b"audren2_pbuf";
pub const SEED_PROOF_STATE: &[u8] = b"audren2_pstate";
pub const SEED_ESCROW_AUTH: &[u8] = b"audren2_esca";
pub const SEED_DEFI_TICKET: &[u8] = b"audren2_dtkt";
pub const SEED_CARD: &[u8] = b"audren2_crd";
pub const SEED_CARD_ATA: &[u8] = b"audren2_crda";

// =============================================================================
// 3. Canonical 8-Byte Account Magics & Exact Byte Layouts (`<= 10,240 B`)
// =============================================================================

pub const MAGIC_CFG: [u8; 8] = *b"AUDRCFG2";
pub const MAGIC_IMT: [u8; 8] = *b"AUDRIMT2";
pub const MAGIC_POOL: [u8; 8] = *b"AUDRMSP2";
pub const MAGIC_HIST: [u8; 8] = *b"AUDRHST2";
pub const MAGIC_CKPT: [u8; 8] = *b"AUDRCKP2";
pub const MAGIC_PROOF_STATE: [u8; 8] = *b"AUDRPST2";
pub const MAGIC_LEAF: [u8; 8] = *b"AUDRLFP2";
pub const MAGIC_NF_PAGE: [u8; 8] = *b"AUDRNFP2";
pub const MAGIC_CARD: [u8; 8] = *b"AUDRCRD2";
pub const MAGIC_CARD_CLOSED: [u8; 8] = *b"AUDRCDC2";
pub const MAGIC_TKT: [u8; 8] = *b"AUDRTKT2";
pub const MAGIC_VAULT: [u8; 8] = *b"AUDRVLT2";
pub const MAGIC_DIR: [u8; 8] = *b"AUDRSDR2";
pub const MAGIC_CTP: [u8; 8] = *b"AUDRCTP2";
pub const MAGIC_CMP: [u8; 8] = *b"AUDRMEM2";
pub const MAGIC_PRF: [u8; 8] = *b"AUDRPBF2";

pub const POOL_CONFIG_SIZE: usize = 288;
pub const POOL_CFG_MEMO_HEAD_OFF: usize = 176;
pub const POOL_CFG_CT_HEAD_OFF: usize = 208;
pub const POOL_CFG_AUTH_MEMO_COUNT_OFF: usize = 240;
pub const POOL_CFG_AUTH_CT_COUNT_OFF: usize = 244;
pub const POOL_CFG_AUTH_VERSION_OFF: usize = 248;
pub const POOL_CFG_AUTH_VERSION_V1: u8 = 1;
pub const POOL_CFG_CLUSTER_ID_OFF: usize = 256;
pub const DOM_MEMO_CHAIN: &[u8] = b"AUDREN-MEMO-V1|";
pub const DOM_MAIL_CHAIN: &[u8] = b"AUDREN-MAIL-V1|";
pub const IMT_FRONTIER_OFF: usize = 64;
pub const IMT_ROOTS_OFF: usize = IMT_FRONTIER_OFF + IMT_DEPTH * 32; // 1,024
pub const IMT_LOG_OFF: usize = IMT_ROOTS_OFF + IMT_RING * 32; // 2,048
pub const IMT_SHARD_SIZE: usize = IMT_LOG_OFF + IMT_RING * 32; // 3,072 B
pub const MASP_POOL_HDR: usize = 64;
pub const MASP_ACT_BP_OFF: usize = 64;
pub const MASP_ROOTS_OFF: usize = 64 + ACTIVE_SLOTS * 4; // 240
pub const MASP_POOL_SIZE: usize = MASP_ROOTS_OFF + FOREST_SUBTREES * 32; // 8,432 B

pub const HIST_OPS_OFF: usize = 64;
pub const HIST_MERGES_OFF: usize = HIST_OPS_OFF + HIST_OPS_CAP * 2; // 576
pub const ROOT_HIST_SIZE: usize = HIST_MERGES_OFF + HIST_MERGES_CAP * FOREST_UNDO_DELTA_LEN; // 10,048 B

/// Compact Time-Pinned Active-Peaks `CheckpointRing` (`9,952 B <= 10,240 B`):
/// `6` active-peaks snapshots (`1,648 B` each = `64 B` hdr + `44 * 4 B` base_pos + `44 * 32 B` active roots).
pub const ACTIVE_CKPT_HDR: usize = 64;
pub const ACTIVE_CKPT_SIZE: usize = ACTIVE_CKPT_HDR + ACTIVE_SLOTS * 32 + ACTIVE_SLOTS * 4; // 1,648 B
pub const CKPT_RING_HDR: usize = 64;
pub const CKPT_RING_CAP: usize = 6;
pub const CHECKPOINT_RING_SIZE: usize = CKPT_RING_HDR + CKPT_RING_CAP * ACTIVE_CKPT_SIZE; // 9,952 B

/// Authenticated 2-Stage Resumable Verification `ProofState` PDA (`4,288 B`, 100% rent-refunded on TX B or close!).
pub const PROOF_STATE_SIZE: usize = 4_288;

pub const LEAF_PAGE_HDR: usize = 64;
pub const LEAF_PAGE_CAP: usize = 256;
pub const LEAF_PAGE_SIZE: usize = LEAF_PAGE_HDR + LEAF_PAGE_CAP * 32; // 8,256 B
pub const NF_PAGE_HDR: usize = 64;
pub const NF_PAGE_CAP: usize = 256;
pub const NF_PAGE_SIZE: usize = NF_PAGE_HDR + NF_PAGE_CAP * 32; // 8,256 B

pub const VIEW_TAG_LEN: usize = 3;
pub const INV_REF_LEN: usize = 11;
pub const SELF_BACKUP_LEN: usize = 55;
pub const CHANNEL_MEMO_LEN: usize = 55;
pub const DEFI_MEMO_LEN: usize = 55;
pub const COMPACT_MEMO_HDR: usize = 64;
pub const COMPACT_MEMO_ENTRY: usize = 64;
pub const COMPACT_MEMO_CAP: usize = 128;
pub const COMPACT_MEMO_PAGE_SIZE: usize = COMPACT_MEMO_HDR + COMPACT_MEMO_CAP * COMPACT_MEMO_ENTRY; // 8,256 B

pub const MEMO_FLAG_DEPOSIT_SB: u8 = 0;
pub const MEMO_FLAG_SPEND_CHG_SB: u8 = 1;
pub const MEMO_FLAG_DEFI_DST: u8 = 2;
pub const MEMO_FLAG_DEFI_REFUND: u8 = 3;
pub const MEMO_FLAG_CONTACT_CH: u8 = 4;

pub const KEM_MODE_XWING: u8 = 3;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const X25519_LEN: usize = 32;
pub const XWING_PK_LEN: usize = MLKEM768_EK_LEN + X25519_LEN; // 1,216 B
pub const XWING_CT_LEN: usize = MLKEM768_CT_LEN + X25519_LEN; // 1,120 B
pub const XWING_SS_LEN: usize = 32;
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// FIPS 203 §7.2 `EncapsulationKeyCheck` for ML-KEM-768:
/// verifies exact length `1,184 B` and that all `768` packed 12-bit coefficients in `[0..1152]`
/// satisfy `< 3329` (`q = 3329`), leaving the 32-byte seed `rho` (`[1152..1184]`) unconstrained.
/// Checks canonical encoding only; does not prove secret-key possession.
#[inline]
pub fn is_valid_mlkem768_pk(pk_m: &[u8]) -> bool {
    if pk_m.len() != MLKEM768_EK_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < 1_152 {
        let x = pk_m[i];
        let y = pk_m[i + 1];
        let z = pk_m[i + 2];
        let a = (x as u16) | (((y & 0x0f) as u16) << 8);
        let b = ((y >> 4) as u16) | ((z as u16) << 4);
        if a >= 3329 || b >= 3329 {
            return false;
        }
        i += 3;
    }
    true
}
pub const STEALTH_XWING_MAIL_LEN: usize = XWING_CT_LEN + VIEW_TAG_LEN + 27 + 16; // 1,166 B

/// `StealthDir[72]`: `KEM_MODE_XWING` while the entry can be paid, `DIR_REVOKED` for good once its owner switched it off.
pub const DIR_REVOKED: u8 = 0;
/// Ed25519 signature of the Solana owner over the directory text. Clients check it; the program only stores it.
pub const STEALTH_DIR_SIG_OFF: usize = 80;
pub const STEALTH_DIR_HDR: usize = STEALTH_DIR_SIG_OFF + 64; // 144
pub const STEALTH_DIR_SIZE: usize = STEALTH_DIR_HDR + XWING_PK_LEN; // 1,360 B

pub const CT_PAGE_HDR: usize = 48;
pub const CT_PAGE_SIZE: usize = 9_600;
pub const CT_REC_HDR: usize = 12;
pub const CT_REC_TOTAL: usize = CT_REC_HDR + STEALTH_XWING_MAIL_LEN; // 1,178 B
pub const CT_PAGE_CAP: usize = (CT_PAGE_SIZE - CT_PAGE_HDR) / CT_REC_TOTAL; // 8 mails/page

pub const ASSET_VAULT_SIZE: usize = 288;
/// `AssetVault[27]`: which attempt of `derive_asset_id` this vault uses. Above 0 only when a colliding mint took the ones before.
pub const VAULT_ATTEMPT_OFF: usize = 27;
pub const MAX_ASSET_ID_ATTEMPT: u8 = 3;
/// Encrypted card number, so that the owner finds the card again with only the wallet seed.
pub const CARD_HINT_LEN: usize = 16;
pub const CARD_ACCOUNT_SIZE: usize = 288 + CARD_HINT_LEN; // 304 B
pub const CARD_TOMBSTONE_SIZE: usize = 16;
pub const DEFI_TICKET_SALT_OFF: usize = 480;
pub const DEFI_TICKET_CANCEL_HASH_OFF: usize = 512;
pub const DEFI_TICKET_SIZE: usize = 544;
/// `cancel_hash = sha256(DOM_TICKET_CANCEL, cancel_key)`. Whoever knows `cancel_key` can end an open swap at any time.
pub const DOM_TICKET_CANCEL: &[u8] = b"AUDR-TKT-CANCEL|";
pub const DEFI_REC_LEN: usize = 146;
pub const PROOF_BUF_HDR: usize = 48;
pub const PROOF_ASM_CAP: usize = 32_768;

/// Asset kind discriminants stored in `AssetVault` and `CardAccount`.
pub const ASSET_NATIVE_SOL: u8 = 0;
pub const ASSET_SPL_TOKEN: u8 = 1;
pub const ASSET_TOKEN_2022: u8 = 2;

/// Governance pause states & timelock/guard bounds (`200 ms` Solana slot scale: `432,000` slots/day).
pub const PAUSE_LIVE: u8 = 0;
pub const PAUSE_SOFT: u8 = 1;
pub const PAUSE_HARD: u8 = 2;

pub const SLOTS_PER_DAY: u64 = 432_000;
pub const MAX_GUARD_SLOTS: u64 = SLOTS_PER_DAY * 30;
pub const MIN_GUARD_SINGLE: u64 = 1_000;
pub const MAX_GUARD_NET_OUTFLOW: u64 = u64::MAX / 4;
pub const MIN_TIMELOCK_SLOTS: u64 = 100;
pub const MAX_TIMELOCK_SLOTS: u64 = SLOTS_PER_DAY * 14;
pub const TIMELOCK_GRACE_SLOTS: u64 = SLOTS_PER_DAY;
pub const MAX_TICKET_EXPIRY_SLOTS: u64 = SLOTS_PER_DAY;
pub const MAX_PSTATE_TTL_SLOTS: u64 = 3_600;

// =============================================================================
// 4. Canonical Production Instruction Tags (`0x01..=0x17`, Fail-Closed)
// =============================================================================

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IxTag {
    InitMaspEpoch = 0x01,
    RegisterAssetVault = 0x02,
    DepositMasp = 0x03,
    SpendMasp = 0x04,
    ExecViaEscrowMasp = 0x05,
    RegisterStealthDir = 0x06,
    InitCiphertextPage = 0x07,
    InitCompactMemoPage = 0x08,
    WriteProofChunk = 0x09,
    CloseProofBuf = 0x0A,
    InitLeafPage = 0x0B,
    InitSpendingCard = 0x0C,
    OpenDefiEscrow = 0x0D,
    SettleDefiEscrow = 0x0E,
    CardPay = 0x0F,
    AdminControl = 0x10,
    CardReclaim = 0x11,
    CardSwap = 0x12,
    StartResumableSpend = 0x13,
    FinishResumableSpend = 0x14,
    CloseProofState = 0x15,
    PinCheckpoint = 0x16,
    FoldNullifiers = 0x17,
}

impl IxTag {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::InitMaspEpoch),
            0x02 => Some(Self::RegisterAssetVault),
            0x03 => Some(Self::DepositMasp),
            0x04 => Some(Self::SpendMasp),
            0x05 => Some(Self::ExecViaEscrowMasp),
            0x06 => Some(Self::RegisterStealthDir),
            0x07 => Some(Self::InitCiphertextPage),
            0x08 => Some(Self::InitCompactMemoPage),
            0x09 => Some(Self::WriteProofChunk),
            0x0A => Some(Self::CloseProofBuf),
            0x0B => Some(Self::InitLeafPage),
            0x0C => Some(Self::InitSpendingCard),
            0x0D => Some(Self::OpenDefiEscrow),
            0x0E => Some(Self::SettleDefiEscrow),
            0x0F => Some(Self::CardPay),
            0x10 => Some(Self::AdminControl),
            0x11 => Some(Self::CardReclaim),
            0x12 => Some(Self::CardSwap),
            0x13 => Some(Self::StartResumableSpend),
            0x14 => Some(Self::FinishResumableSpend),
            0x15 => Some(Self::CloseProofState),
            0x16 => Some(Self::PinCheckpoint),
            0x17 => Some(Self::FoldNullifiers),
            _ => None,
        }
    }
}

/// `0x03 DepositMasp` flags.
pub const DEP_FLAG_HAS_SB55: u8 = 0x01;
pub const DEP_FLAG_HAS_XWING: u8 = 0x02;
pub const DEP_FLAG_HAS_DEFI_DST: u8 = 0x04;
/// Payload length of `DEP_FLAG_HAS_DEFI_DST` memo bundle (`defi_nonce[12] + view_tag[3] + mask_16[16]`).
pub const DEP_DEFI_DST_MEMO_LEN: usize = 12 + VIEW_TAG_LEN + 16; // 31 B

/// `0x04 SpendMasp` & `0x13 StartResumableSpend` primary & extended flags.
pub const SPEND_FLAG_PROOF_IN_ACC: u8 = 0x01;
pub const SPEND_FLAG_HAS_CHG: u8 = 0x02;
pub const SPEND_FLAG_HAS_BOB: u8 = 0x04;
pub const SPEND_FLAG_HAS_SB55: u8 = 0x08;
pub const SPEND_FLAG_HAS_BOB_CH55: u8 = 0x10;
pub const SPEND_FLAG_HAS_BOB_XWING: u8 = 0x20;
pub const SPEND_FLAG_AUTO_CLOSE_PROOF: u8 = 0x40;
pub const SPEND_FLAG_BOUND_RELAYER: u8 = 0x80;

pub const SPEND_EXT_HAS_PUB_AMOUNT: u8 = 0x01;
pub const SPEND_EXT_HAS_RELAYER_FEE: u8 = 0x02;
pub const SPEND_EXT_HAS_TARGET_SEQ: u8 = 0x04;
pub const SPEND_EXT_HAS_MEMO_PAGE2: u8 = 0x08;
pub const SPEND_EXT_USE_CHECKPOINT: u8 = 0x10;
pub const SPEND_EXT_HAS_VALID_UNTIL: u8 = 0x20;

/// `0x14 FinishResumableSpend` flags.
pub const FINISH_FLAG_AUTO_CLOSE_PROOF: u8 = 0x01;
pub const FINISH_FLAG_HAS_MEMO_PAGE2: u8 = 0x02;

/// `0x05 ExecViaEscrowMasp` flags & extended flags.
pub const EXEC_FLAG_PROOF_IN_ACC: u8 = 0x01;
pub const EXEC_FLAG_HAS_CHG: u8 = 0x02;
pub const EXEC_FLAG_HAS_SB55: u8 = 0x04;
pub const EXEC_FLAG_PRIVATE_OUT: u8 = 0x08;
pub const EXEC_FLAG_AUTO_CLOSE_PROOF: u8 = 0x10;
pub const EXEC_FLAG_BOUND_RELAYER: u8 = 0x20;
pub const EXEC_FLAG_REFUND_LEFTOVER: u8 = 0x40;
pub const EXEC_FLAG_MEMO_PAGE2: u8 = 0x80;
pub const EXEC_EXT_USE_CHECKPOINT: u8 = 0x01;
pub const EXEC_EXT_HAS_VALID_UNTIL: u8 = 0x02;

/// `0x0D OpenDefiEscrow` flags.
pub const TKT_FLAG_PROOF_IN_ACC: u8 = 0x01;
pub const TKT_FLAG_HAS_CHG: u8 = 0x02;
pub const TKT_FLAG_HAS_SB55: u8 = 0x04;
pub const TKT_FLAG_REFUND_LEFTOVER: u8 = 0x08;
pub const TKT_FLAG_AUTO_CLOSE_PROOF: u8 = 0x10;
pub const TKT_FLAG_BOUND_RELAYER: u8 = 0x20;
pub const TKT_FLAG_USE_CHECKPOINT: u8 = 0x40;

/// `0x0F CardPay` & `0x12 CardSwap` flags.
pub const CARD_FLAG_CLOSE_CARD: u8 = 0x01;
pub const CARD_FLAG_BIND_PAYER: u8 = 0x02;
/// `0x12 CardSwap`-only flag: atomically re-shield exact post-transfer-fee swap proceeds directly into
/// Audren `MaspPool` (`dst_ata == dst_vault_ata`) with canonical `MEMO_FLAG_DEFI_DST = 2` recovery memo.
pub const CARD_FLAG_RE_SHIELD: u8 = 0x04;
/// Trailing payload length of `0x12 CardSwap` when `CARD_FLAG_RE_SHIELD` is set:
/// `n_router(1) + epoch(4) + owner_pk(32) + rho(32) + defi_nonce(12) + view_tag(3) + mask_16(16)`.
pub const CARD_RESHIELD_TAIL_LEN: usize = 1 + 4 + 32 + 32 + 12 + VIEW_TAG_LEN + 16; // 100 B

/// `0x10 AdminControl` actions & timelock sub-actions.
pub const ADMIN_INSTANT_PAUSE_TIGHTEN: u8 = 0;
pub const ADMIN_SCHEDULE_TIMELOCK: u8 = 1;
pub const ADMIN_EXECUTE_TIMELOCK: u8 = 2;
pub const ADMIN_ACCEPT_AUTHORITY: u8 = 3;
pub const ADMIN_CANCEL_TIMELOCK: u8 = 4;

pub const TL_SUB_SET_PAUSED: u8 = 0;
pub const TL_SUB_SET_MIN_CKPT_INTERVAL: u8 = 1;
pub const TL_SUB_SET_GUARDIAN: u8 = 2;
pub const TL_SUB_SET_PENDING_AUTHORITY: u8 = 3;
pub const TL_SUB_SET_VAULT_GUARD: u8 = 4;

// =============================================================================
// 5. Canonical Program Error Codes (`7101..=7151`)
// =============================================================================

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudrenError {
    BadInstruction = 7101,
    BadOwner = 7102,
    BadPda = 7103,
    BadMagic = 7104,
    EpochFull = 7105,
    BadHistory = 7106,
    DoubleSpend = 7109,
    BadNote = 7110,
    BadAmount = 7111,
    BadRecipient = 7112,
    InsufficientVault = 7113,
    BadProofLen = 7114,
    BadSuite = 7115,
    BadTokenAccount = 7119,
    ForbiddenToken2022Ext = 7120,
    UnderCredit = 7121,
    OutflowCapExceeded = 7122,
    SlippageExceeded = 7124,
    EscrowFirewall = 7125,
    MemoPageFull = 7126,
    PartialFillDisallowed = 7127,
    ValueOverflow = 7130,
    RelayerMismatch = 7131,
    FreezableMint = 7132,
    EpochMismatch = 7133,
    BadLeafPage = 7134,
    CardReplay = 7135,
    TicketExpired = 7136,
    Unauthorized = 7137,
    PoolPaused = 7138,
    TimelockNotReady = 7139,
    SuiteDisabled = 7140,
    BadImtWitness = 7141,
    BadMemoPage = 7142,
    CardReclaimTooEarly = 7143,
    TimelockExpired = 7144,
    VaultTvlCapExceeded = 7145,
    CheckpointTooSoon = 7146,
    BadCheckpoint = 7147,
    MissingDepositAttester = 7148,
    ProofStateMismatch = 7149,
    DirectoryEntryFinal = 7150,
    NullifierQueueFull = 7151,
}

impl AudrenError {
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            7101 => Some(Self::BadInstruction),
            7102 => Some(Self::BadOwner),
            7103 => Some(Self::BadPda),
            7104 => Some(Self::BadMagic),
            7105 => Some(Self::EpochFull),
            7106 => Some(Self::BadHistory),
            7109 => Some(Self::DoubleSpend),
            7110 => Some(Self::BadNote),
            7111 => Some(Self::BadAmount),
            7112 => Some(Self::BadRecipient),
            7113 => Some(Self::InsufficientVault),
            7114 => Some(Self::BadProofLen),
            7115 => Some(Self::BadSuite),
            7119 => Some(Self::BadTokenAccount),
            7120 => Some(Self::ForbiddenToken2022Ext),
            7121 => Some(Self::UnderCredit),
            7122 => Some(Self::OutflowCapExceeded),
            7124 => Some(Self::SlippageExceeded),
            7125 => Some(Self::EscrowFirewall),
            7126 => Some(Self::MemoPageFull),
            7127 => Some(Self::PartialFillDisallowed),
            7130 => Some(Self::ValueOverflow),
            7131 => Some(Self::RelayerMismatch),
            7132 => Some(Self::FreezableMint),
            7133 => Some(Self::EpochMismatch),
            7134 => Some(Self::BadLeafPage),
            7135 => Some(Self::CardReplay),
            7136 => Some(Self::TicketExpired),
            7137 => Some(Self::Unauthorized),
            7138 => Some(Self::PoolPaused),
            7139 => Some(Self::TimelockNotReady),
            7140 => Some(Self::SuiteDisabled),
            7141 => Some(Self::BadImtWitness),
            7142 => Some(Self::BadMemoPage),
            7143 => Some(Self::CardReclaimTooEarly),
            7144 => Some(Self::TimelockExpired),
            7145 => Some(Self::VaultTvlCapExceeded),
            7146 => Some(Self::CheckpointTooSoon),
            7147 => Some(Self::BadCheckpoint),
            7148 => Some(Self::MissingDepositAttester),
            7149 => Some(Self::ProofStateMismatch),
            7150 => Some(Self::DirectoryEntryFinal),
            7151 => Some(Self::NullifierQueueFull),
            _ => None,
        }
    }
}

// =============================================================================
// 6. Cryptographic Constants: 1,024-Tap WOTS+ Card & Bech32m Addresses / Keys
// =============================================================================

pub const CARD_TREE_HEIGHT: usize = 10;
pub const CARD_MAX_TAPS: u16 = 1u16 << CARD_TREE_HEIGHT; // 1,024 taps
pub const WOTS_N: usize = 16;
pub const WOTS_CHAINS: usize = 35; // 32 message nibbles + 3 checksum nibbles
pub const WOTS_SIG_LEN: usize = WOTS_CHAINS * WOTS_N; // 560 B
pub const CARD_PROOF_LEN: usize = 16 + WOTS_SIG_LEN + CARD_TREE_HEIGHT * 32; // 896 B
pub const CARD_RECLAIM_SIG_LEN: usize = 16 + WOTS_SIG_LEN; // 576 B
/// `0x11 CardReclaim` `mode = 2` (sweep SOL from a closed card to its `reclaim_dest`) instruction length:
/// `[0x11, 2, card_bump(1), asset_kind(1), card_id(32), mint(32), wots_root(32), recovery_root(32), inactivity_slots(8), cluster_id(32), hint(16)]`.
pub const CARD_SWEEP_CLOSED_LEN: usize = 188;

/// Bech32m address & viewing-key HRPs & version byte (`0x02`).
pub const HRP_ADDRESS_COMPACT: &str = "aud";
pub const HRP_ADDRESS_FULL: &str = "audpq";
pub const HRP_BEARER: &str = "audb";
pub const HRP_FVK: &str = "audfvk";
pub const HRP_IVK: &str = "audivk";
pub const ADDRESS_PAYLOAD_VERSION: u8 = 0x02;

// =============================================================================
// 7. Well-Known Solana Program / Mint IDs & Tight Compute Budgets
// =============================================================================

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
pub const BPF_LOADER_UPGRADEABLE_ID: [u8; 32] = [
    0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0, 0xe2, 0x10, 0x15, 0x3e, 0xf7, 0x63, 0xae, 0x2b,
    0x00, 0xc2, 0xb9, 0x3d, 0x16, 0xc1, 0x24, 0xd2, 0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80, 0x00, 0x00,
];
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172,
    28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
pub const TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218,
    182, 26, 252, 77, 131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];
pub const ASSOCIATED_TOKEN_PROGRAM_ID: [u8; 32] = [
    140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131,
    11, 90, 19, 153, 218, 255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89,
];
pub const WSOL_MINT: [u8; 32] = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53,
    218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];

/// Jupiter CPI excluded DEXes synced verbatim across Rust, TypeScript, and Web.
pub const JUPITER_CPI_EXCLUDED_DEXES: &[&str] = &[
    "SolFi",
    "SolFi V2",
    "Obric V2",
    "ZeroFi",
    "TesseraV",
    "HumidiFi",
    "GoonFi",
    "BisonFi",
    "AlphaQ",
    "Manifest",
    "Kipseli",
];

pub const CU_LIMIT_INIT_EPOCH: u32 = 90_000;
pub const CU_LIMIT_REGISTER_VAULT: u32 = 80_000;
pub const CU_LIMIT_DEPOSIT: u32 = 120_000;
pub const CU_LIMIT_INIT_PAGE: u32 = 30_000;
/// For each witness of a `0x17 FoldNullifiers` (its first one at tree depth 30 costs about 22,000 CU).
pub const CU_LIMIT_FOLD_NULLIFIERS: u32 = 25_000;
pub const CU_LIMIT_UPLOAD_CHUNK: u32 = 20_000;
pub const CU_LIMIT_SPEND_UNION: u32 = 1_380_000;
pub const CU_LIMIT_START_RESUMABLE: u32 = 1_300_000;
pub const CU_LIMIT_FINISH_RESUMABLE: u32 = 950_000;
pub const CU_LIMIT_PIN_CHECKPOINT: u32 = 25_000;
pub const CU_LIMIT_EXEC_ESCROW_MAX: u32 = 1_400_000;
pub const CU_LIMIT_OPEN_TICKET: u32 = 1_390_000;
pub const CU_LIMIT_SETTLE_TICKET_MAX: u32 = 1_400_000;
pub const CU_LIMIT_REGISTER_STEALTH_DIR: u32 = 40_000;
pub const CU_LIMIT_INIT_CARD: u32 = 60_000;
pub const CU_LIMIT_CARD_PAY: u32 = 90_000;
pub const CU_LIMIT_CARD_RECLAIM: u32 = 90_000;
pub const CU_LIMIT_CARD_SWAP_BASE: u32 = 120_000;
/// Compute budget overhead (excluding router CPI CU) for `0x12 CardSwap` with `CARD_FLAG_RE_SHIELD = 0x04`
/// (empirically measured up to 137,976 CU across 600 runs including MASP append + dynamic memo + close).
pub const CU_LIMIT_CARD_SWAP_RESHLD: u32 = 180_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_sizes_exact_and_within_cpi_cap() {
        assert_eq!(MASP_POOL_SIZE, 8_432);
        assert_eq!(ROOT_HIST_SIZE, 10_048);
        assert_eq!(CHECKPOINT_RING_SIZE, 9_952);
        assert_eq!(PROOF_STATE_SIZE, 4_288);
        assert_eq!(ASSET_VAULT_SIZE, 288);
        assert_eq!(LEAF_PAGE_SIZE, 8_256);
        assert_eq!(COMPACT_MEMO_PAGE_SIZE, 8_256);
        assert_eq!(CT_PAGE_SIZE, 9_600);
        assert_eq!(STEALTH_DIR_SIZE, 1_360);
        assert_eq!(IMT_SHARD_SIZE, 3_072);
        assert_eq!(IMT_LOG_OFF + IMT_RING * 32, IMT_SHARD_SIZE);
        assert_eq!(POOL_CONFIG_SIZE, POOL_CFG_CLUSTER_ID_OFF + 32);
        assert_eq!(CARD_ACCOUNT_SIZE, 304);
        assert_eq!(DEFI_TICKET_SIZE, 544);
        assert_eq!(STEALTH_XWING_MAIL_LEN, 1_166);
        const { assert!(MASP_POOL_SIZE <= 10_240) };
        const { assert!(ROOT_HIST_SIZE <= 10_240) };
        const { assert!(CHECKPOINT_RING_SIZE <= 10_240) };
        const { assert!(PROOF_STATE_SIZE <= 10_240) };
        const { assert!(LEAF_PAGE_SIZE <= 10_240) };
        const { assert!(COMPACT_MEMO_PAGE_SIZE <= 10_240) };
        const { assert!(CT_PAGE_SIZE <= 10_240) };
        assert_eq!(EPOCH_CAPACITY, 889_192_448);
        assert_eq!(IMT_MAX_LEAVES_PER_SHARD, 1_073_741_824);
        const { assert!(IMT_MAX_LEAVES_PER_SHARD > EPOCH_CAPACITY) };
    }

    #[test]
    fn instruction_tags_contiguous_and_fail_closed() {
        assert!(IxTag::from_u8(0x00).is_none());
        for tag in 0x01..=0x17u8 {
            let parsed = IxTag::from_u8(tag).expect("valid Audren tag");
            assert_eq!(parsed as u8, tag);
        }
        for tag in 0x18..=0xFFu8 {
            assert!(IxTag::from_u8(tag).is_none());
        }
    }

    #[test]
    fn error_codes_roundtrip() {
        let all = [
            AudrenError::BadInstruction,
            AudrenError::BadOwner,
            AudrenError::BadPda,
            AudrenError::BadMagic,
            AudrenError::EpochFull,
            AudrenError::BadHistory,
            AudrenError::DoubleSpend,
            AudrenError::BadNote,
            AudrenError::BadAmount,
            AudrenError::BadRecipient,
            AudrenError::InsufficientVault,
            AudrenError::BadProofLen,
            AudrenError::BadSuite,
            AudrenError::BadTokenAccount,
            AudrenError::ForbiddenToken2022Ext,
            AudrenError::UnderCredit,
            AudrenError::OutflowCapExceeded,
            AudrenError::SlippageExceeded,
            AudrenError::EscrowFirewall,
            AudrenError::MemoPageFull,
            AudrenError::PartialFillDisallowed,
            AudrenError::ValueOverflow,
            AudrenError::RelayerMismatch,
            AudrenError::FreezableMint,
            AudrenError::EpochMismatch,
            AudrenError::BadLeafPage,
            AudrenError::CardReplay,
            AudrenError::TicketExpired,
            AudrenError::Unauthorized,
            AudrenError::PoolPaused,
            AudrenError::TimelockNotReady,
            AudrenError::SuiteDisabled,
            AudrenError::BadImtWitness,
            AudrenError::BadMemoPage,
            AudrenError::CardReclaimTooEarly,
            AudrenError::TimelockExpired,
            AudrenError::VaultTvlCapExceeded,
            AudrenError::CheckpointTooSoon,
            AudrenError::BadCheckpoint,
            AudrenError::MissingDepositAttester,
            AudrenError::ProofStateMismatch,
            AudrenError::DirectoryEntryFinal,
            AudrenError::NullifierQueueFull,
        ];
        for e in all {
            assert_eq!(AudrenError::from_u32(e.code()), Some(e));
        }
        assert!(AudrenError::from_u32(7100).is_none());
        assert!(AudrenError::from_u32(7152).is_none());
    }
}
