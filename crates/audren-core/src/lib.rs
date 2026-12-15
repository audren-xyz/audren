//! `audren-core` — Zero-Dependency `#![no_std]` Single Source of Truth for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Defines EVERY canonical protocol constant shared verbatim across:
//! - On-chain sBPFv3 program (`program/`)
//! - `#![no_std]` CPI crate (`crates/audren-cpi/`)
//! - `SmallWood+GKR` prover & WASM (`crates/audren-stark-core/`, `crates/audren-prover/`)
//! - Rust, UniFFI, TypeScript (`@audren-xyz/sdk`), Swift (`AudrenSDK`), and Kotlin (`xyz.audren.sdk`) SDKs
//! - Codama & Anchor IDL generator (`idl/generate-idl.py`) and zero-drift CI verifier (`idl/verify-idl.py`)
//! - Standalone Zero-Indexer Gateway (`audren-xyz/gateway`)

#![no_std]
#![forbid(unsafe_code)]

// =============================================================================
// 1. Protocol Version, Tree Geometry & Capacity Constants
// =============================================================================

pub const PROTOCOL_VERSION: u8 = 1;
pub const PROTOCOL_VERSION_STR: &str = "1.0.0";

/// Canonical Audren Solana program ID (`AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De`).
pub const DEFAULT_PROGRAM_ID_STR: &str = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
pub const DEFAULT_PROGRAM_ID: [u8; 32] = [
    140, 177, 172, 135, 56, 245, 140, 170, 42, 214, 134, 124, 149, 149, 141, 135,
    54, 241, 233, 132, 9, 213, 102, 58, 29, 18, 204, 122, 135, 187, 0, 245,
];

/// Commitment Merkle tree depth: `2^31 = 2,147,483,648` leaves = `536,870,912` 4-leaf bundles
/// (`14.7 years` at `100,000` Vault ops/day; fits in `95 <= 96` packed `Poseidon2-KB` GKR lanes!).
pub const TREE_DEPTH: usize = 31;
pub const BUNDLE_LEAVES: usize = 4;
pub const MAX_BUNDLES: u64 = 1u64 << (TREE_DEPTH - 2); // 536,870,912 bundles

/// Indexed Nullifier Merkle Tree (IMT) depth: `2^30 = 1,073,741,824` nullifiers = `536,870,912`
/// 2-input spends (exact 1-to-1 match with `MAX_BUNDLES`, ZERO `NullifierPDA`s!).
pub const IMT_DEPTH: usize = 30;
pub const MAX_NULLIFIERS: u64 = 1u64 << IMT_DEPTH;
/// Serialized IMT non-membership witness: `low_idx(8) + low_val(32) + low_next_val(32) + low_next_idx(8) + 30*32`.
pub const IMT_WITNESS_LEN: usize = 8 + 32 + 32 + 8 + IMT_DEPTH * 32; // 1,040 B

/// Two-tier `10.94-min` `GlobalRootHistory` (64 hot slots + 128 mature buckets * 24 slots @ 4.68 slots/s).
pub const HOT_RING_CAP: usize = 64;
pub const MATURE_RING_CAP: usize = 128;
pub const MATURE_BUCKET_SLOTS: u64 = 24;
/// `VerifyTicket` validity window (~64 seconds at live 4.68 slots/s).
pub const TICKET_EXPIRY_SLOTS: u64 = 300;
/// Number of sharded DeFi escrow custody PDAs (`0..16`).
pub const NUM_ESCROW_SHARDS: u8 = 16;
/// Rolling window duration (slots) for per-mint `VaultGuard` outflow limits.
pub const VAULT_GUARD_WINDOW_SLOTS: u64 = 150;
/// Maximum relayer tip allowed on `0x16 EmergencySweepCard` (`0.00001 SOL`).
pub const MAX_EMERGENCY_RELAYER_TIP: u64 = 10_000;

// =============================================================================
// 2. Canonical PDA Seeds (`audren_*`)
// =============================================================================

pub const SEED_POOL: &[u8] = b"audren_pool";
pub const SEED_LEDGER: &[u8] = b"audren_ledger";
pub const SEED_KEM: &[u8] = b"audren_kem";
pub const SEED_GUARD: &[u8] = b"audren_guard";
pub const SEED_KEM_KEY: &[u8] = b"audren_kem_key";
pub const SEED_CARD: &[u8] = b"audren_card";
pub const SEED_TICKET: &[u8] = b"audren_ticket";
pub const SEED_VAULT: &[u8] = b"audren_vault";
pub const SEED_ESCROW: &[u8] = b"audren_escrow";
pub const SEED_UNWRAP: &[u8] = b"audren_unwrap";
pub const SEED_SOL_SINK: &[u8] = b"audren_sink";
pub const SEED_DRAIN: &[u8] = b"audren_drain";

// =============================================================================
// 3. Canonical 8-Byte Account Magics & Exact Byte Layouts (`<= 10,240 B`)
// =============================================================================

pub const MAGIC_POOL: [u8; 8] = *b"AUDRPOOL";
pub const MAGIC_LEDGER: [u8; 8] = *b"AUDRLEDG";
pub const MAGIC_KEM_PAGE: [u8; 8] = *b"AUDRKEMP";
pub const MAGIC_GUARD: [u8; 8] = *b"AUDRGRD0";
pub const MAGIC_KEM_REG: [u8; 8] = *b"AUDRKREG";
pub const MAGIC_CARD: [u8; 8] = *b"AUDRCARD";
pub const MAGIC_PROOF_BUF: [u8; 8] = *b"AUDRPBUF";
pub const MAGIC_COMMIT_BUF: [u8; 8] = *b"AUDRCBUF";
pub const MAGIC_TICKET: [u8; 8] = *b"AUDRTCKT";

/// `PoolState` exact byte offsets (`8,384 B`, naturally aligned, `<= 10,240 B` CPI allocation limit).
pub const POOL_OFF_MAGIC: usize = 0;               // [0..8]
pub const POOL_OFF_VERSION: usize = 8;             // [8]
pub const POOL_OFF_POOL_BUMP: usize = 9;           // [9]
pub const POOL_OFF_VAULT_BUMP: usize = 10;         // [10]
pub const POOL_OFF_DRAIN_BUMP: usize = 11;         // [11]
pub const POOL_OFF_SINK_BUMP: usize = 12;          // [12]
pub const POOL_OFF_PAUSED: usize = 13;             // [13]
pub const POOL_OFF_TL_KIND: usize = 14;            // [14]
pub const POOL_OFF_NEXT_BUNDLE: usize = 16;        // [16..24] u64
pub const POOL_OFF_CM_ROOT: usize = 24;            // [24..56] [u8; 32]
pub const POOL_OFF_HOT_HEAD: usize = 56;           // [56..60] u32
pub const POOL_OFF_MATURE_HEAD: usize = 60;        // [60..64] u32
pub const POOL_OFF_MATURE_BUCKET: usize = 64;      // [64..72] u64
pub const POOL_OFF_NF_ROOT: usize = 72;            // [72..104] [u8; 32]
pub const POOL_OFF_NF_NEXT: usize = 104;           // [104..112] u64
pub const POOL_OFF_LEDGER_SEQ: usize = 112;        // [112..116] u32
pub const POOL_OFF_KEM_SEQ: usize = 116;           // [116..120] u32
pub const POOL_OFF_ACTIVE_GUARDS: usize = 120;     // [120..124] u32
pub const POOL_OFF_AUTHORITY: usize = 128;         // [128..160] [u8; 32]
pub const POOL_OFF_PENDING_AUTH: usize = 160;      // [160..192] [u8; 32]
pub const POOL_OFF_GUARDIAN: usize = 192;          // [192..224] [u8; 32]
pub const POOL_OFF_AUTH_EPOCH: usize = 224;        // [224..232] u64
pub const POOL_OFF_GUARDIAN_EPOCH: usize = 232;    // [232..240] u64
pub const POOL_OFF_TL_DELAY: usize = 240;          // [240..248] u64
pub const POOL_OFF_TL_ETA: usize = 248;            // [248..256] u64
pub const POOL_OFF_TL_HASH: usize = 256;           // [256..288] [u8; 32]
pub const POOL_OFF_CM_FRONTIER: usize = 288;       // [288..1280] 31 * 32 = 992 B
pub const POOL_OFF_NF_FRONTIER: usize = 1280;      // [1280..2240] 30 * 32 = 960 B
pub const POOL_OFF_HOT_RING: usize = 2240;         // [2240..4288] 64 * 32 = 2,048 B
pub const POOL_OFF_MATURE_RING: usize = 4288;      // [4288..8384] 128 * 32 = 4,096 B
pub const POOL_LEN: usize = 8384;

/// `CompactLedgerPage` & `KemPage` (`10,240 B` CPI max, `16 B` header).
pub const PAGE_LEN: usize = 10_240;
pub const PAGE_HDR_LEN: usize = 16; // [0..8] magic, [8..12] seq: u32, [12..16] cursor: u32
/// Threshold (75% of payload = 7,668 B) at which permissionless `0x03 OpenPage(seq + 1)` unlocks.
pub const PAGE_PREOPEN_CURSOR_THRESHOLD: usize = PAGE_HDR_LEN + ((PAGE_LEN - PAGE_HDR_LEN) * 3) / 4;

/// Ultra-compact `gMA` memos with 24-bit (`3 B`) view tags (`< 0.1` candidate avg at `100,000` contacts!).
pub const VIEW_TAG_LEN: usize = 3;
pub const COMPACT_DEP_MEMO_LEN: usize = 21; // 3B vt + 8B dep_nonce + 8B enc_amt + 2B enc_mtag
pub const COMPACT_TX_MEMO_LEN: usize = 13;  // 3B vt + 8B enc_amt + 2B enc_mtag (`eph`/`raw_blind` from `nf0`)

/// Framed `CompactLedgerPage` record kinds & unframed payload byte sizes.
pub const LEDGER_KIND_DEPOSIT: u8 = 1;
pub const LEDGER_KIND_TRANSACT: u8 = 2;
pub const LEDGER_KIND_EXIT: u8 = 3;

pub const LEDGER_REC_DEPOSIT_LEN: usize = 1 + 32 + COMPACT_DEP_MEMO_LEN; // 54 B (56 B framed; 182/page!)
pub const LEDGER_REC_TX_1OUT_LEN: usize = 2 + 64 + 32 + COMPACT_TX_MEMO_LEN; // 111 B
pub const LEDGER_REC_TX_2OUT_LEN: usize = 2 + 64 + 64 + 2 * COMPACT_TX_MEMO_LEN; // 156 B (158 B framed; 64/page!)
pub const LEDGER_REC_TX_3OUT_LEN: usize = 2 + 64 + 96 + 3 * COMPACT_TX_MEMO_LEN; // 201 B (203 B framed; 50/page!)
pub const LEDGER_REC_EXIT_LEN: usize = 1 + 64; // 65 B (67 B framed; 152/page!)

/// `KemPage` record: `8 B bidx + 1 B slot + 1,120 B X-Wing ct = 1,129 B` (`1,131 B` framed; `9`/page).
pub const KEM_ENTRY_LEN: usize = 9 + XWING_CT_LEN;

/// Auxiliary account byte sizes.
pub const GUARD_LEN: usize = 48; // [0..8] magic, [8] bump, [16..24] max_single, [24..32] win_cap, [32..40] win_used, [40..48] win_slot
pub const KEM_REG_LEN: usize = 8 + XWING_PK_LEN; // 1,224 B
pub const CARD_LEN: usize = 128;
pub const POOLED_BUF_HDR_LEN: usize = 48;
pub const MAX_COMMIT_CHUNKS: usize = 12;
pub const COMMIT_BUF_HDR_LEN: usize = 48 + MAX_COMMIT_CHUNKS * 32; // 432 B
pub const PUB_INPUT_LEN: usize = 272;
pub const TICKET_LEN: usize = 360; // [0..8] magic, [8..40] owner, [40..48] expiry, [48..80] auth_exec, [80..352] pub_inputs(272)

// =============================================================================
// 4. Clean-Slate Production Instruction Tags (`0x01..=0x16`, Fail-Closed)
// =============================================================================

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IxTag {
    InitPool = 0x01,
    Deposit = 0x02,
    OpenPage = 0x03,
    InitOrResetBuf = 0x04,
    WriteChunk = 0x05,
    InitCommittedBuf = 0x06,
    WriteCommittedChunk = 0x07,
    VerifyAndMintTicket = 0x08,
    Transact = 0x09,
    ExecViaEscrow = 0x0A,
    Exit = 0x0B,
    CloseProofBuf = 0x0C,
    CloseTicket = 0x0D,
    RegisterKemKey = 0x0E,
    InitVaultGuard = 0x0F,
    SetPaused = 0x10,
    UpdatePool = 0x11,
    InitCard = 0x12,
    CardPay = 0x13,
    CardSwap = 0x14,
    CardSweepClose = 0x15,
    EmergencySweepCard = 0x16,
}

impl IxTag {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::InitPool),
            0x02 => Some(Self::Deposit),
            0x03 => Some(Self::OpenPage),
            0x04 => Some(Self::InitOrResetBuf),
            0x05 => Some(Self::WriteChunk),
            0x06 => Some(Self::InitCommittedBuf),
            0x07 => Some(Self::WriteCommittedChunk),
            0x08 => Some(Self::VerifyAndMintTicket),
            0x09 => Some(Self::Transact),
            0x0A => Some(Self::ExecViaEscrow),
            0x0B => Some(Self::Exit),
            0x0C => Some(Self::CloseProofBuf),
            0x0D => Some(Self::CloseTicket),
            0x0E => Some(Self::RegisterKemKey),
            0x0F => Some(Self::InitVaultGuard),
            0x10 => Some(Self::SetPaused),
            0x11 => Some(Self::UpdatePool),
            0x12 => Some(Self::InitCard),
            0x13 => Some(Self::CardPay),
            0x14 => Some(Self::CardSwap),
            0x15 => Some(Self::CardSweepClose),
            0x16 => Some(Self::EmergencySweepCard),
            _ => None,
        }
    }
}

/// `0x02 Deposit` flags.
pub const DEP_FLAG_NATIVE_SOL: u8 = 0x01;
pub const DEP_FLAG_NEXT_LEDGER: u8 = 0x02;
pub const DEP_FLAG_HAS_KEM: u8 = 0x04;
pub const DEP_FLAG_NEXT_KEM: u8 = 0x08;
pub const DEP_FLAG_SEPARATE_RENT_PAYER: u8 = 0x10;
pub const DEP_FLAG_DYNAMIC_MEMO: u8 = 0x20;
pub const DEP_FLAG_TOKEN_2022: u8 = 0x40;

/// `0x03 OpenPage` kind byte.
pub const OPEN_PAGE_LEDGER: u8 = 0;
pub const OPEN_PAGE_KEM: u8 = 1;

/// `0x08 VerifyAndMintTicket` & `0x09 Transact` / `0x0B Exit` flags.
pub const FLAG_KEEP_BUFFER_OPEN: u8 = 0x80;
pub const VERIFY_FLAG_HAS_AUX: u8 = 0x40;

pub const TX_FLAG_NEXT_LEDGER: u8 = 0x01;
pub const TX_FLAG_NEXT_KEM: u8 = 0x02;
pub const TX_FLAG_HAS_FEE: u8 = 0x04;
pub const TX_FLAG_TOKEN_2022_FEE: u8 = 0x08;

pub const EXIT_FLAG_HAS_FEE: u8 = 0x08;
pub const EXIT_FLAG_NEXT_LEDGER: u8 = 0x10;
pub const EXIT_FLAG_TOKEN_2022: u8 = 0x20;
pub const EXIT_FLAG_UNWRAP_SOL: u8 = 0x40;

/// `0x0A ExecViaEscrow` flags (all 7 DeFi modes + rollover).
pub const ESCROW_FLAG_IS_PUBLIC_OUT: u8 = 0x01;
pub const ESCROW_FLAG_OUT_KEM_CAPSULE: u8 = 0x02;
pub const ESCROW_FLAG_HAS_FEE: u8 = 0x04;
pub const ESCROW_FLAG_FEE_ON_OUTPUT: u8 = 0x08;
pub const ESCROW_FLAG_REFUND_LEFTOVER: u8 = 0x10;
pub const ESCROW_FLAG_ZERO_OUTPUT: u8 = 0x20;
pub const ESCROW_FLAG_NATIVE_SOL_IN: u8 = 0x40;
pub const ESCROW_FLAG_NATIVE_SOL_OUT: u8 = 0x80;
/// Secondary `0x0A` rollover flags byte (`flags2`).
pub const ESCROW_FLAG2_NEXT_LEDGER: u8 = 0x01;
pub const ESCROW_FLAG2_NEXT_KEM: u8 = 0x02;
pub const ESCROW_FLAG2_KEEP_BUF_OPEN: u8 = 0x80;

/// Governance pause states & `0x11 UpdatePool` actions.
pub const PAUSE_OPEN: u8 = 0;
pub const PAUSE_SOFT: u8 = 1;
pub const PAUSE_HARD_FREEZE: u8 = 2;

pub const TL_NONE: u8 = 0;
pub const TL_UNPAUSE: u8 = 1;
pub const TL_LOOSEN_GUARD: u8 = 2;
pub const TL_REDUCE_DELAY: u8 = 3;
pub const TL_SET_GUARDIAN: u8 = 4;
pub const TL_ACCEPT_AUTH: u8 = 5;
pub const TL_RENOUNCE_AUTH: u8 = 6;

pub const UPDATE_PROPOSE_AUTHORITY: u8 = 1;
pub const UPDATE_ACCEPT_AUTHORITY: u8 = 2;
pub const UPDATE_RENOUNCE_AUTHORITY: u8 = 3;
pub const UPDATE_SET_GUARDIAN: u8 = 4;
pub const UPDATE_SET_VAULT_GUARD: u8 = 5;
pub const UPDATE_SET_TIMELOCK_DELAY: u8 = 6;
pub const UPDATE_QUEUE_TIMELOCK: u8 = 7;
pub const UPDATE_CANCEL_TIMELOCK: u8 = 8;

// =============================================================================
// 5. Canonical Error Codes (`7000..=7049`)
// =============================================================================

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudrenError {
    InvalidInstruction = 7000,
    Unauthorized = 7001,
    InvalidAccountOrData = 7002,
    InvalidPublicInputs = 7010,
    ProofVerifyFailed = 7011,
    RootNotFound = 7020,
    NullifierAlreadySpent = 7021,
    InvalidImtWitness = 7022,
    TreeFull = 7023,
    InvalidTicket = 7030,
    TicketExpired = 7031,
    ChunkHashMismatch = 7032,
    ChunkDuplicate = 7033,
    ContextHashMismatch = 7034,
    SlippageOrDustViolation = 7035,
    UnsupportedMintOrAliasing = 7036,
    VaultGuardRequiredOrExceeded = 7037,
    PageRolloverAccountRequired = 7038,
    PageNotReadyToPreopen = 7039,
    PoolPaused = 7040,
    TimelockNotReady = 7041,
    ActiveGuardsBlockRenounce = 7042,
    InvalidLmsSignature = 7045,
    LmsIndexReplayed = 7046,
    InvalidRecoveryPreimage = 7047,
}

impl AudrenError {
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            7000 => Some(Self::InvalidInstruction),
            7001 => Some(Self::Unauthorized),
            7002 => Some(Self::InvalidAccountOrData),
            7010 => Some(Self::InvalidPublicInputs),
            7011 => Some(Self::ProofVerifyFailed),
            7020 => Some(Self::RootNotFound),
            7021 => Some(Self::NullifierAlreadySpent),
            7022 => Some(Self::InvalidImtWitness),
            7023 => Some(Self::TreeFull),
            7030 => Some(Self::InvalidTicket),
            7031 => Some(Self::TicketExpired),
            7032 => Some(Self::ChunkHashMismatch),
            7033 => Some(Self::ChunkDuplicate),
            7034 => Some(Self::ContextHashMismatch),
            7035 => Some(Self::SlippageOrDustViolation),
            7036 => Some(Self::UnsupportedMintOrAliasing),
            7037 => Some(Self::VaultGuardRequiredOrExceeded),
            7038 => Some(Self::PageRolloverAccountRequired),
            7039 => Some(Self::PageNotReadyToPreopen),
            7040 => Some(Self::PoolPaused),
            7041 => Some(Self::TimelockNotReady),
            7042 => Some(Self::ActiveGuardsBlockRenounce),
            7045 => Some(Self::InvalidLmsSignature),
            7046 => Some(Self::LmsIndexReplayed),
            7047 => Some(Self::InvalidRecoveryPreimage),
            _ => None,
        }
    }
}

// =============================================================================
// 6. Cryptographic Constants: X-Wing, RFC 8554 LMS_H10, Domain Separators & Addresses
// =============================================================================

pub const XWING_PK_LEN: usize = 1216;
pub const XWING_CT_LEN: usize = 1120;
pub const XWING_SS_LEN: usize = 32;
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Exact RFC 8554 / NIST SP 800-208 `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` parameters.
pub const LMOTS_TYPE_SHA256_N32_W4: u32 = 3;
pub const LMS_TYPE_SHA256_M32_H10: u32 = 6;
pub const LMOTS_P: usize = 67; // u=64 msg nibbles + v=3 checksum nibbles (ls=4)
pub const LMOTS_SIG_LEN: usize = 32 + LMOTS_P * 32; // C(32) + y[0..67] = 2,176 B
pub const LMS_HEIGHT: usize = 10; // 1,024 one-time spends per Spending Card
pub const LMS_LEAVES: u32 = 1 << LMS_HEIGHT;
pub const LMS_PATH_LEN: usize = LMS_HEIGHT * 32; // 320 B
pub const LMS_TOTAL_SIG_LEN: usize = LMOTS_SIG_LEN + LMS_PATH_LEN; // 2,496 B
pub const LMS_D_PBLC: [u8; 2] = [0x80, 0x80];
pub const LMS_D_MESG: [u8; 2] = [0x81, 0x81];
pub const LMS_D_LEAF: [u8; 2] = [0x82, 0x82];
pub const LMS_D_INTR: [u8; 2] = [0x83, 0x83];

/// Canonical `audren/pq/*` domain separators.
pub const DOM_ASSET_ID: &[u8] = b"audren/pq/asset_kb|";
pub const DOM_IMT_LEAF: &[u8] = b"audren/pq/imt_leaf|";
pub const DOM_IMT_NODE: &[u8] = b"audren/pq/imt_node|";
pub const DOM_KEM_ID: &[u8] = b"audren/pq/kem_id|";
pub const DOM_SELF_SS: &[u8] = b"audren/pq/self_ss|";
pub const DOM_XWING_SEED: &[u8] = b"audren/pq/xwing_seed|";
pub const DOM_SPEND_SK: &[u8] = b"audren/pq/spend_sk|";
pub const DOM_CHAN_SS: &[u8] = b"audren/pq/chan|";
pub const DOM_CHAN_VT: &[u8] = b"audren/pq/chan_vt|";
pub const DOM_DEP_VT: &[u8] = b"audren/pq/dep_vt|";
pub const DOM_DEP_PAD: &[u8] = b"audren/pq/dep_pad|";
pub const DOM_DEP_EPH: &[u8] = b"audren/pq/dep_eph|";
pub const DOM_DEP_BL4: &[u8] = b"audren/pq/dep_bl4|";
pub const DOM_TX_VT: &[u8] = b"audren/pq/tx_vt|";
pub const DOM_TX_PAD: &[u8] = b"audren/pq/tx_pad|";
pub const DOM_TX_EPH: &[u8] = b"audren/pq/tx_eph|";
pub const DOM_TX_RAWBL: &[u8] = b"audren/pq/tx_rawbl|";
pub const DOM_CTX_TX: &[u8] = b"audren/pq/ctx_tx|";
pub const DOM_CTX_ESCROW: &[u8] = b"audren/pq/ctx_escrow|";
pub const DOM_CTX_EXIT: &[u8] = b"audren/pq/ctx_exit|";
pub const DOM_CTX_EXIT_SOL: &[u8] = b"audren/pq/ctx_exit_sol|";
pub const DOM_CARD_PAY: &[u8] = b"audren/pq/card_pay|";
pub const DOM_CARD_SWAP: &[u8] = b"audren/pq/card_swap|";
pub const DOM_CARD_SWEEP: &[u8] = b"audren/pq/card_sweep|";
pub const DOM_REC_CLOSE: &[u8] = b"audren/pq/rec_close|";
pub const DOM_REC_SWEEP: &[u8] = b"audren/pq/rec_sweep|";
pub const DOM_REC_EPH_T: &[u8] = b"audren/pq/rec_eph_t|";
pub const DOM_REC_BL_T: &[u8] = b"audren/pq/rec_bl_t|";
pub const DOM_REC_EPH_R: &[u8] = b"audren/pq/rec_eph_r|";
pub const DOM_REC_BL_R: &[u8] = b"audren/pq/rec_bl_r|";
pub const DOM_REC_PAD_T: &[u8] = b"audren/pq/rec_pad_t|";
pub const DOM_REC_PAD_R: &[u8] = b"audren/pq/rec_pad_r|";

/// Bech32m address HRPs & version byte (`0x01`).
pub const HRP_ADDRESS_COMPACT: &str = "aud";
pub const HRP_ADDRESS_FULL: &str = "audpq";
pub const HRP_BEARER: &str = "audb";
pub const ADDRESS_PAYLOAD_VERSION: u8 = 0x01;

// =============================================================================
// 7. Well-Known Solana Program / Mint IDs & Tight Compute Budgets
// =============================================================================

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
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
];

pub const CU_LIMIT_INIT_POOL: u32 = 80_000;
pub const CU_LIMIT_DEPOSIT: u32 = 250_000;
pub const CU_LIMIT_OPEN_PAGE: u32 = 40_000;
pub const CU_LIMIT_UPLOAD_CHUNK: u32 = 15_000;
pub const CU_LIMIT_VERIFY_TICKET: u32 = 1_250_000;
pub const CU_LIMIT_TRANSACT: u32 = 260_000;
pub const CU_LIMIT_EXIT: u32 = 1_350_000;
pub const CU_LIMIT_EXEC_ESCROW_BASE: u32 = 300_000;
pub const CU_LIMIT_REGISTER_KEM: u32 = 25_000;
pub const CU_LIMIT_CARD_PAY: u32 = 150_000;
pub const CU_LIMIT_CARD_SWAP_BASE: u32 = 180_000;
pub const CU_LIMIT_CARD_SWEEP: u32 = 260_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_state_layout_exact_and_aligned() {
        assert_eq!(POOL_OFF_CM_FRONTIER % 32, 0);
        assert_eq!(POOL_OFF_NF_FRONTIER, POOL_OFF_CM_FRONTIER + TREE_DEPTH * 32);
        assert_eq!(POOL_OFF_NF_FRONTIER % 32, 0);
        assert_eq!(POOL_OFF_HOT_RING, POOL_OFF_NF_FRONTIER + IMT_DEPTH * 32);
        assert_eq!(POOL_OFF_HOT_RING % 32, 0);
        assert_eq!(POOL_OFF_MATURE_RING, POOL_OFF_HOT_RING + HOT_RING_CAP * 32);
        assert_eq!(POOL_OFF_MATURE_RING % 32, 0);
        assert_eq!(POOL_LEN, POOL_OFF_MATURE_RING + MATURE_RING_CAP * 32);
        assert_eq!(POOL_LEN, 8384);
        const { assert!(POOL_LEN <= 10_240) };
    }

    #[test]
    fn ledger_and_kem_page_capacities() {
        let usable = PAGE_LEN - PAGE_HDR_LEN; // 10,224 B
        assert_eq!(usable / (2 + LEDGER_REC_DEPOSIT_LEN), 182);
        assert_eq!(usable / (2 + LEDGER_REC_TX_2OUT_LEN), 64);
        assert_eq!(usable / (2 + LEDGER_REC_TX_3OUT_LEN), 50);
        assert_eq!(usable / (2 + LEDGER_REC_EXIT_LEN), 152);
        assert_eq!(usable / (2 + KEM_ENTRY_LEN), 9);
    }

    #[test]
    fn instruction_tags_contiguous_and_fail_closed() {
        assert!(IxTag::from_u8(0x00).is_none());
        for tag in 0x01..=0x16u8 {
            let parsed = IxTag::from_u8(tag).expect("valid Audren tag");
            assert_eq!(parsed as u8, tag);
        }
        for tag in 0x17..=0xFFu8 {
            assert!(IxTag::from_u8(tag).is_none());
        }
    }

    #[test]
    fn error_codes_roundtrip() {
        let all = [
            AudrenError::InvalidInstruction,
            AudrenError::Unauthorized,
            AudrenError::InvalidAccountOrData,
            AudrenError::InvalidPublicInputs,
            AudrenError::ProofVerifyFailed,
            AudrenError::RootNotFound,
            AudrenError::NullifierAlreadySpent,
            AudrenError::InvalidImtWitness,
            AudrenError::TreeFull,
            AudrenError::InvalidTicket,
            AudrenError::TicketExpired,
            AudrenError::ChunkHashMismatch,
            AudrenError::ChunkDuplicate,
            AudrenError::ContextHashMismatch,
            AudrenError::SlippageOrDustViolation,
            AudrenError::UnsupportedMintOrAliasing,
            AudrenError::VaultGuardRequiredOrExceeded,
            AudrenError::PageRolloverAccountRequired,
            AudrenError::PageNotReadyToPreopen,
            AudrenError::PoolPaused,
            AudrenError::TimelockNotReady,
            AudrenError::ActiveGuardsBlockRenounce,
            AudrenError::InvalidLmsSignature,
            AudrenError::LmsIndexReplayed,
            AudrenError::InvalidRecoveryPreimage,
        ];
        for e in all {
            assert_eq!(AudrenError::from_u32(e.code()), Some(e));
        }
        assert!(AudrenError::from_u32(6999).is_none());
        assert!(AudrenError::from_u32(7050).is_none());
    }
}
