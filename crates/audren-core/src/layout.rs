//! Fixed-size, zero-copy Audren v2 account layouts (`AUDQ*`, all `<= 10,240 B` CPI allocation cap,
//! zero `realloc`, SIMD-0460 compliant, unified `H = 26` global pool).

use crate::{
    instruction::{
        BUNDLE_KIND_DEPOSIT, BUNDLE_KIND_EXEC, BUNDLE_KIND_TRANSACT, MEMO_META_FLAG_DYNAMIC,
        MEMO_META_FLAG_HAS_KEM, MEMO_META_FLAG_HAS_SIBLING, MEMO_META_FLAG_REFUND,
    },
    is_canonical_fr, Bytes32, Bytes48, EPOCH_ENTRY_LEN, EPOCH_RING_LEN, FOREST_HEIGHT, MAX_BUNDLES,
    MAX_ROOT_EPOCH_INTERVAL, MAX_TIMELOCK_DELAY_SLOTS, PROTOCOL_VERSION, ROOT_RING_EPOCH,
    SHA256_TREE_DEPTH_4ARY, SLOT_ENTRY_LEN, SLOT_RING_LEN, TOTAL_PEAKS, XWING_CT_LEN, XWING_PK_LEN,
};
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
use alloc::boxed::Box;

/// Solana maximum CPI account creation size (`10 KiB`).
pub const MAX_CPI_ACCOUNT_ALLOC: usize = 10_240;

/// 318 bundle hashes `B` per `BundlePage` (`64 + 318 * 32 = 10,240 B == MAX_CPI_ACCOUNT_ALLOC`).
pub const BUNDLES_PER_PAGE: usize = 318;

/// 53 verified `192 B` `SiblingRecord`s per `SiblingPage` (`64 + 53 * 192 = 10,240 B == MAX_CPI_ACCOUNT_ALLOC`).
pub const SIBLING_RECORD_LEN: usize = 192;
pub const SIBLINGS_PER_PAGE: usize = 53;

/// 318 height-8 (`256`-bundle) cached binary subroots per `SubrootPage` (`64 + 318 * 32 = 10,240 B`).
pub const SUBROOT_CHUNK_BUNDLES: u64 = 256;
pub const SUBROOTS_PER_PAGE: usize = 318;

/// 80 versioned SoA note memos + 16 B on-chain `MemoMeta` per `MemoPage`
/// (`64 + 80 * (2 + 32 + 72 + 16) = 9,824 B <= 10,240 B`).
pub const MEMO_NOTES_PER_PAGE: usize = 80;
pub const MEMO_PLAINTEXT_LEN: usize = 56;
pub const MEMO_VERSION_V2: u8 = 2;
pub const MEMO_PAYMENT_ID_LEN: usize = 14;
pub const MEMO_CT_LEN: usize = 72; // 56 B plaintext + 16 B Poly1305 tag
pub const MEMO_ENTRY_WIRE_LEN: usize = 2 + 32 + MEMO_CT_LEN; // 106 B
pub const DYN_MEMO_HEAD_LEN: usize = 2 + 32; // 34 B
pub const MEMO_META_LEN: usize = 16;

/// 9 X-Wing (`1,120 B`) KEM ciphertexts per `KemEnvelopePage` (`64 + 9 * 1,120 = 10,144 B`).
pub const KEMS_PER_PAGE: usize = 9;

/// 600 × 16-byte (128-bit) nullifier prefixes per `NullifierPage` (`64 + 600 * 16 = 9,664 B`).
pub const NF_PREFIX_LEN: usize = 16;
pub const NF_PER_PAGE: usize = 600;

/// Sentinel value stored in `MemoMeta.sibling_index` / `MemoMeta.kem_index` when absent.
pub const MEMO_INDEX_NONE: u32 = u32::MAX;

/// 8-byte ASCII v2 account magic headers (`AUDQ*`).
pub const POOL_MAGIC: [u8; 8] = *b"AUDQPL01";
pub const RENT_VAULT_MAGIC: [u8; 8] = *b"AUDQRV01";
pub const TREE_MAGIC: [u8; 8] = *b"AUDQTR01";
pub const BUNDLE_MAGIC: [u8; 8] = *b"AUDQBN01";
pub const SIBLING_MAGIC: [u8; 8] = *b"AUDQSB01";
pub const SUBROOT_MAGIC: [u8; 8] = *b"AUDQSR01";
pub const MEMO_MAGIC: [u8; 8] = *b"AUDQMM01";
pub const KEM_PAGE_MAGIC: [u8; 8] = *b"AUDQKM01";
pub const KEM_KEY_MAGIC: [u8; 8] = *b"AUDQKR01";
pub const NF_PAGE_MAGIC: [u8; 8] = *b"AUDQNF01";
pub const ROOTS_MAGIC: [u8; 8] = *b"AUDQRT01";
pub const GUARDIAN_MAGIC: [u8; 8] = *b"AUDQGD01";
pub const VAULT_GUARD_MAGIC: [u8; 8] = *b"AUDQVG01";
pub const ROOT_CHECKPOINT_MAGIC: [u8; 8] = *b"AUDQCP01";
pub const DYN_MEMO_MAGIC: [u8; 8] = *b"AUDQDYN1";
pub const DYN_REFUND_MAGIC: [u8; 8] = *b"AUDQRFD1";

/// Fixed account byte lengths (all `<= 10,240 B`, zero `realloc`).
pub const POOL_STATE_LEN: usize = 256;
pub const SENTINEL_LEN: usize = 16;
pub const GUARDIAN_LEN: usize = 64;
pub const VAULT_GUARD_LEN: usize = 96;
pub const ROOT_CHECKPOINT_LEN: usize = 128;
pub const KEM_KEY_REGISTRY_LEN: usize = 32 + XWING_PK_LEN; // 1,248 B
/// `TreeState`: 144 B header + 52*32 live_peaks (1,664 B) + 52*32 stable_peaks (1,664 B)
/// + 14*3*32 sha256_frontier (1,344 B) = `4,816 B`.
pub const TREE_STATE_LEN: usize =
    144 + (TOTAL_PEAKS * 32) + (TOTAL_PEAKS * 32) + (SHA256_TREE_DEPTH_4ARY * 3 * 32); // 4,816 B
pub const BUNDLE_PAGE_LEN: usize = 64 + (BUNDLES_PER_PAGE * 32); // 10,240 B
pub const SIBLING_PAGE_LEN: usize = 64 + (SIBLINGS_PER_PAGE * SIBLING_RECORD_LEN); // 10,240 B
pub const SUBROOT_PAGE_LEN: usize = 64 + (SUBROOTS_PER_PAGE * 32); // 10,240 B
pub const MEMO_PAGE_LEN: usize =
    64 + (MEMO_NOTES_PER_PAGE * (MEMO_ENTRY_WIRE_LEN + MEMO_META_LEN)); // 9,824 B
pub const KEM_PAGE_LEN: usize = 64 + (KEMS_PER_PAGE * XWING_CT_LEN); // 10,144 B
pub const NF_PAGE_LEN: usize = 64 + (NF_PER_PAGE * NF_PREFIX_LEN); // 9,664 B
pub const ROOT_HISTORY_HEADER_LEN: usize = 96;
pub const ROOT_HISTORY_LEN: usize =
    ROOT_HISTORY_HEADER_LEN + (SLOT_RING_LEN * SLOT_ENTRY_LEN) + (EPOCH_RING_LEN * EPOCH_ENTRY_LEN); // 10,144 B

const _: () = assert!(POOL_STATE_LEN == 256 && POOL_STATE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(GUARDIAN_LEN == 64 && GUARDIAN_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(VAULT_GUARD_LEN == 96 && VAULT_GUARD_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(ROOT_CHECKPOINT_LEN == 128 && ROOT_CHECKPOINT_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(KEM_KEY_REGISTRY_LEN == 1_248 && KEM_KEY_REGISTRY_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(TREE_STATE_LEN == 4_816 && TREE_STATE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(BUNDLE_PAGE_LEN == 10_240 && BUNDLE_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(SIBLING_PAGE_LEN == 10_240 && SIBLING_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(SUBROOT_PAGE_LEN == 10_240 && SUBROOT_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(MEMO_PAGE_LEN == 9_824 && MEMO_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(KEM_PAGE_LEN == 10_144 && KEM_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(NF_PAGE_LEN == 9_664 && NF_PAGE_LEN <= MAX_CPI_ACCOUNT_ALLOC);
const _: () = assert!(ROOT_HISTORY_LEN == 10_144 && ROOT_HISTORY_LEN <= MAX_CPI_ACCOUNT_ALLOC);

// --- PoolState offsets (256 B) ---
pub const PL_OFF_MAGIC: usize = 0; // 8 ("AUDQPL01")
pub const PL_OFF_VERSION: usize = 8; // 1
pub const PL_OFF_BUMP: usize = 9; // 1
pub const PL_OFF_PAUSED: usize = 10; // 1 (0 | 1 | 2)
pub const PL_OFF_RESERVED_11: usize = 11; // 1 (0)
pub const PL_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const PL_OFF_ROOT_EPOCH_INTERVAL: usize = 16; // 8 (u64: 1..=256)
pub const PL_OFF_VK_ID: usize = 24; // 1 (u8: 0)
pub const PL_OFF_VAULT_AUTH_BUMP: usize = 25; // 1
pub const PL_OFF_TIMELOCK_PENDING_KIND: usize = 26; // 1 (0..=7)
pub const PL_OFF_RENT_VAULT_BUMP: usize = 27; // 1
pub const PL_OFF_AUTHORITY_EPOCH: usize = 28; // 4 (u32)
pub const PL_OFF_AUTHORITY: usize = 32; // 32
pub const PL_OFF_PENDING_AUTHORITY: usize = 64; // 32
pub const PL_OFF_NOTE_RENT_FEE: usize = 96; // 8 (u64)
pub const PL_OFF_NF_RENT_FEE: usize = 104; // 8 (u64)
pub const PL_OFF_KEM_RENT_FEE: usize = 112; // 8 (u64)
pub const PL_OFF_TIMELOCK_DELAY_SLOTS: usize = 120; // 8 (u64)
pub const PL_OFF_TIMELOCK_ETA_SLOT: usize = 128; // 8 (u64)
pub const PL_OFF_TIMELOCK_ACTION_HASH: usize = 136; // 32
// bytes 168..256: reserved [0; 88]

const _: () = assert!(PL_OFF_TIMELOCK_ACTION_HASH + 32 == 168);

// --- PoolGuardian offsets (64 B) ---
pub const GD_OFF_MAGIC: usize = 0; // 8 ("AUDQGD01")
pub const GD_OFF_VERSION: usize = 8; // 1
pub const GD_OFF_BUMP: usize = 9; // 1
pub const GD_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const GD_OFF_GUARDIAN: usize = 16; // 32 ([0; 32] = disabled)
pub const GD_OFF_AUTHORITY_EPOCH: usize = 48; // 4 (u32)

// --- VaultGuard offsets (96 B) ---
pub const VG_OFF_MAGIC: usize = 0; // 8 ("AUDQVG01")
pub const VG_OFF_VERSION: usize = 8; // 1
pub const VG_OFF_BUMP: usize = 9; // 1
pub const VG_OFF_ENABLED: usize = 10; // 1 (0 | 1)
pub const VG_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const VG_OFF_MINT: usize = 16; // 32
pub const VG_OFF_MAX_OUTFLOW: usize = 48; // 8 (u64)
pub const VG_OFF_WINDOW_SLOTS: usize = 56; // 8 (u64)
pub const VG_OFF_USED_OUTFLOW: usize = 64; // 8 (u64)
pub const VG_OFF_LAST_SLOT: usize = 72; // 8 (u64)
pub const VG_OFF_MAX_SINGLE_TX: usize = 80; // 8 (u64)

// --- RootCheckpoint offsets (128 B) ---
pub const CP_OFF_MAGIC: usize = 0; // 8 ("AUDQCP01")
pub const CP_OFF_VERSION: usize = 8; // 1
pub const CP_OFF_VK_ID: usize = 9; // 1
pub const CP_OFF_RING_KIND: usize = 10; // 1 (0 = slot_ring tip, 1 = epoch_ring)
pub const CP_OFF_BUMP: usize = 11; // 1
pub const CP_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const CP_OFF_ROOT_SLOT: usize = 16; // 8 (u64)
pub const CP_OFF_A_GLOBAL: usize = 24; // 48 (compressed BLS12-381 G1)
pub const CP_OFF_SHA256_ROOT: usize = 72; // 32
pub const CP_OFF_ARCHIVED_SLOT: usize = 104; // 8 (u64)
// bytes 112..128: reserved [0; 16]

// --- KemKeyRegistry offsets (1,248 B) ---
pub const KR_OFF_MAGIC: usize = 0; // 8 ("AUDQKR01")
pub const KR_OFF_VERSION: usize = 8; // 1
pub const KR_OFF_BUMP: usize = 9; // 1
pub const KR_OFF_XWING_PK: usize = 32; // 1,216 B

// --- RentVault sentinel offsets (16 B) ---
pub const SN_OFF_MAGIC: usize = 0; // 8 ("AUDQRV01")
pub const SN_OFF_POOL_ID: usize = 8; // 4
pub const SN_OFF_BUMP: usize = 12; // 1

// --- TreeState offsets (4,816 B; unified H = 26 global forest) ---
pub const TR_OFF_MAGIC: usize = 0; // 8 ("AUDQTR01")
pub const TR_OFF_VERSION: usize = 8; // 1
pub const TR_OFF_BUMP: usize = 9; // 1
pub const TR_OFF_RENT_BUMP: usize = 10; // 1
pub const TR_OFF_PAD0: usize = 11; // 1
pub const TR_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const TR_OFF_NEXT_BUNDLE: usize = 16; // 8 (u64)
pub const TR_OFF_NEXT_SIBLING: usize = 24; // 8 (u64)
pub const TR_OFF_NEXT_MEMO: usize = 32; // 8 (u64)
pub const TR_OFF_NEXT_KEM: usize = 40; // 8 (u64)
pub const TR_OFF_NF_COUNT: usize = 48; // 8 (u64)
pub const TR_OFF_SUBROOT_COUNT: usize = 56; // 8 (u64)
pub const TR_OFF_STABLE_EPOCH_ID: usize = 64; // 8 (u64)
pub const TR_OFF_STABLE_BUNDLE_INDEX: usize = 72; // 8 (u64)
pub const TR_OFF_DIGITS: usize = 80; // 26 bytes (0 | 1 | 2) (80..106)
pub const TR_OFF_STABLE_DIGITS: usize = 106; // 26 bytes (0 | 1 | 2) (106..132)
// bytes 132..144: reserved [0; 12]
pub const TR_OFF_LIVE_PEAKS: usize = 144; // 52 * 32 = 1,664 B (144..1,808)
pub const TR_OFF_STABLE_PEAKS: usize = 1_808; // 52 * 32 = 1,664 B (1,808..3,472)
pub const TR_OFF_SHA256_FRONTIER: usize = 3_472; // 14 * 3 * 32 = 1,344 B (3,472..4,816)

const _: () = assert!(TR_OFF_STABLE_DIGITS + FOREST_HEIGHT == 132);
const _: () = assert!(TR_OFF_LIVE_PEAKS + TOTAL_PEAKS * 32 == TR_OFF_STABLE_PEAKS);
const _: () = assert!(TR_OFF_STABLE_PEAKS + TOTAL_PEAKS * 32 == TR_OFF_SHA256_FRONTIER);
const _: () =
    assert!(TR_OFF_SHA256_FRONTIER + SHA256_TREE_DEPTH_4ARY * 3 * 32 == TREE_STATE_LEN);

// --- Page Common Header (64 B): magic(8) | version(1) | bump(1) | count(2) | pool_id(4) | page_seq(8) | created_slot(8) | closed_slot(8) | reserved(24) ---
pub const PG_OFF_MAGIC: usize = 0; // 8
pub const PG_OFF_VERSION: usize = 8; // 1
pub const PG_OFF_BUMP: usize = 9; // 1
pub const PG_OFF_COUNT: usize = 10; // 2 (u16)
pub const PG_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const PG_OFF_PAGE_SEQ: usize = 16; // 8 (u64)
pub const PG_OFF_CREATED_SLOT: usize = 24; // 8 (u64)
pub const PG_OFF_CLOSED_SLOT: usize = 32; // 8 (u64)

pub const BN_OFF_BUNDLES: usize = 64; // 318 * 32 = 10,176 B
pub const SB_OFF_RECORDS: usize = 64; // 53 * 192 = 10,176 B
pub const SR_OFF_ROOTS: usize = 64; // 318 * 32 = 10,176 B
pub const MM_OFF_VIEW_TAGS: usize = 64; // 80 * 2 = 160 B (64..224)
pub const MM_OFF_EPHEMERAL_PKS: usize = 224; // 80 * 32 = 2,560 B (224..2,784)
pub const MM_OFF_CIPHERTEXTS: usize = 2_784; // 80 * 72 = 5,760 B (2,784..8,544)
pub const MM_OFF_METAS: usize = 8_544; // 80 * 16 = 1,280 B (8,544..9,824)
pub const KM_OFF_CAPSULES: usize = 64; // 9 * 1,120 = 10,080 B
pub const NF_OFF_PREFIXES: usize = 64; // 600 * 16 = 9,600 B

const _: () = assert!(MM_OFF_METAS + MEMO_NOTES_PER_PAGE * MEMO_META_LEN == MEMO_PAGE_LEN);

// --- GlobalRootHistory offsets (10,144 B <= 10,240 B CPI cap) ---
pub const RT_OFF_MAGIC: usize = 0; // 8 ("AUDQRT01")
pub const RT_OFF_VERSION: usize = 8; // 1
pub const RT_OFF_BUMP: usize = 9; // 1
pub const RT_OFF_VK_ID: usize = 10; // 1
pub const RT_OFF_SAME_SLOT_BUMPED: usize = 11; // 1 (0 | 1)
pub const RT_OFF_POOL_ID: usize = 12; // 4 (u32)
pub const RT_OFF_SLOT_CURSOR: usize = 16; // 2 (u16: 0..104)
pub const RT_OFF_EPOCH_CURSOR: usize = 18; // 2 (u16: 0..44)
pub const RT_OFF_SLOT_COUNT: usize = 20; // 2 (u16: 1..=104)
pub const RT_OFF_EPOCH_COUNT: usize = 22; // 2 (u16: 1..=44)
// bytes 24..32: reserved [0; 8]
pub const RT_OFF_LATEST_SLOT: usize = 32; // 8 (u64)
pub const RT_OFF_STABLE_EPOCH_ID: usize = 40; // 8 (u64)
pub const RT_OFF_STABLE_SLOT: usize = 48; // 8 (u64)
pub const RT_OFF_EPOCH_INTERVAL: usize = 56; // 8 (u64: 1..=256)
pub const RT_OFF_LATEST_SHA256_ROOT: usize = 64; // 32 B (64..96)
pub const RT_OFF_SLOT_RING: usize = 96; // 104 * 56 = 5,824 B (96..5,920)
pub const RT_OFF_EPOCH_RING: usize = 5_920; // 44 * 96 = 4,224 B (5,920..10,144)

const _: () = assert!(RT_OFF_LATEST_SHA256_ROOT + 32 == RT_OFF_SLOT_RING);
const _: () = assert!(RT_OFF_SLOT_RING + SLOT_RING_LEN * SLOT_ENTRY_LEN == RT_OFF_EPOCH_RING);
const _: () = assert!(RT_OFF_EPOCH_RING + EPOCH_RING_LEN * EPOCH_ENTRY_LEN == ROOT_HISTORY_LEN);

/// Little-endian integer readers (zero-copy, `no_std`).
#[inline(always)]
pub fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline(always)]
pub fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
pub fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline(always)]
pub fn read_32(b: &[u8], off: usize) -> Bytes32 {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[off..off + 32]);
    out
}

#[inline(always)]
pub fn read_48(b: &[u8], off: usize) -> Bytes48 {
    let mut out = [0u8; 48];
    out.copy_from_slice(&b[off..off + 48]);
    out
}

/// On-chain-stamped `16 B` `MemoMeta` record stored in `MemoPage.metas[slot]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoMeta {
    pub bundle_index: u32,
    pub sibling_index: u32,
    pub kem_index: u32,
    pub bundle_kind: u8,
    pub slot_in_bundle: u8,
    pub flags: u8,
    pub reserved: u8,
}

impl MemoMeta {
    #[inline]
    pub const fn encode(self) -> [u8; MEMO_META_LEN] {
        let bi = self.bundle_index.to_le_bytes();
        let si = self.sibling_index.to_le_bytes();
        let ki = self.kem_index.to_le_bytes();
        [
            bi[0],
            bi[1],
            bi[2],
            bi[3],
            si[0],
            si[1],
            si[2],
            si[3],
            ki[0],
            ki[1],
            ki[2],
            ki[3],
            self.bundle_kind,
            self.slot_in_bundle,
            self.flags,
            self.reserved,
        ]
    }

    #[inline]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < MEMO_META_LEN {
            return None;
        }
        let bundle_index = read_u32(b, 0);
        let sibling_index = read_u32(b, 4);
        let kem_index = read_u32(b, 8);
        let bundle_kind = b[12];
        let slot_in_bundle = b[13];
        let flags = b[14];
        let reserved = b[15];
        const ALLOWED_MEMO_META_FLAGS: u8 = MEMO_META_FLAG_DYNAMIC
            | MEMO_META_FLAG_HAS_KEM
            | MEMO_META_FLAG_HAS_SIBLING
            | MEMO_META_FLAG_REFUND;
        if bundle_kind > BUNDLE_KIND_EXEC
            || slot_in_bundle > 3
            || (flags & !ALLOWED_MEMO_META_FLAGS) != 0
            || reserved != 0
        {
            return None;
        }
        let is_dynamic = (flags & MEMO_META_FLAG_DYNAMIC) != 0;
        let has_kem = (flags & MEMO_META_FLAG_HAS_KEM) != 0;
        let has_sibling = (flags & MEMO_META_FLAG_HAS_SIBLING) != 0;
        let is_refund = (flags & MEMO_META_FLAG_REFUND) != 0;
        if has_kem != (kem_index != MEMO_INDEX_NONE) {
            return None;
        }
        if has_sibling != (sibling_index != MEMO_INDEX_NONE) {
            return None;
        }
        match bundle_kind {
            BUNDLE_KIND_DEPOSIT => {
                if slot_in_bundle != 0 || has_sibling || is_refund {
                    return None;
                }
            }
            BUNDLE_KIND_TRANSACT => {
                if slot_in_bundle > 2 || !has_sibling || is_dynamic || is_refund {
                    return None;
                }
            }
            BUNDLE_KIND_EXEC => {
                if !has_sibling {
                    return None;
                }
                match slot_in_bundle {
                    0 | 1 => {
                        if is_dynamic || is_refund || has_kem {
                            return None;
                        }
                    }
                    2 => {
                        if !is_dynamic || is_refund {
                            return None;
                        }
                    }
                    3 => {
                        if !is_dynamic || !is_refund {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
        Some(Self {
            bundle_index,
            sibling_index,
            kem_index,
            bundle_kind,
            slot_in_bundle,
            flags,
            reserved,
        })
    }
}

/// Decoded `PoolState` (`256 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolState {
    pub version: u8,
    pub bump: u8,
    pub paused: u8,
    pub pool_id: u32,
    pub root_epoch_interval: u64,
    pub vk_id: u8,
    pub vault_auth_bump: u8,
    pub timelock_pending_kind: u8,
    pub rent_vault_bump: u8,
    pub authority_epoch: u32,
    pub authority: Bytes32,
    pub pending_authority: Bytes32,
    pub note_rent_fee: u64,
    pub nf_rent_fee: u64,
    pub kem_rent_fee: u64,
    pub timelock_delay_slots: u64,
    pub timelock_eta_slot: u64,
    pub timelock_action_hash: Bytes32,
}

impl PoolState {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != POOL_STATE_LEN || data[PL_OFF_MAGIC..PL_OFF_MAGIC + 8] != POOL_MAGIC {
            return None;
        }
        let version = data[PL_OFF_VERSION];
        let paused = data[PL_OFF_PAUSED];
        let root_epoch_interval = read_u64(data, PL_OFF_ROOT_EPOCH_INTERVAL);
        let timelock_pending_kind = data[PL_OFF_TIMELOCK_PENDING_KIND];
        let timelock_delay_slots = read_u64(data, PL_OFF_TIMELOCK_DELAY_SLOTS);
        if version != PROTOCOL_VERSION
            || paused > crate::instruction::PAUSE_HARD_FREEZE
            || !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&root_epoch_interval)
            || timelock_pending_kind > crate::instruction::TIMELOCK_KIND_RENOUNCE_AUTHORITY
            || timelock_delay_slots > MAX_TIMELOCK_DELAY_SLOTS
        {
            return None;
        }
        Some(Self {
            version,
            bump: data[PL_OFF_BUMP],
            paused,
            pool_id: read_u32(data, PL_OFF_POOL_ID),
            root_epoch_interval,
            vk_id: data[PL_OFF_VK_ID],
            vault_auth_bump: data[PL_OFF_VAULT_AUTH_BUMP],
            timelock_pending_kind,
            rent_vault_bump: data[PL_OFF_RENT_VAULT_BUMP],
            authority_epoch: read_u32(data, PL_OFF_AUTHORITY_EPOCH),
            authority: read_32(data, PL_OFF_AUTHORITY),
            pending_authority: read_32(data, PL_OFF_PENDING_AUTHORITY),
            note_rent_fee: read_u64(data, PL_OFF_NOTE_RENT_FEE),
            nf_rent_fee: read_u64(data, PL_OFF_NF_RENT_FEE),
            kem_rent_fee: read_u64(data, PL_OFF_KEM_RENT_FEE),
            timelock_delay_slots,
            timelock_eta_slot: read_u64(data, PL_OFF_TIMELOCK_ETA_SLOT),
            timelock_action_hash: read_32(data, PL_OFF_TIMELOCK_ACTION_HASH),
        })
    }

    #[inline(always)]
    pub const fn is_paused(&self) -> bool {
        self.paused != crate::instruction::PAUSE_OPEN
    }

    #[inline(always)]
    pub const fn is_hard_frozen(&self) -> bool {
        self.paused == crate::instruction::PAUSE_HARD_FREEZE
    }
}

/// Decoded `PoolGuardian` (`64 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolGuardian {
    pub version: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub guardian: Bytes32,
    pub authority_epoch: u32,
}

impl PoolGuardian {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != GUARDIAN_LEN || data[GD_OFF_MAGIC..GD_OFF_MAGIC + 8] != GUARDIAN_MAGIC {
            return None;
        }
        if data[GD_OFF_VERSION] != PROTOCOL_VERSION {
            return None;
        }
        Some(Self {
            version: data[GD_OFF_VERSION],
            bump: data[GD_OFF_BUMP],
            pool_id: read_u32(data, GD_OFF_POOL_ID),
            guardian: read_32(data, GD_OFF_GUARDIAN),
            authority_epoch: read_u32(data, GD_OFF_AUTHORITY_EPOCH),
        })
    }
}

/// Decoded `VaultGuard` (`96 B`) — per-mint linear-refill token-bucket outflow circuit breaker.
///
/// Semantics:
/// - `max_single_tx`: per-instruction outflow ceiling (`0` = disabled) enforced on each
///   `Transact` or `ExecViaEscrow` instruction independently.
/// - `max_outflow` / `window_slots`: aggregate token-bucket outflow limit across ALL instructions
///   (including multiple instructions inside the same Solana transaction and slot). Refill uses
///   conservative integer arithmetic (`recovered = floor(max_outflow * elapsed / window_slots)`,
///   advancing `last_slot` by `ceil(recovered * window_slots / max_outflow)` slots) so repeated
///   tiny probes can never grind down the bucket and integer rounding always fails closed (never
///   exceeding the cap; fractional sub-slot remainder below 1 slot is not carried across writes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultGuard {
    pub version: u8,
    pub bump: u8,
    pub enabled: bool,
    pub pool_id: u32,
    pub mint: Bytes32,
    pub max_outflow: u64,
    pub window_slots: u64,
    pub used_outflow: u64,
    pub last_slot: u64,
    pub max_single_tx: u64,
}

impl VaultGuard {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != VAULT_GUARD_LEN
            || data[VG_OFF_MAGIC..VG_OFF_MAGIC + 8] != VAULT_GUARD_MAGIC
        {
            return None;
        }
        let version = data[VG_OFF_VERSION];
        let enabled_raw = data[VG_OFF_ENABLED];
        if version != PROTOCOL_VERSION || enabled_raw > 1 {
            return None;
        }
        Some(Self {
            version,
            bump: data[VG_OFF_BUMP],
            enabled: enabled_raw == 1,
            pool_id: read_u32(data, VG_OFF_POOL_ID),
            mint: read_32(data, VG_OFF_MINT),
            max_outflow: read_u64(data, VG_OFF_MAX_OUTFLOW),
            window_slots: read_u64(data, VG_OFF_WINDOW_SLOTS),
            used_outflow: read_u64(data, VG_OFF_USED_OUTFLOW),
            last_slot: read_u64(data, VG_OFF_LAST_SLOT),
            max_single_tx: read_u64(data, VG_OFF_MAX_SINGLE_TX),
        })
    }

    #[inline]
    pub fn decayed_used(&self, now_slot: u64) -> u64 {
        if !self.enabled
            || self.max_outflow == 0
            || self.window_slots == 0
            || self.window_slots > crate::MAX_VAULT_GUARD_WINDOW_SLOTS
        {
            return self.used_outflow;
        }
        let elapsed = now_slot.saturating_sub(self.last_slot);
        if elapsed >= self.window_slots {
            0
        } else {
            let recovered = ((self.max_outflow as u128) * (elapsed as u128)
                / (self.window_slots as u128)) as u64;
            self.used_outflow.saturating_sub(recovered)
        }
    }

    #[inline]
    pub fn evaluate_outflow(&self, amount: u64, now_slot: u64) -> Option<(u64, u64)> {
        if !self.enabled {
            return Some((self.used_outflow, self.last_slot));
        }
        if self.max_outflow == 0
            || self.window_slots == 0
            || self.window_slots > crate::MAX_VAULT_GUARD_WINDOW_SLOTS
        {
            return None;
        }
        if self.max_single_tx > 0 && amount > self.max_single_tx {
            return None;
        }
        let elapsed = now_slot.saturating_sub(self.last_slot);
        let (current_used, new_last_slot) = if elapsed >= self.window_slots {
            (0u64, now_slot.max(self.last_slot))
        } else {
            let recovered = ((self.max_outflow as u128) * (elapsed as u128)
                / (self.window_slots as u128)) as u64;
            if recovered >= self.used_outflow {
                (0u64, now_slot.max(self.last_slot))
            } else if recovered > 0 {
                let consumed_slots = ((recovered as u128) * (self.window_slots as u128))
                    .div_ceil(self.max_outflow as u128) as u64;
                (
                    self.used_outflow - recovered,
                    self.last_slot.saturating_add(consumed_slots),
                )
            } else {
                (self.used_outflow, self.last_slot)
            }
        };
        let next_used = current_used.checked_add(amount)?;
        if next_used > self.max_outflow {
            return None;
        }
        Some((next_used, new_last_slot))
    }

    #[inline]
    pub const fn is_loosening_to(
        &self,
        next_enabled: bool,
        next_max_outflow: u64,
        next_window_slots: u64,
        next_max_single_tx: u64,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if !next_enabled {
            return true;
        }
        if next_max_outflow > self.max_outflow || next_window_slots < self.window_slots {
            return true;
        }
        let cur_single = if self.max_single_tx == 0 {
            self.max_outflow
        } else {
            self.max_single_tx
        };
        let nxt_single = if next_max_single_tx == 0 {
            next_max_outflow
        } else {
            next_max_single_tx
        };
        nxt_single > cur_single
    }
}

/// Decoded `RootCheckpoint` (`128 B`) — permanent, pause-exempt checkpoint committing BOTH
/// BLS12-381 `A_global` (`48 B`) and parallel `sha256_root` (`32 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootCheckpoint {
    pub version: u8,
    pub vk_id: u8,
    pub ring_kind: u8,
    pub bump: u8,
    pub pool_id: u32,
    pub root_slot: u64,
    pub a_global: Bytes48,
    pub sha256_root: Bytes32,
    pub archived_slot: u64,
}

impl RootCheckpoint {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != ROOT_CHECKPOINT_LEN
            || data[CP_OFF_MAGIC..CP_OFF_MAGIC + 8] != ROOT_CHECKPOINT_MAGIC
        {
            return None;
        }
        let version = data[CP_OFF_VERSION];
        let ring_kind = data[CP_OFF_RING_KIND];
        let root_slot = read_u64(data, CP_OFF_ROOT_SLOT);
        let archived_slot = read_u64(data, CP_OFF_ARCHIVED_SLOT);
        let a_global = read_48(data, CP_OFF_A_GLOBAL);
        if version != PROTOCOL_VERSION
            || ring_kind > ROOT_RING_EPOCH
            || (a_global[0] & 0x80) == 0
            || archived_slot < root_slot
        {
            return None;
        }
        Some(Self {
            version,
            vk_id: data[CP_OFF_VK_ID],
            ring_kind,
            bump: data[CP_OFF_BUMP],
            pool_id: read_u32(data, CP_OFF_POOL_ID),
            root_slot,
            a_global,
            sha256_root: read_32(data, CP_OFF_SHA256_ROOT),
            archived_slot,
        })
    }
}

/// Decoded `TreeState` header (`144 B`; peaks and SHA-256 frontier remain zero-copy on-chain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeStateHeader {
    pub version: u8,
    pub bump: u8,
    pub rent_bump: u8,
    pub pool_id: u32,
    pub next_bundle_index: u64,
    pub next_sibling_index: u64,
    pub next_memo_index: u64,
    pub next_kem_index: u64,
    pub nf_count: u64,
    pub subroot_count: u64,
    pub stable_epoch_id: u64,
    pub stable_bundle_index: u64,
    pub digits: [u8; FOREST_HEIGHT],
    pub stable_digits: [u8; FOREST_HEIGHT],
}

impl TreeStateHeader {
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != TREE_STATE_LEN || data[TR_OFF_MAGIC..TR_OFF_MAGIC + 8] != TREE_MAGIC {
            return None;
        }
        let version = data[TR_OFF_VERSION];
        let next_bundle_index = read_u64(data, TR_OFF_NEXT_BUNDLE);
        let stable_bundle_index = read_u64(data, TR_OFF_STABLE_BUNDLE_INDEX);
        if version != PROTOCOL_VERSION
            || next_bundle_index > MAX_BUNDLES
            || stable_bundle_index > next_bundle_index
        {
            return None;
        }
        let mut digits = [0u8; FOREST_HEIGHT];
        let mut stable_digits = [0u8; FOREST_HEIGHT];
        let mut h = 0;
        while h < FOREST_HEIGHT {
            let d = data[TR_OFF_DIGITS + h];
            let sd = data[TR_OFF_STABLE_DIGITS + h];
            if d > 2 || sd > 2 {
                return None;
            }
            digits[h] = d;
            stable_digits[h] = sd;
            h += 1;
        }
        Some(Self {
            version,
            bump: data[TR_OFF_BUMP],
            rent_bump: data[TR_OFF_RENT_BUMP],
            pool_id: read_u32(data, TR_OFF_POOL_ID),
            next_bundle_index,
            next_sibling_index: read_u64(data, TR_OFF_NEXT_SIBLING),
            next_memo_index: read_u64(data, TR_OFF_NEXT_MEMO),
            next_kem_index: read_u64(data, TR_OFF_NEXT_KEM),
            nf_count: read_u64(data, TR_OFF_NF_COUNT),
            subroot_count: read_u64(data, TR_OFF_SUBROOT_COUNT),
            stable_epoch_id: read_u64(data, TR_OFF_STABLE_EPOCH_ID),
            stable_bundle_index,
            digits,
            stable_digits,
        })
    }
}

/// Single `slot_ring` entry inside `GlobalRootHistory` (`56 B`: `a_global[48] || slot[8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotRootEntry {
    pub a_global: Bytes48,
    pub slot: u64,
}

/// Single `epoch_ring` entry inside `GlobalRootHistory` (`96 B`: `a_global[48] || sha256_root[32] || slot[8] || pad[8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRootEntry {
    pub a_global: Bytes48,
    pub sha256_root: Bytes32,
    pub slot: u64,
}

#[inline]
pub fn decode_slot_ring_entry(data: &[u8], idx: usize) -> Option<SlotRootEntry> {
    if data.len() != ROOT_HISTORY_LEN
        || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC
        || data[RT_OFF_VERSION] != PROTOCOL_VERSION
    {
        return None;
    }
    let count = read_u16(data, RT_OFF_SLOT_COUNT) as usize;
    if count == 0 || count > SLOT_RING_LEN || idx >= count {
        return None;
    }
    let off = RT_OFF_SLOT_RING + idx * SLOT_ENTRY_LEN;
    Some(SlotRootEntry {
        a_global: read_48(data, off),
        slot: read_u64(data, off + 48),
    })
}

#[inline]
pub fn decode_epoch_ring_entry(data: &[u8], idx: usize) -> Option<EpochRootEntry> {
    if data.len() != ROOT_HISTORY_LEN
        || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC
        || data[RT_OFF_VERSION] != PROTOCOL_VERSION
    {
        return None;
    }
    let count = read_u16(data, RT_OFF_EPOCH_COUNT) as usize;
    if count == 0 || count > EPOCH_RING_LEN || idx >= count {
        return None;
    }
    let off = RT_OFF_EPOCH_RING + idx * EPOCH_ENTRY_LEN;
    Some(EpochRootEntry {
        a_global: read_48(data, off),
        sha256_root: read_32(data, off + 48),
        slot: read_u64(data, off + 80),
    })
}

/// Decoded `GlobalRootHistory` (`10,144 B`, host/SDK only).
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalRootHistory {
    pub version: u8,
    pub bump: u8,
    pub vk_id: u8,
    pub same_slot_bumped: bool,
    pub pool_id: u32,
    pub slot_cursor: u16,
    pub epoch_cursor: u16,
    pub slot_count: u16,
    pub epoch_count: u16,
    pub latest_slot: u64,
    pub stable_epoch_id: u64,
    pub stable_slot: u64,
    pub epoch_interval: u64,
    pub latest_sha256_root: Bytes32,
    pub slot_ring: [SlotRootEntry; SLOT_RING_LEN],
    pub epoch_ring: [EpochRootEntry; EPOCH_RING_LEN],
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
impl GlobalRootHistory {
    #[inline(never)]
    pub fn decode_boxed(data: &[u8]) -> Option<Box<Self>> {
        Self::decode(data).map(Box::new)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != ROOT_HISTORY_LEN || data[RT_OFF_MAGIC..RT_OFF_MAGIC + 8] != ROOTS_MAGIC {
            return None;
        }
        let version = data[RT_OFF_VERSION];
        let slot_cursor = read_u16(data, RT_OFF_SLOT_CURSOR);
        let epoch_cursor = read_u16(data, RT_OFF_EPOCH_CURSOR);
        let slot_count = read_u16(data, RT_OFF_SLOT_COUNT);
        let epoch_count = read_u16(data, RT_OFF_EPOCH_COUNT);
        let same_slot_bumped_raw = data[RT_OFF_SAME_SLOT_BUMPED];
        let epoch_interval = read_u64(data, RT_OFF_EPOCH_INTERVAL);

        if version != PROTOCOL_VERSION
            || slot_count < 1
            || (slot_count as usize) > SLOT_RING_LEN
            || slot_cursor >= slot_count
            || epoch_count < 1
            || (epoch_count as usize) > EPOCH_RING_LEN
            || epoch_cursor >= epoch_count
            || same_slot_bumped_raw > 1
            || !(1..=MAX_ROOT_EPOCH_INTERVAL).contains(&epoch_interval)
        {
            return None;
        }

        let mut slot_ring = [SlotRootEntry {
            a_global: [0u8; 48],
            slot: 0,
        }; SLOT_RING_LEN];
        let mut s = 0;
        while s < SLOT_RING_LEN {
            let off = RT_OFF_SLOT_RING + s * SLOT_ENTRY_LEN;
            slot_ring[s] = SlotRootEntry {
                a_global: read_48(data, off),
                slot: read_u64(data, off + 48),
            };
            s += 1;
        }
        let mut epoch_ring = [EpochRootEntry {
            a_global: [0u8; 48],
            sha256_root: [0u8; 32],
            slot: 0,
        }; EPOCH_RING_LEN];
        let mut e = 0;
        while e < EPOCH_RING_LEN {
            let off = RT_OFF_EPOCH_RING + e * EPOCH_ENTRY_LEN;
            epoch_ring[e] = EpochRootEntry {
                a_global: read_48(data, off),
                sha256_root: read_32(data, off + 48),
                slot: read_u64(data, off + 80),
            };
            e += 1;
        }

        Some(Self {
            version,
            bump: data[RT_OFF_BUMP],
            vk_id: data[RT_OFF_VK_ID],
            same_slot_bumped: same_slot_bumped_raw != 0,
            pool_id: read_u32(data, RT_OFF_POOL_ID),
            slot_cursor,
            epoch_cursor,
            slot_count,
            epoch_count,
            latest_slot: read_u64(data, RT_OFF_LATEST_SLOT),
            stable_epoch_id: read_u64(data, RT_OFF_STABLE_EPOCH_ID),
            stable_slot: read_u64(data, RT_OFF_STABLE_SLOT),
            epoch_interval,
            latest_sha256_root: read_32(data, RT_OFF_LATEST_SHA256_ROOT),
            slot_ring,
            epoch_ring,
        })
    }

    #[inline]
    pub fn latest_entry(&self) -> SlotRootEntry {
        self.slot_ring[(self.slot_cursor as usize) % SLOT_RING_LEN]
    }

    #[inline]
    pub fn stable_entry(&self) -> EpochRootEntry {
        self.epoch_ring[(self.epoch_cursor as usize) % EPOCH_RING_LEN]
    }

    /// Checked accessor rejecting corrupted or caller-mutated ring counts/cursors.
    #[inline]
    pub fn try_latest_entry(&self) -> Option<SlotRootEntry> {
        let count = self.slot_count as usize;
        let cur = self.slot_cursor as usize;
        if count == 0 || count > SLOT_RING_LEN || cur >= count {
            return None;
        }
        Some(self.slot_ring[cur])
    }

    /// Checked accessor rejecting corrupted or caller-mutated epoch ring counts/cursors.
    #[inline]
    pub fn try_stable_entry(&self) -> Option<EpochRootEntry> {
        let count = self.epoch_count as usize;
        let cur = self.epoch_cursor as usize;
        if count == 0 || count > EPOCH_RING_LEN || cur >= count {
            return None;
        }
        Some(self.epoch_ring[cur])
    }
}

/// Decoded `SiblingRecord` (`192 B`) written verbatim on-chain from Groth16 public inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiblingRecord {
    Transact {
        cm0: Bytes32,
        cm1: Bytes32,
        cm2: Bytes32,
        nf0: Bytes32,
    },
    ExecViaEscrow {
        cm0: Bytes32,
        cm1: Bytes32,
        out_pre: Bytes32,
        rfd_pre: Bytes32,
        nf0: Bytes32,
        actual_out: u64,
        net_refund: u64,
        bundle_index: u64,
        flags: u8,
    },
}

impl SiblingRecord {
    pub fn encode(&self) -> [u8; SIBLING_RECORD_LEN] {
        let mut out = [0u8; SIBLING_RECORD_LEN];
        match *self {
            SiblingRecord::Transact { cm0, cm1, cm2, nf0 } => {
                out[0..32].copy_from_slice(&cm0);
                out[32..64].copy_from_slice(&cm1);
                out[64..96].copy_from_slice(&cm2);
                out[96..128].copy_from_slice(&nf0);
                out[184] = crate::instruction::BUNDLE_KIND_TRANSACT;
            }
            SiblingRecord::ExecViaEscrow {
                cm0,
                cm1,
                out_pre,
                rfd_pre,
                nf0,
                actual_out,
                net_refund,
                bundle_index,
                flags,
            } => {
                out[0..32].copy_from_slice(&cm0);
                out[32..64].copy_from_slice(&cm1);
                out[64..96].copy_from_slice(&out_pre);
                out[96..128].copy_from_slice(&rfd_pre);
                out[128..160].copy_from_slice(&nf0);
                out[160..168].copy_from_slice(&actual_out.to_le_bytes());
                out[168..176].copy_from_slice(&net_refund.to_le_bytes());
                out[176..184].copy_from_slice(&bundle_index.to_le_bytes());
                out[184] = crate::instruction::BUNDLE_KIND_EXEC;
                out[185] = flags;
            }
        }
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SIBLING_RECORD_LEN {
            return None;
        }
        match b[184] {
            crate::instruction::BUNDLE_KIND_TRANSACT => {
                let cm0 = read_32(b, 0);
                let cm1 = read_32(b, 32);
                let cm2 = read_32(b, 64);
                let nf0 = read_32(b, 96);
                if !is_canonical_fr(&cm0)
                    || !is_canonical_fr(&cm1)
                    || !is_canonical_fr(&cm2)
                    || !is_canonical_fr(&nf0)
                    || b[128..184] != [0u8; 56]
                    || b[185..SIBLING_RECORD_LEN] != [0u8; 7]
                {
                    return None;
                }
                Some(SiblingRecord::Transact { cm0, cm1, cm2, nf0 })
            }
            crate::instruction::BUNDLE_KIND_EXEC => {
                let cm0 = read_32(b, 0);
                let cm1 = read_32(b, 32);
                let out_pre = read_32(b, 64);
                let rfd_pre = read_32(b, 96);
                let nf0 = read_32(b, 128);
                if !is_canonical_fr(&cm0)
                    || !is_canonical_fr(&cm1)
                    || !is_canonical_fr(&out_pre)
                    || !is_canonical_fr(&rfd_pre)
                    || !is_canonical_fr(&nf0)
                {
                    return None;
                }
                let actual_out = read_u64(b, 160);
                let net_refund = read_u64(b, 168);
                let bundle_index = read_u64(b, 176);
                let flags = b[185];
                let expected_flags = (if cm0 != [0u8; 32] { 1u8 } else { 0u8 })
                    | (if cm1 != [0u8; 32] { 2u8 } else { 0u8 })
                    | (if actual_out > 0 { 4u8 } else { 0u8 })
                    | (if net_refund > 0 { 8u8 } else { 0u8 });
                if flags != expected_flags || b[186..SIBLING_RECORD_LEN] != [0u8; 6] {
                    return None;
                }
                Some(SiblingRecord::ExecViaEscrow {
                    cm0,
                    cm1,
                    out_pre,
                    rfd_pre,
                    nf0,
                    actual_out,
                    net_refund,
                    bundle_index,
                    flags,
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BLS12_381_G1_IDENTITY_COMPRESSED, DEFAULT_ROOT_EPOCH_INTERVAL};

    #[test]
    fn v2_unified_layout_and_codecs_roundtrip() {
        assert_eq!(POOL_STATE_LEN, 256);
        assert_eq!(TREE_STATE_LEN, 4_816);
        assert_eq!(ROOT_HISTORY_LEN, 10_144);
        assert_eq!(BUNDLE_PAGE_LEN, 10_240);
        assert_eq!(SIBLING_PAGE_LEN, 10_240);
        assert_eq!(SUBROOT_PAGE_LEN, 10_240);
        assert_eq!(MEMO_PAGE_LEN, 9_824);
        assert_eq!(KEM_PAGE_LEN, 10_144);
        assert_eq!(KEM_KEY_REGISTRY_LEN, 1_248);
        assert_eq!(ROOT_CHECKPOINT_LEN, 128);

        let mm = MemoMeta {
            bundle_index: 42,
            sibling_index: 7,
            kem_index: MEMO_INDEX_NONE,
            bundle_kind: BUNDLE_KIND_TRANSACT,
            slot_in_bundle: 2,
            flags: MEMO_META_FLAG_HAS_SIBLING,
            reserved: 0,
        };
        assert_eq!(MemoMeta::decode(&mm.encode()), Some(mm));
        // Reject inconsistent KEM flag vs index
        let mut bad_mm = mm;
        bad_mm.flags |= MEMO_META_FLAG_HAS_KEM;
        assert_eq!(MemoMeta::decode(&bad_mm.encode()), None);
        // Exec refund slot (slot 3) with dynamic + sibling + refund + KEM
        let mm_rfd = MemoMeta {
            bundle_index: 43,
            sibling_index: 8,
            kem_index: 3,
            bundle_kind: BUNDLE_KIND_EXEC,
            slot_in_bundle: 3,
            flags: MEMO_META_FLAG_DYNAMIC
                | MEMO_META_FLAG_HAS_SIBLING
                | MEMO_META_FLAG_REFUND
                | MEMO_META_FLAG_HAS_KEM,
            reserved: 0,
        };
        assert_eq!(MemoMeta::decode(&mm_rfd.encode()), Some(mm_rfd));

        let mut pool = [0u8; POOL_STATE_LEN];
        pool[0..8].copy_from_slice(&POOL_MAGIC);
        pool[PL_OFF_VERSION] = PROTOCOL_VERSION;
        pool[PL_OFF_ROOT_EPOCH_INTERVAL..PL_OFF_ROOT_EPOCH_INTERVAL + 8]
            .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
        assert!(PoolState::decode(&pool).is_some());

        let mut cp = [0u8; ROOT_CHECKPOINT_LEN];
        cp[0..8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
        cp[CP_OFF_VERSION] = PROTOCOL_VERSION;
        cp[CP_OFF_A_GLOBAL..CP_OFF_A_GLOBAL + 48]
            .copy_from_slice(&BLS12_381_G1_IDENTITY_COMPRESSED);
        assert!(RootCheckpoint::decode(&cp).is_some());
    }
}
