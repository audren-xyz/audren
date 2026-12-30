use core::mem::MaybeUninit;
use audren_core::MAX_ROUTER_ACCOUNTS;
use audren_stark_core::{
    field::{digest_from_bytes, digest_to_bytes, Digest, Kb, Kb4},
    gkr::{AudrenVerifyScratch, FOREST_SUBTREES, MERKLE_DEPTH_4ARY},
    sha_backend::Sha256Backend,
    smallwood::{MAX_SW_COLS, MAX_SW_ROWS},
    wallet::{
        build_full_base_pos,
        imt::{imt_witness_len_at, ImtShardMut, IMT_DOUBLE_SPEND, IMT_FULL, IMT_QUEUE_FULL},
        ForestUndoDelta, RedundantForest, ACTIVE_CKPT_HDR, ACTIVE_CKPT_SIZE, ACTIVE_SLOTS,
        CKPT_RING_CAP, CKPT_RING_HDR, CKPT_RING_SIZE, EPOCH_CAPACITY, UNOCCUPIED_BASE_POS,
        UNOCCUPIED_ROOT,
    },
};
use pinocchio::{
    cpi::{invoke_signed, invoke_signed_unchecked, CpiAccount, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::SolSha256;

// =============================================================================
// SCOPED LINEAR HEAP ARENA (zero `&'static mut` aliasing risk!)
//   Single instruction-scoped `AudrenArena` acquired via non-Copy `ArenaToken`
//   from `process_instruction` (`<= 96 KiB` inside `RequestHeapFrame(256 KiB)`!).
// =============================================================================
pub const HEAP_BASE: usize = 0x3_0000_0000;
pub const PROOF_ASM_CAP: usize = 32_768; // 32 KiB (> max proof size)

/// Affine (non-Copy, non-Clone) linear token minted ONCE per `process_instruction` invocation.
pub(crate) struct ArenaToken(());

impl ArenaToken {
    #[inline(always)]
    pub(crate) fn new_once() -> Self {
        Self(())
    }
}

#[repr(C, align(8))]
pub struct RouterCpiBuf<'a> {
    pub metas: [MaybeUninit<InstructionAccount<'a>>; MAX_ROUTER_ACCOUNTS],
    pub views: [MaybeUninit<CpiAccount<'a>>; MAX_ROUTER_ACCOUNTS],
    pub keys_buf: [u8; MAX_ROUTER_ACCOUNTS * 32],
    pub flags_buf: [u8; MAX_ROUTER_ACCOUNTS],
}

pub const ROUTER_BUF_WORDS: usize = 1024; // 8,192 B (>= size_of::<RouterCpiBuf>())

const _: () = assert!(
    core::mem::size_of::<RouterCpiBuf<'static>>() <= ROUTER_BUF_WORDS * 8
        && core::mem::align_of::<RouterCpiBuf<'static>>() <= 8
);

#[repr(C, align(8))]
pub struct AudrenArenaStorage {
    pub scratch: AudrenVerifyScratch,
    pub roots: [Digest; FOREST_SUBTREES],
    pub base_pos: [u32; FOREST_SUBTREES],
    pub proof_asm: [u8; PROOF_ASM_CAP],
    pub router_raw: [u64; ROUTER_BUF_WORDS],
    pub stage2_rw: [Kb4; MAX_SW_ROWS],
    pub stage2_cw: [Kb4; MAX_SW_COLS],
}

const _: () = assert!(
    core::mem::size_of::<AudrenArenaStorage>() <= 262_144
        && core::mem::align_of::<AudrenArenaStorage>() <= 8
);

/// Compact `~8 KiB` heap arena for non-ZK router instructions (`0x0E SettleDefiEscrow`, `0x12 CardSwap`)
/// so they execute inside Solana's default `32 KiB` heap with ZERO `RequestHeapFrame` required!
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pub struct RouterArena {
    ptr: *mut [u64; ROUTER_BUF_WORDS],
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub struct RouterArena {
    storage: std::boxed::Box<[u64; ROUTER_BUF_WORDS]>,
}

impl RouterArena {
    #[inline(never)]
    pub(crate) fn acquire(_token: ArenaToken) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        {
            Self {
                ptr: core::hint::black_box(HEAP_BASE as *mut [u64; ROUTER_BUF_WORDS]),
            }
        }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        {
            let layout = std::alloc::Layout::new::<[u64; ROUTER_BUF_WORDS]>();
            let raw = unsafe { std::alloc::alloc_zeroed(layout) as *mut [u64; ROUTER_BUF_WORDS] };
            assert!(!raw.is_null(), "host RouterArena allocation failed");
            Self {
                storage: unsafe { std::boxed::Box::from_raw(raw) },
            }
        }
    }

    #[inline(always)]
    pub fn as_buf_mut<'a>(&mut self) -> &mut RouterCpiBuf<'a> {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        let raw = self.ptr as *mut RouterCpiBuf<'a>;
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        let raw = (&mut *self.storage) as *mut [u64; ROUTER_BUF_WORDS] as *mut RouterCpiBuf<'a>;
        unsafe { &mut *raw }
    }
}

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pub struct AudrenArena {
    ptr: *mut AudrenArenaStorage,
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub struct AudrenArena {
    storage: std::boxed::Box<AudrenArenaStorage>,
}

impl AudrenArena {
    #[inline(never)]
    pub(crate) fn acquire(_token: ArenaToken) -> Self {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        {
            Self {
                ptr: core::hint::black_box(HEAP_BASE as *mut AudrenArenaStorage),
            }
        }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        {
            let layout = std::alloc::Layout::new::<AudrenArenaStorage>();
            let raw = unsafe { std::alloc::alloc_zeroed(layout) as *mut AudrenArenaStorage };
            assert!(!raw.is_null(), "host AudrenArena allocation failed");
            Self {
                storage: unsafe { std::boxed::Box::from_raw(raw) },
            }
        }
    }

    /// Return strictly scoped, mutually disjoint `&mut` borrows for the lifetime of `&mut self`.
    #[inline(always)]
    pub fn split_mut(
        &mut self,
    ) -> (
        &mut AudrenVerifyScratch,
        &mut [Digest; FOREST_SUBTREES],
        &mut [u32; FOREST_SUBTREES],
        &mut [u8; PROOF_ASM_CAP],
    ) {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        let st = unsafe { &mut *self.ptr };
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        let st = &mut *self.storage;
        (&mut st.scratch, &mut st.roots, &mut st.base_pos, &mut st.proof_asm)
    }

    /// Return disjoint borrows for `0x14 FinishResumableSpend` (Stage 2 LVCS/Merkle verification).
    #[inline(always)]
    pub fn split_mut_stage2(
        &mut self,
    ) -> (
        &mut AudrenVerifyScratch,
        &mut [Kb4; MAX_SW_ROWS],
        &mut [Kb4; MAX_SW_COLS],
        &mut [u8; PROOF_ASM_CAP],
    ) {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        let st = unsafe { &mut *self.ptr };
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        let st = &mut *self.storage;
        (&mut st.scratch, &mut st.stage2_rw, &mut st.stage2_cw, &mut st.proof_asm)
    }

    /// Return disjoint borrows including the `64`-account `RouterCpiBuf` for `0x05 ExecViaEscrowMasp`.
    #[inline(always)]
    pub fn split_mut_with_router<'a>(
        &mut self,
    ) -> (
        &mut AudrenVerifyScratch,
        &mut [Digest; FOREST_SUBTREES],
        &mut [u32; FOREST_SUBTREES],
        &mut [u8; PROOF_ASM_CAP],
        &mut RouterCpiBuf<'a>,
    ) {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        let st = unsafe { &mut *self.ptr };
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        let st = &mut *self.storage;
        let rbuf = unsafe { &mut *(&mut st.router_raw as *mut [u64; ROUTER_BUF_WORDS] as *mut RouterCpiBuf<'a>) };
        (&mut st.scratch, &mut st.roots, &mut st.base_pos, &mut st.proof_asm, rbuf)
    }
}

/// Invoke an external DEX/DeFi router CPI with up to `MAX_ROUTER_ACCOUNTS (64)` accounts using a
/// heap-backed `RouterCpiBuf` (ZERO stack overflow on sBPFv3!).
#[inline(never)]
pub fn invoke_router_cpi_buf<'a>(
    router_id: &Address,
    signer_pda: &Address,
    router_accs: &'a [AccountView],
    router_ix_data: &[u8],
    signers: &[Signer],
    buf: &mut RouterCpiBuf<'a>,
) -> ProgramResult {
    let n = router_accs.len();
    if n == 0 || n > MAX_ROUTER_ACCOUNTS {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    for i in 0..n {
        let ra = &router_accs[i];
        let is_sig = ra.address() == signer_pda;
        let is_w = ra.is_writable() && !is_sig;
        buf.metas[i].write(InstructionAccount::new(ra.address(), is_w, is_sig));
        if is_w {
            ra.check_borrow_mut()?;
        } else {
            ra.check_borrow()?;
        }
        CpiAccount::init_from_account_view(ra, &mut buf.views[i]);
    }
    unsafe {
        let ms = core::slice::from_raw_parts(buf.metas.as_ptr() as *const InstructionAccount<'a>, n);
        let cs = core::slice::from_raw_parts(buf.views.as_ptr() as *const CpiAccount<'a>, n);
        let ix = InstructionView {
            program_id: router_id,
            accounts: ms,
            data: router_ix_data,
        };
        invoke_signed_unchecked(&ix, cs, signers);
    }
    Ok(())
}

// =============================================================================
// ACCOUNT SIZES, LAYOUTS & MAGIC HEADERS (ALL <= 10,240 B!)
// =============================================================================

/// `PoolConfig` (`["audren2_cfg", epoch_u32]`): **`288 B`** — Governance, Pause, Timelock,
/// Checkpoint Pinning Interval, and Sequential Memo/Ciphertext Page Pointers!
/// Layout:
/// - `[0..8]`     magic (`AUDRCFG2`)
/// - `[8..12]`    epoch (u32)
/// - `[12]`       cfg_bump (u8)
/// - `[13]`       paused (u8: `0=Live, 1=SoftPause (full public exits+refunds+cards), 2=HardPause`)
/// - `[14..16]`   reserved
/// - `[16..24]`   timelock_delay_slots (u64)
/// - `[24..32]`   timelock_eta_slot (u64, `0` = no pending action)
/// - `[32..64]`   authority (32 B)
/// - `[64..96]`   guardian (32 B, instant pause ONLY — capped at `PAUSE_SOFT`)
/// - `[96..128]`  pending_authority (32 B)
/// - `[128..160]` pending_action_hash (32 B)
/// - `[160..164]` active_memo_page (u32 — enforces sequential CompactMemoPage discovery!)
/// - `[164..168]` active_ct_page (u32 — enforces sequential CiphertextPage discovery!)
/// - `[168..176]` min_ckpt_interval_slots (u64 — minimum slot spacing between permissionless checkpoints!)
/// - `[176..208]` memo_chain_head (32 B — rolling SHA-256 head over all CompactMemoPage records)
/// - `[208..240]` ct_chain_head (32 B — rolling SHA-256 head over all CiphertextPage records)
/// - `[240..244]` auth_memo_count (u32 LE — memos written so far, all of them under `memo_chain_head`)
/// - `[244..248]` auth_ct_count (u32 LE — mails written so far, all of them under `ct_chain_head`)
/// - `[248]`      auth_version (u8: `1` = rolling SHA-256 history)
/// - `[249..256]` reserved (`[0u8; 7]`)
/// - `[256..288]` cluster_id (genesis hash of the cluster)
pub const POOL_CONFIG_SIZE: usize = audren_core::POOL_CONFIG_SIZE;
pub const POOL_CFG_MEMO_HEAD_OFF: usize = audren_core::POOL_CFG_MEMO_HEAD_OFF;
pub const POOL_CFG_CT_HEAD_OFF: usize = audren_core::POOL_CFG_CT_HEAD_OFF;
pub const POOL_CFG_AUTH_MEMO_COUNT_OFF: usize = audren_core::POOL_CFG_AUTH_MEMO_COUNT_OFF;
pub const POOL_CFG_AUTH_CT_COUNT_OFF: usize = audren_core::POOL_CFG_AUTH_CT_COUNT_OFF;
pub const POOL_CFG_AUTH_VERSION_OFF: usize = audren_core::POOL_CFG_AUTH_VERSION_OFF;
pub const POOL_CFG_AUTH_VERSION_V1: u8 = audren_core::POOL_CFG_AUTH_VERSION_V1;
pub const POOL_CFG_CLUSTER_ID_OFF: usize = audren_core::POOL_CFG_CLUSTER_ID_OFF;
pub const DOM_MEMO_CHAIN: &[u8] = audren_core::DOM_MEMO_CHAIN;
pub const DOM_MAIL_CHAIN: &[u8] = audren_core::DOM_MAIL_CHAIN;
pub const PAUSE_LIVE: u8 = 0;
pub const PAUSE_SOFT: u8 = 1;
pub const PAUSE_HARD: u8 = 2;

/// `ImtShard` (`["audren2_imt", epoch_u32, shard_u8]`): **`3,072 B`** — one of 64 shards of spent notes: an indexed SHA-256
/// Merkle tree of depth 30 plus the queue in front of it. Created once by the first spend in the shard, no rent per spend.
/// Layout (rules in `audren_stark_core::wallet::imt::ImtShardMut`):
/// - `[0..8]`       magic (`AUDRIMT2`)
/// - `[8..12]`      epoch (u32)
/// - `[12]`         shard (u8 = `imt_shard_of(nf)`)
/// - `[13]`         bump (u8)
/// - `[16..20]`     next_idx (u32: leaves in the tree, the sentinel included)
/// - `[20..24]`     claimed (u32: nullifiers claimed; the last `claimed - (next_idx - 1)` are not in the tree yet)
/// - `[32..64]`     root of the current tree
/// - `[64..1024]`   frontier (`30 × 32 B`)
/// - `[1024..2048]` roots (`32 × 32 B`: the root after `f` folds is at `f % 32`)
/// - `[2048..3072]` log (`32 × 32 B`: the nullifier with claim index `i` is at `i % 32`)
pub const IMT_SHARD_SIZE: usize = audren_core::IMT_SHARD_SIZE;
pub use audren_core::imt_shard_of;

/// `MaspPool` (`["audren2_masp", epoch_u32]`): **`8,432 B <= 10,240 B`** — `889,192,448` notes/epoch, `O(1)` `<= 1`-hash!
pub const MASP_POOL_HDR: usize = 64;
pub const MASP_ACT_BP_OFF: usize = 64;
pub const MASP_ROOTS_OFF: usize = 64 + ACTIVE_SLOTS * 4; // 240
pub const MASP_POOL_SIZE: usize = MASP_ROOTS_OFF + FOREST_SUBTREES * 32; // 8,432 B <= 10,240 B!

/// Dual-Ring `RootHistory` (`["audren2_hist", epoch_u32]`): **`10,048 B <= 10,240 B`**!
/// Stores `256` op entries (`2 B` each) + `64` 1-hash merge deltas (`148 B` each) ->
/// **`>= 168` appends guaranteed worst-case** (carry cascade), `180–256` appends typical!
/// Layout:
/// - `[0..8]`       magic (`AUDRHST2`)
/// - `[8..12]`      epoch (u32)
/// - `[12..14]`     ops_head (u16, `0..255`)
/// - `[14..16]`     ops_count (u16, `0..=256`)
/// - `[16..18]`     merges_head (u16, `0..63`)
/// - `[18..20]`     merges_count (u16, `0..=64`)
/// - `[20..64]`     reserved
/// - `[64..576]`    `ops_ring[256]` (`256 × [leaf_slot0: u8, merge_slot: u8]`, `merge_slot=0xFF` for 0-hash!)
/// - `[576..10048]` `merges_ring[64]` (`64 × 148 B = 9,472 B`)
pub const HIST_OPS_CAP: usize = 256;
pub const HIST_MERGES_CAP: usize = 64;
pub const HIST_OPS_OFF: usize = 64;
pub const HIST_MERGES_OFF: usize = HIST_OPS_OFF + HIST_OPS_CAP * 2; // 576
pub const ROOT_HIST_SIZE: usize = HIST_MERGES_OFF + HIST_MERGES_CAP * ForestUndoDelta::SERIALIZED_LEN; // 10,048 B <= 10,240 B!

/// Compact Time-Pinned Active-Peaks `CheckpointRing` (`["audren2_ckpt", epoch_u32]`): **`9,952 B <= 10,240 B`**!
/// Stores `6` active-peaks-only snapshots (`1,648 B` each = `44` active roots + `44` active base positions + `64 B` hdr).
/// Reconstructs the full `256`-slot forest from immutable sealed prefix + checkpoint active peaks in `< 10k CU` with 0 hashing!
pub const CHECKPOINT_RING_SIZE: usize = CKPT_RING_SIZE; // 9,952 B <= 10,240 B!

/// `ProofState` (`["audren2_pstate", payer_32B, nonce_u64]`): **`4,288 B <= 10,240 B`**!
/// Authenticated continuation state between TX A (`0x13 StartResumableSpend`) and TX B (`0x14 FinishResumableSpend`)
/// for zero-conjecture `SUITE_2IN_UNION` (`eta = 26`, 2-in/2-out direct payment & merge!).
pub const PROOF_STATE_SB_HASH_OFF: usize = 360;
pub const PROOF_STATE_BOB_HASH_OFF: usize = 392;
pub const PROOF_STATE_CKPT_OFF: usize = 424;
pub const PROOF_STATE_RW_OFF: usize = 592;
pub const PROOF_STATE_CW_OFF: usize = 3680;
pub const PROOF_STATE_NONCE_OFF: usize = 4272;
pub const PROOF_STATE_SIZE: usize = 4288;

/// `LeafPage` (`["audren2_leaf", epoch_u32, page_id_u32]`): **`8,256 B <= 10,240 B`** (`256` commitments/page)
pub const LEAF_PAGE_HDR: usize = 64;
pub const LEAF_PAGE_CAP: usize = 256;
pub const LEAF_PAGE_SIZE: usize = LEAF_PAGE_HDR + LEAF_PAGE_CAP * 32; // 8,256 B <= 10,240 B!

/// `NullifierPage` (`["audren2_nfp", epoch_u32, page_id_u32]`): **`8,256 B <= 10,240 B`** (`256` spent nullifiers/page, lazy auto-init!)
/// Enables 100% pure `getMultipleAccounts` (`gMA`) zero-indexer reconstruction of all 64 `ImtShard` trees!
pub const NF_PAGE_HDR: usize = 64;
pub const NF_PAGE_CAP: usize = 256;
pub const NF_PAGE_SIZE: usize = NF_PAGE_HDR + NF_PAGE_CAP * 32; // 8,256 B <= 10,240 B!

/// `CardAccount` (`["audren2_crd", card_id_32B, config_hash_32B]`): **`304 B`**
/// (`1,024`-tap WOTS+ Card + 100% Deterministic Cold-Seed Recovery + canonical `card_ata` + `config_hash`!)
pub const CARD_ACCOUNT_SIZE: usize = audren_core::CARD_ACCOUNT_SIZE;
/// Permanent closed CardAccount tombstone size (`16 B`: `MAGIC_CARD_CLOSED || 0..` — blocks re-initialization!).
pub const CARD_TOMBSTONE_SIZE: usize = 16;

/// `DefiTicket` (`["audren2_dtkt", epoch_u32, nf1_32B]`): **`544 B`**
/// (2-TX `1.4M`-CU Heavy-DeFi Ticket + Dynamic Cold Recovery + bound `escrow_src_ata`/`escrow_dst_ata` + `funded_delta`!)
pub use audren_core::{DEFI_TICKET_CANCEL_HASH_OFF, DEFI_TICKET_SALT_OFF, DOM_TICKET_CANCEL};
pub const DEFI_TICKET_SIZE: usize = audren_core::DEFI_TICKET_SIZE;

/// `AssetVault` (`["audren2_avlt", epoch_u32, asset_id_lo_u32, asset_id_hi_u32]`): **`288 B`**!
/// Includes `vault_tvl_cap` (`[192..200]`), `tracked_tvl` (`[200..208]`), and optional `deposit_attester` (`[208..240]`)!
pub const ASSET_VAULT_SIZE: usize = 288;

pub const VIEW_TAG_BYTES: usize = 3;      // 24-bit PQ-safe fast scan filter!
pub const SELF_BACKUP_BYTES: usize = 55;  // 12 B nonce + 27 B ct(amount+asset+inv_ref_11B) + 16 B Poly1305 tag (or Contact Channel / DeFi dynamic memo)
pub const COMPACT_MEMO_HDR: usize = 64;
pub const COMPACT_MEMO_ENTRY: usize = 64; // tree_idx[1] + global_pos[4] + flags[1] + view_tag[3] + payload_55[55] -> 0 wasted bytes!
pub const COMPACT_MEMO_CAP: usize = 128;
pub const COMPACT_MEMO_PAGE_SIZE: usize = COMPACT_MEMO_HDR + COMPACT_MEMO_CAP * COMPACT_MEMO_ENTRY; // 8,256 B

pub const MEMO_FLAG_DEPOSIT_SB: u8 = 0;
pub const MEMO_FLAG_SPEND_CHG_SB: u8 = 1;
pub const MEMO_FLAG_DEFI_DST: u8 = 2;
pub const MEMO_FLAG_DEFI_REFUND: u8 = 3;
pub const MEMO_FLAG_CONTACT_CH: u8 = 4;

pub const KEM_MODE_XWING: u8 = 3;
pub const XWING_PK_BYTES: usize = 1_216;          // 1,184 B ML-KEM-768 ek + 32 B X25519 pk
pub const STEALTH_XWING_MAIL_BYTES: usize = 1_166; // 1,120 B X-Wing ct + 3 B view_tag + 27 B ct(incl. 11B inv_ref) + 16 B tag

/// Static Hybrid X-Wing Stealth Directory PDA (`["audren2_sdir", owner_id]`): `1,360 B`. Written once, then only revocable.
pub const STEALTH_DIR_HDR: usize = audren_core::STEALTH_DIR_HDR;
pub const STEALTH_DIR_SIZE: usize = STEALTH_DIR_HDR + XWING_PK_BYTES; // 1,360 B

/// Shared Append-Only `CiphertextPage` (`["audren2_ct", epoch, page_id]`): `9,600 B` (`8` X-Wing `1,166 B` mails/page)!
/// Record header (`12 B`): `rec_len_u16(2) + tree_idx(1) + kem_mode(1) + global_pos(4) + view_tag(3) + pad(1)`
pub const CT_PAGE_HDR: usize = 48;
pub const CT_PAGE_SIZE: usize = 9_600;
pub const CT_REC_HDR: usize = 12;
pub const CT_REC_TOTAL: usize = CT_REC_HDR + STEALTH_XWING_MAIL_BYTES; // 1,178 B
pub const CT_PAGE_CAP: usize = (CT_PAGE_SIZE - CT_PAGE_HDR) / CT_REC_TOTAL; // 8 mails/page

pub const PROOF_BUF_HDR: usize = 48; // magic[8] + authority[32] + total_len[2] + rsv[6]
/// Solana `200 ms` target slot time (`5 slots/sec = 432,000 slots/day`)!
pub const SLOTS_PER_DAY: u64 = 432_000;
pub const MAX_GUARD_SLOTS: u64 = SLOTS_PER_DAY * 30;
pub const MIN_GUARD_SINGLE: u64 = 1_000;
/// Largest `guard_max_out` (net outflow per window) a vault may be configured with.
pub const MAX_GUARD_NET_OUTFLOW: u64 = u64::MAX / 4;
pub const MIN_TIMELOCK_SLOTS: u64 = 100;             // >= 20s even in tests; production sets >= 432,000 (24h)
pub const MAX_TIMELOCK_SLOTS: u64 = SLOTS_PER_DAY * 14;
pub const TIMELOCK_GRACE_SLOTS: u64 = SLOTS_PER_DAY;
pub const MAX_TICKET_EXPIRY_SLOTS: u64 = SLOTS_PER_DAY;
pub const MAX_PSTATE_TTL_SLOTS: u64 = 3_600;         // ~12 min at 200ms slots for TX A -> TX B resumable settle!

pub const MAGIC_CFG: [u8; 8] = *b"AUDRCFG2";
pub const MAGIC_IMT: [u8; 8] = *b"AUDRIMT2";
pub const MAGIC_POOL: [u8; 8] = *b"AUDRMSP2";
pub const MAGIC_HIST: [u8; 8] = *b"AUDRHST2";
pub const MAGIC_CKPT: [u8; 8] = *b"AUDRCKP2";
pub const MAGIC_PSTATE: [u8; 8] = *b"AUDRPST2";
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

pub const ASSET_NATIVE_SOL: u8 = 0;
pub const ASSET_SPL_TOKEN: u8 = 1;
pub const ASSET_TOKEN_2022: u8 = 2;

/// Canonical Solana `BPFLoaderUpgradeab1e11111111111111111111111` program ID (epoch-0 authority gate!).
pub const BPF_LOADER_UPGRADEABLE_ID: [u8; 32] = [
    0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0, 0xe2, 0x10, 0x15, 0x3e, 0xf7, 0x63, 0xae, 0x2b,
    0x00, 0xc2, 0xb9, 0x3d, 0x16, 0xc1, 0x24, 0xd2, 0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80, 0x00, 0x00,
];

pub const SPL_TOKEN_ID: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];
pub const TOKEN_2022_ID: [u8; 32] = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
];

// Explicit custom error codes (`7101..=7151`)
pub const ERR_BAD_IX: u32 = 7101;
pub const ERR_BAD_OWNER: u32 = 7102;
pub const ERR_BAD_PDA: u32 = 7103;
pub const ERR_BAD_MAGIC: u32 = 7104;
pub const ERR_EPOCH_FULL: u32 = 7105;
pub const ERR_BAD_HIST: u32 = 7106;
pub const ERR_DOUBLE_SPEND: u32 = 7109;
pub const ERR_BAD_NOTE: u32 = 7110;
pub const ERR_BAD_AMOUNT: u32 = 7111;
pub const ERR_BAD_RECIPIENT: u32 = 7112;
pub const ERR_INSUFFICIENT_VAULT: u32 = 7113;
pub const ERR_BAD_PROOF_LEN: u32 = 7114;
pub const ERR_BAD_SUITE: u32 = 7115;
pub const ERR_BAD_TOKEN_ACC: u32 = 7119;
pub const ERR_FORBIDDEN_T22_EXT: u32 = 7120;
pub const ERR_UNDER_CREDIT: u32 = 7121;
pub const ERR_OUTFLOW_CAP: u32 = 7122;
pub const ERR_SLIPPAGE: u32 = 7124;
pub const ERR_ESCROW_FIREWALL: u32 = 7125;
pub const ERR_MEMO_FULL: u32 = 7126;
pub const ERR_PARTIAL_FILL: u32 = 7127;
pub const ERR_VAL_OVERFLOW: u32 = 7130;
pub const ERR_RELAYER_MISMATCH: u32 = 7131;
pub const ERR_FREEZABLE_MINT: u32 = 7132;
pub const ERR_EPOCH_MISMATCH: u32 = 7133;
pub const ERR_LEAF_PAGE: u32 = 7134;
pub const ERR_CARD_REPLAY: u32 = 7135;
pub const ERR_TICKET_EXPIRED: u32 = 7136;
pub const ERR_UNAUTHORIZED: u32 = 7137;
pub const ERR_PAUSED: u32 = 7138;
pub const ERR_TIMELOCK_NOT_READY: u32 = 7139;
pub const ERR_SUITE_DISABLED: u32 = 7140;
pub const ERR_BAD_IMT_WIT: u32 = 7141;
pub const ERR_BAD_MEMO_PAGE: u32 = 7142;
pub const ERR_CARD_RECLAIM_TOO_EARLY: u32 = 7143;
pub const ERR_TIMELOCK_EXPIRED: u32 = 7144;
pub const ERR_TVL_CAP: u32 = 7145;
pub const ERR_CKPT_TOO_SOON: u32 = 7146;
pub const ERR_BAD_CKPT: u32 = 7147;
pub const ERR_ATTESTER_REQUIRED: u32 = 7148;
pub const ERR_PSTATE_MISMATCH: u32 = 7149;
pub const ERR_DIR_FINAL: u32 = 7150;
pub const ERR_NULLIFIER_QUEUE_FULL: u32 = 7151;

#[inline]
pub fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
pub fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

#[inline]
pub fn is_all_zero(b: &[u8]) -> bool {
    let mut acc = 0u8;
    for &x in b {
        acc |= x;
    }
    acc == 0
}

#[inline]
pub fn check_sys_prog(sys: &AccountView) -> ProgramResult {
    if sys.address() != &pinocchio_system::ID {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    Ok(())
}

#[inline]
pub fn check_pda(program_id: &Address, acc: &AccountView, seeds: &[&[u8]]) -> ProgramResult {
    let expected = Address::create_program_address(seeds, program_id)
        .map_err(|_| ProgramError::Custom(ERR_BAD_PDA))?;
    if acc.address() != &expected {
        return Err(ProgramError::Custom(ERR_BAD_PDA));
    }
    Ok(())
}

#[inline]
pub fn check_canonical_pda(
    program_id: &Address,
    acc: &AccountView,
    seeds: &[&[u8]],
    bump: u8,
) -> ProgramResult {
    let (expected, exp_bump) = Address::try_find_program_address(seeds, program_id)
        .ok_or(ProgramError::Custom(ERR_BAD_PDA))?;
    if acc.address() != &expected || bump != exp_bump {
        return Err(ProgramError::Custom(ERR_BAD_PDA));
    }
    Ok(())
}

/// Safe PDA creation resistant to pre-funding DoS.
#[inline(never)]
pub fn create_pda_account_safe(
    payer: &AccountView,
    target: &AccountView,
    program_id: &Address,
    space: usize,
    signers: &[Signer],
) -> Result<u64, ProgramError> {
    let lamports_needed = Rent::get()?.try_minimum_balance(space)?;
    if target.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: target,
            lamports: lamports_needed,
            space: space as u64,
            owner: program_id,
        }
        .invoke_signed(signers)?;
    } else {
        if !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        if target.lamports() < lamports_needed {
            Transfer {
                from: payer,
                to: target,
                lamports: lamports_needed - target.lamports(),
            }
            .invoke()?;
        }
        Allocate { account: target, space: space as u64 }.invoke_signed(signers)?;
        Assign { account: target, owner: program_id }.invoke_signed(signers)?;
    }
    Ok(lamports_needed)
}

/// Parsed verified `PoolConfig` metadata.
pub struct PoolConfigMeta {
    pub epoch: u32,
    pub cfg_bump: u8,
    pub paused: u8,
    pub authority: [u8; 32],
    pub guardian: [u8; 32],
    pub active_memo_page: u32,
    pub active_ct_page: u32,
    pub min_ckpt_interval_slots: u64,
    pub cluster_id: [u8; 32],
}

pub fn read_pool_config(
    program_id: &Address,
    cfg_acc: &AccountView,
    expected_epoch: u32,
) -> Result<PoolConfigMeta, ProgramError> {
    read_pool_config_of(program_id, cfg_acc, Some(expected_epoch))
}

/// Reads and checks a `PoolConfig`. `None` accepts any epoch, for what is the same in all of them (`cluster_id`).
#[inline(never)]
pub fn read_pool_config_of(
    program_id: &Address,
    cfg_acc: &AccountView,
    expected_epoch: Option<u32>,
) -> Result<PoolConfigMeta, ProgramError> {
    if !cfg_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let d = cfg_acc.try_borrow()?;
    if d.len() != POOL_CONFIG_SIZE || d[0..8] != MAGIC_CFG {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let epoch = read_u32_le(&d, 8);
    if expected_epoch.is_some_and(|e| e != epoch) {
        return Err(ProgramError::Custom(ERR_EPOCH_MISMATCH));
    }
    let cfg_bump = d[12];
    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, cfg_acc, &[b"audren2_cfg", &ep_b, &[cfg_bump]])?;
    validate_pool_config_history(&d)?;
    let mut authority = [0u8; 32];
    let mut guardian = [0u8; 32];
    authority.copy_from_slice(&d[32..64]);
    guardian.copy_from_slice(&d[64..96]);
    Ok(PoolConfigMeta {
        epoch,
        cfg_bump,
        paused: d[13],
        authority,
        guardian,
        active_memo_page: read_u32_le(&d, 160),
        active_ct_page: read_u32_le(&d, 164),
        min_ckpt_interval_slots: read_u64_le(&d, 168),
        cluster_id: d[POOL_CFG_CLUSTER_ID_OFF..POOL_CONFIG_SIZE].try_into().unwrap(),
    })
}

fn imt_err(e: u32) -> ProgramError {
    ProgramError::Custom(match e {
        IMT_DOUBLE_SPEND => ERR_DOUBLE_SPEND,
        IMT_FULL => ERR_EPOCH_FULL,
        IMT_QUEUE_FULL => ERR_NULLIFIER_QUEUE_FULL,
        _ => ERR_BAD_IMT_WIT,
    })
}

/// Checks that `shard_acc` is the `ImtShard` of `(epoch, shard)`.
#[inline(never)]
fn check_imt_shard(program_id: &Address, shard_acc: &AccountView, epoch: u32, shard: u8) -> ProgramResult {
    if !shard_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let bump = {
        let d = shard_acc.try_borrow()?;
        if d.len() != IMT_SHARD_SIZE || d[0..8] != MAGIC_IMT || read_u32_le(&d, 8) != epoch || d[12] != shard {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        d[13]
    };
    check_pda(program_id, shard_acc, &[b"audren2_imt", &epoch.to_le_bytes(), &[shard], &[bump]])
}

/// Marks `nf_bytes` as spent in its shard. The shard account is created by the first spend in it.
/// Spent already -> `7109`; witness wrong or too old -> `7141`; queue full (fold first) -> `7151`.
#[inline(never)]
pub fn claim_nullifier_imt(
    program_id: &Address,
    payer: &AccountView,
    shard_acc: &mut AccountView,
    epoch: u32,
    nf_bytes: &[u8; 32],
    witness_bytes: &[u8],
) -> ProgramResult {
    let shard = imt_shard_of(nf_bytes);
    if !shard_acc.owned_by(program_id) {
        let ep_b = epoch.to_le_bytes();
        let sh_b = [shard];
        let (expected, bump) = Address::try_find_program_address(&[b"audren2_imt", &ep_b, &sh_b], program_id)
            .ok_or(ProgramError::Custom(ERR_BAD_PDA))?;
        if shard_acc.address() != &expected {
            return Err(ProgramError::Custom(ERR_BAD_PDA));
        }
        let bb = [bump];
        let seeds = [
            Seed::from(b"audren2_imt".as_slice()),
            Seed::from(ep_b.as_slice()),
            Seed::from(sh_b.as_slice()),
            Seed::from(bb.as_slice()),
        ];
        create_pda_account_safe(payer, shard_acc, program_id, IMT_SHARD_SIZE, &[Signer::from(&seeds)])?;
        ImtShardMut::init(&mut shard_acc.try_borrow_mut()?, epoch, shard, bump).map_err(imt_err)?;
    }
    check_imt_shard(program_id, shard_acc, epoch, shard)?;
    let mut d = shard_acc.try_borrow_mut()?;
    ImtShardMut::new(&mut d).and_then(|mut s| s.claim(SolSha256, nf_bytes, witness_bytes)).map_err(imt_err)?;
    Ok(())
}

/// `0x17 FoldNullifiers`: moves claimed nullifiers from a shard's queue into its tree, oldest first. Anyone may send it; it
/// changes nothing about what is spent. Witnesses that somebody else's fold made obsolete are skipped.
///   data: `[0x17, epoch(4), shard(1), n(1), n witnesses]` (each witness is as long as its own `base` says)
///   accounts: `[imt_shard (wr)]`
#[inline(never)]
pub fn ix_fold_nullifiers(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() < 7 || data[6] == 0 || accounts.len() != 1 || !accounts[0].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_imt_shard(program_id, &accounts[0], read_u32_le(data, 1), data[5])?;
    let mut d = accounts[0].try_borrow_mut()?;
    let mut shard = ImtShardMut::new(&mut d).map_err(imt_err)?;
    let mut rest = &data[7..];
    for _ in 0..data[6] {
        let len = imt_witness_len_at(rest).ok_or(ProgramError::Custom(ERR_BAD_IX))?;
        let (witness, tail) = rest.split_at(len);
        shard.fold(SolSha256, witness).map_err(imt_err)?;
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    Ok(())
}

/// Load `forest_roots[0..256]` and `forest_base_pos[0..256]` from `MaspPool`, optionally unwinding
/// **`>= 168` guaranteed (up to `256`) appends** (`64` 1-hash merges in Dual-Ring `RootHistory`) in `< 8k CU`!
/// `target_seq == u32::MAX` uses the latest live `MaspPool` snapshot directly with zero unwinding!
#[inline(never)]
pub fn load_forest_at_target_seq(
    program_id: &Address,
    pool_acc: &AccountView,
    hist_acc: &AccountView,
    target_seq: u32,
    roots: &mut [Digest; FOREST_SUBTREES],
    base_pos: &mut [u32; FOREST_SUBTREES],
) -> Result<(u32, u32), ProgramError> {
    if !pool_acc.owned_by(program_id) || !hist_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let pd = pool_acc.try_borrow()?;
    if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let epoch = read_u32_le(&pd, 8);
    let pool_bump = pd[12];
    let hist_bump = pd[13];
    let mut sealed_count = pd[14];
    let live_next_seq = read_u32_le(&pd, 16);
    let mut next_seq = live_next_seq;
    let mut digits = [0u8; MERKLE_DEPTH_4ARY];
    digits.copy_from_slice(&pd[20..20 + MERKLE_DEPTH_4ARY]);
    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, pool_acc, &[b"audren2_masp", &ep_b, &[pool_bump]])?;
    check_pda(program_id, hist_acc, &[b"audren2_hist", &ep_b, &[hist_bump]])?;

    let mut active_bp = [UNOCCUPIED_BASE_POS; ACTIVE_SLOTS];
    for i in 0..ACTIVE_SLOTS {
        active_bp[i] = read_u32_le(&pd, MASP_ACT_BP_OFF + i * 4);
    }
    #[cfg(target_endian = "little")]
    unsafe {
        let dst = core::slice::from_raw_parts_mut(roots.as_mut_ptr() as *mut u8, FOREST_SUBTREES * 32);
        dst.copy_from_slice(&pd[MASP_ROOTS_OFF..MASP_ROOTS_OFF + FOREST_SUBTREES * 32]);
    }
    #[cfg(not(target_endian = "little"))]
    for i in 0..FOREST_SUBTREES {
        let off = MASP_ROOTS_OFF + i * 32;
        let arr: &[u8; 32] = pd[off..off + 32].try_into().unwrap();
        roots[i] = digest_from_bytes(arr).map_err(ProgramError::Custom)?;
    }
    drop(pd);

    if target_seq != u32::MAX && target_seq != next_seq {
        if target_seq > next_seq {
            return Err(ProgramError::Custom(ERR_BAD_HIST));
        }
        let back = (next_seq - target_seq) as usize;
        let hd = hist_acc.try_borrow()?;
        if hd.len() != ROOT_HIST_SIZE || hd[0..8] != MAGIC_HIST || read_u32_le(&hd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let ops_head = read_u16_le(&hd, 12) as usize;
        let ops_count = read_u16_le(&hd, 14) as usize;
        let merges_head = read_u16_le(&hd, 16) as usize;
        let merges_count = read_u16_le(&hd, 18) as usize;
        if back > ops_count || back > HIST_OPS_CAP || merges_count > HIST_MERGES_CAP {
            return Err(ProgramError::Custom(ERR_BAD_HIST));
        }
        let mut merges_used = 0usize;
        for step in 0..back {
            let op_idx = (ops_head + HIST_OPS_CAP - 1 - step) % HIST_OPS_CAP;
            let op_off = HIST_OPS_OFF + op_idx * 2;
            let s0 = hd[op_off] as usize;
            let merge_slot = hd[op_off + 1];

            if next_seq == 0 || digits[0] == 0 || s0 >= 4 || (s0 + 1) as u8 != digits[0] {
                return Err(ProgramError::Custom(ERR_BAD_HIST));
            }
            roots[212 + s0] = UNOCCUPIED_ROOT;
            active_bp[s0] = UNOCCUPIED_BASE_POS;
            digits[0] -= 1;
            next_seq -= 1;

            if merge_slot != 0xFF {
                if merges_used >= merges_count {
                    return Err(ProgramError::Custom(ERR_BAD_HIST));
                }
                let expected_mslot = (merges_head + HIST_MERGES_CAP - 1 - merges_used) % HIST_MERGES_CAP;
                if merge_slot as usize != expected_mslot {
                    return Err(ProgramError::Custom(ERR_BAD_HIST));
                }
                merges_used += 1;

                let moff = HIST_MERGES_OFF + expected_mslot * ForestUndoDelta::SERIALIZED_LEN;
                let delta = ForestUndoDelta::read_from(&hd[moff..moff + ForestUndoDelta::SERIALIZED_LEN])
                    .map_err(ProgramError::Custom)?;
                let k = delta.merged_k as usize;
                if delta.merged_k == 0xFF || k >= MERKLE_DEPTH_4ARY || digits[k] != 0 {
                    return Err(ProgramError::Custom(ERR_BAD_HIST));
                }
                let dst = delta.dst_slot as usize;
                if k + 1 < MERKLE_DEPTH_4ARY {
                    if !(212..FOREST_SUBTREES).contains(&dst) || digits[k + 1] == 0 {
                        return Err(ProgramError::Custom(ERR_BAD_HIST));
                    }
                    roots[dst] = UNOCCUPIED_ROOT;
                    active_bp[dst - 212] = UNOCCUPIED_BASE_POS;
                    digits[k + 1] -= 1;
                } else {
                    if dst >= 212 || sealed_count == 0 || dst + 1 != sealed_count as usize {
                        return Err(ProgramError::Custom(ERR_BAD_HIST));
                    }
                    roots[dst] = UNOCCUPIED_ROOT;
                    sealed_count -= 1;
                }
                let base_slot = 212 + 4 * k;
                let base_act = 4 * k;
                roots[base_slot..(4 + base_slot)].copy_from_slice(&delta.old_digests);
                active_bp[base_act..(4 + base_act)].copy_from_slice(&delta.old_base_pos);
                digits[k] = 4;
            }
        }
    }

    build_full_base_pos(&active_bp, sealed_count, base_pos);
    Ok((epoch, live_next_seq))
}

/// Reconstruct the exact `256`-slot forest for a time-pinned `target_seq` from `CheckpointRing` + immutable sealed prefix
/// in `MaspPool` (`< 10k CU`, `0` hashing)! Defeats single-slot deposit-burst `RootHistory` eviction DoS!
#[inline(never)]
pub fn load_forest_from_checkpoint(
    program_id: &Address,
    pool_acc: &AccountView,
    ckpt_acc: &AccountView,
    target_seq: u32,
    roots: &mut [Digest; FOREST_SUBTREES],
    base_pos: &mut [u32; FOREST_SUBTREES],
) -> Result<(u32, u32), ProgramError> {
    if target_seq == u32::MAX {
        return Err(ProgramError::Custom(ERR_BAD_CKPT));
    }
    if !pool_acc.owned_by(program_id) || !ckpt_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let pd = pool_acc.try_borrow()?;
    if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let epoch = read_u32_le(&pd, 8);
    let pool_bump = pd[12];
    let live_sealed_count = pd[14];
    let live_next_seq = read_u32_le(&pd, 16);
    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, pool_acc, &[b"audren2_masp", &ep_b, &[pool_bump]])?;

    let cd = ckpt_acc.try_borrow()?;
    if cd.len() != CHECKPOINT_RING_SIZE || cd[0..8] != MAGIC_CKPT || read_u32_le(&cd, 8) != epoch {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let ckpt_bump = cd[12];
    let count = (cd[14] as usize).min(CKPT_RING_CAP);
    check_pda(program_id, ckpt_acc, &[b"audren2_ckpt", &ep_b, &[ckpt_bump]])?;

    let mut found_off: Option<usize> = None;
    for i in 0..count {
        let off = CKPT_RING_HDR + i * ACTIVE_CKPT_SIZE;
        if read_u32_le(&cd, off) == target_seq {
            found_off = Some(off);
            break;
        }
    }
    let off = found_off.ok_or(ProgramError::Custom(ERR_BAD_CKPT))?;
    let ckpt_sealed = cd[off + 12];
    if ckpt_sealed > live_sealed_count || target_seq > live_next_seq {
        return Err(ProgramError::Custom(ERR_BAD_CKPT));
    }

    let sealed_n = ckpt_sealed as usize;
    #[cfg(target_endian = "little")]
    unsafe {
        if sealed_n > 0 {
            let dst = core::slice::from_raw_parts_mut(roots.as_mut_ptr() as *mut u8, sealed_n * 32);
            dst.copy_from_slice(&pd[MASP_ROOTS_OFF..MASP_ROOTS_OFF + sealed_n * 32]);
        }
    }
    #[cfg(not(target_endian = "little"))]
    for i in 0..sealed_n {
        let roff = MASP_ROOTS_OFF + i * 32;
        let arr: &[u8; 32] = pd[roff..roff + 32].try_into().unwrap();
        roots[i] = digest_from_bytes(arr).map_err(ProgramError::Custom)?;
    }
    for i in sealed_n..212 {
        roots[i] = UNOCCUPIED_ROOT;
    }

    let mut active_bp = [UNOCCUPIED_BASE_POS; ACTIVE_SLOTS];
    let bp_base = off + ACTIVE_CKPT_HDR;
    for i in 0..ACTIVE_SLOTS {
        active_bp[i] = read_u32_le(&cd, bp_base + i * 4);
    }
    let rt_base = bp_base + ACTIVE_SLOTS * 4;
    #[cfg(target_endian = "little")]
    unsafe {
        let dst = core::slice::from_raw_parts_mut(roots[212..].as_mut_ptr() as *mut u8, ACTIVE_SLOTS * 32);
        dst.copy_from_slice(&cd[rt_base..rt_base + ACTIVE_SLOTS * 32]);
    }
    #[cfg(not(target_endian = "little"))]
    for i in 0..ACTIVE_SLOTS {
        let roff = rt_base + i * 32;
        let arr: &[u8; 32] = cd[roff..roff + 32].try_into().unwrap();
        roots[212 + i] = digest_from_bytes(arr).map_err(ProgramError::Custom)?;
    }

    build_full_base_pos(&active_bp, ckpt_sealed, base_pos);
    Ok((epoch, live_next_seq))
}

/// Pin a time-spaced `1,648 B` active-peaks-only checkpoint into `CheckpointRing` (permissionless!).
#[inline(never)]
pub fn pin_checkpoint_ring(
    program_id: &Address,
    pool_acc: &AccountView,
    cfg_acc: &AccountView,
    ckpt_acc: &mut AccountView,
) -> Result<u32, ProgramError> {
    if !pool_acc.owned_by(program_id) || !ckpt_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let pd = pool_acc.try_borrow()?;
    if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let epoch = read_u32_le(&pd, 8);
    let pool_bump = pd[12];
    let sealed_count = pd[14];
    let live_next_seq = read_u32_le(&pd, 16);
    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, pool_acc, &[b"audren2_masp", &ep_b, &[pool_bump]])?;

    let cfg = read_pool_config(program_id, cfg_acc, epoch)?;
    let now_slot = Clock::get()?.slot;

    let ckpt_bump = {
        let cd = ckpt_acc.try_borrow()?;
        if cd.len() != CHECKPOINT_RING_SIZE || cd[0..8] != MAGIC_CKPT || read_u32_le(&cd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        cd[12]
    };
    check_pda(program_id, ckpt_acc, &[b"audren2_ckpt", &ep_b, &[ckpt_bump]])?;

    let mut cd = ckpt_acc.try_borrow_mut()?;
    let head = cd[13] as usize;
    let count = cd[14] as usize;
    let last_pin_slot = read_u64_le(&cd, 16);
    if count > 0 && now_slot < last_pin_slot.saturating_add(cfg.min_ckpt_interval_slots) {
        return Err(ProgramError::Custom(ERR_CKPT_TOO_SOON));
    }
    if head >= CKPT_RING_CAP {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }

    let off = CKPT_RING_HDR + head * ACTIVE_CKPT_SIZE;
    cd[off..off + ACTIVE_CKPT_HDR].fill(0);
    cd[off..off + 4].copy_from_slice(&live_next_seq.to_le_bytes());
    cd[off + 4..off + 12].copy_from_slice(&now_slot.to_le_bytes());
    cd[off + 12] = sealed_count;
    cd[off + 13..off + 13 + MERKLE_DEPTH_4ARY].copy_from_slice(&pd[20..20 + MERKLE_DEPTH_4ARY]);
    let bp_base = off + ACTIVE_CKPT_HDR;
    cd[bp_base..bp_base + ACTIVE_SLOTS * 4].copy_from_slice(&pd[MASP_ACT_BP_OFF..MASP_ACT_BP_OFF + ACTIVE_SLOTS * 4]);
    let rt_base = bp_base + ACTIVE_SLOTS * 4;
    let pool_act_rt_off = MASP_ROOTS_OFF + 212 * 32;
    cd[rt_base..rt_base + ACTIVE_SLOTS * 32].copy_from_slice(&pd[pool_act_rt_off..pool_act_rt_off + ACTIVE_SLOTS * 32]);

    cd[13] = ((head + 1) % CKPT_RING_CAP) as u8;
    if count < CKPT_RING_CAP {
        cd[14] = (count + 1) as u8;
    }
    cd[16..24].copy_from_slice(&now_slot.to_le_bytes());
    Ok(live_next_seq)
}

/// Append ONE note commitment `cm` into `MaspPool` (`O(1)` `<= 1` Poseidon2 hash!) and push into Dual-Ring `RootHistory`!
#[inline(never)]
pub fn append_note_to_masp(
    pool_acc: &mut AccountView,
    hist_acc: &mut AccountView,
    cm: Digest,
) -> Result<u32, ProgramError> {
    let mut pd = pool_acc.try_borrow_mut()?;
    if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if pd[15] != 0 {
        return Err(ProgramError::Custom(ERR_EPOCH_FULL));
    }
    let next_seq = read_u32_le(&pd, 16);
    if next_seq >= EPOCH_CAPACITY {
        pd[15] = 1;
        return Err(ProgramError::Custom(ERR_EPOCH_FULL));
    }
    let mut sealed_count = pd[14];
    let mut digits = [0u8; MERKLE_DEPTH_4ARY];
    digits.copy_from_slice(&pd[20..20 + MERKLE_DEPTH_4ARY]);

    let mut undo = ForestUndoDelta::empty();
    let mut merge_k: Option<usize> = None;
    for k in 0..MERKLE_DEPTH_4ARY {
        if digits[k] == 4 {
            merge_k = Some(k);
            break;
        }
    }
    if let Some(k) = merge_k {
        let base_slot = 212 + 4 * k;
        let base_act = 4 * k;
        let mut ch = [UNOCCUPIED_ROOT; 4];
        let mut bps = [UNOCCUPIED_BASE_POS; 4];
        for s in 0..4 {
            let roff = MASP_ROOTS_OFF + (base_slot + s) * 32;
            let arr: &[u8; 32] = pd[roff..roff + 32].try_into().unwrap();
            ch[s] = digest_from_bytes(arr).map_err(ProgramError::Custom)?;
            bps[s] = read_u32_le(&pd, MASP_ACT_BP_OFF + (base_act + s) * 4);
        }
        undo.merged_k = k as u8;
        undo.old_digests = ch;
        undo.old_base_pos = bps;
        let parent = audren_stark_core::poseidon2::hash_merkle_4ary(k, &ch[0], &ch[1], &ch[2], &ch[3]);
        let parent_b = digest_to_bytes(&parent);
        let parent_bp = bps[0];
        let unoc_b = digest_to_bytes(&UNOCCUPIED_ROOT);
        let unoc_bp_b = UNOCCUPIED_BASE_POS.to_le_bytes();

        for s in 0..4 {
            let roff = MASP_ROOTS_OFF + (base_slot + s) * 32;
            pd[roff..roff + 32].copy_from_slice(&unoc_b);
            let boff = MASP_ACT_BP_OFF + (base_act + s) * 4;
            pd[boff..boff + 4].copy_from_slice(&unoc_bp_b);
        }
        digits[k] = 0;

        if k + 1 < MERKLE_DEPTH_4ARY {
            let dst_s = digits[k + 1] as usize;
            if dst_s >= 4 {
                return Err(ProgramError::Custom(ERR_EPOCH_FULL));
            }
            let dst_act = 4 * (k + 1) + dst_s;
            let dst_slot = 212 + dst_act;
            let roff = MASP_ROOTS_OFF + dst_slot * 32;
            pd[roff..roff + 32].copy_from_slice(&parent_b);
            let boff = MASP_ACT_BP_OFF + dst_act * 4;
            pd[boff..boff + 4].copy_from_slice(&parent_bp.to_le_bytes());
            digits[k + 1] = (dst_s + 1) as u8;
            undo.dst_slot = dst_slot as u8;
        } else {
            let sc = sealed_count as usize;
            if sc >= 212 {
                return Err(ProgramError::Custom(ERR_EPOCH_FULL));
            }
            let roff = MASP_ROOTS_OFF + sc * 32;
            pd[roff..roff + 32].copy_from_slice(&parent_b);
            sealed_count = (sc + 1) as u8;
            undo.dst_slot = sc as u8;
        }
    }

    let s0 = digits[0] as usize;
    if s0 >= 4 {
        return Err(ProgramError::Custom(ERR_EPOCH_FULL));
    }
    let roff = MASP_ROOTS_OFF + (212 + s0) * 32;
    pd[roff..roff + 32].copy_from_slice(&digest_to_bytes(&cm));
    let boff = MASP_ACT_BP_OFF + s0 * 4;
    pd[boff..boff + 4].copy_from_slice(&next_seq.to_le_bytes());
    digits[0] = (s0 + 1) as u8;
    undo.leaf_slot0 = s0 as u8;

    let new_seq = next_seq + 1;
    pd[14] = sealed_count;
    if new_seq >= EPOCH_CAPACITY {
        pd[15] = 1;
    }
    pd[16..20].copy_from_slice(&new_seq.to_le_bytes());
    pd[20..20 + MERKLE_DEPTH_4ARY].copy_from_slice(&digits);
    drop(pd);

    // Push into Dual-Ring `RootHistory` (`ops_ring[256]` + `merges_ring[64]`)!
    let mut hd = hist_acc.try_borrow_mut()?;
    if hd.len() != ROOT_HIST_SIZE || hd[0..8] != MAGIC_HIST {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let ops_head = read_u16_le(&hd, 12) as usize;
    let ops_count = read_u16_le(&hd, 14) as usize;
    let merges_head = read_u16_le(&hd, 16) as usize;
    let merges_count = read_u16_le(&hd, 18) as usize;

    let merge_slot_u8 = if undo.merged_k != 0xFF {
        let moff = HIST_MERGES_OFF + merges_head * ForestUndoDelta::SERIALIZED_LEN;
        undo.write_to(&mut hd[moff..moff + ForestUndoDelta::SERIALIZED_LEN]);
        let next_mh = ((merges_head + 1) % HIST_MERGES_CAP) as u16;
        let next_mc = if merges_count < HIST_MERGES_CAP { (merges_count + 1) as u16 } else { HIST_MERGES_CAP as u16 };
        hd[16..18].copy_from_slice(&next_mh.to_le_bytes());
        hd[18..20].copy_from_slice(&next_mc.to_le_bytes());
        merges_head as u8
    } else {
        0xFFu8
    };
    let op_off = HIST_OPS_OFF + ops_head * 2;
    hd[op_off] = undo.leaf_slot0;
    hd[op_off + 1] = merge_slot_u8;
    let next_oh = ((ops_head + 1) % HIST_OPS_CAP) as u16;
    let next_oc = if ops_count < HIST_OPS_CAP { (ops_count + 1) as u16 } else { HIST_OPS_CAP as u16 };
    hd[12..14].copy_from_slice(&next_oh.to_le_bytes());
    hd[14..16].copy_from_slice(&next_oc.to_le_bytes());

    Ok(next_seq)
}

/// Append one note commitment `cm` at exact sequential position `global_pos` into `LeafPage(epoch, global_pos >> 8)`!
#[inline(never)]
pub fn append_leaf_to_page(
    program_id: &Address,
    page_acc: &mut AccountView,
    epoch: u32,
    global_pos: u32,
    cm: &Digest,
) -> ProgramResult {
    if !page_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_LEAF_PAGE));
    }
    let page_id = global_pos >> 8;
    let slot = (global_pos & 255) as usize;
    let bump = {
        let d = page_acc.try_borrow()?;
        if d.len() != LEAF_PAGE_SIZE
            || d[0..8] != MAGIC_LEAF
            || read_u32_le(&d, 8) != epoch
            || read_u32_le(&d, 12) != page_id
        {
            return Err(ProgramError::Custom(ERR_LEAF_PAGE));
        }
        d[18]
    };
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_pda(program_id, page_acc, &[b"audren2_leaf", &ep_b, &pg_b, &[bump]])?;
    let mut d = page_acc.try_borrow_mut()?;
    let count = read_u16_le(&d, 16) as usize;
    if count != slot {
        return Err(ProgramError::Custom(ERR_LEAF_PAGE));
    }
    let off = LEAF_PAGE_HDR + slot * 32;
    d[off..off + 32].copy_from_slice(&digest_to_bytes(cm));
    d[16..18].copy_from_slice(&((slot + 1) as u16).to_le_bytes());
    Ok(())
}

/// Read live spent-nullifier count (`nf_count`, `u32` LE at `MaspPool[32..36]`).
#[inline(never)]
pub fn read_masp_nf_count(program_id: &Address, pool_acc: &AccountView) -> Result<u32, ProgramError> {
    if !pool_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let pd = pool_acc.try_borrow()?;
    if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    Ok(read_u32_le(&pd, 32))
}

/// Append one spent nullifier `nf_bytes` at sequential index `nf_seq` into `NullifierPage(epoch, nf_seq >> 8)`!
/// Lazily auto-creates the PDA on `slot == 0` (exact same zero-crank ergonomics as `claim_nullifier_imt`).
#[inline(never)]
pub fn append_nf_to_page(
    program_id: &Address,
    payer: &AccountView,
    page_acc: &mut AccountView,
    epoch: u32,
    nf_seq: u32,
    nf_bytes: &[u8; 32],
) -> ProgramResult {
    let page_id = nf_seq >> 8;
    let slot = (nf_seq & 255) as usize;
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();

    if !page_acc.owned_by(program_id) {
        if slot != 0 {
            return Err(ProgramError::Custom(ERR_LEAF_PAGE));
        }
        let (expected, bump) = Address::try_find_program_address(&[b"audren2_nfp", &ep_b, &pg_b], program_id)
            .ok_or(ProgramError::Custom(ERR_BAD_PDA))?;
        if page_acc.address() != &expected {
            return Err(ProgramError::Custom(ERR_BAD_PDA));
        }
        let bb = [bump];
        let seeds = [
            Seed::from(b"audren2_nfp".as_slice()),
            Seed::from(ep_b.as_slice()),
            Seed::from(pg_b.as_slice()),
            Seed::from(bb.as_slice()),
        ];
        create_pda_account_safe(payer, page_acc, program_id, NF_PAGE_SIZE, &[Signer::from(&seeds)])?;
        let mut d = page_acc.try_borrow_mut()?;
        d.fill(0);
        d[0..8].copy_from_slice(&MAGIC_NF_PAGE);
        d[8..12].copy_from_slice(&ep_b);
        d[12..16].copy_from_slice(&pg_b);
        d[18] = bump;
    }

    let bump = {
        let d = page_acc.try_borrow()?;
        if d.len() != NF_PAGE_SIZE
            || d[0..8] != MAGIC_NF_PAGE
            || read_u32_le(&d, 8) != epoch
            || read_u32_le(&d, 12) != page_id
        {
            return Err(ProgramError::Custom(ERR_LEAF_PAGE));
        }
        d[18]
    };
    check_pda(program_id, page_acc, &[b"audren2_nfp", &ep_b, &pg_b, &[bump]])?;
    let mut d = page_acc.try_borrow_mut()?;
    let count = read_u16_le(&d, 16) as usize;
    if count != slot {
        return Err(ProgramError::Custom(ERR_LEAF_PAGE));
    }
    let off = NF_PAGE_HDR + slot * 32;
    d[off..off + 32].copy_from_slice(nf_bytes);
    d[16..18].copy_from_slice(&((slot + 1) as u16).to_le_bytes());
    Ok(())
}

/// Record 1 or 2 spent nullifiers into sequential `NullifierPage`s and advance `MaspPool.nf_count` (`[32..36]`).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn record_nf_pages_and_bump_count(
    program_id: &Address,
    accounts: &mut [AccountView],
    epoch: u32,
    live_nf_count: u32,
    nf_idx1: usize,
    nf_idx2: Option<usize>,
    nf1_bytes: &[u8; 32],
    nf2_opt: Option<&[u8; 32]>,
) -> ProgramResult {
    {
        let (left, right) = accounts.split_at_mut(nf_idx1);
        append_nf_to_page(program_id, &left[0], &mut right[0], epoch, live_nf_count, nf1_bytes)?;
    }
    let new_nf_count = if let Some(nf2_bytes) = nf2_opt {
        let next_seq = live_nf_count.checked_add(1).ok_or(ProgramError::Custom(ERR_EPOCH_FULL))?;
        let target_idx = if (next_seq >> 8) == (live_nf_count >> 8) {
            nf_idx1
        } else {
            nf_idx2.ok_or(ProgramError::Custom(ERR_LEAF_PAGE))?
        };
        let (left, right) = accounts.split_at_mut(target_idx);
        append_nf_to_page(program_id, &left[0], &mut right[0], epoch, next_seq, nf2_bytes)?;
        next_seq.checked_add(1).ok_or(ProgramError::Custom(ERR_EPOCH_FULL))?
    } else {
        live_nf_count.checked_add(1).ok_or(ProgramError::Custom(ERR_EPOCH_FULL))?
    };
    let mut pd = accounts[1].try_borrow_mut()?;
    pd[32..36].copy_from_slice(&new_nf_count.to_le_bytes());
    Ok(())
}

#[allow(dead_code)]
const _: usize = core::mem::size_of::<RedundantForest>();

#[inline(never)]
pub fn validate_token_2022_mint(mint: &AccountView, allow_freezable: bool) -> Result<u8, ProgramError> {
    if mint.owner().as_ref() != TOKEN_2022_ID {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let data = mint.try_borrow()?;
    if data.len() < 82 || data[45] != 1 {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    if read_u32_le(&data, 46) != 0 && !allow_freezable {
        return Err(ProgramError::Custom(ERR_FREEZABLE_MINT));
    }
    let decimals = data[44];
    if data.len() > 165 {
        if data[165] != 1 {
            return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
        }
        let mut pos = 166usize;
        while pos + 4 <= data.len() {
            let ext_type = read_u16_le(&data, pos);
            let ext_len = read_u16_le(&data, pos + 2) as usize;
            if ext_type == 0 {
                break;
            }
            // Allowlisted safe Mint-only Token-2022 extensions:
            //   1 = TransferFeeConfig, 18 = MetadataPointer, 19 = TokenMetadata,
            //  20 = GroupPointer, 21 = TokenGroup, 22 = GroupMemberPointer, 23 = TokenGroupMember.
            if !matches!(ext_type, 1 | 18 | 19 | 20 | 21 | 22 | 23) {
                return Err(ProgramError::Custom(ERR_FORBIDDEN_T22_EXT));
            }
            pos = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(ext_len))
                .ok_or(ProgramError::Custom(ERR_BAD_TOKEN_ACC))?;
            if pos > data.len() {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
        }
    }
    Ok(decimals)
}

#[inline(never)]
pub fn validate_classic_spl_mint(mint: &AccountView, allow_freezable: bool) -> Result<u8, ProgramError> {
    if mint.owner().as_ref() != SPL_TOKEN_ID {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let data = mint.try_borrow()?;
    if data.len() != 82 || data[45] != 1 {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    if read_u32_le(&data, 46) != 0 && !allow_freezable {
        return Err(ProgramError::Custom(ERR_FREEZABLE_MINT));
    }
    Ok(data[44])
}

#[inline(never)]
pub fn read_verified_token_balance(
    tok_acc: &AccountView,
    expected_tok_prog: &[u8; 32],
    expected_mint: &[u8; 32],
    expected_owner: Option<&[u8; 32]>,
    require_clean_vault: bool,
) -> Result<u64, ProgramError> {
    if tok_acc.owner().as_ref() != expected_tok_prog {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let d = tok_acc.try_borrow()?;
    if d.len() < 165 || d[108] != 1 {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    if &d[0..32] != expected_mint {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    if let Some(exp_own) = expected_owner {
        if &d[32..64] != exp_own {
            return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
        }
    }
    if require_clean_vault && (read_u32_le(&d, 72) != 0 || read_u32_le(&d, 129) != 0) {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    Ok(read_u64_le(&d, 64))
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn spl_transfer_checked(
    token_prog: &AccountView,
    src: &AccountView,
    mint: &AccountView,
    dst: &AccountView,
    auth: &AccountView,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> ProgramResult {
    let mut ix_data = [0u8; 10];
    ix_data[0] = 12; // TransferChecked
    ix_data[1..9].copy_from_slice(&amount.to_le_bytes());
    ix_data[9] = decimals;
    let metas = [
        InstructionAccount::writable(src.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(dst.address()),
        InstructionAccount::readonly_signer(auth.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[src, mint, dst, auth], signers)
}

#[inline(never)]
pub fn t22_mint_has_transfer_fee(mint: &AccountView) -> bool {
    if mint.owner().as_ref() != TOKEN_2022_ID {
        return false;
    }
    let Ok(data) = mint.try_borrow() else {
        return false;
    };
    if data.len() <= 165 || data[165] != 1 {
        return false;
    }
    let mut pos = 166usize;
    while pos + 4 <= data.len() {
        let ext_type = read_u16_le(&data, pos);
        let ext_len = read_u16_le(&data, pos + 2) as usize;
        if ext_type == 0 {
            break;
        }
        if ext_type == 1 {
            return true;
        }
        pos = match pos.checked_add(4).and_then(|p| p.checked_add(ext_len)) {
            Some(p) if p <= data.len() => p,
            _ => break,
        };
    }
    false
}

#[inline(never)]
pub fn spl_init_account3(
    token_prog: &AccountView,
    acc: &AccountView,
    mint: &AccountView,
    owner: &[u8; 32],
) -> ProgramResult {
    let mut ix_data = [0u8; 33];
    ix_data[0] = 18; // InitializeAccount3
    ix_data[1..33].copy_from_slice(owner);
    let metas = [
        InstructionAccount::writable(acc.address()),
        InstructionAccount::readonly(mint.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[acc, mint], &[])
}

#[inline(never)]
pub fn spl_close_account(
    token_prog: &AccountView,
    acc: &AccountView,
    dst: &AccountView,
    auth: &AccountView,
    signers: &[Signer],
) -> ProgramResult {
    let ix_data = [9u8]; // CloseAccount
    let metas = [
        InstructionAccount::writable(acc.address()),
        InstructionAccount::writable(dst.address()),
        InstructionAccount::readonly_signer(auth.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[acc, dst, auth], signers)
}

/// Moves `amount` from an escrow token account into the pool's own vault account, signed by the escrow PDA, and
/// returns what the vault really received (less than `amount` when the mint charges a transfer fee).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn sweep_escrow_to_vault(
    token_prog: &AccountView,
    escrow_ata: &AccountView,
    mint: &AccountView,
    vault_ata: &AccountView,
    escrow_auth: &AccountView,
    vm: &VaultMeta,
    amount: u64,
    signers: &[Signer],
) -> Result<u64, ProgramError> {
    let before = read_verified_token_balance(vault_ata, &vm.tok_prog_key, &vm.mint_key, None, false)?;
    spl_transfer_checked(token_prog, escrow_ata, mint, vault_ata, escrow_auth, amount, vm.decimals, signers)?;
    let after = read_verified_token_balance(vault_ata, &vm.tok_prog_key, &vm.mint_key, None, false)?;
    after.checked_sub(before).ok_or(ProgramError::Custom(ERR_UNDER_CREDIT))
}

/// Refuses to credit an attested vault unless its `deposit_attester` signs, as the account at `idx`
/// (`[0; 32]` = permissionless vault, no account needed). Every path that mints a note from tokens that come from
/// outside the vault must call this: `0x03`, `0x05`, `0x0D`/`0x0E` mode 0, and `0x12` with re-shield.
/// A swap's leftover has its own check, `require_leftover_attester`.
#[inline(never)]
pub fn require_deposit_attester(
    accounts: &[AccountView],
    idx: usize,
    deposit_attester: &[u8; 32],
) -> ProgramResult {
    if is_all_zero(deposit_attester) {
        return Ok(());
    }
    match accounts.get(idx) {
        Some(a) if a.is_signer() && a.address().as_ref() == deposit_attester => Ok(()),
        _ => Err(ProgramError::Custom(ERR_ATTESTER_REQUIRED)),
    }
}

/// The source vault's side of `require_deposit_attester`, for the note a swap leaves over. The router may have sent the
/// input away and put tokens from outside in its place, so an attested source vault wants its attester's signature too:
/// any account from `first_idx` on, where the destination's attester sits. One signature serves both when it is the same key.
#[inline(never)]
pub fn require_leftover_attester(accounts: &[AccountView], first_idx: usize, src_attester: &[u8; 32]) -> ProgramResult {
    let signed = |tail: &[AccountView]| tail.iter().any(|a| a.is_signer() && a.address().as_ref() == src_attester);
    if is_all_zero(src_attester) || accounts.get(first_idx..).is_some_and(signed) {
        return Ok(());
    }
    Err(ProgramError::Custom(ERR_ATTESTER_REQUIRED))
}

/// Whether a token account wraps SOL, so that its lamports above the rent are its balance. Read from the account and not
/// from the mint, because Token-2022 has a wrapped-SOL mint of its own.
pub fn wraps_sol(tok_acc: &AccountView) -> Result<bool, ProgramError> {
    let d = tok_acc.try_borrow()?;
    Ok(d.len() >= 165 && read_u32_le(&d, 109) == 1)
}

/// Brings a wrapped-SOL token account's `amount` up to its lamports (`SyncNative`), so that SOL sent to it by a plain
/// transfer counts as balance. Does nothing for any other token account, and nothing when there is no such SOL: the token
/// programs subtract today's rent, so on an account opened at a lower rent `SyncNative` would fail or shrink the balance.
#[inline(never)]
pub fn sync_native_if_wrapped(token_prog: &AccountView, tok_acc: &AccountView) -> ProgramResult {
    if !wraps_sol(tok_acc)? {
        return Ok(());
    }
    let synced = read_u64_le(&tok_acc.try_borrow()?, 64);
    let rent = Rent::get()?.try_minimum_balance(tok_acc.data_len())?;
    if tok_acc.lamports() <= synced.saturating_add(rent) {
        return Ok(());
    }
    let ix_data = [17u8]; // SyncNative
    let metas = [InstructionAccount::writable(tok_acc.address())];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[tok_acc], &[])
}

#[inline(never)]
pub fn t22_harvest_if_withheld(
    token_prog: &AccountView,
    mint: &AccountView,
    tok_acc: &AccountView,
) -> ProgramResult {
    if token_prog.address().as_ref() != TOKEN_2022_ID {
        return Ok(());
    }
    let has_withheld = {
        let d = tok_acc.try_borrow()?;
        let mut found = false;
        if d.len() > 166 && d[165] == 2 {
            let mut pos = 166usize;
            while pos + 4 <= d.len() {
                let ext_type = read_u16_le(&d, pos);
                let ext_len = read_u16_le(&d, pos + 2) as usize;
                if ext_type == 0 {
                    break;
                }
                if ext_type == 2 && ext_len >= 8 && pos + 4 + 8 <= d.len() {
                    if read_u64_le(&d, pos + 4) > 0 {
                        found = true;
                    }
                    break;
                }
                pos = match pos.checked_add(4).and_then(|p| p.checked_add(ext_len)) {
                    Some(p) if p <= d.len() => p,
                    _ => break,
                };
            }
        }
        found
    };
    if !has_withheld {
        return Ok(());
    }
    if !mint.is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let ix_data = [26u8, 4u8]; // TransferFeeExtension::HarvestWithheldTokensToMint
    let metas = [
        InstructionAccount::writable(mint.address()),
        InstructionAccount::writable(tok_acc.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[mint, tok_acc], &[])
}

/// Refuses a native SOL payout to an account of this program that is not a live Spending Card. No instruction can move
/// SOL out of any other one on the payee's behalf, and a card can be closed by anyone between signing and landing (its
/// inactivity timeout is permissionless), so the payout must revert and leave the payer's note or card untouched.
#[inline(never)]
pub fn check_native_payout_recipient(program_id: &Address, recipient: &AccountView) -> ProgramResult {
    if !recipient.owned_by(program_id) {
        return Ok(());
    }
    let d = recipient.try_borrow()?;
    if d.len() == CARD_ACCOUNT_SIZE && d[0..8] == MAGIC_CARD {
        return Ok(());
    }
    Err(ProgramError::Custom(ERR_BAD_RECIPIENT))
}

#[inline]
pub fn transfer_native_from_vault(
    vault: &mut AccountView,
    recipient: &mut AccountView,
    amount: u64,
    min_rent: u64,
) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    let v_bal = vault.lamports();
    let needed = min_rent.checked_add(amount).ok_or(ProgramError::Custom(ERR_INSUFFICIENT_VAULT))?;
    if v_bal < needed {
        return Err(ProgramError::Custom(ERR_INSUFFICIENT_VAULT));
    }
    vault.set_lamports(v_bal - amount);
    recipient.set_lamports(
        recipient.lamports().checked_add(amount).ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?,
    );
    Ok(())
}

/// Enforce optional per-asset `vault_tvl_cap` (when `enforce_tvl_cap = true`), increment `tracked_tvl`,
/// and record verified inflow into `AssetVault` rolling window (VaultGuard tracks NET outflow!).
#[inline(never)]
pub fn record_vault_inflow_and_tvl(
    vault_acc: &mut AccountView,
    inflow: u64,
    enforce_tvl_cap: bool,
) -> ProgramResult {
    if inflow == 0 {
        return Ok(());
    }
    let mut v = vault_acc.try_borrow_mut()?;
    if v.len() != ASSET_VAULT_SIZE || v[0..8] != MAGIC_VAULT {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let tvl_cap = read_u64_le(&v, 192);
    let tracked_tvl = read_u64_le(&v, 200);
    let next_tvl = if enforce_tvl_cap {
        let nt = tracked_tvl.checked_add(inflow).ok_or(ProgramError::Custom(ERR_TVL_CAP))?;
        if tvl_cap > 0 && nt > tvl_cap {
            return Err(ProgramError::Custom(ERR_TVL_CAP));
        }
        nt
    } else {
        tracked_tvl.saturating_add(inflow)
    };
    v[200..208].copy_from_slice(&next_tvl.to_le_bytes());

    if v[24] == 0 {
        return Ok(());
    }
    let win_slots = read_u64_le(&v, 152);
    let now_slot = Clock::get()?.slot;
    let mut win_start = read_u64_le(&v, 160);
    let mut win_out = read_u64_le(&v, 168);
    let mut win_in = read_u64_le(&v, 176);
    if now_slot >= win_start.saturating_add(win_slots) {
        win_start = now_slot;
        win_out = 0;
        win_in = 0;
    }
    // An inflow can only lower the net outflow, so the net-inflow side saturating is the strict direction.
    let (net_out, net_in) = apply_window_flow(win_out, win_in, 0, inflow).unwrap_or((0, u64::MAX));
    v[160..168].copy_from_slice(&win_start.to_le_bytes());
    v[168..176].copy_from_slice(&net_out.to_le_bytes());
    v[176..184].copy_from_slice(&net_in.to_le_bytes());
    Ok(())
}

/// Applies one flow to a VaultGuard window and returns its net position `(net_out, net_in)`, of which
/// at most one is non-zero. The window is kept as a net position, never as two running totals:
/// totals would grow with every deposit-and-exit cycle until both saturate and their difference no
/// longer says anything. Returns `None` only when the net outflow itself does not fit in `u64`.
#[inline(always)]
pub fn apply_window_flow(win_out: u64, win_in: u64, outflow: u64, inflow: u64) -> Option<(u64, u64)> {
    let out = (win_out as u128) + (outflow as u128);
    let inn = (win_in as u128) + (inflow as u128);
    if out >= inn {
        let net = out - inn;
        if net > u64::MAX as u128 {
            return None;
        }
        Some((net as u64, 0))
    } else {
        let net = inn - out;
        Some((0, if net > u64::MAX as u128 { u64::MAX } else { net as u64 }))
    }
}

/// Enforce the per-instruction cap (`outflow <= max_single`) and the per-window NET outflow cap
/// (`win_out - win_in <= max_out`), then decrement `tracked_tvl`.
///
/// What this bounds: within one window the vault's balance never falls more than `max_out` below
/// its level at the window's start. Inflows recorded in the window offset outflows, so funds that
/// arrive during a window can leave again in it, and recycling a balance inside one window (deposit
/// -> exit -> deposit) does not consume the budget. It is a rate limit, not an allowance per holder:
/// a real net exit of `max_out` uses the window up for everyone until inflows or the next window, and
/// two adjacent windows allow `2 * max_out` back to back.
#[inline(never)]
pub fn check_and_record_vault_guard(vault_acc: &mut AccountView, outflow: u64) -> ProgramResult {
    if outflow == 0 {
        return Ok(());
    }
    let mut v = vault_acc.try_borrow_mut()?;
    if v.len() != ASSET_VAULT_SIZE || v[0..8] != MAGIC_VAULT {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if v[24] != 0 {
        let max_out = read_u64_le(&v, 136);
        let max_single = read_u64_le(&v, 144);
        let win_slots = read_u64_le(&v, 152);
        if outflow > max_single {
            return Err(ProgramError::Custom(ERR_OUTFLOW_CAP));
        }
        let now_slot = Clock::get()?.slot;
        let mut win_start = read_u64_le(&v, 160);
        let mut win_out = read_u64_le(&v, 168);
        let mut win_in = read_u64_le(&v, 176);
        if now_slot >= win_start.saturating_add(win_slots) {
            win_start = now_slot;
            win_out = 0;
            win_in = 0;
        }
        let (net_out, net_in) = apply_window_flow(win_out, win_in, outflow, 0)
            .ok_or(ProgramError::Custom(ERR_OUTFLOW_CAP))?;
        if net_out > max_out {
            return Err(ProgramError::Custom(ERR_OUTFLOW_CAP));
        }
        v[160..168].copy_from_slice(&win_start.to_le_bytes());
        v[168..176].copy_from_slice(&net_out.to_le_bytes());
        v[176..184].copy_from_slice(&net_in.to_le_bytes());
    }
    let tracked_tvl = read_u64_le(&v, 200).saturating_sub(outflow);
    v[200..208].copy_from_slice(&tracked_tvl.to_le_bytes());
    Ok(())
}

pub struct VaultMeta {
    pub epoch: u32,
    pub asset_id: [Kb; 2],
    pub asset_kind: u8,
    pub decimals: u8,
    pub va_bump: u8,
    pub mint_key: [u8; 32],
    pub tok_prog_key: [u8; 32],
    pub canon_vault_key: [u8; 32],
    pub min_deposit_amount: u64,
    pub vault_tvl_cap: u64,
    pub tracked_tvl: u64,
    pub deposit_attester: [u8; 32],
}

#[inline(never)]
pub fn read_asset_vault(program_id: &Address, vault_acc: &AccountView, expected_epoch: u32) -> Result<VaultMeta, ProgramError> {
    if !vault_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let v = vault_acc.try_borrow()?;
    if v.len() != ASSET_VAULT_SIZE || v[0..8] != MAGIC_VAULT {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let epoch = read_u32_le(&v, 8);
    if epoch != expected_epoch {
        return Err(ProgramError::Custom(ERR_EPOCH_MISMATCH));
    }
    let a0 = read_u32_le(&v, 12);
    let a1 = read_u32_le(&v, 16);
    let vault_bump = v[22];
    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, vault_acc, &[b"audren2_avlt", &ep_b, &a0.to_le_bytes(), &a1.to_le_bytes(), &[vault_bump]])?;
    let mut mint_key = [0u8; 32];
    let mut tok_prog_key = [0u8; 32];
    let mut canon_vault_key = [0u8; 32];
    let mut deposit_attester = [0u8; 32];
    mint_key.copy_from_slice(&v[32..64]);
    tok_prog_key.copy_from_slice(&v[64..96]);
    canon_vault_key.copy_from_slice(&v[96..128]);
    deposit_attester.copy_from_slice(&v[208..240]);
    Ok(VaultMeta {
        epoch,
        asset_id: [Kb(a0), Kb(a1)],
        asset_kind: v[20],
        decimals: v[21],
        va_bump: v[23],
        mint_key,
        tok_prog_key,
        canon_vault_key,
        min_deposit_amount: read_u64_le(&v, 128),
        vault_tvl_cap: read_u64_le(&v, 192),
        tracked_tvl: read_u64_le(&v, 200),
        deposit_attester,
    })
}

/// Checks the history fields of a `PoolConfig`: known version, reserved bytes zero, and an empty stream has a zero head.
#[inline]
pub fn validate_pool_config_history(cd: &[u8]) -> ProgramResult {
    let head_ok = |count_off: usize, head_off: usize| {
        read_u32_le(cd, count_off) != 0 || is_all_zero(&cd[head_off..head_off + 32])
    };
    if cd[POOL_CFG_AUTH_VERSION_OFF] != POOL_CFG_AUTH_VERSION_V1
        || !is_all_zero(&cd[POOL_CFG_AUTH_VERSION_OFF + 1..POOL_CFG_CLUSTER_ID_OFF])
        || !head_ok(POOL_CFG_AUTH_MEMO_COUNT_OFF, POOL_CFG_MEMO_HEAD_OFF)
        || !head_ok(POOL_CFG_AUTH_CT_COUNT_OFF, POOL_CFG_CT_HEAD_OFF)
    {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    Ok(())
}

/// One rolling SHA-256 history step (5 input slices):
/// `SHA256(stream_tag || program_id || (epoch_le32 || ordinal_le32) || prev_head || serialized_record)`.
#[inline(always)]
pub fn hash_history_step(
    stream_tag: &[u8],
    program_id: &Address,
    epoch: u32,
    ordinal: u32,
    prev_head: &[u8; 32],
    record: &[u8],
) -> [u8; 32] {
    let mut ep_ord = [0u8; 8];
    ep_ord[0..4].copy_from_slice(&epoch.to_le_bytes());
    ep_ord[4..8].copy_from_slice(&ordinal.to_le_bytes());
    SolSha256.hash_slices(&[stream_tag, program_id.as_ref(), &ep_ord, prev_head, record])
}

/// Append one `55 B` encrypted memo (carrying 88-bit encrypted `inv_ref`!) + `3 B` 24-bit view tag
/// into the STRICTLY SEQUENTIAL active `CompactMemoPage` (`0` wasted padding bytes in `64 B` entry)!
/// Enforces `page_id == cfg.active_memo_page` and canonical PDA, advances `cfg.active_memo_page` when full (`128`),
/// and advances the rolling SHA-256 `memo_chain_head` over every record since genesis.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn append_compact_memo(
    program_id: &Address,
    cfg_acc: &mut AccountView,
    page_acc: &mut AccountView,
    epoch: u32,
    global_pos: u32,
    flags: u8,
    view_tag: &[u8; VIEW_TAG_BYTES],
    payload_55: &[u8],
) -> ProgramResult {
    if !page_acc.owned_by(program_id)
        || payload_55.len() != SELF_BACKUP_BYTES
        || flags > MEMO_FLAG_CONTACT_CH
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let (active_page, auth_memo_count, memo_head) = {
        let cd = cfg_acc.try_borrow()?;
        if cd.len() != POOL_CONFIG_SIZE || cd[0..8] != MAGIC_CFG || read_u32_le(&cd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        validate_pool_config_history(&cd)?;
        let mut head = [0u8; 32];
        head.copy_from_slice(&cd[POOL_CFG_MEMO_HEAD_OFF..POOL_CFG_MEMO_HEAD_OFF + 32]);
        (
            read_u32_le(&cd, 160),
            read_u32_le(&cd, POOL_CFG_AUTH_MEMO_COUNT_OFF),
            head,
        )
    };
    let bump = {
        let d = page_acc.try_borrow()?;
        if d.len() != COMPACT_MEMO_PAGE_SIZE || d[0..8] != MAGIC_CMP || read_u32_le(&d, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        if read_u32_le(&d, 12) != active_page {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
        d[18]
    };
    let ep_b = epoch.to_le_bytes();
    let pg_b = active_page.to_le_bytes();
    check_pda(program_id, page_acc, &[b"audren2_memo", &ep_b, &pg_b, &[bump]])?;

    let (new_count, next_head, next_auth_count) = {
        let mut d = page_acc.try_borrow_mut()?;
        let count = read_u16_le(&d, 16) as usize;
        if count >= COMPACT_MEMO_CAP {
            return Err(ProgramError::Custom(ERR_MEMO_FULL));
        }
        let ordinal = active_page
            .checked_mul(COMPACT_MEMO_CAP as u32)
            .and_then(|b| b.checked_add(count as u32))
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        if auth_memo_count != ordinal {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
        let off = COMPACT_MEMO_HDR + count * COMPACT_MEMO_ENTRY;
        d[off] = 0;
        d[off + 1..off + 5].copy_from_slice(&global_pos.to_le_bytes());
        d[off + 5] = flags;
        d[off + 6..off + 9].copy_from_slice(view_tag);
        d[off + 9..off + 9 + SELF_BACKUP_BYTES].copy_from_slice(payload_55);
        let nc = count + 1;
        d[16..18].copy_from_slice(&(nc as u16).to_le_bytes());
        let nh = hash_history_step(DOM_MEMO_CHAIN, program_id, epoch, ordinal, &memo_head, &d[off..off + COMPACT_MEMO_ENTRY]);
        let next_ac = ordinal
            .checked_add(1)
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        (nc, nh, next_ac)
    };
    let mut cd = cfg_acc.try_borrow_mut()?;
    if new_count == COMPACT_MEMO_CAP {
        let next_pg = active_page
            .checked_add(1)
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        cd[160..164].copy_from_slice(&next_pg.to_le_bytes());
    }
    cd[POOL_CFG_MEMO_HEAD_OFF..POOL_CFG_MEMO_HEAD_OFF + 32].copy_from_slice(&next_head);
    cd[POOL_CFG_AUTH_MEMO_COUNT_OFF..POOL_CFG_AUTH_MEMO_COUNT_OFF + 4].copy_from_slice(&next_auth_count.to_le_bytes());
    Ok(())
}

/// Build and append a dynamic encrypted DeFi memo (`flags = 2` output OR `flags = 3` refund) into `CompactMemoPage`!
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn append_defi_dyn_memo(
    program_id: &Address,
    cfg_acc: &mut AccountView,
    page_acc: &mut AccountView,
    epoch: u32,
    global_pos: u32,
    is_refund: bool,
    defi_nonce: &[u8; 12],
    view_tag: &[u8; VIEW_TAG_BYTES],
    mask_16: &[u8; 16],
    amount: u64,
    asset_id: [Kb; 2],
) -> ProgramResult {
    let mut pt = [0u8; 16];
    pt[0..8].copy_from_slice(&amount.to_le_bytes());
    pt[8..12].copy_from_slice(&asset_id[0].0.to_le_bytes());
    pt[12..16].copy_from_slice(&asset_id[1].0.to_le_bytes());
    let mut payload = [0u8; SELF_BACKUP_BYTES];
    payload[0..12].copy_from_slice(defi_nonce);
    for i in 0..16 {
        payload[12 + i] = pt[i] ^ mask_16[i];
    }
    let flag = if is_refund { MEMO_FLAG_DEFI_REFUND } else { MEMO_FLAG_DEFI_DST };
    append_compact_memo(program_id, cfg_acc, page_acc, epoch, global_pos, flag, view_tag, &payload)
}

/// Append one `1,166 B` Hybrid X-Wing stealth mail into the STRICTLY SEQUENTIAL active `CiphertextPage`!
/// Enforces `page_id == cfg.active_ct_page` and canonical PDA, advances `cfg.active_ct_page` when full (`8`),
/// and advances the rolling SHA-256 `ct_chain_head` over every record since genesis.
#[inline(never)]
pub fn append_ciphertext_mail(
    program_id: &Address,
    cfg_acc: &mut AccountView,
    page_acc: &mut AccountView,
    epoch: u32,
    global_pos: u32,
    mail: &[u8],
) -> ProgramResult {
    if !page_acc.owned_by(program_id) || mail.len() != STEALTH_XWING_MAIL_BYTES {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let (active_page, auth_ct_count, ct_head) = {
        let cd = cfg_acc.try_borrow()?;
        if cd.len() != POOL_CONFIG_SIZE || cd[0..8] != MAGIC_CFG || read_u32_le(&cd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        validate_pool_config_history(&cd)?;
        let mut head = [0u8; 32];
        head.copy_from_slice(&cd[POOL_CFG_CT_HEAD_OFF..POOL_CFG_CT_HEAD_OFF + 32]);
        (
            read_u32_le(&cd, 164),
            read_u32_le(&cd, POOL_CFG_AUTH_CT_COUNT_OFF),
            head,
        )
    };
    let bump = {
        let d = page_acc.try_borrow()?;
        if d.len() != CT_PAGE_SIZE || d[0..8] != MAGIC_CTP || read_u32_le(&d, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        if read_u32_le(&d, 12) != active_page {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
        d[20]
    };
    let ep_b = epoch.to_le_bytes();
    let pg_b = active_page.to_le_bytes();
    check_pda(program_id, page_acc, &[b"audren2_ct", &ep_b, &pg_b, &[bump]])?;

    let (next_off, next_head, next_auth_count) = {
        let mut d = page_acc.try_borrow_mut()?;
        let write_off = read_u16_le(&d, 16) as usize;
        let count = read_u16_le(&d, 18) as usize;
        if write_off < CT_PAGE_HDR || write_off + CT_REC_TOTAL > CT_PAGE_SIZE {
            return Err(ProgramError::Custom(ERR_MEMO_FULL));
        }
        if count >= CT_PAGE_CAP || write_off != CT_PAGE_HDR + count * CT_REC_TOTAL {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
        let ordinal = active_page
            .checked_mul(CT_PAGE_CAP as u32)
            .and_then(|b| b.checked_add(count as u32))
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        if auth_ct_count != ordinal {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
        d[write_off..write_off + 2].copy_from_slice(&(STEALTH_XWING_MAIL_BYTES as u16).to_le_bytes());
        d[write_off + 2] = 0;
        d[write_off + 3] = KEM_MODE_XWING;
        d[write_off + 4..write_off + 8].copy_from_slice(&global_pos.to_le_bytes());
        // Copy 24-bit view_tag from `mail[1120..1123]` into header `[8..11]`!
        d[write_off + 8..write_off + 11].copy_from_slice(&mail[1_120..1_123]);
        d[write_off + 11] = 0;
        d[write_off + CT_REC_HDR..write_off + CT_REC_TOTAL].copy_from_slice(mail);
        let no = write_off + CT_REC_TOTAL;
        d[16..18].copy_from_slice(&(no as u16).to_le_bytes());
        d[18..20].copy_from_slice(&((count + 1) as u16).to_le_bytes());
        let nh = hash_history_step(DOM_MAIL_CHAIN, program_id, epoch, ordinal, &ct_head, &d[write_off..write_off + CT_REC_TOTAL]);
        let next_ac = ordinal
            .checked_add(1)
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        (no, nh, next_ac)
    };
    let page_full = next_off + CT_REC_TOTAL > CT_PAGE_SIZE;
    let mut cd = cfg_acc.try_borrow_mut()?;
    if page_full {
        let next_pg = active_page
            .checked_add(1)
            .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
        cd[164..168].copy_from_slice(&next_pg.to_le_bytes());
    }
    cd[POOL_CFG_CT_HEAD_OFF..POOL_CFG_CT_HEAD_OFF + 32].copy_from_slice(&next_head);
    cd[POOL_CFG_AUTH_CT_COUNT_OFF..POOL_CFG_AUTH_CT_COUNT_OFF + 4].copy_from_slice(&next_auth_count.to_le_bytes());
    Ok(())
}

/// Helper to pick active `memo_page` vs rollover `memo_page2` when multiple memos are written in one TX!
#[inline(never)]
pub fn active_memo_acc_idx(
    accounts: &[AccountView],
    cfg_idx: usize,
    memo_idx1: usize,
    memo_idx2: Option<usize>,
) -> Result<usize, ProgramError> {
    let active_p = {
        let cd = accounts[cfg_idx].try_borrow()?;
        read_u32_le(&cd, 160)
    };
    let p1 = {
        let d = accounts[memo_idx1].try_borrow()?;
        if d.len() != COMPACT_MEMO_PAGE_SIZE || d[0..8] != MAGIC_CMP {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        read_u32_le(&d, 12)
    };
    if p1 == active_p {
        Ok(memo_idx1)
    } else if let Some(m2) = memo_idx2 {
        Ok(m2)
    } else {
        Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE))
    }
}

#[inline(never)]
pub fn load_proof_from_buf_and_inline(
    program_id: &Address,
    payer: &AccountView,
    prf_acc: &AccountView,
    proof_inline: &[u8],
    max_proof_len: usize,
    auto_close: bool,
    proof_asm: &mut [u8; PROOF_ASM_CAP],
) -> Result<usize, ProgramError> {
    if !prf_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let d = prf_acc.try_borrow()?;
    if d.len() < PROOF_BUF_HDR || d[0..8] != MAGIC_PRF {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if auto_close && (&d[8..40] != payer.address().as_ref() || prf_acc.address() == payer.address()) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let buf_len = read_u16_le(&d, 40) as usize;
    if PROOF_BUF_HDR + buf_len > d.len() {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    let tot = buf_len + proof_inline.len();
    if tot == 0 || tot > max_proof_len || tot > PROOF_ASM_CAP {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    proof_asm[0..buf_len].copy_from_slice(&d[PROOF_BUF_HDR..PROOF_BUF_HDR + buf_len]);
    proof_asm[buf_len..tot].copy_from_slice(proof_inline);
    Ok(tot)
}

#[inline(never)]
pub fn close_program_account(acc: &mut AccountView, dst: &mut AccountView) -> ProgramResult {
    if acc.address() == dst.address() {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let lamports = acc.lamports();
    acc.set_lamports(0);
    dst.set_lamports(
        dst.lamports().checked_add(lamports).ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?,
    );
    let mut d = acc.try_borrow_mut()?;
    d.fill(0);
    drop(d);
    acc.resize(0)?;
    Ok(())
}

/// Permanently tombstone a closed `CardAccount` to `16 B` (`MAGIC_CARD_CLOSED`; prevents ANY re-initialization of the
/// same Card PDA forever!). At most `max_refund` lamports go to `dst`. Anything above that stays on the tombstone, from
/// where `0x11 CardReclaim` mode 2 can only send it to the card's `reclaim_dest`. Returns what stayed above rent.
#[inline(never)]
pub fn tombstone_card_account(
    acc: &mut AccountView,
    dst: &mut AccountView,
    max_refund: u64,
) -> Result<u64, ProgramError> {
    if acc.address() == dst.address() {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    {
        let mut d = acc.try_borrow_mut()?;
        d.fill(0);
        d[0..8].copy_from_slice(&MAGIC_CARD_CLOSED);
    }
    acc.resize(CARD_TOMBSTONE_SIZE)?;
    move_lamports_above_tombstone_rent(acc, dst, max_refund)
}

/// Moves up to `max` lamports above the tombstone's own rent from `acc` to `dst`. Returns what is left above that rent.
#[inline(never)]
pub fn move_lamports_above_tombstone_rent(
    acc: &mut AccountView,
    dst: &mut AccountView,
    max: u64,
) -> Result<u64, ProgramError> {
    if acc.address() == dst.address() {
        return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
    }
    let tomb_rent = Rent::get()?.try_minimum_balance(CARD_TOMBSTONE_SIZE)?;
    let cur_lam = acc.lamports();
    let above = cur_lam.saturating_sub(tomb_rent);
    let moved = if above < max { above } else { max };
    if moved > 0 {
        acc.set_lamports(cur_lam - moved);
        dst.set_lamports(
            dst.lamports().checked_add(moved).ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?,
        );
    }
    Ok(above - moved)
}

/// Close an emptied SPL/Token-2022 card: close `card_ata`, tombstone the card, and refund `payer` the rent of the two
/// accounts and no more. SOL beyond that rent belongs to the holder and stays on the tombstone (see
/// [`tombstone_card_account`]). Returns that surplus.
#[inline(never)]
pub fn close_token_card(
    token_prog: &AccountView,
    mint: &AccountView,
    card_ata: &AccountView,
    card: &mut AccountView,
    payer: &mut AccountView,
    signers: &[Signer],
) -> Result<u64, ProgramError> {
    let rent = Rent::get()?;
    let rent_refund = rent
        .try_minimum_balance(CARD_ACCOUNT_SIZE)?
        .saturating_sub(rent.try_minimum_balance(CARD_TOMBSTONE_SIZE)?)
        .checked_add(rent.try_minimum_balance(card_ata.data_len())?)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    t22_harvest_if_withheld(token_prog, mint, card_ata)?;
    // The card PDA itself receives the token account's lamports, so that the split below covers both accounts.
    spl_close_account(token_prog, card_ata, card, card, signers)?;
    tombstone_card_account(card, payer, rent_refund)
}

#[cfg(test)]
mod window_tests {
    use super::apply_window_flow;

    #[test]
    fn window_is_a_net_position_with_one_side_zero() {
        assert_eq!(apply_window_flow(0, 0, 5, 0), Some((5, 0)));
        assert_eq!(apply_window_flow(5, 0, 0, 5), Some((0, 0)));
        assert_eq!(apply_window_flow(5, 0, 0, 9), Some((0, 4)));
        assert_eq!(apply_window_flow(0, 4, 6, 0), Some((2, 0)));
        assert_eq!(apply_window_flow(0, 4, 3, 0), Some((0, 1)));
    }

    #[test]
    fn cycling_never_accumulates() {
        let mut w = (0u64, 0u64);
        for _ in 0..10_000 {
            w = apply_window_flow(w.0, w.1, 0, u64::MAX / 2).unwrap();
            w = apply_window_flow(w.0, w.1, u64::MAX / 2, 0).unwrap();
        }
        assert_eq!(w, (0, 0));
        assert_eq!(apply_window_flow(w.0, w.1, 9, 0), Some((9, 0)));
    }

    #[test]
    fn two_totals_fold_to_their_difference() {
        assert_eq!(apply_window_flow(u64::MAX, u64::MAX, 0, 0), Some((0, 0)));
        assert_eq!(apply_window_flow(u64::MAX - 1, u64::MAX - 1, 5, 0), Some((5, 0)));
        assert_eq!(apply_window_flow(u64::MAX, u64::MAX - 3, 0, 0), Some((3, 0)));
    }

    #[test]
    fn overflow_is_strict_in_both_directions() {
        assert_eq!(apply_window_flow(u64::MAX, 0, 1, 0), None);
        assert_eq!(apply_window_flow(0, u64::MAX, 0, 1), Some((0, u64::MAX)));
    }
}
