//! PoolState tree mutations (Depth-31 cm_tree, Depth-30 IMT, 2-tier GlobalRootHistory),
//! unified `CompactLedgerPage` / `KemPage` auto-rollover, and `0x03 OpenPage` pre-opener.

use core::cmp::Ordering;

use audren_core::{
    AudrenError, HOT_RING_CAP, IMT_DEPTH, IMT_WITNESS_LEN, MAGIC_KEM_PAGE, MAGIC_LEDGER,
    MAGIC_POOL, MATURE_BUCKET_SLOTS, MATURE_RING_CAP, MAX_BUNDLES, MAX_NULLIFIERS,
    OPEN_PAGE_KEM, OPEN_PAGE_LEDGER, PAGE_HDR_LEN, PAGE_LEN, PAGE_PREOPEN_CURSOR_THRESHOLD,
    PAUSE_HARD_FREEZE, PAUSE_OPEN, POOL_LEN, POOL_OFF_CM_FRONTIER, POOL_OFF_CM_ROOT,
    POOL_OFF_HOT_HEAD, POOL_OFF_HOT_RING, POOL_OFF_KEM_SEQ, POOL_OFF_LEDGER_SEQ,
    POOL_OFF_MATURE_BUCKET, POOL_OFF_MATURE_HEAD, POOL_OFF_MATURE_RING, POOL_OFF_NEXT_BUNDLE,
    POOL_OFF_NF_FRONTIER, POOL_OFF_NF_NEXT, POOL_OFF_NF_ROOT, POOL_OFF_PAUSED, SEED_KEM,
    SEED_LEDGER, TREE_DEPTH,
};
use audren_stark_core::imt::{imt_leaf_hash, imt_node_hash, IMT_ZEROS};
use audren_stark_core::merkle_compress_kb_fast;
use audren_stark_core::poseidon2::{digest_from_bytes, digest_to_bytes, zero_digest_at, DigestKb};
use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::token::create_pda_safe;
use crate::{cerr, SbfSha256};

#[inline(always)]
pub fn check_not_paused(pd: &[u8]) -> ProgramResult {
    if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if pd[POOL_OFF_PAUSED] != PAUSE_OPEN {
        return Err(cerr(AudrenError::PoolPaused));
    }
    Ok(())
}

#[inline(always)]
pub fn check_exit_allowed(pd: &[u8]) -> ProgramResult {
    if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if pd[POOL_OFF_PAUSED] >= PAUSE_HARD_FREEZE {
        return Err(cerr(AudrenError::PoolPaused));
    }
    Ok(())
}

#[inline(never)]
pub fn root_exists(pd: &[u8], root: &[u8; 32]) -> bool {
    if root == &[0u8; 32] {
        return false;
    }
    if &pd[POOL_OFF_CM_ROOT..POOL_OFF_CM_ROOT + 32] == root {
        return true;
    }
    for i in 0..HOT_RING_CAP {
        let o = POOL_OFF_HOT_RING + i * 32;
        if &pd[o..o + 32] == root {
            return true;
        }
    }
    for i in 0..MATURE_RING_CAP {
        let o = POOL_OFF_MATURE_RING + i * 32;
        if &pd[o..o + 32] == root {
            return true;
        }
    }
    false
}

/// Append a 4-leaf bundle `(c0, c1, c2, 0)` into the Depth-31 `Poseidon2-KB` commitment tree
/// and push the resulting root into the 2-tier `10.94-min` `GlobalRootHistory`.
#[inline(never)]
pub fn append_bundle_d31(
    pd: &mut [u8],
    c0: &DigestKb,
    c1: &DigestKb,
    c2: &DigestKb,
) -> Result<(u64, [u8; 32]), ProgramError> {
    let bidx = u64::from_le_bytes(pd[POOL_OFF_NEXT_BUNDLE..POOL_OFF_NEXT_BUNDLE + 8].try_into().unwrap());
    if bidx >= MAX_BUNDLES {
        return Err(cerr(AudrenError::TreeFull));
    }
    let z0 = zero_digest_at(0);
    let h01 = merkle_compress_kb_fast(c0, c1);
    let h23 = if *c2 == z0 { zero_digest_at(1) } else { merkle_compress_kb_fast(c2, &z0) };
    let mut cur = merkle_compress_kb_fast(&h01, &h23);
    let mut pos = bidx;
    for lvl in 2..TREE_DEPTH {
        let off = POOL_OFF_CM_FRONTIER + lvl * 32;
        if (pos & 1) == 0 {
            pd[off..off + 32].copy_from_slice(&digest_to_bytes(&cur));
            cur = merkle_compress_kb_fast(&cur, &zero_digest_at(lvl));
        } else {
            let left = digest_from_bytes(&pd[off..off + 32]).ok_or(cerr(AudrenError::InvalidAccountOrData))?;
            cur = merkle_compress_kb_fast(&left, &cur);
        }
        pos >>= 1;
    }
    let root_b = digest_to_bytes(&cur);
    pd[POOL_OFF_NEXT_BUNDLE..POOL_OFF_NEXT_BUNDLE + 8].copy_from_slice(&(bidx + 1).to_le_bytes());
    pd[POOL_OFF_CM_ROOT..POOL_OFF_CM_ROOT + 32].copy_from_slice(&root_b);

    let hh = u32::from_le_bytes(pd[POOL_OFF_HOT_HEAD..POOL_OFF_HOT_HEAD + 4].try_into().unwrap()) as usize;
    let ho = POOL_OFF_HOT_RING + (hh % HOT_RING_CAP) * 32;
    pd[ho..ho + 32].copy_from_slice(&root_b);
    pd[POOL_OFF_HOT_HEAD..POOL_OFF_HOT_HEAD + 4].copy_from_slice(&((hh as u32).wrapping_add(1)).to_le_bytes());

    let bucket = Clock::get()?.slot / MATURE_BUCKET_SLOTS;
    let last_b = u64::from_le_bytes(pd[POOL_OFF_MATURE_BUCKET..POOL_OFF_MATURE_BUCKET + 8].try_into().unwrap());
    if bucket != last_b {
        let mh = u32::from_le_bytes(pd[POOL_OFF_MATURE_HEAD..POOL_OFF_MATURE_HEAD + 4].try_into().unwrap()) as usize;
        let mo = POOL_OFF_MATURE_RING + (mh % MATURE_RING_CAP) * 32;
        pd[mo..mo + 32].copy_from_slice(&root_b);
        pd[POOL_OFF_MATURE_HEAD..POOL_OFF_MATURE_HEAD + 4].copy_from_slice(&((mh as u32).wrapping_add(1)).to_le_bytes());
        pd[POOL_OFF_MATURE_BUCKET..POOL_OFF_MATURE_BUCKET + 8].copy_from_slice(&bucket.to_le_bytes());
    }
    Ok((bidx, root_b))
}

/// Depth-30 Frontier-Synced `sol_sha256` Indexed Nullifier Merkle Tree insertion (`0` NullifierPDAs!).
#[inline(never)]
pub fn imt_insert_nullifier(pd: &mut [u8], nf: &[u8; 32], wit: &[u8]) -> ProgramResult {
    if wit.len() != IMT_WITNESS_LEN || nf == &[0u8; 32] {
        return Err(cerr(AudrenError::InvalidImtWitness));
    }
    let nf_next = u64::from_le_bytes(pd[POOL_OFF_NF_NEXT..POOL_OFF_NF_NEXT + 8].try_into().unwrap());
    if nf_next == 0 || nf_next >= MAX_NULLIFIERS {
        return Err(cerr(AudrenError::TreeFull));
    }
    let low_idx = u64::from_le_bytes(wit[0..8].try_into().unwrap());
    if low_idx >= nf_next {
        return Err(cerr(AudrenError::InvalidImtWitness));
    }
    let low_val: &[u8; 32] = wit[8..40].try_into().unwrap();
    let low_next_val: &[u8; 32] = wit[40..72].try_into().unwrap();
    let low_next_idx = u64::from_le_bytes(wit[72..80].try_into().unwrap());

    if nf.cmp(low_val) != Ordering::Greater {
        return Err(cerr(AudrenError::NullifierAlreadySpent));
    }
    if low_next_val != &[0u8; 32] && nf.cmp(low_next_val) != Ordering::Less {
        return Err(cerr(AudrenError::NullifierAlreadySpent));
    }

    let h = SbfSha256;
    let old_leaf = imt_leaf_hash(&h, low_val, low_next_val, low_next_idx);
    let new_low_leaf = imt_leaf_hash(&h, low_val, nf, nf_next);
    let new_leaf = imt_leaf_hash(&h, nf, low_next_val, low_next_idx);

    let mut cur_old = old_leaf;
    let mut cur_upd = new_low_leaf;
    let mut p_low = low_idx;
    let mut p_new = nf_next;

    // 1. Verify `low_idx` membership against live `nf_root`, compute updated `low_idx` path,
    //    and record the unique frontier slot along `low_idx`'s path (written only after root check!).
    let mut sync_frontier: Option<(usize, [u8; 32])> = None;
    for lvl in 0..IMT_DEPTH {
        let sib: &[u8; 32] = wit[80 + lvl * 32..80 + (lvl + 1) * 32].try_into().unwrap();
        if (p_low & 1) == 0 && (p_new & 1) == 1 && (p_low >> 1) == (p_new >> 1) {
            sync_frontier = Some((lvl, cur_upd));
        }
        if (p_low & 1) == 0 {
            cur_old = imt_node_hash(&h, &cur_old, sib);
            cur_upd = imt_node_hash(&h, &cur_upd, sib);
        } else {
            cur_old = imt_node_hash(&h, sib, &cur_old);
            cur_upd = imt_node_hash(&h, sib, &cur_upd);
        }
        p_low >>= 1;
        p_new >>= 1;
    }
    if cur_old != pd[POOL_OFF_NF_ROOT..POOL_OFF_NF_ROOT + 32] {
        return Err(cerr(AudrenError::InvalidImtWitness));
    }
    if let Some((lvl, node_val)) = sync_frontier {
        let fo = POOL_OFF_NF_FRONTIER + lvl * 32;
        pd[fo..fo + 32].copy_from_slice(&node_val);
    }

    // 2. Append `new_leaf` at `nf_next` using the exact synced frontier!
    let mut cur_ins = new_leaf;
    let mut pos = nf_next;
    for lvl in 0..IMT_DEPTH {
        let fo = POOL_OFF_NF_FRONTIER + lvl * 32;
        if (pos & 1) == 0 {
            pd[fo..fo + 32].copy_from_slice(&cur_ins);
            cur_ins = imt_node_hash(&h, &cur_ins, &IMT_ZEROS[lvl]);
        } else {
            let mut left = [0u8; 32];
            left.copy_from_slice(&pd[fo..fo + 32]);
            cur_ins = imt_node_hash(&h, &left, &cur_ins);
        }
        pos >>= 1;
    }
    pd[POOL_OFF_NF_ROOT..POOL_OFF_NF_ROOT + 32].copy_from_slice(&cur_ins);
    pd[POOL_OFF_NF_NEXT..POOL_OFF_NF_NEXT + 8].copy_from_slice(&(nf_next + 1).to_le_bytes());
    Ok(())
}

/// Initialize a `CompactLedgerPage` or `KemPage` account cleanly if empty.
#[inline(never)]
fn ensure_page_initialized<'a>(
    program_id: &Address,
    seed_prefix: &'static [u8],
    magic: [u8; 8],
    seq: u32,
    payer: &'a AccountView,
    page: &'a mut AccountView,
) -> ProgramResult {
    let seq_le = seq.to_le_bytes();
    let (exp, bump) = Address::find_program_address(&[seed_prefix, &seq_le], program_id);
    if page.address() != &exp {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if page.data_len() == 0 {
        let ba = [bump];
        let seeds = [Seed::from(seed_prefix), Seed::from(&seq_le[..]), Seed::from(&ba[..])];
        create_pda_safe(payer, page, PAGE_LEN, program_id, &seeds)?;
        let mut d = page.try_borrow_mut()?;
        d[0..8].copy_from_slice(&magic);
        d[8..12].copy_from_slice(&seq_le);
        d[12..16].copy_from_slice(&(PAGE_HDR_LEN as u32).to_le_bytes());
    }
    if !page.owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let d = page.try_borrow()?;
    if d.len() != PAGE_LEN || d[0..8] != magic || d[8..12] != seq_le {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    Ok(())
}

/// Append a length-prefixed record to `CompactLedgerPage` or `KemPage` with automatic rollover.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn append_paged_record<'a>(
    program_id: &Address,
    seed_prefix: &'static [u8],
    magic: [u8; 8],
    pool_seq_off: usize,
    payer: &'a AccountView,
    pool: &mut AccountView,
    cur_page: &'a mut AccountView,
    next_page: Option<&'a mut AccountView>,
    record: &[u8],
) -> ProgramResult {
    let mut seq = {
        let pd = pool.try_borrow()?;
        u32::from_le_bytes(pd[pool_seq_off..pool_seq_off + 4].try_into().unwrap())
    };
    ensure_page_initialized(program_id, seed_prefix, magic, seq, payer, cur_page)?;
    let cur_pos = {
        let d = cur_page.try_borrow()?;
        u32::from_le_bytes(d[12..16].try_into().unwrap()) as usize
    };
    let need = 2 + record.len();
    if cur_pos + need <= PAGE_LEN {
        let mut d = cur_page.try_borrow_mut()?;
        d[cur_pos..cur_pos + 2].copy_from_slice(&(record.len() as u16).to_le_bytes());
        d[cur_pos + 2..cur_pos + need].copy_from_slice(record);
        d[12..16].copy_from_slice(&((cur_pos + need) as u32).to_le_bytes());
        return Ok(());
    }
    let Some(np) = next_page else {
        return Err(cerr(AudrenError::PageRolloverAccountRequired));
    };
    seq = seq.checked_add(1).ok_or(cerr(AudrenError::TreeFull))?;
    ensure_page_initialized(program_id, seed_prefix, magic, seq, payer, np)?;
    {
        let mut d = np.try_borrow_mut()?;
        let p = u32::from_le_bytes(d[12..16].try_into().unwrap()) as usize;
        if p + need > PAGE_LEN {
            return Err(cerr(AudrenError::PageRolloverAccountRequired));
        }
        d[p..p + 2].copy_from_slice(&(record.len() as u16).to_le_bytes());
        d[p + 2..p + need].copy_from_slice(record);
        d[12..16].copy_from_slice(&((p + need) as u32).to_le_bytes());
    }
    let mut pd = pool.try_borrow_mut()?;
    pd[pool_seq_off..pool_seq_off + 4].copy_from_slice(&seq.to_le_bytes());
    Ok(())
}

/// `0x03 OpenPage(kind: u8 [0=Ledger, 1=Kem], target_seq: u32)` — Permissionless 75%-threshold pre-opener.
/// Accounts: `0:payer(s,w), 1:pool(ro), 2:cur_page(ro_or_w), 3:target_page(w), 4:sys_prog`
#[inline(never)]
pub fn handle_open_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 5 || data.len() != 6 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let kind = data[1];
    let target_seq = u32::from_le_bytes(data[2..6].try_into().unwrap());
    let (seed_prefix, magic, pool_seq_off) = match kind {
        OPEN_PAGE_LEDGER => (SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ),
        OPEN_PAGE_KEM => (SEED_KEM, MAGIC_KEM_PAGE, POOL_OFF_KEM_SEQ),
        _ => return Err(cerr(AudrenError::InvalidInstruction)),
    };
    let cur_seq = {
        let pd = accounts[1].try_borrow()?;
        if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        u32::from_le_bytes(pd[pool_seq_off..pool_seq_off + 4].try_into().unwrap())
    };
    if target_seq == cur_seq {
        let (h, t) = accounts.split_at_mut(3);
        return ensure_page_initialized(program_id, seed_prefix, magic, target_seq, &h[0], &mut t[0]);
    }
    if target_seq != cur_seq.saturating_add(1) {
        return Err(cerr(AudrenError::PageNotReadyToPreopen));
    }
    // Enforce active page has crossed 75% utilization before permissionlessly pre-opening `seq + 1`!
    let cur_seq_le = cur_seq.to_le_bytes();
    let (exp_cur, _) = Address::find_program_address(&[seed_prefix, &cur_seq_le], program_id);
    if accounts[2].address() != &exp_cur || !accounts[2].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let cur_pos = {
        let cd = accounts[2].try_borrow()?;
        if cd.len() != PAGE_LEN || cd[0..8] != magic {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        u32::from_le_bytes(cd[12..16].try_into().unwrap()) as usize
    };
    if cur_pos < PAGE_PREOPEN_CURSOR_THRESHOLD {
        return Err(cerr(AudrenError::PageNotReadyToPreopen));
    }
    let (h, t) = accounts.split_at_mut(3);
    ensure_page_initialized(program_id, seed_prefix, magic, target_seq, &h[0], &mut t[0])
}
