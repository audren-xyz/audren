//! Everyday `1`-TX `\$0.001` Post-Quantum Spending Card Lane (`RFC 8554 / NIST SP 800-208 LMS_H10`).
//!
//! - `0x12 InitCard`: Creates `128 B` `CardState` (`["audren_card", root, lms_i, rec_hash]`).
//! - `0x13 CardPay`: `1`-TX `\$0.001` SPL payment (`0 B` LedgerPage, monotonic skip-ahead `q >= next_q`).
//! - `0x14 CardSwap`: `1`-TX `\$0.001` DeFi CPI swap (`0 B` LedgerPage, `92%` CU free for Jupiter).
//! - `0x15 CardSweepClose`: Sweeps card balance back to Vault -> writes `54 B` `CompactLedgerPage` -> closes ATA & tombstones CardState!
//! - `0x16 EmergencySweepCard`: 2-step lost-phone recovery (`rec_secret_sweep = SHA256("audren/pq/rec_sweep|" || close)`)
//!   sweeping tokens + ATA rent back to Vault via `SyncNative` -> writes `54 B` `CompactLedgerPage` & tombstones CardState! Allowed under `PAUSE_SOFT = 1`.

use audren_core::{
    AudrenError, CARD_LEN, COMPACT_DEP_MEMO_LEN, DOM_CARD_PAY, DOM_CARD_SWAP, DOM_CARD_SWEEP,
    DOM_REC_BL_R, DOM_REC_BL_T, DOM_REC_EPH_R, DOM_REC_EPH_T, DOM_REC_PAD_R, DOM_REC_PAD_T,
    DOM_REC_SWEEP, LEDGER_KIND_DEPOSIT, LEDGER_REC_DEPOSIT_LEN, LMOTS_P, LMOTS_SIG_LEN, LMS_D_INTR,
    LMS_D_LEAF, LMS_D_MESG, LMS_D_PBLC, LMS_HEIGHT, LMS_LEAVES, LMS_TOTAL_SIG_LEN, MAGIC_CARD,
    MAGIC_LEDGER, MAX_EMERGENCY_RELAYER_TIP, POOL_OFF_LEDGER_SEQ, POOL_OFF_VAULT_BUMP, SEED_CARD,
    SEED_LEDGER, SEED_VAULT, WSOL_MINT,
};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, sponge_hash_2, zero_digest_at,
    DigestKb, DOM_STEALTH,
};
use pinocchio::{
    cpi::{Seed, Signer},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::Transfer as SysTransfer;

use crate::state::{append_bundle_d31, append_paged_record, check_exit_allowed, check_not_paused};
use crate::token::{
    create_pda_safe, invoke_router_arena, read_tok_acc_secure, spl_close_account, spl_sync_native,
    spl_transfer, validate_canonical_ata, validate_tok_acc, SPL_TOKEN_ID, TOKEN_2022_ID,
};
use crate::{cerr, derive_asset_id_kb, heap_lmots_pk_buf, sbf_sha256};

#[inline(always)]
fn lmots_coef_w4(q_hash: &[u8; 32], idx: usize, csum: [u8; 2]) -> u8 {
    if idx < 64 {
        let b = q_hash[idx >> 1];
        if (idx & 1) == 0 { (b >> 4) & 0x0F } else { b & 0x0F }
    } else {
        match idx - 64 {
            0 => (csum[0] >> 4) & 0x0F,
            1 => csum[0] & 0x0F,
            _ => (csum[1] >> 4) & 0x0F,
        }
    }
}

#[inline(never)]
fn verify_lms_h10(
    root: &[u8; 32],
    lms_i: &[u8; 16],
    q: u32,
    msg_slices: &[&[u8]],
    sig: &[u8],
) -> ProgramResult {
    if q >= LMS_LEAVES || sig.len() != LMS_TOTAL_SIG_LEN {
        return Err(cerr(AudrenError::InvalidLmsSignature));
    }
    let q_be = q.to_be_bytes();
    let c = &sig[0..32];
    let mut all_slices: [&[u8]; 12] = [&[]; 12];
    if msg_slices.len() + 4 > all_slices.len() {
        return Err(cerr(AudrenError::InvalidLmsSignature));
    }
    all_slices[0] = lms_i;
    all_slices[1] = &q_be;
    all_slices[2] = &LMS_D_MESG;
    all_slices[3] = c;
    for (i, s) in msg_slices.iter().enumerate() {
        all_slices[4 + i] = s;
    }
    let q_hash = sbf_sha256(&all_slices[..4 + msg_slices.len()]);
    let mut sum: u16 = 0;
    for &b in &q_hash {
        sum += (15 - ((b >> 4) & 0x0F)) as u16;
        sum += (15 - (b & 0x0F)) as u16;
    }
    let csum = (sum << 4).to_be_bytes();

    let pk_buf = unsafe { heap_lmots_pk_buf() };
    for i in 0..LMOTS_P {
        let a = lmots_coef_w4(&q_hash, i, csum);
        let i_be = (i as u16).to_be_bytes();
        let mut tmp: [u8; 32] = sig[32 + i * 32..32 + (i + 1) * 32].try_into().unwrap();
        for j in a..15u8 {
            tmp = sbf_sha256(&[lms_i, &q_be, &i_be, &[j], &tmp]);
        }
        pk_buf[i * 32..(i + 1) * 32].copy_from_slice(&tmp);
    }
    let kc = sbf_sha256(&[lms_i, &q_be, &LMS_D_PBLC, &pk_buf[..]]);
    let mut node_num = LMS_LEAVES + q;
    let mut cur = sbf_sha256(&[lms_i, &node_num.to_be_bytes(), &LMS_D_LEAF, &kc]);
    for h in 0..LMS_HEIGHT {
        let sib = &sig[LMOTS_SIG_LEN + h * 32..LMOTS_SIG_LEN + (h + 1) * 32];
        let parent = node_num >> 1;
        cur = if (node_num & 1) == 0 {
            sbf_sha256(&[lms_i, &parent.to_be_bytes(), &LMS_D_INTR, &cur, sib])
        } else {
            sbf_sha256(&[lms_i, &parent.to_be_bytes(), &LMS_D_INTR, sib, &cur])
        };
        node_num = parent;
    }
    if &cur != root {
        return Err(cerr(AudrenError::InvalidLmsSignature));
    }
    Ok(())
}

/// `0x12 InitCard(lms_root(32), lms_i(16), recovery_hash(32))` -> `128 B` `CardState` PDA.
#[inline(never)]
pub fn handle_init_card(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() != 81 || !accounts[0].is_signer() {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let root = &data[1..33];
    let lms_i = &data[33..49];
    let rec_hash = &data[49..81];
    if rec_hash == [0u8; 32] {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let (exp, bump) = Address::find_program_address(&[SEED_CARD, root, lms_i, rec_hash], program_id);
    if accounts[1].address() != &exp {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let ba = [bump];
    let seeds = [
        Seed::from(SEED_CARD),
        Seed::from(root),
        Seed::from(lms_i),
        Seed::from(rec_hash),
        Seed::from(&ba[..]),
    ];
    create_pda_safe(&accounts[0], &accounts[1], CARD_LEN, program_id, &seeds)?;
    let mut cd = accounts[1].try_borrow_mut()?;
    cd[0..8].copy_from_slice(&MAGIC_CARD);
    cd[8..40].copy_from_slice(root);
    cd[40..56].copy_from_slice(lms_i);
    cd[56..60].copy_from_slice(&0u32.to_le_bytes()); // next_q
    cd[60] = bump;
    cd[64..72].copy_from_slice(&0u64.to_le_bytes()); // ops_count
    cd[72..104].copy_from_slice(rec_hash);
    Ok(())
}

/// `0x13 CardPay(q(4), amount(8), sig(2496))` — 1-TX `\$0.001` PQ Payment (`0 B` LedgerPage!).
/// Accounts: `0:payer(s,w), 1:card(w), 2:card_ata(w), 3:dst_ata(w), 4:token_prog`
#[inline(never)]
pub fn handle_card_pay(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 5
        || data.len() != 13 + LMS_TOTAL_SIG_LEN
        || !accounts[0].is_signer()
        || !accounts[1].owned_by(program_id)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let tp = *accounts[4].address();
    if tp != SPL_TOKEN_ID {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if accounts[2].address() == accounts[3].address() {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let q = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let amount = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let sig = &data[13..];
    let card_addr = *accounts[1].address();
    let src_addr = *accounts[2].address();
    let dst_addr = *accounts[3].address();
    let src_snap = read_tok_acc_secure(&accounts[2], &tp)?;
    if src_snap.owner != card_addr.as_ref()
        || src_snap.is_frozen
        || src_snap.has_delegate
        || src_snap.has_close_auth
        || src_snap.has_restrictive_ext
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let dst_snap = read_tok_acc_secure(&accounts[3], &tp)?;
    if dst_snap.mint != src_snap.mint || dst_snap.is_frozen {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let (root, lms_i, rec_hash, bump) = {
        let mut cd = accounts[1].try_borrow_mut()?;
        if cd.len() != CARD_LEN || cd[0..8] != MAGIC_CARD {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let next_q = u32::from_le_bytes(cd[56..60].try_into().unwrap());
        if q < next_q || q >= LMS_LEAVES {
            return Err(cerr(AudrenError::LmsIndexReplayed));
        }
        let root: [u8; 32] = cd[8..40].try_into().unwrap();
        let lms_i: [u8; 16] = cd[40..56].try_into().unwrap();
        let rec_hash: [u8; 32] = cd[72..104].try_into().unwrap();
        let bump = cd[60];
        verify_lms_h10(
            &root,
            &lms_i,
            q,
            &[DOM_CARD_PAY, card_addr.as_ref(), src_addr.as_ref(), dst_addr.as_ref(), &amount.to_le_bytes()],
            sig,
        )?;
        cd[56..60].copy_from_slice(&(q + 1).to_le_bytes());
        let ops = u64::from_le_bytes(cd[64..72].try_into().unwrap());
        cd[64..72].copy_from_slice(&(ops + 1).to_le_bytes());
        (root, lms_i, rec_hash, bump)
    };
    let ba = [bump];
    let seeds = [
        Seed::from(SEED_CARD),
        Seed::from(&root[..]),
        Seed::from(&lms_i[..]),
        Seed::from(&rec_hash[..]),
        Seed::from(&ba[..]),
    ];
    spl_transfer(&accounts[4], &accounts[2], &accounts[3], &accounts[1], amount, &[Signer::from(&seeds)])
}

/// `0x14 CardSwap(q(4), amt_in(8), min_out(8), rix_len(2), sig(2496), rix..)` — 1-TX `\$0.001` PQ DeFi Swap!
/// Accounts: `0:payer(s,w), 1:card(w), 2:in_ata(w), 3:out_ata(w), 4:token_prog, 5:router_prog, 6..:router_accs`
#[inline(never)]
pub fn handle_card_swap(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 7
        || data.len() < 23 + LMS_TOTAL_SIG_LEN
        || !accounts[0].is_signer()
        || !accounts[1].owned_by(program_id)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let tp = *accounts[4].address();
    if tp != SPL_TOKEN_ID {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if accounts[2].address() == accounts[3].address() {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let q = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let amt_in = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let min_out = u64::from_le_bytes(data[13..21].try_into().unwrap());
    if min_out == 0 {
        return Err(cerr(AudrenError::SlippageOrDustViolation));
    }
    let rix_len = u16::from_le_bytes(data[21..23].try_into().unwrap()) as usize;
    if data.len() != 23 + LMS_TOTAL_SIG_LEN + rix_len {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let sig = &data[23..23 + LMS_TOTAL_SIG_LEN];
    let rix = &data[23 + LMS_TOTAL_SIG_LEN..];
    let card_addr = *accounts[1].address();
    let in_addr = *accounts[2].address();
    let out_addr = *accounts[3].address();
    let router_addr = *accounts[5].address();

    let in_snap = read_tok_acc_secure(&accounts[2], &tp)?;
    if in_snap.owner != card_addr.as_ref()
        || in_snap.is_frozen
        || in_snap.has_delegate
        || in_snap.has_close_auth
        || in_snap.has_restrictive_ext
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let out_snap = read_tok_acc_secure(&accounts[3], &tp)?;
    if out_snap.owner != card_addr.as_ref()
        || out_snap.is_frozen
        || out_snap.has_delegate
        || out_snap.has_close_auth
        || out_snap.has_restrictive_ext
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    // Block any third token account owned by `card_addr` from router CPI to isolate custody!
    for racc in &accounts[6..] {
        let rk = racc.address();
        if rk != &in_addr
            && rk != &out_addr
            && (racc.owned_by(&SPL_TOKEN_ID) || racc.owned_by(&TOKEN_2022_ID))
        {
            let rd = racc.try_borrow()?;
            if rd.len() >= 64 && &rd[32..64] == card_addr.as_ref() {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
        }
    }

    let (root, lms_i, rec_hash, bump) = {
        let mut cd = accounts[1].try_borrow_mut()?;
        if cd.len() != CARD_LEN || cd[0..8] != MAGIC_CARD {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let next_q = u32::from_le_bytes(cd[56..60].try_into().unwrap());
        if q < next_q || q >= LMS_LEAVES {
            return Err(cerr(AudrenError::LmsIndexReplayed));
        }
        let root: [u8; 32] = cd[8..40].try_into().unwrap();
        let lms_i: [u8; 16] = cd[40..56].try_into().unwrap();
        let rec_hash: [u8; 32] = cd[72..104].try_into().unwrap();
        let bump = cd[60];
        let rix_h = sbf_sha256(&[rix]);
        verify_lms_h10(
            &root,
            &lms_i,
            q,
            &[
                DOM_CARD_SWAP,
                card_addr.as_ref(),
                in_addr.as_ref(),
                out_addr.as_ref(),
                router_addr.as_ref(),
                &amt_in.to_le_bytes(),
                &min_out.to_le_bytes(),
                &rix_h,
            ],
            sig,
        )?;
        cd[56..60].copy_from_slice(&(q + 1).to_le_bytes());
        let ops = u64::from_le_bytes(cd[64..72].try_into().unwrap());
        cd[64..72].copy_from_slice(&(ops + 1).to_le_bytes());
        (root, lms_i, rec_hash, bump)
    };
    let in_pre = in_snap.amount;
    let out_pre = out_snap.amount;
    let ba = [bump];
    let seeds = [
        Seed::from(SEED_CARD),
        Seed::from(&root[..]),
        Seed::from(&lms_i[..]),
        Seed::from(&rec_hash[..]),
        Seed::from(&ba[..]),
    ];
    invoke_router_arena(program_id, &accounts[5], &accounts[1], &[Signer::from(&seeds)], &[], &accounts[6..], rix)?;
    // Post-CPI strict custody validation on BOTH in_ata and out_ata (blocks Approve/SetAuthority attacks)!
    let in_post = validate_tok_acc(&accounts[2], &tp, &in_snap.mint, card_addr.as_array(), true)?;
    if in_pre.saturating_sub(in_post) > amt_in {
        return Err(cerr(AudrenError::SlippageOrDustViolation));
    }
    let out_post = validate_tok_acc(&accounts[3], &tp, &out_snap.mint, card_addr.as_array(), true)?;
    let got = out_post.checked_sub(out_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
    if got < min_out {
        return Err(cerr(AudrenError::SlippageOrDustViolation));
    }
    Ok(())
}

/// `0x15 CardSweepClose(q(4), close_card(1), flags(1: bit0=next_l), st(32), bl4(16), memo21(21), sig(2496))`
/// Sweeps remaining token balance back to Vault -> writes `54 B` `CompactLedgerPage` -> refunds `100%` card rent!
/// Accounts: `0:payer(s,w), 1:card(w), 2:card_ata(w), 3:pool(w), 4:vault_ata(w), 5:token_prog, 6:rent_dst(w),
///            7:ledger_cur(w), 8:sys_prog, [opt 9:ledger_next(w)]`
#[inline(never)]
pub fn handle_card_sweep_close(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 9 || data.len() != 76 + LMS_TOTAL_SIG_LEN
        || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) || !accounts[3].owned_by(program_id)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let tp = *accounts[5].address();
    if tp != SPL_TOKEN_ID {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let q = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let close_card = data[5] != 0;
    let has_next_l = (data[6] & 1) != 0;
    if has_next_l && accounts.len() < 10 {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let st = digest_from_bytes(&data[7..39]).ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    let mut bl4 = [Kb::ZERO; 4];
    for i in 0..4 {
        bl4[i] = Kb::from_canonical_bytes(data[39 + i * 4..43 + i * 4].try_into().unwrap())
            .ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    }
    let memo21 = &data[55..55 + COMPACT_DEP_MEMO_LEN];
    let sig = &data[76..];

    let card_addr = *accounts[1].address();
    let card_ata_addr = *accounts[2].address();
    let rent_dst_addr = *accounts[6].address();
    let (root, lms_i, rec_hash, bump) = {
        let mut cd = accounts[1].try_borrow_mut()?;
        if cd.len() != CARD_LEN || cd[0..8] != MAGIC_CARD {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let next_q = u32::from_le_bytes(cd[56..60].try_into().unwrap());
        if q < next_q || q >= LMS_LEAVES {
            return Err(cerr(AudrenError::LmsIndexReplayed));
        }
        let root: [u8; 32] = cd[8..40].try_into().unwrap();
        let lms_i: [u8; 16] = cd[40..56].try_into().unwrap();
        let rec_hash: [u8; 32] = cd[72..104].try_into().unwrap();
        let bump = cd[60];
        verify_lms_h10(
            &root,
            &lms_i,
            q,
            &[
                DOM_CARD_SWEEP,
                card_addr.as_ref(),
                card_ata_addr.as_ref(),
                &data[5..76],
                rent_dst_addr.as_ref(),
            ],
            sig,
        )?;
        cd[56..60].copy_from_slice(&(q + 1).to_le_bytes());
        (root, lms_i, rec_hash, bump)
    };

    if accounts[2].address() == accounts[4].address() || accounts[6].address() == accounts[1].address() {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let vb = {
        let pd = accounts[3].try_borrow()?;
        check_not_paused(&pd)?;
        pd[POOL_OFF_VAULT_BUMP]
    };
    let csnap = read_tok_acc_secure(&accounts[2], &tp)?;
    if csnap.owner != accounts[1].address().as_ref() || csnap.is_frozen {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let exp_va = Address::create_program_address(&[SEED_VAULT, &[vb]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    let v_pre = validate_canonical_ata(&accounts[4], &tp, &csnap.mint, exp_va.as_array(), true)?;

    let ba = [bump];
    let seeds = [
        Seed::from(SEED_CARD),
        Seed::from(&root[..]),
        Seed::from(&lms_i[..]),
        Seed::from(&rec_hash[..]),
        Seed::from(&ba[..]),
    ];
    let rem = csnap.amount;
    if rem > 0 {
        spl_transfer(&accounts[5], &accounts[2], &accounts[4], &accounts[1], rem, &[Signer::from(&seeds)])?;
        let v_post = read_tok_acc_secure(&accounts[4], &tp)?.amount;
        let net_rem = v_post.checked_sub(v_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
        if net_rem != rem {
            return Err(cerr(AudrenError::SlippageOrDustViolation));
        }
        let asset_id = derive_asset_id_kb(&csnap.mint);
        let cm = compute_note_cm_kb(&st, &asset_id, net_rem, &bl4);
        let z0 = zero_digest_at(0);
        {
            let mut pd = accounts[3].try_borrow_mut()?;
            check_not_paused(&pd)?;
            append_bundle_d31(&mut pd, &cm, &z0, &z0)?;
        }
        let mut rec = [0u8; LEDGER_REC_DEPOSIT_LEN];
        rec[0] = LEDGER_KIND_DEPOSIT;
        rec[1..33].copy_from_slice(&digest_to_bytes(&cm));
        rec[33..54].copy_from_slice(memo21);
        let (h, t) = accounts.split_at_mut(7);
        let (p0, p3) = h.split_at_mut(3);
        if has_next_l {
            let (ta, tb) = t.split_at_mut(2);
            append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut ta[0], Some(&mut tb[0]), &rec)?;
        } else {
            append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut t[0], None, &rec)?;
        }
    }
    spl_close_account(&accounts[5], &accounts[2], &accounts[6], &accounts[1], &[Signer::from(&seeds)])?;
    if close_card {
        // Permanently tombstone `CardState` (prevents InitCard re-creation and historical LMS signature replay)!
        let mut cd = accounts[1].try_borrow_mut()?;
        cd[56..60].copy_from_slice(&LMS_LEAVES.to_le_bytes());
        cd[72..104].fill(0);
    }
    Ok(())
}

/// `0x16 EmergencySweepCard(close_card(1), flags(1: bit0=next_l), tip(8), owner_spend_pk(32), preimage(32))`
/// 2-step lost-phone preimage recovery (`rec_secret_sweep = SHA256("audren/pq/rec_sweep|" || close)`)!
/// Encrypts BOTH token & shielded-rent `21 B` memos on-chain under `rec_sweep` so an untrusted relayer cannot forge memos!
/// Accounts: `0:relayer(s,w), 1:card(w), 2:card_ata(w), 3:pool(w), 4:vault_tok(w), 5:vault_wsol(w),
///            6:token_prog, 7:ledger_cur(w), 8:sys_prog, [opt 9:ledger_next(w)]`
#[inline(never)]
pub fn handle_emergency_sweep_card(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 9 || data.len() != 75
        || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) || !accounts[3].owned_by(program_id)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if accounts[0].address() == accounts[1].address()
        || accounts[0].address() == accounts[5].address()
        || accounts[2].address() == accounts[4].address()
        || accounts[2].address() == accounts[5].address()
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let close_card = data[1] != 0;
    let has_next_l = (data[2] & 1) != 0;
    if has_next_l && accounts.len() < 10 {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let tip = u64::from_le_bytes(data[3..11].try_into().unwrap());
    if tip > MAX_EMERGENCY_RELAYER_TIP {
        return Err(cerr(AudrenError::Unauthorized));
    }
    let owner_pk = digest_from_bytes(&data[11..43]).ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    let preimage: [u8; 32] = data[43..75].try_into().unwrap();

    let rec_sweep = if close_card {
        sbf_sha256(&[DOM_REC_SWEEP, &preimage])
    } else {
        preimage
    };
    let expected_hash = sbf_sha256(&[b"audren/pq/rec_hash|", &rec_sweep, &data[11..43]]);

    let (root, lms_i, bump) = {
        let cd = accounts[1].try_borrow()?;
        if cd.len() != CARD_LEN || cd[0..8] != MAGIC_CARD {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        if cd[72..104] != expected_hash || cd[72..104] == [0u8; 32] {
            return Err(cerr(AudrenError::InvalidRecoveryPreimage));
        }
        (cd[8..40].try_into().unwrap(), cd[40..56].try_into().unwrap(), cd[60])
    };
    let root: [u8; 32] = root;
    let lms_i: [u8; 16] = lms_i;
    let vb = {
        let pd = accounts[3].try_borrow()?;
        check_exit_allowed(&pd)?;
        pd[POOL_OFF_VAULT_BUMP]
    };
    let tp = *accounts[6].address();
    if tp != SPL_TOKEN_ID {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let csnap = read_tok_acc_secure(&accounts[2], &tp)?;
    let _ = validate_canonical_ata(&accounts[2], &tp, &csnap.mint, accounts[1].address().as_array(), false)?;
    let exp_va = Address::create_program_address(&[SEED_VAULT, &[vb]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    let vt_pre = validate_canonical_ata(&accounts[4], &tp, &csnap.mint, exp_va.as_array(), true)?;
    let _ = validate_canonical_ata(&accounts[5], &tp, &WSOL_MINT, exp_va.as_array(), true)?;
    let ba = [bump];
    let seeds = [
        Seed::from(SEED_CARD),
        Seed::from(&root[..]),
        Seed::from(&lms_i[..]),
        Seed::from(&expected_hash[..]),
        Seed::from(&ba[..]),
    ];

    let rem = csnap.amount;
    if rem > 0 {
        spl_transfer(&accounts[6], &accounts[2], &accounts[4], &accounts[1], rem, &[Signer::from(&seeds)])?;
        let vt_post = read_tok_acc_secure(&accounts[4], &tp)?.amount;
        if vt_post.checked_sub(vt_pre) != Some(rem) {
            return Err(cerr(AudrenError::SlippageOrDustViolation));
        }
    }
    let rel_pre = accounts[0].lamports();
    spl_close_account(&accounts[6], &accounts[2], &accounts[0], &accounts[1], &[Signer::from(&seeds)])?;
    let ata_rent = accounts[0].lamports().saturating_sub(rel_pre);
    let rent_shielded = if close_card { ata_rent.saturating_sub(tip) } else { ata_rent };
    if rent_shielded > 0 {
        SysTransfer { from: &accounts[0], to: &accounts[5], lamports: rent_shielded }.invoke()?;
        spl_sync_native(&accounts[6], &accounts[5])?;
    }

    let derive_kb8 = |tag: &[u8], salt: &[u8]| -> DigestKb {
        let h = sbf_sha256(&[tag, &rec_sweep, salt]);
        core::array::from_fn(|i| Kb::new(u32::from_le_bytes(h[i * 4..i * 4 + 4].try_into().unwrap())))
    };
    let derive_kb4 = |tag: &[u8], salt: &[u8]| -> [Kb; 4] {
        let h = sbf_sha256(&[tag, &rec_sweep, salt]);
        core::array::from_fn(|i| Kb::new(u32::from_le_bytes(h[i * 4..i * 4 + 4].try_into().unwrap())))
    };
    let encode_rec_memo = |pad_dom: &[u8], salt: &[u8], amount: u64, asset_id: &DigestKb| -> [u8; COMPACT_DEP_MEMO_LEN] {
        let pad = sbf_sha256(&[pad_dom, &rec_sweep, salt]);
        let mask_amt = u64::from_le_bytes(pad[3..11].try_into().unwrap());
        let mask_mtag = u16::from_le_bytes(pad[11..13].try_into().unwrap());
        let mut m = [0u8; COMPACT_DEP_MEMO_LEN];
        m[0..3].copy_from_slice(&pad[0..3]);
        m[11..19].copy_from_slice(&(amount ^ mask_amt).to_le_bytes());
        m[19..21].copy_from_slice(&((asset_id[0].0 as u16) ^ mask_mtag).to_le_bytes());
        m
    };
    let z0 = zero_digest_at(0);

    // Emit up to two `54 B` `Kind=1` Deposit records to `CompactLedgerPage` (token balance + shielded rent!).
    let mut rolled = false;
    if rem > 0 {
        let eph = derive_kb8(DOM_REC_EPH_T, &csnap.mint);
        let bl4 = derive_kb4(DOM_REC_BL_T, &csnap.mint);
        let st = sponge_hash_2(DOM_STEALTH, &owner_pk, &eph);
        let tok_asset = derive_asset_id_kb(&csnap.mint);
        let cm = compute_note_cm_kb(&st, &tok_asset, rem, &bl4);
        let memo_tok = encode_rec_memo(DOM_REC_PAD_T, &csnap.mint, rem, &tok_asset);
        let pre_seq = {
            let mut pd = accounts[3].try_borrow_mut()?;
            check_exit_allowed(&pd)?;
            append_bundle_d31(&mut pd, &cm, &z0, &z0)?;
            u32::from_le_bytes(pd[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap())
        };
        let mut rec = [0u8; LEDGER_REC_DEPOSIT_LEN];
        rec[0] = LEDGER_KIND_DEPOSIT;
        rec[1..33].copy_from_slice(&digest_to_bytes(&cm));
        rec[33..54].copy_from_slice(&memo_tok);
        let (h, t) = accounts.split_at_mut(7);
        let (p0, p3) = h.split_at_mut(3);
        if has_next_l {
            let (ta, tb) = t.split_at_mut(2);
            append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut ta[0], Some(&mut tb[0]), &rec)?;
        } else {
            append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut t[0], None, &rec)?;
        }
        let post_seq = u32::from_le_bytes(accounts[3].try_borrow()?[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap());
        if post_seq != pre_seq {
            rolled = true;
        }
    }
    if rent_shielded > 0 {
        let mut rsalt = [0u8; 33];
        rsalt[0..32].copy_from_slice(&csnap.mint);
        rsalt[32] = u8::from(close_card);
        let eph = derive_kb8(DOM_REC_EPH_R, &rsalt);
        let bl4 = derive_kb4(DOM_REC_BL_R, &rsalt);
        let st = sponge_hash_2(DOM_STEALTH, &owner_pk, &eph);
        let wsol_asset = derive_asset_id_kb(&WSOL_MINT);
        let cm = compute_note_cm_kb(&st, &wsol_asset, rent_shielded, &bl4);
        let memo_rent = encode_rec_memo(DOM_REC_PAD_R, &rsalt, rent_shielded, &wsol_asset);
        {
            let mut pd = accounts[3].try_borrow_mut()?;
            check_exit_allowed(&pd)?;
            append_bundle_d31(&mut pd, &cm, &z0, &z0)?;
        }
        let mut rec = [0u8; LEDGER_REC_DEPOSIT_LEN];
        rec[0] = LEDGER_KIND_DEPOSIT;
        rec[1..33].copy_from_slice(&digest_to_bytes(&cm));
        rec[33..54].copy_from_slice(&memo_rent);
        if rolled {
            let (h, t) = accounts.split_at_mut(9);
            let (p0, p3) = h.split_at_mut(3);
            append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut t[0], None, &rec)?;
        } else {
            let (h, t) = accounts.split_at_mut(7);
            let (p0, p3) = h.split_at_mut(3);
            if has_next_l {
                let (ta, tb) = t.split_at_mut(2);
                append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut ta[0], Some(&mut tb[0]), &rec)?;
            } else {
                append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, &p0[0], &mut p3[0], &mut t[0], None, &rec)?;
            }
        }
    }
    if close_card {
        // Permanently tombstone `CardState` (prevents InitCard re-creation and historical LMS replay)!
        let mut cd = accounts[1].try_borrow_mut()?;
        cd[56..60].copy_from_slice(&LMS_LEAVES.to_le_bytes());
        cd[72..104].fill(0);
    }
    Ok(())
}
