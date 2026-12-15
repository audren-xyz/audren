//! Unified Zero-Indexer `gMA` Shielded Vault Handlers (`0x01`, `0x02`, `0x09`, `0x0A`, `0x0B`).
//!
//! Every handler mutating `cm_tree` or `nf_imt` writes directly to `CompactLedgerPage` (+ `KemPage`
//! ONLY on Send #1 to a brand-new stranger) and enforces Token-2022 TLV safety + `TransferChecked` +
//! `TransferHook` forwarding + non-skippable `VaultGuard`.

use audren_core::{
    AudrenError, COMPACT_DEP_MEMO_LEN, COMPACT_TX_MEMO_LEN, DEP_FLAG_DYNAMIC_MEMO,
    DEP_FLAG_HAS_KEM, DEP_FLAG_NATIVE_SOL, DEP_FLAG_NEXT_KEM, DEP_FLAG_NEXT_LEDGER,
    DEP_FLAG_SEPARATE_RENT_PAYER, DOM_CTX_ESCROW, DOM_CTX_EXIT, DOM_CTX_EXIT_SOL, DOM_CTX_TX,
    ESCROW_FLAG2_KEEP_BUF_OPEN, ESCROW_FLAG2_NEXT_KEM, ESCROW_FLAG2_NEXT_LEDGER,
    ESCROW_FLAG_FEE_ON_OUTPUT, ESCROW_FLAG_HAS_FEE, ESCROW_FLAG_IS_PUBLIC_OUT,
    ESCROW_FLAG_NATIVE_SOL_IN, ESCROW_FLAG_NATIVE_SOL_OUT, ESCROW_FLAG_OUT_KEM_CAPSULE,
    ESCROW_FLAG_REFUND_LEFTOVER, ESCROW_FLAG_ZERO_OUTPUT, EXIT_FLAG_HAS_FEE,
    EXIT_FLAG_NEXT_LEDGER, EXIT_FLAG_UNWRAP_SOL, FLAG_KEEP_BUFFER_OPEN, HOT_RING_CAP, IMT_DEPTH,
    IMT_WITNESS_LEN, KEM_ENTRY_LEN,
    LEDGER_KIND_DEPOSIT, LEDGER_KIND_EXIT, LEDGER_KIND_TRANSACT, LEDGER_REC_DEPOSIT_LEN,
    LEDGER_REC_EXIT_LEN, LEDGER_REC_TX_3OUT_LEN, MAGIC_KEM_PAGE, MAGIC_LEDGER, MAGIC_POOL,
    MAGIC_TICKET, MATURE_RING_CAP, NUM_ESCROW_SHARDS, POOL_LEN, POOL_OFF_AUTHORITY,
    POOL_OFF_CM_ROOT,
    POOL_OFF_DRAIN_BUMP, POOL_OFF_HOT_RING, POOL_OFF_KEM_SEQ, POOL_OFF_LEDGER_SEQ,
    POOL_OFF_MATURE_RING, POOL_OFF_NF_FRONTIER, POOL_OFF_NF_NEXT, POOL_OFF_NF_ROOT,
    POOL_OFF_POOL_BUMP, POOL_OFF_SINK_BUMP, POOL_OFF_VAULT_BUMP, POOL_OFF_VERSION,
    PROTOCOL_VERSION, PUB_INPUT_LEN, SEED_DRAIN, SEED_ESCROW, SEED_KEM, SEED_LEDGER, SEED_POOL,
    SEED_SOL_SINK, SEED_VAULT, TICKET_LEN, TREE_DEPTH, TX_FLAG_HAS_FEE, TX_FLAG_NEXT_KEM,
    TX_FLAG_NEXT_LEDGER, WSOL_MINT, XWING_CT_LEN,
};
use audren_stark_core::field::Kb;
use audren_stark_core::imt::{imt_leaf_hash, imt_node_hash, IMT_ZEROS};
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, zero_digest_at,
};
use audren_stark_core::OptionAPublicInputs;
use pinocchio::{
    cpi::{Seed, Signer},
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::Transfer as SysTransfer;

use crate::buffers::{buf_data_start, finish_buffer, verify_buffer_fused_with_aux};
use crate::state::{
    append_bundle_d31, append_paged_record, check_exit_allowed, check_not_paused,
    imt_insert_nullifier, root_exists,
};
use crate::token::{
    atomic_unwrap_sol, check_guard_strict, close_account, create_pda_safe, invoke_router_arena,
    is_supported_token_prog, load_mint_info, read_tok_acc_secure, spl_sync_native,
    spl_transfer_checked_hook, validate_canonical_ata, validate_tok_acc, SPL_TOKEN_ID, SYSTEM_ID,
    TOKEN_2022_ID,
};
use crate::{cerr, derive_asset_id_kb, heap_scratch_4k, sbf_sha256, SbfSha256};

// =============================================================================
// 0x01 InitPool — Creates `8,384 B` `PoolState` (`TREE_DEPTH = 31`, `IMT_DEPTH = 30`)
// Accounts: `0:payer(s,w), 1:pool(w), 2:sys_prog`
// =============================================================================
#[inline(never)]
pub fn handle_init_pool(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() != 1 || !accounts[0].is_signer() {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let (exp_pool, pool_bump) = Address::find_program_address(&[SEED_POOL], program_id);
    if accounts[1].address() != &exp_pool {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let (_, vault_bump) = Address::find_program_address(&[SEED_VAULT], program_id);
    let (_, drain_bump) = Address::find_program_address(&[SEED_DRAIN], program_id);
    let (_, sink_bump) = Address::find_program_address(&[SEED_SOL_SINK], program_id);

    let ba = [pool_bump];
    let seeds = [Seed::from(SEED_POOL), Seed::from(&ba[..])];
    create_pda_safe(&accounts[0], &accounts[1], POOL_LEN, program_id, &seeds)?;

    let payer_addr = *accounts[0].address();
    let empty_cm_root = digest_to_bytes(&zero_digest_at(TREE_DEPTH));
    // Genesis IMT sentinel leaf `0`: `(val=0, next_val=0, next_idx=0)` at index 0!
    let h = SbfSha256;
    let mut cur = imt_leaf_hash(&h, &[0u8; 32], &[0u8; 32], 0);
    let mut pd = accounts[1].try_borrow_mut()?;
    pd[0..8].copy_from_slice(&MAGIC_POOL);
    pd[POOL_OFF_VERSION] = PROTOCOL_VERSION;
    pd[POOL_OFF_POOL_BUMP] = pool_bump;
    pd[POOL_OFF_VAULT_BUMP] = vault_bump;
    pd[POOL_OFF_DRAIN_BUMP] = drain_bump;
    pd[POOL_OFF_SINK_BUMP] = sink_bump;
    pd[POOL_OFF_CM_ROOT..POOL_OFF_CM_ROOT + 32].copy_from_slice(&empty_cm_root);
    for i in 0..HOT_RING_CAP {
        let o = POOL_OFF_HOT_RING + i * 32;
        pd[o..o + 32].copy_from_slice(&empty_cm_root);
    }
    for i in 0..MATURE_RING_CAP {
        let o = POOL_OFF_MATURE_RING + i * 32;
        pd[o..o + 32].copy_from_slice(&empty_cm_root);
    }
    pd[POOL_OFF_NF_NEXT..POOL_OFF_NF_NEXT + 8].copy_from_slice(&1u64.to_le_bytes());
    for lvl in 0..IMT_DEPTH {
        let fo = POOL_OFF_NF_FRONTIER + lvl * 32;
        pd[fo..fo + 32].copy_from_slice(&cur);
        cur = imt_node_hash(&h, &cur, &IMT_ZEROS[lvl]);
    }
    pd[POOL_OFF_NF_ROOT..POOL_OFF_NF_ROOT + 32].copy_from_slice(&cur);
    pd[POOL_OFF_AUTHORITY..POOL_OFF_AUTHORITY + 32].copy_from_slice(payer_addr.as_ref());
    Ok(())
}

// =============================================================================
// 0x02 Deposit — Unified 1-TX Native SOL / Classic SPL / Token-2022 (`TransferChecked` +
//                `TransferFeeConfig` `DYNAMIC_MEMO` + `TransferHook` + `SEPARATE_RENT_PAYER`)
// Accounts:
//   0:depositor(s,w), 1:pool(w), 2:src_ata_or_sys(w), 3:mint(ro), 4:vault_ata(w),
//   5:token_prog, 6:ledger_cur(w), 7:sys_prog,
//   [opt rent_payer(s,w) if SEPARATE_RENT_PAYER],
//   [opt ledger_next(w) if NEXT_LEDGER],
//   [opt kem_cur(w) if HAS_KEM], [opt kem_next(w) if HAS_KEM && NEXT_KEM],
//   [trailing hook extra accounts...]
// Data:
//   [0]:0x02, [1]:flags, [2..34]:st(32), [34..50]:bl4(16), [50..58]:gross_amount(8),
//   [58..79]:compact_memo21(21), [if DYNAMIC_MEMO: 8B dyn_mask], [if HAS_KEM: 1,120B ct]
// =============================================================================
#[inline(never)]
pub fn handle_deposit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 8 || data.len() < 79 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let flags = data[1];
    let is_nat = (flags & DEP_FLAG_NATIVE_SOL) != 0;
    let has_next_l = (flags & DEP_FLAG_NEXT_LEDGER) != 0;
    let has_kem = (flags & DEP_FLAG_HAS_KEM) != 0;
    let has_next_k = (flags & DEP_FLAG_NEXT_KEM) != 0;
    let sep_rent = (flags & DEP_FLAG_SEPARATE_RENT_PAYER) != 0;
    let is_dyn = (flags & DEP_FLAG_DYNAMIC_MEMO) != 0;

    let mut off = 79usize;
    let dyn_mask = if is_dyn {
        if data.len() < off + 8 {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let m = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        off += 8;
        m
    } else {
        0
    };
    let kem_slice: &[u8] = if has_kem {
        if data.len() != off + XWING_CT_LEN {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        &data[off..off + XWING_CT_LEN]
    } else {
        if data.len() != off {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        &[]
    };

    let mut cur_acc = 8usize;
    let rent_payer_idx = if sep_rent {
        let i = cur_acc;
        cur_acc += 1;
        i
    } else {
        0
    };
    let next_l_idx = if has_next_l { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let kem_cur_idx = if has_kem { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let kem_next_idx = if has_kem && has_next_k { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let hook_start = cur_acc;
    if accounts.len() < hook_start || !accounts[rent_payer_idx].is_signer() {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let st = digest_from_bytes(&data[2..34]).ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    let mut bl4 = [Kb::ZERO; 4];
    for i in 0..4 {
        bl4[i] = Kb::from_canonical_bytes(data[34 + i * 4..38 + i * 4].try_into().unwrap())
            .ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    }
    let gross_amt = u64::from_le_bytes(data[50..58].try_into().unwrap());
    let tp = *accounts[5].address();
    let mint_b: [u8; 32] = *accounts[3].address().as_array();
    let mi = load_mint_info(&accounts[3], &tp)?;
    if mi.has_permanent_delegate {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if is_nat && (tp != SPL_TOKEN_ID || mint_b != WSOL_MINT) {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let vb = {
        let pd = accounts[1].try_borrow()?;
        check_not_paused(&pd)?;
        pd[POOL_OFF_VAULT_BUMP]
    };
    let exp_va = Address::create_program_address(&[SEED_VAULT, &[vb]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    // Enforce canonical Vault ATA (prevents liquidity fragmentation) & pre-sync any unsynced WSOL dust.
    let mut v_pre = validate_canonical_ata(&accounts[4], &tp, &mint_b, exp_va.as_array(), true)?;

    if is_nat {
        if gross_amt > 0 {
            spl_sync_native(&accounts[5], &accounts[4])?;
            v_pre = read_tok_acc_secure(&accounts[4], &tp)?.amount;
            SysTransfer { from: &accounts[0], to: &accounts[4], lamports: gross_amt }.invoke()?;
            spl_sync_native(&accounts[5], &accounts[4])?;
        }
    } else {
        let blocked = [accounts[4].address()];
        spl_transfer_checked_hook(
            program_id,
            &accounts[5],
            &accounts[2],
            &accounts[3],
            &accounts[4],
            &accounts[0],
            gross_amt,
            mi.decimals,
            &accounts[hook_start..],
            &blocked,
            &[],
        )?;
    }
    let v_post = read_tok_acc_secure(&accounts[4], &tp)?.amount;
    let net_amt = v_post.checked_sub(v_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
    if !is_dyn && net_amt != gross_amt {
        return Err(cerr(AudrenError::SlippageOrDustViolation));
    }

    let asset_id = derive_asset_id_kb(&mint_b);
    let cm = compute_note_cm_kb(&st, &asset_id, net_amt, &bl4);
    let z0 = zero_digest_at(0);
    let bidx = {
        let mut pd = accounts[1].try_borrow_mut()?;
        check_not_paused(&pd)?;
        append_bundle_d31(&mut pd, &cm, &z0, &z0)?.0
    };

    // Pack `54 B` `Kind=1` CompactLedger record: `[1B kind=1 | 32B cm0 | 21B compact_memo]`
    let mut rec = [0u8; LEDGER_REC_DEPOSIT_LEN];
    rec[0] = LEDGER_KIND_DEPOSIT;
    rec[1..33].copy_from_slice(&digest_to_bytes(&cm));
    rec[33..54].copy_from_slice(&data[58..58 + COMPACT_DEP_MEMO_LEN]);
    if is_dyn {
        // Patch encrypted net amount `[11..19]` inside the `21 B` memo (`[3B vt | 8B nonce | 8B enc_amt | 2B mtag]`)!
        rec[33 + 11..33 + 19].copy_from_slice(&(net_amt ^ dyn_mask).to_le_bytes());
    }

    // Append to `CompactLedgerPage` (paying rent from `rent_payer_idx`!)
    {
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, rent_payer_idx, 1, 6, next_l_idx);
        append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, p_payer, p_pool, p_cur, p_next, &rec)?;
    }
    if let Some(kc) = kem_cur_idx {
        let ke = unsafe { &mut heap_scratch_4k()[..KEM_ENTRY_LEN] };
        ke[0..8].copy_from_slice(&bidx.to_le_bytes());
        ke[8] = 0;
        ke[9..].copy_from_slice(kem_slice);
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, rent_payer_idx, 1, kc, kem_next_idx);
        append_paged_record(program_id, SEED_KEM, MAGIC_KEM_PAGE, POOL_OFF_KEM_SEQ, p_payer, p_pool, p_cur, p_next, ke)?;
    }
    Ok(())
}

// =============================================================================
// 0x09 Transact — Zero-Indexer `gMA` Shielded Transfer (`156 B` 2-out, `201 B` 3-out!)
//                 Supports 0/1/2 X-Wing KEMs (w/ 2-KEM split rollover) + optional SPL/T22 relayer fee w/ VaultGuard!
// Accounts:
//   0:exec(s,w), 1:pool(w), 2:ticket(w), 3:ticket_owner(w), 4:ledger_cur(w), 5:sys_prog,
//   [if NEXT_LEDGER: ledger_next(w)],
//   [if n_kem>0: buf(w), kem_cur(w), [if NEXT_KEM: kem_next(w)]],
//   [if HAS_FEE: vault_auth, vault_ata(w), mint(ro), fee_ata(w), token_prog, guard(w), hook_accs...]
// Data:
//   [0]:0x09, [1]:n_out(1..=3), [2]:n_kem(0..=2), [3]:flags,
//   [4..4+n_out*13]:memos, next 2*1040: imt_w0 + imt_w1
// =============================================================================
#[inline(never)]
pub fn handle_transact(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 6 || data.len() < 4 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) || !accounts[2].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let n_out = data[1] as usize;
    let n_kem = data[2] as usize;
    let flags = data[3];
    let has_next_l = (flags & TX_FLAG_NEXT_LEDGER) != 0;
    let has_next_k = (flags & TX_FLAG_NEXT_KEM) != 0;
    let has_fee = (flags & TX_FLAG_HAS_FEE) != 0;
    let keep_buf_open = (flags & FLAG_KEEP_BUFFER_OPEN) != 0;
    if n_out == 0 || n_out > 3 || n_kem > 2 || (n_kem > 0 && n_out <= n_kem) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let memos_len = n_out * COMPACT_TX_MEMO_LEN;
    let imt_start = 4 + memos_len;
    if data.len() != imt_start + 2 * IMT_WITNESS_LEN {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let memos = &data[4..imt_start];
    let w0 = &data[imt_start..imt_start + IMT_WITNESS_LEN];
    let w1 = &data[imt_start + IMT_WITNESS_LEN..];

    let mut cur_acc = 6usize;
    let next_l_idx = if has_next_l { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let (buf_idx, kem_cur_idx, kem_next_idx) = if n_kem > 0 {
        let bi = cur_acc; cur_acc += 1;
        let kc = cur_acc; cur_acc += 1;
        let kn = if has_next_k { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
        (Some(bi), Some(kc), kn)
    } else {
        (None, None, None)
    };
    let fee_start = if has_fee {
        let s = cur_acc;
        cur_acc += 6; // vault_auth, vault_ata, mint, fee_ata, token_prog, guard
        Some(s)
    } else {
        None
    };
    if accounts.len() < cur_acc {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let ticket_owner = *accounts[3].address();
    let exec_addr = *accounts[0].address();
    let mut pub_bytes = [0u8; PUB_INPUT_LEN];
    {
        let mut td = accounts[2].try_borrow_mut()?;
        if td.len() < TICKET_LEN || td[0..8] != MAGIC_TICKET || &td[8..40] != ticket_owner.as_ref() {
            return Err(cerr(AudrenError::InvalidTicket));
        }
        let auth_exec = &td[48..80];
        if auth_exec != [0u8; 32] && auth_exec != exec_addr.as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
        if Clock::get()?.slot > u64::from_le_bytes(td[40..48].try_into().unwrap()) {
            return Err(cerr(AudrenError::TicketExpired));
        }
        pub_bytes.copy_from_slice(&td[80..80 + PUB_INPUT_LEN]);
        td[0..8].fill(0);
    }
    let pi = OptionAPublicInputs::from_bytes(&pub_bytes).ok_or(cerr(AudrenError::InvalidPublicInputs))?;
    if pi.pub_out != 0 || (!has_fee && pi.fee != 0) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let kem_bytes_len = n_kem * XWING_CT_LEN;
    let hbuf = unsafe { heap_scratch_4k() };
    let (kems_local, ke_scratch) = hbuf.split_at_mut(2 * XWING_CT_LEN);
    if let Some(bi) = buf_idx {
        if !accounts[bi].owned_by(program_id) {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let bd = accounts[bi].try_borrow()?;
        let ds = buf_data_start(&bd)?;
        if &bd[8..40] != ticket_owner.as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
        let tlen = u32::from_le_bytes(bd[40..44].try_into().unwrap()) as usize;
        if tlen < kem_bytes_len || bd.len() < ds + tlen {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        kems_local[..kem_bytes_len].copy_from_slice(&bd[ds + tlen - kem_bytes_len..ds + tlen]);
    }
    let fee_ref: &[u8] = match fee_start {
        Some(fs) => accounts[fs + 3].address().as_ref(),
        None => &[0u8; 32],
    };
    let exp_ctx = sbf_sha256(&[DOM_CTX_TX, &[n_out as u8, n_kem as u8], memos, fee_ref, &kems_local[..kem_bytes_len]]);
    if pi.ctx_hash != exp_ctx {
        return Err(cerr(AudrenError::ContextHashMismatch));
    }

    let root_b = digest_to_bytes(&pi.root);
    let nf0_b = digest_to_bytes(&pi.nf0);
    let nf1_b = digest_to_bytes(&pi.nf1);
    let z0 = zero_digest_at(0);
    let cm0 = pi.out_cm0;
    let cm1 = if n_out >= 2 { pi.out_cm1 } else { z0 };
    let cm2 = if n_out >= 3 { pi.out_cm2 } else { z0 };
    let (bidx, vb) = {
        let mut pd = accounts[1].try_borrow_mut()?;
        check_not_paused(&pd)?;
        if !root_exists(&pd, &root_b) {
            return Err(cerr(AudrenError::RootNotFound));
        }
        imt_insert_nullifier(&mut pd, &nf0_b, w0)?;
        imt_insert_nullifier(&mut pd, &nf1_b, w1)?;
        let idx = append_bundle_d31(&mut pd, &cm0, &cm1, &cm2)?.0;
        (idx, pd[POOL_OFF_VAULT_BUMP])
    };

    if let Some(fs) = fee_start {
        if pi.fee > 0 {
            let exp_va = Address::create_program_address(&[SEED_VAULT, &[vb]], program_id)
                .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
            if accounts[fs].address() != &exp_va {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let tp = *accounts[fs + 4].address();
            let mint_b: [u8; 32] = *accounts[fs + 2].address().as_array();
            let mi = load_mint_info(&accounts[fs + 2], &tp)?;
            if mi.has_permanent_delegate || derive_asset_id_kb(&mint_b) != pi.pub_asset_id {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
            let _ = validate_canonical_ata(&accounts[fs + 1], &tp, &mint_b, exp_va.as_array(), true)?;
            if accounts[fs + 3].address() == accounts[fs + 1].address() {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
            let fsnap = read_tok_acc_secure(&accounts[fs + 3], &tp)?;
            if fsnap.mint != mint_b || fsnap.is_frozen {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
            check_guard_strict(program_id, &mut accounts[fs + 5], &mint_b, 0, pi.fee)?;
            let vba = [vb];
            let vs = [Seed::from(SEED_VAULT), Seed::from(&vba[..])];
            let blocked = [accounts[fs].address(), accounts[fs + 1].address()];
            spl_transfer_checked_hook(
                program_id,
                &accounts[fs + 4],
                &accounts[fs + 1],
                &accounts[fs + 2],
                &accounts[fs + 3],
                &accounts[fs],
                pi.fee,
                mi.decimals,
                &accounts[cur_acc..],
                &blocked,
                &[Signer::from(&vs)],
            )?;
        }
    }

    let mut rec = [0u8; LEDGER_REC_TX_3OUT_LEN];
    let mut p = 0usize;
    rec[p] = LEDGER_KIND_TRANSACT; p += 1;
    rec[p] = (n_out as u8) | ((n_kem as u8) << 2); p += 1;
    rec[p..p + 32].copy_from_slice(&nf0_b); p += 32;
    rec[p..p + 32].copy_from_slice(&nf1_b); p += 32;
    let cms_arr = [digest_to_bytes(&cm0), digest_to_bytes(&cm1), digest_to_bytes(&cm2)];
    for i in 0..n_out {
        rec[p..p + 32].copy_from_slice(&cms_arr[i]);
        p += 32;
    }
    rec[p..p + memos_len].copy_from_slice(memos); p += memos_len;

    {
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, 0, 1, 4, next_l_idx);
        append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, p_payer, p_pool, p_cur, p_next, &rec[..p])?;
    }
    if let Some(kc) = kem_cur_idx {
        let ke = &mut ke_scratch[..KEM_ENTRY_LEN];
        let mut rolled = false;
        for ki in 0..n_kem {
            ke[0..8].copy_from_slice(&bidx.to_le_bytes());
            ke[8] = (ki + 1) as u8;
            ke[9..].copy_from_slice(&kems_local[ki * XWING_CT_LEN..(ki + 1) * XWING_CT_LEN]);
            if rolled {
                let kn = kem_next_idx.ok_or(cerr(AudrenError::PageRolloverAccountRequired))?;
                let (p_payer, p_pool, p_cur, _) = split4(accounts, 0, 1, kn, None);
                append_paged_record(program_id, SEED_KEM, MAGIC_KEM_PAGE, POOL_OFF_KEM_SEQ, p_payer, p_pool, p_cur, None, ke)?;
            } else {
                let pre_seq = u32::from_le_bytes(accounts[1].try_borrow()?[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap());
                let (p_payer, p_pool, p_cur, p_next) = split4(accounts, 0, 1, kc, kem_next_idx);
                append_paged_record(program_id, SEED_KEM, MAGIC_KEM_PAGE, POOL_OFF_KEM_SEQ, p_payer, p_pool, p_cur, p_next, ke)?;
                let post_seq = u32::from_le_bytes(accounts[1].try_borrow()?[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap());
                if post_seq != pre_seq {
                    rolled = true;
                }
            }
        }
    }
    if let Some(bi) = buf_idx {
        let (h, t) = accounts.split_at_mut(bi);
        finish_buffer(&mut t[0], &mut h[3], keep_buf_open)?;
    }
    let (h, t) = accounts.split_at_mut(3);
    close_account(&mut h[2], &mut t[0])
}

// =============================================================================
// 0x0A ExecViaEscrow — Unified 16-Shard DeFi CPI (`83.6%` Jupiter CU!) + All 7 Escrow Modes + `gMA` Ledger!
// Accounts:
//   0:exec(s,w), 1:pool(w), 2:ticket(w), 3:ticket_owner(w), 4:vault_auth, 5:escrow(w),
//   6:vault_in(w), 7:esc_in(w), 8:mint_in, 9:tp_in,
//   10:vault_out_or_dst(w), 11:esc_out(w), 12:mint_out, 13:tp_out,
//   14:fee_ata(w), 15:guard_in(w), 16:unwrap_pda(w), 17:sol_sink(w),
//   18:ledger_cur(w), 19:sys_prog,
//   [opt ledger_next(w)], [opt buf(w), kem_cur(w), [opt kem_next(w)]],
//   [in_hc hook accs], [out_hc hook accs], router_prog, router_accs...
// Data:
//   [0]:0x0A, [1]:shard(0..16), [2]:eb, [3]:flags, [4]:flags2, [5]:in_hc, [6]:out_hc,
//   [7..15]:out_fee(8), [15..23]:min_out(8),
//   [23..55]:out_st(32), [55..87]:out_asset(32), [87..103]:out_bl4(16),
//   [103..116]:chg_memo13(13), [116..119]:out_vt(3), [119..127]:dyn_mask(8), [127..129]:out_mtag(2),
//   [129..161]:ref_st(32), [161..177]:ref_bl4(16), [177..180]:ref_vt(3), [180..188]:ref_mask(8), [188..190]:ref_mtag(2),
//   [190..190+2*1040]:imt_w0+w1, next 2B: rix_len, then rix
// =============================================================================
#[inline(never)]
pub fn handle_exec_via_escrow(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let base = 190 + 2 * IMT_WITNESS_LEN;
    if accounts.len() < 22 || data.len() < base + 2
        || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) || !accounts[2].owned_by(program_id)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let shard = data[1];
    if shard >= NUM_ESCROW_SHARDS {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let sb = [shard];
    let eb = [data[2]];
    let flags = data[3];
    let flags2 = data[4];
    let in_hc = data[5] as usize;
    let out_hc = data[6] as usize;
    let is_pub = (flags & ESCROW_FLAG_IS_PUBLIC_OUT) != 0;
    let has_out_kem = (flags & ESCROW_FLAG_OUT_KEM_CAPSULE) != 0;
    let has_fee = (flags & ESCROW_FLAG_HAS_FEE) != 0;
    let fee_on_out = (flags & ESCROW_FLAG_FEE_ON_OUTPUT) != 0;
    let refund_leftover = (flags & ESCROW_FLAG_REFUND_LEFTOVER) != 0;
    let zero_out = (flags & ESCROW_FLAG_ZERO_OUTPUT) != 0;
    let nat_in = (flags & ESCROW_FLAG_NATIVE_SOL_IN) != 0;
    let nat_out = (flags & ESCROW_FLAG_NATIVE_SOL_OUT) != 0;
    let has_next_l = (flags2 & ESCROW_FLAG2_NEXT_LEDGER) != 0;
    let has_next_k = (flags2 & ESCROW_FLAG2_NEXT_KEM) != 0;
    let keep_buf_open = (flags2 & ESCROW_FLAG2_KEEP_BUF_OPEN) != 0;
    if (zero_out && (has_out_kem || nat_out || fee_on_out)) || (nat_in && nat_out) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let out_fee_param = u64::from_le_bytes(data[7..15].try_into().unwrap());
    let min_out = u64::from_le_bytes(data[15..23].try_into().unwrap());
    let out_st = if is_pub || zero_out { [Kb::ZERO; 8] } else { digest_from_bytes(&data[23..55]).ok_or(cerr(AudrenError::InvalidAccountOrData))? };
    let out_asset = digest_from_bytes(&data[55..87]).ok_or(cerr(AudrenError::InvalidAccountOrData))?;
    let mut out_bl4 = [Kb::ZERO; 4];
    if !is_pub && !zero_out {
        for i in 0..4 {
            out_bl4[i] = Kb::from_canonical_bytes(data[87 + i * 4..91 + i * 4].try_into().unwrap())
                .ok_or(cerr(AudrenError::InvalidAccountOrData))?;
        }
    }
    let chg_memo = &data[103..116];
    let out_vt = &data[116..119];
    let dyn_mask = u64::from_le_bytes(data[119..127].try_into().unwrap());
    let out_mtag = &data[127..129];
    let ref_st = if refund_leftover { digest_from_bytes(&data[129..161]).ok_or(cerr(AudrenError::InvalidAccountOrData))? } else { [Kb::ZERO; 8] };
    let mut ref_bl4 = [Kb::ZERO; 4];
    if refund_leftover {
        for i in 0..4 {
            ref_bl4[i] = Kb::from_canonical_bytes(data[161 + i * 4..165 + i * 4].try_into().unwrap())
                .ok_or(cerr(AudrenError::InvalidAccountOrData))?;
        }
    }
    let ref_vt = &data[177..180];
    let ref_mask = u64::from_le_bytes(data[180..188].try_into().unwrap());
    let ref_mtag = &data[188..190];
    let w0 = &data[190..190 + IMT_WITNESS_LEN];
    let w1 = &data[190 + IMT_WITNESS_LEN..base];
    let rix_len = u16::from_le_bytes(data[base..base + 2].try_into().unwrap()) as usize;
    if data.len() != base + 2 + rix_len {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let rix = &data[base + 2..base + 2 + rix_len];

    let mut cur_acc = 20usize;
    let next_l_idx = if has_next_l { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let (buf_idx, kem_cur_idx, kem_next_idx) = if has_out_kem {
        let bi = cur_acc; cur_acc += 1;
        let kc = cur_acc; cur_acc += 1;
        let kn = if has_next_k { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
        (Some(bi), Some(kc), kn)
    } else {
        (None, None, None)
    };
    let in_hook_start = cur_acc;
    let out_hook_start = in_hook_start + in_hc;
    let router_prog_idx = out_hook_start + out_hc;
    let router_accs_start = router_prog_idx + 1;
    if accounts.len() <= router_accs_start {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let ticket_owner = *accounts[3].address();
    let exec_addr = *accounts[0].address();
    let mut pub_bytes = [0u8; PUB_INPUT_LEN];
    {
        let mut td = accounts[2].try_borrow_mut()?;
        if td.len() < TICKET_LEN || td[0..8] != MAGIC_TICKET || &td[8..40] != ticket_owner.as_ref() {
            return Err(cerr(AudrenError::InvalidTicket));
        }
        let auth_exec = &td[48..80];
        if auth_exec != [0u8; 32] && auth_exec != exec_addr.as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
        if Clock::get()?.slot > u64::from_le_bytes(td[40..48].try_into().unwrap()) {
            return Err(cerr(AudrenError::TicketExpired));
        }
        pub_bytes.copy_from_slice(&td[80..80 + PUB_INPUT_LEN]);
        td[0..8].fill(0);
    }
    let pi = OptionAPublicInputs::from_bytes(&pub_bytes).ok_or(cerr(AudrenError::InvalidPublicInputs))?;
    if (!has_fee && (pi.fee != 0 || out_fee_param != 0))
        || (fee_on_out && pi.fee != 0)
        || (!fee_on_out && out_fee_param != 0)
    {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    // Stage optional `1,120 B` `out_kem` in disjoint heap scratch (`+28 KiB..+32 KiB`, keeping stack < 1 KiB!)
    let hbuf = unsafe { heap_scratch_4k() };
    let (out_kem_slot, ke_scratch) = hbuf.split_at_mut(XWING_CT_LEN);
    let out_kem: &[u8] = if let Some(bi) = buf_idx {
        if !accounts[bi].owned_by(program_id) {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let bd = accounts[bi].try_borrow()?;
        let ds = buf_data_start(&bd)?;
        if &bd[8..40] != ticket_owner.as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
        let tlen = u32::from_le_bytes(bd[40..44].try_into().unwrap()) as usize;
        if tlen < XWING_CT_LEN || bd.len() < ds + tlen {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        out_kem_slot.copy_from_slice(&bd[ds + tlen - XWING_CT_LEN..ds + tlen]);
        out_kem_slot
    } else {
        &[]
    };

    let fee_ref: &[u8] = if has_fee { accounts[14].address().as_ref() } else { &[0u8; 32] };
    let pub_dst_ref: &[u8] = if is_pub { accounts[10].address().as_ref() } else { &[0u8; 32] };
    let zero_out_h: [u8; 32] = if zero_out {
        let mut acc_h = [0u8; 32];
        for a in &accounts[router_accs_start..] {
            acc_h = sbf_sha256(&[&acc_h, a.address().as_ref(), &[u8::from(a.is_writable())]]);
        }
        sbf_sha256(&[accounts[router_prog_idx].address().as_ref(), &acc_h, rix])
    } else {
        [0u8; 32]
    };
    let exp_ctx = sbf_sha256(&[
        DOM_CTX_ESCROW,
        &[flags],
        &data[7..190],
        fee_ref,
        out_kem,
        pub_dst_ref,
        &zero_out_h,
    ]);
    if pi.ctx_hash != exp_ctx {
        return Err(cerr(AudrenError::ContextHashMismatch));
    }

    let root_b = digest_to_bytes(&pi.root);
    let nf0_b = digest_to_bytes(&pi.nf0);
    let nf1_b = digest_to_bytes(&pi.nf1);
    let (vb, sink_bump) = {
        let mut pd = accounts[1].try_borrow_mut()?;
        check_not_paused(&pd)?;
        if !root_exists(&pd, &root_b) {
            return Err(cerr(AudrenError::RootNotFound));
        }
        imt_insert_nullifier(&mut pd, &nf0_b, w0)?;
        imt_insert_nullifier(&mut pd, &nf1_b, w1)?;
        (pd[POOL_OFF_VAULT_BUMP], pd[POOL_OFF_SINK_BUMP])
    };
    let vba = [vb];
    let exp_va = Address::create_program_address(&[SEED_VAULT, &vba[..]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    if accounts[4].address() != &exp_va {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let exp_esc = Address::create_program_address(&[SEED_ESCROW, &sb[..], &eb[..]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    if accounts[5].address() != &exp_esc || !accounts[5].owned_by(&SYSTEM_ID) || accounts[5].data_len() != 0 {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let tp_in = *accounts[9].address();
    let mint_in_b: [u8; 32] = *accounts[8].address().as_array();
    let mi_in = load_mint_info(&accounts[8], &tp_in)?;
    if mi_in.has_permanent_delegate || derive_asset_id_kb(&mint_in_b) != pi.pub_asset_id {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if nat_in && (tp_in != SPL_TOKEN_ID || mint_in_b != WSOL_MINT) {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let in_fee = if has_fee && !fee_on_out { pi.fee } else { 0 };
    check_guard_strict(program_id, &mut accounts[15], &mint_in_b, pi.pub_out, in_fee)?;
    let _ = validate_canonical_ata(&accounts[6], &tp_in, &mint_in_b, exp_va.as_array(), true)?;

    let tp_out = *accounts[13].address();
    let mint_out_b: [u8; 32] = *accounts[12].address().as_array();
    let mut dec_out = 0u8;
    if !zero_out {
        let mi_out = load_mint_info(&accounts[12], &tp_out)?;
        if mi_out.has_permanent_delegate || derive_asset_id_kb(&mint_out_b) != out_asset {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        dec_out = mi_out.decimals;
        if nat_out && (tp_out != SPL_TOKEN_ID || mint_out_b != WSOL_MINT) {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        if !is_pub {
            let _ = validate_canonical_ata(&accounts[10], &tp_out, &mint_out_b, exp_va.as_array(), true)?;
        } else if !nat_out {
            if accounts[10].address() == accounts[11].address() || accounts[10].address() == accounts[6].address() {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
            let dsnap = read_tok_acc_secure(&accounts[10], &tp_out)?;
            if dsnap.mint != mint_out_b || dsnap.is_frozen {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
        }
        if !nat_in && !nat_out && accounts[7].address() == accounts[11].address() {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
    }

    let vs = [Seed::from(SEED_VAULT), Seed::from(&vba[..])];
    let es = [Seed::from(SEED_ESCROW), Seed::from(&sb[..]), Seed::from(&eb[..])];
    let blocked_in = [accounts[4].address(), accounts[6].address(), accounts[10].address(), accounts[14].address()];
    let esc_in_pre = if !nat_in {
        validate_tok_acc(&accounts[7], &tp_in, &mint_in_b, exp_esc.as_array(), true)?
    } else {
        0
    };
    let esc_sol_before_fund = accounts[5].lamports();
    let funded_in = if nat_in {
        atomic_unwrap_sol(
            program_id,
            &accounts[0],
            &accounts[4],
            &accounts[6],
            &accounts[5],
            &accounts[9],
            &accounts[16],
            &accounts[17],
            &accounts[8],
            &nf0_b,
            vb,
            sink_bump,
            pi.pub_out,
        )?;
        pi.pub_out
    } else {
        spl_transfer_checked_hook(
            program_id,
            &accounts[9],
            &accounts[6],
            &accounts[8],
            &accounts[7],
            &accounts[4],
            pi.pub_out,
            mi_in.decimals,
            &accounts[in_hook_start..out_hook_start],
            &blocked_in,
            &[Signer::from(&vs)],
        )?;
        read_tok_acc_secure(&accounts[7], &tp_in)?.amount.checked_sub(esc_in_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?
    };
    if in_fee > 0 {
        if accounts[14].address() == accounts[6].address() || accounts[14].address() == accounts[7].address() {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        let fsnap = read_tok_acc_secure(&accounts[14], &tp_in)?;
        if fsnap.mint != mint_in_b || fsnap.is_frozen {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        spl_transfer_checked_hook(
            program_id,
            &accounts[9],
            &accounts[6],
            &accounts[8],
            &accounts[14],
            &accounts[4],
            in_fee,
            mi_in.decimals,
            &accounts[in_hook_start..out_hook_start],
            &blocked_in,
            &[Signer::from(&vs)],
        )?;
    }

    let esc_out_pre = if !zero_out && !nat_out {
        validate_tok_acc(&accounts[11], &tp_out, &mint_out_b, exp_esc.as_array(), true)?
    } else {
        0
    };
    // Block any 3rd token account owned by `exp_esc` from `router_accs` (prevents shard ATA hijack/poisoning)!
    for racc in &accounts[router_accs_start..] {
        let rk = racc.address();
        let is_esc_in = !nat_in && rk == accounts[7].address();
        let is_esc_out = !zero_out && !nat_out && rk == accounts[11].address();
        if !is_esc_in && !is_esc_out && (racc.owned_by(&SPL_TOKEN_ID) || racc.owned_by(&TOKEN_2022_ID)) {
            let rd = racc.try_borrow()?;
            if rd.len() >= 64 && &rd[32..64] == exp_esc.as_ref() {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
        }
    }
    let esc_sol_pre_router = accounts[5].lamports();
    let forbidden = [
        accounts[4].address(),
        accounts[6].address(),
        accounts[10].address(),
        accounts[14].address(),
        accounts[15].address(),
        accounts[16].address(),
        accounts[17].address(),
        accounts[18].address(),
    ];
    invoke_router_arena(
        program_id,
        &accounts[router_prog_idx],
        &accounts[5],
        &[Signer::from(&es)],
        &forbidden,
        &accounts[router_accs_start..],
        rix,
    )?;
    // Post-CPI shard & escrow ATA integrity checks (prevents Assign/Allocate shard bricking & ATA SetAuthority/Approve)!
    if !accounts[5].owned_by(&SYSTEM_ID) || accounts[5].data_len() != 0 {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if !nat_in {
        let _ = validate_tok_acc(&accounts[7], &tp_in, &mint_in_b, exp_esc.as_array(), true)?;
    }
    if !zero_out && !nat_out {
        let _ = validate_tok_acc(&accounts[11], &tp_out, &mint_out_b, exp_esc.as_array(), true)?;
    }

    // Leftover input handling (`REFUND_LEFTOVER` -> `cm2` or `10 bps` dust cap!)
    let leftover_in = if nat_in {
        accounts[5].lamports().saturating_sub(esc_sol_before_fund)
    } else {
        read_tok_acc_secure(&accounts[7], &tp_in)?.amount.saturating_sub(esc_in_pre)
    };
    let mut actual_refund = 0u64;
    if leftover_in > 0 {
        if !refund_leftover {
            let max_dust = ((funded_in as u128 * 10 / 10_000) as u64).max(100).min(funded_in / 20);
            if leftover_in > max_dust {
                return Err(cerr(AudrenError::SlippageOrDustViolation));
            }
        }
        let v_in_pre = read_tok_acc_secure(&accounts[6], &tp_in)?.amount;
        if nat_in {
            SysTransfer { from: &accounts[5], to: &accounts[6], lamports: leftover_in }.invoke_signed(&[Signer::from(&es)])?;
            spl_sync_native(&accounts[9], &accounts[6])?;
        } else {
            spl_transfer_checked_hook(
                program_id,
                &accounts[9],
                &accounts[7],
                &accounts[8],
                &accounts[6],
                &accounts[5],
                leftover_in,
                mi_in.decimals,
                &accounts[in_hook_start..out_hook_start],
                &blocked_in,
                &[Signer::from(&es)],
            )?;
        }
        if refund_leftover {
            actual_refund = read_tok_acc_secure(&accounts[6], &tp_in)?.amount.checked_sub(v_in_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
        }
    }

    let mut net_out = 0u64;
    if !zero_out {
        let gross_out = if nat_out {
            accounts[5].lamports().checked_sub(esc_sol_pre_router).ok_or(cerr(AudrenError::SlippageOrDustViolation))?
        } else {
            read_tok_acc_secure(&accounts[11], &tp_out)?.amount.checked_sub(esc_out_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?
        };
        let out_fee = if has_fee && fee_on_out { out_fee_param } else { 0 };
        let user_gross = gross_out.checked_sub(out_fee).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
        if user_gross < min_out {
            return Err(cerr(AudrenError::SlippageOrDustViolation));
        }
        let blocked_out = [accounts[4].address(), accounts[6].address(), accounts[10].address(), accounts[14].address()];
        if nat_out {
            if out_fee > 0 {
                if accounts[14].address() == accounts[6].address() || accounts[14].address() == accounts[10].address() {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let fsnap = read_tok_acc_secure(&accounts[14], &tp_out)?;
                if fsnap.mint != WSOL_MINT || fsnap.is_frozen {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                SysTransfer { from: &accounts[5], to: &accounts[14], lamports: out_fee }.invoke_signed(&[Signer::from(&es)])?;
                spl_sync_native(&accounts[13], &accounts[14])?;
            }
            if is_pub {
                SysTransfer { from: &accounts[5], to: &accounts[10], lamports: user_gross }.invoke_signed(&[Signer::from(&es)])?;
                net_out = user_gross;
            } else {
                let vo_pre = read_tok_acc_secure(&accounts[10], &tp_out)?.amount;
                SysTransfer { from: &accounts[5], to: &accounts[10], lamports: user_gross }.invoke_signed(&[Signer::from(&es)])?;
                spl_sync_native(&accounts[13], &accounts[10])?;
                net_out = read_tok_acc_secure(&accounts[10], &tp_out)?.amount.checked_sub(vo_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
            }
        } else {
            if out_fee > 0 {
                if accounts[14].address() == accounts[11].address() || accounts[14].address() == accounts[6].address() {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let fsnap = read_tok_acc_secure(&accounts[14], &tp_out)?;
                if fsnap.mint != mint_out_b || fsnap.is_frozen {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                spl_transfer_checked_hook(
                    program_id,
                    &accounts[13],
                    &accounts[11],
                    &accounts[12],
                    &accounts[14],
                    &accounts[5],
                    out_fee,
                    dec_out,
                    &accounts[out_hook_start..router_prog_idx],
                    &blocked_out,
                    &[Signer::from(&es)],
                )?;
            }
            let vo_pre = read_tok_acc_secure(&accounts[10], &tp_out)?.amount;
            spl_transfer_checked_hook(
                program_id,
                &accounts[13],
                &accounts[11],
                &accounts[12],
                &accounts[10],
                &accounts[5],
                user_gross,
                dec_out,
                &accounts[out_hook_start..router_prog_idx],
                &blocked_out,
                &[Signer::from(&es)],
            )?;
            net_out = read_tok_acc_secure(&accounts[10], &tp_out)?.amount.checked_sub(vo_pre).ok_or(cerr(AudrenError::SlippageOrDustViolation))?;
        }
        if net_out < min_out {
            return Err(cerr(AudrenError::SlippageOrDustViolation));
        }
    }

    let z0 = zero_digest_at(0);
    let cm0 = pi.out_cm0;
    let cm1 = if is_pub || zero_out { z0 } else { compute_note_cm_kb(&out_st, &out_asset, net_out, &out_bl4) };
    let cm2 = if refund_leftover && actual_refund > 0 {
        compute_note_cm_kb(&ref_st, &pi.pub_asset_id, actual_refund, &ref_bl4)
    } else {
        z0
    };
    let n_out: usize = if cm2 != z0 { 3 } else if cm1 != z0 { 2 } else { 1 };
    let bidx = {
        let mut pd = accounts[1].try_borrow_mut()?;
        append_bundle_d31(&mut pd, &cm0, &cm1, &cm2)?.0
    };

    // Pack IDENTICAL `Kind=2` CompactLedger record (`156 B` for 2-out, `201 B` for 3-out w/ refund)!
    let mut rec = [0u8; LEDGER_REC_TX_3OUT_LEN];
    let mut p = 0usize;
    rec[p] = LEDGER_KIND_TRANSACT; p += 1;
    rec[p] = (n_out as u8) | ((u8::from(has_out_kem)) << 2); p += 1;
    rec[p..p + 32].copy_from_slice(&nf0_b); p += 32;
    rec[p..p + 32].copy_from_slice(&nf1_b); p += 32;
    let cms_arr = [digest_to_bytes(&cm0), digest_to_bytes(&cm1), digest_to_bytes(&cm2)];
    for i in 0..n_out {
        rec[p..p + 32].copy_from_slice(&cms_arr[i]);
        p += 32;
    }
    rec[p..p + 13].copy_from_slice(chg_memo); p += 13;
    if n_out >= 2 {
        rec[p..p + 3].copy_from_slice(out_vt); p += 3;
        rec[p..p + 8].copy_from_slice(&(net_out ^ dyn_mask).to_le_bytes()); p += 8;
        rec[p..p + 2].copy_from_slice(out_mtag); p += 2;
    }
    if n_out >= 3 {
        rec[p..p + 3].copy_from_slice(ref_vt); p += 3;
        rec[p..p + 8].copy_from_slice(&(actual_refund ^ ref_mask).to_le_bytes()); p += 8;
        rec[p..p + 2].copy_from_slice(ref_mtag); p += 2;
    }
    {
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, 0, 1, 18, next_l_idx);
        append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, p_payer, p_pool, p_cur, p_next, &rec[..p])?;
    }
    if let Some(kc) = kem_cur_idx {
        let ke = &mut ke_scratch[..KEM_ENTRY_LEN];
        ke[0..8].copy_from_slice(&bidx.to_le_bytes());
        ke[8] = 1; // output slot 1 (swap output)
        ke[9..].copy_from_slice(out_kem);
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, 0, 1, kc, kem_next_idx);
        append_paged_record(program_id, SEED_KEM, MAGIC_KEM_PAGE, POOL_OFF_KEM_SEQ, p_payer, p_pool, p_cur, p_next, ke)?;
    }
    if let Some(bi) = buf_idx {
        let (h, t) = accounts.split_at_mut(bi);
        finish_buffer(&mut t[0], &mut h[3], keep_buf_open)?;
    }
    let (h, t) = accounts.split_at_mut(3);
    close_account(&mut h[2], &mut t[0])
}

// =============================================================================
// 0x0B Exit — Fused `SmallWood+GKR` Verify + Depth-30 IMT + `VaultGuard` +
//             Classic SPL / Atomic Native SOL Unwrap / Token-2022 `TransferChecked+Hook` -> `65 B` `LedgerPage`!
//             Allowed under `PAUSE_SOFT = 1`; blocked only under `PAUSE_HARD_FREEZE = 2`.
// Accounts:
//   0:payer(s,w), 1:pool(w), 2:buf(w), 3:vault_auth, 4:vault_ata(w), 5:mint(ro), 6:dst(w),
//   7:token_prog, 8:guard_pda(w), 9:ledger_cur(w), 10:sys_prog,
//   [if UNWRAP_SOL: unwrap_pda(w), sol_sink(w)],
//   [if NEXT_LEDGER: ledger_next(w)],
//   [if HAS_FEE: fee_ata(w)],
//   [trailing hook accs...]
// Data: [0]:0x0B, [1]:mode_flags, [2..274]:pub(272), [274..274+2*1040]:imt_w0+w1, [opt tail_off+tail]
// =============================================================================
#[inline(never)]
pub fn handle_exit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let base = 2 + PUB_INPUT_LEN + 2 * IMT_WITNESS_LEN;
    if accounts.len() < 11 || data.len() < base || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) || !accounts[2].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let mode = data[1] & 0x07;
    let has_fee = (data[1] & EXIT_FLAG_HAS_FEE) != 0;
    let keep_open = (data[1] & FLAG_KEEP_BUFFER_OPEN) != 0;
    let unwrap_sol = (data[1] & EXIT_FLAG_UNWRAP_SOL) != 0;
    let has_next_l = (data[1] & EXIT_FLAG_NEXT_LEDGER) != 0;

    let mut cur_acc = 11usize;
    let unwrap_start = if unwrap_sol { let i = cur_acc; cur_acc += 2; Some(i) } else { None };
    let next_l_idx = if has_next_l { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let fee_idx = if has_fee { let i = cur_acc; cur_acc += 1; Some(i) } else { None };
    let hook_start = cur_acc;
    if accounts.len() < hook_start {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }

    let pub_bytes = &data[2..2 + PUB_INPUT_LEN];
    let w0 = &data[2 + PUB_INPUT_LEN..2 + PUB_INPUT_LEN + IMT_WITNESS_LEN];
    let w1 = &data[2 + PUB_INPUT_LEN + IMT_WITNESS_LEN..base];
    let (to, tb) = if data.len() > base {
        if data.len() < base + 4 {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        (u32::from_le_bytes(data[base..base + 4].try_into().unwrap()) as usize, &data[base + 4..])
    } else {
        (0, &[][..])
    };
    {
        let (h, t) = accounts.split_at_mut(2);
        verify_buffer_fused_with_aux(mode, &mut t[0], &h[0], pub_bytes, 0, to, tb)?;
    }
    let pi = OptionAPublicInputs::from_bytes(pub_bytes).ok_or(cerr(AudrenError::InvalidPublicInputs))?;
    if !has_fee && pi.fee != 0 {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let dom = if unwrap_sol { DOM_CTX_EXIT_SOL } else { DOM_CTX_EXIT };
    let exp_ctx = match fee_idx {
        Some(fi) => sbf_sha256(&[dom, accounts[6].address().as_ref(), accounts[fi].address().as_ref()]),
        None => sbf_sha256(&[dom, accounts[6].address().as_ref()]),
    };
    if pi.ctx_hash != exp_ctx {
        return Err(cerr(AudrenError::ContextHashMismatch));
    }

    let root_b = digest_to_bytes(&pi.root);
    let nf0_b = digest_to_bytes(&pi.nf0);
    let nf1_b = digest_to_bytes(&pi.nf1);
    let (vb, sink_bump) = {
        let mut pd = accounts[1].try_borrow_mut()?;
        check_exit_allowed(&pd)?;
        if !root_exists(&pd, &root_b) {
            return Err(cerr(AudrenError::RootNotFound));
        }
        imt_insert_nullifier(&mut pd, &nf0_b, w0)?;
        imt_insert_nullifier(&mut pd, &nf1_b, w1)?;
        (pd[POOL_OFF_VAULT_BUMP], pd[POOL_OFF_SINK_BUMP])
    };

    let fee_amt = if has_fee { pi.fee } else { 0 };
    if pi.pub_out > 0 || fee_amt > 0 {
        let vba = [vb];
        let exp_va = Address::create_program_address(&[SEED_VAULT, &vba[..]], program_id)
            .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
        if accounts[3].address() != &exp_va {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        let tp = *accounts[7].address();
        if !is_supported_token_prog(&tp) {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        let mint_b: [u8; 32] = *accounts[5].address().as_array();
        let mi = load_mint_info(&accounts[5], &tp)?;
        if mi.has_permanent_delegate || derive_asset_id_kb(&mint_b) != pi.pub_asset_id {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        let _ = validate_canonical_ata(&accounts[4], &tp, &mint_b, exp_va.as_array(), true)?;
        check_guard_strict(program_id, &mut accounts[8], &mint_b, pi.pub_out, fee_amt)?;

        let vs = [Seed::from(SEED_VAULT), Seed::from(&vba[..])];
        if pi.pub_out > 0 {
            if let Some(us) = unwrap_start {
                atomic_unwrap_sol(
                    program_id,
                    &accounts[0],
                    &accounts[3],
                    &accounts[4],
                    &accounts[6],
                    &accounts[7],
                    &accounts[us],
                    &accounts[us + 1],
                    &accounts[5],
                    &nf0_b,
                    vb,
                    sink_bump,
                    pi.pub_out,
                )?;
            } else {
                if accounts[6].address() == accounts[4].address() {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let dsnap = read_tok_acc_secure(&accounts[6], &tp)?;
                if dsnap.mint != mint_b || dsnap.is_frozen {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let blocked = [accounts[3].address(), accounts[4].address()];
                spl_transfer_checked_hook(
                    program_id,
                    &accounts[7],
                    &accounts[4],
                    &accounts[5],
                    &accounts[6],
                    &accounts[3],
                    pi.pub_out,
                    mi.decimals,
                    &accounts[hook_start..],
                    &blocked,
                    &[Signer::from(&vs)],
                )?;
            }
        }
        if let Some(fi) = fee_idx {
            if fee_amt > 0 {
                if accounts[fi].address() == accounts[4].address() {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let fsnap = read_tok_acc_secure(&accounts[fi], &tp)?;
                if fsnap.mint != mint_b || fsnap.is_frozen {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                let blocked = [accounts[3].address(), accounts[4].address(), accounts[6].address()];
                spl_transfer_checked_hook(
                    program_id,
                    &accounts[7],
                    &accounts[4],
                    &accounts[5],
                    &accounts[fi],
                    &accounts[3],
                    fee_amt,
                    mi.decimals,
                    &accounts[hook_start..],
                    &blocked,
                    &[Signer::from(&vs)],
                )?;
            }
        }
    }

    let mut rec = [0u8; LEDGER_REC_EXIT_LEN];
    rec[0] = LEDGER_KIND_EXIT;
    rec[1..33].copy_from_slice(&nf0_b);
    rec[33..65].copy_from_slice(&nf1_b);
    {
        let (p_payer, p_pool, p_cur, p_next) = split4(accounts, 0, 1, 9, next_l_idx);
        append_paged_record(program_id, SEED_LEDGER, MAGIC_LEDGER, POOL_OFF_LEDGER_SEQ, p_payer, p_pool, p_cur, p_next, &rec)?;
    }
    let (h, t) = accounts.split_at_mut(2);
    finish_buffer(&mut t[0], &mut h[0], keep_open)
}

/// Safe disjoint mutable borrows for 4 distinct account indices `(payer, pool, cur_page, opt_next_page)`.
#[inline(always)]
fn split4(
    accounts: &mut [AccountView],
    i_payer: usize,
    i_pool: usize,
    i_cur: usize,
    i_next: Option<usize>,
) -> (&AccountView, &mut AccountView, &mut AccountView, Option<&mut AccountView>) {
    // All callers guarantee distinct indices within `accounts.len()`.
    debug_assert!(i_payer != i_pool && i_payer != i_cur && i_pool != i_cur);
    let ptr = accounts.as_mut_ptr();
    unsafe {
        let payer = &*ptr.add(i_payer);
        let pool = &mut *ptr.add(i_pool);
        let cur = &mut *ptr.add(i_cur);
        let next = i_next.map(|n| {
            debug_assert!(n != i_payer && n != i_pool && n != i_cur);
            &mut *ptr.add(n)
        });
        (payer, pool, cur, next)
    }
}
