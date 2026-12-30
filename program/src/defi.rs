use audren_core::MAX_ROUTER_ACCOUNTS;
use audren_stark_core::{
    field::{amount_to_limbs, digest_from_bytes, Digest, Kb},
    gkr::{
        audren_max_proof_len, verify_audren_proof, AudrenPublicInputs, SUITE_1IN_UNION,
        ZERO_NOTE_DIGEST,
    },
    poseidon2::hash_note,
    sha_backend::Sha256Backend,
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::helpers::*;
use crate::SolSha256;

pub const EXEC_FLAG_REFUND_LEFTOVER: u8 = 0x40;
pub const EXEC_FLAG_MEMO_PAGE2: u8 = 0x80;

/// `146 B` unlinkable ephemeral DeFi output & refund cold-recovery bundle (bound into `domain_ctx`!).
pub const DEFI_REC_LEN: usize = 146;

#[derive(Clone, Copy)]
struct DefiRecBundle {
    ephem_pk_raw: [u8; 32],
    dst_rho_raw: [u8; 32],
    refund_rho_raw: [u8; 32],
    defi_nonce: [u8; 12],
    vt_dst: [u8; VIEW_TAG_BYTES],
    vt_ref: [u8; VIEW_TAG_BYTES],
    mask_dst: [u8; 16],
    mask_ref: [u8; 16],
}

impl DefiRecBundle {
    fn parse(src: &[u8]) -> Result<(Self, Digest, Digest, Digest), ProgramError> {
        if src.len() != DEFI_REC_LEN {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let ephem_pk_raw: [u8; 32] = src[0..32].try_into().unwrap();
        let dst_rho_raw: [u8; 32] = src[32..64].try_into().unwrap();
        let refund_rho_raw: [u8; 32] = src[64..96].try_into().unwrap();
        if is_all_zero(&ephem_pk_raw) || is_all_zero(&dst_rho_raw) || is_all_zero(&refund_rho_raw) {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        let ephem_pk = digest_from_bytes(&ephem_pk_raw).map_err(ProgramError::Custom)?;
        let dst_rho = digest_from_bytes(&dst_rho_raw).map_err(ProgramError::Custom)?;
        let refund_rho = digest_from_bytes(&refund_rho_raw).map_err(ProgramError::Custom)?;
        let b = Self {
            ephem_pk_raw,
            dst_rho_raw,
            refund_rho_raw,
            defi_nonce: src[96..108].try_into().unwrap(),
            vt_dst: src[108..111].try_into().unwrap(),
            vt_ref: src[111..114].try_into().unwrap(),
            mask_dst: src[114..130].try_into().unwrap(),
            mask_ref: src[130..146].try_into().unwrap(),
        };
        Ok((b, ephem_pk, dst_rho, refund_rho))
    }

    fn hash_for_ctx(&self) -> [u8; 32] {
        SolSha256.hash_slices(&[
            b"AUDR-DEFI-REC|",
            &self.ephem_pk_raw,
            &self.dst_rho_raw,
            &self.refund_rho_raw,
            &self.defi_nonce,
            &self.vt_dst,
            &self.vt_ref,
            &self.mask_dst,
            &self.mask_ref,
        ])
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn write_leaf_with_rollover(
    program_id: &Address,
    accounts: &mut [AccountView],
    epoch: u32,
    start_page: u32,
    leaf_idx1: usize,
    leaf_idx2: Option<usize>,
    gp: u32,
    cm: &Digest,
) -> ProgramResult {
    let li = if (gp >> 8) == start_page {
        leaf_idx1
    } else {
        leaf_idx2.ok_or(ProgramError::Custom(ERR_LEAF_PAGE))?
    };
    append_leaf_to_page(program_id, &mut accounts[li], epoch, gp, cm)
}

/// `0x05 ExecViaEscrowMasp`  — **Zero-Dust Private-to-Private Cross-Asset DeFi** with:
/// - No rent per spend (nullifier shards)
/// - An escrow address with a secret salt until the swap is sent: a quoted address says nothing about a later swap
/// - Unlinkable Ephemeral DeFi Keys + Mandatory On-Chain Dynamic Encrypted Memos (`dst_cm` & `refund_cm`)!
/// - Governance Pause & Compact-Suite Gate!
///
/// Fixed Accounts (`0..17 + n_router`):
/// - `[0]`  `payer` (signer, writable)
/// - `[1]`  `masp_pool` (writable)
/// - `[2]`  `root_hist` (writable)
/// - `[3]`  `pool_config` (writable)
/// - `[4]`  `imt_shard1` (writable)
/// - `[5]`  `system_prog` (readonly)
/// - `[6]`  `src_vault` (writable)
/// - `[7]`  `src_vauth` (readonly)
/// - `[8]`  `src_vault_ata` (writable)
/// - `[9]`  `src_mint` (writable if T22 harvest needed, else readonly)
/// - `[10]` `src_tok_prog` (readonly)
/// - `[11]` `escrow_auth` (PDA `["audren2_esca", epoch, nf1, escrow_salt]`, readonly)
/// - `[12]` `escrow_src_ata` (writable, owned by `escrow_auth`)
/// - `[13]` `escrow_dst_ata` (writable, owned by `escrow_auth`)
/// - `[14]` `dst_mint` (writable if T22 harvest needed, else readonly)
/// - `[15]` `dst_tok_prog` (readonly)
/// - `[16]` `router_prog` (readonly)
/// - `[17 .. 17 + n_router]` `router_accs` (`1..=64`)
///
/// Tail accounts (in order):
/// - `[fee_ata]` if `relayer_fee > 0`
/// - `[dst_vault, dst_vault_ata]` (REQUIRED!)
/// - `[leaf_page1]` (REQUIRED, writable!)
/// - `[leaf_page2]` ONLY if `((live_next_seq & 255) + max_outputs) > 256`
/// - `[memo_page1]` (REQUIRED, writable — stores dynamic encrypted `dst_cm`, `chg`, & `refund_cm` memos!)
/// - `[memo_page2]` ONLY if `(flags & EXEC_FLAG_MEMO_PAGE2) != 0`
/// - `[nf_page1]` (REQUIRED, writable — sequential `NullifierPage(epoch, nf_count >> 8)`, lazy auto-init!)
/// - `[proof_buf]` if `proof_in_acc`
/// - `[dst_deposit_attester]` (signer) ONLY if `dst_vault.deposit_attester != 0`
/// - `[src_deposit_attester]` (signer) ONLY if `src_vault.deposit_attester != 0` and the swap leaves input over. Not needed
///   again when it is the destination's attester.
#[inline(never)]
pub(crate) fn ix_exec_via_escrow_masp(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    const FIXED_HDR: usize = 72 + 32; // `escrow_salt` last
    if data.len() < FIXED_HDR || accounts.len() < 22 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable()
        || !accounts[1].is_writable()
        || !accounts[2].is_writable()
        || !accounts[3].is_writable()
        || !accounts[4].is_writable()
        || !accounts[6].is_writable()
        || !accounts[8].is_writable()
        || !accounts[12].is_writable()
        || !accounts[13].is_writable()
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_sys_prog(&accounts[5])?;

    let suite_id = data[1];
    if suite_id != SUITE_1IN_UNION {
        return Err(ProgramError::Custom(ERR_BAD_SUITE));
    }
    let max_proof_len = audren_max_proof_len(suite_id);

    let flags = data[2];
    if (flags & 8) == 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let proof_in_acc = (flags & 1) != 0;
    let has_chg = (flags & 2) != 0;
    let has_sb55 = (flags & 4) != 0;
    let auto_close_proof = (flags & 16) != 0;
    let has_bound_relayer = (flags & 32) != 0;
    let refund_leftover = (flags & EXEC_FLAG_REFUND_LEFTOVER) != 0;
    let has_memo_page2 = (flags & EXEC_FLAG_MEMO_PAGE2) != 0;
    if (auto_close_proof && !proof_in_acc) || (has_sb55 && !has_chg) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let exec_ext_flags = data[3];
    if (exec_ext_flags & !0x03) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let use_checkpoint = (exec_ext_flags & 0x01) != 0;
    let has_valid_until = (exec_ext_flags & 0x02) != 0;
    let escrow_bump = data[4];
    let n_router = data[5] as usize;
    if n_router == 0 || n_router > MAX_ROUTER_ACCOUNTS {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let swap_in_amount = read_u64_le(data, 6);
    let relayer_fee = read_u64_le(data, 14);
    let min_out = read_u64_le(data, 22);
    let router_ix_len = read_u16_le(data, 30) as usize;
    let proof_inline_len = read_u16_le(data, 32) as usize;
    let target_seq = read_u32_le(data, 34);
    if use_checkpoint && target_seq == u32::MAX {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let nf1_bytes: [u8; 32] = data[38..70].try_into().unwrap();
    let imt_wit1_len = read_u16_le(data, 70) as usize;
    let escrow_salt: [u8; 32] = data[72..104].try_into().unwrap();
    if is_all_zero(&nf1_bytes) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let nf1 = digest_from_bytes(&nf1_bytes).map_err(ProgramError::Custom)?;

    if swap_in_amount == 0 || min_out == 0 {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    let pub_total = swap_in_amount
        .checked_add(relayer_fee)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    if !proof_in_acc && (proof_inline_len == 0 || proof_inline_len > max_proof_len) {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    if proof_in_acc && proof_inline_len > max_proof_len {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }

    let mut pos = FIXED_HDR;
    let nf2: Digest = [Kb::ZERO; 8];

    let cm_chg: Digest = if has_chg {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&b) {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        digest_from_bytes(&b).map_err(ProgramError::Custom)?
    } else {
        ZERO_NOTE_DIGEST
    };

    if data.len() < pos + DEFI_REC_LEN {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let (rec_b, ephem_pk, dst_rho, refund_rho) = DefiRecBundle::parse(&data[pos..pos + DEFI_REC_LEN])?;
    pos += DEFI_REC_LEN;

    if data.len() < pos + imt_wit1_len + router_ix_len + proof_inline_len {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let imt_wit1 = &data[pos..pos + imt_wit1_len];
    pos += imt_wit1_len;
    let router_ix_data = &data[pos..pos + router_ix_len];
    pos += router_ix_len;
    let proof_inline = &data[pos..pos + proof_inline_len];
    pos += proof_inline_len;

    let (vt_chg, sb55): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_sb55 {
        if data.len() < pos + VIEW_TAG_BYTES + SELF_BACKUP_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vt: [u8; VIEW_TAG_BYTES] = data[pos..pos + VIEW_TAG_BYTES].try_into().unwrap();
        pos += VIEW_TAG_BYTES;
        let s = &data[pos..pos + SELF_BACKUP_BYTES];
        pos += SELF_BACKUP_BYTES;
        (vt, s)
    } else {
        ([0u8; VIEW_TAG_BYTES], &[])
    };

    let bound_relayer: [u8; 32] = if has_bound_relayer {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let br: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&br) {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if accounts[0].address().as_ref() != br {
            return Err(ProgramError::Custom(ERR_RELAYER_MISMATCH));
        }
        br
    } else {
        [0u8; 32]
    };
    let valid_until_slot: Option<u64> = if has_valid_until {
        if data.len() < pos + 8 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let v = read_u64_le(data, pos);
        pos += 8;
        Some(v)
    } else {
        None
    };
    if pos != data.len() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // Dynamic tail accounts
    let mut cur = 17 + n_router;
    let ckpt_idx = if use_checkpoint {
        if accounts.len() <= cur {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let i = cur;
        cur += 1;
        Some(i)
    } else {
        None
    };

    // 1. Load forest (`RootHistory` OR `CheckpointRing`!) & enforce Governance Pause Gate
    let mut arena = AudrenArena::acquire(arena_token);
    let (sc, forest_roots, forest_base_pos, proof_asm, rbuf) = arena.split_mut_with_router();
    let (epoch, live_next_seq) = if let Some(ci) = ckpt_idx {
        let res = load_forest_from_checkpoint(
            program_id,
            &accounts[1],
            &accounts[ci],
            target_seq,
            forest_roots,
            forest_base_pos,
        )?;
        if !accounts[2].owned_by(program_id) {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        let pd = accounts[1].try_borrow()?;
        let ep_b = res.0.to_le_bytes();
        check_pda(program_id, &accounts[2], &[b"audren2_hist", &ep_b, &[pd[13]]])?;
        res
    } else {
        load_forest_at_target_seq(
            program_id,
            &accounts[1],
            &accounts[2],
            target_seq,
            forest_roots,
            forest_base_pos,
        )?
    };
    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if cfg.paused != PAUSE_LIVE {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if let Some(vus) = valid_until_slot {
        if Clock::get()?.slot > vus {
            return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
        }
    }

    let fee_ata_idx = if relayer_fee > 0 { let i = cur; cur += 1; Some(i) } else { None };
    let dst_vault_base = cur;
    cur += 2;
    let leaf_idx1 = cur;
    cur += 1;
    let max_outputs = 1 + usize::from(has_chg) + usize::from(refund_leftover);
    let leaf_idx2 = if ((live_next_seq & 255) as usize + max_outputs) > 256 {
        let i = cur; cur += 1; Some(i)
    } else {
        None
    };
    let live_nf_count = read_masp_nf_count(program_id, &accounts[1])?;
    let memo_idx1 = cur;
    cur += 1;
    let memo_idx2 = if has_memo_page2 { let i = cur; cur += 1; Some(i) } else { None };
    let nf_idx1 = cur;
    cur += 1;
    let prf_idx = if proof_in_acc { let i = cur; cur += 1; Some(i) } else { None };
    let dst_attester_idx = cur;
    if accounts.len() < cur {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // Preflight writable accounts (`dst_vault` writable for net-outflow inflow & TVL accounting!)
    if !accounts[dst_vault_base].is_writable()
        || !accounts[dst_vault_base + 1].is_writable()
        || !accounts[leaf_idx1].is_writable()
        || !accounts[memo_idx1].is_writable()
        || !accounts[nf_idx1].is_writable()
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if let Some(li2) = leaf_idx2 { if !accounts[li2].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
    if let Some(mi2) = memo_idx2 { if !accounts[mi2].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if let Some(fi) = fee_ata_idx { if !accounts[fi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if auto_close_proof {
        if let Some(pi) = prf_idx { if !accounts[pi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    }

    let ep_b = epoch.to_le_bytes();
    let src_vm = read_asset_vault(program_id, &accounts[6], epoch)?;
    if src_vm.asset_kind != ASSET_SPL_TOKEN && src_vm.asset_kind != ASSET_TOKEN_2022 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_pda(
        program_id,
        &accounts[7],
        &[b"audren2_vauth", &ep_b, &src_vm.asset_id[0].0.to_le_bytes(), &src_vm.asset_id[1].0.to_le_bytes(), &[src_vm.va_bump]],
    )?;
    if accounts[8].address().as_ref() != src_vm.canon_vault_key
        || accounts[9].address().as_ref() != src_vm.mint_key
        || accounts[10].address().as_ref() != src_vm.tok_prog_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    check_canonical_pda(program_id, &accounts[11], &[b"audren2_esca", &ep_b, &nf1_bytes, &escrow_salt], escrow_bump)?;

    let dst_mint_key: [u8; 32] = accounts[14].address().as_ref().try_into().unwrap();
    let dst_tp_key: [u8; 32] = accounts[15].address().as_ref().try_into().unwrap();
    if dst_tp_key != SPL_TOKEN_ID && dst_tp_key != TOKEN_2022_ID {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let dst_vm = read_asset_vault(program_id, &accounts[dst_vault_base], epoch)?;
    if dst_vm.mint_key != dst_mint_key
        || dst_vm.tok_prog_key != dst_tp_key
        || accounts[dst_vault_base + 1].address().as_ref() != dst_vm.canon_vault_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    // The swap output enters the shared vault from outside, so it is a deposit like any other.
    require_deposit_attester(accounts, dst_attester_idx, &dst_vm.deposit_attester)?;

    // 2. Strict Router Firewall
    let router_id = *accounts[16].address();
    if &router_id == program_id || router_id == pinocchio_system::ID {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    if accounts[12].address() == accounts[13].address()
        || accounts[13].address() == accounts[8].address()
        || accounts[12].address() == accounts[dst_vault_base + 1].address()
        || accounts[13].address() == accounts[dst_vault_base + 1].address()
    {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    if let Some(fi) = fee_ata_idx {
        let fa = accounts[fi].address();
        if fa == accounts[8].address()
            || fa == accounts[12].address()
            || fa == accounts[13].address()
            || fa == accounts[dst_vault_base + 1].address()
        {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
    }
    for i in 0..n_router {
        let ra = &accounts[17 + i];
        let a = ra.address();
        if ra.is_signer()
            || a == accounts[0].address()
            || a == accounts[1].address()
            || a == accounts[2].address()
            || a == accounts[3].address()
            || a == accounts[4].address()
            || a == accounts[6].address()
            || a == accounts[7].address()
            || a == accounts[8].address()
            || a == accounts[dst_vault_base].address()
            || a == accounts[dst_vault_base + 1].address()
            || a == accounts[leaf_idx1].address()
            || a == accounts[memo_idx1].address()
            || a == accounts[nf_idx1].address()
            || (a == accounts[11].address() && ra.is_writable())
            || ra.owned_by(program_id)
        {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
        if let Some(fi) = fee_ata_idx {
            if a == accounts[fi].address() {
                return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
            }
        }
        // Defense-in-depth router firewall: explicitly block optional CheckpointRing, rollover pages, and proof buffer!
        for oi in [ckpt_idx, leaf_idx2, memo_idx2, prf_idx].into_iter().flatten() {
            if a == accounts[oi].address() {
                return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
            }
        }
        rbuf.keys_buf[i * 32..(i + 1) * 32].copy_from_slice(a.as_ref());
        rbuf.flags_buf[i] = u8::from(ra.is_writable());
    }

    let esc_key: [u8; 32] = accounts[11].address().as_ref().try_into().unwrap();
    let esc_src_bal_before =
        read_verified_token_balance(&accounts[12], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
    let esc_dst_bal_before =
        read_verified_token_balance(&accounts[13], &dst_tp_key, &dst_mint_key, Some(&esc_key), true)?;

    // 3. Bind ALL swap params + ephemeral recovery bundle into `domain_ctx`!
    let zero32 = [0u8; 32];
    let fee_key: &[u8] = fee_ata_idx.map(|i| accounts[i].address().as_ref()).unwrap_or(&zero32);
    let dst_v_key: &[u8] = accounts[dst_vault_base].address().as_ref();
    let sb_hash = if has_sb55 { SolSha256.hash_slices(&[&vt_chg, sb55]) } else { zero32 };
    let rec_hash = rec_b.hash_for_ctx();
    let r_ix_hash = SolSha256.hash_one(router_ix_data);
    let semantic_flags = flags & !(1 | 16 | EXEC_FLAG_MEMO_PAGE2);
    let domain_ctx = if let Some(vus) = valid_until_slot {
        let vus_b = vus.to_le_bytes();
        SolSha256.hash_slices(&[
            b"AUDR-DEFI-CTX|",
            program_id.as_ref(),
            &ep_b,
            &[suite_id, semantic_flags, n_router as u8],
            &target_seq.to_le_bytes(),
            &swap_in_amount.to_le_bytes(),
            &relayer_fee.to_le_bytes(),
            &min_out.to_le_bytes(),
            accounts[6].address().as_ref(),
            dst_v_key,
            accounts[12].address().as_ref(), // bind exact escrow_src_ata (symmetric with 0x0D!)
            accounts[13].address().as_ref(), // bind exact escrow_dst_ata (symmetric with 0x0D!)
            &rec_hash,
            fee_key,
            router_id.as_ref(),
            &r_ix_hash,
            &rbuf.keys_buf[..n_router * 32],
            &rbuf.flags_buf[..n_router],
            &sb_hash,
            &bound_relayer,
            b"VUS|",
            &vus_b,
            &escrow_salt,
        ])
    } else {
        SolSha256.hash_slices(&[
            b"AUDR-DEFI-CTX|",
            program_id.as_ref(),
            &ep_b,
            &[suite_id, semantic_flags, n_router as u8],
            &target_seq.to_le_bytes(),
            &swap_in_amount.to_le_bytes(),
            &relayer_fee.to_le_bytes(),
            &min_out.to_le_bytes(),
            accounts[6].address().as_ref(),
            dst_v_key,
            accounts[12].address().as_ref(), // bind exact escrow_src_ata (symmetric with 0x0D!)
            accounts[13].address().as_ref(), // bind exact escrow_dst_ata (symmetric with 0x0D!)
            &rec_hash,
            fee_key,
            router_id.as_ref(),
            &r_ix_hash,
            &rbuf.keys_buf[..n_router * 32],
            &rbuf.flags_buf[..n_router],
            &sb_hash,
            &bound_relayer,
            &escrow_salt,
        ])
    };

    // 4. Verify Audren Proof
    let proof_slice: &[u8] = if let Some(pi) = prf_idx {
        let tot = load_proof_from_buf_and_inline(
            program_id,
            &accounts[0],
            &accounts[pi],
            proof_inline,
            max_proof_len,
            auto_close_proof,
            proof_asm,
        )?;
        &proof_asm[..tot]
    } else {
        proof_inline
    };

    let pub_in = AudrenPublicInputs {
        suite_id,
        domain_ctx: &domain_ctx,
        forest_roots,
        forest_base_pos,
        nf1,
        nf2,
        cm_chg,
        has_chg,
        cm_bob: ZERO_NOTE_DIGEST,
        has_bob: false,
        pub_total,
        pub_asset: src_vm.asset_id,
    };
    verify_audren_proof(SolSha256, &pub_in, proof_slice, sc).map_err(ProgramError::Custom)?;

    // 5. Claim IMT nullifier (`$0` rent!) + `NullifierPage` & enforce `VaultGuard`
    {
        let (left, right) = accounts.split_at_mut(4);
        claim_nullifier_imt(program_id, &left[0], &mut right[0], epoch, &nf1_bytes, imt_wit1)?;
    }
    record_nf_pages_and_bump_count(
        program_id,
        accounts,
        epoch,
        live_nf_count,
        nf_idx1,
        None,
        &nf1_bytes,
        None,
    )?;
    check_and_record_vault_guard(&mut accounts[6], pub_total)?;

    // 6. Transfer `swap_in_amount` -> `escrow_src_ata` and `relayer_fee` -> `fee_ata`
    let a0_b = src_vm.asset_id[0].0.to_le_bytes();
    let a1_b = src_vm.asset_id[1].0.to_le_bytes();
    let vab = [src_vm.va_bump];
    let va_seeds = [
        Seed::from(b"audren2_vauth".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(a0_b.as_slice()),
        Seed::from(a1_b.as_slice()),
        Seed::from(vab.as_slice()),
    ];
    let va_signer = [Signer::from(&va_seeds)];
    spl_transfer_checked(
        &accounts[10], &accounts[8], &accounts[9], &accounts[12], &accounts[7],
        swap_in_amount, src_vm.decimals, &va_signer,
    )?;
    // What the vault itself put into escrow (less any transfer fee): the most the leftover note may ever credit.
    let funded_delta =
        read_verified_token_balance(&accounts[12], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?
            .checked_sub(esc_src_bal_before)
            .ok_or(ProgramError::Custom(ERR_UNDER_CREDIT))?;
    if let Some(fi) = fee_ata_idx {
        spl_transfer_checked(
            &accounts[10], &accounts[8], &accounts[9], &accounts[fi], &accounts[7],
            relayer_fee, src_vm.decimals, &va_signer,
        )?;
    }

    // 7. CPI into DEX router signed ONLY by `escrow_auth` PDA (supports up to 64 router accounts via heap arena!)
    let esc_b = [escrow_bump];
    let esc_seeds = [
        Seed::from(b"audren2_esca".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(nf1_bytes.as_slice()),
        Seed::from(escrow_salt.as_slice()),
        Seed::from(esc_b.as_slice()),
    ];
    let esc_signer = [Signer::from(&esc_seeds)];
    invoke_router_cpi_buf(
        &router_id,
        accounts[11].address(),
        &accounts[17..17 + n_router],
        router_ix_data,
        &esc_signer,
        rbuf,
    )?;

    // 8. Exact-input OR Lossless Partial-Fill Re-Shielding (`EXEC_FLAG_REFUND_LEFTOVER`)!
    let esc_src_left =
        read_verified_token_balance(&accounts[12], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
    let unspent_input = esc_src_left.saturating_sub(esc_src_bal_before).min(funded_delta);
    if unspent_input > 0 && !refund_leftover {
        return Err(ProgramError::Custom(ERR_PARTIAL_FILL));
    }
    let mut refund_opt: Option<(Digest, u64)> = None;
    if unspent_input > 0 {
        require_leftover_attester(accounts, dst_attester_idx, &src_vm.deposit_attester)?;
        let net_refund = sweep_escrow_to_vault(
            &accounts[10], &accounts[12], &accounts[9], &accounts[8], &accounts[11], &src_vm, unspent_input, &esc_signer,
        )?;
        if net_refund < src_vm.min_deposit_amount {
            return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
        }
        record_vault_inflow_and_tvl(&mut accounts[6], net_refund, true)?;
        let (r0, r1, r2) = amount_to_limbs(net_refund);
        refund_opt = Some((hash_note(&ephem_pk, &refund_rho, r0, r1, r2, src_vm.asset_id), net_refund));
    }
    let stray_input = esc_src_left - unspent_input;
    if stray_input > 0 {
        // Tokens that did not come from the vault: swept into custody and counted, with no note. A note for them
        // would be a deposit that skips the vault's attester.
        let net_stray = sweep_escrow_to_vault(
            &accounts[10], &accounts[12], &accounts[9], &accounts[8], &accounts[11], &src_vm, stray_input, &esc_signer,
        )?;
        record_vault_inflow_and_tvl(&mut accounts[6], net_stray, false)?;
    }

    let esc_dst_bal =
        read_verified_token_balance(&accounts[13], &dst_tp_key, &dst_mint_key, Some(&esc_key), true)?;
    if esc_dst_bal <= esc_dst_bal_before {
        return Err(ProgramError::Custom(ERR_SLIPPAGE));
    }

    // 9. Sweep 100% of `esc_dst_bal` into `dst_vault_ata` -> compute zero-dust `dst_cm` ON-CHAIN!
    let net_credit = sweep_escrow_to_vault(
        &accounts[15], &accounts[13], &accounts[14], &accounts[dst_vault_base + 1], &accounts[11], &dst_vm, esc_dst_bal, &esc_signer,
    )?;
    if net_credit < min_out {
        return Err(ProgramError::Custom(ERR_SLIPPAGE));
    }
    if net_credit < dst_vm.min_deposit_amount {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    record_vault_inflow_and_tvl(&mut accounts[dst_vault_base], net_credit, true)?;
    let (o0, o1, o2) = amount_to_limbs(net_credit);
    let dst_cm = hash_note(&ephem_pk, &dst_rho, o0, o1, o2, dst_vm.asset_id);

    // 10. Append outputs + MANDATORY Dynamic Encrypted Memos into sequential `CompactMemoPage`!
    let start_page = live_next_seq >> 8;
    let gp_dst = {
        let (p_s, h_s) = accounts.split_at_mut(2);
        append_note_to_masp(&mut p_s[1], &mut h_s[0], dst_cm)?
    };
    write_leaf_with_rollover(program_id, accounts, epoch, start_page, leaf_idx1, leaf_idx2, gp_dst, &dst_cm)?;
    {
        let mi = active_memo_acc_idx(accounts, 3, memo_idx1, memo_idx2)?;
        let (left, right) = accounts.split_at_mut(mi);
        append_defi_dyn_memo(
            program_id, &mut left[3], &mut right[0], epoch, gp_dst, false,
            &rec_b.defi_nonce, &rec_b.vt_dst, &rec_b.mask_dst, net_credit, dst_vm.asset_id,
        )?;
    }

    if has_chg {
        let gp_chg = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], cm_chg)?
        };
        write_leaf_with_rollover(program_id, accounts, epoch, start_page, leaf_idx1, leaf_idx2, gp_chg, &cm_chg)?;
        if has_sb55 {
            let mi = active_memo_acc_idx(accounts, 3, memo_idx1, memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], epoch, gp_chg, MEMO_FLAG_SPEND_CHG_SB, &vt_chg, sb55)?;
        }
    }
    if let Some((rcm, net_refund)) = refund_opt {
        let gp_ref = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], rcm)?
        };
        write_leaf_with_rollover(program_id, accounts, epoch, start_page, leaf_idx1, leaf_idx2, gp_ref, &rcm)?;
        let mi = active_memo_acc_idx(accounts, 3, memo_idx1, memo_idx2)?;
        let (left, right) = accounts.split_at_mut(mi);
        append_defi_dyn_memo(
            program_id, &mut left[3], &mut right[0], epoch, gp_ref, true,
            &rec_b.defi_nonce, &rec_b.vt_ref, &rec_b.mask_ref, net_refund, src_vm.asset_id,
        )?;
    }

    // 11. Harvest Token-2022 fees & auto-close BOTH escrow ATAs!
    t22_harvest_if_withheld(&accounts[10], &accounts[9], &accounts[12])?;
    spl_close_account(&accounts[10], &accounts[12], &accounts[0], &accounts[11], &esc_signer)?;
    t22_harvest_if_withheld(&accounts[15], &accounts[14], &accounts[13])?;
    spl_close_account(&accounts[15], &accounts[13], &accounts[0], &accounts[11], &esc_signer)?;

    if auto_close_proof {
        if let Some(pi) = prf_idx {
            let (left, right) = accounts.split_at_mut(pi);
            close_program_account(&mut right[0], &mut left[0])?;
        }
    }
    Ok(())
}

// =============================================================================
// PERMISSIONLESS 2-TX HEAVY-DEFI ESCROW TICKET (`0x0D` + `0x0E`) — FULL COLD RECOVERY!
// =============================================================================

/// `0x0D OpenDefiEscrow` (TX 1 of Heavy-DeFi Ticket):
/// Fixed Accounts (`0..16`):
/// - `[0]`  `payer` (signer, writable)
/// - `[1]`  `masp_pool` (writable if `has_chg`)
/// - `[2]`  `root_hist` (writable if `has_chg`)
/// - `[3]`  `pool_config` (writable if `has_sb44`)
/// - `[4]`  `imt_shard1` (writable)
/// - `[5]`  `system_prog` (readonly)
/// - `[6]`  `ticket_pda` (writable, PDA `["audren2_dtkt", epoch, nf1]`, `544 B`)
/// - `[7]`  `src_vault` (writable)
/// - `[8]`  `src_vauth` (readonly)
/// - `[9]`  `src_vault_ata` (writable)
/// - `[10]` `src_mint` (readonly)
/// - `[11]` `src_tok_prog` (readonly)
/// - `[12]` `escrow_auth` (PDA `["audren2_esca", epoch, nf1, escrow_salt]`, readonly)
/// - `[13]` `escrow_src_ata` (writable, owned by `escrow_auth`)
/// - `[14]` `escrow_dst_ata` (readonly, owned by `escrow_auth`)
/// - `[15]` `dst_vault` (readonly)
///
/// Tail: `[ckpt_ring?]`, `[fee_ata?]`, `[leaf_page?]`, `[memo_page?]`, `[nf_page1]`, `[proof_buf?]`,
/// `[dst_deposit_attester?]` (signer, ONLY if `dst_vault.deposit_attester != 0`)
#[inline(never)]
pub(crate) fn ix_open_defi_escrow(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    const TERMS_LEN: usize = 174 + DEFI_REC_LEN; // 320 B
    const FIXED_HDR: usize = TERMS_LEN + 64; // 384 B: `escrow_salt` and `cancel_hash` last
    if data.len() < FIXED_HDR || accounts.len() < 16 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable()
        || !accounts[4].is_writable()
        || !accounts[6].is_writable()
        || !accounts[7].is_writable()
        || !accounts[9].is_writable()
        || !accounts[13].is_writable()
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_sys_prog(&accounts[5])?;

    let suite_id = data[1];
    if suite_id != SUITE_1IN_UNION {
        return Err(ProgramError::Custom(ERR_BAD_SUITE));
    }
    let max_proof_len = audren_max_proof_len(suite_id);

    let flags = data[2];
    if (flags & !0x7F) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let proof_in_acc = (flags & 1) != 0;
    let has_chg = (flags & 2) != 0;
    let has_sb55 = (flags & 4) != 0;
    let refund_leftover = (flags & 8) != 0;
    let auto_close_proof = (flags & 16) != 0;
    let has_bound_relayer = (flags & 32) != 0;
    let use_checkpoint = (flags & 64) != 0;
    if (auto_close_proof && !proof_in_acc) || (has_sb55 && !has_chg) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let ticket_bump = data[3];
    let escrow_bump = data[4];
    let n_router = data[5];
    if n_router == 0 || (n_router as usize) > MAX_ROUTER_ACCOUNTS {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let target_seq = read_u32_le(data, 6);
    if use_checkpoint && target_seq == u32::MAX {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let swap_in_amount = read_u64_le(data, 10);
    let relayer_fee = read_u64_le(data, 18);
    let min_out = read_u64_le(data, 26);
    let expiry_slot = read_u64_le(data, 34);
    let proof_inline_len = read_u16_le(data, 42) as usize;
    let imt_wit1_len = read_u16_le(data, 44) as usize;
    let nf1_bytes: [u8; 32] = data[46..78].try_into().unwrap();
    let router_prog_key: [u8; 32] = data[78..110].try_into().unwrap();
    let router_ix_hash: [u8; 32] = data[110..142].try_into().unwrap();
    let router_accs_hash: [u8; 32] = data[142..174].try_into().unwrap();
    let (rec_b, _, _, _) = DefiRecBundle::parse(&data[174..TERMS_LEN])?;
    let escrow_salt: [u8; 32] = data[TERMS_LEN..TERMS_LEN + 32].try_into().unwrap();
    let cancel_hash: [u8; 32] = data[TERMS_LEN + 32..FIXED_HDR].try_into().unwrap();
    if is_all_zero(&cancel_hash) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    if is_all_zero(&nf1_bytes) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let nf1 = digest_from_bytes(&nf1_bytes).map_err(ProgramError::Custom)?;
    if router_prog_key == program_id.as_ref() || router_prog_key == pinocchio_system::ID.as_ref() || is_all_zero(&router_prog_key) {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    let now_slot_open = Clock::get()?.slot;
    if now_slot_open >= expiry_slot || expiry_slot > now_slot_open.saturating_add(MAX_TICKET_EXPIRY_SLOTS) {
        return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
    }
    if swap_in_amount == 0 || min_out == 0 {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    let pub_total = swap_in_amount
        .checked_add(relayer_fee)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    if !proof_in_acc && (proof_inline_len == 0 || proof_inline_len > max_proof_len) {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    if proof_in_acc && proof_inline_len > max_proof_len {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }

    let mut pos = FIXED_HDR;
    let nf2: Digest = [Kb::ZERO; 8];

    let cm_chg: Digest = if has_chg {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&b) {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        digest_from_bytes(&b).map_err(ProgramError::Custom)?
    } else {
        ZERO_NOTE_DIGEST
    };
    if data.len() < pos + imt_wit1_len + proof_inline_len {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let imt_wit1 = &data[pos..pos + imt_wit1_len];
    pos += imt_wit1_len;
    let proof_inline = &data[pos..pos + proof_inline_len];
    pos += proof_inline_len;

    let (vt_chg, sb55): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_sb55 {
        if data.len() < pos + VIEW_TAG_BYTES + SELF_BACKUP_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vt: [u8; VIEW_TAG_BYTES] = data[pos..pos + VIEW_TAG_BYTES].try_into().unwrap();
        pos += VIEW_TAG_BYTES;
        let s = &data[pos..pos + SELF_BACKUP_BYTES];
        pos += SELF_BACKUP_BYTES;
        (vt, s)
    } else {
        ([0u8; VIEW_TAG_BYTES], &[])
    };

    let bound_relayer: [u8; 32] = if has_bound_relayer {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let br: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&br) {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if accounts[0].address().as_ref() != br {
            return Err(ProgramError::Custom(ERR_RELAYER_MISMATCH));
        }
        br
    } else {
        [0u8; 32]
    };
    if pos != data.len() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let mut cur = 16usize;
    let live_nf_count = read_masp_nf_count(program_id, &accounts[1])?;
    let ckpt_idx = if use_checkpoint { let i = cur; cur += 1; Some(i) } else { None };
    let fee_ata_idx = if relayer_fee > 0 { let i = cur; cur += 1; Some(i) } else { None };
    let leaf_idx = if has_chg { let i = cur; cur += 1; Some(i) } else { None };
    let memo_idx = if has_sb55 { let i = cur; cur += 1; Some(i) } else { None };
    let nf_idx1 = cur;
    cur += 1;
    let prf_idx = if proof_in_acc { let i = cur; cur += 1; Some(i) } else { None };
    if accounts.len() < cur {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[1].is_writable() || !accounts[nf_idx1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if has_chg && (!accounts[2].is_writable() || !accounts[leaf_idx.unwrap()].is_writable()) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if has_sb55 && (!accounts[3].is_writable() || !accounts[memo_idx.unwrap()].is_writable()) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if let Some(fi) = fee_ata_idx { if !accounts[fi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if auto_close_proof {
        if let Some(pi) = prf_idx { if !accounts[pi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    }

    let mut arena = AudrenArena::acquire(arena_token);
    let (sc, forest_roots, forest_base_pos, proof_asm) = arena.split_mut();
    let (epoch, _) = if let Some(ci) = ckpt_idx {
        let res = load_forest_from_checkpoint(
            program_id,
            &accounts[1],
            &accounts[ci],
            target_seq,
            forest_roots,
            forest_base_pos,
        )?;
        if has_chg {
            if !accounts[2].owned_by(program_id) {
                return Err(ProgramError::Custom(ERR_BAD_OWNER));
            }
            let pd = accounts[1].try_borrow()?;
            let ep_b = res.0.to_le_bytes();
            check_pda(program_id, &accounts[2], &[b"audren2_hist", &ep_b, &[pd[13]]])?;
        }
        res
    } else {
        load_forest_at_target_seq(
            program_id,
            &accounts[1],
            &accounts[2],
            target_seq,
            forest_roots,
            forest_base_pos,
        )?
    };
    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if cfg.paused != PAUSE_LIVE {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }

    let ep_b = epoch.to_le_bytes();
    check_canonical_pda(program_id, &accounts[6], &[b"audren2_dtkt", &ep_b, &nf1_bytes], ticket_bump)?;
    if accounts[6].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_DOUBLE_SPEND));
    }
    check_canonical_pda(program_id, &accounts[12], &[b"audren2_esca", &ep_b, &nf1_bytes, &escrow_salt], escrow_bump)?;

    let src_vm = read_asset_vault(program_id, &accounts[7], epoch)?;
    if src_vm.asset_kind != ASSET_SPL_TOKEN && src_vm.asset_kind != ASSET_TOKEN_2022 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if swap_in_amount < src_vm.min_deposit_amount {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    check_pda(
        program_id,
        &accounts[8],
        &[b"audren2_vauth", &ep_b, &src_vm.asset_id[0].0.to_le_bytes(), &src_vm.asset_id[1].0.to_le_bytes(), &[src_vm.va_bump]],
    )?;
    if accounts[9].address().as_ref() != src_vm.canon_vault_key
        || accounts[10].address().as_ref() != src_vm.mint_key
        || accounts[11].address().as_ref() != src_vm.tok_prog_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let dst_vm = read_asset_vault(program_id, &accounts[15], epoch)?;
    if dst_vm.asset_kind != ASSET_SPL_TOKEN && dst_vm.asset_kind != ASSET_TOKEN_2022 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    // Checked again at settlement, where the deposit happens. Asking here too keeps a user from locking the input into
    // a ticket that could then only be refunded.
    require_deposit_attester(accounts, cur, &dst_vm.deposit_attester)?;
    if accounts[13].address() == accounts[14].address()
        || accounts[13].address() == accounts[9].address()
        || accounts[14].address() == accounts[9].address()
        || accounts[13].address().as_ref() == dst_vm.canon_vault_key
        || accounts[14].address().as_ref() == dst_vm.canon_vault_key
    {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    if let Some(fi) = fee_ata_idx {
        // As on `0x05`. A fee paid into the ticket's own escrow or back into the vault would come back to nobody.
        let fa = accounts[fi].address();
        if fa == accounts[9].address()
            || fa == accounts[13].address()
            || fa == accounts[14].address()
            || fa.as_ref() == dst_vm.canon_vault_key
        {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
    }
    let esc_key: [u8; 32] = accounts[12].address().as_ref().try_into().unwrap();
    let esc_src_bal_before =
        read_verified_token_balance(&accounts[13], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
    let esc_dst_bal_before =
        read_verified_token_balance(&accounts[14], &dst_vm.tok_prog_key, &dst_vm.mint_key, Some(&esc_key), true)?;

    let zero32 = [0u8; 32];
    let fee_key: &[u8] = fee_ata_idx.map(|i| accounts[i].address().as_ref()).unwrap_or(&zero32);
    let sb_hash = if has_sb55 { SolSha256.hash_slices(&[&vt_chg, sb55]) } else { zero32 };
    let rec_hash = rec_b.hash_for_ctx();
    let semantic_flags = flags & !(1 | 16 | 64);
    let domain_ctx = SolSha256.hash_slices(&[
        b"AUDR-TKT-OPEN|",
        program_id.as_ref(),
        &ep_b,
        &[suite_id, semantic_flags, n_router],
        &target_seq.to_le_bytes(),
        &swap_in_amount.to_le_bytes(),
        &relayer_fee.to_le_bytes(),
        &min_out.to_le_bytes(),
        &expiry_slot.to_le_bytes(),
        accounts[7].address().as_ref(),
        accounts[15].address().as_ref(),
        accounts[13].address().as_ref(), // bind exact escrow_src_ata into ZK proof!
        accounts[14].address().as_ref(), // bind exact escrow_dst_ata into ZK proof!
        &rec_hash,
        fee_key,
        &router_prog_key,
        &router_ix_hash,
        &router_accs_hash,
        &sb_hash,
        &bound_relayer,
        &escrow_salt,
        &cancel_hash,
    ]);

    let proof_slice: &[u8] = if let Some(pi) = prf_idx {
        let tot = load_proof_from_buf_and_inline(
            program_id,
            &accounts[0],
            &accounts[pi],
            proof_inline,
            max_proof_len,
            auto_close_proof,
            proof_asm,
        )?;
        &proof_asm[..tot]
    } else {
        proof_inline
    };

    let pub_in = AudrenPublicInputs {
        suite_id,
        domain_ctx: &domain_ctx,
        forest_roots,
        forest_base_pos,
        nf1,
        nf2,
        cm_chg,
        has_chg,
        cm_bob: ZERO_NOTE_DIGEST,
        has_bob: false,
        pub_total,
        pub_asset: src_vm.asset_id,
    };
    verify_audren_proof(SolSha256, &pub_in, proof_slice, sc).map_err(ProgramError::Custom)?;

    // Claim IMT nullifier (`$0` rent!) + `NullifierPage` & enforce VaultGuard
    {
        let (left, right) = accounts.split_at_mut(4);
        claim_nullifier_imt(program_id, &left[0], &mut right[0], epoch, &nf1_bytes, imt_wit1)?;
    }
    record_nf_pages_and_bump_count(
        program_id,
        accounts,
        epoch,
        live_nf_count,
        nf_idx1,
        None,
        &nf1_bytes,
        None,
    )?;
    check_and_record_vault_guard(&mut accounts[7], pub_total)?;

    // Fund escrow_src_ata + optional relayer fee
    let a0_b = src_vm.asset_id[0].0.to_le_bytes();
    let a1_b = src_vm.asset_id[1].0.to_le_bytes();
    let vab = [src_vm.va_bump];
    let va_seeds = [
        Seed::from(b"audren2_vauth".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(a0_b.as_slice()),
        Seed::from(a1_b.as_slice()),
        Seed::from(vab.as_slice()),
    ];
    let va_signer = [Signer::from(&va_seeds)];
    spl_transfer_checked(
        &accounts[11], &accounts[9], &accounts[10], &accounts[13], &accounts[8],
        swap_in_amount, src_vm.decimals, &va_signer,
    )?;
    // Measure exact `funded_delta` delivered into `escrow_src_ata` (handles T22 fees + defeats dust DoS!).
    let esc_src_after_fund =
        read_verified_token_balance(&accounts[13], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
    let funded_delta = esc_src_after_fund
        .checked_sub(esc_src_bal_before)
        .filter(|&d| d > 0)
        .ok_or(ProgramError::Custom(ERR_UNDER_CREDIT))?;
    if let Some(fi) = fee_ata_idx {
        spl_transfer_checked(
            &accounts[11], &accounts[9], &accounts[10], &accounts[fi], &accounts[8],
            relayer_fee, src_vm.decimals, &va_signer,
        )?;
    }

    // Create `DefiTicket` PDA (`544 B`: recovery bundle, bound escrow accounts, funded amount, escrow salt, cancel hash)
    let tb = [ticket_bump];
    let t_seeds = [
        Seed::from(b"audren2_dtkt".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(nf1_bytes.as_slice()),
        Seed::from(tb.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[6], program_id, DEFI_TICKET_SIZE, &[Signer::from(&t_seeds)])?;
    let src_v_k: [u8; 32] = accounts[7].address().as_ref().try_into().unwrap();
    let dst_v_k: [u8; 32] = accounts[15].address().as_ref().try_into().unwrap();
    let esc_src_k: [u8; 32] = accounts[13].address().as_ref().try_into().unwrap();
    let esc_dst_k: [u8; 32] = accounts[14].address().as_ref().try_into().unwrap();
    {
        let mut td = accounts[6].try_borrow_mut()?;
        td.fill(0);
        td[0..8].copy_from_slice(&MAGIC_TKT);
        td[8..12].copy_from_slice(&ep_b);
        td[12] = ticket_bump;
        td[13] = escrow_bump;
        td[14] = u8::from(refund_leftover);
        td[15] = n_router;
        td[16..24].copy_from_slice(&swap_in_amount.to_le_bytes());
        td[24..32].copy_from_slice(&min_out.to_le_bytes());
        td[32..40].copy_from_slice(&expiry_slot.to_le_bytes());
        td[40..48].copy_from_slice(&esc_src_bal_before.to_le_bytes());
        td[48..56].copy_from_slice(&esc_dst_bal_before.to_le_bytes());
        td[56..88].copy_from_slice(&nf1_bytes);
        td[88..120].copy_from_slice(&src_v_k);
        td[120..152].copy_from_slice(&dst_v_k);
        td[152..184].copy_from_slice(&router_prog_key);
        td[184..216].copy_from_slice(&router_ix_hash);
        td[216..248].copy_from_slice(&router_accs_hash);
        td[248..280].copy_from_slice(&rec_b.ephem_pk_raw);
        td[280..312].copy_from_slice(&rec_b.dst_rho_raw);
        td[312..344].copy_from_slice(&rec_b.refund_rho_raw);
        td[344..356].copy_from_slice(&rec_b.defi_nonce);
        td[356..359].copy_from_slice(&rec_b.vt_dst);
        td[359..362].copy_from_slice(&rec_b.vt_ref);
        td[362..378].copy_from_slice(&rec_b.mask_dst);
        td[378..394].copy_from_slice(&rec_b.mask_ref);
        td[394..402].copy_from_slice(&funded_delta.to_le_bytes());
        td[402..434].copy_from_slice(&esc_src_k);
        td[434..466].copy_from_slice(&esc_dst_k);
        td[DEFI_TICKET_SALT_OFF..DEFI_TICKET_CANCEL_HASH_OFF].copy_from_slice(&escrow_salt);
        td[DEFI_TICKET_CANCEL_HASH_OFF..DEFI_TICKET_SIZE].copy_from_slice(&cancel_hash);
    }

    if has_chg {
        let gp_chg = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], cm_chg)?
        };
        let li = leaf_idx.unwrap();
        append_leaf_to_page(program_id, &mut accounts[li], epoch, gp_chg, &cm_chg)?;
        if let Some(mi) = memo_idx {
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], epoch, gp_chg, MEMO_FLAG_SPEND_CHG_SB, &vt_chg, sb55)?;
        }
    }

    if auto_close_proof {
        if let Some(pi) = prf_idx {
            let (left, right) = accounts.split_at_mut(pi);
            close_program_account(&mut right[0], &mut left[0])?;
        }
    }
    Ok(())
}

/// `0x0E SettleDefiEscrow` (TX 2 of Heavy-DeFi Ticket — ZERO ZK! Full `1.4M CU` + Mandatory Dynamic Recovery Memos!):
///
/// Accounts (`0..18` fixed):
/// - `[0]`  `payer` (signer, writable)
/// - `[1]`  `masp_pool` (writable)
/// - `[2]`  `root_hist` (writable)
/// - `[3]`  `pool_config` (writable)
/// - `[4]`  `ticket_pda` (writable)
/// - `[5]`  `src_vault` (writable)
/// - `[6]`  `src_vault_ata` (writable)
/// - `[7]`  `src_mint` (writable if T22 harvest, else readonly)
/// - `[8]`  `src_tok_prog` (readonly)
/// - `[9]`  `escrow_auth` (readonly)
/// - `[10]` `escrow_src_ata` (writable)
/// - `[11]` `escrow_dst_ata` (writable)
/// - `[12]` `dst_vault` (writable)
/// - `[13]` `dst_vault_ata` (writable)
/// - `[14]` `dst_mint` (writable if T22 harvest, else readonly)
/// - `[15]` `dst_tok_prog` (readonly)
/// - `[16]` `leaf_page1` (writable)
/// - `[17]` `memo_page1` (writable — writes dynamic encrypted `dst_cm` and/or `refund_cm` memos!)
///
/// Optional tail:
/// - `[leaf_page2]` ONLY if `mode == 0 && refund_leftover && (live_next_seq & 255) == 255`
/// - `[memo_page2]` ONLY if `mode == 0 && (data[2] & 1) != 0`
/// - If `mode == 0`: `[router_prog, router_accs[0..n_router]]`, then `[dst_deposit_attester]` (signer) ONLY if
///   `dst_vault.deposit_attester != 0`, then `[src_deposit_attester]` (signer) ONLY if `src_vault.deposit_attester != 0`
///   and the swap leaves input over. A refund (`mode == 1` or `2`) never needs either.
///
/// Data:
/// - `mode == 0`: `[0x0E, 0, settle_flags(1), router_ix_data(...)]` (`settle_flags bit 0 = has_memo_page2`)
/// - `mode == 1`: `[0x0E, 1]` (refund after `expiry_slot`, by anyone, also while the pool is paused)
/// - `mode == 2`: `[0x0E, 2, cancel_key(32)]` (the same refund at any time, by whoever knows the key behind the ticket's
///   `cancel_hash`: the owner ends a swap whose route does not work, instead of waiting for the expiry)
#[inline(never)]
pub(crate) fn ix_settle_defi_escrow(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    if data.len() < 2 || accounts.len() < 18 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable()
        || !accounts[1].is_writable()
        || !accounts[2].is_writable()
        || !accounts[3].is_writable()
        || !accounts[4].is_writable()
        || !accounts[5].is_writable()
        || !accounts[6].is_writable()
        || !accounts[10].is_writable()
        || !accounts[11].is_writable()
        || !accounts[12].is_writable()
        || !accounts[13].is_writable()
        || !accounts[16].is_writable()
        || !accounts[17].is_writable()
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[1].owned_by(program_id)
        || !accounts[2].owned_by(program_id)
        || !accounts[3].owned_by(program_id)
        || !accounts[4].owned_by(program_id)
    {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }

    let mode = data[1];
    let len_ok = match mode {
        0 => data.len() >= 3,
        1 => data.len() == 2,
        2 => data.len() == 34,
        _ => false,
    };
    if !len_ok {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let (
        epoch, ticket_bump, escrow_bump, refund_leftover, n_router, min_out, expiry_slot,
        _esc_src_bal_before, esc_dst_bal_before, nf1_bytes, src_vault_key, dst_vault_key,
        router_prog_key, router_ix_hash, router_accs_hash, rec_b,
        funded_delta, esc_src_ata_key, esc_dst_ata_key, escrow_salt,
    ) = {
        let td = accounts[4].try_borrow()?;
        if td.len() != DEFI_TICKET_SIZE || td[0..8] != MAGIC_TKT {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        if mode == 2
            && SolSha256.hash_slices(&[DOM_TICKET_CANCEL, &data[2..34]]) != td[DEFI_TICKET_CANCEL_HASH_OFF..DEFI_TICKET_SIZE]
        {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
        let rb = DefiRecBundle {
            ephem_pk_raw: <[u8; 32]>::try_from(&td[248..280]).unwrap(),
            dst_rho_raw: <[u8; 32]>::try_from(&td[280..312]).unwrap(),
            refund_rho_raw: <[u8; 32]>::try_from(&td[312..344]).unwrap(),
            defi_nonce: <[u8; 12]>::try_from(&td[344..356]).unwrap(),
            vt_dst: <[u8; 3]>::try_from(&td[356..359]).unwrap(),
            vt_ref: <[u8; 3]>::try_from(&td[359..362]).unwrap(),
            mask_dst: <[u8; 16]>::try_from(&td[362..378]).unwrap(),
            mask_ref: <[u8; 16]>::try_from(&td[378..394]).unwrap(),
        };
        (
            read_u32_le(&td, 8),
            td[12],
            td[13],
            td[14] != 0,
            td[15] as usize,
            read_u64_le(&td, 24),
            read_u64_le(&td, 32),
            read_u64_le(&td, 40),
            read_u64_le(&td, 48),
            <[u8; 32]>::try_from(&td[56..88]).unwrap(),
            <[u8; 32]>::try_from(&td[88..120]).unwrap(),
            <[u8; 32]>::try_from(&td[120..152]).unwrap(),
            <[u8; 32]>::try_from(&td[152..184]).unwrap(),
            <[u8; 32]>::try_from(&td[184..216]).unwrap(),
            <[u8; 32]>::try_from(&td[216..248]).unwrap(),
            rb,
            read_u64_le(&td, 394),
            <[u8; 32]>::try_from(&td[402..434]).unwrap(),
            <[u8; 32]>::try_from(&td[434..466]).unwrap(),
            <[u8; 32]>::try_from(&td[DEFI_TICKET_SALT_OFF..DEFI_TICKET_CANCEL_HASH_OFF]).unwrap(),
        )
    };

    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if mode == 0 && cfg.paused != PAUSE_LIVE {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }

    let ep_b = epoch.to_le_bytes();
    check_pda(program_id, &accounts[4], &[b"audren2_dtkt", &ep_b, &nf1_bytes, &[ticket_bump]])?;
    check_pda(program_id, &accounts[9], &[b"audren2_esca", &ep_b, &nf1_bytes, &escrow_salt, &[escrow_bump]])?;

    let live_next_seq = {
        let pd = accounts[1].try_borrow()?;
        if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL || read_u32_le(&pd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        check_pda(program_id, &accounts[1], &[b"audren2_masp", &ep_b, &[pd[12]]])?;
        check_pda(program_id, &accounts[2], &[b"audren2_hist", &ep_b, &[pd[13]]])?;
        read_u32_le(&pd, 16)
    };

    if accounts[5].address().as_ref() != src_vault_key || accounts[12].address().as_ref() != dst_vault_key {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    // Strictly enforce exact bound `escrow_src_ata` & `escrow_dst_ata` in BOTH mode=0 and mode=1!
    if accounts[10].address().as_ref() != esc_src_ata_key || accounts[11].address().as_ref() != esc_dst_ata_key {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    let src_vm = read_asset_vault(program_id, &accounts[5], epoch)?;
    let dst_vm = read_asset_vault(program_id, &accounts[12], epoch)?;
    if accounts[6].address().as_ref() != src_vm.canon_vault_key
        || accounts[7].address().as_ref() != src_vm.mint_key
        || accounts[8].address().as_ref() != src_vm.tok_prog_key
        || accounts[13].address().as_ref() != dst_vm.canon_vault_key
        || accounts[14].address().as_ref() != dst_vm.mint_key
        || accounts[15].address().as_ref() != dst_vm.tok_prog_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }

    let now_slot = Clock::get()?.slot;
    let ephem_pk = digest_from_bytes(&rec_b.ephem_pk_raw).map_err(ProgramError::Custom)?;
    let dst_rho = digest_from_bytes(&rec_b.dst_rho_raw).map_err(ProgramError::Custom)?;
    let refund_rho = digest_from_bytes(&rec_b.refund_rho_raw).map_err(ProgramError::Custom)?;
    let esc_key: [u8; 32] = accounts[9].address().as_ref().try_into().unwrap();
    let esc_b = [escrow_bump];
    let esc_seeds = [
        Seed::from(b"audren2_esca".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(nf1_bytes.as_slice()),
        Seed::from(escrow_salt.as_slice()),
        Seed::from(esc_b.as_slice()),
    ];
    let esc_signer = [Signer::from(&esc_seeds)];
    let start_page = live_next_seq >> 8;
    let mut dst_side_open = true;

    if mode != 0 {
        // Refund, with the dynamic recovery memo. Never held back by a pause.
        if mode == 1 && now_slot <= expiry_slot {
            return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
        }
        let esc_src_bal =
            read_verified_token_balance(&accounts[10], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
        // The note gives back what the vault put into escrow, and no more. This path skips the pause, the TVL cap and the
        // attester because it returns old value, so anything sent to the escrow since must not come back as a note.
        let refundable = esc_src_bal.min(funded_delta);
        if refundable > 0 {
            let net_ref = sweep_escrow_to_vault(
                &accounts[8], &accounts[10], &accounts[7], &accounts[6], &accounts[9], &src_vm, refundable, &esc_signer,
            )?;
            // Do NOT reject timeout refund on `min_deposit_amount` (T22 double-hop fee safety!).
            // A single unit is always eaten whole by a transfer fee, so waiting for a better fee would only keep the
            // ticket and its rent locked: it closes without a note. Any larger amount waits.
            if net_ref == 0 && refundable > 1 {
                return Err(ProgramError::Custom(ERR_UNDER_CREDIT));
            }
            if net_ref > 0 {
                record_vault_inflow_and_tvl(&mut accounts[5], net_ref, false)?;
                let (r0, r1, r2) = amount_to_limbs(net_ref);
                let refund_cm = hash_note(&ephem_pk, &refund_rho, r0, r1, r2, src_vm.asset_id);
                let gp = {
                    let (p_s, h_s) = accounts.split_at_mut(2);
                    append_note_to_masp(&mut p_s[1], &mut h_s[0], refund_cm)?
                };
                append_leaf_to_page(program_id, &mut accounts[16], epoch, gp, &refund_cm)?;
                let (left, right) = accounts.split_at_mut(17);
                append_defi_dyn_memo(
                    program_id, &mut left[3], &mut right[0], epoch, gp, true,
                    &rec_b.defi_nonce, &rec_b.vt_ref, &rec_b.mask_ref, net_ref, src_vm.asset_id,
                )?;
            }
        }
        let stray_src = esc_src_bal - refundable;
        if stray_src > 0 {
            // Tokens someone sent to the source escrow account: swept into custody and counted, with no note.
            let net_stray = sweep_escrow_to_vault(
                &accounts[8], &accounts[10], &accounts[7], &accounts[6], &accounts[9], &src_vm, stray_src, &esc_signer,
            )?;
            record_vault_inflow_and_tvl(&mut accounts[5], net_stray, false)?;
        }
        // The issuer of the DESTINATION mint can freeze this escrow account, or the pool's own vault account. That must
        // never hold back the refund of the source asset, so a destination side that cannot move is left where it is.
        // All it can hold is what strangers sent there, plus its rent.
        let esc_dst_readable =
            read_verified_token_balance(&accounts[11], &dst_vm.tok_prog_key, &dst_vm.mint_key, Some(&esc_key), true);
        dst_side_open = match esc_dst_readable {
            Ok(0) => true,
            Ok(esc_dst_bal)
                if read_verified_token_balance(&accounts[13], &dst_vm.tok_prog_key, &dst_vm.mint_key, None, false)
                    .is_ok() =>
            {
                // Tokens someone else left on the destination escrow account: swept into custody and counted, with no note.
                let net_swept = sweep_escrow_to_vault(
                    &accounts[15], &accounts[11], &accounts[14], &accounts[13], &accounts[9], &dst_vm, esc_dst_bal, &esc_signer,
                )?;
                record_vault_inflow_and_tvl(&mut accounts[12], net_swept, false)?;
                true
            }
            _ => false,
        };
    } else {
        if now_slot > expiry_slot {
            return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
        }
        let settle_flags = data[2];
        if (settle_flags & !0x01) != 0 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let has_memo_page2 = (settle_flags & 1) != 0;
        let mut cur = 18usize;
        let leaf_idx2 = if refund_leftover && (live_next_seq & 255) == 255 {
            let i = cur; cur += 1; Some(i)
        } else {
            None
        };
        let memo_idx2 = if has_memo_page2 { let i = cur; cur += 1; Some(i) } else { None };
        let router_prog_idx = cur;
        let router_accs_base = cur + 1;
        if accounts.len() < router_accs_base + n_router || n_router == 0 || n_router > MAX_ROUTER_ACCOUNTS {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if let Some(li2) = leaf_idx2 { if !accounts[li2].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
        if let Some(mi2) = memo_idx2 { if !accounts[mi2].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
        // The swap output enters the shared vault from outside, so it is a deposit like any other.
        require_deposit_attester(accounts, router_accs_base + n_router, &dst_vm.deposit_attester)?;

        let router_id = *accounts[router_prog_idx].address();
        if router_id.as_ref() != router_prog_key || &router_id == program_id || router_id == pinocchio_system::ID {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
        let router_ix_data = &data[3..];
        if SolSha256.hash_one(router_ix_data) != router_ix_hash {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }

        let mut r_arena = RouterArena::acquire(arena_token);
        let rbuf = r_arena.as_buf_mut();
        for i in 0..n_router {
            let ra = &accounts[router_accs_base + i];
            let a = ra.address();
            if ra.is_signer()
                || a == accounts[0].address()
                || a == accounts[1].address()
                || a == accounts[2].address()
                || a == accounts[3].address()
                || a == accounts[4].address()
                || a == accounts[5].address()
                || a == accounts[6].address()
                || a == accounts[12].address()
                || a == accounts[13].address()
                || a == accounts[16].address()
                || a == accounts[17].address()
                || (a == accounts[9].address() && ra.is_writable())
                || ra.owned_by(program_id)
            {
                return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
            }
            for oi in [leaf_idx2, memo_idx2].into_iter().flatten() {
                if a == accounts[oi].address() {
                    return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
                }
            }
            rbuf.keys_buf[i * 32..(i + 1) * 32].copy_from_slice(a.as_ref());
            rbuf.flags_buf[i] = u8::from(ra.is_writable());
        }
        let accs_hash = SolSha256.hash_slices(&[&rbuf.keys_buf[..n_router * 32], &rbuf.flags_buf[..n_router]]);
        if accs_hash != router_accs_hash {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }

        // Snapshot `escrow_src_ata` balance RIGHT BEFORE router CPI so dust donated between TX1 & TX2
        // NEVER triggers a spurious `ERR_PARTIAL_FILL`!
        let esc_src_pre_cpi =
            read_verified_token_balance(&accounts[10], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;

        invoke_router_cpi_buf(
            &router_id,
            accounts[9].address(),
            &accounts[router_accs_base..router_accs_base + n_router],
            router_ix_data,
            &esc_signer,
            rbuf,
        )?;

        let esc_src_left =
            read_verified_token_balance(&accounts[10], &src_vm.tok_prog_key, &src_vm.mint_key, Some(&esc_key), true)?;
        let spent_by_router = esc_src_pre_cpi.saturating_sub(esc_src_left);
        let unspent_input = funded_delta.saturating_sub(spent_by_router).min(esc_src_left);
        if unspent_input > 0 && !refund_leftover {
            return Err(ProgramError::Custom(ERR_PARTIAL_FILL));
        }
        let mut refund_opt: Option<(Digest, u64)> = None;
        if unspent_input > 0 {
            require_leftover_attester(accounts, router_accs_base + n_router, &src_vm.deposit_attester)?;
            let net_ref = sweep_escrow_to_vault(
                &accounts[8], &accounts[10], &accounts[7], &accounts[6], &accounts[9], &src_vm, unspent_input, &esc_signer,
            )?;
            if net_ref < src_vm.min_deposit_amount {
                return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
            }
            record_vault_inflow_and_tvl(&mut accounts[5], net_ref, true)?;
            let (r0, r1, r2) = amount_to_limbs(net_ref);
            refund_opt = Some((hash_note(&ephem_pk, &refund_rho, r0, r1, r2, src_vm.asset_id), net_ref));
        }
        let stray_input = esc_src_left - unspent_input;
        if stray_input > 0 {
            // Tokens that did not come from the vault: swept into custody and counted, with no note. A note for them
            // would be a deposit that skips the vault's attester.
            let net_stray = sweep_escrow_to_vault(
                &accounts[8], &accounts[10], &accounts[7], &accounts[6], &accounts[9], &src_vm, stray_input, &esc_signer,
            )?;
            record_vault_inflow_and_tvl(&mut accounts[5], net_stray, false)?;
        }

        let esc_dst_bal =
            read_verified_token_balance(&accounts[11], &dst_vm.tok_prog_key, &dst_vm.mint_key, Some(&esc_key), true)?;
        if esc_dst_bal <= esc_dst_bal_before {
            return Err(ProgramError::Custom(ERR_SLIPPAGE));
        }
        let net_credit = sweep_escrow_to_vault(
            &accounts[15], &accounts[11], &accounts[14], &accounts[13], &accounts[9], &dst_vm, esc_dst_bal, &esc_signer,
        )?;
        if net_credit < min_out {
            return Err(ProgramError::Custom(ERR_SLIPPAGE));
        }
        if net_credit < dst_vm.min_deposit_amount {
            return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
        }
        record_vault_inflow_and_tvl(&mut accounts[12], net_credit, true)?;
        let (o0, o1, o2) = amount_to_limbs(net_credit);
        let dst_cm = hash_note(&ephem_pk, &dst_rho, o0, o1, o2, dst_vm.asset_id);

        let gp_dst = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], dst_cm)?
        };
        write_leaf_with_rollover(program_id, accounts, epoch, start_page, 16, leaf_idx2, gp_dst, &dst_cm)?;
        {
            let mi = active_memo_acc_idx(accounts, 3, 17, memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_defi_dyn_memo(
                program_id, &mut left[3], &mut right[0], epoch, gp_dst, false,
                &rec_b.defi_nonce, &rec_b.vt_dst, &rec_b.mask_dst, net_credit, dst_vm.asset_id,
            )?;
        }
        if let Some((rcm, net_ref)) = refund_opt {
            let gp_ref = {
                let (p_s, h_s) = accounts.split_at_mut(2);
                append_note_to_masp(&mut p_s[1], &mut h_s[0], rcm)?
            };
            write_leaf_with_rollover(program_id, accounts, epoch, start_page, 16, leaf_idx2, gp_ref, &rcm)?;
            let mi = active_memo_acc_idx(accounts, 3, 17, memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_defi_dyn_memo(
                program_id, &mut left[3], &mut right[0], epoch, gp_ref, true,
                &rec_b.defi_nonce, &rec_b.vt_ref, &rec_b.mask_ref, net_ref, src_vm.asset_id,
            )?;
        }
    }

    // Harvest T22 fees + close BOTH escrow ATAs + close `DefiTicket` (100% rent reclaimed to `payer`!)
    t22_harvest_if_withheld(&accounts[8], &accounts[7], &accounts[10])?;
    spl_close_account(&accounts[8], &accounts[10], &accounts[0], &accounts[9], &esc_signer)?;
    if dst_side_open {
        t22_harvest_if_withheld(&accounts[15], &accounts[14], &accounts[11])?;
        spl_close_account(&accounts[15], &accounts[11], &accounts[0], &accounts[9], &esc_signer)?;
    }
    let (left, right) = accounts.split_at_mut(4);
    close_program_account(&mut right[0], &mut left[0])?;
    Ok(())
}
