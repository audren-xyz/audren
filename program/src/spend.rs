use audren_stark_core::{
    gkr::{
        audren_max_proof_len, verify_audren_proof, AudrenPublicInputs, SUITE_1IN_COMPACT,
        SUITE_1IN_UNION, SUITE_2IN_COMPACT, ZERO_NOTE_DIGEST,
    },
    field::{digest_from_bytes, Digest, Kb},
    sha_backend::Sha256Backend,
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::helpers::*;
use crate::SolSha256;

/// `0x04 SpendMasp`  — Unified 1-in/2-out & 2-in/2-out Private Spend over:
/// - **`889,192,448`-Note `O(1)` `<= 1`-Hash Redundant-Forest MASP Pool** + Dual-Ring `>= 168`-Guaranteed (`<= 256`)-Append `RootHistory`
/// - **`256`-Shard Depth-30 SHA-256 IMT (`$0.00` permanent nullifier rent, `1.07B` leaves/shard, instant zero-reprove witness refresh!)**
/// - **Full 64-bit `u64` Amounts** (`0 ..= u64::MAX`)
/// - **Hybrid X-Wing (`1,155 B` first-contact) + Seed-Recoverable Contact Channels (`44 B` repeat -> `1 TX @ 12 KB`!) + 24-bit View Tags**
/// - **Governance-Gated Pause (`SoftPause` preserves full public exits!) & `allow_compact_suite` Toggle**!
///
/// Accounts:
/// - `[0]` `payer` (signer, writable)
/// - `[1]` `masp_pool` (writable if `has_chg || has_bob`)
/// - `[2]` `root_hist` (writable if `has_chg || has_bob`)
/// - `[3]` `pool_config` (writable if any memo or CT written)
/// - `[4]` `imt_shard1` (writable, PDA `["audren_imt", epoch, nf1[0]]`)
/// - `[5]` `system_prog` (readonly)
/// - Optional `[imt_shard2]` if `is_2in && nf2[0] != nf1[0]` (writable; omitted if same shard!)
/// - Optional Asset Payout Block if `pub_total > 0`:
///   - `[asset_vault]` (writable), `[vault_auth]` (writable if SOL, ro if SPL/T22)
///   - SOL: `[recipient?]` (`pub_amount > 0`), `[fee_dest?]` (`relayer_fee > 0`)
///   - SPL/T22: `[canon_vault_ata]`, `[mint]`, `[token_prog]`, `[recipient_ata?]`, `[fee_ata?]`
/// - Optional `[leaf_page1]` (writable) if `has_chg || has_bob`
/// - Optional `[leaf_page2]` (writable) if `has_chg && has_bob && (live_next_seq & 255) == 255`
/// - Optional `[memo_page1]` (writable) if `has_sb44 || has_bob_ch44`
/// - Optional `[memo_page2]` (writable) if `has_memo_page2`
/// - Optional `[ct_page]` (writable) if `has_bob_xwing`
/// - `[nf_page1]` (REQUIRED, writable — sequential `NullifierPage(epoch, nf_count >> 8)`, lazy auto-init!)
/// - Optional `[nf_page2]` (writable) if `is_2in && (nf_count & 255) == 255`
/// - Optional `[proof_buf]` if `proof_in_acc` (writable if `auto_close_proof`)
#[inline(never)]
pub(crate) fn ix_spend_masp(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    const FIXED_HDR: usize = 40;
    if data.len() < FIXED_HDR || accounts.len() < 6 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable() || !accounts[4].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_sys_prog(&accounts[5])?;

    let suite_id = data[1];
    let is_2in = match suite_id {
        SUITE_1IN_UNION | SUITE_1IN_COMPACT => false,
        SUITE_2IN_COMPACT => true,
        _ => return Err(ProgramError::Custom(ERR_BAD_SUITE)),
    };
    let max_proof_len = audren_max_proof_len(suite_id);

    let flags = data[2];
    let proof_in_acc = (flags & 1) != 0;
    let has_chg = (flags & 2) != 0;
    let has_bob = (flags & 4) != 0;
    let has_sb44 = (flags & 8) != 0;
    let has_bob_ch44 = (flags & 16) != 0;
    let has_bob_xwing = (flags & 32) != 0;
    let auto_close_proof = (flags & 64) != 0;
    let has_bound_relayer = (flags & 128) != 0;

    let ext_flags = data[3];
    if (ext_flags & !0x0F) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let has_pub_amount = (ext_flags & 1) != 0;
    let has_relayer_fee = (ext_flags & 2) != 0;
    let has_target_seq = (ext_flags & 4) != 0;
    let has_memo_page2 = (ext_flags & 8) != 0;

    if (has_bob_ch44 && has_bob_xwing)
        || (auto_close_proof && !proof_in_acc)
        || (has_sb44 && !has_chg)
        || ((has_bob_ch44 || has_bob_xwing) && !has_bob)
        || (has_memo_page2 && !(has_sb44 && has_bob_ch44))
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let proof_inline_len = read_u16_le(data, 4) as usize;
    let nf1_bytes: [u8; 32] = data[6..38].try_into().unwrap();
    let imt_wit1_len = read_u16_le(data, 38) as usize;
    if is_all_zero(&nf1_bytes) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let nf1 = digest_from_bytes(&nf1_bytes).map_err(ProgramError::Custom)?;

    let mut pos = FIXED_HDR;
    let target_seq = if has_target_seq {
        if data.len() < pos + 4 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let v = read_u32_le(data, pos);
        pos += 4;
        v
    } else {
        u32::MAX
    };
    let pub_amount = if has_pub_amount {
        if data.len() < pos + 8 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let v = read_u64_le(data, pos);
        pos += 8;
        if v == 0 {
            return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
        }
        v
    } else {
        0u64
    };
    let relayer_fee = if has_relayer_fee {
        if data.len() < pos + 8 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let v = read_u64_le(data, pos);
        pos += 8;
        if v == 0 {
            return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
        }
        v
    } else {
        0u64
    };

    let pub_total = pub_amount
        .checked_add(relayer_fee)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    if !proof_in_acc && (proof_inline_len == 0 || proof_inline_len > max_proof_len) {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    if proof_in_acc && proof_inline_len > max_proof_len {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }

    let (nf2_bytes, nf2, imt_wit2_len): ([u8; 32], Digest, usize) = if is_2in {
        if data.len() < pos + 34 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        let w2_len = read_u16_le(data, pos + 32) as usize;
        pos += 34;
        if is_all_zero(&b) || b == nf1_bytes {
            return Err(ProgramError::Custom(ERR_DOUBLE_SPEND));
        }
        (b, digest_from_bytes(&b).map_err(ProgramError::Custom)?, w2_len)
    } else {
        ([0u8; 32], [Kb::ZERO; 8], 0)
    };
    let same_shard_2in = is_2in && nf2_bytes[0] == nf1_bytes[0];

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

    let cm_bob: Digest = if has_bob {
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

    if data.len() < pos + imt_wit1_len + imt_wit2_len + proof_inline_len {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let imt_wit1 = &data[pos..pos + imt_wit1_len];
    pos += imt_wit1_len;
    let imt_wit2 = &data[pos..pos + imt_wit2_len];
    pos += imt_wit2_len;
    let proof_inline = &data[pos..pos + proof_inline_len];
    pos += proof_inline_len;

    let (vt_chg, sb44): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_sb44 {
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

    let (vt_bob_ch, bob_ch44): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_bob_ch44 {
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

    let xwing_mail: &[u8] = if has_bob_xwing {
        if data.len() < pos + STEALTH_XWING_MAIL_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let s = &data[pos..pos + STEALTH_XWING_MAIL_BYTES];
        pos += STEALTH_XWING_MAIL_BYTES;
        s
    } else {
        &[]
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

    // 1. Acquire scoped heap arena & load 256-slot redundant forest (dual-ring unwind up to 256 ops!)
    let mut arena = AudrenArena::acquire(arena_token);
    let (sc, forest_roots, forest_base_pos, proof_asm) = arena.split_mut();
    let (epoch, live_next_seq) = load_forest_at_target_seq(
        program_id,
        &accounts[1],
        &accounts[2],
        target_seq,
        forest_roots,
        forest_base_pos,
    )?;

    // 2. Governance Pause & Compact-Suite Gate (checked BEFORE expensive ZK verify!)
    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if cfg.paused == PAUSE_HARD {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if cfg.paused == PAUSE_SOFT && (has_chg || has_bob || pub_total == 0) {
        // N-4 FIX: During SoftPause, strictly allow FULL public exits ONLY (`!has_chg && !has_bob && pub_total > 0`,
        // subject to VaultGuard `guard_max_single`; notes > `guard_max_single` wait for timelocked unpause/cap lift)
        // so ZERO new private commitments can be minted while SoftPause is active!
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if (suite_id == SUITE_1IN_COMPACT || suite_id == SUITE_2IN_COMPACT) && !cfg.allow_compact_suite {
        return Err(ProgramError::Custom(ERR_SUITE_DISABLED));
    }

    // 3. Parse dynamic account indices
    let mut cur = 6usize;
    let imt2_idx = if is_2in && !same_shard_2in {
        let i = cur;
        cur += 1;
        Some(i)
    } else {
        None
    };

    let mut vault_idx: Option<usize> = None;
    let mut vauth_idx: Option<usize> = None;
    let mut vault_ata_idx: Option<usize> = None;
    let mut mint_idx: Option<usize> = None;
    let mut tok_prog_idx: Option<usize> = None;
    let mut recip_idx: Option<usize> = None;
    let mut fee_dest_idx: Option<usize> = None;
    let mut pub_asset = [Kb::ZERO; 2];
    let mut vault_meta: Option<VaultMeta> = None;

    if pub_total > 0 {
        if accounts.len() < cur + 2 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vi = cur;
        let vai = cur + 1;
        cur += 2;
        let vm = read_asset_vault(program_id, &accounts[vi], epoch)?;
        let ep_b = epoch.to_le_bytes();
        check_pda(
            program_id,
            &accounts[vai],
            &[b"audren_vauth", &ep_b, &vm.asset_id[0].0.to_le_bytes(), &vm.asset_id[1].0.to_le_bytes(), &[vm.va_bump]],
        )?;
        pub_asset = vm.asset_id;
        vault_idx = Some(vi);
        vauth_idx = Some(vai);
        if vm.asset_kind != ASSET_NATIVE_SOL {
            if accounts.len() < cur + 3 {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            vault_ata_idx = Some(cur);
            mint_idx = Some(cur + 1);
            tok_prog_idx = Some(cur + 2);
            cur += 3;
            if accounts[vault_ata_idx.unwrap()].address().as_ref() != vm.canon_vault_key
                || accounts[mint_idx.unwrap()].address().as_ref() != vm.mint_key
                || accounts[tok_prog_idx.unwrap()].address().as_ref() != vm.tok_prog_key
            {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
        }
        if pub_amount > 0 {
            recip_idx = Some(cur);
            cur += 1;
        }
        if relayer_fee > 0 {
            fee_dest_idx = Some(cur);
            cur += 1;
        }
        vault_meta = Some(vm);
    }

    let live_nf_count = read_masp_nf_count(program_id, &accounts[1])?;
    let leaf_idx1 = if has_chg || has_bob { let i = cur; cur += 1; Some(i) } else { None };
    let leaf_idx2 = if has_chg && has_bob && (live_next_seq & 255) == 255 { let i = cur; cur += 1; Some(i) } else { None };
    let memo_idx1 = if has_sb44 || has_bob_ch44 { let i = cur; cur += 1; Some(i) } else { None };
    let memo_idx2 = if has_memo_page2 { let i = cur; cur += 1; Some(i) } else { None };
    let ct_idx = if has_bob_xwing { let i = cur; cur += 1; Some(i) } else { None };
    let nf_idx1 = cur;
    cur += 1;
    let nf_idx2 = if is_2in && (live_nf_count & 255) == 255 { let i = cur; cur += 1; Some(i) } else { None };
    let prf_idx = if proof_in_acc { let i = cur; cur += 1; Some(i) } else { None };
    if accounts.len() < cur {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // L4: Preflight ALL required writable accounts BEFORE running ~900k CU proof verification.
    if !accounts[1].is_writable() || !accounts[nf_idx1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if let Some(nfp2) = nf_idx2 {
        if !accounts[nfp2].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
    }
    if (has_chg || has_bob) && !accounts[2].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if (memo_idx1.is_some() || ct_idx.is_some()) && !accounts[3].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if let Some(n2i) = imt2_idx {
        if !accounts[n2i].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
    }
    if let Some(ref vm) = vault_meta {
        if !accounts[vault_idx.unwrap()].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if vm.asset_kind == ASSET_NATIVE_SOL && !accounts[vauth_idx.unwrap()].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if let Some(vai) = vault_ata_idx {
            if !accounts[vai].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); }
        }
        if let Some(ri) = recip_idx {
            if !accounts[ri].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); }
        }
        if let Some(fi) = fee_dest_idx {
            if !accounts[fi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); }
        }
    }
    if let Some(li) = leaf_idx1 { if !accounts[li].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
    if let Some(li2) = leaf_idx2 { if !accounts[li2].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
    if let Some(mi) = memo_idx1 { if !accounts[mi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if let Some(mi2) = memo_idx2 { if !accounts[mi2].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if let Some(ci) = ct_idx { if !accounts[ci].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if auto_close_proof {
        if let Some(pi) = prf_idx { if !accounts[pi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    }

    // 4. Build 32-byte Fiat–Shamir `domain_ctx` binding EVERY semantic parameter & memo/mail hash
    //    (excludes `imt_wit1`/`imt_wit2` so concurrent shard races refresh in 1 ms with ZERO re-proving!)
    let zero32 = [0u8; 32];
    let recip_key: &[u8] = recip_idx.map(|i| accounts[i].address().as_ref()).unwrap_or(&zero32);
    let fee_key: &[u8] = fee_dest_idx.map(|i| accounts[i].address().as_ref()).unwrap_or(&zero32);
    let vault_key: &[u8] = vault_idx.map(|i| accounts[i].address().as_ref()).unwrap_or(&zero32);
    let sb_hash = if has_sb44 { SolSha256.hash_slices(&[&vt_chg, sb44]) } else { zero32 };
    let bob_mail_hash = if has_bob_ch44 {
        SolSha256.hash_slices(&[b"CH|", &vt_bob_ch, bob_ch44])
    } else if has_bob_xwing {
        SolSha256.hash_slices(&[b"XW|", xwing_mail])
    } else {
        zero32
    };
    let semantic_flags = flags & !(1 | 64);
    let domain_ctx = SolSha256.hash_slices(&[
        b"AUDR-SPEND-CTX|",
        program_id.as_ref(),
        &epoch.to_le_bytes(),
        &[suite_id, semantic_flags],
        &target_seq.to_le_bytes(),
        &pub_amount.to_le_bytes(),
        &relayer_fee.to_le_bytes(),
        recip_key,
        fee_key,
        vault_key,
        &sb_hash,
        &bob_mail_hash,
        &bound_relayer,
    ]);

    // 5. Assemble proof & verify Audren 100% Perfect-ZK Proof!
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
        cm_bob,
        has_bob,
        pub_total,
        pub_asset,
    };
    verify_audren_proof(SolSha256, &pub_in, proof_slice, sc).map_err(ProgramError::Custom)?;

    // 6. Atomically insert `nf1` (+ `nf2`) into `256`-Shard Depth-30 SHA-256 IMT (`$0.00` permanent rent!)
    {
        let (left, right) = accounts.split_at_mut(4);
        claim_nullifier_imt(program_id, &left[0], &mut right[0], epoch, &nf1_bytes, imt_wit1)?;
    }
    if is_2in {
        if same_shard_2in {
            let (left, right) = accounts.split_at_mut(4);
            claim_nullifier_imt(program_id, &left[0], &mut right[0], epoch, &nf2_bytes, imt_wit2)?;
        } else {
            let n2i = imt2_idx.unwrap();
            let (left, right) = accounts.split_at_mut(n2i);
            claim_nullifier_imt(program_id, &left[0], &mut right[0], epoch, &nf2_bytes, imt_wit2)?;
        }
    }
    record_nf_pages_and_bump_count(
        program_id,
        accounts,
        epoch,
        live_nf_count,
        nf_idx1,
        nf_idx2,
        &nf1_bytes,
        if is_2in { Some(&nf2_bytes) } else { None },
    )?;

    // 7. Execute public payouts + `VaultGuard` check (when `pub_total > 0`)!
    if let Some(vm) = vault_meta {
        let vi = vault_idx.unwrap();
        let vai = vauth_idx.unwrap();
        check_and_record_vault_guard(&mut accounts[vi], pub_total)?;
        if vm.asset_kind == ASSET_NATIVE_SOL {
            let min_rent = Rent::get()?.try_minimum_balance(0)?;
            if let Some(ri) = recip_idx {
                if accounts[ri].address() == accounts[vai].address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                let (left, right) = accounts.split_at_mut(ri);
                transfer_native_from_vault(&mut left[vai], &mut right[0], pub_amount, min_rent)?;
            }
            if let Some(fi) = fee_dest_idx {
                if accounts[fi].address() == accounts[vai].address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                let (left, right) = accounts.split_at_mut(fi);
                transfer_native_from_vault(&mut left[vai], &mut right[0], relayer_fee, min_rent)?;
            }
        } else {
            let ep_b = epoch.to_le_bytes();
            let a0_b = vm.asset_id[0].0.to_le_bytes();
            let a1_b = vm.asset_id[1].0.to_le_bytes();
            let vab = [vm.va_bump];
            let va_seeds = [
                Seed::from(b"audren_vauth".as_slice()),
                Seed::from(ep_b.as_slice()),
                Seed::from(a0_b.as_slice()),
                Seed::from(a1_b.as_slice()),
                Seed::from(vab.as_slice()),
            ];
            let signer = [Signer::from(&va_seeds)];
            let v_ata = &accounts[vault_ata_idx.unwrap()];
            let mint = &accounts[mint_idx.unwrap()];
            let tp = &accounts[tok_prog_idx.unwrap()];
            if let Some(ri) = recip_idx {
                if accounts[ri].address() == v_ata.address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                spl_transfer_checked(tp, v_ata, mint, &accounts[ri], &accounts[vai], pub_amount, vm.decimals, &signer)?;
            }
            if let Some(fi) = fee_dest_idx {
                if accounts[fi].address() == v_ata.address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                spl_transfer_checked(tp, v_ata, mint, &accounts[fi], &accounts[vai], relayer_fee, vm.decimals, &signer)?;
            }
        }
    }

    // 8. Append private outputs (`O(1)` `<= 1` hash per output!) + sequential `CompactMemoPage` / `CiphertextPage`!
    let start_page = live_next_seq >> 8;
    if has_chg {
        let gp_chg = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], cm_chg)?
        };
        let li = leaf_idx1.unwrap();
        append_leaf_to_page(program_id, &mut accounts[li], epoch, gp_chg, &cm_chg)?;
        if has_sb44 {
            let mi = active_memo_acc_idx(accounts, 3, memo_idx1.unwrap(), memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], epoch, gp_chg, MEMO_FLAG_SPEND_CHG_SB, &vt_chg, sb44)?;
        }
    }
    if has_bob {
        let gp_bob = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], cm_bob)?
        };
        let li = if (gp_bob >> 8) == start_page {
            leaf_idx1.unwrap()
        } else {
            leaf_idx2.ok_or(ProgramError::Custom(ERR_LEAF_PAGE))?
        };
        append_leaf_to_page(program_id, &mut accounts[li], epoch, gp_bob, &cm_bob)?;
        if has_bob_ch44 {
            let mi = active_memo_acc_idx(accounts, 3, memo_idx1.unwrap(), memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], epoch, gp_bob, MEMO_FLAG_CONTACT_CH, &vt_bob_ch, bob_ch44)?;
        } else if let Some(ci) = ct_idx {
            let (left, right) = accounts.split_at_mut(ci);
            append_ciphertext_mail(program_id, &mut left[3], &mut right[0], epoch, gp_bob, xwing_mail)?;
        }
    }

    // 9. Optional in-TX auto-close of `ProofBuf` reclaiming 100% rent to `payer`!
    if auto_close_proof {
        if let Some(pi) = prf_idx {
            let (left, right) = accounts.split_at_mut(pi);
            close_program_account(&mut right[0], &mut left[0])?;
        }
    }
    Ok(())
}
