use audren_stark_core::{
    field::{digest_from_bytes, digest_to_bytes, Digest, Kb, Kb4, KB_P},
    gkr::{
        audren_max_proof_len, suite_params, verify_audren_stage1, verify_audren_stage2,
        AudrenPublicInputs, AudrenStage1Checkpoint, SUITE_1IN_UNION, SUITE_2IN_UNION,
        ZERO_NOTE_DIGEST,
    },
    sha_backend::Sha256Backend,
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::helpers::*;
use crate::SolSha256;

#[inline(never)]
fn write_kb4_slice_le(dst: &mut [u8], src: &[Kb4]) {
    for (i, v) in src.iter().enumerate() {
        let base = i * 16;
        dst[base..base + 4].copy_from_slice(&v.0[0].0.to_le_bytes());
        dst[base + 4..base + 8].copy_from_slice(&v.0[1].0.to_le_bytes());
        dst[base + 8..base + 12].copy_from_slice(&v.0[2].0.to_le_bytes());
        dst[base + 12..base + 16].copy_from_slice(&v.0[3].0.to_le_bytes());
    }
}

#[inline(never)]
fn read_kb4_slice_le(src: &[u8], dst: &mut [Kb4]) -> Result<(), ProgramError> {
    for (i, out) in dst.iter_mut().enumerate() {
        let base = i * 16;
        let c0 = read_u32_le(src, base);
        let c1 = read_u32_le(src, base + 4);
        let c2 = read_u32_le(src, base + 8);
        let c3 = read_u32_le(src, base + 12);
        if c0 >= KB_P || c1 >= KB_P || c2 >= KB_P || c3 >= KB_P {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        *out = Kb4([Kb(c0), Kb(c1), Kb(c2), Kb(c3)]);
    }
    Ok(())
}

/// `0x13 StartResumableSpend` — TX A of Zero-Conjecture 2-Stage Resumable Verification
/// (`SUITE_2IN_UNION` 2-in/2-out direct payment & merge, or `SUITE_1IN_UNION`):
/// - Runs `verify_audren_stage1` (DECS prefix + all 5 Perfect-ZK GKR stages + `LinFold`, `~1.0M–1.16M CU`).
/// - **Moves ZERO funds, inserts ZERO nullifiers, appends ZERO notes.**
/// - Persists authenticated `ProofState` PDA (`4,288 B`, rent 100% refunded in TX B or `0x15 CloseProofState`)
///   cryptographically bound to `sha256(proof_buf)` and EVERY semantic spend parameter & memo hash!
///
/// Accounts:
/// - `[0]` `payer` (signer, wr — also `ProofBuf` authority & `ProofState` owner!)
/// - `[1]` `masp_pool` (ro)
/// - `[2]` `hist_or_ckpt` (ro — `RootHistory` if `ext_flags bit 4 == 0`, `CheckpointRing` if `1`)
/// - `[3]` `pool_config` (ro)
/// - `[4]` `proof_buf` (ro — full uploaded proof, `authority == payer`)
/// - `[5]` `proof_state` (wr — fresh PDA `["audren2_pstate", payer, pstate_nonce_u64]`)
/// - `[6]` `system_prog` (ro)
/// - Optional `[7]` `asset_vault` (ro — required ONLY when `pub_total > 0`)
#[inline(never)]
pub(crate) fn ix_start_resumable_spend(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    const HDR: usize = 53;
    if data.len() < HDR || accounts.len() < 7 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() || !accounts[0].is_writable() || !accounts[5].is_writable() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if accounts[5].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    check_sys_prog(&accounts[6])?;

    let suite_id = data[1];
    let is_2in = match suite_id {
        SUITE_1IN_UNION => false,
        SUITE_2IN_UNION => true,
        _ => return Err(ProgramError::Custom(ERR_BAD_SUITE)),
    };
    let (sw_p, _) = suite_params(suite_id).map_err(ProgramError::Custom)?;
    let max_proof_len = audren_max_proof_len(suite_id);

    let flags = data[2];
    if (flags & (1 | 64)) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let has_chg = (flags & 2) != 0;
    let has_bob = (flags & 4) != 0;
    let has_sb55 = (flags & 8) != 0;
    let has_bob_ch55 = (flags & 16) != 0;
    let has_bob_xwing = (flags & 32) != 0;
    let has_bound_relayer = (flags & 128) != 0;

    let ext_flags = data[3];
    if (ext_flags & !0x37) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let has_pub_amount = (ext_flags & 1) != 0;
    let has_relayer_fee = (ext_flags & 2) != 0;
    let has_target_seq = (ext_flags & 4) != 0;
    let use_checkpoint = (ext_flags & 16) != 0;
    let has_valid_until = (ext_flags & 32) != 0;

    if (has_bob_ch55 && has_bob_xwing)
        || (has_sb55 && !has_chg)
        || ((has_bob_ch55 || has_bob_xwing) && !has_bob)
        || (use_checkpoint && !has_target_seq)
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let pstate_nonce = read_u64_le(data, 4);
    let pstate_bump = data[12];
    let ttl_slots = read_u64_le(data, 13);
    if ttl_slots == 0 || ttl_slots > MAX_PSTATE_TTL_SLOTS {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let nf1_bytes: [u8; 32] = data[21..53].try_into().unwrap();
    if is_all_zero(&nf1_bytes) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let nf1 = digest_from_bytes(&nf1_bytes).map_err(ProgramError::Custom)?;

    let mut pos = HDR;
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

    let (nf2_bytes, nf2): ([u8; 32], Digest) = if is_2in {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&b) || b == nf1_bytes {
            return Err(ProgramError::Custom(ERR_DOUBLE_SPEND));
        }
        (b, digest_from_bytes(&b).map_err(ProgramError::Custom)?)
    } else {
        ([0u8; 32], [Kb::ZERO; 8])
    };

    let (cm_chg_bytes, cm_chg): ([u8; 32], Digest) = if has_chg {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&b) {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        (b, digest_from_bytes(&b).map_err(ProgramError::Custom)?)
    } else {
        (digest_to_bytes(&ZERO_NOTE_DIGEST), ZERO_NOTE_DIGEST)
    };

    let (cm_bob_bytes, cm_bob): ([u8; 32], Digest) = if has_bob {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let b: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&b) {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        (b, digest_from_bytes(&b).map_err(ProgramError::Custom)?)
    } else {
        (digest_to_bytes(&ZERO_NOTE_DIGEST), ZERO_NOTE_DIGEST)
    };

    let recipient: [u8; 32] = if pub_amount > 0 {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let k: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&k) {
            return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
        }
        k
    } else {
        [0u8; 32]
    };

    let fee_dest: [u8; 32] = if relayer_fee > 0 {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let k: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        if is_all_zero(&k) {
            return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
        }
        k
    } else {
        [0u8; 32]
    };

    let sb_hash: [u8; 32] = if has_sb55 {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let k: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        k
    } else {
        [0u8; 32]
    };

    let bob_mail_hash: [u8; 32] = if has_bob_ch55 || has_bob_xwing {
        if data.len() < pos + 32 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let k: [u8; 32] = data[pos..pos + 32].try_into().unwrap();
        pos += 32;
        k
    } else {
        [0u8; 32]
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

    let payer_key: [u8; 32] = accounts[0].address().as_ref().try_into().unwrap();
    let nonce_b = pstate_nonce.to_le_bytes();
    check_canonical_pda(program_id, &accounts[5], &[b"audren2_pstate", &payer_key, &nonce_b], pstate_bump)?;

    // 1. Load 256-slot forest from `RootHistory` OR `CheckpointRing`!
    let mut arena = AudrenArena::acquire(arena_token);
    let (sc, forest_roots, forest_base_pos, proof_asm) = arena.split_mut();
    let (epoch, _) = if use_checkpoint {
        load_forest_from_checkpoint(program_id, &accounts[1], &accounts[2], target_seq, forest_roots, forest_base_pos)?
    } else {
        load_forest_at_target_seq(program_id, &accounts[1], &accounts[2], target_seq, forest_roots, forest_base_pos)?
    };

    // 2. Governance Pause & Optional User-Set Proof Expiry Gate (checked BEFORE expensive Stage 1 verification!)
    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if cfg.paused == PAUSE_HARD {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if cfg.paused == PAUSE_SOFT && (has_chg || has_bob || pub_total == 0) {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    let now_slot = Clock::get()?.slot;
    if let Some(vus) = valid_until_slot {
        if now_slot > vus {
            return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
        }
    }

    // 3. Optional AssetVault binding when `pub_total > 0`
    let (pub_asset, vault_key) = if pub_total > 0 {
        if accounts.len() < 8 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vm = read_asset_vault(program_id, &accounts[7], epoch)?;
        let vk: [u8; 32] = accounts[7].address().as_ref().try_into().unwrap();
        (vm.asset_id, vk)
    } else {
        ([Kb::ZERO; 2], [0u8; 32])
    };

    // 4. Load full proof from `ProofBuf` (owned by `payer`) and commit `proof_hash = sha256(proof)`!
    let proof_len = load_proof_from_buf_and_inline(
        program_id,
        &accounts[0],
        &accounts[4],
        &[],
        max_proof_len,
        true,
        proof_asm,
    )?;
    let proof_slice = &proof_asm[..proof_len];
    let proof_hash = SolSha256.hash_one(proof_slice);

    // 5. Build canonical `AUDR-SPEND-CTX|` domain separator & run `verify_audren_stage1`!
    let domain_ctx = if let Some(vus) = valid_until_slot {
        let vus_b = vus.to_le_bytes();
        SolSha256.hash_slices(&[
            b"AUDR-SPEND-CTX|",
            program_id.as_ref(),
            &epoch.to_le_bytes(),
            &[suite_id, flags],
            &target_seq.to_le_bytes(),
            &pub_amount.to_le_bytes(),
            &relayer_fee.to_le_bytes(),
            &recipient,
            &fee_dest,
            &vault_key,
            &sb_hash,
            &bob_mail_hash,
            &bound_relayer,
            b"VUS|",
            &vus_b,
        ])
    } else {
        SolSha256.hash_slices(&[
            b"AUDR-SPEND-CTX|",
            program_id.as_ref(),
            &epoch.to_le_bytes(),
            &[suite_id, flags],
            &target_seq.to_le_bytes(),
            &pub_amount.to_le_bytes(),
            &relayer_fee.to_le_bytes(),
            &recipient,
            &fee_dest,
            &vault_key,
            &sb_hash,
            &bob_mail_hash,
            &bound_relayer,
        ])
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
    let ckpt = verify_audren_stage1(SolSha256, &pub_in, proof_slice, sc).map_err(ProgramError::Custom)?;

    // 6. Create & persist authenticated `ProofState` PDA (`4,288 B`, rent reclaimed in TX B or `0x15`)!
    //    When user sets `valid_until_slot`, clamp `ProofState.expiry_slot` so TX B (`0x14`) cannot outlive it either!
    let mut expiry_slot = now_slot.saturating_add(ttl_slots);
    if let Some(vus) = valid_until_slot {
        expiry_slot = expiry_slot.min(vus);
    }
    let b = [pstate_bump];
    let ps_seeds = [
        Seed::from(b"audren2_pstate".as_slice()),
        Seed::from(payer_key.as_slice()),
        Seed::from(nonce_b.as_slice()),
        Seed::from(b.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[5], program_id, PROOF_STATE_SIZE, &[Signer::from(&ps_seeds)])?;

    let mut d = accounts[5].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_PSTATE);
    d[8..12].copy_from_slice(&epoch.to_le_bytes());
    d[12] = suite_id;
    d[13] = flags;
    d[14] = ext_flags;
    d[15] = pstate_bump;
    d[16..24].copy_from_slice(&expiry_slot.to_le_bytes());
    d[24..32].copy_from_slice(&pub_amount.to_le_bytes());
    d[32..40].copy_from_slice(&relayer_fee.to_le_bytes());
    d[40..72].copy_from_slice(&payer_key);
    d[72..104].copy_from_slice(&proof_hash);
    d[104..136].copy_from_slice(&nf1_bytes);
    d[136..168].copy_from_slice(&nf2_bytes);
    d[168..200].copy_from_slice(&cm_chg_bytes);
    d[200..232].copy_from_slice(&cm_bob_bytes);
    d[232..264].copy_from_slice(&recipient);
    d[264..296].copy_from_slice(&fee_dest);
    d[296..328].copy_from_slice(&bound_relayer);
    d[328..360].copy_from_slice(&vault_key);
    d[PROOF_STATE_SB_HASH_OFF..PROOF_STATE_SB_HASH_OFF + 32].copy_from_slice(&sb_hash);
    d[PROOF_STATE_BOB_HASH_OFF..PROOF_STATE_BOB_HASH_OFF + 32].copy_from_slice(&bob_mail_hash);
    ckpt.write_to(&mut d[PROOF_STATE_CKPT_OFF..PROOF_STATE_CKPT_OFF + AudrenStage1Checkpoint::SERIALIZED_LEN]);
    write_kb4_slice_le(
        &mut d[PROOF_STATE_RW_OFF..PROOF_STATE_RW_OFF + sw_p.data_rows * 16],
        &sc.row_weights[..sw_p.data_rows],
    );
    write_kb4_slice_le(
        &mut d[PROOF_STATE_CW_OFF..PROOF_STATE_CW_OFF + sw_p.row_len * 16],
        &sc.col_weights[..sw_p.row_len],
    );
    d[PROOF_STATE_NONCE_OFF..PROOF_STATE_NONCE_OFF + 8].copy_from_slice(&nonce_b);
    Ok(())
}

struct ParsedProofState {
    epoch: u32,
    suite_id: u8,
    flags: u8,
    pub_amount: u64,
    relayer_fee: u64,
    expiry_slot: u64,
    proof_hash: [u8; 32],
    nf1_bytes: [u8; 32],
    nf2_bytes: [u8; 32],
    cm_chg: Digest,
    cm_bob: Digest,
    recipient: [u8; 32],
    fee_dest: [u8; 32],
    bound_relayer: [u8; 32],
    asset_vault: [u8; 32],
    sb_hash: [u8; 32],
    bob_mail_hash: [u8; 32],
    ckpt: AudrenStage1Checkpoint,
}

#[inline(never)]
fn read_and_verify_proof_state(
    program_id: &Address,
    payer: &AccountView,
    ps_acc: &AccountView,
    rw_out: &mut [Kb4],
    cw_out: &mut [Kb4],
) -> Result<(ParsedProofState, usize, usize), ProgramError> {
    if !ps_acc.owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let d = ps_acc.try_borrow()?;
    if d.len() != PROOF_STATE_SIZE || d[0..8] != MAGIC_PSTATE {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let suite_id = d[12];
    let (sw_p, _) = suite_params(suite_id).map_err(ProgramError::Custom)?;
    let bump = d[15];
    let payer_key: [u8; 32] = d[40..72].try_into().unwrap();
    if payer.address().as_ref() != payer_key {
        return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
    }
    let nonce_b: [u8; 8] = d[PROOF_STATE_NONCE_OFF..PROOF_STATE_NONCE_OFF + 8].try_into().unwrap();
    check_pda(program_id, ps_acc, &[b"audren2_pstate", &payer_key, &nonce_b, &[bump]])?;

    let ckpt = AudrenStage1Checkpoint::read_from(
        &d[PROOF_STATE_CKPT_OFF..PROOF_STATE_CKPT_OFF + AudrenStage1Checkpoint::SERIALIZED_LEN],
    )
    .map_err(ProgramError::Custom)?;
    if ckpt.suite_id != suite_id {
        return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
    }
    read_kb4_slice_le(&d[PROOF_STATE_RW_OFF..PROOF_STATE_RW_OFF + sw_p.data_rows * 16], &mut rw_out[..sw_p.data_rows])?;
    read_kb4_slice_le(&d[PROOF_STATE_CW_OFF..PROOF_STATE_CW_OFF + sw_p.row_len * 16], &mut cw_out[..sw_p.row_len])?;

    let cm_chg_b: [u8; 32] = d[168..200].try_into().unwrap();
    let cm_bob_b: [u8; 32] = d[200..232].try_into().unwrap();
    let parsed = ParsedProofState {
        epoch: read_u32_le(&d, 8),
        suite_id,
        flags: d[13],
        pub_amount: read_u64_le(&d, 24),
        relayer_fee: read_u64_le(&d, 32),
        expiry_slot: read_u64_le(&d, 16),
        proof_hash: d[72..104].try_into().unwrap(),
        nf1_bytes: d[104..136].try_into().unwrap(),
        nf2_bytes: d[136..168].try_into().unwrap(),
        cm_chg: digest_from_bytes(&cm_chg_b).map_err(ProgramError::Custom)?,
        cm_bob: digest_from_bytes(&cm_bob_b).map_err(ProgramError::Custom)?,
        recipient: d[232..264].try_into().unwrap(),
        fee_dest: d[264..296].try_into().unwrap(),
        bound_relayer: d[296..328].try_into().unwrap(),
        asset_vault: d[328..360].try_into().unwrap(),
        sb_hash: d[PROOF_STATE_SB_HASH_OFF..PROOF_STATE_SB_HASH_OFF + 32].try_into().unwrap(),
        bob_mail_hash: d[PROOF_STATE_BOB_HASH_OFF..PROOF_STATE_BOB_HASH_OFF + 32].try_into().unwrap(),
        ckpt,
    };
    Ok((parsed, sw_p.data_rows, sw_p.row_len))
}

/// `0x14 FinishResumableSpend` — TX B of Zero-Conjecture 2-Stage Resumable Verification:
/// - Verifies `ProofState` ownership, `expiry_slot`, `Pause` state, `sha256(proof_buf) == proof_hash`,
///   and exact memo/X-Wing hashes (`sb_hash`, `bob_mail_hash`)!
/// - Runs `verify_audren_stage2` (SmallWood LVCS + PoW + Merkle openings, `~350k–450k CU`)!
/// - Atomically inserts `nf1` (+ `nf2`) using FRESH live Depth-30 IMT witnesses (`0` re-proving on races!)
///   AND appends `nf1` (+ `nf2`) into sequential `NullifierPage` (preserving 100% pure-`gMA` zero-indexer recovery!),
///   executes SOL/SPL/Token-2022 payouts + `VaultGuard` + `tracked_tvl`, appends outputs + sequential memos/X-Wing mail,
///   and **closes `ProofState` (and optionally `ProofBuf`), refunding 100% rent to `payer`!**
///
/// Accounts:
/// - `[0]` `payer` (signer, wr — MUST match `ps.payer`)
/// - `[1]` `masp_pool` (wr — ALWAYS writable to advance `nf_count` and optional outputs!)
/// - `[2]` `root_hist` (wr if `has_chg || has_bob`)
/// - `[3]` `pool_config` (wr if any memo or CT written)
/// - `[4]` `proof_state` (wr — ALWAYS closed at end of TX B!)
/// - `[5]` `proof_buf` (wr if `auto_close_proof`)
/// - `[6]` `imt_shard1` (wr)
/// - `[7]` `system_prog` (ro)
/// - Optional `[imt_shard2]` (wr) if the second nullifier is in another shard than the first (`imt_shard_of`)
/// - Optional Asset Payout Block if `pub_total > 0`
/// - Optional `[leaf_page1]`, `[leaf_page2]`, `[memo_page1]`, `[memo_page2]`, `[ct_page]`
/// - `[nf_page1]` (REQUIRED, wr — sequential `NullifierPage(epoch, nf_count >> 8)`, lazy auto-init!)
/// - Optional `[nf_page2]` (wr) if `is_2in && (nf_count & 255) == 255`
#[inline(never)]
pub(crate) fn ix_finish_resumable_spend(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    if data.len() < 6 || accounts.len() < 9 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer()
        || !accounts[0].is_writable()
        || !accounts[1].is_writable()
        || !accounts[4].is_writable()
        || !accounts[6].is_writable()
    {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[7])?;

    let fin_flags = data[1];
    if (fin_flags & !0x03) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let auto_close_proof = (fin_flags & 1) != 0;
    let has_memo_page2 = (fin_flags & 2) != 0;
    let imt_wit1_len = read_u16_le(data, 2) as usize;
    let imt_wit2_len = read_u16_le(data, 4) as usize;

    // 1. Acquire arena & read authenticated `ProofState`
    let mut arena = AudrenArena::acquire(arena_token);
    let (sc, rw_buf, cw_buf, proof_asm) = arena.split_mut_stage2();
    let (ps, data_rows, row_len) =
        read_and_verify_proof_state(program_id, &accounts[0], &accounts[4], rw_buf, cw_buf)?;

    if Clock::get()?.slot > ps.expiry_slot {
        return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
    }
    let is_2in = ps.suite_id == SUITE_2IN_UNION;
    if (!is_2in && imt_wit2_len != 0) || (is_2in && imt_wit2_len == 0) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let has_chg = (ps.flags & 2) != 0;
    let has_bob = (ps.flags & 4) != 0;
    let has_sb55 = (ps.flags & 8) != 0;
    let has_bob_ch55 = (ps.flags & 16) != 0;
    let has_bob_xwing = (ps.flags & 32) != 0;
    let has_bound_relayer = (ps.flags & 128) != 0;
    if has_memo_page2 && !(has_sb55 && has_bob_ch55) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if has_bound_relayer && accounts[0].address().as_ref() != ps.bound_relayer {
        return Err(ProgramError::Custom(ERR_RELAYER_MISMATCH));
    }

    let pub_total = ps
        .pub_amount
        .checked_add(ps.relayer_fee)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;

    // 2. Parse fresh IMT witnesses & verify exact memo/mail hashes against `ProofState`!
    let mut pos = 6usize;
    if data.len() < pos + imt_wit1_len + imt_wit2_len {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let imt_wit1 = &data[pos..pos + imt_wit1_len];
    pos += imt_wit1_len;
    let imt_wit2 = &data[pos..pos + imt_wit2_len];
    pos += imt_wit2_len;

    let (vt_chg, sb55): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_sb55 {
        if data.len() < pos + VIEW_TAG_BYTES + SELF_BACKUP_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vt: [u8; VIEW_TAG_BYTES] = data[pos..pos + VIEW_TAG_BYTES].try_into().unwrap();
        pos += VIEW_TAG_BYTES;
        let s = &data[pos..pos + SELF_BACKUP_BYTES];
        pos += SELF_BACKUP_BYTES;
        if SolSha256.hash_slices(&[&vt, s]) != ps.sb_hash {
            return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
        }
        (vt, s)
    } else {
        ([0u8; VIEW_TAG_BYTES], &[])
    };

    let (vt_bob_ch, bob_ch55): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_bob_ch55 {
        if data.len() < pos + VIEW_TAG_BYTES + SELF_BACKUP_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vt: [u8; VIEW_TAG_BYTES] = data[pos..pos + VIEW_TAG_BYTES].try_into().unwrap();
        pos += VIEW_TAG_BYTES;
        let s = &data[pos..pos + SELF_BACKUP_BYTES];
        pos += SELF_BACKUP_BYTES;
        if SolSha256.hash_slices(&[b"CH|", &vt, s]) != ps.bob_mail_hash {
            return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
        }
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
        if SolSha256.hash_slices(&[b"XW|", s]) != ps.bob_mail_hash {
            return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
        }
        s
    } else {
        &[]
    };

    if pos != data.len() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // 3. Re-check `MaspPool`, `RootHistory`, and `PoolConfig` pause state!
    let (live_next_seq, live_nf_count) = {
        if !accounts[1].owned_by(program_id) || !accounts[2].owned_by(program_id) {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        let pd = accounts[1].try_borrow()?;
        if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL || read_u32_le(&pd, 8) != ps.epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let ep_b = ps.epoch.to_le_bytes();
        check_pda(program_id, &accounts[1], &[b"audren2_masp", &ep_b, &[pd[12]]])?;
        check_pda(program_id, &accounts[2], &[b"audren2_hist", &ep_b, &[pd[13]]])?;
        (read_u32_le(&pd, 16), read_u32_le(&pd, 32))
    };
    let cfg = read_pool_config(program_id, &accounts[3], ps.epoch)?;
    if cfg.paused == PAUSE_HARD {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if cfg.paused == PAUSE_SOFT && (has_chg || has_bob || pub_total == 0) {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }

    // 4. Parse dynamic accounts & verify EVERY address against `ProofState`!
    let same_shard_2in = is_2in && imt_shard_of(&ps.nf2_bytes) == imt_shard_of(&ps.nf1_bytes);
    let mut cur = 8usize;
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
    let mut vault_meta: Option<VaultMeta> = None;

    if pub_total > 0 {
        if accounts.len() < cur + 2 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let vi = cur;
        let vai = cur + 1;
        cur += 2;
        if accounts[vi].address().as_ref() != ps.asset_vault {
            return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
        }
        let vm = read_asset_vault(program_id, &accounts[vi], ps.epoch)?;
        let ep_b = ps.epoch.to_le_bytes();
        check_pda(
            program_id,
            &accounts[vai],
            &[b"audren2_vauth", &ep_b, &vm.asset_id[0].0.to_le_bytes(), &vm.asset_id[1].0.to_le_bytes(), &[vm.va_bump]],
        )?;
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
        if ps.pub_amount > 0 {
            if accounts.len() <= cur || accounts[cur].address().as_ref() != ps.recipient {
                return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
            }
            recip_idx = Some(cur);
            cur += 1;
        }
        if ps.relayer_fee > 0 {
            if accounts.len() <= cur || accounts[cur].address().as_ref() != ps.fee_dest {
                return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
            }
            fee_dest_idx = Some(cur);
            cur += 1;
        }
        vault_meta = Some(vm);
    }

    let leaf_idx1 = if has_chg || has_bob { let i = cur; cur += 1; Some(i) } else { None };
    let leaf_idx2 = if has_chg && has_bob && (live_next_seq & 255) == 255 { let i = cur; cur += 1; Some(i) } else { None };
    let memo_idx1 = if has_sb55 || has_bob_ch55 { let i = cur; cur += 1; Some(i) } else { None };
    let memo_idx2 = if has_memo_page2 { let i = cur; cur += 1; Some(i) } else { None };
    let ct_idx = if has_bob_xwing { let i = cur; cur += 1; Some(i) } else { None };
    let nf_idx1 = cur;
    cur += 1;
    let nf_idx2 = if is_2in && (live_nf_count & 255) == 255 { let i = cur; cur += 1; Some(i) } else { None };
    if accounts.len() < cur {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // Preflight writable accounts BEFORE Stage 2 verify
    if !accounts[nf_idx1].is_writable() {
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
    if auto_close_proof && !accounts[5].is_writable() {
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
            if !accounts[vai].is_writable() {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
        }
        if let Some(ri) = recip_idx {
            if !accounts[ri].is_writable() {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
        }
        if let Some(fi) = fee_dest_idx {
            if !accounts[fi].is_writable() {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
        }
    }
    if let Some(li) = leaf_idx1 { if !accounts[li].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
    if let Some(li2) = leaf_idx2 { if !accounts[li2].is_writable() { return Err(ProgramError::Custom(ERR_LEAF_PAGE)); } }
    if let Some(mi) = memo_idx1 { if !accounts[mi].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if let Some(mi2) = memo_idx2 { if !accounts[mi2].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }
    if let Some(ci) = ct_idx { if !accounts[ci].is_writable() { return Err(ProgramError::Custom(ERR_BAD_IX)); } }

    // 5. Load `ProofBuf`, verify `sha256(proof) == ps.proof_hash`, and run `verify_audren_stage2`!
    let max_proof_len = audren_max_proof_len(ps.suite_id);
    let proof_len = load_proof_from_buf_and_inline(
        program_id,
        &accounts[0],
        &accounts[5],
        &[],
        max_proof_len,
        true,
        proof_asm,
    )?;
    let proof_slice = &proof_asm[..proof_len];
    if SolSha256.hash_one(proof_slice) != ps.proof_hash {
        return Err(ProgramError::Custom(ERR_PSTATE_MISMATCH));
    }
    verify_audren_stage2(
        SolSha256,
        &ps.ckpt,
        &rw_buf[..data_rows],
        &cw_buf[..row_len],
        proof_slice,
        sc,
    )
    .map_err(ProgramError::Custom)?;

    // 6. Atomically insert `nf1` (+ `nf2`) into `256`-Shard Depth-30 SHA-256 IMT + sequential `NullifierPage`!
    {
        let (left, right) = accounts.split_at_mut(6);
        claim_nullifier_imt(program_id, &left[0], &mut right[0], ps.epoch, &ps.nf1_bytes, imt_wit1)?;
    }
    if is_2in {
        if same_shard_2in {
            let (left, right) = accounts.split_at_mut(6);
            claim_nullifier_imt(program_id, &left[0], &mut right[0], ps.epoch, &ps.nf2_bytes, imt_wit2)?;
        } else {
            let n2i = imt2_idx.unwrap();
            let (left, right) = accounts.split_at_mut(n2i);
            claim_nullifier_imt(program_id, &left[0], &mut right[0], ps.epoch, &ps.nf2_bytes, imt_wit2)?;
        }
    }
    record_nf_pages_and_bump_count(
        program_id,
        accounts,
        ps.epoch,
        live_nf_count,
        nf_idx1,
        nf_idx2,
        &ps.nf1_bytes,
        if is_2in { Some(&ps.nf2_bytes) } else { None },
    )?;

    // 7. Execute public payouts + `VaultGuard` + `tracked_tvl` decrement!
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
                check_native_payout_recipient(program_id, &accounts[ri])?;
                let (left, right) = accounts.split_at_mut(ri);
                transfer_native_from_vault(&mut left[vai], &mut right[0], ps.pub_amount, min_rent)?;
            }
            if let Some(fi) = fee_dest_idx {
                if accounts[fi].address() == accounts[vai].address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                check_native_payout_recipient(program_id, &accounts[fi])?;
                let (left, right) = accounts.split_at_mut(fi);
                transfer_native_from_vault(&mut left[vai], &mut right[0], ps.relayer_fee, min_rent)?;
            }
        } else {
            let ep_b = ps.epoch.to_le_bytes();
            let a0_b = vm.asset_id[0].0.to_le_bytes();
            let a1_b = vm.asset_id[1].0.to_le_bytes();
            let vab = [vm.va_bump];
            let va_seeds = [
                Seed::from(b"audren2_vauth".as_slice()),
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
                spl_transfer_checked(tp, v_ata, mint, &accounts[ri], &accounts[vai], ps.pub_amount, vm.decimals, &signer)?;
            }
            if let Some(fi) = fee_dest_idx {
                if accounts[fi].address() == v_ata.address() {
                    return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
                }
                spl_transfer_checked(tp, v_ata, mint, &accounts[fi], &accounts[vai], ps.relayer_fee, vm.decimals, &signer)?;
            }
        }
    }

    // 8. Append private outputs + sequential `CompactMemoPage` / `CiphertextPage`!
    let start_page = live_next_seq >> 8;
    if has_chg {
        let gp_chg = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], ps.cm_chg)?
        };
        let li = leaf_idx1.unwrap();
        append_leaf_to_page(program_id, &mut accounts[li], ps.epoch, gp_chg, &ps.cm_chg)?;
        if has_sb55 {
            let mi = active_memo_acc_idx(accounts, 3, memo_idx1.unwrap(), memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], ps.epoch, gp_chg, MEMO_FLAG_SPEND_CHG_SB, &vt_chg, sb55)?;
        }
    }
    if has_bob {
        let gp_bob = {
            let (p_s, h_s) = accounts.split_at_mut(2);
            append_note_to_masp(&mut p_s[1], &mut h_s[0], ps.cm_bob)?
        };
        let li = if (gp_bob >> 8) == start_page {
            leaf_idx1.unwrap()
        } else {
            leaf_idx2.ok_or(ProgramError::Custom(ERR_LEAF_PAGE))?
        };
        append_leaf_to_page(program_id, &mut accounts[li], ps.epoch, gp_bob, &ps.cm_bob)?;
        if has_bob_ch55 {
            let mi = active_memo_acc_idx(accounts, 3, memo_idx1.unwrap(), memo_idx2)?;
            let (left, right) = accounts.split_at_mut(mi);
            append_compact_memo(program_id, &mut left[3], &mut right[0], ps.epoch, gp_bob, MEMO_FLAG_CONTACT_CH, &vt_bob_ch, bob_ch55)?;
        } else if let Some(ci) = ct_idx {
            let (left, right) = accounts.split_at_mut(ci);
            append_ciphertext_mail(program_id, &mut left[3], &mut right[0], ps.epoch, gp_bob, xwing_mail)?;
        }
    }

    // 9. ALWAYS close `ProofState` (prevents replay + reclaims 100% rent to `payer`!) & optionally close `ProofBuf`!
    {
        let (left, right) = accounts.split_at_mut(4);
        close_program_account(&mut right[0], &mut left[0])?;
    }
    if auto_close_proof {
        let (left, right) = accounts.split_at_mut(5);
        close_program_account(&mut right[0], &mut left[0])?;
    }
    Ok(())
}

/// `0x15 CloseProofState` — Payer-only rent reclaim for abandoned or expired `ProofState` PDA:
///   data: `[0x15]` (1 B)
///   accounts: `[payer (signer, wr), proof_state (wr)]` (2)
#[inline(never)]
pub(crate) fn ix_close_proof_state(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 1 || accounts.len() < 2 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() || !accounts[0].is_writable() || !accounts[1].is_writable() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    {
        let d = accounts[1].try_borrow()?;
        if d.len() != PROOF_STATE_SIZE || d[0..8] != MAGIC_PSTATE {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let payer_key: [u8; 32] = d[40..72].try_into().unwrap();
        if accounts[0].address().as_ref() != payer_key {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
        let bump = d[15];
        let nonce_b: [u8; 8] = d[PROOF_STATE_NONCE_OFF..PROOF_STATE_NONCE_OFF + 8].try_into().unwrap();
        check_pda(program_id, &accounts[1], &[b"audren2_pstate", &payer_key, &nonce_b, &[bump]])?;
    }
    let (a0, a1) = accounts.split_at_mut(1);
    close_program_account(&mut a1[0], &mut a0[0])
}
