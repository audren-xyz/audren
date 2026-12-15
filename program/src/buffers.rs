//! Pooled (`AUDRPBUF`) & SHA-256 Chunk-Committed (`AUDRCBUF`) Proof Buffers + `VerifyTicket` (`AUDRTCKT`).

use audren_core::{
    AudrenError, COMMIT_BUF_HDR_LEN, FLAG_KEEP_BUFFER_OPEN, MAGIC_COMMIT_BUF, MAGIC_PROOF_BUF,
    MAGIC_TICKET, MAX_COMMIT_CHUNKS, POOLED_BUF_HDR_LEN, PUB_INPUT_LEN, SEED_TICKET,
    TICKET_EXPIRY_SLOTS, TICKET_LEN, VERIFY_FLAG_HAS_AUX,
};
use audren_stark_core::gkr_joinsplit::verify_joinsplit_sw_gkr;
use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::token::{close_account, create_pda_safe};
use crate::{cerr, heap_gkr_scratch, params_for_mode, sbf_sha256, SbfSha256};

#[inline(always)]
pub fn buf_data_start(bd: &[u8]) -> Result<usize, ProgramError> {
    if bd.len() >= POOLED_BUF_HDR_LEN && bd[0..8] == MAGIC_PROOF_BUF {
        Ok(POOLED_BUF_HDR_LEN)
    } else if bd.len() >= COMMIT_BUF_HDR_LEN && bd[0..8] == MAGIC_COMMIT_BUF {
        Ok(COMMIT_BUF_HDR_LEN)
    } else {
        Err(cerr(AudrenError::InvalidAccountOrData))
    }
}

#[inline(never)]
pub fn finish_buffer(buf: &mut AccountView, owner_dst: &mut AccountView, keep_open: bool) -> ProgramResult {
    if keep_open {
        let mut bd = buf.try_borrow_mut()?;
        if bd.len() >= POOLED_BUF_HDR_LEN && bd[0..8] == MAGIC_PROOF_BUF {
            bd[40..48].fill(0);
            return Ok(());
        }
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    close_account(buf, owner_dst)
}

#[inline(never)]
pub fn verify_buffer_fused_with_aux(
    mode: u8,
    buf: &mut AccountView,
    owner: &AccountView,
    pub_bytes: &[u8],
    aux_len: usize,
    tail_off: usize,
    tail_bytes: &[u8],
) -> ProgramResult {
    let params = params_for_mode(mode)?;
    let (data_start, total_len) = {
        let mut bd = buf.try_borrow_mut()?;
        let ds = buf_data_start(&bd)?;
        if &bd[8..40] != owner.address().as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
        let tlen = u32::from_le_bytes(bd[40..44].try_into().unwrap()) as usize;
        if tlen < aux_len || bd.len() < ds + tlen {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        if bd[0..8] == MAGIC_COMMIT_BUF {
            let n_chunks = bd[44] as usize;
            if n_chunks == 0 || n_chunks > MAX_COMMIT_CHUNKS {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let mask = u16::from_le_bytes(bd[46..48].try_into().unwrap());
            let expected_mask = (1u16 << n_chunks).wrapping_sub(1);
            if mask != expected_mask {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
        } else if !tail_bytes.is_empty() {
            if tail_off.checked_add(tail_bytes.len()).is_none_or(|e| e > tlen) {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            bd[ds + tail_off..ds + tail_off + tail_bytes.len()].copy_from_slice(tail_bytes);
        }
        (ds, tlen)
    };
    let proof_len = total_len - aux_len;
    let bd = buf.try_borrow()?;
    let proof = &bd[data_start..data_start + proof_len];
    let scratch = unsafe { heap_gkr_scratch() };
    verify_joinsplit_sw_gkr(SbfSha256, params, proof, pub_bytes, scratch)
        .map_err(|_| cerr(AudrenError::ProofVerifyFailed))
}

/// `0x04 InitOrResetBuf(total_len: u32, sid: u32, chunk_idx: u8, chunk0..)`
#[inline(never)]
pub fn handle_init_or_reset_buf(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 10 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let total_len = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
    let sid = &data[5..9];
    let chunk0 = &data[10..];
    let payer_addr = *accounts[0].address();
    let mut bd = accounts[1].try_borrow_mut()?;
    if bd.len() < POOLED_BUF_HDR_LEN + total_len || chunk0.len() > total_len {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if bd[0..8] != [0u8; 8] && bd[0..8] != MAGIC_PROOF_BUF {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if bd[0..8] == MAGIC_PROOF_BUF && &bd[8..40] != payer_addr.as_ref() {
        return Err(cerr(AudrenError::Unauthorized));
    }
    bd[0..8].copy_from_slice(&MAGIC_PROOF_BUF);
    bd[8..40].copy_from_slice(payer_addr.as_ref());
    bd[40..44].copy_from_slice(&(total_len as u32).to_le_bytes());
    bd[44..48].copy_from_slice(sid);
    bd[POOLED_BUF_HDR_LEN..POOLED_BUF_HDR_LEN + chunk0.len()].copy_from_slice(chunk0);
    Ok(())
}

/// `0x05 WriteChunk(sid: u32, chunk_idx: u8, offset: u32, bytes..)`
#[inline(never)]
pub fn handle_write_chunk(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 10 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let sid = &data[1..5];
    let offset = u32::from_le_bytes(data[6..10].try_into().unwrap()) as usize;
    let chunk = &data[10..];
    let payer_addr = *accounts[0].address();
    let mut bd = accounts[1].try_borrow_mut()?;
    if bd.len() < POOLED_BUF_HDR_LEN || bd[0..8] != MAGIC_PROOF_BUF || &bd[8..40] != payer_addr.as_ref() {
        return Err(cerr(AudrenError::Unauthorized));
    }
    if &bd[44..48] != sid {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let total_len = u32::from_le_bytes(bd[40..44].try_into().unwrap()) as usize;
    if offset.checked_add(chunk.len()).is_none_or(|e| e > total_len) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    bd[POOLED_BUF_HDR_LEN + offset..POOLED_BUF_HDR_LEN + offset + chunk.len()].copy_from_slice(chunk);
    Ok(())
}

/// `0x06 InitCommittedBuf(total_len: u32, n_chunks: u8, hashes: n*32, chunk0..)`
#[inline(never)]
pub fn handle_init_committed_buf(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 6 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let total_len = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
    let n_chunks = data[5] as usize;
    if n_chunks == 0 || n_chunks > MAX_COMMIT_CHUNKS {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let hashes_end = 6 + n_chunks * 32;
    if data.len() < hashes_end {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let chunk0 = &data[hashes_end..];
    if chunk0.len() > total_len || sbf_sha256(&[&[0u8], &0u32.to_le_bytes(), chunk0]) != data[6..38] {
        return Err(cerr(AudrenError::ChunkHashMismatch));
    }
    let payer_addr = *accounts[0].address();
    let mut bd = accounts[1].try_borrow_mut()?;
    if bd.len() < COMMIT_BUF_HDR_LEN + total_len {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if bd[0..8] != [0u8; 8] {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    bd[0..8].copy_from_slice(&MAGIC_COMMIT_BUF);
    bd[8..40].copy_from_slice(payer_addr.as_ref());
    bd[40..44].copy_from_slice(&(total_len as u32).to_le_bytes());
    bd[44] = n_chunks as u8;
    bd[46..48].copy_from_slice(&1u16.to_le_bytes());
    bd[48..48 + n_chunks * 32].copy_from_slice(&data[6..hashes_end]);
    bd[COMMIT_BUF_HDR_LEN..COMMIT_BUF_HDR_LEN + chunk0.len()].copy_from_slice(chunk0);
    Ok(())
}

/// `0x07 WriteCommittedChunk(chunk_idx: u8, offset: u32, bytes..)` — permissionless out-of-order upload!
#[inline(never)]
pub fn handle_write_committed_chunk(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 6 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let idx = data[1] as usize;
    let offset = u32::from_le_bytes(data[2..6].try_into().unwrap()) as usize;
    let chunk = &data[6..];
    let mut bd = accounts[1].try_borrow_mut()?;
    if bd.len() < COMMIT_BUF_HDR_LEN || bd[0..8] != MAGIC_COMMIT_BUF {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let total_len = u32::from_le_bytes(bd[40..44].try_into().unwrap()) as usize;
    let n_chunks = bd[44] as usize;
    if idx >= n_chunks || offset.checked_add(chunk.len()).is_none_or(|e| e > total_len) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let mask = u16::from_le_bytes(bd[46..48].try_into().unwrap());
    if (mask & (1u16 << idx)) != 0 {
        return Err(cerr(AudrenError::ChunkDuplicate));
    }
    let expected_hash = &bd[48 + idx * 32..48 + (idx + 1) * 32];
    if sbf_sha256(&[&[idx as u8], &(offset as u32).to_le_bytes(), chunk]) != expected_hash {
        return Err(cerr(AudrenError::ChunkHashMismatch));
    }
    bd[COMMIT_BUF_HDR_LEN + offset..COMMIT_BUF_HDR_LEN + offset + chunk.len()].copy_from_slice(chunk);
    bd[46..48].copy_from_slice(&(mask | (1u16 << idx)).to_le_bytes());
    Ok(())
}

/// `0x08 VerifyAndMintTicket(mode_flags, tid(8), tb(1), auth_exec(32), pub(272), [aux_len(2)], [tail_off(4)+tail])`
/// Accounts: `0:payer(s,w), 1:buf(w), 2:ticket(w), 3:sys_prog`
#[inline(never)]
pub fn handle_verify_and_mint_ticket(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let base = 43 + PUB_INPUT_LEN;
    if accounts.len() < 4 || data.len() < base || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let mode = data[1] & 0x0F;
    let keep_open = (data[1] & FLAG_KEEP_BUFFER_OPEN) != 0;
    let has_aux = (data[1] & VERIFY_FLAG_HAS_AUX) != 0;
    let tid = &data[2..10];
    let tb = [data[10]];
    let auth_exec = &data[11..43];
    let pub_bytes = &data[43..base];
    let (aux_len, tail_start) = if has_aux {
        if data.len() < base + 2 {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        (u16::from_le_bytes(data[base..base + 2].try_into().unwrap()) as usize, base + 2)
    } else {
        (0, base)
    };
    let (tail_off, tail_slice) = if data.len() > tail_start {
        if data.len() < tail_start + 4 {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        (u32::from_le_bytes(data[tail_start..tail_start + 4].try_into().unwrap()) as usize, &data[tail_start + 4..])
    } else {
        (0, &[][..])
    };
    {
        let (h, t) = accounts.split_at_mut(1);
        verify_buffer_fused_with_aux(mode, &mut t[0], &h[0], pub_bytes, aux_len, tail_off, tail_slice)?;
    }
    let exp_ticket = Address::create_program_address(
        &[SEED_TICKET, accounts[0].address().as_ref(), tid, &tb[..]],
        program_id,
    )
    .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    if accounts[2].address() != &exp_ticket {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let seeds = [
        Seed::from(SEED_TICKET),
        Seed::from(accounts[0].address().as_ref()),
        Seed::from(tid),
        Seed::from(&tb[..]),
    ];
    create_pda_safe(&accounts[0], &accounts[2], TICKET_LEN, program_id, &seeds)?;
    let payer_addr = *accounts[0].address();
    let exp_slot = Clock::get()?.slot.saturating_add(TICKET_EXPIRY_SLOTS);
    {
        let mut td = accounts[2].try_borrow_mut()?;
        td[0..8].copy_from_slice(&MAGIC_TICKET);
        td[8..40].copy_from_slice(payer_addr.as_ref());
        td[40..48].copy_from_slice(&exp_slot.to_le_bytes());
        td[48..80].copy_from_slice(auth_exec);
        td[80..80 + PUB_INPUT_LEN].copy_from_slice(pub_bytes);
    }
    // When `has_aux` is set, preserve buffer tail so `0x09`/`0x0A` reads staged X-Wing KEM capsule(s) and cleans up!
    if has_aux {
        Ok(())
    } else {
        let (h, t) = accounts.split_at_mut(1);
        finish_buffer(&mut t[0], &mut h[0], keep_open)
    }
}

/// `0x0C CloseProofBuf` — 100% rent recovery on abandoned uploads.
#[inline(never)]
pub fn handle_close_proof_buf(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    if accounts.len() < 2 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    {
        let bd = accounts[1].try_borrow()?;
        let _ = buf_data_start(&bd)?;
        if &bd[8..40] != accounts[0].address().as_ref() {
            return Err(cerr(AudrenError::Unauthorized));
        }
    }
    let (h, t) = accounts.split_at_mut(1);
    close_account(&mut t[0], &mut h[0])
}

/// `0x0D CloseTicket` — owner cancellation or permissionless post-expiry cleanup (`100%` rent to owner).
#[inline(never)]
pub fn handle_close_ticket(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    if accounts.len() < 3 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    {
        let td = accounts[1].try_borrow()?;
        if td.len() < TICKET_LEN || td[0..8] != MAGIC_TICKET || &td[8..40] != accounts[2].address().as_ref() {
            return Err(cerr(AudrenError::InvalidTicket));
        }
        let is_owner = accounts[0].address() == accounts[2].address();
        let exp = u64::from_le_bytes(td[40..48].try_into().unwrap());
        if !is_owner && Clock::get()?.slot <= exp {
            return Err(cerr(AudrenError::Unauthorized));
        }
    }
    let (h, t) = accounts.split_at_mut(2);
    close_account(&mut h[1], &mut t[0])
}
