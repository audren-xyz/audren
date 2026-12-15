//! Governance, Per-Mint `VaultGuard`, Escalation-Only `PoolGuardian`, Selective Timelock,
//! 2-Step Authority Transfer, and `0x0E RegisterKemKey`.

use audren_core::{
    AudrenError, DOM_KEM_ID, GUARD_LEN, KEM_REG_LEN, MAGIC_GUARD, MAGIC_KEM_REG, MAGIC_POOL,
    PAUSE_HARD_FREEZE, PAUSE_OPEN, POOL_LEN, POOL_OFF_ACTIVE_GUARDS, POOL_OFF_AUTHORITY,
    POOL_OFF_AUTH_EPOCH, POOL_OFF_GUARDIAN, POOL_OFF_GUARDIAN_EPOCH, POOL_OFF_PAUSED,
    POOL_OFF_PENDING_AUTH, POOL_OFF_TL_DELAY, POOL_OFF_TL_ETA, POOL_OFF_TL_HASH, POOL_OFF_TL_KIND,
    SEED_GUARD, SEED_KEM_KEY, TL_ACCEPT_AUTH, TL_LOOSEN_GUARD, TL_NONE, TL_REDUCE_DELAY,
    TL_RENOUNCE_AUTH, TL_SET_GUARDIAN, TL_UNPAUSE, UPDATE_ACCEPT_AUTHORITY, UPDATE_CANCEL_TIMELOCK,
    UPDATE_PROPOSE_AUTHORITY, UPDATE_QUEUE_TIMELOCK, UPDATE_RENOUNCE_AUTHORITY,
    UPDATE_SET_GUARDIAN, UPDATE_SET_TIMELOCK_DELAY, UPDATE_SET_VAULT_GUARD, XWING_PK_LEN,
};
use pinocchio::{
    cpi::Seed,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::token::create_pda_safe;
use crate::{cerr, sbf_sha256};

#[inline(always)]
fn is_authority(pd: &[u8], signer: &Address) -> bool {
    let a = &pd[POOL_OFF_AUTHORITY..POOL_OFF_AUTHORITY + 32];
    a != [0u8; 32] && a == signer.as_ref()
}

#[inline(always)]
fn is_active_guardian(pd: &[u8], signer: &Address) -> bool {
    let g = &pd[POOL_OFF_GUARDIAN..POOL_OFF_GUARDIAN + 32];
    if g == [0u8; 32] || g != signer.as_ref() {
        return false;
    }
    let ae = u64::from_le_bytes(pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].try_into().unwrap());
    let ge = u64::from_le_bytes(pd[POOL_OFF_GUARDIAN_EPOCH..POOL_OFF_GUARDIAN_EPOCH + 8].try_into().unwrap());
    ae == ge
}

fn consume_timelock_if_needed(pd: &mut [u8], kind: u8, payload: &[u8]) -> ProgramResult {
    let delay = u64::from_le_bytes(pd[POOL_OFF_TL_DELAY..POOL_OFF_TL_DELAY + 8].try_into().unwrap());
    if delay == 0 {
        return Ok(());
    }
    if pd[POOL_OFF_TL_KIND] != kind {
        return Err(cerr(AudrenError::TimelockNotReady));
    }
    let eta = u64::from_le_bytes(pd[POOL_OFF_TL_ETA..POOL_OFF_TL_ETA + 8].try_into().unwrap());
    if Clock::get()?.slot < eta {
        return Err(cerr(AudrenError::TimelockNotReady));
    }
    let exp = sbf_sha256(&[b"audren/pq/tl|", &[kind], payload]);
    if pd[POOL_OFF_TL_HASH..POOL_OFF_TL_HASH + 32] != exp {
        return Err(cerr(AudrenError::TimelockNotReady));
    }
    pd[POOL_OFF_TL_KIND] = TL_NONE;
    pd[POOL_OFF_TL_ETA..POOL_OFF_TL_ETA + 8].fill(0);
    pd[POOL_OFF_TL_HASH..POOL_OFF_TL_HASH + 32].fill(0);
    Ok(())
}

/// `0x0E RegisterKemKey(xwing_pk: 1,216 B)` — Idempotent `aud1...` registry PDA (`1,224 B`).
#[inline(never)]
pub fn handle_register_kem_key(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() != 1 + XWING_PK_LEN || !accounts[0].is_signer() {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let pk = &data[1..];
    let kem_id = sbf_sha256(&[DOM_KEM_ID, pk]);
    let (exp_pda, bump) = Address::find_program_address(&[SEED_KEM_KEY, &kem_id], program_id);
    if accounts[1].address() != &exp_pda {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if accounts[1].data_len() > 0 {
        let d = accounts[1].try_borrow()?;
        if !accounts[1].owned_by(program_id) || d.len() != KEM_REG_LEN || d[0..8] != MAGIC_KEM_REG || &d[8..] != pk {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        return Ok(());
    }
    let ba = [bump];
    let seeds = [Seed::from(SEED_KEM_KEY), Seed::from(&kem_id[..]), Seed::from(&ba[..])];
    create_pda_safe(&accounts[0], &accounts[1], KEM_REG_LEN, program_id, &seeds)?;
    let mut d = accounts[1].try_borrow_mut()?;
    d[0..8].copy_from_slice(&MAGIC_KEM_REG);
    d[8..].copy_from_slice(pk);
    Ok(())
}

/// `0x0F InitVaultGuard(mint(32), max_single(8), win_cap(8), bump(1))` — Authority-gated!
#[inline(never)]
pub fn handle_init_vault_guard(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 4 || data.len() != 50 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let mint = &data[1..33];
    let max_single = u64::from_le_bytes(data[33..41].try_into().unwrap());
    let win_cap = u64::from_le_bytes(data[41..49].try_into().unwrap());
    let bump = data[49];
    {
        let pd = accounts[1].try_borrow()?;
        if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL || !is_authority(&pd, accounts[0].address()) {
            return Err(cerr(AudrenError::Unauthorized));
        }
    }
    let (exp, canon_bump) = Address::find_program_address(&[SEED_GUARD, mint], program_id);
    if bump != canon_bump || accounts[2].address() != &exp {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let ba = [bump];
    let seeds = [Seed::from(SEED_GUARD), Seed::from(mint), Seed::from(&ba[..])];
    create_pda_safe(&accounts[0], &accounts[2], GUARD_LEN, program_id, &seeds)?;
    let now = Clock::get()?.slot;
    {
        let mut gd = accounts[2].try_borrow_mut()?;
        gd[0..8].copy_from_slice(&MAGIC_GUARD);
        gd[8] = bump;
        gd[16..24].copy_from_slice(&max_single.to_le_bytes());
        gd[24..32].copy_from_slice(&win_cap.to_le_bytes());
        gd[32..40].copy_from_slice(&0u64.to_le_bytes());
        gd[40..48].copy_from_slice(&now.to_le_bytes());
    }
    if max_single > 0 || win_cap > 0 {
        let mut pd = accounts[1].try_borrow_mut()?;
        let ag = u32::from_le_bytes(pd[POOL_OFF_ACTIVE_GUARDS..POOL_OFF_ACTIVE_GUARDS + 4].try_into().unwrap());
        pd[POOL_OFF_ACTIVE_GUARDS..POOL_OFF_ACTIVE_GUARDS + 4]
            .copy_from_slice(&(ag.saturating_add(1)).to_le_bytes());
    }
    Ok(())
}

/// `0x10 SetPaused(new_state: u8 [0=OPEN, 1=PAUSE_SOFT, 2=PAUSE_HARD_FREEZE])`
#[inline(never)]
pub fn handle_set_paused(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() != 2 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let new_state = data[1];
    if new_state > PAUSE_HARD_FREEZE {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let signer = *accounts[0].address();
    let mut pd = accounts[1].try_borrow_mut()?;
    if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let cur = pd[POOL_OFF_PAUSED];
    if new_state == cur {
        return Ok(());
    }
    let is_auth = is_authority(&pd, &signer);
    let is_guard = is_active_guardian(&pd, &signer);
    if new_state > cur {
        if !is_auth && !is_guard {
            return Err(cerr(AudrenError::Unauthorized));
        }
    } else {
        if !is_auth {
            return Err(cerr(AudrenError::Unauthorized));
        }
        consume_timelock_if_needed(&mut pd, TL_UNPAUSE, &[new_state])?;
    }
    pd[POOL_OFF_PAUSED] = new_state;
    Ok(())
}

/// `0x11 UpdatePool(action: u8, ...)` — Full 2-step authority + guardian + selective timelock + VaultGuard lifecycle.
#[inline(never)]
pub fn handle_update_pool(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 2 || !accounts[0].is_signer() || !accounts[1].owned_by(program_id) {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let action = data[1];
    let signer = *accounts[0].address();
    let (h, t) = accounts.split_at_mut(2);
    let mut pd = h[1].try_borrow_mut()?;
    if pd.len() < POOL_LEN || pd[0..8] != MAGIC_POOL {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    match action {
        UPDATE_PROPOSE_AUTHORITY => {
            if data.len() != 34 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            pd[POOL_OFF_PENDING_AUTH..POOL_OFF_PENDING_AUTH + 32].copy_from_slice(&data[2..34]);
            Ok(())
        }
        UPDATE_ACCEPT_AUTHORITY => {
            if data.len() != 2 {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let pending = &pd[POOL_OFF_PENDING_AUTH..POOL_OFF_PENDING_AUTH + 32];
            if pending == [0u8; 32] || pending != signer.as_ref() {
                return Err(cerr(AudrenError::Unauthorized));
            }
            consume_timelock_if_needed(&mut pd, TL_ACCEPT_AUTH, signer.as_ref())?;
            pd[POOL_OFF_AUTHORITY..POOL_OFF_AUTHORITY + 32].copy_from_slice(signer.as_ref());
            pd[POOL_OFF_PENDING_AUTH..POOL_OFF_PENDING_AUTH + 32].fill(0);
            let ae = u64::from_le_bytes(pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].try_into().unwrap());
            pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].copy_from_slice(&(ae.saturating_add(1)).to_le_bytes());
            Ok(())
        }
        UPDATE_RENOUNCE_AUTHORITY => {
            if data.len() != 2 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            let ag = u32::from_le_bytes(pd[POOL_OFF_ACTIVE_GUARDS..POOL_OFF_ACTIVE_GUARDS + 4].try_into().unwrap());
            if ag > 0 || pd[POOL_OFF_PAUSED] != PAUSE_OPEN {
                return Err(cerr(AudrenError::ActiveGuardsBlockRenounce));
            }
            consume_timelock_if_needed(&mut pd, TL_RENOUNCE_AUTH, &[])?;
            pd[POOL_OFF_AUTHORITY..POOL_OFF_AUTHORITY + 32].fill(0);
            pd[POOL_OFF_PENDING_AUTH..POOL_OFF_PENDING_AUTH + 32].fill(0);
            let ae = u64::from_le_bytes(pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].try_into().unwrap());
            pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].copy_from_slice(&(ae.saturating_add(1)).to_le_bytes());
            Ok(())
        }
        UPDATE_SET_GUARDIAN => {
            if data.len() != 34 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            let new_g = &data[2..34];
            if new_g != [0u8; 32] {
                consume_timelock_if_needed(&mut pd, TL_SET_GUARDIAN, new_g)?;
            }
            pd[POOL_OFF_GUARDIAN..POOL_OFF_GUARDIAN + 32].copy_from_slice(new_g);
            let ae = u64::from_le_bytes(pd[POOL_OFF_AUTH_EPOCH..POOL_OFF_AUTH_EPOCH + 8].try_into().unwrap());
            pd[POOL_OFF_GUARDIAN_EPOCH..POOL_OFF_GUARDIAN_EPOCH + 8].copy_from_slice(&ae.to_le_bytes());
            Ok(())
        }
        UPDATE_SET_VAULT_GUARD => {
            if t.is_empty() || data.len() != 50 || !is_authority(&pd, &signer) || !t[0].owned_by(program_id) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            let mint = &data[2..34];
            let new_max = u64::from_le_bytes(data[34..42].try_into().unwrap());
            let new_win = u64::from_le_bytes(data[42..50].try_into().unwrap());
            let (exp_g, _) = Address::find_program_address(&[SEED_GUARD, mint], program_id);
            if t[0].address() != &exp_g {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let mut gd = t[0].try_borrow_mut()?;
            if gd.len() != GUARD_LEN || gd[0..8] != MAGIC_GUARD {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let old_max = u64::from_le_bytes(gd[16..24].try_into().unwrap());
            let old_win = u64::from_le_bytes(gd[24..32].try_into().unwrap());
            let loosening = (old_max > 0 && (new_max == 0 || new_max > old_max))
                || (old_win > 0 && (new_win == 0 || new_win > old_win));
            if loosening {
                consume_timelock_if_needed(&mut pd, TL_LOOSEN_GUARD, &data[2..50])?;
            }
            let was_finite = old_max > 0 || old_win > 0;
            let now_finite = new_max > 0 || new_win > 0;
            let mut ag = u32::from_le_bytes(pd[POOL_OFF_ACTIVE_GUARDS..POOL_OFF_ACTIVE_GUARDS + 4].try_into().unwrap());
            if was_finite && !now_finite {
                ag = ag.saturating_sub(1);
            } else if !was_finite && now_finite {
                ag = ag.saturating_add(1);
            }
            pd[POOL_OFF_ACTIVE_GUARDS..POOL_OFF_ACTIVE_GUARDS + 4].copy_from_slice(&ag.to_le_bytes());
            gd[16..24].copy_from_slice(&new_max.to_le_bytes());
            gd[24..32].copy_from_slice(&new_win.to_le_bytes());
            Ok(())
        }
        UPDATE_SET_TIMELOCK_DELAY => {
            if data.len() != 10 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            let new_delay = u64::from_le_bytes(data[2..10].try_into().unwrap());
            let cur_delay = u64::from_le_bytes(pd[POOL_OFF_TL_DELAY..POOL_OFF_TL_DELAY + 8].try_into().unwrap());
            if new_delay < cur_delay {
                consume_timelock_if_needed(&mut pd, TL_REDUCE_DELAY, &data[2..10])?;
            }
            pd[POOL_OFF_TL_DELAY..POOL_OFF_TL_DELAY + 8].copy_from_slice(&new_delay.to_le_bytes());
            Ok(())
        }
        UPDATE_QUEUE_TIMELOCK => {
            if data.len() != 35 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            let kind = data[2];
            if !(TL_UNPAUSE..=TL_RENOUNCE_AUTH).contains(&kind) {
                return Err(cerr(AudrenError::InvalidAccountOrData));
            }
            let delay = u64::from_le_bytes(pd[POOL_OFF_TL_DELAY..POOL_OFF_TL_DELAY + 8].try_into().unwrap());
            let eta = Clock::get()?.slot.saturating_add(delay);
            pd[POOL_OFF_TL_KIND] = kind;
            pd[POOL_OFF_TL_ETA..POOL_OFF_TL_ETA + 8].copy_from_slice(&eta.to_le_bytes());
            pd[POOL_OFF_TL_HASH..POOL_OFF_TL_HASH + 32].copy_from_slice(&data[3..35]);
            Ok(())
        }
        UPDATE_CANCEL_TIMELOCK => {
            if data.len() != 2 || !is_authority(&pd, &signer) {
                return Err(cerr(AudrenError::Unauthorized));
            }
            pd[POOL_OFF_TL_KIND] = TL_NONE;
            pd[POOL_OFF_TL_ETA..POOL_OFF_TL_ETA + 8].fill(0);
            pd[POOL_OFF_TL_HASH..POOL_OFF_TL_HASH + 32].fill(0);
            Ok(())
        }
        _ => Err(cerr(AudrenError::InvalidInstruction)),
    }
}
