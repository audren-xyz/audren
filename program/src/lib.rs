//! **Audren — Post-Quantum, Zero-Indexer Solana Shielded Protocol** —
//! Zero-Conjecture Mathematical Perfect Zero-Knowledge (`SUITE_1IN_UNION` + 2-Stage Resumable `SUITE_2IN_UNION`),
//! Official Plonky3 `Poseidon2-KoalaBear-t32` (two-round SHA-256 tweaks), In-Circuit Split Viewing Keys (`nk` vs cold `spend_sk`),
//! `889,192,448`-Note `O(1)` `<= 1`-Hash Redundant-Forest MASP Pool + `1.6 KB` Active-Peaks `CheckpointRing`,
//! `256`-Shard Depth-30 SHA-256 IMT (`$0` Permanent Nullifier Rent!, `1.07B` leaves/shard) + Sequential `NullifierPage` Zero-Indexer Recovery,
//! Full 64-bit `u64` Amounts, Dual-Ring `>= 168`-Guaranteed (`<= 256`)-Append `RootHistory`,
//! Hybrid X-Wing (`ML-KEM-768 + X25519`) + 55 B Encrypted-Invoice Contact Channels + 24-bit View Tags,
//! Unlinkable Ephemeral DeFi Keys + On-Chain Dynamic Cold-Recovery Memos,
//! `1,024`-Tap WOTS+ Spending Card (Canonical PDA Vault + Stateless Deterministic Cold Reclaim), and Timelocked Governance!

#![no_std]
#![allow(clippy::needless_range_loop)]
#![allow(unexpected_cfgs)]

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
extern crate std;

pub mod card;
pub mod defi;
pub mod helpers;
pub mod resumable;
pub mod spend;

use audren_stark_core::{
    field::{amount_to_limbs, digest_from_bytes, digest_to_bytes},
    gkr::FOREST_SUBTREES,
    poseidon2::hash_note,
    sha_backend::Sha256Backend,
    wallet::{asset_id_from_mint, ACTIVE_SLOTS, UNOCCUPIED_BASE_POS, UNOCCUPIED_ROOT},
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::Transfer;

use crate::helpers::*;

program_entrypoint!(process_instruction);
no_allocator!();
nostd_panic_handler!();

/// Embedded Neodyme `security.txt` V1 section (zero runtime CU; complements canonical
/// Solana Program Metadata `security` account).
/// Uses `&str` so LLVM places the 16 B descriptor in `PH[0]` (`.rodata`) rather than
/// appending non-executable bytes into sBPFv3's strict `PH[1]` (`.text`) segment.
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
#[link_section = ".security.txt"]
#[allow(dead_code)]
#[used]
#[no_mangle]
pub static SECURITY_TXT: &str = concat!(
    "=======BEGIN SECURITY.TXT V1=======\0",
    "name\0Audren\0",
    "project_url\0https://audren.xyz\0",
    "contacts\0email:security@audren.xyz\0",
    "policy\0https://github.com/audren-xyz/audren/blob/main/SECURITY.md\0",
    "preferred_languages\0en\0",
    "source_code\0https://github.com/audren-xyz/audren\0",
    "source_release\0v",
    env!("CARGO_PKG_VERSION"),
    "\0",
    "=======END SECURITY.TXT V1=======\0"
);

#[derive(Clone, Copy)]
pub struct SolSha256;

impl Sha256Backend for SolSha256 {
    #[inline(always)]
    fn hash_one(&self, data: &[u8]) -> [u8; 32] {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        {
            let mut out = [0u8; 32];
            let vals: [&[u8]; 1] = [data];
            let rc = unsafe { pinocchio::syscalls::sol_sha256(vals.as_ptr() as *const u8, 1, out.as_mut_ptr()) };
            assert_eq!(rc, 0);
            out
        }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(data);
            h.finalize().into()
        }
    }

    #[inline(always)]
    fn hash_slices(&self, slices: &[&[u8]]) -> [u8; 32] {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        {
            let mut out = [0u8; 32];
            let rc = unsafe {
                pinocchio::syscalls::sol_sha256(
                    slices.as_ptr() as *const u8,
                    slices.len() as u64,
                    out.as_mut_ptr(),
                )
            };
            assert_eq!(rc, 0);
            out
        }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            for s in slices {
                h.update(s);
            }
            h.finalize().into()
        }
    }

    #[inline(always)]
    fn marker(&self) {
        #[cfg(all(feature = "profile", any(target_os = "solana", target_arch = "bpf")))]
        unsafe {
            pinocchio::syscalls::sol_log_compute_units_();
        }
    }
}

// =============================================================================
// ENTRYPOINT DISPATCH (`0x01..=0x16`, Fail-Closed)
// =============================================================================
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let arena_token = ArenaToken::new_once();
    let disc = *data.first().ok_or(ProgramError::Custom(ERR_BAD_IX))?;
    match disc {
        0x01 => ix_init_masp_epoch(program_id, accounts, data),
        0x02 => ix_register_asset_vault(program_id, accounts, data),
        0x03 => ix_deposit_masp(program_id, accounts, data),
        0x04 => spend::ix_spend_masp(program_id, accounts, data, arena_token),
        0x05 => defi::ix_exec_via_escrow_masp(program_id, accounts, data, arena_token),
        0x06 => ix_register_stealth_dir(program_id, accounts, data),
        0x07 => ix_init_ciphertext_page(program_id, accounts, data),
        0x08 => ix_init_compact_memo_page(program_id, accounts, data),
        0x09 => ix_write_proof_chunk(program_id, accounts, data),
        0x0A => ix_close_proof_buf(program_id, accounts, data),
        0x0B => ix_init_leaf_page(program_id, accounts, data),
        0x0C => card::ix_init_spending_card(program_id, accounts, data),
        0x0D => defi::ix_open_defi_escrow(program_id, accounts, data, arena_token),
        0x0E => defi::ix_settle_defi_escrow(program_id, accounts, data, arena_token),
        0x0F => card::ix_card_pay(program_id, accounts, data),
        0x10 => ix_admin_control(program_id, accounts, data),
        0x11 => card::ix_card_reclaim(program_id, accounts, data),
        0x12 => card::ix_card_swap(program_id, accounts, data, arena_token),
        0x13 => resumable::ix_start_resumable_spend(program_id, accounts, data, arena_token),
        0x14 => resumable::ix_finish_resumable_spend(program_id, accounts, data, arena_token),
        0x15 => resumable::ix_close_proof_state(program_id, accounts, data),
        0x16 => ix_pin_checkpoint(program_id, accounts, data),
        _ => Err(ProgramError::Custom(ERR_BAD_IX)),
    }
}

// =============================================================================
// 0x01 InitMaspEpoch (AUTHORITY-GATED: ProgramData upgrade_authority for epoch 0,
//   prev PoolConfig.authority for epoch > 0; creates `MaspPool` + Dual-Ring `RootHistory`
//   + Active-Peaks `CheckpointRing` + `PoolConfig`):
//   data: [disc(1), epoch(4), pool_bump(1), hist_bump(1), ckpt_bump(1), cfg_bump(1),
//          timelock_delay_slots(8), min_ckpt_interval_slots(8), guardian(32)] = 57 B
//   accounts: [authority_payer (signer, wr), masp_pool (wr), root_hist (wr), ckpt_ring (wr),
//              pool_config (wr), system_prog, auth_gate (ro: ProgramData if ep==0, prev PoolConfig if ep>0)] (7)
// =============================================================================
#[inline(never)]
fn ix_init_masp_epoch(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 57 || accounts.len() < 7 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[5])?;

    let epoch = read_u32_le(data, 1);
    let pool_bump = data[5];
    let hist_bump = data[6];
    let ckpt_bump = data[7];
    let cfg_bump = data[8];
    let timelock_delay = read_u64_le(data, 9);
    let min_ckpt_interval = read_u64_le(data, 17);
    let guardian: [u8; 32] = data[25..57].try_into().unwrap();
    if is_all_zero(&guardian)
        || !(MIN_TIMELOCK_SLOTS..=MAX_TIMELOCK_SLOTS).contains(&timelock_delay)
        || min_ckpt_interval == 0
        || min_ckpt_interval > SLOTS_PER_DAY
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    // Prevent permissionless epoch-0 / epoch-N authority squatting!
    if epoch == 0 {
        let bpf_id = Address::new_from_array(BPF_LOADER_UPGRADEABLE_ID);
        if !accounts[6].owned_by(&bpf_id) {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
        let (exp_pd, _) = Address::try_find_program_address(&[program_id.as_ref()], &bpf_id)
            .ok_or(ProgramError::Custom(ERR_BAD_PDA))?;
        if accounts[6].address() != &exp_pd {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
        let pd = accounts[6].try_borrow()?;
        if pd.len() < 45 || read_u32_le(&pd, 0) != 3 || pd[12] != 1 {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
        if &pd[13..45] != accounts[0].address().as_ref() {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
    } else {
        let prev_cfg = read_pool_config(program_id, &accounts[6], epoch - 1)?;
        if accounts[0].address().as_ref() != prev_cfg.authority {
            return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
        }
    }

    let ep_b = epoch.to_le_bytes();
    check_canonical_pda(program_id, &accounts[1], &[b"audren_masp", &ep_b], pool_bump)?;
    check_canonical_pda(program_id, &accounts[2], &[b"audren_hist", &ep_b], hist_bump)?;
    check_canonical_pda(program_id, &accounts[3], &[b"audren_ckpt", &ep_b], ckpt_bump)?;
    check_canonical_pda(program_id, &accounts[4], &[b"audren_cfg", &ep_b], cfg_bump)?;

    let pb = [pool_bump];
    let p_seeds = [Seed::from(b"audren_masp".as_slice()), Seed::from(ep_b.as_slice()), Seed::from(pb.as_slice())];
    create_pda_account_safe(&accounts[0], &accounts[1], program_id, MASP_POOL_SIZE, &[Signer::from(&p_seeds)])?;

    let hb = [hist_bump];
    let h_seeds = [Seed::from(b"audren_hist".as_slice()), Seed::from(ep_b.as_slice()), Seed::from(hb.as_slice())];
    create_pda_account_safe(&accounts[0], &accounts[2], program_id, ROOT_HIST_SIZE, &[Signer::from(&h_seeds)])?;

    let kb = [ckpt_bump];
    let k_seeds = [Seed::from(b"audren_ckpt".as_slice()), Seed::from(ep_b.as_slice()), Seed::from(kb.as_slice())];
    create_pda_account_safe(&accounts[0], &accounts[3], program_id, CHECKPOINT_RING_SIZE, &[Signer::from(&k_seeds)])?;

    let cb = [cfg_bump];
    let c_seeds = [Seed::from(b"audren_cfg".as_slice()), Seed::from(ep_b.as_slice()), Seed::from(cb.as_slice())];
    create_pda_account_safe(&accounts[0], &accounts[4], program_id, POOL_CONFIG_SIZE, &[Signer::from(&c_seeds)])?;

    let unoc_root_b = digest_to_bytes(&UNOCCUPIED_ROOT);
    let unoc_bp_b = UNOCCUPIED_BASE_POS.to_le_bytes();
    {
        let mut pd = accounts[1].try_borrow_mut()?;
        pd.fill(0);
        pd[0..8].copy_from_slice(&MAGIC_POOL);
        pd[8..12].copy_from_slice(&ep_b);
        pd[12] = pool_bump;
        pd[13] = hist_bump;
        for i in 0..ACTIVE_SLOTS {
            let off = MASP_ACT_BP_OFF + i * 4;
            pd[off..off + 4].copy_from_slice(&unoc_bp_b);
        }
        for i in 0..FOREST_SUBTREES {
            let off = MASP_ROOTS_OFF + i * 32;
            pd[off..off + 32].copy_from_slice(&unoc_root_b);
        }
    }
    {
        let mut hd = accounts[2].try_borrow_mut()?;
        hd.fill(0);
        hd[0..8].copy_from_slice(&MAGIC_HIST);
        hd[8..12].copy_from_slice(&ep_b);
    }
    {
        let mut kd = accounts[3].try_borrow_mut()?;
        kd.fill(0);
        kd[0..8].copy_from_slice(&MAGIC_CKPT);
        kd[8..12].copy_from_slice(&ep_b);
        kd[12] = ckpt_bump;
    }
    {
        let auth_key: [u8; 32] = accounts[0].address().as_ref().try_into().unwrap();
        let mut cd = accounts[4].try_borrow_mut()?;
        cd.fill(0);
        cd[0..8].copy_from_slice(&MAGIC_CFG);
        cd[8..12].copy_from_slice(&ep_b);
        cd[12] = cfg_bump;
        cd[13] = PAUSE_LIVE;
        cd[16..24].copy_from_slice(&timelock_delay.to_le_bytes());
        cd[32..64].copy_from_slice(&auth_key);
        cd[64..96].copy_from_slice(&guardian);
        cd[168..176].copy_from_slice(&min_ckpt_interval.to_le_bytes());
        cd[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
    }
    Ok(())
}

// =============================================================================
// 0x02 RegisterAssetVault (Permissionless Safe-Default + Governance Custom Guards/TVL/Attester + Canonical VaultAta PDA!):
//   - Any signer may register ANY valid SOL / SPL / allowlisted Token-2022 mint with neutral safe defaults
//     (`guard_enabled = 0, allow_freezable = 1, min_deposit = 1, guard_* = 0, vault_tvl_cap = 0, deposit_attester = 0`), idempotent!
//   - Only `PoolConfig.authority` may register with custom guards, `vault_tvl_cap > 0`, `deposit_attester != 0`, `min_deposit > 1`, or `allow_freezable = 0`.
//   - If someone registered the vault first with the neutral defaults, the authority may still apply its configuration here
//     (once; see `set_first_custom_vault_config`).
//   data: [disc(1), epoch(4), asset_kind(1), vault_bump(1), va_bump(1), vata_bump(1),
//          guard_enabled(1), allow_freezable(1), min_deposit(8),
//          guard_max_outflow(8), guard_max_single(8), guard_window_slots(8),
//          vault_tvl_cap(8), deposit_attester(32)] = 83 B
//   accounts (SOL):     [payer_or_auth, masp_pool, pool_config, asset_vault, vault_auth, system_prog] (6)
//   accounts (SPL/T22): [payer_or_auth, masp_pool, pool_config, asset_vault, vault_auth, system_prog,
//                        mint, token_prog, vault_ata] (9)
// =============================================================================
#[inline(never)]
fn ix_register_asset_vault(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 83 || accounts.len() < 6 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[5])?;

    let epoch = read_u32_le(data, 1);
    let asset_kind = data[5];
    let vault_bump = data[6];
    let va_bump = data[7];
    let vata_bump = data[8];
    let guard_enabled = data[9];
    let allow_freezable = data[10];
    let min_deposit = read_u64_le(data, 11);
    let guard_max_out = read_u64_le(data, 19);
    let guard_max_single = read_u64_le(data, 27);
    let guard_window = read_u64_le(data, 35);
    let vault_tvl_cap = read_u64_le(data, 43);
    let deposit_attester: [u8; 32] = data[51..83].try_into().unwrap();

    if guard_enabled > 1 || allow_freezable > 1 || min_deposit == 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if guard_enabled == 1
        && (guard_window == 0
            || guard_window > MAX_GUARD_SLOTS
            || guard_max_single < MIN_GUARD_SINGLE
            || guard_max_out < guard_max_single
            || guard_max_out > MAX_GUARD_NET_OUTFLOW)
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let is_neutral_default = guard_enabled == 0
        && allow_freezable == 1
        && min_deposit == 1
        && guard_max_out == 0
        && guard_max_single == 0
        && guard_window == 0
        && vault_tvl_cap == 0
        && is_all_zero(&deposit_attester);

    let cfg = read_pool_config(program_id, &accounts[2], epoch)?;
    let is_auth = accounts[0].address().as_ref() == cfg.authority;
    if !is_neutral_default && !is_auth {
        return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
    }
    {
        if !accounts[1].owned_by(program_id) {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        let pd = accounts[1].try_borrow()?;
        if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL || read_u32_le(&pd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
    }

    let mut mint_key = [0u8; 32];
    let mut tok_prog_key = [0u8; 32];
    let decimals = match asset_kind {
        ASSET_NATIVE_SOL => 9u8,
        ASSET_SPL_TOKEN => {
            if accounts.len() < 9 || accounts[7].address().as_ref() != SPL_TOKEN_ID {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
            let dec = validate_classic_spl_mint(&accounts[6], allow_freezable == 1)?;
            mint_key.copy_from_slice(accounts[6].address().as_ref());
            tok_prog_key = SPL_TOKEN_ID;
            dec
        }
        ASSET_TOKEN_2022 => {
            if accounts.len() < 9 || accounts[7].address().as_ref() != TOKEN_2022_ID {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
            let dec = validate_token_2022_mint(&accounts[6], allow_freezable == 1)?;
            mint_key.copy_from_slice(accounts[6].address().as_ref());
            tok_prog_key = TOKEN_2022_ID;
            dec
        }
        _ => return Err(ProgramError::Custom(ERR_BAD_IX)),
    };

    let asset_id = asset_id_from_mint(SolSha256, &mint_key);
    let ep_b = epoch.to_le_bytes();
    let a0_b = asset_id[0].0.to_le_bytes();
    let a1_b = asset_id[1].0.to_le_bytes();
    check_canonical_pda(program_id, &accounts[3], &[b"audren_avlt", &ep_b, &a0_b, &a1_b], vault_bump)?;
    check_canonical_pda(program_id, &accounts[4], &[b"audren_vauth", &ep_b, &a0_b, &a1_b], va_bump)?;

    if accounts[3].owned_by(program_id) {
        let vm = read_asset_vault(program_id, &accounts[3], epoch)?;
        if vm.asset_kind != asset_kind || vm.mint_key != mint_key || vm.tok_prog_key != tok_prog_key {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        // Idempotent no-op for permissionless race-free onboarding (`0x02 + 0x03` in 1 TX) if vault ALREADY exists!
        if is_neutral_default {
            return Ok(());
        }
        // Only the pool authority gets here (checked above).
        return set_first_custom_vault_config(&mut accounts[3], data);
    }

    let mut canon_vault_key = [0u8; 32];
    if asset_kind == ASSET_NATIVE_SOL {
        canon_vault_key.copy_from_slice(accounts[4].address().as_ref());
        let vab = [va_bump];
        let va_seeds = [
            Seed::from(b"audren_vauth".as_slice()),
            Seed::from(ep_b.as_slice()),
            Seed::from(a0_b.as_slice()),
            Seed::from(a1_b.as_slice()),
            Seed::from(vab.as_slice()),
        ];
        create_pda_account_safe(&accounts[0], &accounts[4], program_id, 0, &[Signer::from(&va_seeds)])?;
    } else {
        if !accounts[8].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        check_canonical_pda(program_id, &accounts[8], &[b"audren_vata", &ep_b, &a0_b, &a1_b], vata_bump)?;
        let va_key: [u8; 32] = accounts[4].address().as_ref().try_into().unwrap();
        if accounts[8].data_len() == 0 {
            let vatab = [vata_bump];
            let vata_seeds = [
                Seed::from(b"audren_vata".as_slice()),
                Seed::from(ep_b.as_slice()),
                Seed::from(a0_b.as_slice()),
                Seed::from(a1_b.as_slice()),
                Seed::from(vatab.as_slice()),
            ];
            let space = if asset_kind == ASSET_TOKEN_2022 && t22_mint_has_transfer_fee(&accounts[6]) {
                178usize
            } else {
                165usize
            };
            create_pda_account_safe(
                &accounts[0],
                &accounts[8],
                accounts[7].address(),
                space,
                &[Signer::from(&vata_seeds)],
            )?;
            spl_init_account3(&accounts[7], &accounts[8], &accounts[6], &va_key)?;
        } else {
            let _ = read_verified_token_balance(&accounts[8], &tok_prog_key, &mint_key, Some(&va_key), true)?;
        }
        canon_vault_key.copy_from_slice(accounts[8].address().as_ref());
    }

    let vb = [vault_bump];
    let v_seeds = [
        Seed::from(b"audren_avlt".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(a0_b.as_slice()),
        Seed::from(a1_b.as_slice()),
        Seed::from(vb.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[3], program_id, ASSET_VAULT_SIZE, &[Signer::from(&v_seeds)])?;

    let mut d = accounts[3].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_VAULT);
    d[8..12].copy_from_slice(&ep_b);
    d[12..16].copy_from_slice(&a0_b);
    d[16..20].copy_from_slice(&a1_b);
    d[20] = asset_kind;
    d[21] = decimals;
    d[22] = vault_bump;
    d[23] = va_bump;
    d[24] = guard_enabled;
    d[25] = allow_freezable;
    d[26] = vata_bump;
    d[32..64].copy_from_slice(&mint_key);
    d[64..96].copy_from_slice(&tok_prog_key);
    d[96..128].copy_from_slice(&canon_vault_key);
    d[128..136].copy_from_slice(&min_deposit.to_le_bytes());
    d[136..144].copy_from_slice(&guard_max_out.to_le_bytes());
    d[144..152].copy_from_slice(&guard_max_single.to_le_bytes());
    d[152..160].copy_from_slice(&guard_window.to_le_bytes());
    d[192..200].copy_from_slice(&vault_tvl_cap.to_le_bytes());
    // d[200..208] = tracked_tvl = 0
    d[208..240].copy_from_slice(&deposit_attester);
    Ok(())
}

/// `0x02` by the pool authority on a vault that a stranger registered first with the neutral defaults. Without this, one
/// permissionless `0x02` would keep a new vault free of its attester, cap and guard for a whole timelock.
///
/// It works only while the vault has every neutral default, so it can never loosen or replace limits that are in force.
/// While the vault holds funds, it accepts only the controls on NEW deposits (attester, TVL cap, minimum deposit). The
/// outflow guard limits exits of people who are already in, so it then goes through the timelock.
#[inline(never)]
fn set_first_custom_vault_config(vault: &mut AccountView, data: &[u8]) -> ProgramResult {
    if !vault.is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let mut d = vault.try_borrow_mut()?;
    let still_neutral = d[24] == 0
        && d[25] == 1
        && read_u64_le(&d, 128) == 1
        && is_all_zero(&d[136..160])
        && is_all_zero(&d[192..200])
        && is_all_zero(&d[208..240]);
    if !still_neutral {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let limits_exits = data[9] != 0 || data[10] != 1 || !is_all_zero(&data[19..43]);
    if limits_exits && read_u64_le(&d, 200) != 0 {
        return Err(ProgramError::Custom(ERR_TIMELOCK_NOT_READY));
    }
    d[24] = data[9]; // guard_enabled
    d[160..184].fill(0); // the guard was off, so an old flow window means nothing
    d[25] = data[10]; // allow_freezable
    d[128..136].copy_from_slice(&data[11..19]); // min_deposit
    d[136..160].copy_from_slice(&data[19..43]); // guard_max_outflow, guard_max_single, guard_window_slots
    d[192..200].copy_from_slice(&data[43..51]); // vault_tvl_cap
    d[208..240].copy_from_slice(&data[51..83]); // deposit_attester
    Ok(())
}

// =============================================================================
// 0x03 DepositMasp (1-TX today & with ML-DSA-44! Full u64 amounts, O(1) <= 1 Poseidon2 hash,
//   optional vault_tvl_cap & deposit_attester, pause-checked, sequential 55 B / dynamic DeFi / 1,166 B memos!):
//   data: [disc(1), flags(1), gross_amount(8), owner_pk(32), rho(32),
//          optional (view_tag(3) + sb55(55)) if bit 0,
//          optional (defi_nonce(12) + vt_dst(3) + mask_dst(16)) if bit 2 (mutually exclusive with bit 0),
//          optional xwing_mail(1,166) if bit 1]
//     flags: bit 0 = has_sb55, bit 1 = has_xwing_mail, bit 2 = has_defi_dst (MEMO_FLAG_DEFI_DST = 2 over post-fee net_credit)
//   accounts (SOL):     [depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, system_prog,
//                        leaf_page, (memo_page?), (ct_page?), (deposit_attester?)]
//   accounts (SPL/T22): [depositor, masp_pool, root_hist, pool_config, asset_vault, vault_auth, system_prog,
//                        user_ata, vault_ata, mint, token_prog, leaf_page, (memo_page?), (ct_page?), (deposit_attester?)]
// =============================================================================
#[inline(never)]
fn ix_deposit_masp(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const HDR: usize = 74;
    if data.len() < HDR || accounts.len() < 8 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[6])?;

    let flags = data[1];
    if (flags & !0x07) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let has_sb55 = (flags & 1) != 0;
    let has_xwing = (flags & 2) != 0;
    let has_defi_dst = (flags & 4) != 0;
    if has_sb55 && has_defi_dst {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let gross_amount = read_u64_le(data, 2);
    if gross_amount == 0 {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    let pk_b: [u8; 32] = data[10..42].try_into().unwrap();
    let rho_b: [u8; 32] = data[42..74].try_into().unwrap();
    if is_all_zero(&pk_b) || is_all_zero(&rho_b) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let owner_pk = digest_from_bytes(&pk_b).map_err(ProgramError::Custom)?;
    let rho = digest_from_bytes(&rho_b).map_err(ProgramError::Custom)?;

    let mut pos = HDR;
    let (vt_sb, sb55): ([u8; VIEW_TAG_BYTES], &[u8]) = if has_sb55 {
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
    let (defi_nonce, vt_defi, mask_defi): ([u8; 12], [u8; VIEW_TAG_BYTES], [u8; 16]) = if has_defi_dst {
        if data.len() < pos + 12 + VIEW_TAG_BYTES + 16 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let dn: [u8; 12] = data[pos..pos + 12].try_into().unwrap();
        let vt: [u8; VIEW_TAG_BYTES] = data[pos + 12..pos + 15].try_into().unwrap();
        let mk: [u8; 16] = data[pos + 15..pos + 31].try_into().unwrap();
        pos += 31;
        (dn, vt, mk)
    } else {
        ([0u8; 12], [0u8; VIEW_TAG_BYTES], [0u8; 16])
    };
    let mail_slice: &[u8] = if has_xwing {
        if data.len() < pos + STEALTH_XWING_MAIL_BYTES {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let s = &data[pos..pos + STEALTH_XWING_MAIL_BYTES];
        pos += STEALTH_XWING_MAIL_BYTES;
        s
    } else {
        &[]
    };
    if pos != data.len() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let epoch = {
        if !accounts[1].owned_by(program_id) || !accounts[2].owned_by(program_id) {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        let pd = accounts[1].try_borrow()?;
        if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let ep = read_u32_le(&pd, 8);
        let ep_b = ep.to_le_bytes();
        check_pda(program_id, &accounts[1], &[b"audren_masp", &ep_b, &[pd[12]]])?;
        check_pda(program_id, &accounts[2], &[b"audren_hist", &ep_b, &[pd[13]]])?;
        ep
    };
    let cfg = read_pool_config(program_id, &accounts[3], epoch)?;
    if cfg.paused != PAUSE_LIVE {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }
    if (has_sb55 || has_defi_dst || has_xwing) && !accounts[3].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    if !accounts[4].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let vm = read_asset_vault(program_id, &accounts[4], epoch)?;
    let ep_b = epoch.to_le_bytes();
    check_pda(
        program_id,
        &accounts[5],
        &[b"audren_vauth", &ep_b, &vm.asset_id[0].0.to_le_bytes(), &vm.asset_id[1].0.to_le_bytes(), &[vm.va_bump]],
    )?;

    // Optional per-vault deposit attester co-signature gate (`[0; 32]` = 100% permissionless!)
    let base_tail = if vm.asset_kind == ASSET_NATIVE_SOL { 7usize } else { 11usize };
    let att_idx = base_tail + 1 + usize::from(has_sb55 || has_defi_dst) + usize::from(has_xwing);
    require_deposit_attester(accounts, att_idx, &vm.deposit_attester)?;

    let (net_credit, mut cur) = if vm.asset_kind == ASSET_NATIVE_SOL {
        Transfer { from: &accounts[0], to: &accounts[5], lamports: gross_amount }.invoke()?;
        (gross_amount, 7usize)
    } else {
        if accounts.len() < 12 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        if accounts[8].address().as_ref() != vm.canon_vault_key
            || accounts[9].address().as_ref() != vm.mint_key
            || accounts[10].address().as_ref() != vm.tok_prog_key
        {
            return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
        }
        let before = read_verified_token_balance(&accounts[8], &vm.tok_prog_key, &vm.mint_key, None, false)?;
        spl_transfer_checked(&accounts[10], &accounts[7], &accounts[9], &accounts[8], &accounts[0], gross_amount, vm.decimals, &[])?;
        let after = read_verified_token_balance(&accounts[8], &vm.tok_prog_key, &vm.mint_key, None, false)?;
        let delta = after.checked_sub(before).ok_or(ProgramError::Custom(ERR_UNDER_CREDIT))?;
        (delta, 11usize)
    };

    if net_credit < vm.min_deposit_amount {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    record_vault_inflow_and_tvl(&mut accounts[4], net_credit, true)?;

    // Full 64-bit `amount_to_limbs` -> exact on-chain Poseidon2 note commitment!
    let (v0, v1, v2) = amount_to_limbs(net_credit);
    let cm = hash_note(&owner_pk, &rho, v0, v1, v2, vm.asset_id);
    let global_pos = {
        let (p_s, h_s) = accounts.split_at_mut(2);
        append_note_to_masp(&mut p_s[1], &mut h_s[0], cm)?
    };
    if accounts.len() <= cur || !accounts[cur].is_writable() {
        return Err(ProgramError::Custom(ERR_LEAF_PAGE));
    }
    append_leaf_to_page(program_id, &mut accounts[cur], epoch, global_pos, &cm)?;
    cur += 1;

    if has_sb55 {
        if accounts.len() <= cur || !accounts[cur].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let (left, right) = accounts.split_at_mut(cur);
        append_compact_memo(program_id, &mut left[3], &mut right[0], epoch, global_pos, MEMO_FLAG_DEPOSIT_SB, &vt_sb, sb55)?;
        cur += 1;
    } else if has_defi_dst {
        if accounts.len() <= cur || !accounts[cur].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let (left, right) = accounts.split_at_mut(cur);
        append_defi_dyn_memo(
            program_id, &mut left[3], &mut right[0], epoch, global_pos, false,
            &defi_nonce, &vt_defi, &mask_defi, net_credit, vm.asset_id,
        )?;
        cur += 1;
    }
    if has_xwing {
        if accounts.len() <= cur || !accounts[cur].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        let (left, right) = accounts.split_at_mut(cur);
        append_ciphertext_mail(program_id, &mut left[3], &mut right[0], epoch, global_pos, mail_slice)?;
    }
    Ok(())
}

// =============================================================================
// 0x06 RegisterStealthDir (registers/rotates Hybrid X-Wing `1,216 B` static address in-place!):
//   data: [disc(1), kem_mode(1 == 3), bump(1), owner_pk(32), xwing_pk(1,216)] = 1,251 B
//   accounts: [owner_signer, stealth_dir_pda, system_prog] (3)
// =============================================================================
#[inline(never)]
fn ix_register_stealth_dir(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 35 + XWING_PK_BYTES || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[2])?;

    let kem_mode = data[1];
    let bump = data[2];
    if kem_mode != KEM_MODE_XWING {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let pk_b: [u8; 32] = data[3..35].try_into().unwrap();
    let xwing_pk = &data[35..35 + XWING_PK_BYTES];
    if is_all_zero(&pk_b) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    validate_xwing_pk_onchain(xwing_pk)?;
    let _ = digest_from_bytes(&pk_b).map_err(ProgramError::Custom)?;
    let mut owner_key = [0u8; 32];
    owner_key.copy_from_slice(accounts[0].address().as_ref());
    check_canonical_pda(program_id, &accounts[1], &[b"audren_sdir", &owner_key], bump)?;

    if !accounts[1].owned_by(program_id) {
        let b = [bump];
        let seeds = [Seed::from(b"audren_sdir".as_slice()), Seed::from(owner_key.as_slice()), Seed::from(b.as_slice())];
        create_pda_account_safe(&accounts[0], &accounts[1], program_id, STEALTH_DIR_SIZE, &[Signer::from(&seeds)])?;
    }
    let mut d = accounts[1].try_borrow_mut()?;
    if d.len() != STEALTH_DIR_SIZE {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if d[0..8] == MAGIC_DIR && d[8..40] != owner_key {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_DIR);
    d[8..40].copy_from_slice(&owner_key);
    d[40..72].copy_from_slice(&pk_b);
    d[72] = kem_mode;
    d[73] = bump;
    d[STEALTH_DIR_HDR..STEALTH_DIR_HDR + XWING_PK_BYTES].copy_from_slice(xwing_pk);
    Ok(())
}

// =============================================================================
// 0x07 InitCiphertextPage (`9,600 B`, sequential `page_id <= active_ct_page + 2`, idempotent!)
//   Init form (10 B):    [disc(1), epoch(4), page_id(4), bump(1)]
//     accounts (4):      [payer (SW), pool_config (R), ct_page (W), system_prog (R)]
//   Catch-up form (11 B): [disc(1), epoch(4), page_id(4), bump(1), mode=1(1)]
//     accounts (3):      [payer (SW), pool_config (W), ct_page (R)]
// =============================================================================
#[inline(never)]
fn ix_init_ciphertext_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() == 11 {
        return ix_catch_up_ciphertext_page(program_id, accounts, data);
    }
    if data.len() != 10 || accounts.len() < 4 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[3])?;
    let epoch = read_u32_le(data, 1);
    let page_id = read_u32_le(data, 5);
    let bump = data[9];
    let cfg = read_pool_config(program_id, &accounts[1], epoch)?;
    if page_id > cfg.active_ct_page.saturating_add(2) {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_canonical_pda(program_id, &accounts[2], &[b"audren_ct", &ep_b, &pg_b], bump)?;
    if accounts[2].owned_by(program_id) {
        let d = accounts[2].try_borrow()?;
        if d.len() == CT_PAGE_SIZE && d[0..8] == MAGIC_CTP && read_u32_le(&d, 8) == epoch && read_u32_le(&d, 12) == page_id {
            return Ok(());
        }
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let b = [bump];
    let seeds = [
        Seed::from(b"audren_ct".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(pg_b.as_slice()),
        Seed::from(b.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[2], program_id, CT_PAGE_SIZE, &[Signer::from(&seeds)])?;
    let mut d = accounts[2].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_CTP);
    d[8..12].copy_from_slice(&ep_b);
    d[12..16].copy_from_slice(&pg_b);
    d[16..18].copy_from_slice(&(CT_PAGE_HDR as u16).to_le_bytes());
    d[20] = bump;
    Ok(())
}

#[inline(never)]
fn ix_catch_up_ciphertext_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data[10] != HISTORY_CATCH_UP_MODE || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[2].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let epoch = read_u32_le(data, 1);
    let page_id = read_u32_le(data, 5);
    let bump = data[9];
    let cfg = read_pool_config(program_id, &accounts[1], epoch)?;
    if page_id > cfg.active_ct_page {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_canonical_pda(program_id, &accounts[2], &[b"audren_ct", &ep_b, &pg_b], bump)?;

    let (auth_count, mut head) = {
        let cd = accounts[1].try_borrow()?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&cd[POOL_CFG_CT_HEAD_OFF..POOL_CFG_CT_HEAD_OFF + 32]);
        (read_u32_le(&cd, POOL_CFG_AUTH_CT_COUNT_OFF), h)
    };

    let d = accounts[2].try_borrow()?;
    if d.len() != CT_PAGE_SIZE || d[0..8] != MAGIC_CTP || read_u32_le(&d, 8) != epoch || d[20] != bump {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if read_u32_le(&d, 12) != page_id {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let write_off = read_u16_le(&d, 16) as usize;
    let count = read_u16_le(&d, 18) as usize;
    if count > CT_PAGE_CAP || write_off != CT_PAGE_HDR + count * CT_REC_TOTAL {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    if page_id < cfg.active_ct_page {
        if count != CT_PAGE_CAP {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
    } else if count >= CT_PAGE_CAP {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let base_ord = page_id
        .checked_mul(CT_PAGE_CAP as u32)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    let end_ord = base_ord
        .checked_add(count as u32)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    if auth_count < base_ord {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    if page_id == cfg.active_ct_page && auth_count > end_ord {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    for i in 0..count {
        let off = CT_PAGE_HDR + i * CT_REC_TOTAL;
        if read_u16_le(&d, off) as usize != STEALTH_XWING_MAIL_BYTES
            || d[off + 2] != 0
            || d[off + 3] != KEM_MODE_XWING
            || d[off + 11] != 0
            || d[off + 8..off + 11] != d[off + CT_REC_HDR + 1_120..off + CT_REC_HDR + 1_123]
        {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
    }
    if auth_count >= end_ord {
        return Ok(());
    }
    let start_idx = (auth_count - base_ord) as usize;
    for i in start_idx..count {
        let off = CT_PAGE_HDR + i * CT_REC_TOTAL;
        head = hash_history_step(
            DOM_MAIL_CHAIN,
            program_id,
            epoch,
            base_ord + i as u32,
            &head,
            &d[off..off + CT_REC_TOTAL],
        );
    }
    drop(d);
    let mut cd = accounts[1].try_borrow_mut()?;
    cd[POOL_CFG_CT_HEAD_OFF..POOL_CFG_CT_HEAD_OFF + 32].copy_from_slice(&head);
    cd[POOL_CFG_AUTH_CT_COUNT_OFF..POOL_CFG_AUTH_CT_COUNT_OFF + 4].copy_from_slice(&end_ord.to_le_bytes());
    cd[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
    Ok(())
}

// =============================================================================
// 0x08 InitCompactMemoPage (`8,256 B`, sequential `page_id <= active_memo_page + 2`, idempotent!)
//   Init form (10 B):    [disc(1), epoch(4), page_id(4), bump(1)]
//     accounts (4):      [payer (SW), pool_config (R), memo_page (W), system_prog (R)]
//   Catch-up form (11 B): [disc(1), epoch(4), page_id(4), bump(1), mode=1(1)]
//     accounts (3):      [payer (SW), pool_config (W), memo_page (R)]
// =============================================================================
#[inline(never)]
fn ix_init_compact_memo_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() == 11 {
        return ix_catch_up_compact_memo_page(program_id, accounts, data);
    }
    if data.len() != 10 || accounts.len() < 4 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[3])?;
    let epoch = read_u32_le(data, 1);
    let page_id = read_u32_le(data, 5);
    let bump = data[9];
    let cfg = read_pool_config(program_id, &accounts[1], epoch)?;
    if page_id > cfg.active_memo_page.saturating_add(2) {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_canonical_pda(program_id, &accounts[2], &[b"audren_memo", &ep_b, &pg_b], bump)?;
    if accounts[2].owned_by(program_id) {
        let d = accounts[2].try_borrow()?;
        if d.len() == COMPACT_MEMO_PAGE_SIZE && d[0..8] == MAGIC_CMP && read_u32_le(&d, 8) == epoch && read_u32_le(&d, 12) == page_id {
            return Ok(());
        }
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    let b = [bump];
    let seeds = [
        Seed::from(b"audren_memo".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(pg_b.as_slice()),
        Seed::from(b.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[2], program_id, COMPACT_MEMO_PAGE_SIZE, &[Signer::from(&seeds)])?;
    let mut d = accounts[2].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_CMP);
    d[8..12].copy_from_slice(&ep_b);
    d[12..16].copy_from_slice(&pg_b);
    d[18] = bump;
    Ok(())
}

#[inline(never)]
fn ix_catch_up_compact_memo_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data[10] != HISTORY_CATCH_UP_MODE || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[2].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    let epoch = read_u32_le(data, 1);
    let page_id = read_u32_le(data, 5);
    let bump = data[9];
    let cfg = read_pool_config(program_id, &accounts[1], epoch)?;
    if page_id > cfg.active_memo_page {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_canonical_pda(program_id, &accounts[2], &[b"audren_memo", &ep_b, &pg_b], bump)?;

    let (auth_count, mut head) = {
        let cd = accounts[1].try_borrow()?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&cd[POOL_CFG_MEMO_HEAD_OFF..POOL_CFG_MEMO_HEAD_OFF + 32]);
        (read_u32_le(&cd, POOL_CFG_AUTH_MEMO_COUNT_OFF), h)
    };

    let d = accounts[2].try_borrow()?;
    if d.len() != COMPACT_MEMO_PAGE_SIZE || d[0..8] != MAGIC_CMP || read_u32_le(&d, 8) != epoch || d[18] != bump {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    }
    if read_u32_le(&d, 12) != page_id {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let count = read_u16_le(&d, 16) as usize;
    if count > COMPACT_MEMO_CAP {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    if page_id < cfg.active_memo_page {
        if count != COMPACT_MEMO_CAP {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
    } else if count >= COMPACT_MEMO_CAP {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    let base_ord = page_id
        .checked_mul(COMPACT_MEMO_CAP as u32)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    let end_ord = base_ord
        .checked_add(count as u32)
        .ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;
    if auth_count < base_ord {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    if page_id == cfg.active_memo_page && auth_count > end_ord {
        return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
    }
    for i in 0..count {
        let off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
        if d[off] != 0 || d[off + 5] > MEMO_FLAG_CONTACT_CH {
            return Err(ProgramError::Custom(ERR_BAD_MEMO_PAGE));
        }
    }
    if auth_count >= end_ord {
        return Ok(());
    }
    let start_idx = (auth_count - base_ord) as usize;
    for i in start_idx..count {
        let off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
        head = hash_history_step(
            DOM_MEMO_CHAIN,
            program_id,
            epoch,
            base_ord + i as u32,
            &head,
            &d[off..off + COMPACT_MEMO_ENTRY],
        );
    }
    drop(d);
    let mut cd = accounts[1].try_borrow_mut()?;
    cd[POOL_CFG_MEMO_HEAD_OFF..POOL_CFG_MEMO_HEAD_OFF + 32].copy_from_slice(&head);
    cd[POOL_CFG_AUTH_MEMO_COUNT_OFF..POOL_CFG_AUTH_MEMO_COUNT_OFF + 4].copy_from_slice(&end_ord.to_le_bytes());
    cd[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
    Ok(())
}

// =============================================================================
// 0x0B InitLeafPage (`8,256 B` = 256 commitments/page — idempotent!):
//   data: [disc(1), epoch(4), page_id(4), bump(1)] = 10 B
//   accounts: [payer, leaf_page, system_prog] (3)
// =============================================================================
#[inline(never)]
fn ix_init_leaf_page(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 10 || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[2])?;
    let epoch = read_u32_le(data, 1);
    let page_id = read_u32_le(data, 5);
    let bump = data[9];
    let ep_b = epoch.to_le_bytes();
    let pg_b = page_id.to_le_bytes();
    check_canonical_pda(program_id, &accounts[1], &[b"audren_leaf", &ep_b, &pg_b], bump)?;
    if accounts[1].owned_by(program_id) {
        let d = accounts[1].try_borrow()?;
        if d.len() == LEAF_PAGE_SIZE
            && d[0..8] == MAGIC_LEAF
            && read_u32_le(&d, 8) == epoch
            && read_u32_le(&d, 12) == page_id
        {
            return Ok(());
        }
        return Err(ProgramError::Custom(ERR_LEAF_PAGE));
    }
    let b = [bump];
    let seeds = [
        Seed::from(b"audren_leaf".as_slice()),
        Seed::from(ep_b.as_slice()),
        Seed::from(pg_b.as_slice()),
        Seed::from(b.as_slice()),
    ];
    create_pda_account_safe(&accounts[0], &accounts[1], program_id, LEAF_PAGE_SIZE, &[Signer::from(&seeds)])?;
    let mut d = accounts[1].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_LEAF);
    d[8..12].copy_from_slice(&ep_b);
    d[12..16].copy_from_slice(&pg_b);
    d[18] = bump;
    Ok(())
}

// =============================================================================
// 0x09 WriteProofChunk (uploads <= 10,240 B chunk into `ProofBuf` PDA):
//   data: [disc(1), nonce(8), bump(1), offset(2), total_len(2), chunk(...)]
//   accounts: [authority_signer, proof_buf, system_prog] (3)
// =============================================================================
#[inline(never)]
fn ix_write_proof_chunk(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() < 14 || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[2])?;
    let nonce_b = &data[1..9];
    let bump = data[9];
    let offset = read_u16_le(data, 10) as usize;
    let total_len = read_u16_le(data, 12) as usize;
    let chunk = &data[14..];
    if total_len == 0 || total_len > PROOF_ASM_CAP || offset + chunk.len() > total_len {
        return Err(ProgramError::Custom(ERR_BAD_PROOF_LEN));
    }
    let mut auth_key = [0u8; 32];
    auth_key.copy_from_slice(accounts[0].address().as_ref());
    check_canonical_pda(program_id, &accounts[1], &[b"audren_pbuf", &auth_key, nonce_b], bump)?;

    let req_space = PROOF_BUF_HDR + total_len;
    if !accounts[1].owned_by(program_id) {
        let init_space = req_space.min(10_240);
        let b = [bump];
        let seeds = [
            Seed::from(b"audren_pbuf".as_slice()),
            Seed::from(auth_key.as_slice()),
            Seed::from(nonce_b),
            Seed::from(b.as_slice()),
        ];
        create_pda_account_safe(&accounts[0], &accounts[1], program_id, init_space, &[Signer::from(&seeds)])?;
        let mut d = accounts[1].try_borrow_mut()?;
        d[0..8].copy_from_slice(&MAGIC_PRF);
        d[8..40].copy_from_slice(&auth_key);
        d[40..42].copy_from_slice(&(total_len as u16).to_le_bytes());
    } else if accounts[1].data_len() < req_space {
        let new_space = (accounts[1].data_len() + 10_240).min(req_space);
        let rent_needed = Rent::get()?.try_minimum_balance(new_space)?;
        if accounts[1].lamports() < rent_needed {
            Transfer {
                from: &accounts[0],
                to: &accounts[1],
                lamports: rent_needed - accounts[1].lamports(),
            }
            .invoke()?;
        }
        accounts[1].resize(new_space)?;
    }
    let mut d = accounts[1].try_borrow_mut()?;
    if d.len() < PROOF_BUF_HDR + offset + chunk.len()
        || d[0..8] != MAGIC_PRF
        || d[8..40] != auth_key
        || read_u16_le(&d, 40) as usize != total_len
    {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    d[PROOF_BUF_HDR + offset..PROOF_BUF_HDR + offset + chunk.len()].copy_from_slice(chunk);
    Ok(())
}

// =============================================================================
// 0x0A CloseProofBuf:
//   data: [disc(1)]
//   accounts: [authority_signer, proof_buf] (2)
// =============================================================================
#[inline(never)]
fn ix_close_proof_buf(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 || accounts.len() < 2 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }
    {
        let d = accounts[1].try_borrow()?;
        if d.len() < PROOF_BUF_HDR || d[0..8] != MAGIC_PRF || &d[8..40] != accounts[0].address().as_ref() {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
    }
    let (a0, a1) = accounts.split_at_mut(1);
    close_program_account(&mut a1[0], &mut a0[0])
}

// =============================================================================
// 0x10 AdminControl (Emergency Pause + Selective Timelock + 2-Step Authority Transfer):
//   accounts: [signer, pool_config (wr), (asset_vault (wr) for execute sub=4)]
//   data:
//     action=0 (Instant Pause ONLY; guardian capped at PAUSE_SOFT, authority can PAUSE_HARD):
//       [0x10, 0, epoch(4), new_paused(1)] = 7 B
//     action=1 (Schedule Timelock, authority ONLY):
//       [0x10, 1, epoch(4), action_hash(32)] = 38 B
//     action=2 (Execute Timelock within [eta, eta + TIMELOCK_GRACE_SLOTS], authority ONLY):
//       [0x10, 2, epoch(4), sub(1), payload(...)]
//         sub=0: payload=[new_paused(1)]
//         sub=1: payload=[min_ckpt_interval_slots(8)]
//         sub=2: payload=[new_guardian(32)]
//         sub=3: payload=[new_pending_authority(32)] (`[0; 32]` clears pending transfer!)
//         sub=4: payload=[vault_addr(32), guard_enabled(1), min_deposit(8), max_out(8), max_single(8),
//                         win_slots(8), vault_tvl_cap(8), deposit_attester(32)] (105 B) + accounts[2]=vault
//     action=3 (Accept Authority, pending_authority ONLY):
//       [0x10, 3, epoch(4)] = 6 B
//     action=4 (Cancel Pending Timelock, authority ONLY!):
//       [0x10, 4, epoch(4)] = 6 B
// =============================================================================
#[inline(never)]
fn ix_admin_control(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() < 6 || accounts.len() < 2 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() || !accounts[1].is_writable() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let action = data[1];
    let epoch = read_u32_le(data, 2);
    let cfg = read_pool_config(program_id, &accounts[1], epoch)?;
    let caller: [u8; 32] = accounts[0].address().as_ref().try_into().unwrap();
    let is_auth = caller == cfg.authority;
    let is_guard = caller == cfg.guardian;

    match action {
        0 => {
            // Instant emergency pause ONLY (never loosens!)
            // Guardian is capped at `PAUSE_SOFT` (cannot HardPause/freeze exits!).
            if data.len() != 7 || (!is_auth && !is_guard) {
                return Err(ProgramError::Custom(if !is_auth && !is_guard { ERR_UNAUTHORIZED } else { ERR_BAD_IX }));
            }
            let new_paused = data[6];
            if new_paused > PAUSE_HARD || new_paused < cfg.paused {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            if !is_auth && new_paused > PAUSE_SOFT {
                return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
            }
            let mut cd = accounts[1].try_borrow_mut()?;
            cd[13] = new_paused;
            Ok(())
        }
        1 => {
            // Schedule timelocked governance action (authority ONLY)
            if data.len() != 38 || !is_auth {
                return Err(ProgramError::Custom(if !is_auth { ERR_UNAUTHORIZED } else { ERR_BAD_IX }));
            }
            let act_hash = &data[6..38];
            if is_all_zero(act_hash) {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            let now_slot = Clock::get()?.slot;
            let mut cd = accounts[1].try_borrow_mut()?;
            let delay = read_u64_le(&cd, 16);
            let eta = now_slot.saturating_add(delay);
            cd[24..32].copy_from_slice(&eta.to_le_bytes());
            cd[128..160].copy_from_slice(act_hash);
            Ok(())
        }
        2 => {
            // Execute timelocked action within `[eta, eta + TIMELOCK_GRACE_SLOTS]` (authority ONLY)
            if data.len() < 7 || !is_auth {
                return Err(ProgramError::Custom(if !is_auth { ERR_UNAUTHORIZED } else { ERR_BAD_IX }));
            }
            let sub_payload = &data[6..];
            let sub = sub_payload[0];
            let payload = &sub_payload[1..];
            let now_slot = Clock::get()?.slot;
            let expected_hash = SolSha256.hash_slices(&[b"AUDR-TL|", &epoch.to_le_bytes(), sub_payload]);
            {
                let cd = accounts[1].try_borrow()?;
                let eta = read_u64_le(&cd, 24);
                let pending_hash = &cd[128..160];
                if is_all_zero(pending_hash) || pending_hash != expected_hash {
                    return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
                }
                if now_slot < eta {
                    return Err(ProgramError::Custom(ERR_TIMELOCK_NOT_READY));
                }
                if now_slot > eta.saturating_add(TIMELOCK_GRACE_SLOTS) {
                    return Err(ProgramError::Custom(ERR_TIMELOCK_EXPIRED));
                }
            }
            match sub {
                0 => {
                    if payload.len() != 1 || payload[0] > PAUSE_HARD {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let mut cd = accounts[1].try_borrow_mut()?;
                    cd[13] = payload[0];
                    cd[24..32].fill(0);
                    cd[128..160].fill(0);
                }
                1 => {
                    if payload.len() != 8 {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let new_interval = read_u64_le(payload, 0);
                    if new_interval == 0 || new_interval > SLOTS_PER_DAY {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let mut cd = accounts[1].try_borrow_mut()?;
                    cd[168..176].copy_from_slice(&new_interval.to_le_bytes());
                    cd[24..32].fill(0);
                    cd[128..160].fill(0);
                }
                2 => {
                    if payload.len() != 32 || is_all_zero(payload) {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let mut cd = accounts[1].try_borrow_mut()?;
                    cd[64..96].copy_from_slice(payload);
                    cd[24..32].fill(0);
                    cd[128..160].fill(0);
                }
                3 => {
                    // `[0; 32]` is permitted here to cancel a previously staged `pending_authority`!
                    if payload.len() != 32 {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let mut cd = accounts[1].try_borrow_mut()?;
                    cd[96..128].copy_from_slice(payload);
                    cd[24..32].fill(0);
                    cd[128..160].fill(0);
                }
                4 => {
                    if payload.len() != 105 || accounts.len() < 3 || !accounts[2].is_writable() {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    if accounts[2].address().as_ref() != &payload[0..32] {
                        return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
                    }
                    let ge = payload[32];
                    let min_dep = read_u64_le(payload, 33);
                    let max_out = read_u64_le(payload, 41);
                    let max_s = read_u64_le(payload, 49);
                    let win = read_u64_le(payload, 57);
                    let tvl_cap = read_u64_le(payload, 65);
                    let attester = &payload[73..105];
                    if ge > 1 || min_dep == 0 {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    if ge == 1
                        && (win == 0
                            || win > MAX_GUARD_SLOTS
                            || max_s < MIN_GUARD_SINGLE
                            || max_out < max_s
                            || max_out > MAX_GUARD_NET_OUTFLOW)
                    {
                        return Err(ProgramError::Custom(ERR_BAD_IX));
                    }
                    let _ = read_asset_vault(program_id, &accounts[2], epoch)?;
                    {
                        let mut v = accounts[2].try_borrow_mut()?;
                        if v[24] == 0 && ge == 1 {
                            // A window left from before the guard was turned off would add its old inflow to the limit.
                            v[160..184].fill(0);
                        }
                        v[24] = ge;
                        v[128..136].copy_from_slice(&min_dep.to_le_bytes());
                        v[136..144].copy_from_slice(&max_out.to_le_bytes());
                        v[144..152].copy_from_slice(&max_s.to_le_bytes());
                        v[152..160].copy_from_slice(&win.to_le_bytes());
                        v[192..200].copy_from_slice(&tvl_cap.to_le_bytes());
                        v[208..240].copy_from_slice(attester);
                    }
                    let mut cd = accounts[1].try_borrow_mut()?;
                    cd[24..32].fill(0);
                    cd[128..160].fill(0);
                }
                _ => return Err(ProgramError::Custom(ERR_BAD_IX)),
            }
            Ok(())
        }
        3 => {
            // 2-step Authority Acceptance (pending_authority signer ONLY!)
            if data.len() != 6 {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            let mut cd = accounts[1].try_borrow_mut()?;
            if is_all_zero(&cd[96..128]) || cd[96..128] != caller {
                return Err(ProgramError::Custom(ERR_UNAUTHORIZED));
            }
            let mut new_auth = [0u8; 32];
            new_auth.copy_from_slice(&cd[96..128]);
            cd[32..64].copy_from_slice(&new_auth);
            cd[96..128].fill(0);
            Ok(())
        }
        4 => {
            // Cancel pending timelock is strictly `authority` ONLY (guardian CANNOT block unpause/rotation!)
            if data.len() != 6 || !is_auth {
                return Err(ProgramError::Custom(if !is_auth { ERR_UNAUTHORIZED } else { ERR_BAD_IX }));
            }
            let mut cd = accounts[1].try_borrow_mut()?;
            cd[24..32].fill(0);
            cd[128..160].fill(0);
            Ok(())
        }
        _ => Err(ProgramError::Custom(ERR_BAD_IX)),
    }
}

#[inline(always)]
fn validate_xwing_pk_onchain(xwing_pk: &[u8]) -> ProgramResult {
    if xwing_pk.len() != XWING_PK_BYTES {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    // Authoritative FIPS 203 §7.2 `EncapsulationKeyCheck` over all 384 3-byte groups (768 packed 12-bit
    // coefficients `< 3329` in `xwing_pk[0..1152]`), combined in one pass with Audren's whole-key nonzero policy.
    let mut nonzero: u16 = 0;
    let mut i = 0usize;
    while i < 1_152 {
        let x = xwing_pk[i];
        let y = xwing_pk[i + 1];
        let z = xwing_pk[i + 2];
        let a = (x as u16) | (((y & 0x0f) as u16) << 8);
        let b = ((y >> 4) as u16) | ((z as u16) << 4);
        if a >= 3329 || b >= 3329 {
            return Err(ProgramError::Custom(ERR_BAD_NOTE));
        }
        nonzero |= a | b;
        i += 3;
    }
    if nonzero == 0 && is_all_zero(&xwing_pk[1_152..XWING_PK_BYTES]) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    Ok(())
}

// =============================================================================
// 0x16 PinCheckpoint (Permissionless time-spaced 1.6 KB Active-Peaks Pin):
//   data: [0x16] (1 B)
//   accounts: [masp_pool (ro), pool_config (ro), ckpt_ring (wr)] (3)
// =============================================================================
#[inline(never)]
fn ix_pin_checkpoint(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 1 || accounts.len() < 3 || !accounts[2].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let (left, right) = accounts.split_at_mut(2);
    let _ = pin_checkpoint_ring(program_id, &left[0], &left[1], &mut right[0])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_coeff12(pk: &mut [u8], idx: usize, val: u16) {
        let pair = idx / 2;
        let off = pair * 3;
        if idx % 2 == 0 {
            pk[off] = (val & 0xff) as u8;
            pk[off + 1] = (pk[off + 1] & 0xf0) | (((val >> 8) & 0x0f) as u8);
        } else {
            pk[off + 1] = (pk[off + 1] & 0x0f) | (((val & 0x0f) as u8) << 4);
            pk[off + 2] = ((val >> 4) & 0xff) as u8;
        }
    }

    #[test]
    fn fips203_0x06_all_768_boundaries_and_zero_panic_fuzz() {
        // 1. All-zero rejected (`ERR_BAD_NOTE`)
        assert_eq!(
            validate_xwing_pk_onchain(&[0u8; XWING_PK_BYTES]),
            Err(ProgramError::Custom(ERR_BAD_NOTE))
        );
        // 2. Nonzero only in rho/x25519 tail accepted
        let mut tail_nz = [0u8; XWING_PK_BYTES];
        tail_nz[XWING_PK_BYTES - 1] = 1;
        assert_eq!(validate_xwing_pk_onchain(&tail_nz), Ok(()));
        // 3. Every single one of 768 packed 12-bit coefficient positions: 3328 accepted, 3329 rejected!
        for idx in 0..768 {
            let mut pk = [0u8; XWING_PK_BYTES];
            set_coeff12(&mut pk, idx, 3328);
            assert_eq!(validate_xwing_pk_onchain(&pk), Ok(()), "coeff {idx}=3328 must pass");
            set_coeff12(&mut pk, idx, 3329);
            assert_eq!(
                validate_xwing_pk_onchain(&pk),
                Err(ProgramError::Custom(ERR_BAD_NOTE)),
                "coeff {idx}=3329 must reject with ERR_BAD_NOTE"
            );
            set_coeff12(&mut pk, idx, 4095);
            assert_eq!(
                validate_xwing_pk_onchain(&pk),
                Err(ProgramError::Custom(ERR_BAD_NOTE)),
                "coeff {idx}=4095 must reject"
            );
        }
        // 4. Zero-panic fuzz across arbitrary lengths and random bytes for 0x06 and PoolConfig history parser
        let mut seed = 0x5151_9090_DEAD_BEEFu64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for i in 0..512 {
            let len = if i % 4 == 0 { XWING_PK_BYTES } else { (next_u64() as usize) % 1400 };
            let mut buf = std::vec![0u8; len];
            for b in &mut buf {
                *b = (next_u64() & 0xff) as u8;
            }
            let _ = validate_xwing_pk_onchain(&buf);

            let mut cfg = [0u8; POOL_CONFIG_SIZE];
            cfg[0..8].copy_from_slice(&MAGIC_CFG);
            for b in &mut cfg[POOL_CFG_MEMO_HEAD_OFF..POOL_CONFIG_SIZE] {
                *b = (next_u64() & 0xff) as u8;
            }
            let _ = validate_pool_config_history(&cfg);
        }
        // 5. PoolConfig history invariants: v0 zero ok, v0 nonzero err, v1 zero ok, v1 bad tail err, v2 err
        let mut cfg = [0u8; POOL_CONFIG_SIZE];
        cfg[0..8].copy_from_slice(&MAGIC_CFG);
        assert_eq!(validate_pool_config_history(&cfg), Ok(0));
        cfg[POOL_CFG_MEMO_HEAD_OFF] = 1;
        assert_eq!(validate_pool_config_history(&cfg), Err(ProgramError::Custom(ERR_BAD_MAGIC)));
        cfg[POOL_CFG_MEMO_HEAD_OFF] = 0;
        cfg[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
        assert_eq!(validate_pool_config_history(&cfg), Ok(POOL_CFG_AUTH_VERSION_V1));
        cfg[POOL_CFG_MEMO_HEAD_OFF] = 1; // count=0 with nonzero head -> reject
        assert_eq!(validate_pool_config_history(&cfg), Err(ProgramError::Custom(ERR_BAD_MAGIC)));
        cfg[POOL_CFG_AUTH_MEMO_COUNT_OFF..POOL_CFG_AUTH_MEMO_COUNT_OFF + 4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(validate_pool_config_history(&cfg), Ok(POOL_CFG_AUTH_VERSION_V1));
        cfg[POOL_CONFIG_SIZE - 1] = 1; // nonzero reserved tail -> reject
        assert_eq!(validate_pool_config_history(&cfg), Err(ProgramError::Custom(ERR_BAD_MAGIC)));
        cfg[POOL_CONFIG_SIZE - 1] = 0;
        cfg[POOL_CFG_AUTH_VERSION_OFF] = 2; // unsupported version -> reject
        assert_eq!(validate_pool_config_history(&cfg), Err(ProgramError::Custom(ERR_BAD_MAGIC)));
    }
}
