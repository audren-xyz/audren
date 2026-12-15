//! Unified SPL + Token-2022 TLV safety checks, `TransferChecked + TransferHook` CPI forwarding,
//! pre-funding & aliasing-immune Atomic Native SOL Unwrap, `VaultGuard` enforcement, and Router CPI arena.

use core::mem::MaybeUninit;

use audren_core::{
    ASSOCIATED_TOKEN_PROGRAM_ID, AudrenError, GUARD_LEN, MAGIC_GUARD, SEED_GUARD, SEED_SOL_SINK,
    SEED_UNWRAP, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
    VAULT_GUARD_WINDOW_SLOTS, WSOL_MINT,
};
use pinocchio::{
    cpi::{invoke_signed, invoke_signed_unchecked, CpiAccount, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer as SysTransfer};

use crate::{cerr, heap_router_arena, MAX_ROUTER_ACCOUNTS};

pub const SPL_TOKEN_ID: Address = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
pub const TOKEN_2022_ID: Address = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
pub const ASSOCIATED_TOKEN_ID: Address = Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID);
pub const SYSTEM_ID: Address = Address::new_from_array(SYSTEM_PROGRAM_ID);
pub const ELGAMAL_REGISTRY_ID: Address = Address::new_from_array([
    12, 184, 16, 201, 74, 212, 20, 57, 125, 55, 208, 88, 129, 56, 211, 35,
    48, 96, 11, 133, 222, 160, 27, 240, 182, 170, 170, 92, 214, 58, 166, 135,
]);

const SPL_MINT_LEN: usize = 82;
const SPL_ACC_LEN: usize = 165;
const SPL_MULTI_LEN: usize = 355;
const T22_TYPE_MINT: u8 = 1;
const T22_TYPE_ACC: u8 = 2;
const T22_EXT_CONF_ACC: u16 = 5;
const T22_EXT_MEMO_TX: u16 = 8;
const T22_EXT_CPI_GUARD: u16 = 11;
const T22_EXT_PERM_DEL: u16 = 12;
const T22_EXT_HOOK: u16 = 14;
const TOKEN_IX_INIT_ACCOUNT3: u8 = 18;
const TOKEN_IX_CLOSE_ACCOUNT: u8 = 9;
const TOKEN_IX_TRANSFER_CHECKED: u8 = 12;
const TOKEN_IX_SYNC_NATIVE: u8 = 17;
const MAX_HOOK_ACCS: usize = 20;

#[inline(always)]
pub fn is_supported_token_prog(addr: &Address) -> bool {
    addr == &SPL_TOKEN_ID || addr == &TOKEN_2022_ID
}

/// Pre-funding-immune PDA creation (immune to lamport dusting griefing!).
#[inline(never)]
pub fn create_pda_safe<'a>(
    payer: &'a AccountView,
    pda: &'a AccountView,
    space: usize,
    owner: &Address,
    seeds: &[Seed<'_>],
) -> ProgramResult {
    if !pda.owned_by(&SYSTEM_ID) || pda.data_len() != 0 {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let req = Rent::get()?.try_minimum_balance(space)?.max(1);
    let pre = pda.lamports();
    if pre == 0 {
        CreateAccount { from: payer, to: pda, lamports: req, space: space as u64, owner }
            .invoke_signed(&[Signer::from(seeds)])
    } else {
        let def = req.saturating_sub(pre);
        if def > 0 {
            SysTransfer { from: payer, to: pda, lamports: def }.invoke()?;
        }
        if space > 0 {
            Allocate { account: pda, space: space as u64 }.invoke_signed(&[Signer::from(seeds)])?;
        }
        Assign { account: pda, owner }.invoke_signed(&[Signer::from(seeds)])
    }
}

#[inline(never)]
pub fn close_account(acc: &mut AccountView, dst: &mut AccountView) -> ProgramResult {
    if acc.address() == dst.address() {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let lam = acc.lamports();
    acc.set_lamports(0);
    dst.set_lamports(dst.lamports().checked_add(lam).ok_or(cerr(AudrenError::InvalidAccountOrData))?);
    acc.close()
}

#[derive(Clone, Copy)]
pub struct MintInfo {
    pub decimals: u8,
    pub has_permanent_delegate: bool,
}

#[inline(never)]
pub fn load_mint_info(mint: &AccountView, token_prog: &Address) -> Result<MintInfo, ProgramError> {
    if !is_supported_token_prog(token_prog) || !mint.owned_by(token_prog) {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let md = mint.try_borrow()?;
    let len = md.len();
    let valid = len == SPL_MINT_LEN
        || (token_prog == &TOKEN_2022_ID
            && len > SPL_ACC_LEN
            && len != SPL_MULTI_LEN
            && md[SPL_ACC_LEN] == T22_TYPE_MINT);
    if !valid || md[45] != 1 {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let decimals = md[44];
    let mut has_permanent_delegate = false;
    if len > SPL_ACC_LEN + 1 {
        let tlv = &md[SPL_ACC_LEN + 1..];
        let mut pos = 0usize;
        while pos + 4 <= tlv.len() {
            let et = u16::from_le_bytes([tlv[pos], tlv[pos + 1]]);
            if et == 0 {
                break;
            }
            let el = u16::from_le_bytes([tlv[pos + 2], tlv[pos + 3]]) as usize;
            let vs = pos + 4;
            let ve = vs.saturating_add(el);
            if ve > tlv.len() {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
            if et == T22_EXT_HOOK {
                if el < 64 {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
            } else if et == T22_EXT_PERM_DEL {
                if el < 32 {
                    return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
                }
                if tlv[vs..vs + 32] != [0u8; 32] {
                    has_permanent_delegate = true;
                }
            }
            pos = ve;
        }
    }
    Ok(MintInfo { decimals, has_permanent_delegate })
}

pub struct TokAccSnap {
    pub mint: [u8; 32],
    pub owner: [u8; 32],
    pub amount: u64,
    pub is_frozen: bool,
    pub has_delegate: bool,
    pub has_close_auth: bool,
    pub has_restrictive_ext: bool,
}

#[inline(never)]
pub fn read_tok_acc_secure(acc: &AccountView, token_prog: &Address) -> Result<TokAccSnap, ProgramError> {
    if !is_supported_token_prog(token_prog) || !acc.owned_by(token_prog) {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let d = acc.try_borrow()?;
    let len = d.len();
    let valid = (len == SPL_ACC_LEN
        || (token_prog == &TOKEN_2022_ID
            && len > SPL_ACC_LEN
            && len != SPL_MULTI_LEN
            && d[SPL_ACC_LEN] == T22_TYPE_ACC))
        && (d[108] == 1 || d[108] == 2);
    if !valid {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let has_delegate = match &d[72..76] {
        [0, 0, 0, 0] => false,
        [1, 0, 0, 0] => true,
        _ => return Err(cerr(AudrenError::UnsupportedMintOrAliasing)),
    };
    let has_close_auth = match &d[129..133] {
        [0, 0, 0, 0] => false,
        [1, 0, 0, 0] => true,
        _ => return Err(cerr(AudrenError::UnsupportedMintOrAliasing)),
    };
    let mut has_restrictive_ext = false;
    if token_prog == &TOKEN_2022_ID && len > SPL_ACC_LEN + 1 {
        let tlv = &d[SPL_ACC_LEN + 1..];
        let mut pos = 0usize;
        while pos + 4 <= tlv.len() {
            let et = u16::from_le_bytes([tlv[pos], tlv[pos + 1]]);
            if et == 0 {
                break;
            }
            let el = u16::from_le_bytes([tlv[pos + 2], tlv[pos + 3]]) as usize;
            let vs = pos + 4;
            let ve = vs.saturating_add(el);
            if ve > tlv.len() {
                has_restrictive_ext = true;
                break;
            }
            if et == T22_EXT_CONF_ACC || ((et == T22_EXT_MEMO_TX || et == T22_EXT_CPI_GUARD) && (el < 1 || tlv[vs] != 0)) {
                has_restrictive_ext = true;
                break;
            }
            pos = ve;
        }
    }
    Ok(TokAccSnap {
        mint: d[0..32].try_into().unwrap(),
        owner: d[32..64].try_into().unwrap(),
        amount: u64::from_le_bytes(d[64..72].try_into().unwrap()),
        is_frozen: d[108] == 2,
        has_delegate,
        has_close_auth,
        has_restrictive_ext,
    })
}

#[inline(never)]
pub fn validate_tok_acc(
    acc: &AccountView,
    token_prog: &Address,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
    strict: bool,
) -> Result<u64, ProgramError> {
    let s = read_tok_acc_secure(acc, token_prog)?;
    if &s.mint != expected_mint || &s.owner != expected_owner || s.is_frozen {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    if strict && (s.has_delegate || s.has_close_auth || s.has_restrictive_ext) {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    Ok(s.amount)
}

#[inline(never)]
pub fn validate_canonical_ata(
    acc: &AccountView,
    token_prog: &Address,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
    strict: bool,
) -> Result<u64, ProgramError> {
    let (exp_ata, _) = Address::find_program_address(
        &[expected_owner, token_prog.as_ref(), expected_mint],
        &ASSOCIATED_TOKEN_ID,
    );
    if acc.address() != &exp_ata {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    validate_tok_acc(acc, token_prog, expected_mint, expected_owner, strict)
}

#[inline(never)]
pub fn spl_sync_native(token_prog: &AccountView, account: &AccountView) -> ProgramResult {
    let metas = [InstructionAccount::writable(account.address())];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &[TOKEN_IX_SYNC_NATIVE] };
    invoke_signed(&ix, &[account], &[])
}

#[inline(never)]
pub fn spl_init_account3(
    token_prog: &AccountView,
    account: &AccountView,
    mint: &AccountView,
    owner: &Address,
) -> ProgramResult {
    let mut data = [0u8; 33];
    data[0] = TOKEN_IX_INIT_ACCOUNT3;
    data[1..33].copy_from_slice(owner.as_ref());
    let metas = [
        InstructionAccount::writable(account.address()),
        InstructionAccount::readonly(mint.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &data };
    invoke_signed(&ix, &[account, mint], &[])
}

#[inline(never)]
pub fn spl_close_account(
    token_prog: &AccountView,
    account: &AccountView,
    dest: &AccountView,
    authority: &AccountView,
    signers: &[Signer],
) -> ProgramResult {
    let metas = [
        InstructionAccount::writable(account.address()),
        InstructionAccount::writable(dest.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &[TOKEN_IX_CLOSE_ACCOUNT] };
    invoke_signed(&ix, &[account, dest, authority], signers)
}

#[inline(never)]
pub fn spl_transfer(
    token_prog: &AccountView,
    src: &AccountView,
    dst: &AccountView,
    auth: &AccountView,
    amount: u64,
    signers: &[Signer],
) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    let mut data = [0u8; 9];
    data[0] = 3;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    let metas = [
        InstructionAccount::writable(src.address()),
        InstructionAccount::writable(dst.address()),
        InstructionAccount::readonly_signer(auth.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &data };
    invoke_signed(&ix, &[src, dst, auth], signers)
}

/// Unified SPL + Token-2022 `TransferChecked` with strict hook extra-account filtering (no signer escalation).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn spl_transfer_checked_hook<'a>(
    program_id: &Address,
    token_prog: &'a AccountView,
    src: &'a AccountView,
    mint: &'a AccountView,
    dst: &'a AccountView,
    auth: &'a AccountView,
    amount: u64,
    decimals: u8,
    hook_accs: &'a [AccountView],
    blocked: &[&Address],
    signers: &[Signer],
) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    let mut ix_data = [0u8; 10];
    ix_data[0] = TOKEN_IX_TRANSFER_CHECKED;
    ix_data[1..9].copy_from_slice(&amount.to_le_bytes());
    ix_data[9] = decimals;
    let mut metas = [const { MaybeUninit::<InstructionAccount<'a>>::uninit() }; MAX_HOOK_ACCS];
    let mut cpis = [const { MaybeUninit::<CpiAccount<'a>>::uninit() }; MAX_HOOK_ACCS];
    metas[0].write(InstructionAccount::writable(src.address()));
    metas[1].write(InstructionAccount::readonly(mint.address()));
    metas[2].write(InstructionAccount::writable(dst.address()));
    metas[3].write(InstructionAccount::readonly_signer(auth.address()));
    src.check_borrow_mut()?;
    mint.check_borrow()?;
    dst.check_borrow_mut()?;
    auth.check_borrow()?;
    CpiAccount::init_from_account_view(src, &mut cpis[0]);
    CpiAccount::init_from_account_view(mint, &mut cpis[1]);
    CpiAccount::init_from_account_view(dst, &mut cpis[2]);
    CpiAccount::init_from_account_view(auth, &mut cpis[3]);
    let mut n = 4usize;
    for acc in hook_accs {
        let k = acc.address();
        if k == program_id
            || acc.owned_by(program_id)
            || k == &ELGAMAL_REGISTRY_ID
            || acc.owned_by(&ELGAMAL_REGISTRY_ID)
            || k == src.address()
            || k == mint.address()
            || k == dst.address()
            || k == auth.address()
        {
            continue;
        }
        let mut is_b = false;
        for b in blocked {
            if k == *b {
                is_b = true;
                break;
            }
        }
        if is_b {
            continue;
        }
        if n >= MAX_HOOK_ACCS {
            return Err(cerr(AudrenError::InvalidAccountOrData));
        }
        metas[n].write(InstructionAccount::new(k, acc.is_writable(), false));
        if acc.is_writable() {
            acc.check_borrow_mut()?;
        } else {
            acc.check_borrow()?;
        }
        CpiAccount::init_from_account_view(acc, &mut cpis[n]);
        n += 1;
    }
    unsafe {
        let ms = core::slice::from_raw_parts(metas.as_ptr() as *const InstructionAccount<'a>, n);
        let cs = core::slice::from_raw_parts(cpis.as_ptr() as *const CpiAccount<'a>, n);
        let ix = InstructionView { program_id: token_prog.address(), accounts: ms, data: &ix_data };
        invoke_signed_unchecked(&ix, cs, signers);
    }
    Ok(())
}

/// Non-skippable per-mint `VaultGuard` check (`["audren_guard", mint]`).
#[inline(never)]
pub fn check_guard_strict(
    program_id: &Address,
    guard_acc: &mut AccountView,
    mint: &[u8; 32],
    pub_out: u64,
    fee: u64,
) -> ProgramResult {
    let total = pub_out.checked_add(fee).ok_or(cerr(AudrenError::VaultGuardRequiredOrExceeded))?;
    if total == 0 {
        return Ok(());
    }
    let (exp_guard, _) = Address::find_program_address(&[SEED_GUARD, mint], program_id);
    if guard_acc.address() != &exp_guard {
        return Err(cerr(AudrenError::VaultGuardRequiredOrExceeded));
    }
    if guard_acc.data_len() == 0 {
        return Ok(()); // Mint has no active VaultGuard initialized.
    }
    if !guard_acc.owned_by(program_id) {
        return Err(cerr(AudrenError::VaultGuardRequiredOrExceeded));
    }
    let mut gd = guard_acc.try_borrow_mut()?;
    if gd.len() != GUARD_LEN || gd[0..8] != MAGIC_GUARD {
        return Err(cerr(AudrenError::VaultGuardRequiredOrExceeded));
    }
    let max_single = u64::from_le_bytes(gd[16..24].try_into().unwrap());
    let win_cap = u64::from_le_bytes(gd[24..32].try_into().unwrap());
    let mut win_used = u64::from_le_bytes(gd[32..40].try_into().unwrap());
    let win_slot = u64::from_le_bytes(gd[40..48].try_into().unwrap());
    if max_single > 0 && total > max_single {
        return Err(cerr(AudrenError::VaultGuardRequiredOrExceeded));
    }
    if win_cap > 0 {
        let now = Clock::get()?.slot;
        if now.saturating_sub(win_slot) >= VAULT_GUARD_WINDOW_SLOTS {
            win_used = 0;
            gd[40..48].copy_from_slice(&now.to_le_bytes());
        }
        let next_used = win_used.checked_add(total).ok_or(cerr(AudrenError::VaultGuardRequiredOrExceeded))?;
        if next_used > win_cap {
            return Err(cerr(AudrenError::VaultGuardRequiredOrExceeded));
        }
        gd[32..40].copy_from_slice(&next_used.to_le_bytes());
    }
    Ok(())
}

/// Pre-funding & destination-aliasing-immune Atomic Native SOL Unwrap (`WSOL vault -> native SOL dst`).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn atomic_unwrap_sol<'a>(
    program_id: &Address,
    payer: &'a AccountView,
    vault_auth: &'a AccountView,
    vault_wsol: &'a AccountView,
    dst: &'a AccountView,
    token_prog: &'a AccountView,
    unwrap_pda: &'a AccountView,
    sol_sink: &'a AccountView,
    wsol_mint: &'a AccountView,
    nf0_b: &[u8; 32],
    vault_bump: u8,
    sink_bump: u8,
    amount: u64,
) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    if token_prog.address() != &SPL_TOKEN_ID || wsol_mint.address().as_ref() != WSOL_MINT {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let (exp_u, ub) = Address::find_program_address(&[SEED_UNWRAP, nf0_b], program_id);
    if unwrap_pda.address() != &exp_u {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    let exp_sink = Address::create_program_address(&[SEED_SOL_SINK, &[sink_bump]], program_id)
        .map_err(|_| cerr(AudrenError::InvalidAccountOrData))?;
    if sol_sink.address() != &exp_sink {
        return Err(cerr(AudrenError::InvalidAccountOrData));
    }
    if dst.address() == unwrap_pda.address()
        || dst.address() == sol_sink.address()
        || payer.address() == unwrap_pda.address()
        || payer.address() == sol_sink.address()
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let u_rent = Rent::get()?.try_minimum_balance(SPL_ACC_LEN)?;
    let pre_u = unwrap_pda.lamports();
    let pay_u = u_rent.saturating_sub(pre_u);
    let uba = [ub];
    let u_seeds = [Seed::from(SEED_UNWRAP), Seed::from(&nf0_b[..]), Seed::from(&uba[..])];
    if pay_u > 0 {
        SysTransfer { from: payer, to: unwrap_pda, lamports: pay_u }.invoke()?;
    }
    Allocate { account: unwrap_pda, space: SPL_ACC_LEN as u64 }.invoke_signed(&[Signer::from(&u_seeds)])?;
    Assign { account: unwrap_pda, owner: &SPL_TOKEN_ID }.invoke_signed(&[Signer::from(&u_seeds)])?;
    spl_init_account3(token_prog, unwrap_pda, wsol_mint, vault_auth.address())?;
    let vb = [vault_bump];
    let vs = [Seed::from(audren_core::SEED_VAULT), Seed::from(&vb[..])];
    spl_transfer(token_prog, vault_wsol, unwrap_pda, vault_auth, amount, &[Signer::from(&vs)])?;
    spl_close_account(token_prog, unwrap_pda, sol_sink, vault_auth, &[Signer::from(&vs)])?;
    let sba = [sink_bump];
    let s_seeds = [Seed::from(SEED_SOL_SINK), Seed::from(&sba[..])];
    SysTransfer { from: sol_sink, to: dst, lamports: amount }.invoke_signed(&[Signer::from(&s_seeds)])?;
    if pay_u > 0 {
        SysTransfer { from: sol_sink, to: payer, lamports: pay_u }.invoke_signed(&[Signer::from(&s_seeds)])?;
    }
    Ok(())
}

/// Zero-stack-overflow heap-backed Router CPI Arena (isolating all program-owned & vault PDAs!).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn invoke_router_arena<'a>(
    program_id: &Address,
    router_prog: &'a AccountView,
    signer_pda: &'a AccountView,
    signers: &[Signer],
    forbidden: &[&Address],
    router_accs: &'a [AccountView],
    rix: &[u8],
) -> ProgramResult {
    if router_accs.len() > MAX_ROUTER_ACCOUNTS
        || router_prog.address() == program_id
        || router_prog.owned_by(program_id)
    {
        return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
    }
    let arena = unsafe { &mut *heap_router_arena::<'a>() };
    let mut n = 0usize;
    for acc in router_accs {
        let k = acc.address();
        let is_s = k == signer_pda.address();
        if k == program_id || (!is_s && acc.owned_by(program_id)) {
            return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
        }
        for f in forbidden {
            if k == *f {
                return Err(cerr(AudrenError::UnsupportedMintOrAliasing));
            }
        }
        let allow_w = acc.is_writable() && !(is_s && acc.owned_by(program_id));
        arena.metas[n].write(InstructionAccount::new(k, allow_w, is_s));
        if allow_w {
            acc.check_borrow_mut()?;
        } else {
            acc.check_borrow()?;
        }
        CpiAccount::init_from_account_view(acc, &mut arena.views[n]);
        n += 1;
    }
    unsafe {
        let ms = core::slice::from_raw_parts(arena.metas.as_ptr() as *const InstructionAccount<'a>, n);
        let cs = core::slice::from_raw_parts(arena.views.as_ptr() as *const CpiAccount<'a>, n);
        let ix = InstructionView { program_id: router_prog.address(), accounts: ms, data: rix };
        invoke_signed_unchecked(&ix, cs, signers);
    }
    Ok(())
}
