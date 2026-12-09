//! Custody, Token-2022 TLV, `SysvarRent` pure-integer emulation, disjoint 32 KiB SBF heap arenas,
//! `VaultGuard` token-bucket enforcement, atomic WSOL wrap/unwrap, `LaneRentVault` amortization,
//! and v2 page append helpers (`MemoPage` + `MemoMeta`, `SiblingPage`, `KemEnvelopePage`, `NullifierPage`).

use core::mem::MaybeUninit;
use pinocchio::{
    cpi::{invoke_signed, invoke_signed_unchecked, CpiAccount, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{get_sysvar, rent::RENT_ID},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::{sha256_v, state::*};

pub const MAX_ROUTER_CPI_ACCOUNTS: usize = 64;
pub const MAX_HOOK_CPI_ACCOUNTS: usize = MAX_ROUTER_CPI_ACCOUNTS + 4;
pub const ZERO_ADDRESS: Address = Address::new_from_array([0u8; 32]);

pub const SPL_MINT_LEN: usize = 82;
pub const SPL_ACCOUNT_LEN: usize = 165;
pub const SPL_MULTISIG_LEN: usize = 355;
pub const TOKEN_2022_ACCOUNT_TYPE_MINT: u8 = 1;
pub const TOKEN_2022_ACCOUNT_TYPE_ACCOUNT: u8 = 2;
pub const TOKEN_2022_EXT_CONFIDENTIAL_TRANSFER_ACCOUNT: u16 = 5;
pub const TOKEN_2022_EXT_MEMO_TRANSFER: u16 = 8;
pub const TOKEN_2022_EXT_CPI_GUARD: u16 = 11;
pub const TOKEN_2022_EXT_PERMANENT_DELEGATE: u16 = 12;
pub const TOKEN_2022_EXT_TRANSFER_HOOK: u16 = 14;
pub const TOKEN_IX_CLOSE_ACCOUNT: u8 = 9;
pub const TOKEN_IX_TRANSFER_CHECKED: u8 = 12;
pub const TOKEN_IX_SYNC_NATIVE: u8 = 17;
pub const TOKEN_IX_INITIALIZE_ACCOUNT3: u8 = 18;

/// Cached raw `SysvarRent` fields (`lamports_per_byte_year` + raw IEEE-754 `f64` threshold bits).
#[derive(Clone, Copy)]
pub struct RentParams {
    pub lamports_per_byte_year: u64,
    pub threshold_bits: u64,
}

impl RentParams {
    #[inline]
    pub fn get() -> Result<Self, ProgramError> {
        let mut raw = [0u8; 17];
        get_sysvar(&mut raw, &RENT_ID, 0)?;
        let lamports_per_byte_year = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let threshold_bits = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Ok(Self {
            lamports_per_byte_year,
            threshold_bits,
        })
    }

    #[inline]
    pub fn minimum_balance(self, data_len: usize) -> Result<u64, ProgramError> {
        compute_rent_minimum_balance(self.lamports_per_byte_year, self.threshold_bits, data_len)
    }
}

/// Pure-integer (`u128`) exact IEEE-754 binary64 emulation of Agave's `Rent::minimum_balance`:
/// zero floating-point instructions on sBPFv3, exact match across normal/subnormal thresholds.
pub fn compute_rent_minimum_balance(
    lamports_per_byte_year: u64,
    threshold_bits: u64,
    data_len: usize,
) -> Result<u64, ProgramError> {
    const ACCOUNT_STORAGE_OVERHEAD: u64 = 128;

    let sign = threshold_bits >> 63;
    let exp = ((threshold_bits >> 52) & 0x7ff) as i32;
    let frac = threshold_bits & ((1u64 << 52) - 1);

    let is_zero = exp == 0 && frac == 0;
    if (!is_zero && sign != 0) || exp == 0x7ff {
        return Err(ProgramError::UnsupportedSysvar);
    }

    let data_len_u64 = u64::try_from(data_len).map_err(|_| err(AudrenError::Overflow))?;
    let total_bytes = ACCOUNT_STORAGE_OVERHEAD
        .checked_add(data_len_u64)
        .ok_or_else(|| err(AudrenError::Overflow))?;
    let base = total_bytes
        .checked_mul(lamports_per_byte_year)
        .ok_or_else(|| err(AudrenError::Overflow))?;
    if is_zero || base == 0 {
        return Ok(0);
    }

    let base_bits = 64 - base.leading_zeros();
    let (base_m, base_e): (u128, i32) = if base_bits <= 53 {
        let s = 53 - base_bits;
        ((base as u128) << s, -(s as i32))
    } else {
        let s = base_bits - 53;
        let base_u128 = base as u128;
        let mut q = base_u128 >> s;
        let rem = base_u128 & ((1u128 << s) - 1);
        let half = 1u128 << (s - 1);
        if rem > half || (rem == half && (q & 1) != 0) {
            q += 1;
        }
        if q == (1u128 << 53) {
            (q >> 1, (s as i32) + 1)
        } else {
            (q, s as i32)
        }
    };

    let (thresh_m, thresh_e): (u128, i32) = if exp == 0 {
        let frac_bits = 64 - frac.leading_zeros();
        let s = 53 - frac_bits;
        ((frac as u128) << s, -1074 - (s as i32))
    } else {
        (((1u64 << 52) | frac) as u128, exp - 1075)
    };

    let prod = base_m * thresh_m;
    let (mut sig, mut exp_lsb) = if prod >= (1u128 << 105) {
        let q = prod >> 53;
        let rem = prod & ((1u128 << 53) - 1);
        let half = 1u128 << 52;
        let rounded = if rem > half || (rem == half && (q & 1) != 0) {
            q + 1
        } else {
            q
        };
        (rounded, base_e + thresh_e + 53)
    } else {
        let q = prod >> 52;
        let rem = prod & ((1u128 << 52) - 1);
        let half = 1u128 << 51;
        let rounded = if rem > half || (rem == half && (q & 1) != 0) {
            q + 1
        } else {
            q
        };
        (rounded, base_e + thresh_e + 52)
    };

    if sig == (1u128 << 53) {
        sig >>= 1;
        exp_lsb += 1;
    }

    if exp_lsb < -52 {
        Ok(0)
    } else if exp_lsb >= 12 {
        Err(err(AudrenError::Overflow))
    } else if exp_lsb >= 0 {
        Ok((sig as u64) << (exp_lsb as u32))
    } else {
        Ok((sig as u64) >> ((-exp_lsb) as u32))
    }
}

/// Create a PDA safely (immune to pre-funding 1-lamport DoS, `>= 1` lamport zero-rent floor).
#[inline(never)]
pub fn create_pda_safe_with_rent<'a>(
    payer: &'a AccountView,
    pda: &'a AccountView,
    sys_prog: &'a AccountView,
    space: usize,
    program_id: &Address,
    seeds: &[Seed<'_>],
    rent: RentParams,
) -> ProgramResult {
    ensure(
        space <= MAX_CPI_ACCOUNT_ALLOC
            && sys_prog.address() == &SYSTEM_PROGRAM_ID
            && pda.owned_by(&SYSTEM_PROGRAM_ID)
            && pda.is_data_empty(),
        AudrenError::InvalidAccount,
    )?;
    let required = rent.minimum_balance(space)?.max(1);
    if pda.lamports() == 0 {
        let signer = Signer::from(seeds);
        CreateAccount {
            from: payer,
            to: pda,
            lamports: required,
            space: space as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])
    } else {
        let deficit = required.saturating_sub(pda.lamports());
        if deficit > 0 {
            Transfer {
                from: payer,
                to: pda,
                lamports: deficit,
            }
            .invoke()?;
        }
        if space > 0 {
            let s1 = Signer::from(seeds);
            Allocate {
                account: pda,
                space: space as u64,
            }
            .invoke_signed(&[s1])?;
        }
        let s2 = Signer::from(seeds);
        Assign {
            account: pda,
            owner: program_id,
        }
        .invoke_signed(&[s2])
    }
}

#[inline]
pub fn create_pda_safe<'a>(
    payer: &'a AccountView,
    pda: &'a AccountView,
    sys_prog: &'a AccountView,
    space: usize,
    program_id: &Address,
    seeds: &[Seed<'_>],
) -> ProgramResult {
    create_pda_safe_with_rent(payer, pda, sys_prog, space, program_id, seeds, RentParams::get()?)
}

// =============================================================================
// Disjoint 32 KiB SBF Heap Arenas (`no_allocator!()`, zero stack bloat)
//   [ 0 ..  8 KiB): WatchedEscrowBuf (`5,640 B`)
//   [ 8 .. 12 KiB): RouterAccsHashBuf (`2,112 B`)
//   [16 .. 20 KiB): InstructionAccount metas (`<= 4 KiB`)
//   [20 .. 32 KiB): CpiAccount views (`<= 12 KiB`)
// =============================================================================

#[derive(Clone, Copy)]
pub struct WatchedEscrowSnap {
    pub idx: u8,
    pub data_len: u16,
    pub amount: u64,
    pub lamports: u64,
    pub token_program: Address,
    pub mint: Address,
}

pub struct WatchedEscrowBuf {
    len: usize,
    entries: [WatchedEscrowSnap; MAX_ROUTER_CPI_ACCOUNTS],
}

impl WatchedEscrowBuf {
    #[inline(never)]
    pub fn with_buf<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        #[cfg(any(target_os = "solana", target_arch = "bpf"))]
        {
            const HEAP_WATCH_OFFSET: usize = 0;
            const _: () = assert!(core::mem::size_of::<WatchedEscrowBuf>() <= 8 * 1024);
            const _: () =
                assert!(HEAP_WATCH_OFFSET % core::mem::align_of::<WatchedEscrowBuf>() == 0);
            let ptr = (pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_WATCH_OFFSET)
                as *mut Self;
            unsafe {
                (*ptr).len = 0;
                f(&mut *ptr)
            }
        }
        #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
        {
            let mut raw = std::boxed::Box::<Self>::new_uninit();
            let mut buf = unsafe {
                core::ptr::write_bytes(raw.as_mut_ptr(), 0, 1);
                raw.assume_init()
            };
            f(&mut buf)
        }
    }

    #[inline(always)]
    pub fn push(
        &mut self,
        idx: usize,
        token_program: Address,
        mint: Address,
        amount: u64,
        lamports: u64,
        data_len: u16,
    ) -> ProgramResult {
        ensure(self.len < MAX_ROUTER_CPI_ACCOUNTS, AudrenError::InvalidAccount)?;
        self.entries[self.len] = WatchedEscrowSnap {
            idx: idx as u8,
            data_len,
            amount,
            lamports,
            token_program,
            mint,
        };
        self.len += 1;
        Ok(())
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[WatchedEscrowSnap] {
        &self.entries[..self.len]
    }
}

#[inline(never)]
pub fn hash_router_accounts_arena(router_accounts: &[AccountView]) -> Result<[u8; 32], ProgramError> {
    let n = router_accounts.len();
    ensure(n > 0 && n <= MAX_ROUTER_CPI_ACCOUNTS, AudrenError::InvalidAccount)?;
    let total_len = n * 33;
    let n_le = (n as u16).to_le_bytes();

    let run = |buf: &mut [u8; MAX_ROUTER_CPI_ACCOUNTS * 33]| -> [u8; 32] {
        for (i, acc) in router_accounts.iter().enumerate() {
            let off = i * 33;
            buf[off..off + 32].copy_from_slice(acc.address().as_ref());
            buf[off + 32] = u8::from(acc.is_writable());
        }
        sha256_v(&[CTX_DOMAIN_ROUTER_ACCOUNTS, &n_le, &buf[..total_len]])
    };

    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        const HEAP_HASH_OFFSET: usize = 8 * 1024;
        const _: () = assert!(MAX_ROUTER_CPI_ACCOUNTS * 33 <= 4 * 1024);
        let buf = unsafe {
            &mut *((pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_HASH_OFFSET)
                as *mut [u8; MAX_ROUTER_CPI_ACCOUNTS * 33])
        };
        Ok(run(buf))
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let mut buf = [0u8; MAX_ROUTER_CPI_ACCOUNTS * 33];
        Ok(run(&mut buf))
    }
}

#[inline(never)]
pub fn invoke_router_cpi_arena<'account>(
    target_prog: &Address,
    router_data: &[u8],
    router_accounts: &'account [AccountView],
    expected_escrow: &Address,
    signers: &[Signer],
) -> ProgramResult {
    let n = router_accounts.len();
    ensure(n > 0 && n <= MAX_ROUTER_CPI_ACCOUNTS, AudrenError::InvalidAccount)?;

    let run = |metas: &mut [MaybeUninit<InstructionAccount<'account>>; MAX_ROUTER_CPI_ACCOUNTS],
               cpi_buf: &mut [MaybeUninit<CpiAccount<'account>>; MAX_ROUTER_CPI_ACCOUNTS]|
     -> ProgramResult {
        for (i, acc) in router_accounts.iter().enumerate() {
            let is_signer = acc.address() == expected_escrow;
            metas[i].write(InstructionAccount::new(acc.address(), acc.is_writable(), is_signer));
            if acc.is_writable() {
                acc.check_borrow_mut()?;
            } else {
                acc.check_borrow()?;
            }
            CpiAccount::init_from_account_view(acc, &mut cpi_buf[i]);
        }
        unsafe {
            let meta_slice =
                core::slice::from_raw_parts(metas.as_ptr() as *const InstructionAccount<'account>, n);
            let cpi_slice =
                core::slice::from_raw_parts(cpi_buf.as_ptr() as *const CpiAccount<'account>, n);
            let ix = InstructionView {
                program_id: target_prog,
                accounts: meta_slice,
                data: router_data,
            };
            invoke_signed_unchecked(&ix, cpi_slice, signers);
        }
        Ok(())
    };

    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        const HEAP_METAS_OFFSET: usize = 16 * 1024;
        const HEAP_CPI_OFFSET: usize = 20 * 1024;
        const _: () = assert!(
            core::mem::size_of::<[MaybeUninit<InstructionAccount<'static>>; MAX_ROUTER_CPI_ACCOUNTS]>()
                <= 4 * 1024
        );
        const _: () = assert!(
            core::mem::size_of::<[MaybeUninit<CpiAccount<'static>>; MAX_ROUTER_CPI_ACCOUNTS]>()
                <= 12 * 1024
        );
        const _: () = assert!(
            HEAP_METAS_OFFSET % core::mem::align_of::<InstructionAccount<'static>>() == 0
        );
        const _: () =
            assert!(HEAP_CPI_OFFSET % core::mem::align_of::<CpiAccount<'static>>() == 0);
        let metas = unsafe {
            &mut *((pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_METAS_OFFSET)
                as *mut [MaybeUninit<InstructionAccount<'account>>; MAX_ROUTER_CPI_ACCOUNTS])
        };
        let cpi_buf = unsafe {
            &mut *((pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_CPI_OFFSET)
                as *mut [MaybeUninit<CpiAccount<'account>>; MAX_ROUTER_CPI_ACCOUNTS])
        };
        run(metas, cpi_buf)
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let mut metas = [const { MaybeUninit::<InstructionAccount<'account>>::uninit() };
            MAX_ROUTER_CPI_ACCOUNTS];
        let mut cpi_buf = [const { MaybeUninit::<CpiAccount<'account>>::uninit() };
            MAX_ROUTER_CPI_ACCOUNTS];
        run(&mut metas, &mut cpi_buf)
    }
}

// =============================================================================
// Classic SPL Token & Token-2022 TLV Verification + TransferHook-Safe CPI
// =============================================================================

#[derive(Clone, Copy)]
pub struct MintInfo {
    pub decimals: u8,
    pub has_active_hook: bool,
    pub has_permanent_delegate: bool,
}

pub fn load_mint_info(mint: &AccountView, token_program: &Address) -> Result<MintInfo, ProgramError> {
    ensure(
        is_supported_token_program(token_program) && mint.owned_by(token_program),
        AudrenError::InvalidTokenAccount,
    )?;
    let md = mint.try_borrow()?;
    let len = md.len();
    let valid_len = len == SPL_MINT_LEN
        || (token_program == &TOKEN_2022_ID
            && len > SPL_ACCOUNT_LEN
            && len != SPL_MULTISIG_LEN
            && md[SPL_ACCOUNT_LEN] == TOKEN_2022_ACCOUNT_TYPE_MINT);
    ensure(valid_len && md[45] == 1, AudrenError::InvalidTokenAccount)?;
    let decimals = md[44];
    let mut has_active_hook = false;
    let mut has_permanent_delegate = false;

    if len > SPL_ACCOUNT_LEN + 1 {
        let tlv = &md[SPL_ACCOUNT_LEN + 1..];
        let mut pos = 0usize;
        while pos + 4 <= tlv.len() {
            let ext_type = u16::from_le_bytes([tlv[pos], tlv[pos + 1]]);
            if ext_type == 0 {
                break;
            }
            let ext_len = u16::from_le_bytes([tlv[pos + 2], tlv[pos + 3]]) as usize;
            let val_start = pos + 4;
            let val_end = val_start.saturating_add(ext_len);
            if val_end > tlv.len() {
                return Err(err(AudrenError::InvalidTokenAccount));
            }
            if ext_type == TOKEN_2022_EXT_TRANSFER_HOOK {
                ensure(ext_len >= 64, AudrenError::InvalidTokenAccount)?;
                has_active_hook = tlv[val_start + 32..val_start + 64] != [0u8; 32];
            } else if ext_type == TOKEN_2022_EXT_PERMANENT_DELEGATE {
                ensure(ext_len >= 32, AudrenError::InvalidTokenAccount)?;
                if tlv[val_start..val_start + 32] != [0u8; 32] {
                    has_permanent_delegate = true;
                }
            }
            pos = val_end;
        }
    }
    Ok(MintInfo {
        decimals,
        has_active_hook,
        has_permanent_delegate,
    })
}

pub struct TokenSecuritySnapshot {
    pub token_program: Address,
    pub mint: Address,
    pub owner: Address,
    pub amount: u64,
    pub is_frozen: bool,
    pub has_delegate: bool,
    pub has_close_authority: bool,
    pub data_len: u16,
    pub has_restrictive_ext: bool,
}

#[inline]
pub fn parse_token_account_security(
    owner_prog: &Address,
    data: &[u8],
) -> Option<TokenSecuritySnapshot> {
    if !is_supported_token_program(owner_prog) {
        return None;
    }
    let len = data.len();
    let valid = (len == SPL_ACCOUNT_LEN
        || (owner_prog == &TOKEN_2022_ID
            && len > SPL_ACCOUNT_LEN
            && len != SPL_MULTISIG_LEN
            && data[SPL_ACCOUNT_LEN] == TOKEN_2022_ACCOUNT_TYPE_ACCOUNT))
        && (data[108] == 1 || data[108] == 2);
    if !valid {
        return None;
    }
    let is_frozen = data[108] == 2;
    let data_len = u16::try_from(len).ok()?;
    let mint_bytes: [u8; 32] = data[0..32].try_into().ok()?;
    let owner_bytes: [u8; 32] = data[32..64].try_into().ok()?;
    let amount = read_u64(data, 64);
    let has_delegate = match &data[72..76] {
        [0, 0, 0, 0] => false,
        [1, 0, 0, 0] => true,
        _ => return None,
    };
    let has_close_authority = match &data[129..133] {
        [0, 0, 0, 0] => false,
        [1, 0, 0, 0] => true,
        _ => return None,
    };
    let mut has_restrictive_ext = false;
    if owner_prog == &TOKEN_2022_ID && len > SPL_ACCOUNT_LEN + 1 {
        let tlv = &data[SPL_ACCOUNT_LEN + 1..];
        let mut pos = 0usize;
        while pos + 4 <= tlv.len() {
            let ext_type = u16::from_le_bytes([tlv[pos], tlv[pos + 1]]);
            if ext_type == 0 {
                break;
            }
            let ext_len = u16::from_le_bytes([tlv[pos + 2], tlv[pos + 3]]) as usize;
            let val_start = pos + 4;
            let val_end = val_start.saturating_add(ext_len);
            if val_end > tlv.len() {
                has_restrictive_ext = true;
                break;
            }
            if ext_type == TOKEN_2022_EXT_CONFIDENTIAL_TRANSFER_ACCOUNT
                || ((ext_type == TOKEN_2022_EXT_MEMO_TRANSFER
                    || ext_type == TOKEN_2022_EXT_CPI_GUARD)
                    && (ext_len < 1 || tlv[val_start] != 0))
            {
                has_restrictive_ext = true;
                break;
            }
            pos = val_end;
        }
    }
    Some(TokenSecuritySnapshot {
        token_program: *owner_prog,
        mint: Address::new_from_array(mint_bytes),
        owner: Address::new_from_array(owner_bytes),
        amount,
        is_frozen,
        has_delegate,
        has_close_authority,
        data_len,
        has_restrictive_ext,
    })
}

pub fn token_account_security(account: &AccountView) -> Option<TokenSecuritySnapshot> {
    let owner_prog = if account.owned_by(&SPL_TOKEN_ID) {
        &SPL_TOKEN_ID
    } else if account.owned_by(&TOKEN_2022_ID) {
        &TOKEN_2022_ID
    } else {
        return None;
    };
    let data = account.try_borrow().ok()?;
    parse_token_account_security(owner_prog, &data)
}

pub fn validate_token_account(
    acc: &AccountView,
    token_prog: &Address,
    expected_mint: &Address,
    expected_owner: &Address,
    strict_custody: bool,
) -> Result<u64, ProgramError> {
    let snap = token_account_security(acc).ok_or_else(|| err(AudrenError::InvalidTokenAccount))?;
    ensure(
        &snap.token_program == token_prog
            && &snap.mint == expected_mint
            && &snap.owner == expected_owner
            && !snap.is_frozen,
        AudrenError::InvalidTokenAccount,
    )?;
    if strict_custody {
        ensure(
            !snap.has_delegate && !snap.has_close_authority && !snap.has_restrictive_ext,
            AudrenError::InvalidTokenAccount,
        )?;
    }
    Ok(snap.amount)
}

pub fn validate_canonical_ata(
    acc: &AccountView,
    token_prog: &Address,
    expected_mint: &Address,
    expected_owner: &Address,
) -> Result<u64, ProgramError> {
    ensure(
        acc.address() == &expected_ata(expected_owner, token_prog, expected_mint),
        AudrenError::InvalidTokenAccount,
    )?;
    validate_token_account(acc, token_prog, expected_mint, expected_owner, true)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn invoke_token_transfer_checked_with_hook<'a>(
    program_id: &Address,
    vault_auth_key: &Address,
    token_prog: &'a AccountView,
    source: &'a AccountView,
    mint: &'a AccountView,
    dest: &'a AccountView,
    authority: &'a AccountView,
    ix_data: &[u8; 10],
    hook_candidates: &'a [AccountView],
    blocked_keys: &[&Address],
    signers: &[Signer],
) -> ProgramResult {
    let run = |metas: &mut [MaybeUninit<InstructionAccount<'a>>; MAX_HOOK_CPI_ACCOUNTS],
               cpi_buf: &mut [MaybeUninit<CpiAccount<'a>>; MAX_HOOK_CPI_ACCOUNTS]|
     -> ProgramResult {
        let base_views = [source, mint, dest, authority];
        metas[0].write(InstructionAccount::writable(source.address()));
        metas[1].write(InstructionAccount::readonly(mint.address()));
        metas[2].write(InstructionAccount::writable(dest.address()));
        metas[3].write(InstructionAccount::readonly_signer(authority.address()));
        for (i, av) in base_views.iter().enumerate() {
            if i == 0 || i == 2 {
                av.check_borrow_mut()?;
            } else {
                av.check_borrow()?;
            }
            CpiAccount::init_from_account_view(av, &mut cpi_buf[i]);
        }
        let mut n = 4usize;

        for acc in hook_candidates {
            let key = acc.address();
            if key == program_id
                || acc.owned_by(program_id)
                || key == &ELGAMAL_REGISTRY_ID
                || acc.owned_by(&ELGAMAL_REGISTRY_ID)
            {
                continue;
            }
            if key == source.address()
                || key == mint.address()
                || key == dest.address()
                || key == authority.address()
            {
                continue;
            }
            if blocked_keys.contains(&key) {
                continue;
            }
            if let Some(snap) = token_account_security(acc) {
                if &snap.owner == vault_auth_key {
                    continue;
                }
            }
            let dup = (0..n).any(|i| unsafe { metas[i].assume_init_ref().address } == key);
            if dup {
                continue;
            }
            ensure(n < MAX_HOOK_CPI_ACCOUNTS, AudrenError::InvalidAccount)?;
            metas[n].write(InstructionAccount::new(key, acc.is_writable(), false));
            if acc.is_writable() {
                acc.check_borrow_mut()?;
            } else {
                acc.check_borrow()?;
            }
            CpiAccount::init_from_account_view(acc, &mut cpi_buf[n]);
            n += 1;
        }

        unsafe {
            let meta_slice =
                core::slice::from_raw_parts(metas.as_ptr() as *const InstructionAccount<'a>, n);
            let cpi_slice =
                core::slice::from_raw_parts(cpi_buf.as_ptr() as *const CpiAccount<'a>, n);
            let ix = InstructionView {
                program_id: token_prog.address(),
                accounts: meta_slice,
                data: ix_data,
            };
            invoke_signed_unchecked(&ix, cpi_slice, signers);
        }
        Ok(())
    };

    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        const HEAP_METAS_OFFSET: usize = 16 * 1024;
        const HEAP_CPI_OFFSET: usize = 20 * 1024;
        const _: () = assert!(
            core::mem::size_of::<[MaybeUninit<InstructionAccount<'static>>; MAX_HOOK_CPI_ACCOUNTS]>()
                <= 4 * 1024
        );
        const _: () = assert!(
            core::mem::size_of::<[MaybeUninit<CpiAccount<'static>>; MAX_HOOK_CPI_ACCOUNTS]>()
                <= 12 * 1024
        );
        const _: () = assert!(
            HEAP_METAS_OFFSET % core::mem::align_of::<InstructionAccount<'static>>() == 0
        );
        const _: () =
            assert!(HEAP_CPI_OFFSET % core::mem::align_of::<CpiAccount<'static>>() == 0);
        let metas = unsafe {
            &mut *((pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_METAS_OFFSET)
                as *mut [MaybeUninit<InstructionAccount<'a>>; MAX_HOOK_CPI_ACCOUNTS])
        };
        let cpi_buf = unsafe {
            &mut *((pinocchio::entrypoint::HEAP_START_ADDRESS as usize + HEAP_CPI_OFFSET)
                as *mut [MaybeUninit<CpiAccount<'a>>; MAX_HOOK_CPI_ACCOUNTS])
        };
        run(metas, cpi_buf)
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let mut metas = [const { MaybeUninit::<InstructionAccount<'a>>::uninit() };
            MAX_HOOK_CPI_ACCOUNTS];
        let mut cpi_buf =
            [const { MaybeUninit::<CpiAccount<'a>>::uninit() }; MAX_HOOK_CPI_ACCOUNTS];
        run(&mut metas, &mut cpi_buf)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn invoke_token_transfer_checked<'a>(
    program_id: &Address,
    vault_auth_key: &Address,
    token_prog: &'a AccountView,
    source: &'a AccountView,
    mint: &'a AccountView,
    dest: &'a AccountView,
    authority: &'a AccountView,
    amount: u64,
    mint_info: MintInfo,
    hook_candidates: &'a [AccountView],
    blocked_keys: &[&Address],
    signers: &[Signer],
) -> ProgramResult {
    let mut ix_data = [0u8; 10];
    ix_data[0] = TOKEN_IX_TRANSFER_CHECKED;
    ix_data[1..9].copy_from_slice(&amount.to_le_bytes());
    ix_data[9] = mint_info.decimals;

    if !mint_info.has_active_hook {
        let metas = [
            InstructionAccount::writable(source.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::writable(dest.address()),
            InstructionAccount::readonly_signer(authority.address()),
        ];
        let ix = InstructionView {
            program_id: token_prog.address(),
            accounts: &metas,
            data: &ix_data,
        };
        invoke_signed(&ix, &[source, mint, dest, authority], signers)
    } else {
        invoke_token_transfer_checked_with_hook(
            program_id,
            vault_auth_key,
            token_prog,
            source,
            mint,
            dest,
            authority,
            &ix_data,
            hook_candidates,
            blocked_keys,
            signers,
        )
    }
}

// =============================================================================
// PoolState / Lane / VaultGuard Verifiers & LaneRentVault Amortization
// =============================================================================

pub struct PoolConfig {
    pub paused: u8,
    pub vk_id: u8,
    pub vault_auth_bump: u8,
    pub timelock_pending_kind: u8,
    pub authority_epoch: u32,
    pub authority: Address,
    pub pending_authority: Address,
    pub note_rent_fee: u64,
    pub nf_rent_fee: u64,
    pub kem_rent_fee: u64,
    pub timelock_delay_slots: u64,
    pub timelock_eta_slot: u64,
    pub timelock_action_hash: [u8; 32],
}

pub fn load_and_verify_pool(
    program_id: &Address,
    pool_id: u32,
    pool_acc: &AccountView,
) -> Result<PoolConfig, ProgramError> {
    check_owned_and_magic(pool_acc, program_id, POOL_STATE_LEN, &POOL_MAGIC)?;
    let pd = pool_acc.try_borrow()?;
    let ps = PoolState::decode(&pd).ok_or_else(|| err(AudrenError::InvalidAccount))?;
    ensure(ps.pool_id == pool_id, AudrenError::InvalidAccount)?;
    let pool_le = pool_id.to_le_bytes();
    let exp = Address::create_program_address(&[POOL_SEED, &pool_le, &[ps.bump]], program_id)
        .map_err(|_| err(AudrenError::InvalidPda))?;
    ensure(pool_acc.address() == &exp, AudrenError::InvalidPda)?;
    Ok(PoolConfig {
        paused: ps.paused,
        vk_id: ps.vk_id,
        vault_auth_bump: ps.vault_auth_bump,
        timelock_pending_kind: ps.timelock_pending_kind,
        authority_epoch: ps.authority_epoch,
        authority: Address::new_from_array(ps.authority),
        pending_authority: Address::new_from_array(ps.pending_authority),
        note_rent_fee: ps.note_rent_fee,
        nf_rent_fee: ps.nf_rent_fee,
        kem_rent_fee: ps.kem_rent_fee,
        timelock_delay_slots: ps.timelock_delay_slots,
        timelock_eta_slot: ps.timelock_eta_slot,
        timelock_action_hash: ps.timelock_action_hash,
    })
}

pub fn verify_tree_pda(
    program_id: &Address,
    pool_id: u32,
    tree_acc: &AccountView,
) -> Result<u8, ProgramError> {
    check_owned_and_magic(tree_acc, program_id, TREE_STATE_LEN, &TREE_MAGIC)?;
    let td = tree_acc.try_borrow()?;
    ensure(
        td[TR_OFF_VERSION] == PROTOCOL_VERSION && read_u32(&td, TR_OFF_POOL_ID) == pool_id,
        AudrenError::InvalidTree,
    )?;
    let pool_le = pool_id.to_le_bytes();
    let tb = td[TR_OFF_BUMP];
    let rent_bump = td[TR_OFF_RENT_BUMP];
    let exp = Address::create_program_address(&[TREE_SEED, &pool_le, &[tb]], program_id)
        .map_err(|_| err(AudrenError::InvalidPda))?;
    ensure(tree_acc.address() == &exp, AudrenError::InvalidPda)?;
    Ok(rent_bump)
}

pub fn verify_rent_vault(
    program_id: &Address,
    pool_id: u32,
    rent_bump: u8,
    rent_vault: &AccountView,
) -> ProgramResult {
    check_owned_and_magic(rent_vault, program_id, SENTINEL_LEN, &RENT_VAULT_MAGIC)?;
    let rd = rent_vault.try_borrow()?;
    ensure(
        read_u32(&rd, SN_OFF_POOL_ID) == pool_id && rd[SN_OFF_BUMP] == rent_bump,
        AudrenError::InvalidPda,
    )?;
    let pool_le = pool_id.to_le_bytes();
    let exp =
        Address::create_program_address(&[RENT_VAULT_SEED, &pool_le, &[rent_bump]], program_id)
            .map_err(|_| err(AudrenError::InvalidPda))?;
    ensure(rent_vault.address() == &exp, AudrenError::InvalidPda)
}

#[inline(never)]
pub fn check_and_record_vault_guard(
    program_id: &Address,
    pool_id: u32,
    mint: &Address,
    guard_acc: &mut AccountView,
    amount: u64,
    now_slot: u64,
) -> ProgramResult {
    if guard_acc.owned_by(&SYSTEM_PROGRAM_ID) && guard_acc.is_data_empty() {
        let (exp_guard, _) = vault_guard_pda(program_id, pool_id, mint);
        ensure(guard_acc.address() == &exp_guard, AudrenError::InvalidPda)?;
        return Ok(());
    }
    check_owned_and_magic(guard_acc, program_id, VAULT_GUARD_LEN, &VAULT_GUARD_MAGIC)?;
    let vg = {
        let gd = guard_acc.try_borrow()?;
        let vg = VaultGuard::decode(&gd).ok_or_else(|| err(AudrenError::InvalidAccount))?;
        ensure(
            vg.pool_id == pool_id && vg.mint == *mint.as_ref(),
            AudrenError::InvalidAccount,
        )?;
        let pool_le = pool_id.to_le_bytes();
        let exp = Address::create_program_address(
            &[VAULT_GUARD_SEED, &pool_le, mint.as_ref(), &[vg.bump]],
            program_id,
        )
        .map_err(|_| err(AudrenError::InvalidPda))?;
        ensure(guard_acc.address() == &exp, AudrenError::InvalidPda)?;
        vg
    };
    if !vg.enabled {
        return Ok(());
    }
    ensure(guard_acc.is_writable(), AudrenError::InvalidAccount)?;
    let (next_used, next_last_slot) = vg
        .evaluate_outflow(amount, now_slot)
        .ok_or_else(|| err(AudrenError::OutflowCapExceeded))?;
    let mut gd = guard_acc.try_borrow_mut()?;
    gd[VG_OFF_USED_OUTFLOW..VG_OFF_USED_OUTFLOW + 8].copy_from_slice(&next_used.to_le_bytes());
    gd[VG_OFF_LAST_SLOT..VG_OFF_LAST_SLOT + 8].copy_from_slice(&next_last_slot.to_le_bytes());
    Ok(())
}

#[inline(never)]
pub fn credit_vault_guard_atomic_refund(
    program_id: &Address,
    guard_acc: &mut AccountView,
    credit: u64,
) -> ProgramResult {
    if credit == 0 || !guard_acc.is_writable() || !guard_acc.owned_by(program_id) {
        return Ok(());
    }
    let mut gd = guard_acc.try_borrow_mut()?;
    if gd.len() == VAULT_GUARD_LEN
        && gd[VG_OFF_MAGIC..VG_OFF_MAGIC + 8] == VAULT_GUARD_MAGIC
        && gd[VG_OFF_ENABLED] == 1
    {
        let cur_used = read_u64(&gd, VG_OFF_USED_OUTFLOW);
        let next_used = cur_used.saturating_sub(credit);
        gd[VG_OFF_USED_OUTFLOW..VG_OFF_USED_OUTFLOW + 8].copy_from_slice(&next_used.to_le_bytes());
    }
    Ok(())
}

/// Self-balancing amortized rent collection into `RentVault` across all 6 page types
/// (`Bundle`, `Sibling`, `Subroot`, `Memo`, `Kem`, `Nullifier`), automatically adapting to
/// live `SysvarRent` and capping once `RentVault` holds a full 1-rollover buffer.
#[inline(never)]
pub fn collect_rent_fee(
    payer: &AccountView,
    rent_vault: &AccountView,
    cfg: &PoolConfig,
    num_notes: u64,
    num_nfs: u64,
    num_kems: u64,
) -> Result<u64, ProgramError> {
    if (cfg.note_rent_fee == 0 || num_notes == 0)
        && (cfg.nf_rent_fee == 0 || num_nfs == 0)
        && (cfg.kem_rent_fee == 0 || num_kems == 0)
    {
        return Ok(0);
    }
    let rent = RentParams::get()?;
    let min_vault = rent.minimum_balance(SENTINEL_LEN)?.max(1);
    let page_10k = rent.minimum_balance(BUNDLE_PAGE_LEN)?.max(1);
    let memo_rent = rent.minimum_balance(MEMO_PAGE_LEN)?.max(1);
    let kem_rent = rent.minimum_balance(KEM_PAGE_LEN)?.max(1);
    let nf_rent = rent.minimum_balance(NF_PAGE_LEN)?.max(1);

    // 1 full rollover buffer covering all 6 page kinds (3 × 10,240 B + Memo + Kem + Nf)
    let target_balance = min_vault
        .saturating_add(page_10k.saturating_mul(3))
        .saturating_add(memo_rent)
        .saturating_add(kem_rent)
        .saturating_add(nf_rent);
    let deficit = target_balance.saturating_sub(rent_vault.lamports());
    if deficit == 0 {
        return Ok(0);
    }

    let live_per_note = page_10k
        .div_ceil(BUNDLES_PER_PAGE as u64)
        .saturating_add(page_10k.div_ceil(SIBLINGS_PER_PAGE as u64))
        .saturating_add(page_10k.div_ceil(SUBROOT_CHUNK_BUNDLES * (SUBROOTS_PER_PAGE as u64)))
        .saturating_add(memo_rent.div_ceil(MEMO_NOTES_PER_PAGE as u64));
    let live_per_nf = nf_rent.div_ceil(NF_PER_PAGE as u64);
    let live_per_kem = kem_rent.div_ceil(KEMS_PER_PAGE as u64);

    let note_part = cfg.note_rent_fee.min(live_per_note).saturating_mul(num_notes);
    let nf_part = cfg.nf_rent_fee.min(live_per_nf).saturating_mul(num_nfs);
    let kem_part = cfg.kem_rent_fee.min(live_per_kem).saturating_mul(num_kems);
    let total = note_part
        .saturating_add(nf_part)
        .saturating_add(kem_part)
        .min(deficit);
    if total > 0 {
        Transfer {
            from: payer,
            to: rent_vault,
            lamports: total,
        }
        .invoke()?;
    }
    Ok(total)
}

pub fn deterministic_deposit_rent_fee(
    cfg: &PoolConfig,
    has_kem: bool,
) -> Result<u64, ProgramError> {
    if cfg.note_rent_fee == 0 && (!has_kem || cfg.kem_rent_fee == 0) {
        return Ok(0);
    }
    let rent = RentParams::get()?;
    let page_10k = rent.minimum_balance(BUNDLE_PAGE_LEN)?.max(1);
    let memo_rent = rent.minimum_balance(MEMO_PAGE_LEN)?.max(1);
    let live_per_note = page_10k
        .div_ceil(BUNDLES_PER_PAGE as u64)
        .saturating_add(page_10k.div_ceil(SIBLINGS_PER_PAGE as u64))
        .saturating_add(page_10k.div_ceil(SUBROOT_CHUNK_BUNDLES * (SUBROOTS_PER_PAGE as u64)))
        .saturating_add(memo_rent.div_ceil(MEMO_NOTES_PER_PAGE as u64));
    let note_fee = cfg.note_rent_fee.min(live_per_note);
    let kem_fee = if has_kem && cfg.kem_rent_fee > 0 {
        let kem_rent = rent.minimum_balance(KEM_PAGE_LEN)?.max(1);
        cfg.kem_rent_fee.min(kem_rent.div_ceil(KEMS_PER_PAGE as u64))
    } else {
        0
    };
    Ok(note_fee.saturating_add(kem_fee))
}

// =============================================================================
// Atomic WSOL Unwrap & Wrap Helpers
// =============================================================================

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn unwrap_wsol_and_payout(
    pool_id: u32,
    nf0: &[u8; 32],
    unwrap_bump: u8,
    payer: &AccountView,
    sys_prog: &AccountView,
    vault_auth: &AccountView,
    mint_acc: &AccountView,
    vault_ata: &AccountView,
    recipient: &AccountView,
    fee_recipient: &AccountView,
    token_prog: &AccountView,
    unwrap_acc: &AccountView,
    amount_out: u64,
    relayer_fee: u64,
    va_signer: &[Signer],
) -> ProgramResult {
    let total_out = amount_out
        .checked_add(relayer_fee)
        .ok_or_else(|| err(AudrenError::Overflow))?;
    ensure(
        unwrap_acc.is_writable()
            && unwrap_acc.owned_by(&SYSTEM_PROGRAM_ID)
            && unwrap_acc.is_data_empty(),
        AudrenError::InvalidAccount,
    )?;

    let pool_le = pool_id.to_le_bytes();
    let ub = [unwrap_bump];
    let unwrap_seeds = [
        Seed::from(UNWRAP_SEED),
        Seed::from(&pool_le),
        Seed::from(nf0.as_slice()),
        Seed::from(&ub),
    ];
    create_pda_safe(
        payer,
        unwrap_acc,
        sys_prog,
        SPL_ACCOUNT_LEN,
        token_prog.address(),
        &unwrap_seeds,
    )?;

    let mut init_data = [0u8; 33];
    init_data[0] = TOKEN_IX_INITIALIZE_ACCOUNT3;
    init_data[1..33].copy_from_slice(vault_auth.address().as_ref());
    let init_metas = [
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::readonly(mint_acc.address()),
    ];
    let init_ix = InstructionView {
        program_id: token_prog.address(),
        accounts: &init_metas,
        data: &init_data,
    };
    invoke_signed(&init_ix, &[unwrap_acc, mint_acc], &[])?;

    let vault_before = validate_token_account(
        vault_ata,
        token_prog.address(),
        mint_acc.address(),
        vault_auth.address(),
        true,
    )?;
    let mut xfer_data = [0u8; 10];
    xfer_data[0] = TOKEN_IX_TRANSFER_CHECKED;
    xfer_data[1..9].copy_from_slice(&total_out.to_le_bytes());
    xfer_data[9] = 9;
    let xfer_metas = [
        InstructionAccount::writable(vault_ata.address()),
        InstructionAccount::readonly(mint_acc.address()),
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::readonly_signer(vault_auth.address()),
    ];
    let xfer_ix = InstructionView {
        program_id: token_prog.address(),
        accounts: &xfer_metas,
        data: &xfer_data,
    };
    invoke_signed(&xfer_ix, &[vault_ata, mint_acc, unwrap_acc, vault_auth], va_signer)?;
    let vault_after = validate_token_account(
        vault_ata,
        token_prog.address(),
        mint_acc.address(),
        vault_auth.address(),
        true,
    )?;
    ensure(
        vault_before.checked_sub(vault_after) == Some(total_out),
        AudrenError::CustodyInvariantViolated,
    )?;

    let payer_before_close = payer.lamports();
    let close_data = [TOKEN_IX_CLOSE_ACCOUNT];
    let close_metas = [
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::writable(payer.address()),
        InstructionAccount::readonly_signer(vault_auth.address()),
    ];
    let close_ix = InstructionView {
        program_id: token_prog.address(),
        accounts: &close_metas,
        data: &close_data,
    };
    invoke_signed(&close_ix, &[unwrap_acc, payer, vault_auth], va_signer)?;
    let unwrapped_received = payer
        .lamports()
        .checked_sub(payer_before_close)
        .ok_or_else(|| err(AudrenError::CustodyInvariantViolated))?;
    ensure(
        unwrap_acc.lamports() == 0 && unwrapped_received >= total_out,
        AudrenError::CustodyInvariantViolated,
    )?;

    if recipient.address() != payer.address() {
        Transfer {
            from: payer,
            to: recipient,
            lamports: amount_out,
        }
        .invoke()?;
    }
    if relayer_fee > 0 && fee_recipient.address() != payer.address() {
        Transfer {
            from: payer,
            to: fee_recipient,
            lamports: relayer_fee,
        }
        .invoke()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn unwrap_wsol_into_escrow(
    pool_id: u32,
    nf0: &[u8; 32],
    unwrap_bump: u8,
    payer: &AccountView,
    sys_prog: &AccountView,
    vault_auth: &AccountView,
    mint_in: &AccountView,
    vault_in_ata: &AccountView,
    unwrap_acc: &AccountView,
    token_prog_in: &AccountView,
    escrow_acc: &AccountView,
    fee_ata_opt: Option<&AccountView>,
    amount_in: u64,
    relayer_fee_amount: u64,
    va_signer: &[Signer],
) -> ProgramResult {
    let total_outflow = amount_in
        .checked_add(if fee_ata_opt.is_some() { relayer_fee_amount } else { 0 })
        .ok_or_else(|| err(AudrenError::Overflow))?;
    ensure(
        unwrap_acc.is_writable()
            && unwrap_acc.owned_by(&SYSTEM_PROGRAM_ID)
            && unwrap_acc.is_data_empty(),
        AudrenError::InvalidAccount,
    )?;

    let pool_le = pool_id.to_le_bytes();
    let ub = [unwrap_bump];
    let unwrap_seeds = [
        Seed::from(UNWRAP_SEED),
        Seed::from(&pool_le),
        Seed::from(nf0.as_slice()),
        Seed::from(&ub),
    ];
    create_pda_safe(
        payer,
        unwrap_acc,
        sys_prog,
        SPL_ACCOUNT_LEN,
        token_prog_in.address(),
        &unwrap_seeds,
    )?;

    let mut init_data = [0u8; 33];
    init_data[0] = TOKEN_IX_INITIALIZE_ACCOUNT3;
    init_data[1..33].copy_from_slice(vault_auth.address().as_ref());
    let init_metas = [
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::readonly(mint_in.address()),
    ];
    let init_ix = InstructionView {
        program_id: token_prog_in.address(),
        accounts: &init_metas,
        data: &init_data,
    };
    invoke_signed(&init_ix, &[unwrap_acc, mint_in], &[])?;

    let vault_before = validate_token_account(
        vault_in_ata,
        token_prog_in.address(),
        mint_in.address(),
        vault_auth.address(),
        true,
    )?;
    let mut xfer_data = [0u8; 10];
    xfer_data[0] = TOKEN_IX_TRANSFER_CHECKED;
    xfer_data[1..9].copy_from_slice(&amount_in.to_le_bytes());
    xfer_data[9] = 9;
    let xfer_metas = [
        InstructionAccount::writable(vault_in_ata.address()),
        InstructionAccount::readonly(mint_in.address()),
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::readonly_signer(vault_auth.address()),
    ];
    let xfer_ix = InstructionView {
        program_id: token_prog_in.address(),
        accounts: &xfer_metas,
        data: &xfer_data,
    };
    invoke_signed(
        &xfer_ix,
        &[vault_in_ata, mint_in, unwrap_acc, vault_auth],
        va_signer,
    )?;

    if let Some(fee_ata) = fee_ata_opt {
        let mut fee_data = [0u8; 10];
        fee_data[0] = TOKEN_IX_TRANSFER_CHECKED;
        fee_data[1..9].copy_from_slice(&relayer_fee_amount.to_le_bytes());
        fee_data[9] = 9;
        let fee_metas = [
            InstructionAccount::writable(vault_in_ata.address()),
            InstructionAccount::readonly(mint_in.address()),
            InstructionAccount::writable(fee_ata.address()),
            InstructionAccount::readonly_signer(vault_auth.address()),
        ];
        let fee_ix = InstructionView {
            program_id: token_prog_in.address(),
            accounts: &fee_metas,
            data: &fee_data,
        };
        invoke_signed(
            &fee_ix,
            &[vault_in_ata, mint_in, fee_ata, vault_auth],
            va_signer,
        )?;
    }

    let vault_after = validate_token_account(
        vault_in_ata,
        token_prog_in.address(),
        mint_in.address(),
        vault_auth.address(),
        true,
    )?;
    ensure(
        vault_before.checked_sub(vault_after) == Some(total_outflow),
        AudrenError::CustodyInvariantViolated,
    )?;

    let payer_before_close = payer.lamports();
    let close_data = [TOKEN_IX_CLOSE_ACCOUNT];
    let close_metas = [
        InstructionAccount::writable(unwrap_acc.address()),
        InstructionAccount::writable(payer.address()),
        InstructionAccount::readonly_signer(vault_auth.address()),
    ];
    let close_ix = InstructionView {
        program_id: token_prog_in.address(),
        accounts: &close_metas,
        data: &close_data,
    };
    invoke_signed(&close_ix, &[unwrap_acc, payer, vault_auth], va_signer)?;
    let unwrapped_received = payer
        .lamports()
        .checked_sub(payer_before_close)
        .ok_or_else(|| err(AudrenError::CustodyInvariantViolated))?;
    ensure(
        unwrap_acc.lamports() == 0 && unwrapped_received >= amount_in,
        AudrenError::CustodyInvariantViolated,
    )?;

    let escrow_before = escrow_acc.lamports();
    Transfer {
        from: payer,
        to: escrow_acc,
        lamports: amount_in,
    }
    .invoke()?;
    ensure(
        escrow_acc.lamports()
            == escrow_before
                .checked_add(amount_in)
                .ok_or_else(|| err(AudrenError::Overflow))?,
        AudrenError::CustodyInvariantViolated,
    )
}

#[inline(never)]
pub fn wrap_escrow_sol_to_wsol_ata(
    escrow_acc: &AccountView,
    dest_wsol_ata: &AccountView,
    token_prog: &AccountView,
    lamports: u64,
    escrow_signer: &[Signer],
) -> ProgramResult {
    let pre_escrow = escrow_acc.lamports();
    let pre_dest = dest_wsol_ata.lamports();
    let exp_escrow = pre_escrow
        .checked_sub(lamports)
        .ok_or_else(|| err(AudrenError::CustodyInvariantViolated))?;
    let exp_dest = pre_dest
        .checked_add(lamports)
        .ok_or_else(|| err(AudrenError::Overflow))?;
    Transfer {
        from: escrow_acc,
        to: dest_wsol_ata,
        lamports,
    }
    .invoke_signed(escrow_signer)?;

    let sync_data = [TOKEN_IX_SYNC_NATIVE];
    let sync_metas = [InstructionAccount::writable(dest_wsol_ata.address())];
    let sync_ix = InstructionView {
        program_id: token_prog.address(),
        accounts: &sync_metas,
        data: &sync_data,
    };
    invoke_signed(&sync_ix, &[dest_wsol_ata], &[])?;
    ensure(
        escrow_acc.lamports() == exp_escrow && dest_wsol_ata.lamports() == exp_dest,
        AudrenError::CustodyInvariantViolated,
    )
}

// =============================================================================
// Page Append Helpers (NullifierPDA, NullifierPage, SiblingPage, KemEnvelopePage, MemoPage)
// =============================================================================

#[inline(never)]
pub fn create_nullifier_pda(
    program_id: &Address,
    payer: &AccountView,
    nf_acc: &AccountView,
    sys_prog: &AccountView,
    pool_id: u32,
    nf: &[u8; 32],
) -> ProgramResult {
    let (exp_nf, bump) = nullifier_pda(program_id, pool_id, nf);
    ensure(nf_acc.address() == &exp_nf, AudrenError::InvalidPda)?;
    if nf_acc.owned_by(program_id) {
        return Err(err(AudrenError::NullifierAlreadyUsed));
    }
    ensure(
        nf_acc.is_writable() && nf_acc.owned_by(&SYSTEM_PROGRAM_ID) && nf_acc.is_data_empty(),
        AudrenError::InvalidAccount,
    )?;
    let pool_le = pool_id.to_le_bytes();
    let b = [bump];
    create_pda_safe(
        payer,
        nf_acc,
        sys_prog,
        0,
        program_id,
        &[
            Seed::from(NULLIFIER_SEED),
            Seed::from(&pool_le),
            Seed::from(nf.as_slice()),
            Seed::from(&b),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn append_nullifier_prefix(
    program_id: &Address,
    pool_id: u32,
    tree_acc: &mut AccountView,
    nf_page_acc: &mut AccountView,
    next_nf_opt: Option<&mut AccountView>,
    nf: &[u8; 32],
    slot: u64,
) -> ProgramResult {
    let nf_idx = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NF_COUNT)
    };
    let nf_seq = nf_idx / (NF_PER_PAGE as u64);
    let slot_in_page = (nf_idx % (NF_PER_PAGE as u64)) as usize;

    let primary_matches = {
        let d = nf_page_acc.try_borrow()?;
        ensure(
            nf_page_acc.owned_by(program_id)
                && d.len() == NF_PAGE_LEN
                && d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == NF_PAGE_MAGIC
                && d[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&d, PG_OFF_POOL_ID) == pool_id,
            AudrenError::NullifierPageMismatch,
        )?;
        read_u64(&d, PG_OFF_PAGE_SEQ) == nf_seq
    };
    let target_nf = if primary_matches {
        nf_page_acc
    } else {
        next_nf_opt.ok_or_else(|| err(AudrenError::NullifierPageFull))?
    };
    let (exp_nf, _) = nf_page_pda(program_id, pool_id, nf_seq);
    ensure(
        target_nf.address() == &exp_nf
            && target_nf.is_writable()
            && target_nf.owned_by(program_id),
        AudrenError::NullifierPageMismatch,
    )?;

    {
        let mut nd = target_nf.try_borrow_mut()?;
        ensure(
            nd.len() == NF_PAGE_LEN
                && nd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == NF_PAGE_MAGIC
                && nd[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&nd, PG_OFF_POOL_ID) == pool_id
                && read_u64(&nd, PG_OFF_PAGE_SEQ) == nf_seq,
            AudrenError::NullifierPageMismatch,
        )?;
        let count = read_u16(&nd, PG_OFF_COUNT) as usize;
        ensure(count < NF_PER_PAGE, AudrenError::NullifierPageFull)?;
        ensure(count == slot_in_page, AudrenError::NullifierPageMismatch)?;
        if count == 0 {
            nd[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let pos = NF_OFF_PREFIXES + slot_in_page * NF_PREFIX_LEN;
        nd[pos..pos + NF_PREFIX_LEN].copy_from_slice(&nf[0..NF_PREFIX_LEN]);
        let new_cnt = count + 1;
        nd[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == NF_PER_PAGE {
            nd[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }
    {
        let mut td = tree_acc.try_borrow_mut()?;
        let next_cnt = nf_idx.checked_add(1).ok_or_else(|| err(AudrenError::Overflow))?;
        td[TR_OFF_NF_COUNT..TR_OFF_NF_COUNT + 8].copy_from_slice(&next_cnt.to_le_bytes());
    }
    Ok(())
}

/// Append one `192 B` verified `SiblingRecord` into `SiblingPage` (with optional `next_sibling_opt`
/// rollover) and return its global `sibling_index: u32`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn append_sibling_record(
    program_id: &Address,
    pool_id: u32,
    tree_acc: &mut AccountView,
    sibling_acc: &mut AccountView,
    next_sibling_opt: Option<&mut AccountView>,
    record: &SiblingRecord,
    slot: u64,
) -> Result<u32, ProgramError> {
    let sib_idx = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NEXT_SIBLING)
    };
    let sib_idx_u32 = u32::try_from(sib_idx).map_err(|_| err(AudrenError::Overflow))?;
    let sib_seq = sib_idx / (SIBLINGS_PER_PAGE as u64);
    let slot_in_page = (sib_idx % (SIBLINGS_PER_PAGE as u64)) as usize;

    let primary_matches = {
        let d = sibling_acc.try_borrow()?;
        ensure(
            sibling_acc.owned_by(program_id)
                && d.len() == SIBLING_PAGE_LEN
                && d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == SIBLING_MAGIC
                && d[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&d, PG_OFF_POOL_ID) == pool_id,
            AudrenError::SiblingPageMismatch,
        )?;
        read_u64(&d, PG_OFF_PAGE_SEQ) == sib_seq
    };
    let target_sib = if primary_matches {
        sibling_acc
    } else {
        next_sibling_opt.ok_or_else(|| err(AudrenError::SiblingPageFull))?
    };
    let (exp_sb, _) = sibling_pda(program_id, pool_id, sib_seq);
    ensure(
        target_sib.address() == &exp_sb
            && target_sib.is_writable()
            && target_sib.owned_by(program_id),
        AudrenError::SiblingPageMismatch,
    )?;

    let encoded = record.encode();
    {
        let mut sd = target_sib.try_borrow_mut()?;
        ensure(
            sd.len() == SIBLING_PAGE_LEN
                && sd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == SIBLING_MAGIC
                && sd[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&sd, PG_OFF_POOL_ID) == pool_id
                && read_u64(&sd, PG_OFF_PAGE_SEQ) == sib_seq,
            AudrenError::SiblingPageMismatch,
        )?;
        let count = read_u16(&sd, PG_OFF_COUNT) as usize;
        ensure(count < SIBLINGS_PER_PAGE, AudrenError::SiblingPageFull)?;
        ensure(count == slot_in_page, AudrenError::SiblingPageMismatch)?;
        if count == 0 {
            sd[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let off = SB_OFF_RECORDS + slot_in_page * SIBLING_RECORD_LEN;
        sd[off..off + SIBLING_RECORD_LEN].copy_from_slice(&encoded);
        let new_cnt = count + 1;
        sd[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == SIBLINGS_PER_PAGE {
            sd[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }
    {
        let mut td = tree_acc.try_borrow_mut()?;
        let next = sib_idx.checked_add(1).ok_or_else(|| err(AudrenError::Overflow))?;
        td[TR_OFF_NEXT_SIBLING..TR_OFF_NEXT_SIBLING + 8].copy_from_slice(&next.to_le_bytes());
    }
    Ok(sib_idx_u32)
}

/// Append one `1,120 B` X-Wing KEM capsule into `KemEnvelopePage` (with optional `next_kem_opt`
/// rollover for 1- or 2-capsule txs) and return its global `kem_index: u32`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn append_kem_capsule(
    program_id: &Address,
    pool_id: u32,
    tree_acc: &mut AccountView,
    kem_page_acc: &mut AccountView,
    next_kem_opt: Option<&mut AccountView>,
    kem_ct: &[u8],
    slot: u64,
) -> Result<u32, ProgramError> {
    ensure(kem_ct.len() == XWING_CT_LEN, AudrenError::InvalidInstruction)?;
    let kem_idx = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NEXT_KEM)
    };
    let kem_idx_u32 = u32::try_from(kem_idx).map_err(|_| err(AudrenError::Overflow))?;
    let kem_seq = kem_idx / (KEMS_PER_PAGE as u64);
    let slot_in_page = (kem_idx % (KEMS_PER_PAGE as u64)) as usize;

    let primary_matches = {
        let d = kem_page_acc.try_borrow()?;
        ensure(
            kem_page_acc.owned_by(program_id)
                && d.len() == KEM_PAGE_LEN
                && d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == KEM_PAGE_MAGIC
                && d[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&d, PG_OFF_POOL_ID) == pool_id,
            AudrenError::KemPageMismatch,
        )?;
        read_u64(&d, PG_OFF_PAGE_SEQ) == kem_seq
    };
    let target_kem = if primary_matches {
        kem_page_acc
    } else {
        next_kem_opt.ok_or_else(|| err(AudrenError::KemPageFull))?
    };
    let (exp_km, _) = kem_pda(program_id, pool_id, kem_seq);
    ensure(
        target_kem.address() == &exp_km
            && target_kem.is_writable()
            && target_kem.owned_by(program_id),
        AudrenError::KemPageMismatch,
    )?;

    {
        let mut kd = target_kem.try_borrow_mut()?;
        ensure(
            kd.len() == KEM_PAGE_LEN
                && kd[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == KEM_PAGE_MAGIC
                && kd[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&kd, PG_OFF_POOL_ID) == pool_id
                && read_u64(&kd, PG_OFF_PAGE_SEQ) == kem_seq,
            AudrenError::KemPageMismatch,
        )?;
        let count = read_u16(&kd, PG_OFF_COUNT) as usize;
        ensure(count < KEMS_PER_PAGE, AudrenError::KemPageFull)?;
        ensure(count == slot_in_page, AudrenError::KemPageMismatch)?;
        if count == 0 {
            kd[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let off = KM_OFF_CAPSULES + slot_in_page * XWING_CT_LEN;
        kd[off..off + XWING_CT_LEN].copy_from_slice(kem_ct);
        let new_cnt = count + 1;
        kd[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == KEMS_PER_PAGE {
            kd[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }
    {
        let mut td = tree_acc.try_borrow_mut()?;
        let next = kem_idx.checked_add(1).ok_or_else(|| err(AudrenError::Overflow))?;
        td[TR_OFF_NEXT_KEM..TR_OFF_NEXT_KEM + 8].copy_from_slice(&next.to_le_bytes());
    }
    Ok(kem_idx_u32)
}

/// Append one `106 B` SoA memo entry + `16 B` on-chain-stamped `MemoMeta` into `MemoPage`
/// (with optional `next_memo_opt` rollover) and advance `TreeState.next_memo_index`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn append_memo_with_meta(
    program_id: &Address,
    pool_id: u32,
    tree_acc: &mut AccountView,
    memo_acc: &mut AccountView,
    next_memo_opt: Option<&mut AccountView>,
    memo_entry: &[u8],
    meta: MemoMeta,
    slot: u64,
) -> ProgramResult {
    ensure(memo_entry.len() == MEMO_ENTRY_WIRE_LEN, AudrenError::InvalidInstruction)?;
    let memo_idx = {
        let td = tree_acc.try_borrow()?;
        read_u64(&td, TR_OFF_NEXT_MEMO)
    };
    let memo_seq = memo_idx / (MEMO_NOTES_PER_PAGE as u64);
    let slot_in_page = (memo_idx % (MEMO_NOTES_PER_PAGE as u64)) as usize;

    let primary_matches = {
        let d = memo_acc.try_borrow()?;
        ensure(
            memo_acc.owned_by(program_id)
                && d.len() == MEMO_PAGE_LEN
                && d[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == MEMO_MAGIC
                && d[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&d, PG_OFF_POOL_ID) == pool_id,
            AudrenError::MemoPageMismatch,
        )?;
        read_u64(&d, PG_OFF_PAGE_SEQ) == memo_seq
    };
    let target_memo = if primary_matches {
        memo_acc
    } else {
        next_memo_opt.ok_or_else(|| err(AudrenError::MemoPageFull))?
    };
    let (exp_mm, _) = memo_pda(program_id, pool_id, memo_seq);
    ensure(
        target_memo.address() == &exp_mm
            && target_memo.is_writable()
            && target_memo.owned_by(program_id),
        AudrenError::MemoPageMismatch,
    )?;

    let meta_bytes = meta.encode();
    {
        let mut md = target_memo.try_borrow_mut()?;
        ensure(
            md.len() == MEMO_PAGE_LEN
                && md[PG_OFF_MAGIC..PG_OFF_MAGIC + 8] == MEMO_MAGIC
                && md[PG_OFF_VERSION] == PROTOCOL_VERSION
                && read_u32(&md, PG_OFF_POOL_ID) == pool_id
                && read_u64(&md, PG_OFF_PAGE_SEQ) == memo_seq,
            AudrenError::MemoPageMismatch,
        )?;
        let count = read_u16(&md, PG_OFF_COUNT) as usize;
        ensure(count < MEMO_NOTES_PER_PAGE, AudrenError::MemoPageFull)?;
        ensure(count == slot_in_page, AudrenError::MemoPageMismatch)?;
        if count == 0 {
            md[PG_OFF_CREATED_SLOT..PG_OFF_CREATED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
        let vt_off = MM_OFF_VIEW_TAGS + slot_in_page * 2;
        md[vt_off..vt_off + 2].copy_from_slice(&memo_entry[0..2]);
        let epk_off = MM_OFF_EPHEMERAL_PKS + slot_in_page * 32;
        md[epk_off..epk_off + 32].copy_from_slice(&memo_entry[2..34]);
        let ct_off = MM_OFF_CIPHERTEXTS + slot_in_page * MEMO_CT_LEN;
        md[ct_off..ct_off + MEMO_CT_LEN].copy_from_slice(&memo_entry[34..MEMO_ENTRY_WIRE_LEN]);
        let meta_off = MM_OFF_METAS + slot_in_page * MEMO_META_LEN;
        md[meta_off..meta_off + MEMO_META_LEN].copy_from_slice(&meta_bytes);

        let new_cnt = count + 1;
        md[PG_OFF_COUNT..PG_OFF_COUNT + 2].copy_from_slice(&(new_cnt as u16).to_le_bytes());
        if new_cnt == MEMO_NOTES_PER_PAGE {
            md[PG_OFF_CLOSED_SLOT..PG_OFF_CLOSED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        }
    }
    {
        let mut td = tree_acc.try_borrow_mut()?;
        let next = memo_idx.checked_add(1).ok_or_else(|| err(AudrenError::Overflow))?;
        td[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&next.to_le_bytes());
    }
    Ok(())
}
