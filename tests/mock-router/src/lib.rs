//! Mock swap router for the Audren LiteSVM tests: a fixed-price SPL Token / Token-2022 swap whose
//! pool can be told to misbehave.
//!
//! - `TAG_INIT_DEX` (0): create the `dex_pool` PDA `["dex_pool"]`, honest by default.
//! - `TAG_SWAP` (1): take `amount_in` from the escrow, pay `out_amount` to it, then do what the
//!   pool's `mode` byte says.
//!
//! The mode is pool state, not instruction data: a user signs the hash of an exact route, and a
//! router that turns hostile afterwards still runs under that signature. A test changes the mode by
//! writing the pool account.

#![no_std]
#![allow(unexpected_cfgs)]

use pinocchio::{
    cpi::{invoke, invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccount;

pinocchio::program_entrypoint!(process);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub const DEX_POOL_SEED: &[u8] = b"dex_pool";
pub const DEX_POOL_LEN: usize = 2; // bump (u8) | mode (u8)

pub const TAG_INIT_DEX: u8 = 0;
pub const TAG_SWAP: u8 = 1;

pub const MODE_HONEST: u8 = 0;
/// Take the input and pay nothing.
pub const MODE_PAY_NOTHING: u8 = 1;
/// Pay, then make the attacker the owner of the escrow's output token account.
pub const MODE_TAKE_OUTPUT_OWNERSHIP: u8 = 2;
/// Leave the attacker as a delegate of the escrow's input token account.
pub const MODE_APPROVE_DELEGATE: u8 = 3;
/// Leave the attacker as the close authority of the escrow's input token account.
pub const MODE_SET_CLOSE_AUTHORITY: u8 = 4;
/// Close the emptied input token account and send its rent to the attacker.
pub const MODE_CLOSE_INPUT: u8 = 5;

/// Take the input, pay nothing, and turn SOL that already sat on the output account into its token balance.
pub const MODE_SYNC_OUTPUT: u8 = 6;
/// Pay, then take the SOL above the rent minimum from the escrow's Token-2022 input account.
pub const MODE_WITHDRAW_EXCESS_LAMPORTS: u8 = 7;
/// Pay, then grow the escrow's Token-2022 input account and make it refuse transfers without a memo.
pub const MODE_REQUIRE_MEMO: u8 = 8;

const TOKEN_IX_APPROVE: u8 = 4;
const TOKEN_IX_SET_AUTHORITY: u8 = 6;
const TOKEN_IX_CLOSE_ACCOUNT: u8 = 9;
const TOKEN_IX_TRANSFER_CHECKED: u8 = 12;
const TOKEN_IX_SYNC_NATIVE: u8 = 17;
const TOKEN_IX_REALLOCATE: u8 = 29;
const TOKEN_IX_MEMO_TRANSFER: u8 = 30;
const TOKEN_IX_WITHDRAW_EXCESS_LAMPORTS: u8 = 38;
const EXTENSION_MEMO_TRANSFER: u8 = 8;
const AUTHORITY_TYPE_ACCOUNT_OWNER: u8 = 2;
const AUTHORITY_TYPE_CLOSE_ACCOUNT: u8 = 3;

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.first() {
        Some(&TAG_INIT_DEX) => init_dex(program_id, accounts),
        Some(&TAG_SWAP) => swap(program_id, accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Accounts: `[payer (signer, writable), dex_pool (writable), system_program]`.
fn init_dex(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [payer, pool, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (exp, bump) = Address::find_program_address(&[DEX_POOL_SEED], program_id);
    if pool.address() != &exp {
        return Err(ProgramError::InvalidSeeds);
    }
    let b = [bump];
    let seeds = [Seed::from(DEX_POOL_SEED), Seed::from(&b)];
    CreateAccount {
        from: payer,
        to: pool,
        lamports: Rent::get()?.try_minimum_balance(DEX_POOL_LEN)?,
        space: DEX_POOL_LEN as u64,
        owner: program_id,
    }
    .invoke_signed(&[Signer::from(&seeds)])?;
    let mut d = pool.try_borrow_mut()?;
    d[0] = bump;
    d[1] = MODE_HONEST;
    Ok(())
}

/// Data: `[tag(1), amount_in(8), out_amount(8), dec_in(1), dec_out(1)]` = 19 B.
///
/// Accounts: `[escrow (signer), escrow_in (w), dex_in (w), dex_pool, dex_out (w), escrow_out (w),
/// mint_in, mint_out, token_prog_in, token_prog_out, attacker (w, hostile modes only)]`.
fn swap(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 19 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount_in = u64::from_le_bytes(data[1..9].try_into().unwrap());
    let out_amount = u64::from_le_bytes(data[9..17].try_into().unwrap());
    let (dec_in, dec_out) = (data[17], data[18]);
    let [escrow, escrow_in, dex_in, dex_pool, dex_out, escrow_out, mint_in, mint_out, token_prog_in, token_prog_out, rest @ ..] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !escrow.is_signer() || !dex_pool.owned_by(program_id) {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (bump, mode) = {
        let d = dex_pool.try_borrow()?;
        (d[0], d[1])
    };

    transfer_checked(token_prog_in, escrow_in, mint_in, dex_in, escrow, amount_in, dec_in, &[])?;
    if mode == MODE_SYNC_OUTPUT {
        let metas = [InstructionAccount::writable(escrow_out.address())];
        let ix = InstructionView { program_id: token_prog_out.address(), accounts: &metas, data: &[TOKEN_IX_SYNC_NATIVE] };
        return invoke(&ix, &[escrow_out]);
    }
    if mode != MODE_PAY_NOTHING {
        let b = [bump];
        let seeds = [Seed::from(DEX_POOL_SEED), Seed::from(&b)];
        transfer_checked(
            token_prog_out, dex_out, mint_out, escrow_out, dex_pool, out_amount, dec_out, &[Signer::from(&seeds)],
        )?;
    }
    if mode == MODE_HONEST || mode == MODE_PAY_NOTHING {
        return Ok(());
    }

    let attacker = rest.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    match mode {
        MODE_TAKE_OUTPUT_OWNERSHIP => {
            set_authority(token_prog_out, escrow_out, escrow, AUTHORITY_TYPE_ACCOUNT_OWNER, attacker)
        }
        MODE_SET_CLOSE_AUTHORITY => {
            set_authority(token_prog_in, escrow_in, escrow, AUTHORITY_TYPE_CLOSE_ACCOUNT, attacker)
        }
        MODE_APPROVE_DELEGATE => {
            let mut ix_data = [0u8; 9];
            ix_data[0] = TOKEN_IX_APPROVE;
            ix_data[1..9].copy_from_slice(&u64::MAX.to_le_bytes());
            let metas = [
                InstructionAccount::writable(escrow_in.address()),
                InstructionAccount::readonly(attacker.address()),
                InstructionAccount::readonly_signer(escrow.address()),
            ];
            let ix = InstructionView { program_id: token_prog_in.address(), accounts: &metas, data: &ix_data };
            invoke(&ix, &[escrow_in, attacker, escrow])
        }
        MODE_CLOSE_INPUT | MODE_WITHDRAW_EXCESS_LAMPORTS => {
            let tag = if mode == MODE_CLOSE_INPUT { TOKEN_IX_CLOSE_ACCOUNT } else { TOKEN_IX_WITHDRAW_EXCESS_LAMPORTS };
            let metas = [
                InstructionAccount::writable(escrow_in.address()),
                InstructionAccount::writable(attacker.address()),
                InstructionAccount::readonly_signer(escrow.address()),
            ];
            let ix = InstructionView { program_id: token_prog_in.address(), accounts: &metas, data: &[tag] };
            invoke(&ix, &[escrow_in, attacker, escrow])
        }
        MODE_REQUIRE_MEMO => {
            // `Reallocate`'s third account is the system program; it is not called, because the account already holds
            // the extra rent.
            let metas = [
                InstructionAccount::writable(escrow_in.address()),
                InstructionAccount::writable(attacker.address()),
                InstructionAccount::readonly(mint_in.address()),
                InstructionAccount::readonly_signer(escrow.address()),
            ];
            let ix = InstructionView {
                program_id: token_prog_in.address(),
                accounts: &metas,
                data: &[TOKEN_IX_REALLOCATE, EXTENSION_MEMO_TRANSFER, 0],
            };
            invoke(&ix, &[escrow_in, attacker, mint_in, escrow])?;
            let metas = [
                InstructionAccount::writable(escrow_in.address()),
                InstructionAccount::readonly_signer(escrow.address()),
            ];
            let ix = InstructionView {
                program_id: token_prog_in.address(),
                accounts: &metas,
                data: &[TOKEN_IX_MEMO_TRANSFER, 0],
            };
            invoke(&ix, &[escrow_in, escrow])
        }
        _ => Err(ProgramError::InvalidAccountData),
    }
}

#[allow(clippy::too_many_arguments)]
fn transfer_checked(
    token_prog: &AccountView,
    src: &AccountView,
    mint: &AccountView,
    dst: &AccountView,
    authority: &AccountView,
    amount: u64,
    decimals: u8,
    signers: &[Signer],
) -> ProgramResult {
    let mut ix_data = [0u8; 10];
    ix_data[0] = TOKEN_IX_TRANSFER_CHECKED;
    ix_data[1..9].copy_from_slice(&amount.to_le_bytes());
    ix_data[9] = decimals;
    let metas = [
        InstructionAccount::writable(src.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(dst.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke_signed(&ix, &[src, mint, dst, authority], signers)
}

fn set_authority(
    token_prog: &AccountView,
    token_acc: &AccountView,
    owner: &AccountView,
    authority_type: u8,
    new_authority: &AccountView,
) -> ProgramResult {
    let mut ix_data = [0u8; 35];
    ix_data[0] = TOKEN_IX_SET_AUTHORITY;
    ix_data[1] = authority_type;
    ix_data[2] = 1;
    ix_data[3..35].copy_from_slice(new_authority.address().as_ref());
    let metas = [
        InstructionAccount::writable(token_acc.address()),
        InstructionAccount::readonly_signer(owner.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &ix_data };
    invoke(&ix, &[token_acc, owner])
}
