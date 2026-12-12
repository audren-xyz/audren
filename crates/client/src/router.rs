//! Aggregator & Relayer interoperability constants and `ExecViaEscrow` account-normalization
//! helpers synced across Rust, TypeScript, Relayer, and Web.

use std::collections::HashSet;

use audren_core::{
    ASSOCIATED_TOKEN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, ELGAMAL_REGISTRY_PROGRAM_ID,
    NUM_ESCROW_SHARDS, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, WSOL_MINT,
};
use rand::{rngs::OsRng, RngCore};
use solana_address::Address;

use crate::{
    instructions::{AudrenAccountMeta, ExecViaEscrowOptions},
    pda::{
        derive_ata, derive_escrow_pda, derive_guardian_pda, derive_pool_pda, derive_roots_pda,
        derive_vault_auth_pda, derive_vault_guard_pda,
    },
    ClientError,
};

/// Default public reference Mainnet Audren Gateway endpoint (optional — Audren is permissionless
/// and supports direct self-pay, ephemeral one-time wallets, or any self-hosted Gateway implementing
/// `audren-gateway/v1`).
pub const DEFAULT_GATEWAY_URL: &str = "https://gateway.audren.xyz";

/// Default isolated Devnet Audren Gateway endpoint.
pub const DEFAULT_DEVNET_GATEWAY_URL: &str = "https://devnet-gateway.audren.xyz";

/// DEX venues excluded from Jupiter CPI routes executed via PDA `invoke_signed` in `ExecViaEscrow`
/// (venues requiring non-PDA Ed25519 signers, incompatible account counts, or non-CPI-safe hooks).
///
/// MUST remain synced identically across:
/// - `crates/client/src/router.rs`
/// - `packages/sdk/src/swap.ts`
/// - `apps/web/worker/index.ts`
///
/// Verified automatically by `python3 idl/verify-idl.py`.
pub const JUPITER_CPI_EXCLUDED_DEXES: &[&str] = &[
    "Kipseli",
    "Quantum",
    "BisonFi",
    "BisonFi Predict",
    "BinaryFi",
    "Obsidian",
    "VaultLiquidUnstake",
    "Sanctum Prop S",
];

/// Strip the external signer bit on `escrow_address` AND promote `is_writable = true` on any
/// account whose pubkey is `escrow_address`, listed in `extra_writable`, or appears with
/// `is_writable = true` anywhere in `action_accounts` (matching Solana's transaction-wide
/// writability union so on-chain `hash_router_accounts_arena` matches `ctx_hash` bit-for-bit).
pub fn prepare_escrow_accounts_for_audren(
    action_accounts: &[AudrenAccountMeta],
    escrow_address: &Address,
    extra_writable: &[Address],
) -> Vec<AudrenAccountMeta> {
    let escrow_bytes = escrow_address.to_bytes();
    let mut writable: HashSet<[u8; 32]> = HashSet::with_capacity(
        1 + extra_writable.len() + action_accounts.len(),
    );
    writable.insert(escrow_bytes);
    for addr in extra_writable {
        writable.insert(addr.to_bytes());
    }
    for meta in action_accounts {
        if meta.is_writable {
            writable.insert(meta.pubkey);
        }
    }
    action_accounts
        .iter()
        .map(|meta| AudrenAccountMeta {
            pubkey: meta.pubkey,
            is_signer: if meta.pubkey == escrow_bytes {
                false
            } else {
                meta.is_signer
            },
            is_writable: meta.is_writable || writable.contains(&meta.pubkey),
        })
        .collect()
}

/// Protocol-neutral prepared DeFi action bundle for arbitrary `ExecViaEscrow` (`Tag 0x15`) CPIs
/// (AMMs, CLOBs, lending markets, yield vaults, LST staking, loan repayments, native-SOL protocols).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedExecAction {
    pub escrow_pda: Address,
    pub vault_auth: Address,
    pub vault_in_ata: Address,
    /// Canonical output vault ATA (always derived; defaults to `input_mint` when `options.zero_output` and `output_mint` is `None`).
    pub vault_out_ata: Address,
    /// Canonical input escrow ATA (`None` when `options.native_sol_in`).
    pub escrow_in_ata: Option<Address>,
    /// Canonical output escrow ATA (`None` when `options.native_sol_out`, or `options.zero_output && options.native_sol_in && out_mint == input_mint`).
    pub escrow_out_ata: Option<Address>,
    pub router_accounts: Vec<AudrenAccountMeta>,
}

/// Validate and normalize ANY arbitrary external DeFi CPI for `ExecViaEscrow` (`Tag 0x15`),
/// enforcing the on-chain target program denylist, forbidding Audren custody PDAs from appearing
/// inside `router_accounts`, stripping `is_signer` from `escrow_pda`, and normalizing Solana's
/// transaction-wide writability promotion identically to `try_compute_exec_ctx_hash` /
/// `try_build_exec_via_escrow`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_exec_via_escrow_action(
    program_id: &Address,
    pool_id: u32,
    shard_id: u8,
    target_program: &Address,
    input_mint: &Address,
    output_mint: Option<&Address>,
    input_token_program: &Address,
    output_token_program: Option<&Address>,
    options: ExecViaEscrowOptions,
    action_accounts: &[AudrenAccountMeta],
    payer: Option<&Address>,
    relayer_fee_recipient: Option<&Address>,
    extra_writable: &[Address],
) -> Result<PreparedExecAction, ClientError> {
    if (shard_id as usize) >= NUM_ESCROW_SHARDS {
        return Err(ClientError::InvalidEncoding("shard_id out of range"));
    }
    if options.zero_output && options.native_sol_out {
        return Err(ClientError::InvalidEncoding(
            "zero_output and native_sol_out cannot both be enabled",
        ));
    }
    if options.zero_output && options.fee_on_output {
        return Err(ClientError::InvalidEncoding(
            "fee_on_output cannot be combined with zero_output",
        ));
    }
    if options.native_sol_in
        && (input_mint.to_bytes() != WSOL_MINT
            || input_token_program.to_bytes() != CLASSIC_TOKEN_PROGRAM_ID)
    {
        return Err(ClientError::InvalidEncoding(
            "native_sol_in requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID",
        ));
    }
    let out_mint = match output_mint {
        Some(m) => m,
        None if options.zero_output => input_mint,
        None => {
            return Err(ClientError::InvalidEncoding(
                "output_mint required unless zero_output",
            ));
        }
    };
    let out_tok = output_token_program.unwrap_or(input_token_program);
    if options.native_sol_out
        && (out_mint.to_bytes() != WSOL_MINT || out_tok.to_bytes() != CLASSIC_TOKEN_PROGRAM_ID)
    {
        return Err(ClientError::InvalidEncoding(
            "native_sol_out requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID",
        ));
    }
    if input_mint == out_mint
        && (options.native_sol_in == options.native_sol_out)
        && !options.zero_output
        && options.refund_leftover
    {
        return Err(ClientError::InvalidEncoding(
            "same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refund_leftover",
        ));
    }
    let tp = target_program.to_bytes();
    if tp == program_id.to_bytes()
        || tp == SYSTEM_PROGRAM_ID
        || tp == CLASSIC_TOKEN_PROGRAM_ID
        || tp == TOKEN_2022_PROGRAM_ID
        || tp == ASSOCIATED_TOKEN_PROGRAM_ID
        || tp == ELGAMAL_REGISTRY_PROGRAM_ID
    {
        return Err(ClientError::InvalidEncoding(
            "target_program is on the on-chain ExecViaEscrow denylist",
        ));
    }
    if action_accounts.is_empty() || action_accounts.len() > 64 {
        return Err(ClientError::InvalidEncoding(
            "action_accounts length must be in 1..=64",
        ));
    }

    let (pool_pda, _) = derive_pool_pda(program_id, pool_id);
    let (roots_pda, _) = derive_roots_pda(program_id, pool_id);
    let (tree_pda, _) = crate::pda::derive_tree_pda(program_id, pool_id);
    let (rent_vault_pda, _) = crate::pda::derive_rent_vault_pda(program_id, pool_id);
    let (guardian_pda, _) = derive_guardian_pda(program_id, pool_id);
    let (vault_auth, _) = derive_vault_auth_pda(program_id, pool_id);
    let (vault_guard_in, _) = derive_vault_guard_pda(program_id, pool_id, input_mint);
    let (vault_guard_out, _) = derive_vault_guard_pda(program_id, pool_id, out_mint);
    let (escrow_pda, _) = derive_escrow_pda(program_id, pool_id, shard_id);
    let vault_in_ata = derive_ata(&vault_auth, input_token_program, input_mint);
    let vault_out_ata = derive_ata(&vault_auth, out_tok, out_mint);
    let escrow_in_ata = if options.native_sol_in {
        None
    } else {
        Some(derive_ata(&escrow_pda, input_token_program, input_mint))
    };
    let skip_escrow_out_ata = options.native_sol_out
        || (options.zero_output && options.native_sol_in && out_mint == input_mint);
    let escrow_out_ata = if skip_escrow_out_ata {
        None
    } else {
        Some(derive_ata(&escrow_pda, out_tok, out_mint))
    };

    let mut forbidden = vec![
        program_id.to_bytes(),
        ELGAMAL_REGISTRY_PROGRAM_ID,
        pool_pda.to_bytes(),
        roots_pda.to_bytes(),
        tree_pda.to_bytes(),
        rent_vault_pda.to_bytes(),
        guardian_pda.to_bytes(),
        vault_auth.to_bytes(),
        vault_guard_in.to_bytes(),
        vault_guard_out.to_bytes(),
        vault_in_ata.to_bytes(),
        vault_out_ata.to_bytes(),
    ];
    if let Some(f) = relayer_fee_recipient {
        forbidden.push(f.to_bytes());
    }
    let escrow_bytes = escrow_pda.to_bytes();
    let mut union_keys: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    // Seed exact fixed & leg keys that Audren ExecViaEscrow places in the same transaction so
    // shared accounts (escrow, mints, token programs, router program, escrow ATAs) are NOT double-counted!
    for k in [
        program_id.to_bytes(),
        pool_pda.to_bytes(),
        roots_pda.to_bytes(),
        tree_pda.to_bytes(),
        rent_vault_pda.to_bytes(),
        vault_auth.to_bytes(),
        vault_guard_in.to_bytes(),
        escrow_bytes,
        input_mint.to_bytes(),
        vault_in_ata.to_bytes(),
        input_token_program.to_bytes(),
        out_mint.to_bytes(),
        vault_out_ata.to_bytes(),
        out_tok.to_bytes(),
        tp,
        audren_core::SYSTEM_PROGRAM_ID,
    ] {
        union_keys.insert(k);
    }
    if let Some(p) = payer {
        union_keys.insert(p.to_bytes());
    }
    if let Some(e_in) = escrow_in_ata {
        union_keys.insert(e_in.to_bytes());
    }
    if let Some(e_out) = escrow_out_ata {
        union_keys.insert(e_out.to_bytes());
    }
    if let Some(f) = relayer_fee_recipient {
        union_keys.insert(f.to_bytes());
    }
    for m in action_accounts {
        if m.is_signer && m.pubkey != escrow_bytes {
            return Err(ClientError::InvalidEncoding(
                "action_accounts may not require a non-escrow CPI signer",
            ));
        }
        if forbidden.contains(&m.pubkey) {
            return Err(ClientError::InvalidEncoding(
                "action_accounts references a forbidden Audren or ElGamal account",
            ));
        }
        union_keys.insert(m.pubkey);
    }
    // Advisory pre-check for unique dynamic Audren PDAs not yet known at route-prep time (6 base
    // distinct PDAs: nf0, bundle, sibling, subroot, memo, nf_page + optional unwrap_pda; nf1 may
    // alias SYSTEM_PROGRAM_ID for 1-input spends and relayer_fee_recipient is already in `union_keys`).
    // Final exact 64-key ceiling enforcement (including nf1, KEM, rollover, and hook accounts)
    // runs in `try_build_exec_via_escrow`.
    let dynamic_base_keys = 6 + usize::from(options.native_sol_in);
    if union_keys.len() + dynamic_base_keys > 64 {
        return Err(ClientError::InvalidEncoding(
            "action_accounts exceeds Solana 64-account transaction ceiling with Audren ExecViaEscrow overhead",
        ));
    }

    let mut promoted = Vec::with_capacity(6 + extra_writable.len());
    if let Some(p) = payer {
        promoted.push(*p);
    }
    if let Some(e_in) = escrow_in_ata {
        promoted.push(e_in);
    }
    if let Some(e_out) = escrow_out_ata {
        promoted.push(e_out);
    }
    promoted.push(vault_in_ata);
    promoted.push(vault_out_ata);
    if let Some(f) = relayer_fee_recipient {
        promoted.push(*f);
    }
    promoted.extend_from_slice(extra_writable);

    let router_accounts = prepare_escrow_accounts_for_audren(action_accounts, &escrow_pda, &promoted);
    Ok(PreparedExecAction {
        escrow_pda,
        vault_auth,
        vault_in_ata,
        vault_out_ata,
        escrow_in_ata,
        escrow_out_ata,
        router_accounts,
    })
}

const TOKEN_2022_ACCOUNT_TYPE_OFFSET: usize = 165;
const TOKEN_2022_ACCOUNT_TYPE_MINT: u8 = 1;
const TOKEN_2022_TLV_START: usize = 166;
const EXT_TRANSFER_FEE_CONFIG: u16 = 1;
const EXT_NON_TRANSFERABLE: u16 = 9;
const EXT_INTEREST_BEARING_CONFIG: u16 = 10;
const EXT_PERMANENT_DELEGATE: u16 = 12;
const EXT_TRANSFER_HOOK: u16 = 14;
const EXT_DEFAULT_ACCOUNT_STATE: u16 = 6;
const EXT_SCALED_UI_AMOUNT: u16 = 25;
const EXT_PAUSABLE: u16 = 26;

/// Parse a Token-2022 mint's `TransferHook` TLV extension (`type = 14`, `>= 64 B`) and return
/// the active hook program ID (`None` if Classic SPL, absent, or `[0u8; 32]`).
pub fn parse_token2022_transfer_hook(mint_data: &[u8]) -> Option<Address> {
    if mint_data.len() <= TOKEN_2022_TLV_START
        || mint_data[TOKEN_2022_ACCOUNT_TYPE_OFFSET] != TOKEN_2022_ACCOUNT_TYPE_MINT
    {
        return None;
    }
    let mut pos = TOKEN_2022_TLV_START;
    while pos + 4 <= mint_data.len() {
        let ext_type = u16::from_le_bytes([mint_data[pos], mint_data[pos + 1]]);
        if ext_type == 0 {
            break;
        }
        let ext_len = u16::from_le_bytes([mint_data[pos + 2], mint_data[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = val_start.checked_add(ext_len)?;
        if val_end > mint_data.len() {
            break;
        }
        if ext_type == EXT_TRANSFER_HOOK && ext_len >= 64 {
            let prog: [u8; 32] = mint_data[val_start + 32..val_start + 64].try_into().ok()?;
            return (prog != [0u8; 32]).then_some(Address::new_from_array(prog));
        }
        pos = val_end;
    }
    None
}

/// Derive the canonical SPL TransferHook `ExtraAccountMetaList` PDA
/// (`["extra-account-metas", mint]` under `hook_program_id`).
pub fn derive_extra_account_meta_list_pda(
    mint: &Address,
    hook_program_id: &Address,
) -> (Address, u8) {
    Address::find_program_address(&[b"extra-account-metas", mint.as_ref()], hook_program_id)
}

/// Fail-closed Token-2022 self-pay safety classifier matching `inspectToken2022UnsafeSelfPay`
/// in `@audren-xyz/sdk` bit-for-bit. Returns `true` if the mint carries extensions unsafe for
/// gateway/relayer self-pay fee credit (`NonTransferable`, `PermanentDelegate`, active/mutable
/// `TransferHook`, `DefaultAccountState=Frozen`, `InterestBearingConfig`, `ScaledUiAmount`,
/// `Pausable`, mutable `TransferFeeConfig` authority, `> 500 bps` transfer fee, or malformed TLV).
pub fn inspect_token2022_unsafe_self_pay(mint_data: &[u8]) -> bool {
    if mint_data.len() == 82 {
        return false;
    }
    if mint_data.len() <= TOKEN_2022_ACCOUNT_TYPE_OFFSET
        || mint_data[TOKEN_2022_ACCOUNT_TYPE_OFFSET] != TOKEN_2022_ACCOUNT_TYPE_MINT
        || mint_data[82..TOKEN_2022_ACCOUNT_TYPE_OFFSET]
            .iter()
            .any(|&b| b != 0)
    {
        return true;
    }
    let mut pos = TOKEN_2022_TLV_START;
    while pos < mint_data.len() {
        if pos + 2 > mint_data.len() {
            return true;
        }
        let ext_type = u16::from_le_bytes([mint_data[pos], mint_data[pos + 1]]);
        // SPL Token-2022 uses a 2-byte `ExtensionType::Uninitialized` (`0x0000`) terminator
        // (including 355 -> 357 byte Multisig::LEN padding in `adjust_len_for_multisig`).
        if ext_type == 0 {
            break;
        }
        if pos + 4 > mint_data.len() {
            return true;
        }
        let ext_len = u16::from_le_bytes([mint_data[pos + 2], mint_data[pos + 3]]) as usize;
        let val_start = pos + 4;
        let Some(val_end) = val_start.checked_add(ext_len) else {
            return true;
        };
        if val_end > mint_data.len() {
            return true;
        }
        match ext_type {
            EXT_NON_TRANSFERABLE
            | EXT_PERMANENT_DELEGATE
            | EXT_INTEREST_BEARING_CONFIG
            | EXT_SCALED_UI_AMOUNT
            | EXT_PAUSABLE => return true,
            EXT_DEFAULT_ACCOUNT_STATE => {
                if ext_len < 1 || mint_data[val_start] == 2 {
                    return true;
                }
            }
            EXT_TRANSFER_HOOK => {
                if ext_len < 64 || mint_data[val_start..val_start + 64].iter().any(|&b| b != 0) {
                    return true;
                }
            }
            EXT_TRANSFER_FEE_CONFIG => {
                if ext_len < 108 {
                    return true;
                }
                if mint_data[val_start..val_start + 32].iter().any(|&b| b != 0) {
                    return true;
                }
                let older_bps =
                    u16::from_le_bytes([mint_data[val_start + 88], mint_data[val_start + 89]]);
                let newer_bps =
                    u16::from_le_bytes([mint_data[val_start + 106], mint_data[val_start + 107]]);
                if older_bps > 500 || newer_bps > 500 {
                    return true;
                }
            }
            _ => {}
        }
        pos = val_end;
    }
    false
}

/// Active SPL Token-2022 `TransferFeeConfig` schedule for a given cluster epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token2022TransferFee {
    pub bps: u16,
    pub max_fee: u64,
    pub epoch: u64,
}

/// Parse a Token-2022 mint's `TransferFeeConfig` TLV extension (`type = 1`, `>= 108 B`)
/// and select the active fee schedule for `current_epoch` (`newer` if `current_epoch >= newer.epoch`,
/// else `older`). Returns `None` for Classic SPL mints, mints without `TransferFeeConfig`, or `bps == 0`.
pub fn parse_token2022_transfer_fee_config(
    mint_data: &[u8],
    current_epoch: u64,
) -> Option<Token2022TransferFee> {
    if mint_data.len() <= TOKEN_2022_TLV_START
        || mint_data[TOKEN_2022_ACCOUNT_TYPE_OFFSET] != TOKEN_2022_ACCOUNT_TYPE_MINT
    {
        return None;
    }
    let mut pos = TOKEN_2022_TLV_START;
    while pos + 4 <= mint_data.len() {
        let ext_type = u16::from_le_bytes([mint_data[pos], mint_data[pos + 1]]);
        if ext_type == 0 {
            break;
        }
        let ext_len = u16::from_le_bytes([mint_data[pos + 2], mint_data[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = val_start.checked_add(ext_len)?;
        if val_end > mint_data.len() {
            break;
        }
        if ext_type == EXT_TRANSFER_FEE_CONFIG && ext_len >= 108 {
            let older_epoch =
                u64::from_le_bytes(mint_data[val_start + 72..val_start + 80].try_into().ok()?);
            let older_max_fee =
                u64::from_le_bytes(mint_data[val_start + 80..val_start + 88].try_into().ok()?);
            let older_bps =
                u16::from_le_bytes(mint_data[val_start + 88..val_start + 90].try_into().ok()?);

            let newer_epoch =
                u64::from_le_bytes(mint_data[val_start + 90..val_start + 98].try_into().ok()?);
            let newer_max_fee =
                u64::from_le_bytes(mint_data[val_start + 98..val_start + 106].try_into().ok()?);
            let newer_bps =
                u16::from_le_bytes(mint_data[val_start + 106..val_start + 108].try_into().ok()?);

            let active = if current_epoch >= newer_epoch {
                Token2022TransferFee {
                    bps: newer_bps,
                    max_fee: newer_max_fee,
                    epoch: newer_epoch,
                }
            } else {
                Token2022TransferFee {
                    bps: older_bps,
                    max_fee: older_max_fee,
                    epoch: older_epoch,
                }
            };
            return (active.bps > 0).then_some(active);
        }
        pos = val_end;
    }
    None
}

/// Compute exact net received base units after SPL Token-2022 `TransferFee` ceiling deduction,
/// matching `computeToken2022NetAmount` in `@audren-xyz/sdk` bit-for-bit.
pub fn compute_token2022_net_amount(gross_amount: u64, fee: Option<Token2022TransferFee>) -> u64 {
    let Some(fee) = fee else {
        return gross_amount;
    };
    if fee.bps == 0 || gross_amount == 0 {
        return gross_amount;
    }
    let raw_fee: u64 = if fee.bps >= 10_000 {
        gross_amount
    } else {
        ((gross_amount as u128) * (fee.bps as u128)).div_ceil(10_000) as u64
    };
    let capped = raw_fee.min(fee.max_fee);
    gross_amount.saturating_sub(capped)
}

/// Compute the exact net input amount that arrives in `escrow_in_ata` after `ExecViaEscrow`
/// transfers `gross_amount_in` from `vault_in_ata` to `escrow_in_ata`, so external DEX router
/// quotes for Token-2022 fee-bearing input mints never exceed available escrow balance.
pub fn compute_exec_router_input_amount(
    gross_amount_in: u64,
    input_mint_data: Option<&[u8]>,
    current_epoch: u64,
) -> u64 {
    let fee = input_mint_data.and_then(|d| parse_token2022_transfer_fee_config(d, current_epoch));
    compute_token2022_net_amount(gross_amount_in, fee)
}

/// Sample an unbiased uniform `ExecViaEscrow` shard ID in `0..num_shards`, independent of input notes.
/// Uses fallible OS CSPRNG rejection sampling so no panic path exists even if OS entropy fails.
pub fn pick_random_escrow_shard(num_shards: u8) -> Result<u8, ClientError> {
    if num_shards == 0 || (num_shards as usize) > NUM_ESCROW_SHARDS {
        return Err(ClientError::InvalidEncoding("num_shards out of range"));
    }
    let limit = u8::MAX - (u8::MAX % num_shards);
    let mut buf = [0u8; 1];
    loop {
        OsRng
            .try_fill_bytes(&mut buf)
            .map_err(|_| ClientError::Crypto("OS CSPRNG unavailable"))?;
        if buf[0] < limit {
            return Ok(buf[0] % num_shards);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_t22_mint_with_transfer_fee(
        older_epoch: u64,
        older_max: u64,
        older_bps: u16,
        newer_epoch: u64,
        newer_max: u64,
        newer_bps: u16,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 166 + 4 + 108];
        buf[44] = 6;
        buf[45] = 1;
        buf[TOKEN_2022_ACCOUNT_TYPE_OFFSET] = TOKEN_2022_ACCOUNT_TYPE_MINT;
        buf[166..168].copy_from_slice(&EXT_TRANSFER_FEE_CONFIG.to_le_bytes());
        buf[168..170].copy_from_slice(&108u16.to_le_bytes());
        let v = 170;
        buf[v + 72..v + 80].copy_from_slice(&older_epoch.to_le_bytes());
        buf[v + 80..v + 88].copy_from_slice(&older_max.to_le_bytes());
        buf[v + 88..v + 90].copy_from_slice(&older_bps.to_le_bytes());
        buf[v + 90..v + 98].copy_from_slice(&newer_epoch.to_le_bytes());
        buf[v + 98..v + 106].copy_from_slice(&newer_max.to_le_bytes());
        buf[v + 106..v + 108].copy_from_slice(&newer_bps.to_le_bytes());
        buf
    }

    #[test]
    fn token2022_transfer_fee_config_and_exec_router_input_deduction() {
        let mint = make_t22_mint_with_transfer_fee(100, 5_000, 100, 200, 10_000, 250);

        let fee_150 = parse_token2022_transfer_fee_config(&mint, 150);
        assert_eq!(
            fee_150,
            Some(Token2022TransferFee {
                bps: 100,
                max_fee: 5_000,
                epoch: 100,
            })
        );
        // ceil(10_001 * 100 / 10_000) = 101 -> net = 9_900
        assert_eq!(compute_token2022_net_amount(10_001, fee_150), 9_900);
        // capped at max_fee = 5_000 -> net = 995_000
        assert_eq!(compute_token2022_net_amount(1_000_000, fee_150), 995_000);
        assert_eq!(compute_exec_router_input_amount(10_001, Some(&mint), 150), 9_900);

        let fee_200 = parse_token2022_transfer_fee_config(&mint, 200);
        assert_eq!(
            fee_200,
            Some(Token2022TransferFee {
                bps: 250,
                max_fee: 10_000,
                epoch: 200,
            })
        );
        assert_eq!(compute_exec_router_input_amount(100_000, Some(&mint), 200), 97_500);

        // Classic SPL 82-byte mint or None -> unchanged
        let classic = vec![0u8; 82];
        assert_eq!(parse_token2022_transfer_fee_config(&classic, 200), None);
        assert_eq!(compute_exec_router_input_amount(100_000, Some(&classic), 200), 100_000);
        assert_eq!(compute_exec_router_input_amount(100_000, None, 200), 100_000);
    }

    #[test]
    fn random_shard_helper_validates_bounds() {
        for _ in 0..64 {
            assert!(pick_random_escrow_shard(16).unwrap() < 16);
        }
        assert!(pick_random_escrow_shard(0).is_err());
        assert!(pick_random_escrow_shard(17).is_err());
    }

    #[test]
    fn default_gateway_urls_match_canonical_endpoints() {
        assert_eq!(DEFAULT_GATEWAY_URL, "https://gateway.audren.xyz");
        assert_eq!(DEFAULT_DEVNET_GATEWAY_URL, "https://devnet-gateway.audren.xyz");
    }

    #[test]
    fn token2022_transfer_hook_tlv_and_unsafe_self_pay_inspection() {
        let hook_prog = Address::new_from_array([0x77u8; 32]);
        let mint_addr = Address::new_from_array([0x88u8; 32]);
        let mut buf = vec![0u8; 166 + 4 + 64];
        buf[44] = 6;
        buf[45] = 1;
        buf[TOKEN_2022_ACCOUNT_TYPE_OFFSET] = TOKEN_2022_ACCOUNT_TYPE_MINT;
        buf[166..168].copy_from_slice(&EXT_TRANSFER_HOOK.to_le_bytes());
        buf[168..170].copy_from_slice(&64u16.to_le_bytes());
        buf[170 + 32..170 + 64].copy_from_slice(hook_prog.as_ref());

        assert_eq!(parse_token2022_transfer_hook(&buf), Some(hook_prog));
        let (pda, _) = derive_extra_account_meta_list_pda(&mint_addr, &hook_prog);
        assert_ne!(pda, Address::default());
        assert!(inspect_token2022_unsafe_self_pay(&buf));

        // Zero hook program id -> None
        let mut zero_hook = buf.clone();
        zero_hook[170 + 32..170 + 64].fill(0);
        assert_eq!(parse_token2022_transfer_hook(&zero_hook), None);
        assert!(!inspect_token2022_unsafe_self_pay(&zero_hook));

        // PermanentDelegate extension -> unsafe self-pay
        let mut perm_buf = vec![0u8; 166 + 4 + 32];
        perm_buf[TOKEN_2022_ACCOUNT_TYPE_OFFSET] = TOKEN_2022_ACCOUNT_TYPE_MINT;
        perm_buf[166..168].copy_from_slice(&EXT_PERMANENT_DELEGATE.to_le_bytes());
        perm_buf[168..170].copy_from_slice(&32u16.to_le_bytes());
        perm_buf[170..202].fill(0x33);
        assert!(inspect_token2022_unsafe_self_pay(&perm_buf));
    }

    #[test]
    fn prepare_exec_via_escrow_action_promotes_writability_and_rejects_forbidden_accounts() {
        let prog = Address::new_from_array(audren_core::AUDREN_PROGRAM_ID);
        let router = Address::new_from_array([0x11u8; 32]);
        let (escrow, _) = crate::pda::derive_escrow_pda(&prog, 0, 3);
        let (pool_pda, _) = crate::pda::derive_pool_pda(&prog, 0);
        let mint_in = Address::new_from_array([0x22u8; 32]);
        let mint_out = Address::new_from_array([0x33u8; 32]);
        let classic = Address::new_from_array(audren_core::CLASSIC_TOKEN_PROGRAM_ID);
        let external = Address::new_from_array([0x44u8; 32]);

        let prepared = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &mint_in,
            Some(&mint_out),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions::default(),
            &[
                AudrenAccountMeta::readonly(escrow, true),
                AudrenAccountMeta::readonly(external, false),
            ],
            None,
            None,
            &[external],
        )
        .unwrap();
        assert!(prepared.router_accounts[0].is_writable && !prepared.router_accounts[0].is_signer);
        assert!(prepared.router_accounts[1].is_writable);
        assert!(prepared.escrow_in_ata.is_some());
        assert!(prepared.escrow_out_ata.is_some());
        assert_eq!(
            prepared.vault_out_ata,
            derive_ata(&prepared.vault_auth, &classic, &mint_out)
        );

        // native_sol_in skips escrow_in_ata; native_sol_out skips escrow_out_ata;
        // zero_output always derives vault_out_ata & vault_guard_out and only skips escrow_out_ata
        // when combined with native_sol_in && out_mint == input_mint (matching program/src/lib.rs).
        let wsol = Address::new_from_array(WSOL_MINT);
        let native_in = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&mint_out),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                native_sol_in: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(native_in.escrow_in_ata.is_none());
        assert!(native_in.escrow_out_ata.is_some());
        assert_eq!(
            native_in.vault_out_ata,
            derive_ata(&native_in.vault_auth, &classic, &mint_out)
        );

        let native_out = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &mint_in,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                native_sol_out: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(native_out.escrow_in_ata.is_some());
        assert!(native_out.escrow_out_ata.is_none());
        assert_eq!(
            native_out.vault_out_ata,
            derive_ata(&native_out.vault_auth, &classic, &wsol)
        );

        // zero_output with SPL input (output_mint omitted -> defaults to input_mint)
        let zero_out = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &mint_in,
            None,
            &classic,
            None,
            ExecViaEscrowOptions {
                zero_output: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(zero_out.escrow_in_ata.is_some());
        assert_eq!(zero_out.escrow_out_ata, zero_out.escrow_in_ata);
        assert_eq!(zero_out.vault_out_ata, zero_out.vault_in_ata);

        // zero_output + native_sol_in with same mint skips escrow_out_ata
        let zero_out_native_same = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            None,
            &classic,
            None,
            ExecViaEscrowOptions {
                zero_output: true,
                native_sol_in: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(zero_out_native_same.escrow_in_ata.is_none());
        assert!(zero_out_native_same.escrow_out_ata.is_none());
        assert_eq!(
            zero_out_native_same.vault_out_ata,
            zero_out_native_same.vault_in_ata
        );

        // zero_output with distinct output_mint still forbids vault_out_ata & vault_guard_out and promotes escrow_out_ata
        let expected_esc_out = derive_ata(&escrow, &classic, &mint_out);
        let expected_vault_out = derive_ata(&prepared.vault_auth, &classic, &mint_out);
        let (expected_vg_out, _) = derive_vault_guard_pda(&prog, 0, &mint_out);
        let zero_out_diff = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&mint_out),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                zero_output: true,
                native_sol_in: true,
                ..ExecViaEscrowOptions::default()
            },
            &[
                AudrenAccountMeta::readonly(escrow, true),
                AudrenAccountMeta::readonly(expected_esc_out, false),
            ],
            None,
            None,
            &[],
        )
        .unwrap();
        assert!(zero_out_diff.escrow_in_ata.is_none());
        assert_eq!(zero_out_diff.escrow_out_ata, Some(expected_esc_out));
        assert_eq!(zero_out_diff.vault_out_ata, expected_vault_out);
        assert!(zero_out_diff.router_accounts[1].is_writable);
        for forbidden_out in [expected_vault_out, expected_vg_out] {
            assert!(prepare_exec_via_escrow_action(
                &prog,
                0,
                3,
                &router,
                &wsol,
                Some(&mint_out),
                &classic,
                Some(&classic),
                ExecViaEscrowOptions {
                    zero_output: true,
                    native_sol_in: true,
                    ..ExecViaEscrowOptions::default()
                },
                &[AudrenAccountMeta::readonly(forbidden_out, false)],
                None,
                None,
                &[],
            )
            .is_err());
        }

        // zero_output + native_sol_out must fail closed
        assert!(prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                zero_output: true,
                native_sol_out: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .is_err());

        // same-mint matching native-SOL mode + positive output + refund_leftover must fail BEFORE proving
        assert!(prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                refund_leftover: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .is_err());

        // Same-mint with zero_output + refund_leftover OR mixed native_sol_in/native_sol_out remains valid
        assert!(prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                zero_output: true,
                refund_leftover: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .is_ok());
        assert!(prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                native_sol_in: true,
                native_sol_out: false,
                refund_leftover: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .is_ok());

        // zero_output + fee_on_output must fail closed
        assert!(prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &wsol,
            Some(&wsol),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions {
                zero_output: true,
                fee_on_output: true,
                ..ExecViaEscrowOptions::default()
            },
            &[AudrenAccountMeta::readonly(escrow, true)],
            None,
            None,
            &[],
        )
        .is_err());

        // Forbidden Audren pool PDA inside action accounts must fail closed!
        let err = prepare_exec_via_escrow_action(
            &prog,
            0,
            3,
            &router,
            &mint_in,
            Some(&mint_out),
            &classic,
            Some(&classic),
            ExecViaEscrowOptions::default(),
            &[AudrenAccountMeta::readonly(pool_pda, false)],
            None,
            None,
            &[],
        );
        assert!(err.is_err());
    }
}
