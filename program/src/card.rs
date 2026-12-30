//! **100% Post-Quantum Hash-Based Spending Card (`0x0C InitSpendingCard` + `0x0F CardPay` + `0x11 CardReclaim`)**
//!
//! - Tweaked-SHA-256 WOTS+ (`W = 16, N = 16 B, 35` chains, **Depth-10 Merkle tree = `1,024` taps**, `896 B` proof,
//!   monotonic skip-forward `leaf_idx >= next_tap` + `expiry_slot` prevents on-chain replay of consumed tap indices;
//!   preventing multi-signature WOTS+ leaf reuse requires exclusive durable local signing state on a single device,
//!   with independent cards per device for multi-device use).
//! - **Immutable PDA Seed `["audren2_crd", card_id, config_hash]`**, canonical program-derived `card_ata = PDA(["audren2_crda", card_pda])`,
//!   validated `reclaim_dest`, and permanent `16 B` `MAGIC_CARD_CLOSED` tombstone —
//!   zero init squatting, zero `card_ata` front-running, zero substitute-ATA hijack, zero post-close re-init.
//! - **1 TX EVEN TODAY on Solana's `4,096 B` cap (`~1.3 KB` wire)**, `< 65,000 CU`, **ZERO per-coffee nullifier rent**,
//!   funded PRIVATELY & unlinkably from the `889M` `MaspPool` via a single `0x04 SpendMasp`!
//! - **Lost-Phone Recovery (`0x11 CardReclaim`):**
//!   - `mode = 0`: Zero-wait **100% Deterministic Stateless Cold-Seed WOTS+ Reclaim** (`576 B` signature inside a `578 B`
//!     instruction over immutable `(card_pda, reclaim_dest)`; rebuilding from seed produces the identical signature,
//!     and the signature is payer-agnostic while SOL/token proceeds route strictly to `reclaim_dest`)
//!     -> sweeps remaining balance to `reclaim_dest` (subject to applicable Token-2022 transfer fees and retained `16 B`
//!     tombstone rent; for SPL/Token-2022, closed `card_ata` and excess PDA rent refund to reclaim payer `accounts[0]`)
//!     and permanently tombstones the card!
//!   - `mode = 1`: Permissionless Inactivity Timeout Reclaim after `reclaim_after_slot`
//!     -> sweeps remaining balance to `reclaim_dest` under the same fee, tombstone-rent, and SPL/Token-2022 excess-rent rules
//!     and permanently tombstones the card!
//!   - `mode = 2`: Permissionless sweep of SOL that reached a card AFTER it was closed, from the tombstone to the same
//!     immutable `reclaim_dest`. The tombstone stores nothing but its magic; the caller supplies the card's public
//!     parameters and the program checks them against the card's own address.

use audren_core::{CARD_FLAG_RE_SHIELD, CARD_RESHIELD_TAIL_LEN, CARD_SWEEP_CLOSED_LEN, MAX_ROUTER_ACCOUNTS};
use audren_stark_core::{
    field::{amount_to_limbs, digest_from_bytes, Digest},
    poseidon2::hash_note,
    sha_backend::Sha256Backend,
    wallet::card_pq::{
        compute_card_swap_reshield_dst, verify_card_reclaim_sig, verify_card_sig, verify_card_swap_sig, CardSwap, CardTap,
        CardTerms, CARD_HINT_LEN, CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN,
    },
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};

use crate::helpers::*;
use crate::SolSha256;

/// `0x0C InitSpendingCard` — Initialize a `1,024`-tap Post-Quantum WOTS+ Spending Card PDA
/// (`["audren2_crd", card_id_32B, config_hash_32B]`, `304 B`) + atomically create canonical `card_ata` (`["audren2_crda", card_pda]`)!
///
/// Data (`157 B`):
/// - `[0]`        `disc = 0x0C`
/// - `[1]`        `asset_kind` (`0 = SOL, 1 = SPL, 2 = T22`)
/// - `[2]`        `card_bump` (`u8`)
/// - `[3]`        `allow_freezable` (`0` or `1`)
/// - `[4]`        `card_ata_bump` (`u8`, canonical bump for `["audren2_crda", card_pda]`; `0` for SOL)
/// - `[5..37]`    `card_id` (`[u8; 32]`, name of the key tree, see `CardTerms::card_id`)
/// - `[37..69]`   `wots_root` (`[u8; 32]`, Depth-10 Merkle root of 1,024 tweaked WOTS+ keys bound to `card_id`)
/// - `[69..101]`  `recovery_root` (`[u8; 32]`, deterministic single-key Cold-Seed WOTS+ recovery PK)
/// - `[101..133]` `reclaim_dest` (`[u8; 32]`, validated cold destination for both `mode=0` & `mode=1` reclaim!)
/// - `[133..141]` `inactivity_slots` (`u64`: `0` = timeout disabled, `> 0` = slots after last tap)
/// - `[141..157]` `hint` (`[u8; 16]`, encrypted Card number for the owner's recovery from the seed)
///
/// Accounts:
/// - SOL:     `[payer (signer, wr), card_pda (wr), system_prog, pool_config (ro)]` (4)
/// - SPL/T22: `[payer (signer, wr), card_pda (wr), system_prog, mint (ro), token_prog (ro), card_ata (wr), reclaim_dest_acc (ro),
///   pool_config (ro)]` (8)
///
/// `pool_config` (of any epoch) says which cluster this is.
#[inline(never)]
pub(crate) fn ix_init_spending_card(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 157 || accounts.len() < 4 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_sys_prog(&accounts[2])?;

    let asset_kind = data[1];
    let card_bump = data[2];
    let allow_freezable = data[3];
    let card_ata_bump = data[4];
    if allow_freezable > 1 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let card_id: [u8; 32] = data[5..37].try_into().unwrap();
    let wots_root: [u8; 32] = data[37..69].try_into().unwrap();
    let recovery_root: [u8; 32] = data[69..101].try_into().unwrap();
    let reclaim_dest: [u8; 32] = data[101..133].try_into().unwrap();
    let inactivity_slots = read_u64_le(data, 133);
    if is_all_zero(&card_id) || is_all_zero(&wots_root) || is_all_zero(&recovery_root) || is_all_zero(&reclaim_dest) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }

    let mut mint_key = [0u8; 32];
    let mut tok_prog_key = [0u8; 32];
    let decimals = match asset_kind {
        ASSET_NATIVE_SOL => 9u8,
        ASSET_SPL_TOKEN => {
            if accounts.len() < 8 || accounts[4].address().as_ref() != SPL_TOKEN_ID {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
            let dec = validate_classic_spl_mint(&accounts[3], allow_freezable == 1)?;
            mint_key.copy_from_slice(accounts[3].address().as_ref());
            tok_prog_key = SPL_TOKEN_ID;
            dec
        }
        ASSET_TOKEN_2022 => {
            if accounts.len() < 8 || accounts[4].address().as_ref() != TOKEN_2022_ID {
                return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
            }
            let dec = validate_token_2022_mint(&accounts[3], allow_freezable == 1)?;
            mint_key.copy_from_slice(accounts[3].address().as_ref());
            tok_prog_key = TOKEN_2022_ID;
            dec
        }
        _ => return Err(ProgramError::Custom(ERR_BAD_IX)),
    };

    let cfg_idx = if asset_kind == ASSET_NATIVE_SOL { 3 } else { 7 };
    let cluster_id = read_pool_config_of(program_id, &accounts[cfg_idx], None)?.cluster_id;
    let hint: [u8; CARD_HINT_LEN] = data[141..157].try_into().unwrap();
    // The address commits to every term of the Card.
    let terms = CardTerms {
        program_id: program_id.as_array(),
        cluster_id: &cluster_id,
        asset_kind,
        mint: &mint_key,
        reclaim_dest: &reclaim_dest,
        inactivity_slots,
    };
    let config_hash = terms.config_hash(SolSha256, &card_id, &wots_root, &recovery_root, &hint);
    check_canonical_pda(program_id, &accounts[1], &[b"audren2_crd", &card_id, &config_hash], card_bump)?;
    // Rejects both live CardAccount AND `MAGIC_CARD_CLOSED` tombstones!
    if accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }

    let card_pda_key: [u8; 32] = accounts[1].address().as_ref().try_into().unwrap();
    let mut card_ata_key = [0u8; 32];
    if asset_kind == ASSET_NATIVE_SOL {
        // Prevent the self-reclaim footgun!
        if reclaim_dest == card_pda_key {
            return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
        }
    } else {
        // Enforce UNIQUE canonical program-derived `card_ata = PDA(["audren2_crda", card_pda])`
        // AND atomically create+initialize it inside `0x0C` (eliminates init front-running 100%!).
        if !accounts[5].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        check_canonical_pda(program_id, &accounts[5], &[b"audren2_crda", &card_pda_key], card_ata_bump)?;
        card_ata_key.copy_from_slice(accounts[5].address().as_ref());
        if accounts[5].data_len() == 0 {
            let ab = [card_ata_bump];
            let ata_seeds = [
                Seed::from(b"audren2_crda".as_slice()),
                Seed::from(card_pda_key.as_slice()),
                Seed::from(ab.as_slice()),
            ];
            let space = if asset_kind == ASSET_TOKEN_2022 && t22_mint_has_transfer_fee(&accounts[3]) {
                178usize
            } else {
                165usize
            };
            create_pda_account_safe(
                &accounts[0],
                &accounts[5],
                accounts[4].address(),
                space,
                &[Signer::from(&ata_seeds)],
            )?;
            spl_init_account3(&accounts[4], &accounts[5], &accounts[3], &card_pda_key)?;
        } else {
            let _ = read_verified_token_balance(
                &accounts[5],
                &tok_prog_key,
                &mint_key,
                Some(&card_pda_key),
                true,
            )?;
        }
        // Verify `reclaim_dest` IS a real initialized token account for `(tok_prog, mint)` and != `card_ata`!
        if accounts[6].address().as_ref() != reclaim_dest || reclaim_dest == card_ata_key {
            return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
        }
        let _ = read_verified_token_balance(&accounts[6], &tok_prog_key, &mint_key, None, false)?;
    }

    let cb = [card_bump];
    let seeds = [
        Seed::from(b"audren2_crd".as_slice()),
        Seed::from(card_id.as_slice()),
        Seed::from(config_hash.as_slice()),
        Seed::from(cb.as_slice()),
    ];
    create_pda_account_safe(
        &accounts[0],
        &accounts[1],
        program_id,
        CARD_ACCOUNT_SIZE,
        &[Signer::from(&seeds)],
    )?;

    let now_slot = Clock::get()?.slot;
    let reclaim_after = if inactivity_slots > 0 {
        now_slot.saturating_add(inactivity_slots)
    } else {
        u64::MAX
    };

    let mut d = accounts[1].try_borrow_mut()?;
    d.fill(0);
    d[0..8].copy_from_slice(&MAGIC_CARD);
    d[8..40].copy_from_slice(&card_id);
    d[40..72].copy_from_slice(&wots_root);
    d[72] = asset_kind;
    d[73] = decimals;
    d[74] = card_bump;
    d[75] = 0;
    // d[76..78] = next_tap = 0, d[78..80] = reserved (0)
    d[80..112].copy_from_slice(&mint_key);
    d[112..144].copy_from_slice(&tok_prog_key);
    d[144..176].copy_from_slice(&recovery_root);
    d[176..208].copy_from_slice(&reclaim_dest);
    d[208..216].copy_from_slice(&inactivity_slots.to_le_bytes());
    d[216..224].copy_from_slice(&reclaim_after.to_le_bytes());
    d[224..256].copy_from_slice(&card_ata_key);
    d[256..288].copy_from_slice(&config_hash);
    d[288..304].copy_from_slice(&hint);
    Ok(())
}

/// `0x0F CardPay` — Instant `1-TX` (`~1.3 KB` wire, `< 65k CU`, `0` Nullifier Rent) `1,024`-Tap WOTS+ Card Tap!
///
/// Data (`924 B` exact!):
/// - `[0]`       `disc = 0x0F`
/// - `[1]`       `flags`: `bit 0 = close_card` (closes the card if this tap empties it; anything left, for example tokens
///   a stranger sent to block the close, keeps the card open and the payment still lands), `bit 1 = bind_payer` (only
///   allowed when `fee == 0`)
/// - `[2..4]`    `leaf_idx: u16` (**monotonic skip-forward**: `card.next_tap <= leaf_idx < 1024`!)
/// - `[4..12]`   `amount: u64`
/// - `[12..20]`  `fee: u64`
/// - `[20..28]`  `expiry_slot: u64` (**expiry**: `Clock::slot <= expiry_slot`!)
/// - `[28..924]` `proof: [u8; 896]` (`rand16 || 560 B WOTS+ sig || 320 B Depth-10 Merkle path`)
#[inline(never)]
pub(crate) fn ix_card_pay(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    const CARD_IX_LEN: usize = 28 + CARD_PROOF_LEN; // 924 B
    if data.len() != CARD_IX_LEN || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable() || !accounts[1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }

    let flags = data[1];
    if (flags & !0x03) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let close_card = (flags & 1) != 0;
    let bind_payer = (flags & 2) != 0;
    let leaf_idx = read_u16_le(data, 2);
    let amount = read_u64_le(data, 4);
    let fee = read_u64_le(data, 12);
    let expiry_slot = read_u64_le(data, 20);
    let proof = &data[28..CARD_IX_LEN];

    if (fee > 0 && bind_payer) || (amount == 0 && fee == 0 && !close_card) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let now_slot = Clock::get()?.slot;
    if now_slot > expiry_slot {
        return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
    }
    let _total = amount.checked_add(fee).ok_or(ProgramError::Custom(ERR_VAL_OVERFLOW))?;

    let (
        card_id, wots_root, asset_kind, decimals, card_bump, mint_key, tok_prog_key,
        inactivity_slots, card_ata_key, config_hash,
    ) = {
        let d = accounts[1].try_borrow()?;
        if d.len() != CARD_ACCOUNT_SIZE || d[0..8] != MAGIC_CARD {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let next_tap = read_u16_le(&d, 76);
        // On-chain monotonic skip-forward (`next_tap <= leaf_idx < CARD_MAX_TAPS`) blocks replay of consumed indices;
        // single-device durable local state enforces exclusive leaf allocation across retries.
        if leaf_idx < next_tap || leaf_idx >= CARD_MAX_TAPS {
            return Err(ProgramError::Custom(ERR_CARD_REPLAY));
        }
        (
            <[u8; 32]>::try_from(&d[8..40]).unwrap(),
            <[u8; 32]>::try_from(&d[40..72]).unwrap(),
            d[72],
            d[73],
            d[74],
            <[u8; 32]>::try_from(&d[80..112]).unwrap(),
            <[u8; 32]>::try_from(&d[112..144]).unwrap(),
            read_u64_le(&d, 208),
            <[u8; 32]>::try_from(&d[224..256]).unwrap(),
            <[u8; 32]>::try_from(&d[256..288]).unwrap(),
        )
    };
    check_pda(program_id, &accounts[1], &[b"audren2_crd", &card_id, &config_hash, &[card_bump]])?;

    let (recip_idx, fee_idx) = if asset_kind == ASSET_NATIVE_SOL {
        let need = 3 + usize::from(fee > 0);
        if accounts.len() < need {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        (2usize, if fee > 0 { Some(3usize) } else { None })
    } else if asset_kind == ASSET_SPL_TOKEN || asset_kind == ASSET_TOKEN_2022 {
        let need = 6 + usize::from(fee > 0);
        if accounts.len() < need {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        // Strictly enforce exact bound `card_ata`!
        if !accounts[2].is_writable()
            || accounts[2].address().as_ref() != card_ata_key
            || accounts[3].address().as_ref() != mint_key
            || accounts[4].address().as_ref() != tok_prog_key
        {
            return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
        }
        (5usize, if fee > 0 { Some(6usize) } else { None })
    } else {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    };

    if !accounts[recip_idx].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if let Some(fi) = fee_idx {
        if !accounts[fi].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
    }

    let card_pda_key: [u8; 32] = accounts[1].address().as_ref().try_into().unwrap();
    let recip_key: [u8; 32] = accounts[recip_idx].address().as_ref().try_into().unwrap();
    let relayer_key: [u8; 32] = if let Some(fi) = fee_idx {
        accounts[fi].address().as_ref().try_into().unwrap()
    } else if bind_payer {
        accounts[0].address().as_ref().try_into().unwrap()
    } else {
        [0u8; 32]
    };

    // 1. Verify tweaked-SHA-256 WOTS+ + Depth-10 Merkle signature (`1,024` taps, bound to `card_id`, `config_hash`, `expiry_slot`)
    let tap = CardTap { leaf_idx, expiry_slot, recipient: &recip_key, relayer: &relayer_key, amount, fee, flags };
    verify_card_sig(SolSha256, &card_id, &config_hash, &wots_root, &tap, proof).map_err(ProgramError::Custom)?;

    // 2. Atomically advance `next_tap = leaf_idx + 1` + refresh `reclaim_after_slot` BEFORE transfers!
    {
        let mut d = accounts[1].try_borrow_mut()?;
        d[76..78].copy_from_slice(&(leaf_idx + 1).to_le_bytes());
        if inactivity_slots > 0 {
            let next_rec = now_slot.saturating_add(inactivity_slots);
            d[216..224].copy_from_slice(&next_rec.to_le_bytes());
        }
    }

    // 3. Execute SOL or SPL/T22 transfers (+ optional permanent tombstone closure!)
    if asset_kind == ASSET_NATIVE_SOL {
        let min_rent = Rent::get()?.try_minimum_balance(CARD_ACCOUNT_SIZE)?;
        if amount > 0 {
            if accounts[recip_idx].address() == accounts[1].address() {
                return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
            }
            check_native_payout_recipient(program_id, &accounts[recip_idx])?;
            let (left, right) = accounts.split_at_mut(recip_idx);
            transfer_native_from_vault(&mut left[1], &mut right[0], amount, min_rent)?;
        }
        if let Some(fi) = fee_idx {
            if accounts[fi].address() == accounts[1].address() {
                return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
            }
            check_native_payout_recipient(program_id, &accounts[fi])?;
            let (left, right) = accounts.split_at_mut(fi);
            transfer_native_from_vault(&mut left[1], &mut right[0], fee, min_rent)?;
        }
        // Close only an empty card. Anyone can send 1 lamport here, so a remainder must neither fail the payment nor go to
        // whoever pays the transaction: the card stays open and `reclaim_dest` can still collect it. The same holds for a card
        // below today's rent (the rent rose after it was opened), whose SOL is not all rent.
        if close_card && accounts[1].lamports() == min_rent {
            let (a0, a1) = accounts.split_at_mut(1);
            tombstone_card_account(&mut a1[0], &mut a0[0], u64::MAX)?;
        }
    } else {
        let _bal = read_verified_token_balance(
            &accounts[2],
            &tok_prog_key,
            &mint_key,
            Some(&card_pda_key),
            true,
        )?;
        let cb = [card_bump];
        let seeds = [
            Seed::from(b"audren2_crd".as_slice()),
            Seed::from(card_id.as_slice()),
            Seed::from(config_hash.as_slice()),
            Seed::from(cb.as_slice()),
        ];
        let signer = [Signer::from(&seeds)];
        if amount > 0 {
            if accounts[recip_idx].address() == accounts[2].address() {
                return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
            }
            spl_transfer_checked(
                &accounts[4],
                &accounts[2],
                &accounts[3],
                &accounts[recip_idx],
                &accounts[1],
                amount,
                decimals,
                &signer,
            )?;
        }
        if let Some(fi) = fee_idx {
            if accounts[fi].address() == accounts[2].address() {
                return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
            }
            spl_transfer_checked(
                &accounts[4],
                &accounts[2],
                &accounts[3],
                &accounts[fi],
                &accounts[1],
                fee,
                decimals,
                &signer,
            )?;
        }
        if close_card {
            let rem = read_verified_token_balance(
                &accounts[2],
                &tok_prog_key,
                &mint_key,
                Some(&card_pda_key),
                true,
            )?;
            // Same rule as above: only an empty card closes. SOL that nobody synced on a wrapped-SOL account is not part of
            // the balance; like any other stray SOL it waits on the closed card for `reclaim_dest` (`0x11` mode 2).
            if rem == 0 {
                let (mut card, mut payer) = (accounts[1], accounts[0]);
                close_token_card(&accounts[4], &accounts[3], &accounts[2], &mut card, &mut payer, &signer)?;
            }
        }
    }
    Ok(())
}

/// `0x11 CardReclaim` — **Lost-Phone Spending Card Recovery** (Sweeps remaining funds to immutable `card.reclaim_dest`
/// & permanently tombstones the card, retaining `16 B` tombstone rent; SPL/Token-2022 transfers remain subject to
/// applicable Token-2022 transfer fees, and closed `card_ata` + excess PDA rent refund to reclaim payer `accounts[0]`):
/// - `mode == 0` (**Zero-Wait Deterministic Stateless Cold-Seed WOTS+ Reclaim**):
///   - Data (`578 B`): `[0x11, 0, sig(576)]` (payer-agnostic `576 B` signature over immutable `(config_hash, reclaim_dest)`)
///   - Enforces `dest == card.reclaim_dest` and verifies the deterministic WOTS+ signature over `(config_hash, reclaim_dest)`
///     -> sweeps remaining balance to `card.reclaim_dest` & tombstones card immediately!
/// - `mode == 1` (**Permissionless Inactivity Timeout Reclaim**):
///   - Data (`2 B`): `[0x11, 1]`
///   - Requires `inactivity_slots > 0 && Clock::slot >= reclaim_after_slot && dest == card.reclaim_dest`!
///   - Sweeps remaining balance to `card.reclaim_dest` under the same fee/tombstone/excess-rent rules and tombstones card!
/// - `mode == 2` (**Permissionless Sweep of a Closed Card**, see [`sweep_closed_card`]):
///   - Data (`188 B`): `[0x11, 2, card_bump(1), asset_kind(1), card_id(32), mint(32), wots_root(32), recovery_root(32),
///     inactivity_slots(8), cluster_id(32), hint(16)]`; accounts `[payer (signer, wr), card_pda (wr), reclaim_dest (wr)]` for every asset kind
///
/// The submitter gets back rent only. Any other SOL on an SPL/Token-2022 card or its `card_ata` (for wrapped SOL, also
/// lamports nobody synced) goes to `card.reclaim_dest`.
///
/// Accounts:
/// - SOL:     `[payer (signer, wr), card_pda (wr), dest (wr)]` (3)
/// - SPL/T22: `[payer (signer, wr), card_pda (wr), card_ata (wr), mint (ro, or wr if T22), token_prog (ro), dest_ata (wr)]` (6)
#[inline(never)]
pub(crate) fn ix_card_reclaim(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 2 || accounts.len() < 3 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable() || !accounts[1].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }

    let mode = data[1];
    if mode == 2 {
        return sweep_closed_card(program_id, accounts, data);
    }
    let sig_opt: Option<&[u8]> = match mode {
        0 => {
            if data.len() != 2 + CARD_RECLAIM_SIG_LEN {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            Some(&data[2..2 + CARD_RECLAIM_SIG_LEN])
        }
        1 => {
            if data.len() != 2 {
                return Err(ProgramError::Custom(ERR_BAD_IX));
            }
            None
        }
        _ => return Err(ProgramError::Custom(ERR_BAD_IX)),
    };

    let (
        card_id, asset_kind, decimals, card_bump, mint_key, tok_prog_key,
        recovery_root, reclaim_dest, inactivity_slots, reclaim_after_slot, card_ata_key, config_hash,
    ) = {
        let d = accounts[1].try_borrow()?;
        if d.len() != CARD_ACCOUNT_SIZE || d[0..8] != MAGIC_CARD {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        (
            <[u8; 32]>::try_from(&d[8..40]).unwrap(),
            d[72],
            d[73],
            d[74],
            <[u8; 32]>::try_from(&d[80..112]).unwrap(),
            <[u8; 32]>::try_from(&d[112..144]).unwrap(),
            <[u8; 32]>::try_from(&d[144..176]).unwrap(),
            <[u8; 32]>::try_from(&d[176..208]).unwrap(),
            read_u64_le(&d, 208),
            read_u64_le(&d, 216),
            <[u8; 32]>::try_from(&d[224..256]).unwrap(),
            <[u8; 32]>::try_from(&d[256..288]).unwrap(),
        )
    };
    check_pda(program_id, &accounts[1], &[b"audren2_crd", &card_id, &config_hash, &[card_bump]])?;

    let dest_idx = if asset_kind == ASSET_NATIVE_SOL {
        2usize
    } else if asset_kind == ASSET_SPL_TOKEN || asset_kind == ASSET_TOKEN_2022 {
        if accounts.len() < 6 {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        // Strictly enforce exact canonical bound `card_ata`!
        if !accounts[2].is_writable()
            || accounts[2].address().as_ref() != card_ata_key
            || accounts[3].address().as_ref() != mint_key
            || accounts[4].address().as_ref() != tok_prog_key
        {
            return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
        }
        5usize
    } else {
        return Err(ProgramError::Custom(ERR_BAD_MAGIC));
    };

    if !accounts[dest_idx].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let now_slot = Clock::get()?.slot;
    let card_pda_key: [u8; 32] = accounts[1].address().as_ref().try_into().unwrap();
    let dest_key: [u8; 32] = accounts[dest_idx].address().as_ref().try_into().unwrap();
    // BOTH mode=0 AND mode=1 sweep strictly to immutable `card.reclaim_dest`!
    if dest_key != reclaim_dest {
        return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
    }
    if mode == 0 {
        verify_card_reclaim_sig(
            SolSha256,
            &card_id,
            &config_hash,
            &recovery_root,
            &reclaim_dest,
            sig_opt.unwrap(),
        )
        .map_err(ProgramError::Custom)?;
    } else if inactivity_slots == 0 || now_slot < reclaim_after_slot {
        return Err(ProgramError::Custom(ERR_CARD_RECLAIM_TOO_EARLY));
    }

    // Sweep remaining balance to `reclaim_dest` (subject to T22 transfer fees and retained `16 B` tombstone rent;
    // SPL/T22 closed `card_ata` + excess PDA rent refund to `accounts[0]`) & permanently tombstone CardAccount!
    if asset_kind == ASSET_NATIVE_SOL {
        if accounts[dest_idx].address() == accounts[1].address() {
            return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
        }
        let (left, right) = accounts.split_at_mut(dest_idx);
        tombstone_card_account(&mut left[1], &mut right[0], u64::MAX)?;
    } else {
        sync_native_if_wrapped(&accounts[4], &accounts[2])?;
        let bal = read_verified_token_balance(
            &accounts[2],
            &tok_prog_key,
            &mint_key,
            Some(&card_pda_key),
            true,
        )?;
        let cb = [card_bump];
        let seeds = [
            Seed::from(b"audren2_crd".as_slice()),
            Seed::from(card_id.as_slice()),
            Seed::from(config_hash.as_slice()),
            Seed::from(cb.as_slice()),
        ];
        let signer = [Signer::from(&seeds)];
        if bal > 0 {
            if accounts[dest_idx].address() == accounts[2].address() {
                return Err(ProgramError::Custom(ERR_BAD_RECIPIENT));
            }
            spl_transfer_checked(
                &accounts[4],
                &accounts[2],
                &accounts[3],
                &accounts[dest_idx],
                &accounts[1],
                bal,
                decimals,
                &signer,
            )?;
        }
        let (mut card, mut payer, mut dest) = (accounts[1], accounts[0], accounts[dest_idx]);
        let surplus = close_token_card(&accounts[4], &accounts[3], &accounts[2], &mut card, &mut payer, &signer)?;
        // An empty card can be reclaimed after `reclaim_dest` was closed. The runtime refuses to leave that address with less
        // than its rent, so a small surplus then waits on the closed card (mode 2) instead of blocking the reclaim.
        let dest_rent = Rent::get()?.try_minimum_balance(dest.data_len())?;
        if surplus > 0 && dest.lamports().saturating_add(surplus) >= dest_rent {
            move_lamports_above_tombstone_rent(&mut card, &mut dest, surplus)?;
        }
    }
    Ok(())
}

/// `0x11 CardReclaim` `mode == 2`: sends SOL that reached a card after it was closed to that card's `reclaim_dest`.
///
/// The `16 B` tombstone holds no parameters, but the card's address commits to all of them through `config_hash`. The
/// caller supplies them, and only the true `reclaim_dest` reproduces the address, so anyone may submit this and the SOL
/// can go nowhere else. The tombstone keeps its rent and stays closed forever.
#[inline(never)]
fn sweep_closed_card(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != CARD_SWEEP_CLOSED_LEN || !accounts[2].is_writable() {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    {
        let d = accounts[1].try_borrow()?;
        if d.len() != CARD_TOMBSTONE_SIZE || d[0..8] != MAGIC_CARD_CLOSED {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
    }
    let reclaim_dest: [u8; 32] = accounts[2].address().as_ref().try_into().unwrap();
    let terms = CardTerms {
        program_id: program_id.as_array(),
        cluster_id: data[140..172].try_into().unwrap(),
        asset_kind: data[3],
        mint: data[36..68].try_into().unwrap(),
        reclaim_dest: &reclaim_dest,
        inactivity_slots: read_u64_le(data, 132),
    };
    let config_hash = terms.config_hash(
        SolSha256,
        data[4..36].try_into().unwrap(),
        data[68..100].try_into().unwrap(),
        data[100..132].try_into().unwrap(),
        data[172..188].try_into().unwrap(),
    );
    check_pda(program_id, &accounts[1], &[b"audren2_crd", &data[4..36], &config_hash, &[data[2]]])?;

    let (mut card, mut dest) = (accounts[1], accounts[2]);
    let before = card.lamports();
    move_lamports_above_tombstone_rent(&mut card, &mut dest, u64::MAX)?;
    if card.lamports() == before {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT)); // nothing to sweep
    }
    Ok(())
}

struct CardReshieldSpec {
    epoch: u32,
    owner_pk: Digest,
    rho: Digest,
    defi_nonce: [u8; 12],
    vt_dst: [u8; VIEW_TAG_BYTES],
    mask_dst: [u8; 16],
    dst_asset_id: [audren_stark_core::field::Kb; 2],
    dst_min_deposit: u64,
    tail_start: usize,
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn validate_card_swap_reshield(
    program_id: &Address,
    accounts: &[AccountView],
    tail_bytes: &[u8],
    dst_ata_key: &[u8; 32],
    dst_mint_key: &[u8; 32],
    dst_tp_key: &[u8; 32],
) -> Result<(usize, [u8; 32], CardReshieldSpec), ProgramError> {
    if tail_bytes.len() != CARD_RESHIELD_TAIL_LEN {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let n_router = tail_bytes[0] as usize;
    if n_router == 0 || n_router > MAX_ROUTER_ACCOUNTS {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let epoch = read_u32_le(tail_bytes, 1);
    let owner_pk_raw: [u8; 32] = tail_bytes[5..37].try_into().unwrap();
    let rho_raw: [u8; 32] = tail_bytes[37..69].try_into().unwrap();
    if is_all_zero(&owner_pk_raw) || is_all_zero(&rho_raw) {
        return Err(ProgramError::Custom(ERR_BAD_NOTE));
    }
    let owner_pk = digest_from_bytes(&owner_pk_raw).map_err(ProgramError::Custom)?;
    let rho = digest_from_bytes(&rho_raw).map_err(ProgramError::Custom)?;
    let defi_nonce: [u8; 12] = tail_bytes[69..81].try_into().unwrap();
    let vt_dst: [u8; VIEW_TAG_BYTES] = tail_bytes[81..84].try_into().unwrap();
    let mask_dst: [u8; 16] = tail_bytes[84..100].try_into().unwrap();

    let t = 9 + n_router;
    if accounts.len() < t + 6 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    for i in 0..6 {
        if !accounts[t + i].is_writable() {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
    }
    // Validate MaspPool + RootHistory + PoolConfig for `epoch` and enforce PAUSE_LIVE.
    {
        if !accounts[t].owned_by(program_id) || !accounts[t + 1].owned_by(program_id) {
            return Err(ProgramError::Custom(ERR_BAD_OWNER));
        }
        let pd = accounts[t].try_borrow()?;
        if pd.len() != MASP_POOL_SIZE || pd[0..8] != MAGIC_POOL || read_u32_le(&pd, 8) != epoch {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let ep_b = epoch.to_le_bytes();
        check_pda(program_id, &accounts[t], &[b"audren2_masp", &ep_b, &[pd[12]]])?;
        check_pda(program_id, &accounts[t + 1], &[b"audren2_hist", &ep_b, &[pd[13]]])?;
    }
    let cfg = read_pool_config(program_id, &accounts[t + 2], epoch)?;
    if cfg.paused != PAUSE_LIVE {
        return Err(ProgramError::Custom(ERR_PAUSED));
    }

    // Validate `dst_asset_vault` matches `(epoch, dst_mint_key, dst_tp_key, dst_ata == dst_vault_ata)`.
    let vm = read_asset_vault(program_id, &accounts[t + 3], epoch)?;
    if (vm.asset_kind != ASSET_SPL_TOKEN && vm.asset_kind != ASSET_TOKEN_2022)
        || vm.mint_key != *dst_mint_key
        || vm.tok_prog_key != *dst_tp_key
        || vm.canon_vault_key != *dst_ata_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }

    // Optional per-vault deposit attester gate (`[0; 32]` = 100% permissionless, exact account count!).
    require_deposit_attester(accounts, t + 6, &vm.deposit_attester)?;
    if accounts.len() != t + 6 + usize::from(!is_all_zero(&vm.deposit_attester)) {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }

    let effective_dst = compute_card_swap_reshield_dst(
        SolSha256,
        dst_ata_key,
        epoch,
        &owner_pk_raw,
        &rho_raw,
        &defi_nonce,
        &vt_dst,
        &mask_dst,
    );
    Ok((
        n_router,
        effective_dst,
        CardReshieldSpec {
            epoch,
            owner_pk,
            rho,
            defi_nonce,
            vt_dst,
            mask_dst,
            dst_asset_id: vm.asset_id,
            dst_min_deposit: vm.min_deposit_amount,
            tail_start: t,
        },
    ))
}

#[inline(never)]
fn finish_card_swap_reshield(
    program_id: &Address,
    accounts: &mut [AccountView],
    spec: &CardReshieldSpec,
    net_credit: u64,
) -> ProgramResult {
    if net_credit < spec.dst_min_deposit {
        return Err(ProgramError::Custom(ERR_BAD_AMOUNT));
    }
    let (_, tail) = accounts.split_at_mut(spec.tail_start);
    // tail layout: [0]=masp_pool, [1]=root_hist, [2]=pool_config, [3]=dst_vault, [4]=leaf_page, [5]=memo_page
    record_vault_inflow_and_tvl(&mut tail[3], net_credit, true)?;
    let (v0, v1, v2) = amount_to_limbs(net_credit);
    let cm = hash_note(&spec.owner_pk, &spec.rho, v0, v1, v2, spec.dst_asset_id);
    let global_pos = {
        let (p_s, h_s) = tail.split_at_mut(1);
        append_note_to_masp(&mut p_s[0], &mut h_s[0], cm)?
    };
    append_leaf_to_page(program_id, &mut tail[4], spec.epoch, global_pos, &cm)?;
    let (cfg_s, memo_s) = tail.split_at_mut(5);
    append_defi_dyn_memo(
        program_id,
        &mut cfg_s[2],
        &mut memo_s[0],
        spec.epoch,
        global_pos,
        false,
        &spec.defi_nonce,
        &spec.vt_dst,
        &spec.mask_dst,
        net_credit,
        spec.dst_asset_id,
    )?;
    Ok(())
}

/// `0x12 CardSwap` — Instant `1-TX` Post-Quantum WOTS+ Spending Card -> Jupiter / DEX Swap!
/// Supports up to `64` router accounts via heap-backed `RouterArena` (`< 60k CU` overhead -> `~1.34M CU` free for DEX!).
/// With `CARD_FLAG_RE_SHIELD` (`flags & 0x04`), delivers swap output directly into Audren's canonical
/// `dst_vault_ata` and atomically mints a shielded MASP note + canonical `MEMO_FLAG_DEFI_DST = 2` memo in 1 TX!
///
/// Accounts:
/// - `[0]` `payer` (signer, writable)
/// - `[1]` `card_pda` (writable)
/// - `[2]` `card_ata` (writable, canonical `card.card_ata_key`)
/// - `[3]` `dst_ata` (writable, output token account for `(dst_tok_prog, dst_mint)`; MUST equal `dst_vault_ata` when `re_shield`,
///   and must never belong to the card itself: the router runs with the card's signature and could take such an account)
/// - `[4]` `src_mint` (readonly, or writable if T22 close harvest)
/// - `[5]` `src_tok_prog` (readonly)
/// - `[6]` `dst_mint` (readonly)
/// - `[7]` `dst_tok_prog` (readonly)
/// - `[8]` `router_prog` (readonly)
/// - `[9 .. 9 + n_router]` `router_accs` (`1..=64`)
/// - When `re_shield`: `[masp_pool(W), root_hist(W), pool_config(W), dst_asset_vault(W), leaf_page(W), memo_page(W), (deposit_attester(S))?]`
///
/// Data (`30 + 896 + router_ix_len [+ 100 if re_shield]`):
/// - `[0]`       `disc = 0x12`
/// - `[1]`       `flags` (`bit 0 = close_card`, closes the card if the swap empties it, else leaves it open;
///   `bit 1 = bind_payer`; `bit 2 = re_shield`)
/// - `[2..4]`    `leaf_idx: u16` (`card.next_tap <= leaf_idx < 1024`)
/// - `[4..12]`   `max_in: u64` (`> 0`)
/// - `[12..20]`  `min_out: u64` (`> 0`)
/// - `[20..28]`  `expiry_slot: u64` (`Clock::slot <= expiry_slot`)
/// - `[28..30]`  `router_ix_len: u16`
/// - `[30..926]` `proof: [u8; 896]`
/// - `[926..926+router_ix_len]` `router_ix_data`
/// - Optional when `re_shield` (`100 B`): `[n_router(1), epoch(4), owner_pk(32), rho(32), defi_nonce(12), vt_dst(3), mask_dst(16)]`
#[inline(never)]
pub(crate) fn ix_card_swap(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
    arena_token: ArenaToken,
) -> ProgramResult {
    const HDR_LEN: usize = 30 + CARD_PROOF_LEN; // 926 B
    if data.len() < HDR_LEN || accounts.len() < 10 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[0].is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !accounts[0].is_writable()
        || !accounts[1].is_writable()
        || !accounts[2].is_writable()
        || !accounts[3].is_writable()
    {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    if !accounts[1].owned_by(program_id) {
        return Err(ProgramError::Custom(ERR_BAD_OWNER));
    }

    let flags = data[1];
    if (flags & !0x07) != 0 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    let close_card = (flags & 1) != 0;
    let bind_payer = (flags & 2) != 0;
    let re_shield = (flags & CARD_FLAG_RE_SHIELD) != 0;
    let leaf_idx = read_u16_le(data, 2);
    let max_in = read_u64_le(data, 4);
    let min_out = read_u64_le(data, 12);
    let expiry_slot = read_u64_le(data, 20);
    let router_ix_len = read_u16_le(data, 28) as usize;
    let expected_len = HDR_LEN + router_ix_len + if re_shield { CARD_RESHIELD_TAIL_LEN } else { 0 };
    if max_in == 0 || min_out == 0 || data.len() != expected_len {
        return Err(ProgramError::Custom(if max_in == 0 || min_out == 0 { ERR_BAD_AMOUNT } else { ERR_BAD_IX }));
    }
    let proof = &data[30..HDR_LEN];
    let router_ix_data = &data[HDR_LEN..HDR_LEN + router_ix_len];

    let now_slot = Clock::get()?.slot;
    if now_slot > expiry_slot {
        return Err(ProgramError::Custom(ERR_TICKET_EXPIRED));
    }

    let (
        card_id, wots_root, asset_kind, _decimals, card_bump, mint_key, tok_prog_key,
        inactivity_slots, card_ata_key, config_hash,
    ) = {
        let d = accounts[1].try_borrow()?;
        if d.len() != CARD_ACCOUNT_SIZE || d[0..8] != MAGIC_CARD {
            return Err(ProgramError::Custom(ERR_BAD_MAGIC));
        }
        let next_tap = read_u16_le(&d, 76);
        if leaf_idx < next_tap || leaf_idx >= CARD_MAX_TAPS {
            return Err(ProgramError::Custom(ERR_CARD_REPLAY));
        }
        (
            <[u8; 32]>::try_from(&d[8..40]).unwrap(),
            <[u8; 32]>::try_from(&d[40..72]).unwrap(),
            d[72],
            d[73],
            d[74],
            <[u8; 32]>::try_from(&d[80..112]).unwrap(),
            <[u8; 32]>::try_from(&d[112..144]).unwrap(),
            read_u64_le(&d, 208),
            <[u8; 32]>::try_from(&d[224..256]).unwrap(),
            <[u8; 32]>::try_from(&d[256..288]).unwrap(),
        )
    };
    if asset_kind != ASSET_SPL_TOKEN && asset_kind != ASSET_TOKEN_2022 {
        return Err(ProgramError::Custom(ERR_BAD_IX));
    }
    check_pda(program_id, &accounts[1], &[b"audren2_crd", &card_id, &config_hash, &[card_bump]])?;

    if accounts[2].address().as_ref() != card_ata_key
        || accounts[4].address().as_ref() != mint_key
        || accounts[5].address().as_ref() != tok_prog_key
    {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let dst_mint_key: [u8; 32] = accounts[6].address().as_ref().try_into().unwrap();
    let dst_tp_key: [u8; 32] = accounts[7].address().as_ref().try_into().unwrap();
    if dst_tp_key != SPL_TOKEN_ID && dst_tp_key != TOKEN_2022_ID {
        return Err(ProgramError::Custom(ERR_BAD_TOKEN_ACC));
    }
    let router_id = *accounts[8].address();
    if &router_id == program_id || router_id == pinocchio_system::ID || accounts[2].address() == accounts[3].address() {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }

    let card_pda_key: [u8; 32] = accounts[1].address().as_ref().try_into().unwrap();
    let dst_ata_key: [u8; 32] = accounts[3].address().as_ref().try_into().unwrap();
    let (n_router, sig_dst_key, reshield_opt) = if re_shield {
        let (nr, edst, spec) = validate_card_swap_reshield(
            program_id,
            accounts,
            &data[HDR_LEN + router_ix_len..],
            &dst_ata_key,
            &dst_mint_key,
            &dst_tp_key,
        )?;
        (nr, edst, Some(spec))
    } else {
        let nr = accounts.len() - 9;
        if nr == 0 || nr > MAX_ROUTER_ACCOUNTS {
            return Err(ProgramError::Custom(ERR_BAD_IX));
        }
        (nr, dst_ata_key, None)
    };
    {
        let d = accounts[3].try_borrow()?;
        if d.len() >= 64 && d[32..64] == card_pda_key {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
    }
    // Count SOL that is already on a wrapped-SOL account BEFORE the router runs. `SyncNative` needs no signature, so the
    // router could otherwise spend it beyond `max_in`, or present it as swap output to meet `min_out`.
    sync_native_if_wrapped(&accounts[5], &accounts[2])?;
    sync_native_if_wrapped(&accounts[7], &accounts[3])?;
    let in_pre = read_verified_token_balance(&accounts[2], &tok_prog_key, &mint_key, Some(&card_pda_key), true)?;
    let (in_len, in_lamports) = (accounts[2].data_len(), accounts[2].lamports());
    let out_pre = read_verified_token_balance(&accounts[3], &dst_tp_key, &dst_mint_key, None, false)?;

    // Firewall & router account digest (supports up to 64 accounts in heap RouterArena!)
    let mut r_arena = RouterArena::acquire(arena_token);
    let rbuf = r_arena.as_buf_mut();
    for i in 0..n_router {
        let ra = &accounts[9 + i];
        let a = ra.address();
        if ra.is_signer()
            || a == accounts[0].address()
            || (a != accounts[1].address() && ra.owned_by(program_id))
        {
            return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
        }
        if a != accounts[2].address()
            && a != accounts[3].address()
            && (ra.owner().as_ref() == SPL_TOKEN_ID || ra.owner().as_ref() == TOKEN_2022_ID)
        {
            let rd = ra.try_borrow()?;
            if rd.len() >= 64 && rd[32..64] == card_pda_key {
                return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
            }
        }
        rbuf.keys_buf[i * 32..(i + 1) * 32].copy_from_slice(a.as_ref());
        // `invoke_router_cpi_buf` ALWAYS demotes `card_pda` to readonly-signer in the CPI, so hash exact CPI writability!
        rbuf.flags_buf[i] = u8::from(ra.is_writable() && a != accounts[1].address());
    }
    let router_ix_hash = SolSha256.hash_one(router_ix_data);
    let router_accs_hash = SolSha256.hash_slices(&[&rbuf.keys_buf[..n_router * 32], &rbuf.flags_buf[..n_router]]);
    let bound_payer: [u8; 32] = if bind_payer {
        accounts[0].address().as_ref().try_into().unwrap()
    } else {
        [0u8; 32]
    };

    // 1. Verify tweaked-SHA-256 WOTS+ + Depth-10 Merkle swap signature
    let swap = CardSwap {
        leaf_idx,
        expiry_slot,
        dst_ata: &sig_dst_key,
        router_prog: router_id.as_array(),
        bound_payer: &bound_payer,
        max_in,
        min_out,
        flags,
        router_ix_hash: &router_ix_hash,
        router_accs_hash: &router_accs_hash,
    };
    verify_card_swap_sig(SolSha256, &card_id, &config_hash, &wots_root, &swap, proof).map_err(ProgramError::Custom)?;

    // 2. Checks-Effects-Interactions: advance `next_tap` & refresh `reclaim_after_slot` BEFORE CPI!
    {
        let mut d = accounts[1].try_borrow_mut()?;
        d[76..78].copy_from_slice(&(leaf_idx + 1).to_le_bytes());
        if inactivity_slots > 0 {
            let next_rec = now_slot.saturating_add(inactivity_slots);
            d[216..224].copy_from_slice(&next_rec.to_le_bytes());
        }
    }

    // 3. CPI into DEX router signed ONLY by `card_pda` (readonly-signer!)
    let cb = [card_bump];
    let seeds = [
        Seed::from(b"audren2_crd".as_slice()),
        Seed::from(card_id.as_slice()),
        Seed::from(config_hash.as_slice()),
        Seed::from(cb.as_slice()),
    ];
    let signer = [Signer::from(&seeds)];
    invoke_router_cpi_buf(
        &router_id,
        accounts[1].address(),
        &accounts[9..9 + n_router],
        router_ix_data,
        &signer,
        rbuf,
    )?;

    // 4. Post-CPI strict custody & slippage checks (blocks Approve/SetAuthority/drain!)
    let in_post = read_verified_token_balance(&accounts[2], &tok_prog_key, &mint_key, Some(&card_pda_key), true)?;
    if in_pre.saturating_sub(in_post) > max_in {
        return Err(ProgramError::Custom(ERR_SLIPPAGE));
    }
    // The router holds the card's signature, and Token-2022 accepts it for more than transfers: `Reallocate` can add
    // extensions that make the account refuse later loads, and `WithdrawExcessLamports` takes SOL above the rent. (On a
    // wrapped-SOL account the lamports ARE the balance checked above.)
    if accounts[2].data_len() != in_len || (accounts[2].lamports() < in_lamports && !wraps_sol(&accounts[2])?) {
        return Err(ProgramError::Custom(ERR_ESCROW_FIREWALL));
    }
    let out_post = read_verified_token_balance(&accounts[3], &dst_tp_key, &dst_mint_key, None, false)?;
    let got = out_post.checked_sub(out_pre).ok_or(ProgramError::Custom(ERR_SLIPPAGE))?;
    if got < min_out {
        return Err(ProgramError::Custom(ERR_SLIPPAGE));
    }

    // 4b. Atomic MASP re-shielding (`CARD_FLAG_RE_SHIELD = 0x04`) over exact post-transfer-fee `got`!
    if let Some(ref spec) = reshield_opt {
        finish_card_swap_reshield(program_id, accounts, spec, got)?;
    }

    // 5. Optional card closure + permanent tombstone when emptied. A remainder (which anyone can cause by sending one unit
    // to `card_ata`) leaves the card open instead of undoing a swap that met everything the holder signed.
    if close_card && in_post == 0 {
        let (mut card, mut payer) = (accounts[1], accounts[0]);
        close_token_card(&accounts[5], &accounts[4], &accounts[2], &mut card, &mut payer, &signer)?;
    }
    Ok(())
}
