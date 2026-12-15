//! `audren-client` — Official Rust SDK for **Audren** (`PROTOCOL_VERSION = 1`).
//!
//! Provides:
//! - `AudrenWallet` & `ReadOnlyViewKey` (100% deterministic from one 32-byte master seed!)
//! - Zero-indexer pure `getMultipleAccounts` (`gMA`) sync (`GmaLedgerState::from_pages_verified`)
//! - Pruned 24-bit view-tag Post-Quantum Contact Channels (`0 B` `KemPage` on repeat sends)
//! - RFC 8554 / NIST SP 800-208 `LMS_H10` Spending Card signer + 2-step emergency sweep derivation
//! - Mode 1/2/3 Post-Quantum Selective Disclosure (`disclosure::ThresholdBalanceProof`)
//! - Canonical `audren_*` PDA derivations (`pda`)

pub mod disclosure;
pub mod pda;
pub mod trees;

pub use audren_core;
pub use audren_prover;
pub use audren_stark_core;

use std::collections::HashMap;

use audren_core::{
    DOM_REC_BL_R, DOM_REC_BL_T, DOM_REC_CLOSE, DOM_REC_EPH_R, DOM_REC_EPH_T, DOM_REC_PAD_R,
    DOM_REC_PAD_T, DOM_REC_SWEEP, DOM_SELF_SS, DOM_SPEND_SK, DOM_XWING_SEED, WSOL_MINT,
    XWING_PK_LEN,
};
use audren_prover::address::{encode_compact_address, encode_full_address};
use audren_prover::lms::LmsCardKeypair;
use audren_prover::memos::{
    decode_deposit_memo, decode_tx_memo_body, derive_channel_ss, derive_kb4, derive_kb8,
    ContactChannelTable,
};
use audren_prover::sha256_slices;
use audren_prover::xwing::{decapsulate, derive_public_key};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, sponge_hash_1, sponge_hash_2,
    sponge_hash_3, DigestKb, DOM_NF, DOM_NK, DOM_PK, DOM_STEALTH,
};
use zeroize::Zeroize;

use crate::pda::kem_id_from_pk;
use crate::trees::{GmaLedgerState, LedgerRecord};

/// Compute canonical KoalaBear note nullifier `Poseidon2(DOM_NF, nk, cm, leaf_idx)`.
pub fn compute_nullifier_kb(nk: &DigestKb, cm: &DigestKb, leaf_idx: u32) -> DigestKb {
    let mut id = [Kb::ZERO; 8];
    id[0] = Kb(leaf_idx & 0xFFFF);
    id[1] = Kb((leaf_idx >> 16) & 0xFFFF);
    sponge_hash_3(DOM_NF, nk, cm, &id)
}

/// Unspent shielded note recovered purely from Solana `gMA` accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredNote {
    pub leaf_idx: u32,
    pub amount: u64,
    pub eph: DigestKb,
    pub blind4: [Kb; 4],
    pub asset_id: DigestKb,
    pub nullifier: [u8; 32],
}

/// Mode 2 Read-Only Viewing Key (can scan & audit all balances via `gMA` with ZERO spend authority!).
#[derive(Clone)]
pub struct ReadOnlyViewKey {
    pub spend_pk: DigestKb,
    pub nk: DigestKb,
    pub self_ss: [u8; 32],
    pub xwing_seed: [u8; 32],
    pub xwing_pk: [u8; XWING_PK_LEN],
}

impl ReadOnlyViewKey {
    pub fn compact_address(&self) -> String {
        encode_compact_address(&digest_to_bytes(&self.spend_pk), &kem_id_from_pk(&self.xwing_pk))
    }

    pub fn full_address(&self) -> String {
        encode_full_address(&digest_to_bytes(&self.spend_pk), &self.xwing_pk)
    }

    /// 100% Zero-Indexer Cold Recovery from `GmaLedgerState` (reads ONLY `gMA` page data!).
    /// Auto-discovers PQ Contact Channels from `KemPage` and scans `CompactLedgerPage` in `O(1)` per output.
    /// Also optionally recovers deterministic `0x16 EmergencySweepCard` notes for supplied `(card_nonce, mint)` pairs!
    pub fn recover_from_gma(
        &self,
        gma: &GmaLedgerState,
        known_assets: &[DigestKb],
    ) -> (Vec<RecoveredNote>, usize) {
        let mut by_bidx: HashMap<u64, usize> = HashMap::new();
        for (idx, r) in gma.records.iter().enumerate() {
            match r {
                LedgerRecord::Deposit { bidx, .. } | LedgerRecord::Transact { bidx, .. } => {
                    by_bidx.insert(*bidx, idx);
                }
                LedgerRecord::Exit { .. } => {}
            }
        }

        let mut table = ContactChannelTable::new();
        for ke in &gma.kems {
            let xss = decapsulate(&self.xwing_seed, &ke.ct);
            let ch_ss = derive_channel_ss(&xss);
            let Some(&ri) = by_bidx.get(&ke.bidx) else {
                continue;
            };
            let valid = match &gma.records[ri] {
                LedgerRecord::Deposit { cm0, memo21, .. } => {
                    ke.slot == 0
                        && decode_deposit_memo(&ch_ss, &self.spend_pk, cm0, memo21, known_assets, false)
                            .is_some()
                }
                LedgerRecord::Transact { n_out, nf0, cms, memos, .. } => {
                    (ke.slot as usize) < *n_out
                        && decode_tx_memo_body(
                            &ch_ss,
                            nf0,
                            ke.slot,
                            &self.spend_pk,
                            &cms[ke.slot as usize],
                            &memos[ke.slot as usize],
                            known_assets,
                        )
                        .is_some()
                }
                LedgerRecord::Exit { .. } => false,
            };
            if valid {
                table.register_channel(ch_ss);
            }
        }

        let mut unspent = Vec::new();
        for r in &gma.records {
            match r {
                LedgerRecord::Deposit { bidx, cm0, memo21 } => {
                    if let Some(note) =
                        table.try_decrypt_deposit(&self.self_ss, &self.spend_pk, cm0, memo21, known_assets)
                    {
                        let leaf_idx = (*bidx * 4) as u32;
                        let cm_d = digest_from_bytes(cm0).unwrap();
                        let nf = digest_to_bytes(&compute_nullifier_kb(&self.nk, &cm_d, leaf_idx));
                        if !gma.spent_nfs.contains(&nf) {
                            unspent.push(RecoveredNote {
                                leaf_idx,
                                amount: note.amount,
                                eph: note.eph,
                                blind4: note.blind4,
                                asset_id: note.asset_id,
                                nullifier: nf,
                            });
                        }
                    }
                }
                LedgerRecord::Transact { bidx, n_out, nf0, cms, memos, .. } => {
                    for slot in 0..*n_out {
                        if let Some(note) = table.try_decrypt_tx(
                            &self.self_ss,
                            &self.spend_pk,
                            nf0,
                            slot as u8,
                            &cms[slot],
                            &memos[slot],
                            known_assets,
                        ) {
                            let leaf_idx = (*bidx * 4 + slot as u64) as u32;
                            let cm_d = digest_from_bytes(&cms[slot]).unwrap();
                            let nf = digest_to_bytes(&compute_nullifier_kb(&self.nk, &cm_d, leaf_idx));
                            if !gma.spent_nfs.contains(&nf) {
                                unspent.push(RecoveredNote {
                                    leaf_idx,
                                    amount: note.amount,
                                    eph: note.eph,
                                    blind4: note.blind4,
                                    asset_id: note.asset_id,
                                    nullifier: nf,
                                });
                            }
                        }
                    }
                }
                LedgerRecord::Exit { .. } => {}
            }
        }
        (unspent, table.len())
    }
}

/// Complete Audren Wallet derived deterministically from a single 32-byte `master_seed`.
#[derive(Clone)]
pub struct AudrenWallet {
    master_seed: [u8; 32],
    pub spend_sk: DigestKb,
    pub view: ReadOnlyViewKey,
}

impl Drop for AudrenWallet {
    fn drop(&mut self) {
        self.master_seed.zeroize();
        self.view.self_ss.zeroize();
        self.view.xwing_seed.zeroize();
    }
}

impl AudrenWallet {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let spend_sk = derive_kb8(DOM_SPEND_SK, &master_seed, b"0");
        let spend_pk = sponge_hash_1(DOM_PK, &spend_sk);
        let nk = sponge_hash_1(DOM_NK, &spend_sk);
        let self_ss = sha256_slices(&[DOM_SELF_SS, &master_seed]);
        let xwing_seed = sha256_slices(&[DOM_XWING_SEED, &master_seed]);
        let xwing_pk = derive_public_key(&xwing_seed);
        Self {
            master_seed,
            spend_sk,
            view: ReadOnlyViewKey { spend_pk, nk, self_ss, xwing_seed, xwing_pk },
        }
    }

    /// Derive a deterministic `RFC 8554 LMS_H10` Everyday Spending Card (`card_nonce`) + 2-step emergency recovery secrets.
    pub fn derive_spending_card(&self, card_nonce: u64) -> (LmsCardKeypair, [u8; 32], [u8; 32], [u8; 32]) {
        let cn = card_nonce.to_le_bytes();
        let card_seed = sha256_slices(&[b"audren/pq/card_seed|", &self.master_seed, &cn]);
        let lms_i_h = sha256_slices(&[b"audren/pq/card_i|", &self.master_seed, &cn]);
        let lms_i: [u8; 16] = lms_i_h[0..16].try_into().unwrap();
        let kp = LmsCardKeypair::generate(card_seed, lms_i);
        let rec_close = sha256_slices(&[DOM_REC_CLOSE, &self.master_seed, &cn]);
        let rec_sweep = sha256_slices(&[DOM_REC_SWEEP, &rec_close]);
        let rec_hash = sha256_slices(&[b"audren/pq/rec_hash|", &rec_sweep, &digest_to_bytes(&self.view.spend_pk)]);
        (kp, rec_close, rec_sweep, rec_hash)
    }

    /// Unified 100% Zero-Indexer Cold Recovery from `master_seed` alone!
    /// Recovers:
    /// 1. All ordinary shielded deposits & self-memos
    /// 2. All X-Wing Post-Quantum Contact Channels & received notes
    /// 3. All `0x16 EmergencySweepCard` token notes AND shielded rent notes for cards `0..max_cards`!
    pub fn recover_all_from_gma(
        &self,
        gma: &GmaLedgerState,
        known_mints: &[[u8; 32]],
        max_cards: u64,
    ) -> (Vec<RecoveredNote>, usize) {
        let mut mints_all: Vec<[u8; 32]> = known_mints.to_vec();
        if !mints_all.contains(&WSOL_MINT) {
            mints_all.push(WSOL_MINT);
        }
        let wsol_asset = audren_prover::derive_asset_id_kb(&WSOL_MINT);
        let known_assets: Vec<DigestKb> = mints_all
            .iter()
            .map(audren_prover::derive_asset_id_kb)
            .collect();
        let (mut unspent, chans) = self.view.recover_from_gma(gma, &known_assets);
        let mut seen_leaves: std::collections::HashSet<u32> = unspent.iter().map(|n| n.leaf_idx).collect();

        // Build O(1) 24-bit view-tag lookup table for all deterministic `0x16 EmergencySweepCard` notes!
        struct EmProbe {
            rec_sweep: [u8; 32],
            mint: [u8; 32],
            is_rent: bool,
            close_card: bool,
            mask_amt: u64,
            mask_mtag: u16,
            asset_id: DigestKb,
        }
        let mut vt_map: HashMap<[u8; 3], Vec<EmProbe>> = HashMap::new();
        for cn in 0..max_cards {
            let cn_b = cn.to_le_bytes();
            let rec_close = sha256_slices(&[DOM_REC_CLOSE, &self.master_seed, &cn_b]);
            let rec_sweep = sha256_slices(&[DOM_REC_SWEEP, &rec_close]);
            for mint in &mints_all {
                let tok_asset = audren_prover::derive_asset_id_kb(mint);
                let pad_t = sha256_slices(&[DOM_REC_PAD_T, &rec_sweep, mint]);
                let vt_t: [u8; 3] = pad_t[0..3].try_into().unwrap();
                vt_map.entry(vt_t).or_default().push(EmProbe {
                    rec_sweep,
                    mint: *mint,
                    is_rent: false,
                    close_card: false,
                    mask_amt: u64::from_le_bytes(pad_t[3..11].try_into().unwrap()),
                    mask_mtag: u16::from_le_bytes(pad_t[11..13].try_into().unwrap()),
                    asset_id: tok_asset,
                });
                for close_card in [false, true] {
                    let mut rsalt = [0u8; 33];
                    rsalt[0..32].copy_from_slice(mint);
                    rsalt[32] = u8::from(close_card);
                    let pad_r = sha256_slices(&[DOM_REC_PAD_R, &rec_sweep, &rsalt]);
                    let vt_r: [u8; 3] = pad_r[0..3].try_into().unwrap();
                    vt_map.entry(vt_r).or_default().push(EmProbe {
                        rec_sweep,
                        mint: *mint,
                        is_rent: true,
                        close_card,
                        mask_amt: u64::from_le_bytes(pad_r[3..11].try_into().unwrap()),
                        mask_mtag: u16::from_le_bytes(pad_r[11..13].try_into().unwrap()),
                        asset_id: wsol_asset,
                    });
                }
            }
        }

        for r in &gma.records {
            let LedgerRecord::Deposit { bidx, cm0, memo21 } = r else { continue };
            let leaf_idx = (*bidx * 4) as u32;
            if seen_leaves.contains(&leaf_idx) {
                continue;
            }
            let vt: [u8; 3] = memo21[0..3].try_into().unwrap();
            let Some(probes) = vt_map.get(&vt) else { continue };
            let enc_amt = u64::from_le_bytes(memo21[11..19].try_into().unwrap());
            let enc_mtag = u16::from_le_bytes(memo21[19..21].try_into().unwrap());
            for pr in probes {
                let mtag = enc_mtag ^ pr.mask_mtag;
                if mtag != (pr.asset_id[0].0 as u16) {
                    continue;
                }
                let amount = enc_amt ^ pr.mask_amt;
                let (eph, bl4, cm) = self.emergency_sweep_note_params(
                    &pr.rec_sweep,
                    &pr.mint,
                    pr.is_rent,
                    pr.close_card,
                    amount,
                );
                if &digest_to_bytes(&cm) == cm0 {
                    let nf = digest_to_bytes(&compute_nullifier_kb(&self.view.nk, &cm, leaf_idx));
                    if !gma.spent_nfs.contains(&nf) {
                        seen_leaves.insert(leaf_idx);
                        unspent.push(RecoveredNote {
                            leaf_idx,
                            amount,
                            eph,
                            blind4: bl4,
                            asset_id: pr.asset_id,
                            nullifier: nf,
                        });
                    }
                    break;
                }
            }
        }
        (unspent, chans)
    }

    /// Deterministically compute the exact `(eph, bl4, cm)` for an `0x16 EmergencySweepCard` token or rent note.
    pub fn emergency_sweep_note_params(
        &self,
        rec_sweep: &[u8; 32],
        mint: &[u8; 32],
        is_rent_note: bool,
        close_card: bool,
        amount: u64,
    ) -> (DigestKb, [Kb; 4], DigestKb) {
        if is_rent_note {
            let mut salt = [0u8; 33];
            salt[0..32].copy_from_slice(mint);
            salt[32] = u8::from(close_card);
            let eph = derive_kb8(DOM_REC_EPH_R, rec_sweep, &salt);
            let bl4 = derive_kb4(DOM_REC_BL_R, rec_sweep, &salt);
            let st = sponge_hash_2(DOM_STEALTH, &self.view.spend_pk, &eph);
            let asset = audren_prover::derive_asset_id_kb(&audren_core::WSOL_MINT);
            (eph, bl4, compute_note_cm_kb(&st, &asset, amount, &bl4))
        } else {
            let eph = derive_kb8(DOM_REC_EPH_T, rec_sweep, mint);
            let bl4 = derive_kb4(DOM_REC_BL_T, rec_sweep, mint);
            let st = sponge_hash_2(DOM_STEALTH, &self.view.spend_pk, &eph);
            let asset = audren_prover::derive_asset_id_kb(mint);
            (eph, bl4, compute_note_cm_kb(&st, &asset, amount, &bl4))
        }
    }
}
