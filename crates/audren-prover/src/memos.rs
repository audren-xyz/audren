//! Ultra-Compact 24-Bit View-Tag Memos (`21 B` Deposit, `13 B` Transact/Swap) &
//! Seed-Recoverable Post-Quantum Contact Channels (`O(1)` Pruned Lookahead Scanner).

use std::collections::HashMap;

use audren_core::{
    COMPACT_DEP_MEMO_LEN, COMPACT_TX_MEMO_LEN, DOM_CHAN_SS, DOM_CHAN_VT, DOM_DEP_BL4, DOM_DEP_EPH,
    DOM_DEP_PAD, DOM_DEP_VT, DOM_TX_EPH, DOM_TX_PAD, DOM_TX_RAWBL, DOM_TX_VT, VIEW_TAG_LEN,
};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, digest_to_bytes, sponge_hash_2, DigestKb, DOM_BLIND_0,
    DOM_BLIND_1, DOM_BLIND_2, DOM_STEALTH,
};

use crate::sha256_slices;

/// Forward lookahead window per PQ Contact Channel (tolerates dropped/failed txs without skipping).
pub const CHANNEL_LOOKAHEAD: u32 = 16;

#[inline]
pub fn derive_kb8(dom: &[u8], secret: &[u8; 32], salt: &[u8]) -> DigestKb {
    let d = sha256_slices(&[dom, secret, salt]);
    core::array::from_fn(|i| Kb::new(u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap())))
}

#[inline]
pub fn derive_kb4(dom: &[u8], secret: &[u8; 32], salt: &[u8]) -> [Kb; 4] {
    let d = sha256_slices(&[dom, secret, salt]);
    core::array::from_fn(|i| Kb::new(u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap())))
}

#[inline]
pub fn dom_blind_for_slot(slot: u8) -> u32 {
    match slot {
        0 => DOM_BLIND_0,
        1 => DOM_BLIND_1,
        _ => DOM_BLIND_2,
    }
}

#[inline]
pub fn eff_blind_for_slot(slot: u8, nf0: &DigestKb, raw_blind: &DigestKb) -> [Kb; 4] {
    let h = sponge_hash_2(dom_blind_for_slot(slot), nf0, raw_blind);
    [h[0], h[1], h[2], h[3]]
}

/// Derive a seed-recoverable PQ Contact Channel secret from Send #1's X-Wing shared secret.
#[inline]
pub fn derive_channel_ss(xwing_ss: &[u8; 32]) -> [u8; 32] {
    sha256_slices(&[DOM_CHAN_SS, xwing_ss])
}

/// Compute the 24-bit (`3 B`) ratcheted channel view tag for counter `k`.
#[inline]
pub fn channel_view_tag(channel_ss: &[u8; 32], k: u32) -> [u8; VIEW_TAG_LEN] {
    let h = sha256_slices(&[DOM_CHAN_VT, channel_ss, &k.to_le_bytes()]);
    [h[0], h[1], h[2]]
}

#[inline]
pub fn vt3_to_u32(vt: &[u8; 3]) -> u32 {
    (vt[0] as u32) | ((vt[1] as u32) << 8) | ((vt[2] as u32) << 16)
}

/// Decrypted note payload verified against the on-chain 248-bit `Poseidon2-KB` commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecryptedNote {
    pub amount: u64,
    pub eph: DigestKb,
    pub blind4: [Kb; 4],
    pub asset_id: DigestKb,
}

/// Encode a `21 B` Deposit compact memo (`[vt(3) | dep_nonce(8) | enc_amt(8) | enc_mtag(2)]`).
pub fn encode_deposit_memo(
    ss: &[u8; 32],
    dep_nonce: [u8; 8],
    pk_addr: &DigestKb,
    asset_id: &DigestKb,
    amount: u64,
    chan_k: Option<u32>,
) -> (DigestKb, [Kb; 4], [u8; COMPACT_DEP_MEMO_LEN]) {
    let vt: [u8; 3] = match chan_k {
        Some(k) => channel_view_tag(ss, k),
        None => {
            let h = sha256_slices(&[DOM_DEP_VT, ss, &dep_nonce]);
            [h[0], h[1], h[2]]
        }
    };
    let pad = sha256_slices(&[DOM_DEP_PAD, ss, &dep_nonce]);
    let eph = derive_kb8(DOM_DEP_EPH, ss, &dep_nonce);
    let bl4 = derive_kb4(DOM_DEP_BL4, ss, &dep_nonce);
    let stealth = sponge_hash_2(DOM_STEALTH, pk_addr, &eph);
    let ab = digest_to_bytes(asset_id);
    let enc_amt = amount ^ u64::from_le_bytes(pad[0..8].try_into().unwrap());
    let enc_mtag = u16::from_le_bytes([ab[0], ab[1]]) ^ u16::from_le_bytes([pad[8], pad[9]]);
    let mut memo = [0u8; COMPACT_DEP_MEMO_LEN];
    memo[0..3].copy_from_slice(&vt);
    memo[3..11].copy_from_slice(&dep_nonce);
    memo[11..19].copy_from_slice(&enc_amt.to_le_bytes());
    memo[19..21].copy_from_slice(&enc_mtag.to_le_bytes());
    (stealth, bl4, memo)
}

/// Decode a `21 B` Deposit compact memo and verify its `Poseidon2-KB` commitment on-chain.
pub fn decode_deposit_memo(
    ss: &[u8; 32],
    pk_addr: &DigestKb,
    cm_onchain: &[u8; 32],
    memo: &[u8; COMPACT_DEP_MEMO_LEN],
    known_assets: &[DigestKb],
    check_self_vt: bool,
) -> Option<DecryptedNote> {
    let dep_nonce = &memo[3..11];
    if check_self_vt {
        let vt = sha256_slices(&[DOM_DEP_VT, ss, dep_nonce]);
        if vt[0..3] != memo[0..3] {
            return None;
        }
    }
    let pad = sha256_slices(&[DOM_DEP_PAD, ss, dep_nonce]);
    let amount =
        u64::from_le_bytes(memo[11..19].try_into().unwrap()) ^ u64::from_le_bytes(pad[0..8].try_into().unwrap());
    let mtag = u16::from_le_bytes(memo[19..21].try_into().unwrap()) ^ u16::from_le_bytes([pad[8], pad[9]]);
    let eph = derive_kb8(DOM_DEP_EPH, ss, dep_nonce);
    let blind4 = derive_kb4(DOM_DEP_BL4, ss, dep_nonce);
    let stealth = sponge_hash_2(DOM_STEALTH, pk_addr, &eph);
    for &asset_id in known_assets {
        let ab = digest_to_bytes(&asset_id);
        if u16::from_le_bytes([ab[0], ab[1]]) == mtag
            && &digest_to_bytes(&compute_note_cm_kb(&stealth, &asset_id, amount, &blind4)) == cm_onchain
        {
            return Some(DecryptedNote { amount, eph, blind4, asset_id });
        }
    }
    None
}

/// Output encoding result for a `13 B` Transact / Swap compact memo (`[vt(3) | enc_amt(8) | enc_mtag(2)]`).
pub struct EncodedTxMemo {
    pub stealth: DigestKb,
    pub raw_blind: DigestKb,
    pub eff_blind4: [Kb; 4],
    pub memo: [u8; COMPACT_TX_MEMO_LEN],
    pub dyn_mask: u64,
}

/// Encode a `13 B` Transact or Dynamic Swap compact memo keyed by globally unique `nf0 || [slot]`.
pub fn encode_tx_memo(
    ss: &[u8; 32],
    nf0: &DigestKb,
    slot: u8,
    pk_addr: &DigestKb,
    asset_id: &DigestKb,
    amount: u64,
    chan_k: Option<u32>,
) -> EncodedTxMemo {
    let nf0_b = digest_to_bytes(nf0);
    let mut salt = [0u8; 33];
    salt[0..32].copy_from_slice(&nf0_b);
    salt[32] = slot;
    let vt: [u8; 3] = match chan_k {
        Some(k) => channel_view_tag(ss, k),
        None => {
            let h = sha256_slices(&[DOM_TX_VT, ss, &salt]);
            [h[0], h[1], h[2]]
        }
    };
    let pad = sha256_slices(&[DOM_TX_PAD, ss, &salt]);
    let dyn_mask = u64::from_le_bytes(pad[0..8].try_into().unwrap());
    let eph = derive_kb8(DOM_TX_EPH, ss, &salt);
    let raw_blind = derive_kb8(DOM_TX_RAWBL, ss, &salt);
    let eff_blind4 = eff_blind_for_slot(slot, nf0, &raw_blind);
    let stealth = sponge_hash_2(DOM_STEALTH, pk_addr, &eph);
    let ab = digest_to_bytes(asset_id);
    let enc_amt = amount ^ dyn_mask;
    let enc_mtag = u16::from_le_bytes([ab[0], ab[1]]) ^ u16::from_le_bytes([pad[8], pad[9]]);
    let mut memo = [0u8; COMPACT_TX_MEMO_LEN];
    memo[0..3].copy_from_slice(&vt);
    memo[3..11].copy_from_slice(&enc_amt.to_le_bytes());
    memo[11..13].copy_from_slice(&enc_mtag.to_le_bytes());
    EncodedTxMemo { stealth, raw_blind, eff_blind4, memo, dyn_mask }
}

/// Decode a `13 B` Transact / Dynamic Swap memo body and verify its on-chain `Poseidon2-KB` commitment.
pub fn decode_tx_memo_body(
    ss: &[u8; 32],
    nf0_b: &[u8; 32],
    slot: u8,
    pk_addr: &DigestKb,
    cm_onchain: &[u8; 32],
    memo: &[u8; COMPACT_TX_MEMO_LEN],
    known_assets: &[DigestKb],
) -> Option<DecryptedNote> {
    let nf0 = digest_from_bytes(nf0_b)?;
    let mut salt = [0u8; 33];
    salt[0..32].copy_from_slice(nf0_b);
    salt[32] = slot;
    let pad = sha256_slices(&[DOM_TX_PAD, ss, &salt]);
    let amount =
        u64::from_le_bytes(memo[3..11].try_into().unwrap()) ^ u64::from_le_bytes(pad[0..8].try_into().unwrap());
    let mtag = u16::from_le_bytes(memo[11..13].try_into().unwrap()) ^ u16::from_le_bytes([pad[8], pad[9]]);
    let eph = derive_kb8(DOM_TX_EPH, ss, &salt);
    let raw_blind = derive_kb8(DOM_TX_RAWBL, ss, &salt);
    let blind4 = eff_blind_for_slot(slot, &nf0, &raw_blind);
    let stealth = sponge_hash_2(DOM_STEALTH, pk_addr, &eph);
    for &asset_id in known_assets {
        let ab = digest_to_bytes(&asset_id);
        if u16::from_le_bytes([ab[0], ab[1]]) == mtag
            && &digest_to_bytes(&compute_note_cm_kb(&stealth, &asset_id, amount, &blind4)) == cm_onchain
        {
            return Some(DecryptedNote { amount, eph, blind4, asset_id });
        }
    }
    None
}

struct ChannelState {
    channel_ss: [u8; 32],
    base_k: u32,
    next_index_k: u32,
    consumed: std::collections::HashSet<u32>,
}

/// Pruned 24-bit view-tag index for Post-Quantum Contact Channels (`< 0.1` candidate avg at `100,000` contacts!).
/// Retains unconsumed counters in the sliding window so out-of-order ledger arrivals (e.g. `0, 2, 1`) recover 100%!
#[derive(Default)]
pub struct ContactChannelTable {
    channels: Vec<ChannelState>,
    /// Map from 24-bit view tag -> `(channel_index, counter_k)`.
    vt_index: HashMap<u32, Vec<(usize, u32)>>,
}

impl ContactChannelTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.channels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    pub fn register_channel(&mut self, channel_ss: [u8; 32]) -> usize {
        let ci = self.channels.len();
        self.channels.push(ChannelState {
            channel_ss,
            base_k: 0,
            next_index_k: CHANNEL_LOOKAHEAD,
            consumed: std::collections::HashSet::new(),
        });
        for k in 0..CHANNEL_LOOKAHEAD {
            let key = vt3_to_u32(&channel_view_tag(&channel_ss, k));
            self.vt_index.entry(key).or_default().push((ci, k));
        }
        ci
    }

    fn advance_channel(&mut self, ci: usize, matched_k: u32) {
        let ch_ss = self.channels[ci].channel_ss;
        // Remove ONLY the matched counter `(ci, matched_k)` — keep earlier unconsumed counters live!
        let mkey = vt3_to_u32(&channel_view_tag(&ch_ss, matched_k));
        if let Some(bucket) = self.vt_index.get_mut(&mkey) {
            bucket.retain(|&(c, ck)| !(c == ci && ck == matched_k));
            if bucket.is_empty() {
                self.vt_index.remove(&mkey);
            }
        }
        self.channels[ci].consumed.insert(matched_k);
        // Prune permanently dropped counters older than `matched_k - CHANNEL_LOOKAHEAD` so memory stays <= 2*CHANNEL_LOOKAHEAD!
        let min_keep = matched_k.saturating_sub(CHANNEL_LOOKAHEAD);
        while self.channels[ci].base_k < min_keep {
            let expired_k = self.channels[ci].base_k;
            self.channels[ci].consumed.remove(&expired_k);
            let ekey = vt3_to_u32(&channel_view_tag(&ch_ss, expired_k));
            if let Some(bucket) = self.vt_index.get_mut(&ekey) {
                bucket.retain(|&(c, ck)| !(c == ci && ck == expired_k));
                if bucket.is_empty() {
                    self.vt_index.remove(&ekey);
                }
            }
            self.channels[ci].base_k = expired_k.saturating_add(1);
        }
        loop {
            let bk = self.channels[ci].base_k;
            if !self.channels[ci].consumed.remove(&bk) {
                break;
            }
            self.channels[ci].base_k = bk.saturating_add(1);
        }
        let target_end = matched_k
            .saturating_add(1)
            .saturating_add(CHANNEL_LOOKAHEAD)
            .max(self.channels[ci].base_k.saturating_add(CHANNEL_LOOKAHEAD));
        let cur_end = self.channels[ci].next_index_k;
        if target_end > cur_end {
            for k in cur_end..target_end {
                let key = vt3_to_u32(&channel_view_tag(&ch_ss, k));
                self.vt_index.entry(key).or_default().push((ci, k));
            }
            self.channels[ci].next_index_k = target_end;
        }
    }

    /// Try decrypting a `13 B` Transact/Swap memo against `self_ss` first, then `O(1)` 24-bit channel lookup.
    #[allow(clippy::too_many_arguments)]
    pub fn try_decrypt_tx(
        &mut self,
        self_ss: &[u8; 32],
        pk_addr: &DigestKb,
        nf0_b: &[u8; 32],
        slot: u8,
        cm_onchain: &[u8; 32],
        memo: &[u8; COMPACT_TX_MEMO_LEN],
        known_assets: &[DigestKb],
    ) -> Option<DecryptedNote> {
        let mut salt = [0u8; 33];
        salt[0..32].copy_from_slice(nf0_b);
        salt[32] = slot;
        let self_vt = sha256_slices(&[DOM_TX_VT, self_ss, &salt]);
        if self_vt[0..3] == memo[0..3] {
            if let Some(note) =
                decode_tx_memo_body(self_ss, nf0_b, slot, pk_addr, cm_onchain, memo, known_assets)
            {
                return Some(note);
            }
        }
        let key = vt3_to_u32(&[memo[0], memo[1], memo[2]]);
        let cands = self.vt_index.get(&key)?.clone();
        for (ci, k) in cands {
            let ch_ss = self.channels[ci].channel_ss;
            if let Some(note) =
                decode_tx_memo_body(&ch_ss, nf0_b, slot, pk_addr, cm_onchain, memo, known_assets)
            {
                self.advance_channel(ci, k);
                return Some(note);
            }
        }
        None
    }

    /// Try decrypting a `21 B` Deposit memo against `self_ss` first, then `O(1)` 24-bit channel lookup.
    pub fn try_decrypt_deposit(
        &mut self,
        self_ss: &[u8; 32],
        pk_addr: &DigestKb,
        cm_onchain: &[u8; 32],
        memo: &[u8; COMPACT_DEP_MEMO_LEN],
        known_assets: &[DigestKb],
    ) -> Option<DecryptedNote> {
        if let Some(note) =
            decode_deposit_memo(self_ss, pk_addr, cm_onchain, memo, known_assets, true)
        {
            return Some(note);
        }
        let key = vt3_to_u32(&[memo[0], memo[1], memo[2]]);
        let cands = self.vt_index.get(&key)?.clone();
        for (ci, k) in cands {
            let ch_ss = self.channels[ci].channel_ss;
            if let Some(note) =
                decode_deposit_memo(&ch_ss, pk_addr, cm_onchain, memo, known_assets, false)
            {
                self.advance_channel(ci, k);
                return Some(note);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive_asset_id_kb;
    use audren_core::WSOL_MINT;

    #[test]
    fn compact_memos_and_pruned_contact_channels_roundtrip() {
        let self_ss = [0x11u8; 32];
        let chan_ss = derive_channel_ss(&[0x22u8; 32]);
        let pk = derive_kb8(b"test-pk", &[0x33u8; 32], b"0");
        let nf0 = derive_kb8(b"test-nf0", &[0x44u8; 32], b"0");
        let nf0_b = digest_to_bytes(&nf0);
        let wsol = derive_asset_id_kb(&WSOL_MINT);
        let known = [wsol];

        let mut table = ContactChannelTable::new();
        table.register_channel(chan_ss);
        assert_eq!(table.vt_index.values().map(|v| v.len()).sum::<usize>(), CHANNEL_LOOKAHEAD as usize);

        // Out-of-order arrivals (0, 2, 1) AND skipped counter 5 MUST ALL recover cleanly!
        for (idx, k) in [0u32, 2, 1, 5].into_iter().enumerate() {
            let nf = derive_kb8(b"test-nf", &[0x44u8; 32], &(idx as u32).to_le_bytes());
            let nfb = digest_to_bytes(&nf);
            let amt = 1_000_000_000 * (idx as u64 + 1);
            let enc = encode_tx_memo(&chan_ss, &nf, 1, &pk, &wsol, amt, Some(k));
            let cm = digest_to_bytes(&compute_note_cm_kb(&enc.stealth, &wsol, amt, &enc.eff_blind4));
            let dec = table.try_decrypt_tx(&self_ss, &pk, &nfb, 1, &cm, &enc.memo, &known).unwrap();
            assert_eq!(dec.amount, amt);
            assert_eq!(dec.asset_id, wsol);
            assert!(table.vt_index.values().map(|v| v.len()).sum::<usize>() <= (CHANNEL_LOOKAHEAD as usize) * 2);
        }

        // Self memo still recovers cleanly with `O(1)` vt match
        let self_enc = encode_tx_memo(&self_ss, &nf0, 0, &pk, &wsol, 777, None);
        let cm_s = digest_to_bytes(&compute_note_cm_kb(&self_enc.stealth, &wsol, 777, &self_enc.eff_blind4));
        let dec_s = table.try_decrypt_tx(&self_ss, &pk, &nf0_b, 0, &cm_s, &self_enc.memo, &known).unwrap();
        assert_eq!(dec_s.amount, 777);
    }
}
