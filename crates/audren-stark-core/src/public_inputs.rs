//! Canonical `272 B` `OptionAPublicInputs` and `OptionAWitness` for Audren (`TREE_DEPTH = 31`).

use crate::poseidon2::{digest_from_bytes, digest_to_bytes, DigestKb};
pub use audren_core::PUB_INPUT_LEN;

/// Public inputs for the Audren 2-in/3-out MASP JoinSplit (`272 B` canonical wire format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionAPublicInputs {
    pub root: DigestKb,
    pub nf0: DigestKb,
    pub nf1: DigestKb,
    pub out_cm0: DigestKb,
    pub out_cm1: DigestKb,
    pub out_cm2: DigestKb,
    pub pub_asset_id: DigestKb,
    pub pub_out: u64,
    pub fee: u64,
    pub ctx_hash: [u8; 32],
}

impl OptionAPublicInputs {
    pub fn to_bytes(&self) -> [u8; PUB_INPUT_LEN] {
        let mut out = [0u8; PUB_INPUT_LEN];
        out[0..32].copy_from_slice(&digest_to_bytes(&self.root));
        out[32..64].copy_from_slice(&digest_to_bytes(&self.nf0));
        out[64..96].copy_from_slice(&digest_to_bytes(&self.nf1));
        out[96..128].copy_from_slice(&digest_to_bytes(&self.out_cm0));
        out[128..160].copy_from_slice(&digest_to_bytes(&self.out_cm1));
        out[160..192].copy_from_slice(&digest_to_bytes(&self.out_cm2));
        out[192..224].copy_from_slice(&digest_to_bytes(&self.pub_asset_id));
        out[224..232].copy_from_slice(&self.pub_out.to_le_bytes());
        out[232..240].copy_from_slice(&self.fee.to_le_bytes());
        out[240..272].copy_from_slice(&self.ctx_hash);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != PUB_INPUT_LEN {
            return None;
        }
        let pub_out = u64::from_le_bytes(b[224..232].try_into().ok()?);
        let fee = u64::from_le_bytes(b[232..240].try_into().ok()?);
        // Enforce aggregate public debit fits in `u64`.
        pub_out.checked_add(fee)?;
        Some(Self {
            root: digest_from_bytes(&b[0..32])?,
            nf0: digest_from_bytes(&b[32..64])?,
            nf1: digest_from_bytes(&b[64..96])?,
            out_cm0: digest_from_bytes(&b[96..128])?,
            out_cm1: digest_from_bytes(&b[128..160])?,
            out_cm2: digest_from_bytes(&b[160..192])?,
            pub_asset_id: digest_from_bytes(&b[192..224])?,
            pub_out,
            fee,
            ctx_hash: b[240..272].try_into().ok()?,
        })
    }
}

#[cfg(feature = "prover")]
pub mod witness {
    use crate::field::Kb;
    use crate::poseidon2::{
        merkle_compress_kb, sponge_hash_1, sponge_hash_2, sponge_hash_3, u64_to_limbs16, DigestKb,
        DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2, DOM_NF, DOM_NK, DOM_NOTE, DOM_PK, DOM_STEALTH,
    };
    use crate::OptionAPublicInputs;
    use audren_core::TREE_DEPTH;

    #[derive(Clone, Debug)]
    pub struct InputNoteWitness {
        pub eph: DigestKb,
        pub amount: u64,
        pub blind: [Kb; 4],
        pub leaf_idx: u32,
        pub merkle_siblings: [DigestKb; 32],
        pub is_dummy: bool,
    }

    #[derive(Clone, Debug)]
    pub struct OutputNoteWitness {
        pub recipient_pk: DigestKb,
        pub amount: u64,
        pub blind: DigestKb,
    }

    #[derive(Clone, Debug)]
    pub struct OptionAWitness {
        pub spend_sk: DigestKb,
        pub tx_asset_id: DigestKb,
        pub inputs: [InputNoteWitness; 2],
        pub outputs: [OutputNoteWitness; 3],
        pub pub_out: u64,
        pub fee: u64,
        pub ctx_hash: [u8; 32],
    }

    pub fn compute_note_cm(
        stealth: &DigestKb,
        asset_id: &DigestKb,
        amount: u64,
        blind4: &[Kb; 4],
    ) -> DigestKb {
        let l = u64_to_limbs16(amount);
        let b2 = [l[0], l[1], l[2], l[3], blind4[0], blind4[1], blind4[2], blind4[3]];
        sponge_hash_3(DOM_NOTE, stealth, asset_id, &b2)
    }

    pub fn compute_merkle_root(
        leaf: &DigestKb,
        leaf_idx: u32,
        siblings: &[DigestKb; 32],
    ) -> DigestKb {
        let mut curr = *leaf;
        let mut idx = leaf_idx;
        for lvl in 0..TREE_DEPTH {
            let dir = (idx & 1) != 0;
            let (l, r) = if dir { (&siblings[lvl], &curr) } else { (&curr, &siblings[lvl]) };
            curr = merkle_compress_kb(l, r);
            idx >>= 1;
        }
        curr
    }

    pub fn compute_public_inputs(w: &OptionAWitness, root: DigestKb) -> OptionAPublicInputs {
        let spend_pk = sponge_hash_1(DOM_PK, &w.spend_sk);
        let nk = sponge_hash_1(DOM_NK, &w.spend_sk);

        let mut nfs = [[Kb::ZERO; 8]; 2];
        for i in 0..2 {
            let stealth = sponge_hash_2(DOM_STEALTH, &spend_pk, &w.inputs[i].eph);
            let cm = compute_note_cm(&stealth, &w.tx_asset_id, w.inputs[i].amount, &w.inputs[i].blind);
            let mut b2 = [Kb::ZERO; 8];
            b2[0] = Kb(w.inputs[i].leaf_idx & 0xFFFF);
            b2[1] = Kb((w.inputs[i].leaf_idx >> 16) & 0xFFFF);
            nfs[i] = sponge_hash_3(DOM_NF, &nk, &cm, &b2);
        }

        let doms = [DOM_BLIND_0, DOM_BLIND_1, DOM_BLIND_2];
        let mut out_cms = [[Kb::ZERO; 8]; 3];
        for j in 0..3 {
            let eff_blind = sponge_hash_2(doms[j], &nfs[0], &w.outputs[j].blind);
            let eb4 = [eff_blind[0], eff_blind[1], eff_blind[2], eff_blind[3]];
            out_cms[j] =
                compute_note_cm(&w.outputs[j].recipient_pk, &w.tx_asset_id, w.outputs[j].amount, &eb4);
        }

        let pub_asset_id = if w.pub_out > 0 || w.fee > 0 { w.tx_asset_id } else { [Kb::ZERO; 8] };
        OptionAPublicInputs {
            root,
            nf0: nfs[0],
            nf1: nfs[1],
            out_cm0: out_cms[0],
            out_cm1: out_cms[1],
            out_cm2: out_cms[2],
            pub_asset_id,
            pub_out: w.pub_out,
            fee: w.fee,
            ctx_hash: w.ctx_hash,
        }
    }
}
