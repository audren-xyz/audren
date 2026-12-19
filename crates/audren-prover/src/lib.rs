//! `audren-prover` — Unified Native & WASM Post-Quantum Cryptography Suite for **Audren**.
//!
//! Zero-conjecture SmallWood+GKR spend proofs (`SUITE_1IN_UNION` & `SUITE_2IN_UNION`),
//! zero trusted setup (`0 B` proving key!), verbatim Plonky3 `Poseidon2-KoalaBear-t32`,
//! in-circuit split viewing key (`nk` vs cold `spend_sk`), `O(1)` redundant forest, Depth-30 IMT,
//! Hybrid X-Wing + 55 B encrypted-invoice Contact Channels, 1,024-tap WOTS+ Spending Card,
//! and BIP-350 Bech32m addresses & viewing keys (`aud1`, `audpq1`, `audfvk1`, `audivk1`, `audb1`).

pub mod address;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use audren_stark_core::field::{
    amount_to_limbs, digest_from_bytes, digest_to_bytes, Digest, Kb, Kb4, KB_P, MAX_NOTE_AMOUNT,
};
pub use audren_stark_core::gkr::{
    audren_max_proof_len, gkr_kb4_count, gkr_pow_bytes,
    prover::{
        prove_audren_proof, prove_audren_proof_random, prove_audren_proof_with_budget,
        prove_mode3_permission, simulate_zk_gkr_transcript, AudrenComputedPublic,
        AudrenInputWitness, AudrenSpendWitness,
    },
    suite_params, verify_audren_proof, verify_audren_stage1, verify_audren_stage2,
    verify_mode3_permission, AudrenPublicInputs, AudrenStage1Checkpoint, AudrenVerifyScratch,
    FOREST_DIM, FOREST_SUBTREES, MERKLE_DEPTH_4ARY, SUITE_1IN_UNION, SUITE_2IN_UNION,
    ZERO_NOTE_DIGEST,
};
pub use audren_stark_core::poseidon2::{
    hash_merkle_4ary, hash_note, hash_note_u64, hash_nullifier, hash_nullifier_checked, hash_pk,
    poseidon2_compress, poseidon2_permute, poseidon2_permute_untweaked, P2_RP, P2_T,
};
pub use audren_stark_core::sha_backend::{FsTranscript, HostSha256, Sha256Backend};
pub use audren_stark_core::smallwood::{
    SwParams, SwVerifyScratch, DEFAULT_MAX_GRIND_ITERS, SW_1IN_UNION, SW_2IN_UNION,
};
pub use audren_stark_core::wallet::{
    asset_id_from_mint, build_full_base_pos,
    card_pq::{
        compute_card_config_hash, derive_card_id, verify_card_reclaim_sig, verify_card_sig,
        verify_card_swap_sig, PqSpendingCard, CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN,
        CARD_TREE_HEIGHT, WOTS_CHAINS, WOTS_N, WOTS_SIG_LEN,
    },
    digest_from_seed,
    forest::RedundantForestClient,
    forest_slot_height,
    imt::{
        build_synthetic_depth_shard_and_witness, hash_imt_leaf, hash_imt_node, imt_active_depth,
        imt_witness_len, ImtClient, ImtLeaf, ImtShardClient, ImtShardState, EMPTY_IMT_NODES,
        IMT_DEPTH, IMT_INIT_ROOT, IMT_MAX_LEAVES_PER_SHARD, IMT_SENTINEL_LEAF, IMT_SHARDS,
    },
    pq_wallet::{
        derive_defi_ephemeral, derive_defi_ephemeral_random, open_defi_dyn_memo,
        receive_stealth_xwing, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
        send_stealth_xwing_random, zeroize_bytes, AudrenIdentity, AudrenPublicAddress,
        ContactChannel, DecryptedNote, EphemeralDefiBundle, FullViewingKey, IncomingViewingKey,
        PaymentReceipt, XWingScanner, CHANNEL_MEMO_LEN, CH_DIR_INIT_TO_RESP,
        COMPACT_MEMO_PAYLOAD_LEN, DEFI_MEMO_LEN, FVK_BYTES_LEN, INV_REF_LEN, IVK_BYTES_LEN,
        MLKEM768_CT_LEN, MLKEM768_EK_LEN, SELF_BACKUP_LEN, STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN,
        X25519_LEN, XWING_CT_LEN, XWING_LABEL, XWING_PK_LEN,
    },
    ForestUndoDelta, RedundantForest, ACTIVE_CKPT_HDR, ACTIVE_CKPT_SIZE, ACTIVE_SLOTS,
    ACTIVE_SLOT_BASE, CKPT_RING_CAP, CKPT_RING_HDR, CKPT_RING_SIZE, EPOCH_CAPACITY, SEALED_SLOTS,
    SUBTREE_CAPACITY, UNOCCUPIED_BASE_POS, UNOCCUPIED_ROOT,
};

use sha2::{Digest as ShaDigest, Sha256};

/// SHA-256 helper over multiple byte slices (matches Solana `sol_sha256` bit-for-bit).
#[inline]
pub fn sha256_slices(slices: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for s in slices {
        h.update(s);
    }
    h.finalize().into()
}

/// Canonical 62-bit MASP `asset_id: [Kb; 2]` from a 32-byte Solana mint address (`[0; 32]` = Native SOL).
#[inline]
pub fn derive_asset_id(mint: &[u8; 32]) -> [Kb; 2] {
    asset_id_from_mint(HostSha256, mint)
}

/// Deterministic 32-byte fingerprint of an X-Wing public key (`SHA256("AUDR-KEM-ID|" || xwing_pk)`).
#[inline]
pub fn kem_id_from_xwing_pk(xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 32] {
    sha256_slices(&[b"AUDR-KEM-ID|", xwing_pk])
}

/// Derive a one-time portable Bearer Claim Link identity (`audb1...`) from a 32-byte bearer seed.
/// Anyone holding the claim link can compute `(owner_pk, rho)` and spend the note into their own vault!
#[inline]
pub fn derive_bearer_note_keys(bearer_seed: &[u8; 32]) -> (AudrenIdentity, Digest) {
    let id_seed = sha256_slices(&[b"AUDR-BEARER-ID|", bearer_seed]);
    let identity = AudrenIdentity::from_seed(id_seed);
    let rho = digest_from_seed(HostSha256, b"AUDR-BEARER-RHO|", bearer_seed);
    (identity, rho)
}

/// Parse a canonical 32-byte KoalaBear digest (`8 * u32 < KB_P`).
#[inline]
pub fn parse_digest_kb(bytes: &[u8; 32]) -> Result<Digest, u32> {
    digest_from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_claim_link_roundtrip_and_commitment() {
        let seed = [0x9Au8; 32];
        let asset = derive_asset_id(&[0xAAu8; 32]);
        let hint = [(asset[0].0 & 0xFF) as u8, ((asset[0].0 >> 8) & 0xFF) as u8];
        let link = address::encode_bearer_link(&seed, hint);
        assert!(link.starts_with("audb1"));
        let (dec_seed, dec_hint) = address::decode_bearer_link(&link).expect("decode bearer");
        assert_eq!(dec_seed, seed);
        assert_eq!(dec_hint, hint);

        let (id1, rho1) = derive_bearer_note_keys(&seed);
        let (id2, rho2) = derive_bearer_note_keys(&dec_seed);
        assert_eq!(id1.owner_pk, id2.owner_pk);
        assert_eq!(id1.spend_sk, id2.spend_sk);
        assert_eq!(rho1, rho2);
        let cm = hash_note_u64(&id1.owner_pk, &rho1, 25_000_000, asset);
        assert_ne!(cm, ZERO_NOTE_DIGEST);
    }
}
