//! The cryptography of **Audren** (protocol version 2), natively and in WebAssembly.
//!
//! - SmallWood+GKR spend proofs for one or two notes (`SUITE_1IN_UNION`, `SUITE_2IN_UNION`), without a trusted setup or a
//!   proving key
//! - The note tree and the nullifier shards, and the witnesses for them
//! - Hybrid X-Wing mails, Contact Channels, self-backup memos and one-time keys for swaps
//! - Spending Cards with 1,024 WOTS+ signatures
//! - Bech32m addresses, viewing keys and claim links (`aud1`, `audpq1`, `audfvk1`, `audivk1`, `audb1`)

pub mod address;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use audren_stark_core::fill_os_random;
pub use audren_stark_core::field::{
    amount_to_limbs, digest_from_bytes, digest_to_bytes, Digest, Kb, Kb4, KB_P, MAX_NOTE_AMOUNT,
};
pub use audren_stark_core::gkr::{
    audren_max_proof_len, gkr_kb4_count, gkr_pow_bytes, hash_gkr_forest_snapshot,
    prover::{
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
    build_full_base_pos,
    card_pq::{
        derive_card_id, open_card_number, seal_card_number, verify_card_reclaim_sig, verify_card_sig,
        verify_card_swap_sig, CardSignError, CardSwap, CardTap, CardTerms, PqSpendingCard, CARD_HINT_LEN,
        CARD_MAX_TAPS, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, CARD_TREE_HEIGHT, WOTS_CHAINS, WOTS_N, WOTS_SIG_LEN,
    },
    digest_from_seed,
    forest::RedundantForestClient,
    forest_slot_height,
    imt::{
        build_synthetic_depth_shard_and_witness, hash_imt_leaf, hash_imt_node, imt_active_depth,
        imt_shard_of, imt_witness_len, imt_witness_len_at, ImtClient, ImtLeaf, ImtShardClient, ImtShardMut,
        EMPTY_IMT_NODES, IMT_BAD_WITNESS, IMT_BAD_WITNESS_LEN, IMT_DEPTH, IMT_DOUBLE_SPEND, IMT_FULL,
        IMT_INIT_ROOT, IMT_MAX_LEAVES_PER_SHARD, IMT_QUEUE_FULL, IMT_RING, IMT_SENTINEL_LEAF, IMT_SHARDS,
        IMT_WITNESS_HDR,
    },
    pq_wallet::{
        ct_eq_3, derive_defi_ephemeral, derive_defi_ephemeral_random, open_defi_dyn_memo,
        receive_stealth_xwing, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
        zeroize_bytes, AudrenIdentity, AudrenPublicAddress,
        ContactChannel, DecryptedNote, EphemeralDefiBundle, FullViewingKey, IncomingViewingKey,
        XWingScanner, CHANNEL_MEMO_LEN, CH_DIR_INIT_TO_RESP,
        COMPACT_MEMO_PAYLOAD_LEN, DEFI_MEMO_LEN, FVK_BYTES_LEN, INV_REF_LEN, IVK_BYTES_LEN,
        MLKEM768_CT_LEN, MLKEM768_EK_LEN, SELF_BACKUP_LEN, STEALTH_XWING_MAIL_LEN, VIEW_TAG_LEN,
        X25519_LEN, XWING_CT_LEN, XWING_LABEL, XWING_PK_LEN,
    },
    ForestUndoDelta, RedundantForest, ACTIVE_CKPT_HDR, ACTIVE_CKPT_SIZE, ACTIVE_SLOTS,
    ACTIVE_SLOT_BASE, CKPT_RING_CAP, CKPT_RING_HDR, CKPT_RING_SIZE, EPOCH_CAPACITY, SEALED_SLOTS,
    SUBTREE_CAPACITY, UNOCCUPIED_BASE_POS, UNOCCUPIED_ROOT,
};

use audren_core::MAX_ASSET_ID_ATTEMPT;
use audren_stark_core::gkr::prover;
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

/// Decimals of native SOL.
pub const SOL_DECIMALS: u8 = 9;

/// The 62-bit id under which notes hold a token: a hash of the mint, its decimals and `attempt`.
///
/// `decimals` is part of the id, so a wrong value gives the id of an asset that no vault and no note has, never a wrong
/// amount. `attempt` is 0 unless a colliding mint took the vault of attempt 0 before. Native SOL is
/// [`native_sol_asset_id`].
#[inline]
pub fn derive_asset_id(mint: &[u8; 32], decimals: u8, attempt: u8) -> [Kb; 2] {
    audren_stark_core::wallet::derive_asset_id(HostSha256, mint, decimals, attempt)
}

/// Asset id of native SOL: the zero mint with 9 decimals and attempt 0.
#[inline]
pub fn native_sol_asset_id() -> [Kb; 2] {
    AssetRef::NATIVE_SOL.id()
}

/// A token, named by everything its asset id is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssetRef {
    /// 32 zero bytes for native SOL.
    pub mint: [u8; 32],
    pub decimals: u8,
    /// `AssetVault.attempt`: 0, unless a colliding mint already had the vault of the attempt before.
    pub attempt: u8,
}

impl AssetRef {
    pub const NATIVE_SOL: Self = Self { mint: [0; 32], decimals: SOL_DECIMALS, attempt: 0 };

    /// A token whose vault uses attempt 0, as every normal token does.
    pub const fn new(mint: [u8; 32], decimals: u8) -> Self {
        Self { mint, decimals, attempt: 0 }
    }

    pub fn is_native_sol(&self) -> bool {
        self.mint == [0u8; 32]
    }

    /// Whether the program could have a vault for it: native SOL has 9 decimals and only attempt 0, a token at most attempt 3.
    pub fn is_possible(&self) -> bool {
        self.attempt <= MAX_ASSET_ID_ATTEMPT && (!self.is_native_sol() || *self == Self::NATIVE_SOL)
    }

    pub fn id(&self) -> [Kb; 2] {
        derive_asset_id(&self.mint, self.decimals, self.attempt)
    }
}

/// Names both receiving keys of a wallet at once. A short address (`aud1…`) and the wallet's signature in the receiving
/// directory commit to it.
#[inline]
pub fn derive_key_id(owner_pk: &[u8; 32], xwing_pk: &[u8; XWING_PK_LEN]) -> [u8; 32] {
    sha256_slices(&[b"AUDR-KEY-ID|", owner_pk, xwing_pk])
}

/// An output needs its owner and its `rho`. The proof is also valid for the note with `rho = 0`, but the memo or mail that goes
/// with it names another one, so neither the recipient nor the wallet would find the money. An amount without an output would
/// silently be left out.
fn check_outputs(wit: &AudrenSpendWitness) -> Result<(), &'static str> {
    let is_set = |digest: &Digest| digest.iter().any(|x| x.0 != 0);
    let change = (wit.has_chg, is_set(&wit.chg_owner_pk), is_set(&wit.chg_rho), wit.chg_amount);
    let recipient = (wit.has_bob, is_set(&wit.bob_owner_pk), is_set(&wit.bob_rho), wit.bob_amount);
    for (has_output, has_owner, has_rho, amount) in [change, recipient] {
        if (has_output, has_output) != (has_owner, has_rho) {
            return Err("an output note needs its owner_pk and its rho, and has_chg or has_bob must say that it is there");
        }
        if !has_output && amount != 0 {
            return Err("an amount is given for an output note that is not there");
        }
    }
    Ok(())
}

/// Proves a spend with fresh randomness of the operating system. An output that is only half given is refused.
pub fn prove_audren_proof_random<H: Sha256Backend>(
    h: H,
    wit: &mut AudrenSpendWitness,
) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
    check_outputs(wit)?;
    prover::prove_audren_proof_random(h, wit)
}

/// As [`prove_audren_proof_random`], with the randomness from `wit.rng_seed`: 32 bytes that are secret and never used again.
pub fn prove_audren_proof<H: Sha256Backend>(
    h: H,
    wit: &AudrenSpendWitness,
) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
    prove_audren_proof_with_budget(h, wit, DEFAULT_MAX_GRIND_ITERS)
}

/// As [`prove_audren_proof`], with another limit for the work on each proof-of-work step.
pub fn prove_audren_proof_with_budget<H: Sha256Backend>(
    h: H,
    wit: &AudrenSpendWitness,
    max_grind_iters: u32,
) -> Result<(Vec<u8>, AudrenComputedPublic), &'static str> {
    check_outputs(wit)?;
    prover::prove_audren_proof_with_budget(h, wit, max_grind_iters)
}

/// What shows that the `nk` in a full viewing key belongs to its `owner_pk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FvkProof {
    /// Surplus commitment of the proof.
    pub rem_cm: [u8; 32],
    pub proof: Vec<u8>,
}

/// The proof is an ordinary Mode 3 proof about one made-up note in a made-up forest. Anybody who has the key can rebuild
/// both, so the proof only holds when its maker knows a `spend_sk` with `owner_pk = H_PK(spend_sk, nk)`.
struct FvkStatement {
    rho: Digest,
    forest: RedundantForestClient,
    asset_id: [Kb; 2],
    verifier_id: [u8; 32],
    challenge: [u8; 32],
}

/// Not the number of any epoch a pool can have, so the proof can never be taken for one about real holdings.
const FVK_PROOF_EPOCH: u32 = u32::MAX;
const FVK_PROOF_SCOPE: u32 = 2;

impl FvkStatement {
    fn new(fvk: &FullViewingKey, fvk_bytes: &[u8; FVK_BYTES_LEN]) -> Self {
        let asset_id = native_sol_asset_id();
        // `owner_pk || nk` is how the serialized key begins.
        let rho = digest_from_seed(HostSha256, b"AUDR-FVK-RHO|", &fvk_bytes[..64]);
        let mut forest = RedundantForestClient::new();
        forest.append(hash_note_u64(&fvk.owner_pk, &rho, 1, asset_id));
        Self {
            rho,
            forest,
            asset_id,
            verifier_id: sha256_slices(&[b"AUDR-FVK-VERIFIER|"]),
            challenge: sha256_slices(&[b"AUDR-FVK-PROOF|", fvk_bytes]),
        }
    }
}

/// Make the proof that a full viewing key travels with (`audfvk1…`). The same wallet always gets the same proof: its
/// randomness follows from the spend key.
pub fn prove_fvk(identity: &AudrenIdentity) -> Result<FvkProof, &'static str> {
    let fvk_bytes = identity.fvk.to_bytes();
    let st = FvkStatement::new(&identity.fvk, &fvk_bytes);
    let note = st.forest.witness_for(identity.spend_sk, identity.nk(), st.rho, 1, st.asset_id, 0);
    let mut spend_sk = digest_to_bytes(&identity.spend_sk);
    let rng_seed = sha256_slices(&[b"AUDR-FVK-RNG|", &spend_sk, &*fvk_bytes]);
    zeroize_bytes(&mut spend_sk);
    let (proof, _, _, rem_cm) = prove_mode3_permission(
        HostSha256,
        SUITE_1IN_UNION,
        &audren_core::DEFAULT_PROGRAM_ID,
        FVK_PROOF_EPOCH,
        st.forest.forest_roots(),
        st.forest.forest_base_pos(),
        note,
        None,
        1,
        u64::MAX,
        &st.verifier_id,
        FVK_PROOF_SCOPE,
        &st.challenge,
        rng_seed,
    )?;
    Ok(FvkProof { rem_cm: digest_to_bytes(&rem_cm), proof })
}

/// Read a full viewing key that somebody presented. It fails unless `proof` shows that the key's `nk` belongs to its
/// `owner_pk`; with a wrong `nk` every spent note would look unspent.
pub fn verify_fvk(fvk_bytes: &[u8; FVK_BYTES_LEN], proof: &FvkProof) -> Result<FullViewingKey, &'static str> {
    const NOT_PROVEN: &str = "the proof in this full viewing key does not verify";
    let fvk = FullViewingKey::from_bytes(fvk_bytes)?;
    let st = FvkStatement::new(&fvk, fvk_bytes);
    let rem_cm = digest_from_bytes(&proof.rem_cm).map_err(|_| NOT_PROVEN)?;
    let nf1 = hash_nullifier_checked(&fvk.nk, &st.rho, 0).map_err(|_| NOT_PROVEN)?;
    let mut scratch = Box::new(AudrenVerifyScratch::zeroed());
    verify_mode3_permission(
        HostSha256,
        SUITE_1IN_UNION,
        &audren_core::DEFAULT_PROGRAM_ID,
        FVK_PROOF_EPOCH,
        &st.forest.forest_roots(),
        &st.forest.forest_base_pos(),
        nf1,
        [Kb::ZERO; 8],
        rem_cm,
        1,
        st.asset_id,
        u64::MAX,
        0,
        &st.verifier_id,
        FVK_PROOF_SCOPE,
        &st.challenge,
        &proof.proof,
        &mut scratch,
    )
    .map_err(|_| NOT_PROVEN)?;
    Ok(fvk)
}

/// The identity and the `rho` of the note behind a claim link (`audb1...`). Whoever has the link can derive them too, and
/// spend the note.
#[inline]
pub fn derive_bearer_note_keys(bearer_seed: &[u8; 32]) -> (AudrenIdentity, Digest) {
    let id_seed = sha256_slices(&[b"AUDR-BEARER-ID|", bearer_seed]);
    let identity = AudrenIdentity::from_seed(id_seed);
    let rho = digest_from_seed(HostSha256, b"AUDR-BEARER-RHO|", bearer_seed);
    (identity, rho)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_claim_link_roundtrip_and_commitment() {
        let seed = [0x9Au8; 32];
        let asset = derive_asset_id(&[0xAAu8; 32], 6, 0);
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

    #[test]
    fn an_output_note_that_is_only_half_given_is_not_proven() {
        let alice = AudrenIdentity::from_seed([0x91; 32]);
        let (owner, rho, none) = (alice.fvk.owner_pk, digest_from_seed(HostSha256, b"rho|", b"1"), [Kb(0); 8]);
        let asset = native_sol_asset_id();
        let mut forest = RedundantForestClient::new();
        forest.append(hash_note_u64(&owner, &rho, 10, asset));
        let prove = |chg: (bool, Digest, Digest, u64), bob: (bool, Digest, Digest, u64), pub_total| {
            prove_audren_proof(HostSha256, &AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: vec![1; 32],
                forest_roots: forest.forest_roots(),
                forest_base_pos: forest.forest_base_pos(),
                in1: forest.witness_for(alice.spend_sk, alice.nk(), rho, 10, asset, 0),
                in2: None,
                has_chg: chg.0,
                chg_owner_pk: chg.1,
                chg_rho: chg.2,
                chg_amount: chg.3,
                has_bob: bob.0,
                bob_owner_pk: bob.1,
                bob_rho: bob.2,
                bob_amount: bob.3,
                pub_total,
                pub_asset: asset,
                rng_seed: [7; 32],
                target_auth_cap: None,
            })
        };
        let absent = (false, none, none, 0);
        assert!(prove((true, owner, rho, 6), absent, 4).is_ok());
        for wrong in [(true, owner, none, 6), (true, none, rho, 6), (false, owner, rho, 6), (false, none, rho, 0), (false, owner, none, 0)] {
            assert!(prove(wrong, absent, 4).is_err(), "change");
            assert!(prove(absent, wrong, 4).is_err(), "recipient");
        }
        // The 5 would have been left out without a word.
        assert!(prove((false, none, none, 5), absent, 10).is_err());
        assert!(prove(absent, (false, none, none, 5), 10).is_err());
    }

    #[test]
    fn an_asset_id_depends_on_mint_decimals_and_attempt() {
        let mint = [0xAAu8; 32];
        let ids = [
            derive_asset_id(&mint, 6, 0),
            derive_asset_id(&mint, 9, 0),
            derive_asset_id(&mint, 6, 1),
            derive_asset_id(&[0xABu8; 32], 6, 0),
            native_sol_asset_id(),
        ];
        for (i, a) in ids.iter().enumerate() {
            assert!(ids[i + 1..].iter().all(|b| a != b));
        }
    }

    #[test]
    fn a_key_id_commits_to_both_receiving_keys() {
        let (owner, xwing) = ([1u8; 32], [2u8; XWING_PK_LEN]);
        let id = derive_key_id(&owner, &xwing);
        let mut other = xwing;
        other[XWING_PK_LEN - 1] ^= 1;
        assert_ne!(id, derive_key_id(&owner, &other));
        assert_ne!(id, derive_key_id(&[3u8; 32], &xwing));
    }

    #[test]
    fn a_full_viewing_key_proves_that_its_nk_belongs_to_its_owner_key() {
        let id = AudrenIdentity::from_seed([0x42; 32]);
        let key = id.fvk.to_bytes();
        let proof = prove_fvk(&id).unwrap();
        assert_eq!(proof, prove_fvk(&id).unwrap(), "one wallet, one proof");
        assert_eq!(verify_fvk(&key, &proof).unwrap().nk, id.nk());

        // The proof covers all 192 bytes: another `nk`, another backup key or another incoming key breaks it.
        for at in [32usize, 64, 100, 191] {
            let mut changed = *key;
            changed[at] ^= 1;
            assert!(verify_fvk(&changed, &proof).is_err(), "byte {at}");
        }
        // Nor does the proof of one wallet vouch for the key of another.
        let other = AudrenIdentity::from_seed([0x43; 32]);
        assert!(verify_fvk(&other.fvk.to_bytes(), &proof).is_err());

        let mut bad = proof.clone();
        bad.rem_cm[0] ^= 1;
        assert!(verify_fvk(&key, &bad).is_err());
        let mut bad = proof.clone();
        bad.rem_cm = [0xff; 32];
        assert!(verify_fvk(&key, &bad).is_err(), "not a canonical commitment");
        let mut bad = proof.clone();
        let mid = bad.proof.len() / 2;
        bad.proof[mid] ^= 1;
        assert!(verify_fvk(&key, &bad).is_err());
        for len in [0, 1, proof.proof.len() - 1] {
            let short = FvkProof { proof: proof.proof[..len].to_vec(), ..proof.clone() };
            assert!(verify_fvk(&key, &short).is_err(), "{len} bytes");
        }
        let mut long = proof.clone();
        long.proof.push(0);
        assert!(verify_fvk(&key, &long).is_err());
    }
}
