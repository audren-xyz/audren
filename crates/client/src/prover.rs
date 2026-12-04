//! BN254 Groth16 prover wrapper (`AudrenProver`) over `audren-circuits`.

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::{ProvingKey, VerifyingKey};
use audren_circuits::{
    deserialize_pk_compressed,
    joinsplit::{JoinSplit4AryCircuit, JoinSplitInputWitness, JoinSplitOutputWitness},
    load_canonical_joinsplit_keys,
    merkle::MerklePath4Ary,
    note::{
        compute_note_commitment, compute_real_nullifier, derive_asset_id, derive_nullifier_key,
        derive_spend_pk, derive_stealth_owner, JoinSplitPublicInputs,
    },
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
    serialize_pk_compressed,
    solana_export::proof_to_solana_compressed_192,
    try_prove_joinsplit, verify_joinsplit_offchain,
};
use audren_core::{
    instruction::GROTH16_PROOF_LEN,
    layout::{GlobalRootHistory, RootSnapshotChoice},
    mask_to_fr_be,
};
use rand::{
    rngs::{OsRng, StdRng},
    CryptoRng, RngCore, SeedableRng,
};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::{store::CompactWalletStore, ClientError};

/// Canonical `asset_id` for SOL/WSOL (`None`) or any SPL / Token-2022 mint (`Some(&mint)`).
pub fn asset_id_for_mint(mint: Option<&Address>) -> Fr {
    match mint {
        None => derive_asset_id(&audren_core::WSOL_MINT),
        Some(m) => derive_asset_id(&m.to_bytes()),
    }
}

/// Canonical 32-byte BE `asset_id` for SOL/WSOL (`None`) or any SPL / Token-2022 mint (`Some(&mint)`).
pub fn asset_id_bytes_for_mint(mint: Option<&Address>) -> [u8; 32] {
    fr_to_be_bytes(&asset_id_for_mint(mint))
}

/// Proof output bundle ready for Transaction v1 (`0x81`) serialization.
#[derive(Clone, Debug)]
pub struct JoinSplitProofBundle {
    pub proof_192: [u8; GROTH16_PROOF_LEN],
    pub nf0: [u8; 32],
    pub nf1: [u8; 32],
    pub cm0: [u8; 32],
    pub cm1: [u8; 32],
    pub cm2: [u8; 32],
    pub public_input_hash: [u8; 32],
    pub public_inputs: JoinSplitPublicInputs,
}

/// Holds the BN254 Groth16 proving key for the frozen `JoinSplit4AryCircuit` (`17,861` R1CS).
#[derive(Clone)]
pub struct AudrenProver {
    pub pk: ProvingKey<Bn254>,
    pub vk: VerifyingKey<Bn254>,
}

impl AudrenProver {
    /// Load the canonical Groth16 ceremony proving & verifying keys (offline, ~15 ms,
    /// matches `program/src/vk_generated.rs` and `ceremony/transcript.json`).
    pub fn from_canonical_pk() -> Self {
        let (pk, vk) = load_canonical_joinsplit_keys();
        Self { pk, vk }
    }

    /// Load from a compressed `ProvingKey<Bn254>` byte buffer (`~3.75 MB`), enforcing canonical
    /// ceremony `CANONICAL_PK_BYTES` and `CANONICAL_PK_SHA256` digest parity before curve validation.
    pub fn from_compressed_pk(bytes: &[u8]) -> Result<Self, ClientError> {
        use sha2::{Digest, Sha256};
        if bytes.len() != audren_circuits::CANONICAL_PK_BYTES {
            return Err(ClientError::InvalidEncoding(
                "proving key length does not match CANONICAL_PK_BYTES",
            ));
        }
        let digest = Sha256::digest(bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        if hex != audren_circuits::CANONICAL_PK_SHA256 {
            return Err(ClientError::InvalidEncoding(
                "proving key SHA-256 does not match CANONICAL_PK_SHA256",
            ));
        }
        Self::from_custom_compressed_pk(bytes)
    }

    /// Load an arbitrary custom/test compressed `ProvingKey<Bn254>` byte buffer without pinning
    /// `CANONICAL_PK_SHA256` (still validates on-curve points and structural invariants).
    pub fn from_custom_compressed_pk(bytes: &[u8]) -> Result<Self, ClientError> {
        let pk = deserialize_pk_compressed(bytes)
            .map_err(|_| ClientError::InvalidEncoding("invalid compressed proving key"))?;
        let vk = pk.vk.clone();
        Ok(Self { pk, vk })
    }

    /// Export compressed proving key bytes (`~3.75 MB`).
    pub fn compressed_pk_bytes(&self) -> Vec<u8> {
        serialize_pk_compressed(&self.pk)
    }

    /// Generate a 192-byte compressed BN254 Groth16 proof with caller-supplied randomness.
    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        circuit: JoinSplit4AryCircuit,
        rng: &mut R,
    ) -> JoinSplitProofBundle {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        self.prove_with_seed(circuit, *seed)
    }

    /// Generate a deterministic 192-byte compressed BN254 Groth16 proof from an explicit 32-byte seed,
    /// checking R1CS satisfaction BEFORE proving (zero debug-build panic) and verifying off-chain
    /// satisfaction afterwards as defense-in-depth, returning `Err(ClientError::InvalidProofInput)`
    /// if the witness does not satisfy the circuit constraints.
    pub fn try_prove_with_seed(
        &self,
        circuit: JoinSplit4AryCircuit,
        mut seed: [u8; 32],
    ) -> Result<JoinSplitProofBundle, ClientError> {
        let public_inputs = circuit.public_inputs();
        let pub_hash = public_inputs.compute_hash();
        let prove_res = try_prove_joinsplit(&self.pk, circuit, seed);
        seed.zeroize();
        let proof = prove_res.map_err(|_| {
            ClientError::InvalidProofInput("unsatisfied joinsplit circuit witness")
        })?;
        if !verify_joinsplit_offchain(&self.vk, &proof, pub_hash) {
            return Err(ClientError::InvalidProofInput(
                "unsatisfied joinsplit circuit witness",
            ));
        }
        let proof_192 = proof_to_solana_compressed_192(&proof);
        Ok(JoinSplitProofBundle {
            proof_192,
            nf0: fr_to_be_bytes(&public_inputs.nullifiers[0]),
            nf1: fr_to_be_bytes(&public_inputs.nullifiers[1]),
            cm0: fr_to_be_bytes(&public_inputs.out_commitments[0]),
            cm1: fr_to_be_bytes(&public_inputs.out_commitments[1]),
            cm2: fr_to_be_bytes(&public_inputs.out_commitments[2]),
            public_input_hash: fr_to_be_bytes(&pub_hash),
            public_inputs,
        })
    }

    /// Generate a deterministic 192-byte compressed BN254 Groth16 proof from an explicit 32-byte seed.
    pub fn prove_with_seed(
        &self,
        circuit: JoinSplit4AryCircuit,
        seed: [u8; 32],
    ) -> JoinSplitProofBundle {
        self.try_prove_with_seed(circuit, seed)
            .expect("joinsplit circuit witness must be satisfied")
    }

    /// Build & prove a `JoinSplit4AryCircuit` directly from witness slices.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_prove(
        &self,
        super_root: Fr,
        tx_asset_id: Fr,
        public_asset_id: Fr,
        public_amount_out: u64,
        relayer_fee_amount: u64,
        ctx_hash: Fr,
        omit_nf1: bool,
        inputs: [JoinSplitInputWitness; 2],
        outputs: [JoinSplitOutputWitness; 3],
        seed: [u8; 32],
    ) -> JoinSplitProofBundle {
        let circuit = JoinSplit4AryCircuit::new_with_options(
            super_root,
            tx_asset_id,
            public_asset_id,
            public_amount_out,
            relayer_fee_amount,
            ctx_hash,
            omit_nf1,
            inputs,
            outputs,
        );
        self.prove_with_seed(circuit, seed)
    }
}

/// Output note specification for [`prove_joinsplit_from_store_with_rng`].
#[derive(Clone)]
pub struct StoreJoinSplitOutputSpec {
    pub stealth_owner: [u8; 32],
    pub mint: [u8; 32],
    pub amount: u64,
    pub blinding: [u8; 32],
}

impl Drop for StoreJoinSplitOutputSpec {
    fn drop(&mut self) {
        self.blinding.zeroize();
    }
}

impl core::fmt::Debug for StoreJoinSplitOutputSpec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoreJoinSplitOutputSpec")
            .field("stealth_owner", &self.stealth_owner)
            .field("mint", &self.mint)
            .field("amount", &self.amount)
            .field("blinding", &"<redacted>")
            .finish()
    }
}

fn sample_non_zero_fr<R: RngCore + CryptoRng>(rng: &mut R) -> Fr {
    loop {
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        let masked = mask_to_fr_be(buf);
        let fr = Fr::from_be_bytes_mod_order(&masked);
        if fr != Fr::from(0u64) {
            return fr;
        }
    }
}

/// One-call offline JoinSplit witness builder + BN254 Groth16 prover directly from
/// [`CompactWalletStore`] and [`GlobalRootHistory`] (for private transfers, consolidations,
/// public withdrawals, and `ExecViaEscrow` DeFi actions without manual 4,611 B witness packing).
#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_with_rng<R: RngCore + CryptoRng>(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    root_history: &GlobalRootHistory,
    input_coords: &[(u8, u64)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
    rng: &mut R,
) -> Result<(JoinSplitProofBundle, RootSnapshotChoice), ClientError> {
    if input_coords.is_empty() || input_coords.len() > 2 {
        return Err(ClientError::InvalidProofInput(
            "input_coords must contain 1 or 2 notes",
        ));
    }
    if input_coords.len() == 2 && omit_nf1 {
        return Err(ClientError::InvalidProofInput(
            "omit_nf1 requires exactly 1 input note",
        ));
    }
    if input_coords.len() == 2 && input_coords[0] == input_coords[1] {
        return Err(ClientError::InvalidProofInput(
            "duplicate input note coordinate",
        ));
    }
    if outputs.len() > 3 {
        return Err(ClientError::InvalidProofInput(
            "at most 3 outputs are allowed per JoinSplit",
        ));
    }

    let spend_sk = Zeroizing::new(
        fr_from_be_bytes_strict(spend_sk_be).ok_or(ClientError::InvalidFieldElement)?,
    );
    if *spend_sk == Fr::from(0u64) {
        return Err(ClientError::InvalidProofInput("spend_sk must be non-zero"));
    }
    let spend_pk = derive_spend_pk(*spend_sk);
    let nk = Zeroizing::new(derive_nullifier_key(*spend_sk));

    let mut resolved_notes = Vec::with_capacity(input_coords.len());
    for &(lane_id, leaf_index) in input_coords {
        let note = store
            .notes
            .iter()
            .find(|n| n.pool_id == store.pool_id && n.lane_id == lane_id && n.leaf_index == leaf_index)
            .ok_or(ClientError::WitnessNotFound("input note not found in store"))?;
        if note.spent {
            return Err(ClientError::InvalidProofInput(
                "input note is already spent",
            ));
        }
        if note.amount == 0 {
            return Err(ClientError::InvalidProofInput(
                "input note amount must be > 0",
            ));
        }
        resolved_notes.push(note);
    }

    let tx_mint = resolved_notes[0].mint;
    if resolved_notes.iter().any(|n| n.mint != tx_mint) {
        return Err(ClientError::InvalidProofInput(
            "all input notes in a JoinSplit must share the same mint",
        ));
    }
    let tx_asset_id = derive_asset_id(&tx_mint);

    // Fail-fast ownership & commitment verification before building Merkle witnesses or proving.
    for note in &resolved_notes {
        let tw = Zeroizing::new(note.tweak_fr()?);
        let bl = Zeroizing::new(note.blinding_fr()?);
        let stealth = derive_stealth_owner(spend_pk, *tw);
        let cm = compute_note_commitment(stealth, tx_asset_id, note.amount, *bl);
        let nf = compute_real_nullifier(*nk, cm, note.global_leaf_index);
        if fr_to_be_bytes(&stealth) != note.stealth_owner
            || fr_to_be_bytes(&cm) != note.commitment
            || fr_to_be_bytes(&nf) != note.nullifier
        {
            return Err(ClientError::InvalidProofInput(
                "spend_sk does not own input note",
            ));
        }
    }

    let public_asset_id = match public_asset_mint {
        Some(m) => {
            let pid = derive_asset_id(m);
            if (public_amount_out > 0 || relayer_fee_amount > 0) && pid != tx_asset_id {
                return Err(ClientError::InvalidProofInput(
                    "public_asset_mint must match input note mint when public_amount_out or relayer_fee_amount > 0",
                ));
            }
            pid
        }
        None => {
            if public_amount_out > 0 || relayer_fee_amount > 0 {
                return Err(ClientError::InvalidProofInput(
                    "public_asset_mint is required when public_amount_out or relayer_fee_amount > 0",
                ));
            }
            Fr::from(0u64)
        }
    };

    let ctx_hash =
        fr_from_be_bytes_strict(ctx_hash_be).ok_or(ClientError::InvalidFieldElement)?;

    crate::scanner::validate_global_root_history(root_history, store.pool_id)?;

    let sum_in: u128 = resolved_notes.iter().map(|n| u128::from(n.amount)).sum();
    let mut sum_out: u128 = u128::from(public_amount_out) + u128::from(relayer_fee_amount);
    for spec in outputs {
        if spec.amount == 0 {
            return Err(ClientError::InvalidProofInput(
                "output amount must be > 0 (omit dummy outputs)",
            ));
        }
        sum_out += u128::from(spec.amount);
    }
    if sum_in != sum_out {
        return Err(ClientError::InvalidProofInput(
            "JoinSplit value conservation failed: sum(inputs) != sum(outputs) + public_amount_out + relayer_fee_amount",
        ));
    }

    let (snapshot, super_root_fr, mut paths) =
        store.build_witnesses_from_root_history(&resolved_notes, root_history)?;

    let path0 = paths.remove(0);
    let in0 = JoinSplitInputWitness {
        spend_sk: *spend_sk,
        tweak: resolved_notes[0].tweak_fr()?,
        asset_id: tx_asset_id,
        amount: resolved_notes[0].amount,
        blinding: resolved_notes[0].blinding_fr()?,
        is_dummy: false,
        merkle_path: path0,
    };
    let in1 = if resolved_notes.len() == 2 {
        let path1 = paths.remove(0);
        JoinSplitInputWitness {
            spend_sk: *spend_sk,
            tweak: resolved_notes[1].tweak_fr()?,
            asset_id: tx_asset_id,
            amount: resolved_notes[1].amount,
            blinding: resolved_notes[1].blinding_fr()?,
            is_dummy: false,
            merkle_path: path1,
        }
    } else {
        let dummy_bl = if omit_nf1 {
            Fr::from(0u64)
        } else {
            sample_non_zero_fr(rng)
        };
        JoinSplitInputWitness {
            spend_sk: *spend_sk,
            tweak: Fr::from(0u64),
            asset_id: tx_asset_id,
            amount: 0,
            blinding: dummy_bl,
            is_dummy: true,
            merkle_path: MerklePath4Ary::default(),
        }
    };

    let mut out_vec = Vec::with_capacity(3);
    for spec in outputs {
        let out_asset = derive_asset_id(&spec.mint);
        if out_asset != tx_asset_id {
            return Err(ClientError::InvalidProofInput(
                "output mint must match input note mint",
            ));
        }
        let stealth_owner =
            fr_from_be_bytes_strict(&spec.stealth_owner).ok_or(ClientError::InvalidFieldElement)?;
        let blinding =
            fr_from_be_bytes_strict(&spec.blinding).ok_or(ClientError::InvalidFieldElement)?;
        out_vec.push(JoinSplitOutputWitness {
            stealth_owner,
            asset_id: tx_asset_id,
            amount: spec.amount,
            blinding,
        });
    }
    while out_vec.len() < 3 {
        out_vec.push(JoinSplitOutputWitness::dummy(
            tx_asset_id,
            sample_non_zero_fr(rng),
        ));
    }
    let out_arr: [JoinSplitOutputWitness; 3] = out_vec
        .try_into()
        .map_err(|_| ClientError::InvalidProofInput("invalid outputs length"))?;

    let mut prove_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *prove_seed);

    let mut circuit = JoinSplit4AryCircuit::new_with_options(
        super_root_fr,
        tx_asset_id,
        public_asset_id,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash,
        omit_nf1,
        [in0, in1],
        out_arr,
    );
    let res = prover.try_prove_with_seed(circuit.clone(), *prove_seed);
    for inp in &mut circuit.inputs {
        inp.zeroize_secrets();
    }
    for out in &mut circuit.outputs {
        out.zeroize_secrets();
    }
    Ok((res?, snapshot))
}

/// Convenience wrapper around [`prove_joinsplit_from_store_with_rng`] using OS CSPRNG (`OsRng`).
#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_os_rng(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    root_history: &GlobalRootHistory,
    input_coords: &[(u8, u64)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
) -> Result<(JoinSplitProofBundle, RootSnapshotChoice), ClientError> {
    let mut rng = OsRng;
    prove_joinsplit_from_store_with_rng(
        prover,
        spend_sk_be,
        store,
        root_history,
        input_coords,
        outputs,
        public_asset_mint,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash_be,
        omit_nf1,
        &mut rng,
    )
}

/// Deterministic wrapper around [`prove_joinsplit_from_store_with_rng`] seeded with `seed_32`
/// (recommended for deterministic conformance testing only; production callers should use
/// [`prove_joinsplit_from_store_os_rng`]).
#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_with_seed(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    root_history: &GlobalRootHistory,
    input_coords: &[(u8, u64)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
    seed_32: [u8; 32],
) -> Result<(JoinSplitProofBundle, RootSnapshotChoice), ClientError> {
    let mut seed = Zeroizing::new(seed_32);
    let mut rng = StdRng::from_seed(*seed);
    let res = prove_joinsplit_from_store_with_rng(
        prover,
        spend_sk_be,
        store,
        root_history,
        input_coords,
        outputs,
        public_asset_mint,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash_be,
        omit_nf1,
        &mut rng,
    );
    seed.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_circuits::merkle::MerklePath4Ary;

    #[test]
    fn r2_p2_try_prove_with_seed_rejects_unsatisfied_witness_without_debug_panic() {
        let prover = AudrenProver::from_canonical_pk();
        let asset = asset_id_for_mint(None);
        // Unbalanced witness (0 in != 999_999 out): must return Err(InvalidProofInput)
        // in BOTH debug and release builds without triggering ark-groth16's debug_assert!
        let bad_circuit = JoinSplit4AryCircuit::new_with_options(
            Fr::from(0u64),
            asset,
            asset,
            999_999,
            0,
            Fr::from(0u64),
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: Fr::from(1u64),
                    tweak: Fr::from(0u64),
                    asset_id: asset,
                    amount: 0,
                    blinding: Fr::from(1u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
                JoinSplitInputWitness {
                    spend_sk: Fr::from(1u64),
                    tweak: Fr::from(0u64),
                    asset_id: asset,
                    amount: 0,
                    blinding: Fr::from(2u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness::dummy(asset, Fr::from(3u64)),
                JoinSplitOutputWitness::dummy(asset, Fr::from(4u64)),
                JoinSplitOutputWitness::dummy(asset, Fr::from(5u64)),
            ],
        );
        let err = prover
            .try_prove_with_seed(bad_circuit, [0x42u8; 32])
            .expect_err("unsatisfied witness must return Err without panicking");
        assert!(matches!(err, ClientError::InvalidProofInput(_)));
    }
}
