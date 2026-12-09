//! BLS12-381 Groth16 prover wrapper (`AudrenProver`) over `audren-circuits`
//! (`JoinSplitRedundantForestCircuit`, unified `H = 26`, `52` uncompressed peaks + `17` scalars).

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use ark_groth16::{ProvingKey, VerifyingKey};
use audren_circuits::{
    deserialize_pk_compressed,
    joinsplit::{
        ExecOutputParams, JoinSplitInputWitness, JoinSplitOutputWitness,
        JoinSplitRedundantForestCircuit,
    },
    load_canonical_joinsplit_keys,
    note::{
        compute_note_commitment, compute_real_nullifier, derive_asset_id, derive_nullifier_key,
        derive_spend_pk, derive_stealth_owner, JoinSplitDirectScalars,
    },
    poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
    serialize_pk_compressed,
    solana_export::{compute_a_global_compressed, proof_to_solana_compressed_192},
    try_prove_joinsplit, verify_joinsplit_offchain,
};
use audren_core::{
    instruction::GROTH16_PROOF_LEN,
    layout::GlobalRootHistory,
    mask_to_fr_be, TOTAL_PEAKS,
};
use rand::{
    rngs::{OsRng, StdRng},
    CryptoRng, RngCore, SeedableRng,
};
use solana_address::Address;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    store::{CompactWalletStore, RootSnapshotChoice},
    ClientError,
};

/// Canonical BLS12-381 `asset_id` for SOL/WSOL (`None`) or any SPL / Token-2022 mint (`Some(&mint)`).
pub fn asset_id_for_mint(mint: Option<&Address>) -> Fr {
    match mint {
        None => derive_asset_id(&audren_core::WSOL_MINT),
        Some(m) => derive_asset_id(&m.to_bytes()),
    }
}

/// Canonical 32-byte BE BLS12-381 `asset_id` for SOL/WSOL (`None`) or any SPL / Token-2022 mint.
pub fn asset_id_bytes_for_mint(mint: Option<&Address>) -> [u8; 32] {
    fr_to_be_bytes(&asset_id_for_mint(mint))
}

/// Proof output bundle ready for Audren v2 `Transact` (`0x14`) or `ExecViaEscrow` (`0x15`).
#[derive(Clone, Debug)]
pub struct JoinSplitProofBundle {
    pub proof_192: [u8; GROTH16_PROOF_LEN],
    pub nf0: [u8; 32],
    pub nf1: [u8; 32],
    pub cm0: [u8; 32],
    pub cm1: [u8; 32],
    pub cm2: [u8; 32],
    pub b_inner: [u8; 32],
    pub exec_pre: [u8; 32],
    pub out_pre: [u8; 32],
    pub rfd_pre: [u8; 32],
    pub a_global: [u8; 48],
    pub direct_scalars: JoinSplitDirectScalars,
}

/// Holds the BLS12-381 Groth16 proving & verifying keys for `JoinSplitRedundantForestCircuit`.
#[derive(Clone)]
pub struct AudrenProver {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

impl AudrenProver {
    /// Load the canonical embedded BLS12-381 proving & verifying keys.
    pub fn from_canonical_pk() -> Self {
        let (pk, vk) = load_canonical_joinsplit_keys();
        Self { pk, vk }
    }

    /// Load a custom/test compressed `ProvingKey<Bls12_381>` byte buffer (validates curve & structure).
    pub fn from_custom_compressed_pk(bytes: &[u8]) -> Result<Self, ClientError> {
        let pk = deserialize_pk_compressed(bytes)
            .map_err(|_| ClientError::InvalidEncoding("invalid compressed BLS12-381 proving key"))?;
        let vk = pk.vk.clone();
        Ok(Self { pk, vk })
    }

    /// Load a compressed `ProvingKey<Bls12_381>` enforcing `CANONICAL_PK_BYTES` / `CANONICAL_PK_SHA256`
    /// once ceremony constants are frozen.
    pub fn from_compressed_pk(bytes: &[u8]) -> Result<Self, ClientError> {
        use sha2::{Digest, Sha256};
        if audren_circuits::CANONICAL_PK_BYTES > 0 {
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
        }
        Self::from_custom_compressed_pk(bytes)
    }

    pub fn compressed_pk_bytes(&self) -> Vec<u8> {
        serialize_pk_compressed(&self.pk)
    }

    /// Generate a 192-byte compressed BLS12-381 Groth16 proof with caller-supplied randomness.
    pub fn prove<R: RngCore + CryptoRng>(
        &self,
        circuit: JoinSplitRedundantForestCircuit,
        rng: &mut R,
    ) -> JoinSplitProofBundle {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed);
        self.prove_with_seed(circuit, *seed)
    }

    /// Fallible deterministic BLS12-381 Groth16 proof generation checking R1CS satisfaction before
    /// proving and verifying off-chain afterwards as defense-in-depth.
    pub fn try_prove_with_seed(
        &self,
        circuit: JoinSplitRedundantForestCircuit,
        mut seed: [u8; 32],
    ) -> Result<JoinSplitProofBundle, ClientError> {
        if circuit.peaks.len() != TOTAL_PEAKS {
            seed.zeroize();
            return Err(ClientError::InvalidProofInput(
                "circuit peaks length must equal TOTAL_PEAKS (52)",
            ));
        }
        if seed == [0u8; 32] {
            return Err(ClientError::InvalidProofInput(
                "proving seed must be non-zero",
            ));
        }
        let direct_scalars = circuit.direct_scalars();
        let full_public_inputs = circuit.full_public_inputs();
        let a_global = compute_a_global_compressed(&self.vk, &circuit.peaks);
        let prove_res = try_prove_joinsplit(&self.pk, circuit, seed);
        seed.zeroize();
        let proof = prove_res
            .map_err(|_| ClientError::InvalidProofInput("unsatisfied joinsplit circuit witness"))?;
        if !verify_joinsplit_offchain(&self.vk, &proof, &full_public_inputs) {
            return Err(ClientError::InvalidProofInput(
                "off-chain BLS12-381 Groth16 verification failed",
            ));
        }
        let proof_192 = proof_to_solana_compressed_192(&proof);
        Ok(JoinSplitProofBundle {
            proof_192,
            nf0: fr_to_be_bytes(&direct_scalars.nf0),
            nf1: fr_to_be_bytes(&direct_scalars.nf1),
            cm0: fr_to_be_bytes(&direct_scalars.cm0),
            cm1: fr_to_be_bytes(&direct_scalars.cm1),
            cm2: fr_to_be_bytes(&direct_scalars.cm2),
            b_inner: fr_to_be_bytes(&direct_scalars.b_inner),
            exec_pre: fr_to_be_bytes(&direct_scalars.exec_pre),
            out_pre: fr_to_be_bytes(&direct_scalars.out_pre),
            rfd_pre: fr_to_be_bytes(&direct_scalars.rfd_pre),
            a_global,
            direct_scalars,
        })
    }

    pub fn prove_with_seed(
        &self,
        circuit: JoinSplitRedundantForestCircuit,
        seed: [u8; 32],
    ) -> JoinSplitProofBundle {
        self.try_prove_with_seed(circuit, seed)
            .expect("joinsplit circuit witness must be satisfied")
    }
}

/// Output note specification for [`prove_joinsplit_from_store_with_rng`].
#[derive(Clone)]
pub struct StoreJoinSplitOutputSpec {
    pub stealth_owner: [u8; 32],
    pub mint: [u8; 32],
    pub amount: u64,
    /// Raw sender-chosen blinding (in-circuit mixed with `rho_j = P2(nf0, j, DOMAIN_RHO)`).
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

/// One-call offline JoinSplit witness builder + BLS12-381 Groth16 prover directly from
/// [`CompactWalletStore`], raw `TreeState` (`4,816 B`), and [`GlobalRootHistory`] (`10,144 B`).
///
/// Works identically for `Transact` (`exec_params = None`, `0..=3` outputs) and `ExecViaEscrow`
/// (`exec_params = Some(...)`, `0..=2` change outputs).
#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_with_rng<R: RngCore + CryptoRng>(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    tree_raw: &[u8],
    root_history: &GlobalRootHistory,
    input_coords: &[(u64, u8)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
    exec_params: Option<ExecOutputParams>,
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
    let max_outputs = if exec_params.is_some() { 2 } else { 3 };
    if outputs.len() > max_outputs {
        return Err(ClientError::InvalidProofInput(
            "too many shielded outputs for instruction mode",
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
    for &(bundle_index, slot_in_bundle) in input_coords {
        let note = store
            .notes
            .iter()
            .find(|n| {
                n.pool_id == store.pool_id
                    && n.bundle_index == bundle_index
                    && n.slot_in_bundle == slot_in_bundle
            })
            .ok_or(ClientError::WitnessNotFound("input note not found in store"))?;
        if note.spent {
            return Err(ClientError::InvalidProofInput("input note is already spent"));
        }
        if !note.authenticated {
            return Err(ClientError::InvalidProofInput(
                "input note is not authenticated against verified on-chain tree",
            ));
        }
        if note.amount == 0 {
            return Err(ClientError::InvalidProofInput("input note amount must be > 0"));
        }
        resolved_notes.push(note);
    }

    let tx_mint = resolved_notes[0].mint;
    if resolved_notes.iter().any(|n| n.mint != tx_mint) {
        return Err(ClientError::InvalidProofInput(
            "all input notes must share the same mint",
        ));
    }
    let tx_asset_id = derive_asset_id(&tx_mint);

    // Fail-fast ownership & nullifier check
    for note in &resolved_notes {
        let tw = Zeroizing::new(note.tweak_fr()?);
        let bl = Zeroizing::new(note.blinding_fr()?);
        let stealth = derive_stealth_owner(spend_pk, *tw);
        let cm = compute_note_commitment(stealth, tx_asset_id, note.amount, *bl);
        let nf = compute_real_nullifier(*nk, note.bundle_leaf_fr()?, note.slot_in_bundle);
        if fr_to_be_bytes(&stealth) != note.stealth_owner
            || fr_to_be_bytes(&cm) != note.commitment
            || fr_to_be_bytes(&nf) != note.nullifier
        {
            return Err(ClientError::InvalidProofInput(
                "spend_sk does not own input note",
            ));
        }
    }

    if exec_params.is_some() && public_amount_out == 0 {
        return Err(ClientError::InvalidProofInput(
            "ExecViaEscrow requires public_amount_out > 0",
        ));
    }
    if exec_params.is_none() && public_amount_out == 0 && relayer_fee_amount > 0 {
        return Err(ClientError::InvalidProofInput(
            "non-exec Transact with relayer_fee_amount > 0 requires public_amount_out > 0",
        ));
    }
    let needs_public_asset =
        public_amount_out > 0 || relayer_fee_amount > 0 || exec_params.is_some();
    let public_asset_id = match public_asset_mint {
        Some(m) => {
            if !needs_public_asset {
                return Err(ClientError::InvalidProofInput(
                    "public_asset_mint must be None for private transfers (public_amount_out == 0, relayer_fee == 0, non-exec)",
                ));
            }
            let pid = derive_asset_id(m);
            if pid != tx_asset_id {
                return Err(ClientError::InvalidProofInput(
                    "public_asset_mint must match input note mint",
                ));
            }
            pid
        }
        None => {
            if needs_public_asset {
                return Err(ClientError::InvalidProofInput(
                    "public_asset_mint is required when public_amount_out, relayer_fee_amount, or exec_params is active",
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
                "output amount must be > 0 (omit inactive outputs)",
            ));
        }
        sum_out += u128::from(spec.amount);
    }
    if sum_in != sum_out {
        return Err(ClientError::InvalidProofInput(
            "JoinSplit value conservation failed",
        ));
    }

    let (snapshot, mut paths) =
        store.build_witnesses_from_tree_and_roots(&resolved_notes, tree_raw, root_history)?;
    let peaks_fr = snapshot.peaks_fr()?;
    // Verify pre-accumulated A_global matches on-chain GlobalRootHistory before spending prover CPU!
    let computed_a_global = compute_a_global_compressed(&prover.vk, &peaks_fr);
    if computed_a_global != snapshot.a_global {
        return Err(ClientError::WitnessNotFound(
            "TreeState peaks A_global disagrees with GlobalRootHistory",
        ));
    }

    let in0 = resolved_notes[0].to_input_witness(*spend_sk, paths.remove(0))?;
    let in1 = if resolved_notes.len() == 2 {
        resolved_notes[1].to_input_witness(*spend_sk, paths.remove(0))?
    } else {
        let dummy_bl = if omit_nf1 {
            Fr::from(0u64)
        } else {
            sample_non_zero_fr(rng)
        };
        JoinSplitInputWitness::dummy(*spend_sk, tx_asset_id, dummy_bl)
    };

    let mut out_vec = Vec::with_capacity(3);
    for spec in outputs {
        if derive_asset_id(&spec.mint) != tx_asset_id {
            return Err(ClientError::InvalidProofInput(
                "output mint must match input note mint",
            ));
        }
        let stealth_owner =
            fr_from_be_bytes_strict(&spec.stealth_owner).ok_or(ClientError::InvalidFieldElement)?;
        let blinding =
            fr_from_be_bytes_strict(&spec.blinding).ok_or(ClientError::InvalidFieldElement)?;
        out_vec.push(JoinSplitOutputWitness {
            is_active: true,
            stealth_owner,
            asset_id: tx_asset_id,
            amount: spec.amount,
            blinding,
        });
    }
    while out_vec.len() < 3 {
        out_vec.push(JoinSplitOutputWitness::inactive(tx_asset_id));
    }
    let out_arr: [JoinSplitOutputWitness; 3] = out_vec
        .try_into()
        .map_err(|_| ClientError::InvalidProofInput("invalid outputs length"))?;

    let mut prove_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *prove_seed);

    let mut circuit = JoinSplitRedundantForestCircuit {
        peaks: peaks_fr,
        tx_asset_id,
        public_asset_id,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash,
        omit_nf1,
        exec_params,
        canary_flag: Fr::from(0u64),
        inputs: [in0, in1],
        outputs: out_arr,
    };
    let res = prover.try_prove_with_seed(circuit.clone(), *prove_seed);
    circuit.zeroize_secrets();
    Ok((res?, snapshot))
}

#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_os_rng(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    tree_raw: &[u8],
    root_history: &GlobalRootHistory,
    input_coords: &[(u64, u8)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
    exec_params: Option<ExecOutputParams>,
) -> Result<(JoinSplitProofBundle, RootSnapshotChoice), ClientError> {
    let mut rng = OsRng;
    prove_joinsplit_from_store_with_rng(
        prover,
        spend_sk_be,
        store,
        tree_raw,
        root_history,
        input_coords,
        outputs,
        public_asset_mint,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash_be,
        omit_nf1,
        exec_params,
        &mut rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prove_joinsplit_from_store_with_seed(
    prover: &AudrenProver,
    spend_sk_be: &[u8; 32],
    store: &CompactWalletStore,
    tree_raw: &[u8],
    root_history: &GlobalRootHistory,
    input_coords: &[(u64, u8)],
    outputs: &[StoreJoinSplitOutputSpec],
    public_asset_mint: Option<&[u8; 32]>,
    public_amount_out: u64,
    relayer_fee_amount: u64,
    ctx_hash_be: &[u8; 32],
    omit_nf1: bool,
    exec_params: Option<ExecOutputParams>,
    seed_32: [u8; 32],
) -> Result<(JoinSplitProofBundle, RootSnapshotChoice), ClientError> {
    if seed_32 == [0u8; 32] {
        return Err(ClientError::InvalidProofInput(
            "proving RNG seed must be non-zero",
        ));
    }
    let mut seed = Zeroizing::new(seed_32);
    let mut rng = StdRng::from_seed(*seed);
    let res = prove_joinsplit_from_store_with_rng(
        prover,
        spend_sk_be,
        store,
        tree_raw,
        root_history,
        input_coords,
        outputs,
        public_asset_mint,
        public_amount_out,
        relayer_fee_amount,
        ctx_hash_be,
        omit_nf1,
        exec_params,
        &mut rng,
    );
    seed.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_prove_with_seed_rejects_unsatisfied_witness_without_panic() {
        let prover = AudrenProver::from_canonical_pk();
        let asset = asset_id_for_mint(None);
        let mut bad = JoinSplitRedundantForestCircuit::empty_for_setup();
        bad.tx_asset_id = asset;
        bad.public_asset_id = asset;
        bad.public_amount_out = 999_999; // unbalanced
        let err = prover
            .try_prove_with_seed(bad, [0x42u8; 32])
            .expect_err("unsatisfied witness must return Err");
        assert!(matches!(err, ClientError::InvalidProofInput(_)));
    }
}
