//! Standalone `wasm32-unknown-unknown` `extern "C"` Prover & Verifier ABI (`0 B` proving key!).

use audren_core::{PUB_INPUT_LEN, TREE_DEPTH};
use audren_stark_core::field::Kb;
use audren_stark_core::gkr_joinsplit::prover::prove_joinsplit_sw_gkr;
use audren_stark_core::gkr_joinsplit::{verify_joinsplit_sw_gkr, GkrVerifyScratch};
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_from_bytes, merkle_compress_kb, sponge_hash_1, sponge_hash_2,
    zero_digest_at, DigestKb, DOM_PK, DOM_STEALTH,
};
use audren_stark_core::prover::HostSha256;
use audren_stark_core::witness::{
    compute_public_inputs, InputNoteWitness, OptionAWitness, OutputNoteWitness,
};

use crate::params_for_mode;

const MAX_PROOF_LEN: usize = 48 * 1024;
const WITNESS_WIRE_LEN: usize = 2530;

static mut SEED_BUF: [u8; 32] = [0u8; 32];
static mut WITNESS_BUF: [u8; 4096] = [0u8; 4096];
static mut PROOF_BUF: [u8; MAX_PROOF_LEN] = [0u8; MAX_PROOF_LEN];
static mut PUB_OUT_BUF: [u8; PUB_INPUT_LEN] = [0u8; PUB_INPUT_LEN];

#[no_mangle]
pub extern "C" fn seed_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(SEED_BUF) as *mut u8
}

#[no_mangle]
pub extern "C" fn witness_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(WITNESS_BUF) as *mut u8
}

#[no_mangle]
pub extern "C" fn proof_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(PROOF_BUF) as *mut u8
}

#[no_mangle]
pub extern "C" fn pub_out_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(PUB_OUT_BUF) as *mut u8
}

/// Generate a `SmallWood+GKR` (`TREE_DEPTH = 31`, `0 B` proving key) proof in WASM.
/// Returns serialized proof length (`> 0`) on success, or `0` on invalid witness/mode.
#[no_mangle]
pub extern "C" fn prove_joinsplit_wasm(mode: u32, witness_len: u32) -> u32 {
    if witness_len as usize != WITNESS_WIRE_LEN {
        return 0;
    }
    let Some(params) = params_for_mode(mode as u8) else {
        return 0;
    };
    let buf = unsafe { &*core::ptr::addr_of!(WITNESS_BUF) };
    let mut p = 0usize;
    let Some(spend_sk) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
    p += 32;
    let Some(tx_asset_id) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
    p += 32;
    let mut inputs = [
        InputNoteWitness {
            eph: [Kb::ZERO; 8],
            amount: 0,
            blind: [Kb::ZERO; 4],
            leaf_idx: 0,
            merkle_siblings: [[Kb::ZERO; 8]; 32],
            is_dummy: true,
        },
        InputNoteWitness {
            eph: [Kb::ZERO; 8],
            amount: 0,
            blind: [Kb::ZERO; 4],
            leaf_idx: 0,
            merkle_siblings: [[Kb::ZERO; 8]; 32],
            is_dummy: true,
        },
    ];
    for inp in &mut inputs {
        let Some(eph) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
        p += 32;
        let amount = u64::from_le_bytes(buf[p..p + 8].try_into().unwrap());
        p += 8;
        let mut blind = [Kb::ZERO; 4];
        for (k, slot) in blind.iter_mut().enumerate() {
            let Some(v) = Kb::from_canonical_bytes(buf[p + k * 4..p + (k + 1) * 4].try_into().unwrap()) else {
                return 0;
            };
            *slot = v;
        }
        p += 16;
        let leaf_idx = u32::from_le_bytes(buf[p..p + 4].try_into().unwrap());
        p += 4;
        let is_dummy = buf[p] != 0;
        p += 1;
        let mut sibs = [[Kb::ZERO; 8]; 32];
        for s in &mut sibs {
            let Some(d) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
            p += 32;
            *s = d;
        }
        *inp = InputNoteWitness { eph, amount, blind, leaf_idx, merkle_siblings: sibs, is_dummy };
    }
    let mut outputs = [
        OutputNoteWitness { recipient_pk: [Kb::ZERO; 8], amount: 0, blind: [Kb::ZERO; 8] },
        OutputNoteWitness { recipient_pk: [Kb::ZERO; 8], amount: 0, blind: [Kb::ZERO; 8] },
        OutputNoteWitness { recipient_pk: [Kb::ZERO; 8], amount: 0, blind: [Kb::ZERO; 8] },
    ];
    for out in &mut outputs {
        let Some(recipient_pk) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
        p += 32;
        let amount = u64::from_le_bytes(buf[p..p + 8].try_into().unwrap());
        p += 8;
        let Some(blind) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };
        p += 32;
        *out = OutputNoteWitness { recipient_pk, amount, blind };
    }
    let pub_out = u64::from_le_bytes(buf[p..p + 8].try_into().unwrap());
    p += 8;
    let fee = u64::from_le_bytes(buf[p..p + 8].try_into().unwrap());
    p += 8;
    let mut ctx_hash = [0u8; 32];
    ctx_hash.copy_from_slice(&buf[p..p + 32]);
    p += 32;
    let Some(root) = digest_from_bytes(&buf[p..p + 32]) else { return 0; };

    let w = OptionAWitness { spend_sk, tx_asset_id, inputs, outputs, pub_out, fee, ctx_hash };
    let pub_in = compute_public_inputs(&w, root);
    let seed = unsafe { SEED_BUF };
    let proof = prove_joinsplit_sw_gkr(HostSha256, params, &w, &pub_in, seed);
    if proof.len() > MAX_PROOF_LEN {
        return 0;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(proof.as_ptr(), core::ptr::addr_of_mut!(PROOF_BUF) as *mut u8, proof.len());
        let pb = pub_in.to_bytes();
        core::ptr::copy_nonoverlapping(pb.as_ptr(), core::ptr::addr_of_mut!(PUB_OUT_BUF) as *mut u8, pb.len());
    }
    proof.len() as u32
}

/// Verify a `SmallWood+GKR` proof already loaded into `PROOF_BUF[0..proof_len]` & `PUB_OUT_BUF[0..272]`.
/// Returns `1` if valid, `0` if invalid.
#[no_mangle]
pub extern "C" fn verify_joinsplit_wasm(mode: u32, proof_len: u32) -> u32 {
    if proof_len as usize > MAX_PROOF_LEN {
        return 0;
    }
    let Some(params) = params_for_mode(mode as u8) else {
        return 0;
    };
    let proof = unsafe { &(&*core::ptr::addr_of!(PROOF_BUF))[..proof_len as usize] };
    let pub_bytes = unsafe { &*core::ptr::addr_of!(PUB_OUT_BUF) };
    let mut sc = Box::new(GkrVerifyScratch::zeroed());
    u32::from(verify_joinsplit_sw_gkr(HostSha256, &params, proof, pub_bytes, &mut sc).is_ok())
}

fn make_d(seed: u32) -> DigestKb {
    core::array::from_fn(|i| Kb(seed * 17 + i as u32 + 1))
}

/// Self-contained browser/Node WASM benchmark (`TREE_DEPTH = 31` prove + verify round-trip).
#[no_mangle]
pub extern "C" fn bench_sw_gkr_wasm(mode: u32) -> u32 {
    let Some(params) = params_for_mode(mode as u8) else {
        return 0;
    };
    let sk = make_d(42);
    let pk = sponge_hash_1(DOM_PK, &sk);
    let asset = make_d(99);
    let eph0 = make_d(101);
    let stealth0 = sponge_hash_2(DOM_STEALTH, &pk, &eph0);
    let blind0 = [Kb(11), Kb(12), Kb(13), Kb(14)];
    let cm0 = compute_note_cm_kb(&stealth0, &asset, 1_500_000_000, &blind0);
    let eph1 = make_d(202);
    let stealth1 = sponge_hash_2(DOM_STEALTH, &pk, &eph1);
    let blind1 = [Kb(21), Kb(22), Kb(23), Kb(24)];
    let cm1 = compute_note_cm_kb(&stealth1, &asset, 500_000_000, &blind1);

    let mut sib0 = [zero_digest_at(0); 32];
    let mut sib1 = [zero_digest_at(0); 32];
    sib0[0] = cm1;
    sib1[0] = cm0;
    let mut cur = merkle_compress_kb(&cm0, &cm1);
    for lvl in 1..TREE_DEPTH {
        let z = zero_digest_at(lvl);
        sib0[lvl] = z;
        sib1[lvl] = z;
        cur = merkle_compress_kb(&cur, &z);
    }

    let w = OptionAWitness {
        spend_sk: sk,
        tx_asset_id: asset,
        inputs: [
            InputNoteWitness { eph: eph0, amount: 1_500_000_000, blind: blind0, leaf_idx: 0, merkle_siblings: sib0, is_dummy: false },
            InputNoteWitness { eph: eph1, amount: 500_000_000, blind: blind1, leaf_idx: 1, merkle_siblings: sib1, is_dummy: false },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: make_d(301), amount: 1_100_000_000, blind: make_d(401) },
            OutputNoteWitness { recipient_pk: make_d(302), amount: 400_000_000, blind: make_d(402) },
            OutputNoteWitness { recipient_pk: make_d(303), amount: 250_000_000, blind: make_d(403) },
        ],
        pub_out: 249_000_000,
        fee: 1_000_000,
        ctx_hash: [0xAB; 32],
    };
    let pub_in = compute_public_inputs(&w, cur);
    let seed = unsafe { SEED_BUF };
    let proof = prove_joinsplit_sw_gkr(HostSha256, params, &w, &pub_in, seed);
    let mut sc = Box::new(GkrVerifyScratch::zeroed());
    if verify_joinsplit_sw_gkr(HostSha256, &params, &proof, &pub_in.to_bytes(), &mut sc).is_err() {
        return 0;
    }
    proof.len() as u32
}
