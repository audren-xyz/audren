//! The `extern "C"` interface of the WebAssembly build: prover, verifier, proofs of holdings and the website's sandbox.
//!
//! Exposes:
//! 1. Shared linear-memory buffers: `seed_ptr()`, `witness_ptr()`, `proof_ptr()`, `pub_out_ptr()`, `wasm_clear_secrets()`.
//! 2. Dynamic Production Spend Prover & Verifier: `prove_spend_wasm(suite_id, witness_len)`, `verify_spend_wasm(suite_id, pub_len, proof_len)`.
//! 3. Dynamic Production Mode-3 Proof Permissions (`0-TX` off-chain balance claims): `prove_mode3_wasm(suite_id, req_len)`, `verify_mode3_wasm(suite_id, req_len, proof_len)`.
//! 4. Self-contained Browser Sandbox & Benchmark entrypoints: `wasm_init()`, `wasm_prove_suite(...)`, `wasm_verify_last()`, `wasm_mode3_permission(...)`, `wasm_wallet_op(...)`.

use std::cell::RefCell;

use audren_stark_core::field::{digest_from_bytes, digest_to_bytes, Digest, Kb, KB_P};
use audren_stark_core::gkr::prover::{
    prove_mode3_permission, AudrenComputedPublic, AudrenInputWitness, AudrenSpendWitness,
};
use audren_stark_core::gkr::{
    verify_audren_proof, verify_mode3_permission, AudrenPublicInputs, AudrenVerifyScratch,
    FOREST_SUBTREES, MERKLE_DEPTH_4ARY, SUITE_1IN_UNION, SUITE_2IN_UNION,
};
use audren_stark_core::poseidon2::hash_note_u64;
use audren_stark_core::sha_backend::HostSha256;
use audren_stark_core::wallet::{
    card_pq::{verify_card_reclaim_sig, verify_card_sig, CardTap, CardTerms, PqSpendingCard},
    derive_asset_id,
    forest::RedundantForestClient,
    pq_wallet::{
        receive_stealth_xwing, send_stealth_xwing_deterministic, zeroize_bytes, AudrenIdentity,
        ContactChannel, PaymentReceipt, CH_DIR_INIT_TO_RESP, INV_REF_LEN,
    },
};

use crate::prove_audren_proof;

const MAX_WITNESS_LEN: usize = 20 * 1024;
const MAX_PROOF_LEN: usize = 32 * 1024;
const MAX_PUB_OUT_LEN: usize = 12 * 1024;

static mut SEED_BUF: [u8; 32] = [0u8; 32];
static mut WITNESS_BUF: [u8; MAX_WITNESS_LEN] = [0u8; MAX_WITNESS_LEN];
static mut PROOF_BUF: [u8; MAX_PROOF_LEN] = [0u8; MAX_PROOF_LEN];
static mut PUB_OUT_BUF: [u8; MAX_PUB_OUT_LEN] = [0u8; MAX_PUB_OUT_LEN];

/// RAII guard installed before the first length check in raw WASM proving entrypoints.
/// Zeroizes `WITNESS_BUF` and `SEED_BUF` on every normal return (invalid length, zero seed,
/// parse error, proving failure, proof overflow, or success) while preserving `PROOF_BUF` and
/// `PUB_OUT_BUF` until the caller copies them out.
struct WasmInputWipeGuard;

impl Drop for WasmInputWipeGuard {
    fn drop(&mut self) {
        unsafe {
            zeroize_bytes(&mut *core::ptr::addr_of_mut!(WITNESS_BUF));
            zeroize_bytes(&mut *core::ptr::addr_of_mut!(SEED_BUF));
        }
    }
}

struct ZeroizeSeed([u8; 32]);

impl Drop for ZeroizeSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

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

#[inline]
fn read_u16_le(b: &[u8], off: &mut usize) -> Option<u16> {
    if *off + 2 > b.len() {
        return None;
    }
    let v = u16::from_le_bytes([b[*off], b[*off + 1]]);
    *off += 2;
    Some(v)
}

#[inline]
fn read_u32_le(b: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > b.len() {
        return None;
    }
    let v = u32::from_le_bytes([b[*off], b[*off + 1], b[*off + 2], b[*off + 3]]);
    *off += 4;
    Some(v)
}

#[inline]
fn read_u64_le(b: &[u8], off: &mut usize) -> Option<u64> {
    if *off + 8 > b.len() {
        return None;
    }
    let v = u64::from_le_bytes(b[*off..*off + 8].try_into().ok()?);
    *off += 8;
    Some(v)
}

#[inline]
fn read_bytes32(b: &[u8], off: &mut usize) -> Option<[u8; 32]> {
    if *off + 32 > b.len() {
        return None;
    }
    let arr: [u8; 32] = b[*off..*off + 32].try_into().ok()?;
    *off += 32;
    Some(arr)
}

#[inline]
fn read_digest(b: &[u8], off: &mut usize) -> Option<Digest> {
    let arr = read_bytes32(b, off)?;
    digest_from_bytes(&arr).ok()
}

#[inline]
fn read_asset(b: &[u8], off: &mut usize) -> Option<[Kb; 2]> {
    let a0 = read_u32_le(b, off)?;
    let a1 = read_u32_le(b, off)?;
    if a0 >= KB_P || a1 >= KB_P {
        return None;
    }
    Some([Kb(a0), Kb(a1)])
}

fn read_forest_snapshot(b: &[u8], off: &mut usize) -> Option<([Digest; FOREST_SUBTREES], [u32; FOREST_SUBTREES])> {
    let mut roots = [[Kb::ZERO; 8]; FOREST_SUBTREES];
    for r in &mut roots {
        *r = read_digest(b, off)?;
    }
    let mut base_pos = [0u32; FOREST_SUBTREES];
    for bp in &mut base_pos {
        *bp = read_u32_le(b, off)?;
    }
    Some((roots, base_pos))
}

fn read_input_witness(b: &[u8], off: &mut usize) -> Option<AudrenInputWitness> {
    let spend_sk = read_digest(b, off)?;
    let nk = read_digest(b, off)?;
    let rho = read_digest(b, off)?;
    let amount = read_u64_le(b, off)?;
    let asset_id = read_asset(b, off)?;
    if *off + 2 > b.len() {
        return None;
    }
    let slot = b[*off];
    let height = b[*off + 1];
    *off += 2;
    let base_pos = read_u32_le(b, off)?;
    let local_path = read_u32_le(b, off)?;
    let mut siblings = [[[Kb::ZERO; 8]; 3]; MERKLE_DEPTH_4ARY];
    for lvl in &mut siblings {
        for sib in lvl {
            *sib = read_digest(b, off)?;
        }
    }
    Some(AudrenInputWitness {
        spend_sk,
        nk,
        rho,
        amount,
        asset_id,
        slot,
        height,
        base_pos,
        local_path,
        siblings,
    })
}

/// Dynamic production zero-conjecture `SmallWood+GKR` prover (`suite_id ∈ {1, 3}`).
///
/// Reads serialized `AudrenSpendWitness` from `WITNESS_BUF[0..witness_len]` and 32-byte WebCrypto entropy from `SEED_BUF`:
/// - `forest_roots[256 * 32 = 8,192 B]`
/// - `forest_base_pos[256 * 4 = 1,024 B]`
/// - `ctx_len: u16` + `domain_ctx[ctx_len]`
/// - `in1: InputWitness (1,178 B = spend_sk(32) || nk(32) || rho(32) || amount(8) || asset(8) || slot(1) || height(1) || base_pos(4) || local_path(4) || siblings(1,056))`
/// - `has_in2: u8` + optional `in2: InputWitness (1,178 B)`
/// - `chg_owner_pk(32) + chg_rho(32) + chg_amount(8) + has_chg(1)`
/// - `bob_owner_pk(32) + bob_rho(32) + bob_amount(8) + has_bob(1)`
/// - `pub_total(8) + pub_asset(8) + target_auth_cap(2)` (`0` = default)
///
/// Writes serialized proof into `PROOF_BUF[0..proof_len]` and `nf1(32) || nf2(32) || cm_chg(32) || cm_bob(32)` (`128 B`)
/// into `PUB_OUT_BUF[0..128]`. Returns `proof_len` (`> 0`) on success, or `0` on failure.
#[no_mangle]
pub extern "C" fn prove_spend_wasm(suite_id: u32, witness_len: u32) -> u32 {
    let _wipe = WasmInputWipeGuard;
    let wlen = witness_len as usize;
    if wlen == 0 || wlen > MAX_WITNESS_LEN {
        return 0;
    }
    let rng_seed = ZeroizeSeed(unsafe { *core::ptr::addr_of!(SEED_BUF) });
    if rng_seed.0 == [0u8; 32] {
        return 0;
    }
    let wit = {
        let buf = unsafe { &(&*core::ptr::addr_of!(WITNESS_BUF))[..wlen] };
        let mut off = 0usize;
        let Some((forest_roots, forest_base_pos)) = read_forest_snapshot(buf, &mut off) else {
            return 0;
        };
        let Some(ctx_len) = read_u16_le(buf, &mut off) else {
            return 0;
        };
        let ctx_len = ctx_len as usize;
        if off + ctx_len > wlen {
            return 0;
        }
        let domain_ctx = buf[off..off + ctx_len].to_vec();
        off += ctx_len;

        let Some(in1) = read_input_witness(buf, &mut off) else {
            return 0;
        };
        if off >= wlen {
            return 0;
        }
        let has_in2 = buf[off] != 0;
        off += 1;
        let in2 = if has_in2 {
            let Some(w2) = read_input_witness(buf, &mut off) else {
                return 0;
            };
            Some(w2)
        } else {
            None
        };

        let Some(chg_owner_pk) = read_digest(buf, &mut off) else { return 0; };
        let Some(chg_rho) = read_digest(buf, &mut off) else { return 0; };
        let Some(chg_amount) = read_u64_le(buf, &mut off) else { return 0; };
        if off >= wlen { return 0; }
        let has_chg = buf[off] != 0;
        off += 1;

        let Some(bob_owner_pk) = read_digest(buf, &mut off) else { return 0; };
        let Some(bob_rho) = read_digest(buf, &mut off) else { return 0; };
        let Some(bob_amount) = read_u64_le(buf, &mut off) else { return 0; };
        if off >= wlen { return 0; }
        let has_bob = buf[off] != 0;
        off += 1;

        let Some(pub_total) = read_u64_le(buf, &mut off) else { return 0; };
        let Some(pub_asset) = read_asset(buf, &mut off) else { return 0; };
        let Some(cap_u16) = read_u16_le(buf, &mut off) else { return 0; };
        if off != wlen {
            return 0;
        }

        AudrenSpendWitness {
            suite_id: suite_id as u8,
            domain_ctx,
            forest_roots,
            forest_base_pos,
            in1,
            in2,
            chg_owner_pk,
            chg_rho,
            chg_amount,
            has_chg,
            bob_owner_pk,
            bob_rho,
            bob_amount,
            has_bob,
            pub_total,
            pub_asset,
            rng_seed: rng_seed.0,
            target_auth_cap: if cap_u16 > 0 { Some(cap_u16 as usize) } else { None },
        }
    };
    let Ok((proof, pub_c)) = prove_audren_proof(HostSha256, &wit) else {
        return 0;
    };
    if proof.len() > MAX_PROOF_LEN {
        return 0;
    }
    unsafe {
        let p_dst = core::ptr::addr_of_mut!(PROOF_BUF) as *mut u8;
        core::ptr::copy_nonoverlapping(proof.as_ptr(), p_dst, proof.len());
        let pub_dst = &mut *core::ptr::addr_of_mut!(PUB_OUT_BUF);
        pub_dst[0..32].copy_from_slice(&digest_to_bytes(&pub_c.nf1));
        pub_dst[32..64].copy_from_slice(&digest_to_bytes(&pub_c.nf2));
        pub_dst[64..96].copy_from_slice(&digest_to_bytes(&pub_c.cm_chg));
        pub_dst[96..128].copy_from_slice(&digest_to_bytes(&pub_c.cm_bob));
    }
    proof.len() as u32
}

/// Dynamic production zero-conjecture `SmallWood+GKR` verifier (`suite_id ∈ {1, 3}`).
///
/// Reads serialized `AudrenPublicInputs` from `PUB_OUT_BUF[0..pub_len]` and proof from `PROOF_BUF[0..proof_len]`:
/// - `forest_roots[8,192 B] || forest_base_pos[1,024 B] || ctx_len(2) || domain_ctx[ctx_len]`
/// - `nf1(32) || nf2(32) || cm_chg(32) || has_chg(1) || cm_bob(32) || has_bob(1) || pub_total(8) || pub_asset(8)`
///
/// Returns `1` on valid proof, `0` otherwise.
#[no_mangle]
pub extern "C" fn verify_spend_wasm(suite_id: u32, pub_len: u32, proof_len: u32) -> u32 {
    let plen = pub_len as usize;
    let prf_len = proof_len as usize;
    if plen == 0 || plen > MAX_PUB_OUT_LEN || prf_len == 0 || prf_len > MAX_PROOF_LEN {
        return 0;
    }
    let pbuf = unsafe { &(&*core::ptr::addr_of!(PUB_OUT_BUF))[..plen] };
    let proof = unsafe { &(&*core::ptr::addr_of!(PROOF_BUF))[..prf_len] };
    let mut off = 0usize;
    let Some((forest_roots, forest_base_pos)) = read_forest_snapshot(pbuf, &mut off) else {
        return 0;
    };
    let Some(ctx_len) = read_u16_le(pbuf, &mut off) else { return 0; };
    let ctx_len = ctx_len as usize;
    if off + ctx_len > plen { return 0; }
    let domain_ctx = &pbuf[off..off + ctx_len];
    off += ctx_len;

    let Some(nf1) = read_digest(pbuf, &mut off) else { return 0; };
    let Some(nf2) = read_digest(pbuf, &mut off) else { return 0; };
    let Some(cm_chg) = read_digest(pbuf, &mut off) else { return 0; };
    if off >= plen { return 0; }
    let has_chg = pbuf[off] != 0;
    off += 1;
    let Some(cm_bob) = read_digest(pbuf, &mut off) else { return 0; };
    if off >= plen { return 0; }
    let has_bob = pbuf[off] != 0;
    off += 1;
    let Some(pub_total) = read_u64_le(pbuf, &mut off) else { return 0; };
    let Some(pub_asset) = read_asset(pbuf, &mut off) else { return 0; };
    if off != plen {
        return 0;
    }

    let pub_in = AudrenPublicInputs {
        suite_id: suite_id as u8,
        domain_ctx,
        forest_roots: &forest_roots,
        forest_base_pos: &forest_base_pos,
        nf1,
        nf2,
        cm_chg,
        has_chg,
        cm_bob,
        has_bob,
        pub_total,
        pub_asset,
    };
    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    u32::from(verify_audren_proof(HostSha256, &pub_in, proof, &mut sc).is_ok())
}

/// Dynamic production Mode-3 Proof Permissions prover (`0-TX` off-chain balance proof).
///
/// Reads request from `WITNESS_BUF[0..req_len]` and 32-byte WebCrypto entropy from `SEED_BUF`:
/// - `program_id(32) || epoch(4) || forest_roots(8,192) || forest_base_pos(1,024)`
/// - `in1(1,178) || has_in2(1) || [in2(1,178)]`
/// - `min_threshold(8) || expires_at_slot(8) || verifier_id(32) || scope_id(4) || verifier_challenge(32)`
///
/// Writes proof to `PROOF_BUF[0..proof_len]` and `nf1(32) || nf2(32) || rem_cm(32)` (`96 B`) to `PUB_OUT_BUF[0..96]`.
#[no_mangle]
pub extern "C" fn prove_mode3_wasm(suite_id: u32, req_len: u32) -> u32 {
    let _wipe = WasmInputWipeGuard;
    let rlen = req_len as usize;
    if rlen == 0 || rlen > MAX_WITNESS_LEN {
        return 0;
    }
    let rng_seed = ZeroizeSeed(unsafe { *core::ptr::addr_of!(SEED_BUF) });
    if rng_seed.0 == [0u8; 32] {
        return 0;
    }
    let (
        program_id,
        epoch,
        forest_roots,
        forest_base_pos,
        in1,
        in2,
        min_threshold,
        expires_at_slot,
        verifier_id,
        scope_id,
        verifier_challenge,
    ) = {
        let buf = unsafe { &(&*core::ptr::addr_of!(WITNESS_BUF))[..rlen] };
        let mut off = 0usize;
        let Some(program_id) = read_bytes32(buf, &mut off) else { return 0; };
        let Some(epoch) = read_u32_le(buf, &mut off) else { return 0; };
        let Some((forest_roots, forest_base_pos)) = read_forest_snapshot(buf, &mut off) else { return 0; };
        let Some(in1) = read_input_witness(buf, &mut off) else { return 0; };
        if off >= rlen { return 0; }
        let has_in2 = buf[off] != 0;
        off += 1;
        let in2 = if has_in2 {
            let Some(w2) = read_input_witness(buf, &mut off) else { return 0; };
            Some(w2)
        } else {
            None
        };
        let Some(min_threshold) = read_u64_le(buf, &mut off) else { return 0; };
        let Some(expires_at_slot) = read_u64_le(buf, &mut off) else { return 0; };
        let Some(verifier_id) = read_bytes32(buf, &mut off) else { return 0; };
        let Some(scope_id) = read_u32_le(buf, &mut off) else { return 0; };
        let Some(verifier_challenge) = read_bytes32(buf, &mut off) else { return 0; };
        if off != rlen {
            return 0;
        }
        (
            program_id,
            epoch,
            forest_roots,
            forest_base_pos,
            in1,
            in2,
            min_threshold,
            expires_at_slot,
            verifier_id,
            scope_id,
            verifier_challenge,
        )
    };

    let Ok((proof, nf1, nf2, rem_cm)) = prove_mode3_permission(
        HostSha256,
        suite_id as u8,
        &program_id,
        epoch,
        forest_roots,
        forest_base_pos,
        in1,
        in2,
        min_threshold,
        expires_at_slot,
        &verifier_id,
        scope_id,
        &verifier_challenge,
        rng_seed.0,
    ) else {
        return 0;
    };
    if proof.len() > MAX_PROOF_LEN {
        return 0;
    }
    unsafe {
        let p_dst = core::ptr::addr_of_mut!(PROOF_BUF) as *mut u8;
        core::ptr::copy_nonoverlapping(proof.as_ptr(), p_dst, proof.len());
        let pub_dst = &mut *core::ptr::addr_of_mut!(PUB_OUT_BUF);
        pub_dst[0..32].copy_from_slice(&digest_to_bytes(&nf1));
        pub_dst[32..64].copy_from_slice(&digest_to_bytes(&nf2));
        pub_dst[64..96].copy_from_slice(&digest_to_bytes(&rem_cm));
    }
    proof.len() as u32
}

/// Dynamic production Mode-3 Proof Permissions verifier.
///
/// Reads request from `WITNESS_BUF[0..req_len]` (`9,448 B`) and proof from `PROOF_BUF[0..proof_len]`:
/// - `program_id(32) || epoch(4) || forest_roots(8,192) || forest_base_pos(1,024)`
/// - `nf1(32) || nf2(32) || rem_cm(32) || min_threshold(8) || asset_id(8)`
/// - `expires_at_slot(8) || current_slot(8) || verifier_id(32) || scope_id(4) || verifier_challenge(32)`
#[no_mangle]
pub extern "C" fn verify_mode3_wasm(suite_id: u32, req_len: u32, proof_len: u32) -> u32 {
    let rlen = req_len as usize;
    let prf_len = proof_len as usize;
    if rlen == 0 || rlen > MAX_WITNESS_LEN || prf_len == 0 || prf_len > MAX_PROOF_LEN {
        return 0;
    }
    let buf = unsafe { &(&*core::ptr::addr_of!(WITNESS_BUF))[..rlen] };
    let proof = unsafe { &(&*core::ptr::addr_of!(PROOF_BUF))[..prf_len] };
    let mut off = 0usize;
    let Some(program_id) = read_bytes32(buf, &mut off) else { return 0; };
    let Some(epoch) = read_u32_le(buf, &mut off) else { return 0; };
    let Some((forest_roots, forest_base_pos)) = read_forest_snapshot(buf, &mut off) else { return 0; };
    let Some(nf1) = read_digest(buf, &mut off) else { return 0; };
    let Some(nf2) = read_digest(buf, &mut off) else { return 0; };
    let Some(rem_cm) = read_digest(buf, &mut off) else { return 0; };
    let Some(min_threshold) = read_u64_le(buf, &mut off) else { return 0; };
    let Some(asset_id) = read_asset(buf, &mut off) else { return 0; };
    let Some(expires_at_slot) = read_u64_le(buf, &mut off) else { return 0; };
    let Some(current_slot) = read_u64_le(buf, &mut off) else { return 0; };
    let Some(verifier_id) = read_bytes32(buf, &mut off) else { return 0; };
    let Some(scope_id) = read_u32_le(buf, &mut off) else { return 0; };
    let Some(verifier_challenge) = read_bytes32(buf, &mut off) else { return 0; };
    if off != rlen {
        return 0;
    }

    let mut sc = Box::new(AudrenVerifyScratch::zeroed());
    u32::from(
        verify_mode3_permission(
            HostSha256,
            suite_id as u8,
            &program_id,
            epoch,
            &forest_roots,
            &forest_base_pos,
            nf1,
            nf2,
            rem_cm,
            min_threshold,
            asset_id,
            expires_at_slot,
            current_slot,
            &verifier_id,
            scope_id,
            &verifier_challenge,
            proof,
            &mut sc,
        )
        .is_ok(),
    )
}

// =============================================================================
// Sandbox and benchmark entry points. They use demo keys only.
// =============================================================================

struct SandboxState {
    alice: AudrenIdentity,
    bob: AudrenIdentity,
    bob_ch: Option<ContactChannel>,
    alice_ch: Option<ContactChannel>,
    usdc_asset: [Kb; 2],
    forest: RedundantForestClient,
    card: PqSpendingCard,
    rho1: Digest,
    gp1: u32,
    rho2: Digest,
    gp2: u32,
    last_proof: Vec<u8>,
    last_pub: Option<AudrenComputedPublic>,
    last_suite: u8,
    last_pub_total: u64,
    last_has_chg: bool,
    last_has_bob: bool,
    scratch: Box<AudrenVerifyScratch>,
}

const SANDBOX_CARD_TERMS: CardTerms<'static> = CardTerms {
    program_id: &audren_core::DEFAULT_PROGRAM_ID,
    cluster_id: &audren_core::CLUSTER_ID_DEVNET,
    asset_kind: 1,
    mint: &[0xAA; 32],
    reclaim_dest: &[0x99; 32],
    inactivity_slots: 10_000,
};

thread_local! {
    static SANDBOX: RefCell<Option<SandboxState>> = const { RefCell::new(None) };
}

#[no_mangle]
pub extern "C" fn wasm_init() -> u32 {
    let alice = AudrenIdentity::from_seed([0x11u8; 32]);
    let bob = AudrenIdentity::from_seed([0x22u8; 32]);
    let usdc_asset = derive_asset_id(HostSha256, &[0xAAu8; 32], 6, 0);
    let mut forest = RedundantForestClient::new();

    for d in 0..7u32 {
        let dummy_rho = [Kb(10 + d); 8];
        let cm = hash_note_u64(&bob.owner_pk, &dummy_rho, 1_000_000 + d as u64, usdc_asset);
        let _ = forest.append(cm);
    }
    let rho1 = [Kb(101), Kb(102), Kb(103), Kb(104), Kb(105), Kb(106), Kb(107), Kb(108)];
    let cm1 = hash_note_u64(&alice.owner_pk, &rho1, 50_000_000, usdc_asset);
    let gp1 = forest.append(cm1);

    for d in 0..11u32 {
        let dummy_rho = [Kb(500 + d); 8];
        let cm = hash_note_u64(&bob.owner_pk, &dummy_rho, 2_000_000 + d as u64, usdc_asset);
        let _ = forest.append(cm);
    }
    let rho2 = [Kb(201), Kb(202), Kb(203), Kb(204), Kb(205), Kb(206), Kb(207), Kb(208)];
    let cm2 = hash_note_u64(&alice.owner_pk, &rho2, 18_500_000, usdc_asset);
    let gp2 = forest.append(cm2);

    let card = PqSpendingCard::new(HostSha256, &[0x5Au8; 32], 0, &SANDBOX_CARD_TERMS, 0);
    let bob_addr = bob.public_address();
    let (_, cm_init, mail_init, alice_ch) = send_stealth_xwing_deterministic(
        &bob_addr.owner_pk, &bob_addr.xwing_pk, 1_000_000, usdc_asset, [0u8; INV_REF_LEN], [0x33u8; 64],
    ).expect("xwing init");
    let (_, bob_ch) = receive_stealth_xwing(&bob.fvk.ivk, &mail_init, Some(&cm_init)).expect("bob xwing init");

    SANDBOX.with(|cell| {
        *cell.borrow_mut() = Some(SandboxState {
            alice,
            bob,
            bob_ch: Some(bob_ch),
            alice_ch: Some(alice_ch),
            usdc_asset,
            forest,
            card,
            rho1,
            gp1,
            rho2,
            gp2,
            last_proof: Vec::new(),
            last_pub: None,
            last_suite: 0,
            last_pub_total: 0,
            last_has_chg: false,
            last_has_bob: false,
            scratch: Box::new(AudrenVerifyScratch::zeroed()),
        });
    });
    1
}

/// Zeroize and drop all thread-local secret wallet/proof buffers.
#[no_mangle]
pub extern "C" fn wasm_clear_secrets() -> u32 {
    unsafe {
        zeroize_bytes(&mut *core::ptr::addr_of_mut!(SEED_BUF));
        zeroize_bytes(&mut *core::ptr::addr_of_mut!(WITNESS_BUF));
        zeroize_bytes(&mut *core::ptr::addr_of_mut!(PROOF_BUF));
        zeroize_bytes(&mut *core::ptr::addr_of_mut!(PUB_OUT_BUF));
    }
    SANDBOX.with(|cell| {
        let mut guard = cell.borrow_mut();
        if let Some(st) = guard.as_mut() {
            for v in &mut st.rho1 {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            for v in &mut st.rho2 {
                unsafe { core::ptr::write_volatile(&mut v.0, 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            st.last_proof.fill(0);
            st.last_proof.clear();
            st.last_pub = None;
            st.last_suite = 0;
        }
        *guard = None;
    });
    1
}

/// Prove one isolated sandbox zero-knowledge suite (`suite_id ∈ {1, 3}`).
#[no_mangle]
pub extern "C" fn wasm_prove_suite(
    suite_id: u8,
    tight_cap: u32,
    has_bob_flag: u32,
    r0: u32, r1: u32, r2: u32, r3: u32, r4: u32, r5: u32, r6: u32, r7: u32,
) -> u32 {
    let mut seed = [0u8; 32];
    for (i, w) in [r0, r1, r2, r3, r4, r5, r6, r7].iter().enumerate() {
        seed[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    SANDBOX.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(st) = guard.as_mut() else { return 0; };
        st.last_proof.clear();
        st.last_pub = None;
        st.last_suite = 0;

        let is_2in = match suite_id {
            SUITE_1IN_UNION => false,
            SUITE_2IN_UNION => true,
            _ => return 0,
        };
        let (pub_total, chg_amt, bob_amt, has_chg, has_bob) = if is_2in {
            (0u64, 38_500_000u64, 30_000_000u64, true, true)
        } else if has_bob_flag != 0 {
            (0u64, 20_000_000u64, 30_000_000u64, true, true)
        } else {
            (4_760_000u64, 45_240_000u64, 0u64, true, false)
        };
        let in1 = st.forest.witness_for(st.alice.spend_sk, st.alice.nk(), st.rho1, 50_000_000, st.usdc_asset, st.gp1);
        let in2 = if is_2in {
            Some(st.forest.witness_for(st.alice.spend_sk, st.alice.nk(), st.rho2, 18_500_000, st.usdc_asset, st.gp2))
        } else {
            None
        };
        let wit = AudrenSpendWitness {
            suite_id,
            domain_ctx: b"AUDREN-WASM-SANDBOX".to_vec(),
            forest_roots: st.forest.forest_roots(),
            forest_base_pos: st.forest.forest_base_pos(),
            in1,
            in2,
            chg_owner_pk: st.alice.owner_pk,
            chg_rho: [Kb(301); 8],
            chg_amount: chg_amt,
            has_chg,
            bob_owner_pk: if has_bob { st.bob.owner_pk } else { [Kb::ZERO; 8] },
            bob_rho: if has_bob { [Kb(401); 8] } else { [Kb::ZERO; 8] },
            bob_amount: bob_amt,
            has_bob,
            pub_total,
            pub_asset: if pub_total > 0 { st.usdc_asset } else { [Kb::ZERO; 2] },
            rng_seed: seed,
            target_auth_cap: if tight_cap > 0 { Some(tight_cap as usize) } else { None },
        };
        match prove_audren_proof(HostSha256, &wit) {
            Ok((pf, pub_c)) => {
                let len = pf.len() as u32;
                st.last_proof = pf;
                st.last_pub = Some(pub_c);
                st.last_suite = suite_id;
                st.last_pub_total = pub_total;
                st.last_has_chg = has_chg;
                st.last_has_bob = has_bob;
                len
            }
            Err(_) => 0,
        }
    })
}

#[no_mangle]
pub extern "C" fn wasm_verify_last() -> u32 {
    SANDBOX.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(st) = guard.as_mut() else { return 0; };
        let Some(pub_c) = st.last_pub else { return 0; };
        let roots = st.forest.forest_roots();
        let bp = st.forest.forest_base_pos();
        let pub_in = AudrenPublicInputs {
            suite_id: st.last_suite,
            domain_ctx: b"AUDREN-WASM-SANDBOX",
            forest_roots: &roots,
            forest_base_pos: &bp,
            nf1: pub_c.nf1,
            nf2: pub_c.nf2,
            cm_chg: pub_c.cm_chg,
            has_chg: st.last_has_chg,
            cm_bob: pub_c.cm_bob,
            has_bob: st.last_has_bob,
            pub_total: st.last_pub_total,
            pub_asset: if st.last_pub_total > 0 { st.usdc_asset } else { [Kb::ZERO; 2] },
        };
        u32::from(verify_audren_proof(HostSha256, &pub_in, &st.last_proof, &mut st.scratch).is_ok())
    })
}

/// Prove & verify isolated sandbox Mode-3 `0-TX` Proof Permission (`is_2in = 0` for 1-in UNION, `1` for 2-in sum).
#[no_mangle]
pub extern "C" fn wasm_mode3_permission(
    is_2in: u32,
    r0: u32, r1: u32, r2: u32, r3: u32, r4: u32, r5: u32, r6: u32, r7: u32,
) -> u32 {
    let mut seed = [0u8; 32];
    for (i, w) in [r0, r1, r2, r3, r4, r5, r6, r7].iter().enumerate() {
        seed[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    SANDBOX.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(st) = guard.as_mut() else { return 0; };
        let prog_id = [0x42u8; 32];
        let verifier_id = [0x88u8; 32];
        let challenge = [0x99u8; 32];
        let (suite_id, min_threshold, in2) = if is_2in != 0 {
            (
                SUITE_2IN_UNION,
                60_000_000u64,
                Some(st.forest.witness_for(st.alice.spend_sk, st.alice.nk(), st.rho2, 18_500_000, st.usdc_asset, st.gp2)),
            )
        } else {
            (SUITE_1IN_UNION, 25_000_000u64, None)
        };
        let in1 = st.forest.witness_for(st.alice.spend_sk, st.alice.nk(), st.rho1, 50_000_000, st.usdc_asset, st.gp1);
        let roots = st.forest.forest_roots();
        let bp = st.forest.forest_base_pos();
        let Ok((pf, nf1, nf2, rem_cm)) = prove_mode3_permission(
            HostSha256, suite_id, &prog_id, 0, roots, bp, in1, in2, min_threshold,
            100_000, &verifier_id, 7, &challenge, seed,
        ) else {
            return 0;
        };
        if verify_mode3_permission(
            HostSha256, suite_id, &prog_id, 0, &roots, &bp, nf1, nf2, rem_cm,
            min_threshold, st.usdc_asset, 100_000, 99_000, &verifier_id, 7, &challenge, &pf, &mut st.scratch,
        ).is_ok() {
            pf.len() as u32
        } else {
            0
        }
    })
}

/// Exercise isolated sandbox PQ wallet & Spending Card primitives using caller-supplied WebCrypto entropy (`r0..r7`).
#[no_mangle]
pub extern "C" fn wasm_wallet_op(
    op_id: u32,
    r0: u32, r1: u32, r2: u32, r3: u32, r4: u32, r5: u32, r6: u32, r7: u32,
) -> u32 {
    let mut seed = [0u8; 32];
    for (i, w) in [r0, r1, r2, r3, r4, r5, r6, r7].iter().enumerate() {
        seed[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    SANDBOX.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(st) = guard.as_mut() else { return 0; };
        match op_id {
            1 => {
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&seed[0..12]);
                let inv_ref = *b"INV-SELF-01";
                let Ok((rho, cm, vt, bkp)) = st.alice.fvk.seal_self_backup_deterministic(
                    45_240_000, st.usdc_asset, inv_ref, nonce,
                ) else { return 0; };
                u32::from(matches!(
                    st.alice.fvk.open_self_backup(&vt, &bkp, Some(&cm)),
                    Some(d) if d.rho == rho && d.amount == 45_240_000 && d.inv_ref == inv_ref
                ))
            }
            2 => {
                let id = AudrenIdentity::from_seed(seed);
                u32::from(id.owner_pk != [Kb::ZERO; 8] && id.nk() != [Kb::ZERO; 8])
            }
            3 => {
                let addr = st.bob.public_address();
                let mut coins = [0u8; 64];
                coins[0..32].copy_from_slice(&seed);
                coins[32..64].copy_from_slice(&seed);
                coins[32] ^= 0x5A;
                let inv_ref = *b"INV-XW-0001";
                let Ok((rho, cm, mail, _)) = send_stealth_xwing_deterministic(
                    &addr.owner_pk, &addr.xwing_pk, 30_000_000, st.usdc_asset, inv_ref, coins,
                ) else { return 0; };
                let scanner = st.bob.fvk.ivk.build_xwing_scanner();
                let rcpt = PaymentReceipt {
                    epoch: 0,
                    global_pos: 0,
                    owner_pk: addr.owner_pk,
                    rho,
                    amount: 30_000_000,
                    asset_id: st.usdc_asset,
                    inv_ref,
                };
                let res = u32::from(
                    rcpt.verify_against_leaf(&cm)
                        && matches!(
                            scanner.scan_mail(&mail, Some(&cm)),
                            Some((d, _)) if d.rho == rho && d.amount == 30_000_000 && d.inv_ref == inv_ref
                        ),
                );
                zeroize_bytes(&mut coins);
                zeroize_bytes(&mut seed);
                res
            }
            4 => {
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&seed[0..12]);
                let inv_ref = *b"INV-CH-0002";
                let Ok((rho, cm, vt, memo)) = st.alice_ch.as_ref().unwrap().seal_payment_deterministic(
                    CH_DIR_INIT_TO_RESP, nonce, 15_000_000, st.usdc_asset, inv_ref,
                ) else { return 0; };
                u32::from(matches!(
                    st.bob_ch.as_ref().unwrap().open_payment(CH_DIR_INIT_TO_RESP, &vt, &memo, Some(&cm)),
                    Some(d) if d.rho == rho && d.amount == 15_000_000 && d.inv_ref == inv_ref
                ))
            }
            5 => {
                let leaf_idx = st.card.next_tap();
                let tap = CardTap {
                    leaf_idx,
                    expiry_slot: 999_999,
                    recipient: &seed,
                    relayer: &[0xCDu8; 32],
                    amount: 4_990_000,
                    fee: 10_000,
                    flags: 0,
                };
                let mut saved = leaf_idx;
                let Ok(pf) = st.card.sign_tap(HostSha256, &tap, |next| -> Result<(), ()> {
                    saved = next;
                    Ok(())
                }) else { return 0; };
                let card = &st.card;
                u32::from(
                    saved == leaf_idx + 1
                        && verify_card_sig(HostSha256, card.card_id(), card.config_hash(), card.wots_root(), &tap, &pf)
                            .is_ok(),
                )
            }
            6 => {
                let card = PqSpendingCard::new(HostSha256, &seed, 1, &SANDBOX_CARD_TERMS, 0);
                let sig = card.sign_reclaim(HostSha256);
                zeroize_bytes(&mut seed);
                u32::from(
                    verify_card_reclaim_sig(
                        HostSha256, card.card_id(), card.config_hash(), card.recovery_root(), card.reclaim_dest(), &sig,
                    ).is_ok(),
                )
            }
            _ => 0,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sandbox_payment_is_proven_and_verified() {
        assert_eq!(wasm_init(), 1);
        for (suite, to_somebody) in [(SUITE_1IN_UNION, 0), (SUITE_1IN_UNION, 1), (SUITE_2IN_UNION, 0), (SUITE_2IN_UNION, 1)] {
            assert_ne!(wasm_prove_suite(suite, 0, to_somebody, 1, 2, 3, 4, 5, 6, 7, 8), 0, "suite {suite}, {to_somebody}");
            assert_eq!(wasm_verify_last(), 1, "suite {suite}, {to_somebody}");
        }
        assert_eq!(wasm_prove_suite(2, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8), 0, "there is no suite 2");
    }

    #[test]
    fn every_sandbox_wallet_operation_works() {
        assert_eq!(wasm_init(), 1);
        for op in 1..=6 {
            assert_eq!(wasm_wallet_op(op, 1, 2, 3, 4, 5, 6, 7, 8), 1, "operation {op}");
        }
        // A Card signs again with its next leaf.
        assert_eq!(wasm_wallet_op(5, 1, 2, 3, 4, 5, 6, 7, 8), 1);
        assert_eq!(wasm_wallet_op(7, 1, 2, 3, 4, 5, 6, 7, 8), 0, "no such operation");
    }
}
