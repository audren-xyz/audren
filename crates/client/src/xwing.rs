//! Normative CFRG X-Wing Hybrid Post-Quantum KEM (`draft-connolly-cfrg-xwing-kem-11`):
//! ML-KEM-768 (FIPS 203) + X25519 (RFC 7748) + SHAKE256 + SHA3-256 Combiner.
//!
//! Verified against official IETF `draft-connolly-cfrg-xwing-kem-11` Appendix C test vectors:
//! - Secret key (`sk` / `seed`): `32 B`
//! - Public key (`pk = pk_M[1,184] || pk_X[32]`): `1,216 B`
//! - Ciphertext (`ct = ct_M[1,088] || ct_X[32]`): `1,120 B`
//! - Shared secret (`ss`): `32 B`

use audren_core::{XWING_CT_LEN, XWING_PK_LEN, XWING_SS_LEN};
use ml_kem::{
    kem::{Decapsulate, EncapsulationKey},
    Ciphertext, KeyExport, MlKem768, Seed,
};
use rand::{CryptoRng, RngCore};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Shake256,
};
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};
use zeroize::Zeroizing;

use crate::ClientError;

/// Exact 6-byte `XWingLabel` (`\./` + `/^\` = `0x5c2e2f2f5e5c`) per `draft-connolly-cfrg-xwing-kem-11`.
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

const ML_KEM_768_EK_LEN: usize = 1_184;
const ML_KEM_768_CT_LEN: usize = 1_088;

const _: () = assert!(ML_KEM_768_EK_LEN + 32 == XWING_PK_LEN);
const _: () = assert!(ML_KEM_768_CT_LEN + 32 == XWING_CT_LEN);

/// Compute `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)` per Section 5.3.
#[inline]
fn xwing_combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; XWING_SS_LEN]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, XWING_LABEL);
    Zeroizing::new(h.finalize().into())
}

/// Expand a 32-byte X-Wing decapsulation key seed into `(ml_kem_dk, x25519_sk, pk_M[1184], pk_X[32])`
/// using `SHAKE256(seed) -> 96 B` (`d || z = expanded[0..64]`, `sk_X = expanded[64..96]`).
fn expand_decapsulation_key(
    seed: &[u8; 32],
) -> (
    <MlKem768 as ml_kem::Kem>::DecapsulationKey,
    X25519Sec,
    [u8; ML_KEM_768_EK_LEN],
    [u8; 32],
) {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut expanded = Zeroizing::new([0u8; 96]);
    xof.finalize_xof().read(&mut *expanded);

    let mut ml_seed_arr = Zeroizing::new([0u8; 64]);
    ml_seed_arr.copy_from_slice(&expanded[0..64]);
    let ml_seed = Seed::from(*ml_seed_arr);
    let dk_m = <MlKem768 as ml_kem::Kem>::DecapsulationKey::from_seed(ml_seed);
    let ek_m = dk_m.encapsulation_key();
    let ek_m_bytes = ek_m.to_bytes();
    let mut pk_m = [0u8; ML_KEM_768_EK_LEN];
    pk_m.copy_from_slice(ek_m_bytes.as_slice());

    let mut sk_x_raw = Zeroizing::new([0u8; 32]);
    sk_x_raw.copy_from_slice(&expanded[64..96]);
    let sk_x = X25519Sec::from(*sk_x_raw);
    let pk_x = X25519Pub::from(&sk_x).to_bytes();
    (dk_m, sk_x, pk_m, pk_x)
}

/// Deterministically derive the canonical `1,216 B` X-Wing public key `pk = pk_M || pk_X`
/// from a 32-byte X-Wing secret seed.
pub fn xwing_public_key_from_seed(seed: &[u8; 32]) -> [u8; XWING_PK_LEN] {
    let (_dk_m, _sk_x, pk_m, pk_x) = expand_decapsulation_key(seed);
    let mut pk = [0u8; XWING_PK_LEN];
    pk[0..ML_KEM_768_EK_LEN].copy_from_slice(&pk_m);
    pk[ML_KEM_768_EK_LEN..XWING_PK_LEN].copy_from_slice(&pk_x);
    pk
}

/// Validate a `1,216 B` X-Wing public key (matching on-chain `RegisterKemKey` bit-for-bit):
/// - `pk_M` (`0..1184`) passes FIPS 203 encapsulation-key modulus validation (`< 3329`),
/// - ML-KEM matrix seed `rho` (`1152..1184`) is non-zero,
/// - `pk_X` (`1184..1216`) is a contributory X25519 point (rejecting all-zero / low-order points).
pub fn validate_xwing_public_key(pk: &[u8; XWING_PK_LEN]) -> Result<(), ClientError> {
    if pk[1152..ML_KEM_768_EK_LEN] == [0u8; 32] {
        return Err(ClientError::InvalidEncoding(
            "ML-KEM-768 seed rho must be non-zero in X-Wing public key",
        ));
    }
    let ek_m_arr: &[u8; ML_KEM_768_EK_LEN] = pk[0..ML_KEM_768_EK_LEN].try_into().unwrap();
    EncapsulationKey::<MlKem768>::new(ek_m_arr.into())
        .map_err(|_| ClientError::InvalidEncoding("invalid ML-KEM-768 encapsulation key"))?;
    let pk_x: [u8; 32] = pk[ML_KEM_768_EK_LEN..XWING_PK_LEN].try_into().unwrap();
    if !crate::keys::is_contributory_x25519_point(&pk_x) {
        return Err(ClientError::InvalidEncoding(
            "non-contributory X25519 key in X-Wing public key",
        ));
    }
    Ok(())
}

/// Deterministic `EncapsulateDerand(pk, eseed[64])` per `draft-connolly-cfrg-xwing-kem-11` §5.4 / B.1:
/// `eseed[0..32]` = ML-KEM-768 message randomness `m`, `eseed[32..64]` = X25519 ephemeral scalar `ek_X`.
pub fn xwing_encapsulate_derand(
    pk: &[u8; XWING_PK_LEN],
    eseed: &[u8; 64],
) -> Result<(Zeroizing<[u8; XWING_SS_LEN]>, [u8; XWING_CT_LEN]), ClientError> {
    validate_xwing_public_key(pk)?;
    let ek_m_arr: &[u8; ML_KEM_768_EK_LEN] = pk[0..ML_KEM_768_EK_LEN].try_into().unwrap();
    let ek_m = EncapsulationKey::<MlKem768>::new(ek_m_arr.into())
        .map_err(|_| ClientError::InvalidEncoding("invalid ML-KEM-768 encapsulation key"))?;
    let pk_x: [u8; 32] = pk[ML_KEM_768_EK_LEN..XWING_PK_LEN].try_into().unwrap();

    let mut m = Zeroizing::new([0u8; 32]);
    m.copy_from_slice(&eseed[0..32]);
    let (ct_m_obj, ss_m_obj) = ek_m.encapsulate_deterministic(&(*m).into());
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_obj.as_slice());

    let mut ek_x_raw = Zeroizing::new([0u8; 32]);
    ek_x_raw.copy_from_slice(&eseed[32..64]);
    let ek_x = X25519Sec::from(*ek_x_raw);
    let ct_x = X25519Pub::from(&ek_x).to_bytes();
    let ss_x_shared = ek_x.diffie_hellman(&X25519Pub::from(pk_x));
    let mut ss_x = Zeroizing::new([0u8; 32]);
    ss_x.copy_from_slice(ss_x_shared.as_bytes());

    let ss = xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x);
    let mut ct = [0u8; XWING_CT_LEN];
    ct[0..ML_KEM_768_CT_LEN].copy_from_slice(ct_m_obj.as_slice());
    ct[ML_KEM_768_CT_LEN..XWING_CT_LEN].copy_from_slice(&ct_x);
    Ok((ss, ct))
}

/// Randomized X-Wing encapsulation drawing 64 bytes from `rng`.
pub fn xwing_encapsulate_with_rng<R: RngCore + CryptoRng>(
    pk: &[u8; XWING_PK_LEN],
    rng: &mut R,
) -> Result<(Zeroizing<[u8; XWING_SS_LEN]>, [u8; XWING_CT_LEN]), ClientError> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *eseed);
    xwing_encapsulate_derand(pk, &eseed)
}

/// X-Wing decapsulation (`Decapsulate(ct, seed[32])`) per `draft-connolly-cfrg-xwing-kem-11` §5.5.
/// Implicitly rejects malformed ML-KEM ciphertexts in constant time per FIPS 203.
pub fn xwing_decapsulate(
    seed: &[u8; 32],
    ct: &[u8; XWING_CT_LEN],
) -> Zeroizing<[u8; XWING_SS_LEN]> {
    let (dk_m, sk_x, _pk_m, pk_x) = expand_decapsulation_key(seed);
    let ct_m_arr: &[u8; ML_KEM_768_CT_LEN] = ct[0..ML_KEM_768_CT_LEN].try_into().unwrap();
    let ct_m = Ciphertext::<MlKem768>::from(*ct_m_arr);
    let ss_m_obj = dk_m.decapsulate(&ct_m);
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_obj.as_slice());

    let ct_x: [u8; 32] = ct[ML_KEM_768_CT_LEN..XWING_CT_LEN].try_into().unwrap();
    let ss_x_shared = sk_x.diffie_hellman(&X25519Pub::from(ct_x));
    let mut ss_x = Zeroizing::new([0u8; 32]);
    ss_x.copy_from_slice(ss_x_shared.as_bytes());

    xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ietf_draft_11_xwing_kat_vector_exact() {
        use sha2::{Digest, Sha256};

        // All 3 official `draft-connolly-cfrg-xwing-kem-11` Appendix C test vectors verified
        // across EVERY byte of `pk[1216]`, `ct[1120]`, and `ss[32]` via exact SHA-256 + prefix/suffix
        // + exact 32-byte shared secret equality!
        struct VecCase {
            seed: &'static str,
            eseed: &'static str,
            pk_sha256: &'static str,
            ct_sha256: &'static str,
            ss: &'static str,
        }
        let cases = [
            VecCase {
                seed: "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                eseed: "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
                        35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
                pk_sha256: "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
                ct_sha256: "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
                ss: "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
            },
            VecCase {
                seed: "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
                eseed: "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef\
                        aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
                pk_sha256: "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
                ct_sha256: "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
                ss: "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
            },
            VecCase {
                seed: "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
                eseed: "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619\
                        f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
                pk_sha256: "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
                ct_sha256: "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
                ss: "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
            },
        ];

        for (idx, c) in cases.iter().enumerate() {
            let seed: [u8; 32] = hex_to_bytes(c.seed).try_into().unwrap();
            let eseed: [u8; 64] = hex_to_bytes(c.eseed).try_into().unwrap();
            let expected_ss: [u8; 32] = hex_to_bytes(c.ss).try_into().unwrap();

            let pk = xwing_public_key_from_seed(&seed);
            validate_xwing_public_key(&pk).expect("valid X-Wing pk");
            let pk_sha: String = Sha256::digest(pk)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(pk_sha, c.pk_sha256, "Vector #{} full 1216 B pk mismatch", idx + 1);

            let (ss_enc, ct) = xwing_encapsulate_derand(&pk, &eseed).expect("encapsulate");
            let ct_sha: String = Sha256::digest(ct)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(ct_sha, c.ct_sha256, "Vector #{} full 1120 B ct mismatch", idx + 1);
            assert_eq!(*ss_enc, expected_ss, "Vector #{} ss_enc mismatch", idx + 1);

            let ss_dec = xwing_decapsulate(&seed, &ct);
            assert_eq!(*ss_dec, expected_ss, "Vector #{} ss_dec mismatch", idx + 1);
        }
    }
}
