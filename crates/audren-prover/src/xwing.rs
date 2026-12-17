//! Hybrid Post-Quantum **X-Wing** KEM (`draft-connolly-cfrg-xwing-kem-11`: ML-KEM-768 + X25519 + SHA3-256).

use audren_core::{XWING_CT_LEN, XWING_LABEL, XWING_PK_LEN, XWING_SS_LEN};
use ml_kem::{
    kem::{Decapsulate, EncapsulationKey},
    Ciphertext, KeyExport, MlKem768, Seed,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Shake256,
};
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};
use zeroize::Zeroizing;

fn combiner(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> [u8; XWING_SS_LEN] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_mlkem);
    Digest::update(&mut h, ss_x25519);
    Digest::update(&mut h, ct_x25519);
    Digest::update(&mut h, pk_x25519);
    Digest::update(&mut h, XWING_LABEL);
    h.finalize().into()
}

fn expand_decapsulation_key(
    seed: &[u8; 32],
) -> (<MlKem768 as ml_kem::Kem>::DecapsulationKey, X25519Sec, [u8; 1184], [u8; 32]) {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut expanded = Zeroizing::new([0u8; 96]);
    xof.finalize_xof().read(&mut *expanded);

    let mut mlkem_seed = Zeroizing::new([0u8; 64]);
    mlkem_seed.copy_from_slice(&expanded[0..64]);
    let dk_mlkem = <MlKem768 as ml_kem::Kem>::DecapsulationKey::from_seed(Seed::from(*mlkem_seed));
    let mut pk_mlkem = [0u8; 1184];
    pk_mlkem.copy_from_slice(dk_mlkem.encapsulation_key().to_bytes().as_slice());

    let mut sk_x_raw = Zeroizing::new([0u8; 32]);
    sk_x_raw.copy_from_slice(&expanded[64..96]);
    let sk_x = X25519Sec::from(*sk_x_raw);
    let pk_x = X25519Pub::from(&sk_x).to_bytes();
    (dk_mlkem, sk_x, pk_mlkem, pk_x)
}

/// Derive the canonical `1,216 B` X-Wing public key (`pk_mlkem(1184) || pk_x25519(32)`) from a 32-byte seed.
pub fn derive_public_key(seed: &[u8; 32]) -> [u8; XWING_PK_LEN] {
    let (_, _, pk_mlkem, pk_x) = expand_decapsulation_key(seed);
    let mut pk = [0u8; XWING_PK_LEN];
    pk[0..1184].copy_from_slice(&pk_mlkem);
    pk[1184..].copy_from_slice(&pk_x);
    pk
}

/// Deterministic encapsulation (for RFC/IETF KATs and cross-language test vectors).
pub fn encapsulate_deterministic(
    pk: &[u8; XWING_PK_LEN],
    eseed: &[u8; 64],
) -> Option<([u8; XWING_SS_LEN], [u8; XWING_CT_LEN])> {
    let ek_arr: &[u8; 1184] = pk[0..1184].try_into().ok()?;
    let ek = EncapsulationKey::<MlKem768>::new(ek_arr.into()).ok()?;
    let pk_x: [u8; 32] = pk[1184..].try_into().ok()?;

    let m: [u8; 32] = eseed[0..32].try_into().ok()?;
    let (ct_m, ss_m_obj) = ek.encapsulate_deterministic(&m.into());
    let mut ss_m = [0u8; 32];
    ss_m.copy_from_slice(ss_m_obj.as_slice());

    let ek_x_raw: [u8; 32] = eseed[32..64].try_into().ok()?;
    let ek_x = X25519Sec::from(ek_x_raw);
    let ct_x = X25519Pub::from(&ek_x).to_bytes();
    let ss_x = ek_x.diffie_hellman(&X25519Pub::from(pk_x)).to_bytes();

    let mut ct = [0u8; XWING_CT_LEN];
    ct[0..1088].copy_from_slice(ct_m.as_slice());
    ct[1088..].copy_from_slice(&ct_x);
    Some((combiner(&ss_m, &ss_x, &ct_x, &pk_x), ct))
}

/// Randomized OS CSPRNG encapsulation returning `(shared_secret_32B, ciphertext_1120B)`.
pub fn encapsulate(pk: &[u8; XWING_PK_LEN]) -> Option<([u8; XWING_SS_LEN], [u8; XWING_CT_LEN])> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *eseed);
    encapsulate_deterministic(pk, &eseed)
}

/// Decapsulate a `1,120 B` X-Wing ciphertext using the recipient's 32-byte X-Wing seed.
pub fn decapsulate(seed: &[u8; 32], ct: &[u8; XWING_CT_LEN]) -> [u8; XWING_SS_LEN] {
    let (dk_m, sk_x, _, pk_x) = expand_decapsulation_key(seed);
    let ct_m: &[u8; 1088] = ct[0..1088].try_into().unwrap();
    let ss_m_obj = dk_m.decapsulate(&Ciphertext::<MlKem768>::from(*ct_m));
    let mut ss_m = [0u8; 32];
    ss_m.copy_from_slice(ss_m_obj.as_slice());
    let ct_x: [u8; 32] = ct[1088..].try_into().unwrap();
    let ss_x = sk_x.diffie_hellman(&X25519Pub::from(ct_x)).to_bytes();
    combiner(&ss_m, &ss_x, &ct_x, &pk_x)
}

/// Domain separators for seed-recoverable, epoch-rotatable outgoing Contact Channels.
/// Produces standard `1,120 B` X-Wing ciphertexts (`KemPage` & recipient scanners unchanged).
pub const DOM_CHAN_ESEED0: &[u8] = b"audren/pq/chan_eseed0|";
pub const DOM_CHAN_ESEED1: &[u8] = b"audren/pq/chan_eseed1|";

/// Deterministically derive a 64-byte X-Wing encapsulation seed for `(sender_seed, recipient_pk_addr, recipient_xwing_pk, epoch)`.
///
/// Directional (Alice->Bob != Bob->Alice), rotatable via `epoch` (`0, 1, 2, ...`), and 100% recoverable from
/// the sender's 32-byte master seed without an encrypted backup or public sender/recipient on-chain graph.
pub fn derive_contact_channel_eseed(
    sender_seed: &[u8; 32],
    recipient_pk_addr: &[u8; 32],
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    epoch: u32,
) -> Zeroizing<[u8; 64]> {
    let ep = epoch.to_le_bytes();
    let p0 = crate::sha256_slices(&[DOM_CHAN_ESEED0, sender_seed, recipient_pk_addr, recipient_xwing_pk, &ep]);
    let p1 = crate::sha256_slices(&[DOM_CHAN_ESEED1, sender_seed, recipient_pk_addr, recipient_xwing_pk, &ep]);
    let mut eseed = Zeroizing::new([0u8; 64]);
    eseed[0..32].copy_from_slice(&p0);
    eseed[32..64].copy_from_slice(&p1);
    eseed
}

/// Derive a seed-recoverable, epoch-rotatable outgoing Contact Channel returning
/// `(channel_secret_32B, xwing_shared_secret_32B, xwing_ciphertext_1120B)`.
pub fn derive_deterministic_contact_channel(
    sender_seed: &[u8; 32],
    recipient_pk_addr: &[u8; 32],
    recipient_xwing_pk: &[u8; XWING_PK_LEN],
    epoch: u32,
) -> Option<([u8; 32], [u8; XWING_SS_LEN], [u8; XWING_CT_LEN])> {
    let eseed = derive_contact_channel_eseed(sender_seed, recipient_pk_addr, recipient_xwing_pk, epoch);
    let (xwing_ss, ct) = encapsulate_deterministic(recipient_xwing_pk, &eseed)?;
    let channel_ss = crate::memos::derive_channel_ss(&xwing_ss);
    Some((channel_ss, xwing_ss, ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_roundtrip_and_deterministic_consistency() {
        let seed = [0x37u8; 32];
        let pk = derive_public_key(&seed);
        let eseed = [0x5Au8; 64];
        let (ss1, ct1) = encapsulate_deterministic(&pk, &eseed).unwrap();
        let (ss2, ct2) = encapsulate_deterministic(&pk, &eseed).unwrap();
        assert_eq!(ss1, ss2);
        assert_eq!(ct1, ct2);
        assert_eq!(decapsulate(&seed, &ct1), ss1);
        let (ss_rand, ct_rand) = encapsulate(&pk).unwrap();
        assert_eq!(decapsulate(&seed, &ct_rand), ss_rand);
    }

    #[test]
    fn seed_recoverable_rotatable_contact_channel() {
        let alice_seed = [0x11u8; 32];
        let bob_seed = [0x22u8; 32];
        let alice_pk_addr = [0xA1u8; 32];
        let bob_pk_addr = [0xB2u8; 32];
        let alice_xwing_seed = crate::sha256_slices(&[audren_core::DOM_XWING_SEED, &alice_seed]);
        let bob_xwing_seed = crate::sha256_slices(&[audren_core::DOM_XWING_SEED, &bob_seed]);
        let alice_xwing_pk = derive_public_key(&alice_xwing_seed);
        let bob_xwing_pk = derive_public_key(&bob_xwing_seed);

        let (ch0, ss0, ct0) =
            derive_deterministic_contact_channel(&alice_seed, &bob_pk_addr, &bob_xwing_pk, 0).unwrap();
        let (ch0_again, ss0_again, ct0_again) =
            derive_deterministic_contact_channel(&alice_seed, &bob_pk_addr, &bob_xwing_pk, 0).unwrap();
        assert_eq!(ch0, ch0_again);
        assert_eq!(ss0, ss0_again);
        assert_eq!(ct0, ct0_again);
        // Recipient recovers identically via standard X-Wing decapsulation (zero protocol change!)
        assert_eq!(decapsulate(&bob_xwing_seed, &ct0), ss0);
        assert_eq!(crate::memos::derive_channel_ss(&decapsulate(&bob_xwing_seed, &ct0)), ch0);

        // Epoch rotation yields an independent channel secret & ciphertext
        let (ch1, ss1, ct1) =
            derive_deterministic_contact_channel(&alice_seed, &bob_pk_addr, &bob_xwing_pk, 1).unwrap();
        assert_ne!(ch0, ch1);
        assert_ne!(ct0, ct1);
        assert_eq!(decapsulate(&bob_xwing_seed, &ct1), ss1);

        // Exact cross-language byte-for-byte parity with `@audren-xyz/sdk` TypeScript implementation
        let to_hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            to_hex(&ch0),
            "07845cbe4d74865ddc0f07ce6148cc271a4e46defc0b3d91bb4efa14d3176f1e"
        );
        assert_eq!(
            to_hex(&crate::sha256_slices(&[&ct0])),
            "2570ad7e94c9aaff38b5e82996d2f4862f3a476180757b31ac21460c7049eda6"
        );
        assert_eq!(
            to_hex(&ch1),
            "5bc3c88f5dd29d08997044f759b87439238c81922fc333fd54966eee223f396a"
        );
        assert_eq!(
            to_hex(&crate::sha256_slices(&[&ct1])),
            "3d59c467fd48b2ac980fdd5b2dead259111e49575b8a56a78d3a70feb019f7bc"
        );

        // Reverse direction (Bob -> Alice) is strictly independent
        let (rev0, _, _) =
            derive_deterministic_contact_channel(&bob_seed, &alice_pk_addr, &alice_xwing_pk, 0).unwrap();
        assert_ne!(ch0, rev0);
    }
}
