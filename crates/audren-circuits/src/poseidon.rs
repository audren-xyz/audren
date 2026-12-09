//! Canonical HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`,
//! `MAT_DIAG3_M_1 = [1, 1, 2]`) native and R1CS (`FpVar<Fr>`) implementations over BLS12-381 `Fr`.
//!
//! Round constants are sourced directly from `audren_core::poseidon2::RC3_RAW_BE` — one single
//! SSOT shared identically with the sBPFv3 on-chain radix-2^29 kernel.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_r1cs_std::fields::{fp::FpVar, FieldVar};
use ark_relations::r1cs::SynthesisError;
use audren_core::poseidon2::RC3_RAW_BE;

/// Convert a BLS12-381 `Fr` element into canonical 32-byte big-endian bytes.
#[inline]
pub fn fr_to_be_bytes(f: &Fr) -> [u8; 32] {
    let bytes = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Strictly decode a 32-byte big-endian BLS12-381 `Fr` element using fixed stack limbs
/// (zero heap allocation), rejecting any value `>= r`.
#[inline]
pub fn fr_from_be_bytes_strict(bytes: &[u8; 32]) -> Option<Fr> {
    if !audren_core::is_canonical_fr(bytes) {
        return None;
    }
    let limbs = [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ];
    Fr::from_bigint(ark_ff::BigInt::new(limbs))
}

/// Decode a compile-time canonical domain constant (`audren_core::DOMAIN_*`) into `Fr`.
#[inline]
pub fn domain_fr(bytes: &[u8; 32]) -> Fr {
    debug_assert!(audren_core::is_canonical_fr(bytes));
    Fr::from_be_bytes_mod_order(bytes)
}

/// Load all 192 HorizenLabs `POSEIDON2_BLS_3_PARAMS` round constants as `Fr`.
#[inline]
pub fn rc3_fr() -> [Fr; 192] {
    core::array::from_fn(|i| Fr::from_be_bytes_mod_order(&RC3_RAW_BE[i]))
}

/// Native HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`) permutation over BLS12-381 `Fr`.
#[inline]
pub fn poseidon2_perm_t3(mut s: [Fr; 3]) -> [Fr; 3] {
    let rc = rc3_fr();
    let mat_ext = |st: &mut [Fr; 3]| {
        let sum = st[0] + st[1] + st[2];
        st[0] += sum;
        st[1] += sum;
        st[2] += sum;
    };
    let mat_int = |st: &mut [Fr; 3]| {
        let sum = st[0] + st[1] + st[2];
        st[0] += sum;
        st[1] += sum;
        st[2] = st[2] + st[2] + sum;
    };
    let sbox = |x: Fr| {
        let x2 = x.square();
        let x4 = x2.square();
        x4 * x
    };

    mat_ext(&mut s);
    for r in 0..4 {
        for i in 0..3 {
            s[i] = sbox(s[i] + rc[r * 3 + i]);
        }
        mat_ext(&mut s);
    }
    for r in 4..60 {
        s[0] = sbox(s[0] + rc[r * 3]);
        mat_int(&mut s);
    }
    for r in 60..64 {
        for i in 0..3 {
            s[i] = sbox(s[i] + rc[r * 3 + i]);
        }
        mat_ext(&mut s);
    }
    s
}

/// Native standard Poseidon2(t=3) compression function (ePrint 2023/323 §4.1):
/// `H(a, b, c) = Tr_1(Perm(a, b, c) + (a, b, c)) = Perm(a, b, c)[0] + a`.
#[inline]
pub fn poseidon2_hash3(a: Fr, b: Fr, c: Fr) -> Fr {
    poseidon2_perm_t3([a, b, c])[0] + a
}

/// R1CS gadget for the full HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`) permutation.
pub fn poseidon2_perm_t3_var(
    mut s: [FpVar<Fr>; 3],
    rc: &[Fr; 192],
) -> Result<[FpVar<Fr>; 3], SynthesisError> {
    let mat_ext = |st: &mut [FpVar<Fr>; 3]| {
        let sum = &st[0] + &st[1] + &st[2];
        st[0] = &st[0] + &sum;
        st[1] = &st[1] + &sum;
        st[2] = &st[2] + &sum;
    };
    let mat_int = |st: &mut [FpVar<Fr>; 3]| {
        let sum = &st[0] + &st[1] + &st[2];
        st[0] = &st[0] + &sum;
        st[1] = &st[1] + &sum;
        st[2] = &st[2] + &st[2] + &sum;
    };
    let sbox = |x: &FpVar<Fr>| -> Result<FpVar<Fr>, SynthesisError> {
        let x2 = x.square()?;
        let x4 = x2.square()?;
        Ok(x4 * x)
    };

    mat_ext(&mut s);
    for r in 0..4 {
        for i in 0..3 {
            let x = &s[i] + FpVar::Constant(rc[r * 3 + i]);
            s[i] = sbox(&x)?;
        }
        mat_ext(&mut s);
    }
    for r in 4..60 {
        let x = &s[0] + FpVar::Constant(rc[r * 3]);
        s[0] = sbox(&x)?;
        mat_int(&mut s);
    }
    for r in 60..64 {
        for i in 0..3 {
            let x = &s[i] + FpVar::Constant(rc[r * 3 + i]);
            s[i] = sbox(&x)?;
        }
        mat_ext(&mut s);
    }
    Ok(s)
}

/// R1CS gadget for standard Poseidon2 compression `Perm(a, b, c)[0] + a` (ePrint 2023/323 §4.1;
/// zero extra R1CS constraints for feed-forward!).
#[inline]
pub fn poseidon2_hash3_var(
    a: &FpVar<Fr>,
    b: &FpVar<Fr>,
    c: &FpVar<Fr>,
    rc: &[Fr; 192],
) -> Result<FpVar<Fr>, SynthesisError> {
    let p0 = &poseidon2_perm_t3_var([a.clone(), b.clone(), c.clone()], rc)?[0];
    Ok(p0 + a)
}

/// R1CS gadget for standard Poseidon2 compression `Perm(a, b, Constant(dom))[0] + a`
/// (ePrint 2023/323 §4.1).
#[inline]
pub fn poseidon2_dom_var(
    a: &FpVar<Fr>,
    b: &FpVar<Fr>,
    dom: Fr,
    rc: &[Fr; 192],
) -> Result<FpVar<Fr>, SynthesisError> {
    poseidon2_hash3_var(a, b, &FpVar::Constant(dom), rc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::poseidon2::try_poseidon2_perm_t3;

    #[test]
    fn ark_poseidon2_matches_core_radix29_kernel_bit_for_bit() {
        let cases = [
            ([0u8; 32], [0u8; 32], [0u8; 32]),
            (
                audren_core::u64_to_be32(1),
                audren_core::u64_to_be32(2),
                audren_core::DOMAIN_NOTE,
            ),
            (
                audren_core::DOMAIN_NODE,
                audren_core::DOMAIN_NF,
                audren_core::DOMAIN_EXEC_BUNDLE,
            ),
        ];
        for (a, b, c) in cases {
            let core_out = try_poseidon2_perm_t3(&a, &b, &c).unwrap();
            let fa = fr_from_be_bytes_strict(&a).unwrap();
            let fb = fr_from_be_bytes_strict(&b).unwrap();
            let fc = fr_from_be_bytes_strict(&c).unwrap();
            let ark_out = poseidon2_perm_t3([fa, fb, fc]);
            for i in 0..3 {
                assert_eq!(fr_to_be_bytes(&ark_out[i]), core_out[i]);
            }
            let core_h = audren_core::poseidon2::try_poseidon2_hash3(&a, &b, &c).unwrap();
            let ark_h = poseidon2_hash3(fa, fb, fc);
            assert_eq!(fr_to_be_bytes(&ark_h), core_h);
        }

        // Randomized + near-modulus (`r - 1`, `r - 2`, `r - 2^k`) lazy-reduction edge-case suite
        // proving zero radix-2^29 overflow/underflow divergence against arkworks Fr!
        let r_minus_1 = {
            let mut m = audren_core::BLS12_381_FR_MODULUS_BE;
            m[31] -= 1;
            m
        };
        let r_minus_2 = fr_to_be_bytes(&(Fr::from(0u64) - Fr::from(2u64)));
        let r_minus_256 = {
            let f = Fr::from(0u64) - Fr::from(256u64);
            fr_to_be_bytes(&f)
        };
        let boundary_triples = [
            (r_minus_1, r_minus_1, r_minus_1),
            (r_minus_1, r_minus_2, r_minus_256),
            (r_minus_1, [0u8; 32], r_minus_1),
            ([0u8; 32], r_minus_1, audren_core::u64_to_be32(1)),
            (r_minus_2, r_minus_1, audren_core::DOMAIN_PAIR_NF),
        ];
        for (a, b, c) in boundary_triples {
            let core_out = try_poseidon2_perm_t3(&a, &b, &c).unwrap();
            let fa = fr_from_be_bytes_strict(&a).unwrap();
            let fb = fr_from_be_bytes_strict(&b).unwrap();
            let fc = fr_from_be_bytes_strict(&c).unwrap();
            let ark_out = poseidon2_perm_t3([fa, fb, fc]);
            for i in 0..3 {
                assert_eq!(fr_to_be_bytes(&ark_out[i]), core_out[i]);
            }
        }
        // 128 deterministic pseudo-random full-width BLS12-381 Fr triples
        let mut s = Fr::from(0xDEAD_BEEF_CAFE_BABEu64);
        let mult = Fr::from(0x73ED_A753_299D_7D47u64);
        for _ in 0..128 {
            let fa = s;
            s = s * mult + Fr::from(1u64);
            let fb = -s; // near r - s
            s = s * mult + Fr::from(3u64);
            let fc = s;
            s = s * mult + Fr::from(7u64);
            let a = fr_to_be_bytes(&fa);
            let b = fr_to_be_bytes(&fb);
            let c = fr_to_be_bytes(&fc);
            let core_out = try_poseidon2_perm_t3(&a, &b, &c).unwrap();
            let ark_out = poseidon2_perm_t3([fa, fb, fc]);
            for i in 0..3 {
                assert_eq!(fr_to_be_bytes(&ark_out[i]), core_out[i]);
            }
        }
    }
}
