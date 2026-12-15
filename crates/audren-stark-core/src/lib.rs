//! `audren-stark-core` — Unified `no_std` Post-Quantum Hash-Based Cryptography Core for Audren.
//!
//! Zero elliptic curves, zero lattices, zero trusted setup (`0 B` proving key!):
//! - `field`: KoalaBear prime field (`p = 2^31 - 2^24 + 1`) + quartic extension `Kb4`
//! - `poseidon2`: Official Plonky3-compatible `Poseidon2-KB(t=16, R_F=8, R_P=20)` + `zero_digest_at(0..=32)`
//! - `merkle` & `imt`: SHA-256 `Hash256` trait + Depth-30 Indexed Nullifier Merkle Tree zero constants
//! - `public_inputs`: Canonical `272 B` `OptionAPublicInputs` + `OptionAWitness` (`TREE_DEPTH = 31`)
//! - `joinsplit_constraints`, `transcript`, `sumcheck`, `smallwood_pcs`, `gkr_joinsplit`:
//!   `SmallWood+GKR` (`SW128-DB`, `95 <= 96` packed lanes, `~29 KB`, `~1.07M CU` on sBPFv3)

#![no_std]
#![allow(
    clippy::needless_range_loop,
    clippy::manual_memcpy,
    clippy::too_many_arguments,
    clippy::should_implement_trait,
    clippy::type_complexity,
    clippy::int_plus_one,
    clippy::manual_range_contains
)]

pub mod field;
pub mod gkr_joinsplit;
pub mod imt;
pub mod joinsplit_constraints;
pub mod merkle;
pub mod p2_fast;
pub mod poseidon2;
#[cfg(feature = "prover")]
pub mod prover;
pub mod public_inputs;
pub mod smallwood_pcs;
pub mod sumcheck;
pub mod transcript;

pub use p2_fast::merkle_compress_kb_fast;
pub use public_inputs::{OptionAPublicInputs, PUB_INPUT_LEN};
#[cfg(feature = "prover")]
pub use public_inputs::witness;
