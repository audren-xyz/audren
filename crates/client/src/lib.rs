//! Audren v2 Rust SDK (`audren-client`) — BLS12-381 Groth16 + Hybrid Post-Quantum X-Wing.
//!
//! Provides zero-indexer ordinary-RPC state synchronization (`CompactWalletStore`),
//! BLS12-381 Groth16 proving (`AudrenProver`), normative CFRG X-Wing KEM (`xwing`),
//! canonical key hierarchy (`AudrenKeys`, compact `aud1...` & zero-RPC `audpq1...` addresses,
//! Mode 1 `SelectiveDisclosureProof`, Mode 2 `FullViewingKey`, Mode 3 `ThresholdBalanceProof`),
//! `audren-bearer/v2` portable bearer notes with PQ-symmetric memos, canonical 18 `audren_pq1_*` PDA derivations,
//! and builders for all 10 unified on-chain Audren v2 instructions (`0x10..=0x19`).

pub mod balance_proof;
pub mod bearer;
pub mod instructions;
pub mod keys;
pub mod pda;
pub mod prover;
pub mod router;
pub mod scanner;
pub mod store;
pub mod xwing;

use core::fmt;

pub use audren_circuits;
pub use audren_core;

#[derive(Debug)]
pub enum ClientError {
    InvalidEncoding(&'static str),
    InvalidProofInput(&'static str),
    InvalidFieldElement,
    Crypto(&'static str),
    WitnessNotFound(&'static str),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(m) => write!(f, "invalid encoding: {m}"),
            Self::InvalidProofInput(m) => write!(f, "invalid proof input: {m}"),
            Self::InvalidFieldElement => write!(f, "non-canonical BLS12-381 Fr scalar"),
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
            Self::WitnessNotFound(m) => write!(f, "witness not found: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}
