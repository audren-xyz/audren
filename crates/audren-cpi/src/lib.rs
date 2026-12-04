//! Audren `#![no_std]` Solana CPI crate.
//!
//! Provides:
//! - [`wire`]: Zero-allocation, runtime-independent wire encoders (`OpenPage`, `Deposit`,
//!   `Transact`, `ArchiveRoot`) and canonical account-meta descriptors usable from Pinocchio,
//!   Anchor, `solana-program`, or host tooling without version conflicts.
//! - [`pinocchio_cpi`] (feature `pinocchio`, enabled by default): Zero-allocation `pinocchio`
//!   CPI wrappers (`open_page`, `deposit`, `transact`, `archive_root`), all 15 canonical PDA
//!   derivations, and on-chain `verify_root_checkpoint`.
//!
//! # CPI Stack-Height Notice (Solana Max = 5)
//!
//! - `OpenPage` (`Tag 2`), `ArchiveRoot` (`Tag 10`), `Deposit` (`Tag 3`), and `Transact`
//!   (`Tag 5`) are Tier-1 frozen CPI targets safe to invoke from an external top-level Solana
//!   program (stack height 1 -> Audren height 2 -> Token-2022 height 3 -> TransferHook height 4).
//! - `ExecViaEscrow` (`Tag 6`) is intentionally NOT wrapped for nested CPI because
//!   `Caller (1) -> Audren (2) -> Router (3) -> AMM (4) -> Token-2022 (5) -> TransferHook (6)`
//!   exceeds Solana's max CPI stack height of 5.

#![no_std]
#![allow(unexpected_cfgs)]

pub use audren_core;
pub use audren_core::{
    instruction::*,
    layout::*,
    AudrenError, Bytes32, AUDREN_PROGRAM_ID, ASSOCIATED_TOKEN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID,
    ELGAMAL_REGISTRY_PROGRAM_ID, PROTOCOL_VERSION, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
    WSOL_MINT,
};

pub mod wire;

#[cfg(feature = "pinocchio")]
pub mod pinocchio_cpi;
