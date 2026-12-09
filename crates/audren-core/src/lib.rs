//! Audren Core (v2 — Zero-BN254 BLS12-381 + Hybrid PQ X-Wing) — shared `#![no_std]`
//! constants, HorizenLabs `POSEIDON2_BLS_3_PARAMS` kernel, PDA seeds (`audren_pq1_*`),
//! offset-checked account layouts (`AUDQ*`), instruction framing (`0x10..=0x19`),
//! domain separators (`audren/pq1/*`), and canonical error codes.
//!
//! Unified global pool architecture (`H = 26` Regular Redundant Binary Forest, `52` uncompressed
//! peaks, `100,663,295` bundle capacity in a single unified anonymity set, `10` instructions
//! `0x10..=0x19`, zero multi-lane fragmentation or cross-lane CoW synchronization).

#![no_std]
#![allow(unexpected_cfgs)]

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
extern crate alloc;

pub mod instruction;
pub mod layout;
pub mod poseidon2;

/// A 32-byte Solana address, BLS12-381 scalar field element (big-endian), or hash digest.
pub type Bytes32 = [u8; 32];

/// A 48-byte Zcash-format big-endian compressed BLS12-381 G1 point (`SIMD-0388`).
pub type Bytes48 = [u8; 48];

/// Canonical Audren Mainnet & Devnet Program ID (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`).
pub const AUDREN_PROGRAM_ID: Bytes32 =
    decode_base58("AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3");

/// Protocol version stored in v2 `AUDQ*` accounts
/// (`2` = Audren v2 zero-BN254 BLS12-381 Groth16 unified `H = 26` Regular Redundant Binary Forest + X-Wing KEM).
pub const PROTOCOL_VERSION: u8 = 2;

/// Maximum number of sharded `swap_escrow` PDAs per pool (`0..16`).
pub const NUM_ESCROW_SHARDS: usize = 16;

/// Unified Regular Redundant Binary Forest height (`0..26`, digits `0 | 1 | 2`, capacity `100,663,295` bundles).
pub const FOREST_HEIGHT: usize = 26;

/// Total pre-accumulated global peaks (`2` slots per height `h = 0..26` -> `52` peaks).
pub const TOTAL_PEAKS: usize = FOREST_HEIGHT * 2; // 52

/// Number of direct scalar public inputs verified alongside `A_global` (`nf0..canary_flag`).
pub const DIRECT_SCALAR_INPUTS: usize = 17;

/// Total Groth16 public inputs excluding the constant `1` wire (`52 + 17 = 69`).
pub const TOTAL_PUBLIC_INPUTS: usize = TOTAL_PEAKS + DIRECT_SCALAR_INPUTS; // 69

/// Exact maximum bundles in a height-26 Regular Redundant Binary Forest:
/// `3 * 2^(H - 1) - 1 = 3 * 2^25 - 1 = 100,663,295` bundles (~200–300M shielded notes).
pub const MAX_BUNDLES: u64 = (3u64 << (FOREST_HEIGHT - 1)) - 1;

const _: () = assert!(TOTAL_PEAKS == 52);
const _: () = assert!(TOTAL_PUBLIC_INPUTS == 69);
const _: () = assert!(MAX_BUNDLES == 100_663_295);

/// Parallel 4-ary `sol_sha256` commitment tree depth (`4^14 = 268,435,456 > 100,663,295`).
pub const SHA256_TREE_DEPTH_4ARY: usize = 14;

/// Compressed BLS12-381 G1 point length (`48 B`, Zcash BE format).
pub const BLS12_381_G1_COMPRESSED_LEN: usize = 48;

/// Canonical Zcash-format BE compressed BLS12-381 G1 point at infinity (`0xc0, 0x00, ..., 0x00`).
pub const BLS12_381_G1_IDENTITY_COMPRESSED: Bytes48 = {
    let mut b = [0u8; 48];
    b[0] = 0xc0;
    b
};

/// X-Wing (`draft-connolly-cfrg-xwing-kem-11`, ML-KEM-768 + X25519) exact key & ciphertext lengths.
pub const XWING_PK_LEN: usize = 1_216;
pub const XWING_CT_LEN: usize = 1_120;
pub const XWING_SS_LEN: usize = 32;

/// Fixed-size recent per-slot ring length inside `GlobalRootHistory` (`104` entries × `56 B` = `5,824 B`).
pub const SLOT_RING_LEN: usize = 104;

/// Wire size of one `slot_ring` entry: `a_global[48] || slot[8]` (`56 B`).
pub const SLOT_ENTRY_LEN: usize = 56;

/// Fixed-size stable epoch ring length inside `GlobalRootHistory` (`44` entries × `96 B` = `4,224 B`).
pub const EPOCH_RING_LEN: usize = 44;

/// Wire size of one `epoch_ring` entry: `a_global[48] || sha256_root[32] || slot[8] || pad[8]` (`96 B`).
pub const EPOCH_ENTRY_LEN: usize = 96;

/// Default epoch snapshot interval in slots (`64` slots; `44` epoch entries cover `~2,816` active slots).
pub const DEFAULT_ROOT_EPOCH_INTERVAL: u64 = 64;

/// Maximum allowed `root_epoch_interval` in slots (`256` slots).
pub const MAX_ROOT_EPOCH_INTERVAL: u64 = 256;

/// `GlobalRootHistory` ring selector: recent per-slot ring (`0..104`).
pub const ROOT_RING_SLOT: u8 = 0;

/// `GlobalRootHistory` ring selector: stable epoch ring (`0..44`).
pub const ROOT_RING_EPOCH: u8 = 1;

/// Maximum permitted `VaultGuard.window_slots` (`3,024,000` slots: ~7 days at 200ms / ~14 days at 400ms).
pub const MAX_VAULT_GUARD_WINDOW_SLOTS: u64 = 3_024_000;

/// Maximum permitted selective timelock delay (`216,000` slots: ~12h at 200ms / ~24h at 400ms).
pub const MAX_TIMELOCK_DELAY_SLOTS: u64 = 216_000;

/// Canonical tight Compute Unit limits per Audren v2 instruction (calibrated against sBPFv3
/// LiteSVM measurements including worst-case 1-merge Regular Redundant Binary Forest step
/// + simultaneous page rollover headroom).
pub const CU_LIMIT_INIT_POOL: u32 = 85_000;
pub const CU_LIMIT_OPEN_PAGE: u32 = 35_000;
pub const CU_LIMIT_REGISTER_KEM_KEY: u32 = 25_000;
pub const CU_LIMIT_DEPOSIT: u32 = 520_000;
pub const CU_LIMIT_DEPOSIT_HOOK: u32 = 620_000;
pub const CU_LIMIT_TRANSACT_FULL_EXIT: u32 = 200_000;
pub const CU_LIMIT_TRANSACT_PRIVATE: u32 = 680_000;
pub const CU_LIMIT_TRANSACT_WITHDRAW: u32 = 720_000;
pub const CU_LIMIT_TRANSACT_WITHDRAW_HOOK: u32 = 800_000;
pub const CU_LIMIT_EXEC_VIA_ESCROW_BASE: u32 = 720_000;
pub const CU_LIMIT_TRIP_SOUNDNESS_CANARY: u32 = 200_000;
pub const CU_LIMIT_ARCHIVE_ROOT: u32 = 35_000;
/// Worst-case 104 full-width G1 muls (52 live + 52 stable peaks) measured at 554,058 CU on Agave 4.3.
pub const CU_LIMIT_ROTATE_VK: u32 = 600_000;

/// Classic SPL Token program ID (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const CLASSIC_TOKEN_PROGRAM_ID: Bytes32 =
    decode_base58("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

/// SPL Token-2022 program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const TOKEN_2022_PROGRAM_ID: Bytes32 =
    decode_base58("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

/// Associated Token Account program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Bytes32 =
    decode_base58("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// SPL ElGamal Registry program ID (`regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`).
pub const ELGAMAL_REGISTRY_PROGRAM_ID: Bytes32 =
    decode_base58("regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg");

/// System program ID (`11111111111111111111111111111111`).
pub const SYSTEM_PROGRAM_ID: Bytes32 = [0u8; 32];

/// Solana BPF Upgradeable Loader program ID (`BPFLoaderUpgradeab1e11111111111111111111111`).
pub const BPF_LOADER_UPGRADEABLE_PROGRAM_ID: Bytes32 =
    decode_base58("BPFLoaderUpgradeab1e11111111111111111111111");

/// Wrapped SOL mint address (`So11111111111111111111111111111111111111112`).
pub const WSOL_MINT: Bytes32 = decode_base58("So11111111111111111111111111111111111111112");

/// Canonical 18 v2 PDA seed prefixes on `AUDREN_PROGRAM_ID` (`audren_pq1_*`, verified empty on Mainnet & Devnet).
/// NEVER reuse legacy v1 or retired v2 draft seed prefixes.
pub const POOL_SEED: &[u8] = b"audren_pq1_pool";
pub const VAULT_AUTH_SEED: &[u8] = b"audren_pq1_vault_auth";
pub const TREE_SEED: &[u8] = b"audren_pq1_tree";
pub const RENT_VAULT_SEED: &[u8] = b"audren_pq1_rent_vault";
pub const BUNDLE_SEED: &[u8] = b"audren_pq1_bundle";
pub const SIBLING_SEED: &[u8] = b"audren_pq1_sibling";
pub const SUBROOT_SEED: &[u8] = b"audren_pq1_subroot";
pub const MEMO_SEED: &[u8] = b"audren_pq1_memo";
pub const KEM_SEED: &[u8] = b"audren_pq1_kem";
pub const KEM_KEY_SEED: &[u8] = b"audren_pq1_kemkey";
pub const NF_PAGE_SEED: &[u8] = b"audren_pq1_nf_page";
pub const NULLIFIER_SEED: &[u8] = b"audren_pq1_nf";
pub const ROOTS_SEED: &[u8] = b"audren_pq1_roots";
pub const ESCROW_SEED: &[u8] = b"audren_pq1_escrow";
pub const UNWRAP_SEED: &[u8] = b"audren_pq1_unwrap";
pub const GUARDIAN_SEED: &[u8] = b"audren_pq1_guardian";
pub const VAULT_GUARD_SEED: &[u8] = b"audren_pq1_guard";
pub const ROOT_CHECKPOINT_SEED: &[u8] = b"audren_pq1_root_cp";

/// Canonical BLS12-381 scalar field modulus `r` (big-endian).
pub const BLS12_381_FR_MODULUS_BE: Bytes32 = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Compile-time helper constructing a canonical BLS12-381 `Fr` domain separator `> 2^240`
/// (mathematically disjoint from any packed amount/position value `< 2^200`, and strictly `< r`).
#[inline(always)]
pub const fn domain_fr_be(tag: u8) -> Bytes32 {
    let mut out = [0u8; 32];
    out[1] = 0x01; // 2^240
    out[2] = 0xA0; // Audren PQ1 domain namespace
    out[3] = 0xD2;
    out[31] = tag;
    out
}

/// Canonical BLS12-381 Poseidon2(t=3) domain separation constants (`> 2^240`, all pairwise disjoint).
pub const DOMAIN_PK: Bytes32 = domain_fr_be(1);
pub const DOMAIN_NK: Bytes32 = domain_fr_be(2);
pub const DOMAIN_STEALTH: Bytes32 = domain_fr_be(3);
pub const DOMAIN_NOTE: Bytes32 = domain_fr_be(4);
pub const DOMAIN_DEP_PRE: Bytes32 = domain_fr_be(5);
pub const DOMAIN_PAIR: Bytes32 = domain_fr_be(6);
pub const DOMAIN_TRIPLE: Bytes32 = domain_fr_be(7);
pub const DOMAIN_EX_PRE: Bytes32 = domain_fr_be(8);
pub const DOMAIN_EX_OUT: Bytes32 = domain_fr_be(9);
pub const DOMAIN_EX_RFD: Bytes32 = domain_fr_be(10);
pub const DOMAIN_EX_NORFD: Bytes32 = domain_fr_be(11);
pub const DOMAIN_EX_WITHRFD: Bytes32 = domain_fr_be(12);
pub const DOMAIN_EXEC_BUNDLE: Bytes32 = domain_fr_be(13);
pub const DOMAIN_NF_INNER: Bytes32 = domain_fr_be(14);
pub const DOMAIN_NF: Bytes32 = domain_fr_be(15);
pub const DOMAIN_DUMMY_NF: Bytes32 = domain_fr_be(16);
pub const DOMAIN_NODE: Bytes32 = domain_fr_be(17);
pub const DOMAIN_RHO: Bytes32 = domain_fr_be(18);
pub const DOMAIN_EFF_BLIND: Bytes32 = domain_fr_be(19);
pub const DOMAIN_PAIR_NF: Bytes32 = domain_fr_be(20);

/// Precomputed 4-ary `SHA-256` zero-subtree hashes (`Z[0] = 0`,
/// `Z[h + 1] = SHA-256("audren/pq1/sha_node" || Z[h] || Z[h] || Z[h] || Z[h])`) for depths `0..=14`.
pub const SHA256_ZERO_HASHES_4ARY: [Bytes32; SHA256_TREE_DEPTH_4ARY + 1] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [193, 190, 83, 233, 229, 160, 124, 197, 10, 151, 171, 243, 49, 135, 44, 252, 6, 146, 76, 44, 141, 171, 13, 153, 73, 18, 187, 121, 185, 16, 193, 8],
    [81, 159, 131, 44, 96, 74, 138, 205, 116, 154, 201, 23, 162, 111, 137, 60, 28, 54, 238, 8, 42, 45, 118, 165, 108, 27, 227, 113, 210, 194, 221, 136],
    [137, 56, 61, 243, 50, 164, 51, 114, 42, 45, 153, 129, 105, 55, 239, 9, 157, 189, 143, 82, 166, 118, 223, 224, 250, 121, 128, 233, 105, 177, 44, 109],
    [196, 61, 184, 47, 124, 116, 244, 21, 196, 225, 20, 18, 1, 152, 114, 42, 7, 52, 160, 215, 184, 131, 44, 186, 178, 82, 139, 72, 63, 156, 220, 148],
    [87, 62, 178, 177, 211, 75, 245, 210, 3, 85, 216, 126, 115, 33, 198, 88, 83, 66, 128, 107, 194, 209, 120, 161, 16, 96, 131, 241, 173, 38, 251, 57],
    [40, 80, 174, 11, 24, 165, 83, 104, 128, 132, 251, 48, 232, 233, 33, 156, 217, 111, 223, 246, 183, 95, 219, 49, 44, 165, 207, 46, 149, 116, 83, 67],
    [235, 49, 204, 102, 185, 145, 134, 142, 147, 65, 65, 114, 87, 193, 116, 92, 173, 244, 187, 17, 37, 4, 205, 242, 97, 30, 240, 175, 138, 3, 182, 237],
    [245, 239, 161, 110, 179, 84, 226, 216, 165, 73, 41, 160, 228, 166, 87, 200, 201, 241, 0, 18, 62, 70, 103, 82, 123, 150, 173, 91, 129, 181, 37, 212],
    [85, 16, 138, 48, 238, 78, 121, 121, 182, 208, 176, 17, 232, 121, 78, 2, 217, 126, 254, 193, 6, 179, 220, 103, 12, 2, 195, 191, 182, 110, 19, 165],
    [176, 26, 141, 11, 220, 13, 103, 144, 157, 109, 209, 202, 241, 112, 45, 241, 100, 142, 128, 196, 42, 177, 27, 181, 156, 68, 157, 152, 99, 196, 127, 241],
    [32, 3, 26, 29, 41, 140, 245, 10, 190, 25, 168, 110, 185, 231, 47, 92, 117, 244, 254, 242, 62, 105, 15, 88, 195, 0, 181, 93, 53, 25, 223, 239],
    [85, 249, 129, 162, 119, 226, 90, 224, 202, 103, 47, 164, 188, 204, 108, 61, 131, 233, 249, 216, 66, 81, 96, 65, 174, 125, 219, 17, 221, 191, 99, 36],
    [98, 4, 181, 34, 97, 40, 164, 196, 196, 13, 156, 131, 231, 89, 204, 118, 218, 72, 56, 65, 178, 57, 126, 135, 118, 48, 137, 179, 154, 165, 31, 67],
    [31, 61, 27, 140, 227, 188, 86, 133, 39, 172, 232, 152, 121, 206, 167, 100, 246, 164, 99, 89, 16, 166, 230, 31, 90, 10, 127, 147, 29, 3, 101, 162],
];

/// Custom on-chain error codes returned via `ProgramError::Custom(code)` (`6000..=6041`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudrenError {
    InvalidInstruction = 6000,
    InvalidPda = 6001,
    InvalidAccount = 6002,
    InvalidTree = 6003,
    BundlePageFull = 6004,
    BundlePageMismatch = 6005,
    SubrootPageMismatch = 6006,
    InvalidRootRing = 6007,
    RootIndexOutOfBounds = 6008,
    RootHistoryMismatch = 6009,
    ProofVerificationFailed = 6010,
    InvalidVkId = 6011,
    NullifierAlreadyUsed = 6012,
    PoseidonFailed = 6013,
    SlippageExceeded = 6014,
    CustodyInvariantViolated = 6015,
    Overflow = 6016,
    InsufficientVaultBalance = 6017,
    MemoPageFull = 6018,
    MemoPageMismatch = 6019,
    InvalidTokenAccount = 6020,
    ForbiddenRouterAccount = 6021,
    EscrowNotDrained = 6022,
    NullifierPageFull = 6023,
    NullifierPageMismatch = 6024,
    InvalidEscrowShard = 6025,
    InvalidFieldElement = 6026,
    PoolPaused = 6027,
    Unauthorized = 6028,
    PageSeqOutOfRange = 6029,
    InvalidTargetProgram = 6030,
    EscrowAuthorityAltered = 6031,
    EscrowAccountAltered = 6032,
    OutflowCapExceeded = 6033,
    PoolFull = 6034,
    SiblingPageFull = 6035,
    SiblingPageMismatch = 6036,
    KemPageFull = 6037,
    KemPageMismatch = 6038,
    TimelockActive = 6039,
    TimelockMismatch = 6040,
    InvalidKemBinding = 6041,
}

/// Check whether a 32-byte big-endian integer is strictly `< BLS12-381 Fr modulus`.
#[inline(always)]
pub fn is_canonical_fr(bytes: &Bytes32) -> bool {
    let mut i = 0;
    while i < 32 {
        if bytes[i] < BLS12_381_FR_MODULUS_BE[i] {
            return true;
        }
        if bytes[i] > BLS12_381_FR_MODULUS_BE[i] {
            return false;
        }
        i += 1;
    }
    false
}

/// Mask top 2 bits of a 32-byte digest so it is guaranteed `< BLS12-381 Fr modulus` (254 uniform bits).
#[inline(always)]
pub const fn mask_to_fr_be(mut bytes: Bytes32) -> Bytes32 {
    bytes[0] &= 0x3F;
    bytes
}

/// Encode a `u64` into a 32-byte big-endian BLS12-381 field element.
#[inline(always)]
pub const fn u64_to_be32(v: u64) -> Bytes32 {
    let b = v.to_be_bytes();
    let mut out = [0u8; 32];
    out[24] = b[0];
    out[25] = b[1];
    out[26] = b[2];
    out[27] = b[3];
    out[28] = b[4];
    out[29] = b[5];
    out[30] = b[6];
    out[31] = b[7];
    out
}

/// Injectively pack `(lo_u64, hi_u64)` into one 32-byte BE BLS12-381 Fr: `lo + (hi << 64)`.
#[inline(always)]
pub const fn pack_u64_pair_be32(lo: u64, hi: u64) -> Bytes32 {
    let f = hi.to_be_bytes();
    let a = lo.to_be_bytes();
    let mut out = [0u8; 32];
    out[16] = f[0];
    out[17] = f[1];
    out[18] = f[2];
    out[19] = f[3];
    out[20] = f[4];
    out[21] = f[5];
    out[22] = f[6];
    out[23] = f[7];
    out[24] = a[0];
    out[25] = a[1];
    out[26] = a[2];
    out[27] = a[3];
    out[28] = a[4];
    out[29] = a[5];
    out[30] = a[6];
    out[31] = a[7];
    out
}

/// Domain-tagged Deposit bundle third lane:
/// `amount + (bundle_index << 64) + (0xD1 << 128)` — strictly in `[0xD1 * 2^128, 0xD2 * 2^128)`,
/// mathematically disjoint from every `DOMAIN_*` (`>= 2^240`) and every `0..2^128` value!
#[inline(always)]
pub const fn pack_deposit_amt_pos_be32(amount: u64, bundle_index: u64) -> Bytes32 {
    let mut out = pack_u64_pair_be32(amount, bundle_index);
    out[15] = 0xD1;
    out
}

/// Injectively pack `(public_amount_out, relayer_fee_amount, is_exec_mode)` into one 32-byte BE Fr:
/// `packed = public_amount_out + (relayer_fee_amount << 64) + ((is_exec_mode as u64) << 128)`.
#[inline(always)]
pub const fn pack_public_amounts_mode_be32(
    public_amount_out: u64,
    relayer_fee_amount: u64,
    is_exec_mode: bool,
) -> Bytes32 {
    let mut out = pack_u64_pair_be32(public_amount_out, relayer_fee_amount);
    out[15] = is_exec_mode as u8;
    out
}

/// Injectively pack `(actual_out, net_refund, bundle_index)` into one 32-byte BE Fr
/// (`64 + 64 + 40 = 168` circuit bits, up to `192` raw helper bits < `254` Fr bits):
/// `packed = actual_out + (net_refund << 64) + (bundle_index << 128)`.
#[inline(always)]
pub const fn pack_exec_amounts_pos_be32(
    actual_out: u64,
    net_refund: u64,
    bundle_index: u64,
) -> Bytes32 {
    let mut out = pack_u64_pair_be32(actual_out, net_refund);
    let p = bundle_index.to_be_bytes();
    out[8] = p[0];
    out[9] = p[1];
    out[10] = p[2];
    out[11] = p[3];
    out[12] = p[4];
    out[13] = p[5];
    out[14] = p[6];
    out[15] = p[7];
    out
}

/// Compile-time Base58 decoder for exact 32-byte canonical Solana addresses (zero runtime overhead).
pub const fn decode_base58(input: &str) -> Bytes32 {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let bytes = input.as_bytes();
    assert!(!bytes.is_empty(), "empty base58 string");

    let mut leading_ones = 0usize;
    while leading_ones < bytes.len() && bytes[leading_ones] == b'1' {
        leading_ones += 1;
    }

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < bytes.len() {
        let mut digit = 0usize;
        let mut found = false;
        while digit < 58 {
            if ALPHABET[digit] == bytes[i] {
                found = true;
                break;
            }
            digit += 1;
        }
        assert!(found, "invalid base58 character");
        let mut carry = digit;
        let mut j = 32;
        while j > 0 {
            j -= 1;
            carry += 58 * (out[j] as usize);
            out[j] = (carry & 0xff) as u8;
            carry >>= 8;
        }
        assert!(carry == 0, "base58 value overflows 32 bytes");
        i += 1;
    }

    let mut first_nz = 0usize;
    while first_nz < 32 && out[first_nz] == 0 {
        first_nz += 1;
    }
    assert!(
        leading_ones == first_nz,
        "base58 decoded length must be exactly 32 bytes"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bls12_381_fr_and_domain_invariants() {
        assert!(is_canonical_fr(&[0u8; 32]));
        assert!(!is_canonical_fr(&BLS12_381_FR_MODULUS_BE));
        let mut r_minus_1 = BLS12_381_FR_MODULUS_BE;
        r_minus_1[31] -= 1;
        assert!(is_canonical_fr(&r_minus_1));
        assert!(is_canonical_fr(&mask_to_fr_be([0xFFu8; 32])));

        let dep_max = pack_deposit_amt_pos_be32(u64::MAX, MAX_BUNDLES);
        assert!(is_canonical_fr(&dep_max));
        assert_eq!(dep_max[1], 0); // strictly < 2^240!
        assert_eq!(dep_max[15], 0xD1);

        let domains = [
            DOMAIN_PK,
            DOMAIN_NK,
            DOMAIN_STEALTH,
            DOMAIN_NOTE,
            DOMAIN_DEP_PRE,
            DOMAIN_PAIR,
            DOMAIN_TRIPLE,
            DOMAIN_EX_PRE,
            DOMAIN_EX_OUT,
            DOMAIN_EX_RFD,
            DOMAIN_EX_NORFD,
            DOMAIN_EX_WITHRFD,
            DOMAIN_EXEC_BUNDLE,
            DOMAIN_NF_INNER,
            DOMAIN_NF,
            DOMAIN_DUMMY_NF,
            DOMAIN_NODE,
            DOMAIN_RHO,
            DOMAIN_EFF_BLIND,
            DOMAIN_PAIR_NF,
        ];
        for (i, d) in domains.iter().enumerate() {
            assert!(is_canonical_fr(d));
            assert_eq!(d[1], 0x01); // > 2^240
            for other in &domains[i + 1..] {
                assert_ne!(d, other);
            }
        }
    }
}
