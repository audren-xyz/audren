/**
 * Canonical Audren v2 constants matching `crates/audren-core` byte-for-byte.
 *
 * Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality
 * for supported recipient memos, and classical BLS12-381 spend soundness.
 */

export const AUDREN_PROGRAM_ID = 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3';
export const PROTOCOL_VERSION = 2;

export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
export const CLASSIC_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
export const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export const ELGAMAL_REGISTRY_PROGRAM_ID = 'regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg';
export const BPF_LOADER_UPGRADEABLE_PROGRAM_ID = 'BPFLoaderUpgradeab1e11111111111111111111111';
export const WSOL_MINT = 'So11111111111111111111111111111111111111112';

// Unified H = 26 Regular Redundant Binary Forest + 4-ary SHA-256 mirror
export const NUM_ESCROW_SHARDS = 16;
export const FOREST_HEIGHT = 26;
export const FOREST_PATH_STEPS = 25;
export const TOTAL_PEAKS = 52;
export const DIRECT_SCALAR_INPUTS = 17;
export const TOTAL_PUBLIC_INPUTS = 69;
export const MAX_BUNDLES = 100_663_295n;
export const SHA256_TREE_DEPTH_4ARY = 14;
export const SUBROOT_CHUNK_BUNDLES = 256n;
export const SUBROOT_CHUNK_LEVELS = 8;

// BLS12-381 & X-Wing (`draft-connolly-cfrg-xwing-kem-11`) lengths
export const BLS12_381_G1_COMPRESSED_LEN = 48;
export const BLS12_381_G1_IDENTITY_COMPRESSED_HEX =
  'c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000';
export const XWING_PK_LEN = 1_216;
export const XWING_CT_LEN = 1_120;
export const XWING_SS_LEN = 32;

// GlobalRootHistory dual-ring parameters (10,144 B <= 10,240 B CPI cap)
export const SLOT_RING_LEN = 104;
export const SLOT_ENTRY_LEN = 56;
export const EPOCH_RING_LEN = 44;
export const EPOCH_ENTRY_LEN = 96;
export const DEFAULT_ROOT_EPOCH_INTERVAL = 64n;
export const MAX_ROOT_EPOCH_INTERVAL = 256n;
export const MAX_VAULT_GUARD_WINDOW_SLOTS = 3_024_000n;
export const MAX_TIMELOCK_DELAY_SLOTS = 216_000n;
export const ROOT_RING_SLOT = 0;
export const ROOT_RING_EPOCH = 1;

// Canonical tight Compute Unit limits per Audren v2 instruction (calibrated against sBPFv3
// LiteSVM measurements including worst-case 1-merge forest step + rollover headroom)
export const CU_LIMIT_INIT_POOL = 85_000;
export const CU_LIMIT_OPEN_PAGE = 35_000;
export const CU_LIMIT_REGISTER_KEM_KEY = 25_000;
export const CU_LIMIT_DEPOSIT = 520_000;
export const CU_LIMIT_DEPOSIT_HOOK = 620_000;
export const CU_LIMIT_TRANSACT_FULL_EXIT = 200_000;
export const CU_LIMIT_TRANSACT_PRIVATE = 680_000;
export const CU_LIMIT_TRANSACT_WITHDRAW = 720_000;
export const CU_LIMIT_TRANSACT_WITHDRAW_HOOK = 800_000;
export const CU_LIMIT_EXEC_VIA_ESCROW_BASE = 720_000;
export const CU_LIMIT_TRIP_SOUNDNESS_CANARY = 200_000;
export const CU_LIMIT_ARCHIVE_ROOT = 35_000;
export const CU_LIMIT_ROTATE_VK = 600_000;
export const MAX_TX_CU_LIMIT = 1_400_000;

// Canonical 18 v2 PDA seed prefixes (`audren_pq1_*`, distinct from legacy v1 or retired draft seeds)
export const POOL_SEED = 'audren_pq1_pool';
export const VAULT_AUTH_SEED = 'audren_pq1_vault_auth';
export const TREE_SEED = 'audren_pq1_tree';
export const RENT_VAULT_SEED = 'audren_pq1_rent_vault';
export const BUNDLE_SEED = 'audren_pq1_bundle';
export const SIBLING_SEED = 'audren_pq1_sibling';
export const SUBROOT_SEED = 'audren_pq1_subroot';
export const MEMO_SEED = 'audren_pq1_memo';
export const KEM_SEED = 'audren_pq1_kem';
export const KEM_KEY_SEED = 'audren_pq1_kemkey';
export const NF_PAGE_SEED = 'audren_pq1_nf_page';
export const NULLIFIER_SEED = 'audren_pq1_nf';
export const ROOTS_SEED = 'audren_pq1_roots';
export const ESCROW_SEED = 'audren_pq1_escrow';
export const UNWRAP_SEED = 'audren_pq1_unwrap';
export const GUARDIAN_SEED = 'audren_pq1_guardian';
export const VAULT_GUARD_SEED = 'audren_pq1_guard';
export const ROOT_CHECKPOINT_SEED = 'audren_pq1_root_cp';

// Instruction discriminators (`0x10..=0x19`; 10 instructions total; v1 `0x00..=0x0A` fail closed)
export const TAG_INIT_POOL = 0x10;
export const TAG_OPEN_PAGE = 0x11;
export const TAG_DEPOSIT = 0x12;
export const TAG_REGISTER_KEM_KEY = 0x13;
export const TAG_TRANSACT = 0x14;
export const TAG_EXEC_VIA_ESCROW = 0x15;
export const TAG_SET_PAUSED = 0x16;
export const TAG_UPDATE_POOL = 0x17;
export const TAG_TRIP_SOUNDNESS_CANARY = 0x18;
export const TAG_ARCHIVE_ROOT = 0x19;
export const INSTRUCTION_COUNT = 10;

// Frozen Phase-2 Ceremony Artifacts & Deterministic WASM Prover Pins
export const GROTH16_PROOF_LEN = 192;
export const VK_ID_DEFAULT = 0;
export const WASM_ABI_VERSION = 2;
export const CANONICAL_PK_BYTES = 8_105_136;
export const CANONICAL_PK_SHA256 =
  '1ce92006cbe487e55395b194f409496e98abc9f4faf5e7935b31ffcb7747b3f6';
export const CANONICAL_UPK_BYTES = 16_210_224;
export const CANONICAL_UPK_SHA256 =
  '4a4eb5d81f9d5fef7e02afdbbb14f18be4e2c314cc64723753a2b90a82a0bf09';
export const CANONICAL_WASM_BYTES = 880_350;
export const CANONICAL_WASM_SHA256 =
  'e7fd40f1d5580b938f55a3139a1a63f9eb74c4e8fb79270e014aca31a5055db9';

// OpenPage kinds (`0..=5`) & lookahead slots
export const OPEN_PAGE_KIND_BUNDLE = 0;
export const OPEN_PAGE_KIND_SIBLING = 1;
export const OPEN_PAGE_KIND_SUBROOT = 2;
export const OPEN_PAGE_KIND_MEMO = 3;
export const OPEN_PAGE_KIND_KEM = 4;
export const OPEN_PAGE_KIND_NULLIFIER = 5;
export const OPEN_PAGE_DATA_LEN = 21;
export const OPEN_PAGE_WIRE_LEN = 22;
export const OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT = 286n;
export const OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT = 47n;
export const OPEN_PAGE_SUBROOT_LOOKAHEAD_SLOT = 286n;
export const OPEN_PAGE_MEMO_LOOKAHEAD_SLOT = 72n;
export const OPEN_PAGE_KEM_LOOKAHEAD_SLOT = 6n;
export const OPEN_PAGE_NF_LOOKAHEAD_SLOT = 540n;

export const REGISTER_KEM_KEY_DATA_LEN = XWING_PK_LEN;
export const REGISTER_KEM_KEY_WIRE_LEN = 1 + REGISTER_KEM_KEY_DATA_LEN;
export const ARCHIVE_ROOT_DATA_LEN = 86;
export const ARCHIVE_ROOT_WIRE_LEN = 87;

// Deposit flags
export const DEPOSIT_FLAG_NEXT_BUNDLE = 1 << 0;
export const DEPOSIT_FLAG_NEXT_MEMO = 1 << 1;
export const DEPOSIT_FLAG_FEE_FROM_AMOUNT = 1 << 2;
export const DEPOSIT_FLAG_NATIVE_SOL = 1 << 3;
export const DEPOSIT_FLAG_SEPARATE_RENT_PAYER = 1 << 4;
export const DEPOSIT_FLAG_DYNAMIC_MEMO = 1 << 5;
export const DEPOSIT_FLAG_KEM_CAPSULE = 1 << 6;
export const DEPOSIT_FLAG_NEXT_KEM = 1 << 7;

// Transact modes & flags
export const ASSET_MODE_PRIVATE = 0;
export const ASSET_MODE_PUBLIC = 1;
export const TRANSACT_FLAG_NEXT_MEMO = 1 << 0;
export const TRANSACT_FLAG_NEXT_KEM = 1 << 1;
export const TRANSACT_FLAG_NEXT_NF = 1 << 2;
export const WITHDRAW_FLAG_UNWRAP_WSOL = 1 << 3;
export const TRANSACT_FLAG_NEXT_BUNDLE = 1 << 4;
export const TRANSACT_FLAG_NEXT_SIBLING = 1 << 5;

// ExecViaEscrow flags & extended flags
export const EXEC_FLAG_NEXT_MEMO = 1 << 0;
export const EXEC_FLAG_OUT_KEM_CAPSULE = 1 << 1;
export const EXEC_FLAG_NEXT_NF = 1 << 2;
export const EXEC_FLAG_FEE_ON_OUTPUT = 1 << 3;
export const EXEC_FLAG_REFUND_LEFTOVER = 1 << 4;
export const EXEC_FLAG_ZERO_OUTPUT = 1 << 5;
export const EXEC_FLAG_NATIVE_SOL_IN = 1 << 6;
export const EXEC_FLAG_EXTENDED = 1 << 7;
export const EXEC_EXT_FLAG_NATIVE_SOL_OUT = 1 << 0;
export const EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS = 1 << 1;
export const EXEC_EXT_FLAG_NEXT_BUNDLE = 1 << 2;
export const EXEC_EXT_FLAG_NEXT_SIBLING = 1 << 3;
export const EXEC_EXT_FLAG_NEXT_KEM = 1 << 4;
export const EXEC_EXT_CTX_BOUND_MASK =
  EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS;
export const EXEC_MAX_DUST_SWEEP_BPS = 10n;
export const EXEC_MAX_DUST_SWEEP_ABS = 100n;

// Pause levels, UpdatePool sub-actions, & Timelock kinds
export const PAUSE_OPEN = 0;
export const PAUSE_SOFT = 1;
export const PAUSE_HARD_FREEZE = 2;

export const UPDATE_POOL_PARAMS = 0;
export const UPDATE_POOL_PROPOSE_AUTHORITY = 1;
export const UPDATE_POOL_ACCEPT_AUTHORITY = 2;
export const UPDATE_POOL_RENOUNCE_AUTHORITY = 3;
export const UPDATE_POOL_SET_GUARDIAN = 4;
export const UPDATE_POOL_SET_VAULT_GUARD = 5;
export const UPDATE_POOL_SET_TIMELOCK_DELAY = 6;
export const UPDATE_POOL_QUEUE_TIMELOCK = 7;
export const UPDATE_POOL_CANCEL_TIMELOCK = 8;
export const UPDATE_POOL_ROTATE_VK = 9;

export const TIMELOCK_KIND_NONE = 0;
export const TIMELOCK_KIND_UNPAUSE = 1;
export const TIMELOCK_KIND_LOOSEN_VAULT_GUARD = 2;
export const TIMELOCK_KIND_REDUCE_DELAY = 3;
export const TIMELOCK_KIND_ROTATE_VK = 4;
export const TIMELOCK_KIND_SET_GUARDIAN = 5;
export const TIMELOCK_KIND_ACCEPT_AUTHORITY = 6;
export const TIMELOCK_KIND_RENOUNCE_AUTHORITY = 7;

export const BUNDLE_KIND_DEPOSIT = 0;
export const BUNDLE_KIND_TRANSACT = 1;
export const BUNDLE_KIND_EXEC = 2;

export const MEMO_META_FLAG_DYNAMIC = 1 << 0;
export const MEMO_META_FLAG_HAS_KEM = 1 << 1;
export const MEMO_META_FLAG_HAS_SIBLING = 1 << 2;
export const MEMO_META_FLAG_REFUND = 1 << 3;
export const MEMO_INDEX_NONE = 0xffff_ffff;

// Canonical `audren/pq1/*` domain tags
export const ASSET_ID_DOMAIN = 'audren/pq1/asset';
export const CTX_DOMAIN_TRANSACT = 'audren/pq1/ctx';
export const CTX_DOMAIN_EXEC_VIA_ESCROW = 'audren/pq1/exec_ctx';
export const CTX_DOMAIN_ROUTER_ACCOUNTS = 'audren/pq1/router_accs';
export const KEM_ID_DOMAIN = 'audren/pq1/kem_id';
export const SHA256_NODE_DOMAIN = 'audren/pq1/sha_node';
export const CHECKPOINT_SEED_DOMAIN = 'audren/pq1/cp';
export const TIMELOCK_ACTION_DOMAIN = 'audren/pq1/timelock';
export const SOUNDNESS_CANARY_DOMAIN = 'audren/pq1/canary';
export const XWING_NOTE_HKDF_SALT = 'audren/pq1/xwing-note';
export const KDF_DOMAIN_VIEW_TAG = 'audren/pq1/vt';
export const KDF_DOMAIN_MEMO_KEY = 'audren/pq1/key';
export const KDF_DOMAIN_MEMO_NONCE = 'audren/pq1/nonce';
export const KDF_DOMAIN_TWEAK = 'audren/pq1/tweak';
export const KDF_DOMAIN_BLIND = 'audren/pq1/blind';
export const KDF_DOMAIN_DYN_TWEAK = 'audren/pq1/dyn_tweak';
export const KDF_DOMAIN_DYN_BLIND = 'audren/pq1/dyn_blind';
export const KDF_DOMAIN_DYN_MASK = 'audren/pq1/dyn_mask';
export const KDF_DOMAIN_REFUND_BLIND = 'audren/pq1/refund_blind';
export const KDF_DOMAIN_REFUND_MASK_0 = 'audren/pq1/refund_mask_0';
export const KDF_DOMAIN_REFUND_MASK_1 = 'audren/pq1/refund_mask_1';
export const KDF_DOMAIN_REFUND_MASK_2 = 'audren/pq1/refund_mask_2';

// BLS12-381 scalar field modulus `r`
export const BLS12_381_FR_MODULUS =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

// High-domain BLS12-381 Poseidon2(t=3) constants (> 2^240, disjoint from packed amounts/indices)
const DOMAIN_BASE = 0x0001a0d200000000000000000000000000000000000000000000000000000000n;
export const DOMAIN_PK = DOMAIN_BASE | 1n;
export const DOMAIN_NK = DOMAIN_BASE | 2n;
export const DOMAIN_STEALTH = DOMAIN_BASE | 3n;
export const DOMAIN_NOTE = DOMAIN_BASE | 4n;
export const DOMAIN_DEP_PRE = DOMAIN_BASE | 5n;
export const DOMAIN_PAIR = DOMAIN_BASE | 6n;
export const DOMAIN_TRIPLE = DOMAIN_BASE | 7n;
export const DOMAIN_EX_PRE = DOMAIN_BASE | 8n;
export const DOMAIN_EX_OUT = DOMAIN_BASE | 9n;
export const DOMAIN_EX_RFD = DOMAIN_BASE | 10n;
export const DOMAIN_EX_NORFD = DOMAIN_BASE | 11n;
export const DOMAIN_EX_WITHRFD = DOMAIN_BASE | 12n;
export const DOMAIN_EXEC_BUNDLE = DOMAIN_BASE | 13n;
export const DOMAIN_NF_INNER = DOMAIN_BASE | 14n;
export const DOMAIN_NF = DOMAIN_BASE | 15n;
export const DOMAIN_DUMMY_NF = DOMAIN_BASE | 16n;
export const DOMAIN_NODE = DOMAIN_BASE | 17n;
export const DOMAIN_RHO = DOMAIN_BASE | 18n;
export const DOMAIN_EFF_BLIND = DOMAIN_BASE | 19n;
export const DOMAIN_PAIR_NF = DOMAIN_BASE | 20n;

// Fixed account layouts (all <= 10,240 B)
export const MAX_CPI_ACCOUNT_ALLOC = 10_240;
export const BUNDLES_PER_PAGE = 318;
export const SIBLING_RECORD_LEN = 192;
export const SIBLINGS_PER_PAGE = 53;
export const SUBROOTS_PER_PAGE = 318;
export const MEMO_NOTES_PER_PAGE = 80;
export const MEMO_PLAINTEXT_LEN = 56;
export const MEMO_VERSION_V2 = 2;
export const MEMO_PAYMENT_ID_LEN = 14;
export const MEMO_CT_LEN = 72;
export const MEMO_ENTRY_WIRE_LEN = 106;
export const DYN_MEMO_HEAD_LEN = 34;
export const MEMO_META_LEN = 16;
export const KEMS_PER_PAGE = 9;
export const NF_PREFIX_LEN = 16;
export const NF_PER_PAGE = 600;

export const POOL_MAGIC = 'AUDQPL01';
export const RENT_VAULT_MAGIC = 'AUDQRV01';
export const TREE_MAGIC = 'AUDQTR01';
export const BUNDLE_MAGIC = 'AUDQBN01';
export const SIBLING_MAGIC = 'AUDQSB01';
export const SUBROOT_MAGIC = 'AUDQSR01';
export const MEMO_MAGIC = 'AUDQMM01';
export const KEM_PAGE_MAGIC = 'AUDQKM01';
export const KEM_KEY_MAGIC = 'AUDQKR01';
export const NF_PAGE_MAGIC = 'AUDQNF01';
export const ROOTS_MAGIC = 'AUDQRT01';
export const GUARDIAN_MAGIC = 'AUDQGD01';
export const VAULT_GUARD_MAGIC = 'AUDQVG01';
export const ROOT_CHECKPOINT_MAGIC = 'AUDQCP01';
export const DYN_MEMO_MAGIC = 'AUDQDYN1';
export const DYN_REFUND_MAGIC = 'AUDQRFD1';

export const POOL_STATE_LEN = 256;
export const SENTINEL_LEN = 16;
export const GUARDIAN_LEN = 64;
export const VAULT_GUARD_LEN = 96;
export const ROOT_CHECKPOINT_LEN = 128;
export const KEM_KEY_REGISTRY_LEN = 1_248;
export const TREE_STATE_LEN = 4_816;
export const BUNDLE_PAGE_LEN = 10_240;
export const SIBLING_PAGE_LEN = 10_240;
export const SUBROOT_PAGE_LEN = 10_240;
export const MEMO_PAGE_LEN = 9_824;
export const KEM_PAGE_LEN = 10_144;
export const NF_PAGE_LEN = 9_664;
export const ROOT_HISTORY_HEADER_LEN = 96;
export const ROOT_HISTORY_LEN = 10_144;

// PoolState offsets (256 B)
export const PL_OFF_MAGIC = 0;
export const PL_OFF_VERSION = 8;
export const PL_OFF_BUMP = 9;
export const PL_OFF_PAUSED = 10;
export const PL_OFF_RESERVED_11 = 11;
export const PL_OFF_POOL_ID = 12;
export const PL_OFF_ROOT_EPOCH_INTERVAL = 16;
export const PL_OFF_VK_ID = 24;
export const PL_OFF_VAULT_AUTH_BUMP = 25;
export const PL_OFF_TIMELOCK_PENDING_KIND = 26;
export const PL_OFF_RENT_VAULT_BUMP = 27;
export const PL_OFF_AUTHORITY_EPOCH = 28;
export const PL_OFF_AUTHORITY = 32;
export const PL_OFF_PENDING_AUTHORITY = 64;
export const PL_OFF_NOTE_RENT_FEE = 96;
export const PL_OFF_NF_RENT_FEE = 104;
export const PL_OFF_KEM_RENT_FEE = 112;
export const PL_OFF_TIMELOCK_DELAY_SLOTS = 120;
export const PL_OFF_TIMELOCK_ETA_SLOT = 128;
export const PL_OFF_TIMELOCK_ACTION_HASH = 136;

// PoolGuardian offsets (64 B)
export const GD_OFF_MAGIC = 0;
export const GD_OFF_VERSION = 8;
export const GD_OFF_BUMP = 9;
export const GD_OFF_POOL_ID = 12;
export const GD_OFF_GUARDIAN = 16;
export const GD_OFF_AUTHORITY_EPOCH = 48;

// VaultGuard offsets (96 B)
export const VG_OFF_MAGIC = 0;
export const VG_OFF_VERSION = 8;
export const VG_OFF_BUMP = 9;
export const VG_OFF_ENABLED = 10;
export const VG_OFF_POOL_ID = 12;
export const VG_OFF_MINT = 16;
export const VG_OFF_MAX_OUTFLOW = 48;
export const VG_OFF_WINDOW_SLOTS = 56;
export const VG_OFF_USED_OUTFLOW = 64;
export const VG_OFF_LAST_SLOT = 72;
export const VG_OFF_MAX_SINGLE_TX = 80;

// RootCheckpoint offsets (128 B)
export const CP_OFF_MAGIC = 0;
export const CP_OFF_VERSION = 8;
export const CP_OFF_VK_ID = 9;
export const CP_OFF_RING_KIND = 10;
export const CP_OFF_BUMP = 11;
export const CP_OFF_POOL_ID = 12;
export const CP_OFF_ROOT_SLOT = 16;
export const CP_OFF_A_GLOBAL = 24;
export const CP_OFF_SHA256_ROOT = 72;
export const CP_OFF_ARCHIVED_SLOT = 104;

// KemKeyRegistry offsets (1,248 B)
export const KR_OFF_MAGIC = 0;
export const KR_OFF_VERSION = 8;
export const KR_OFF_BUMP = 9;
export const KR_OFF_XWING_PK = 32;

// RentVault sentinel offsets (16 B)
export const SN_OFF_MAGIC = 0;
export const SN_OFF_POOL_ID = 8;
export const SN_OFF_BUMP = 12;

// TreeState offsets (4,816 B)
export const TR_OFF_MAGIC = 0;
export const TR_OFF_VERSION = 8;
export const TR_OFF_BUMP = 9;
export const TR_OFF_RENT_BUMP = 10;
export const TR_OFF_POOL_ID = 12;
export const TR_OFF_NEXT_BUNDLE = 16;
export const TR_OFF_NEXT_SIBLING = 24;
export const TR_OFF_NEXT_MEMO = 32;
export const TR_OFF_NEXT_KEM = 40;
export const TR_OFF_NF_COUNT = 48;
export const TR_OFF_SUBROOT_COUNT = 56;
export const TR_OFF_STABLE_EPOCH_ID = 64;
export const TR_OFF_STABLE_BUNDLE_INDEX = 72;
export const TR_OFF_DIGITS = 80;
export const TR_OFF_STABLE_DIGITS = 106;
export const TR_OFF_LIVE_PEAKS = 144;
export const TR_OFF_STABLE_PEAKS = 1_808;
export const TR_OFF_SHA256_FRONTIER = 3_472;

// Page Common Header (64 B) & body offsets
export const PG_OFF_MAGIC = 0;
export const PG_OFF_VERSION = 8;
export const PG_OFF_BUMP = 9;
export const PG_OFF_COUNT = 10;
export const PG_OFF_POOL_ID = 12;
export const PG_OFF_PAGE_SEQ = 16;
export const PG_OFF_CREATED_SLOT = 24;
export const PG_OFF_CLOSED_SLOT = 32;
export const PAGE_HEADER_LEN = 64;

export const BN_OFF_BUNDLES = 64;
export const SB_OFF_RECORDS = 64;
export const SR_OFF_ROOTS = 64;
export const MM_OFF_VIEW_TAGS = 64;
export const MM_OFF_EPHEMERAL_PKS = 224;
export const MM_OFF_CIPHERTEXTS = 2_784;
export const MM_OFF_METAS = 8_544;
export const KM_OFF_CAPSULES = 64;
export const NF_OFF_PREFIXES = 64;

// GlobalRootHistory offsets (10,144 B)
export const RT_OFF_MAGIC = 0;
export const RT_OFF_VERSION = 8;
export const RT_OFF_BUMP = 9;
export const RT_OFF_VK_ID = 10;
export const RT_OFF_SAME_SLOT_BUMPED = 11;
export const RT_OFF_POOL_ID = 12;
export const RT_OFF_SLOT_CURSOR = 16;
export const RT_OFF_EPOCH_CURSOR = 18;
export const RT_OFF_SLOT_COUNT = 20;
export const RT_OFF_EPOCH_COUNT = 22;
export const RT_OFF_LATEST_SLOT = 32;
export const RT_OFF_STABLE_EPOCH_ID = 40;
export const RT_OFF_STABLE_SLOT = 48;
export const RT_OFF_EPOCH_INTERVAL = 56;
export const RT_OFF_LATEST_SHA256_ROOT = 64;
export const RT_OFF_SLOT_RING = 96;
export const RT_OFF_EPOCH_RING = 5_920;

// Custom error codes (`6000..=6041`) matching `crates/audren-core::AudrenError`
export const AUDREN_ERRORS: Record<number, string> = {
  6000: 'InvalidInstruction',
  6001: 'InvalidPda',
  6002: 'InvalidAccount',
  6003: 'InvalidTree',
  6004: 'BundlePageFull',
  6005: 'BundlePageMismatch',
  6006: 'SubrootPageMismatch',
  6007: 'InvalidRootRing',
  6008: 'RootIndexOutOfBounds',
  6009: 'RootHistoryMismatch',
  6010: 'ProofVerificationFailed',
  6011: 'InvalidVkId',
  6012: 'NullifierAlreadyUsed',
  6013: 'PoseidonFailed',
  6014: 'SlippageExceeded',
  6015: 'CustodyInvariantViolated',
  6016: 'Overflow',
  6017: 'InsufficientVaultBalance',
  6018: 'MemoPageFull',
  6019: 'MemoPageMismatch',
  6020: 'InvalidTokenAccount',
  6021: 'ForbiddenRouterAccount',
  6022: 'EscrowNotDrained',
  6023: 'NullifierPageFull',
  6024: 'NullifierPageMismatch',
  6025: 'InvalidEscrowShard',
  6026: 'InvalidFieldElement',
  6027: 'PoolPaused',
  6028: 'Unauthorized',
  6029: 'PageSeqOutOfRange',
  6030: 'InvalidTargetProgram',
  6031: 'EscrowAuthorityAltered',
  6032: 'EscrowAccountAltered',
  6033: 'OutflowCapExceeded',
  6034: 'PoolFull',
  6035: 'SiblingPageFull',
  6036: 'SiblingPageMismatch',
  6037: 'KemPageFull',
  6038: 'KemPageMismatch',
  6039: 'TimelockActive',
  6040: 'TimelockMismatch',
  6041: 'InvalidKemBinding',
};

// Fixed v2 WASM prover witness & output lengths
export const WITNESS_TOTAL_BYTES = 4_457;
export const PROVE_OUTPUT_BYTES = 480;
