/**
 * Audren Protocol Constants & Wire Single Source of Truth (`PROTOCOL_VERSION = 1`).
 * Matches `crates/audren-core/src/lib.rs` byte-for-byte.
 */

export const PROTOCOL_VERSION = 1;
export const DEFAULT_PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
export const TREE_DEPTH = 31;
export const IMT_DEPTH = 30;
export const IMT_WITNESS_LEN = 1040;
export const MAX_BUNDLES = 1n << 29n; // 536,870,912 bundles (14.7 yrs @ 100k ops/day)
export const NUM_ESCROW_SHARDS = 16;

export const POOL_LEN = 8384;
export const PAGE_LEN = 10240;
export const PAGE_HDR_LEN = 16;
export const PAGE_PREOPEN_CURSOR_THRESHOLD = PAGE_HDR_LEN + Math.floor(((PAGE_LEN - PAGE_HDR_LEN) * 3) / 4);
export const PUB_INPUT_LEN = 272;
export const VIEW_TAG_LEN = 3;
export const COMPACT_DEP_MEMO_LEN = 21;
export const COMPACT_TX_MEMO_LEN = 13;

export const XWING_PK_LEN = 1216;
export const XWING_CT_LEN = 1120;
export const XWING_SS_LEN = 32;
export const KEM_ENTRY_LEN = 9 + XWING_CT_LEN; // 1,129 B

export const LMS_HEIGHT = 10;
export const LMS_LEAVES = 1024;
export const LMOTS_P = 67;
export const LMOTS_SIG_LEN = 32 + LMOTS_P * 32; // 2,176 B
export const LMS_TOTAL_SIG_LEN = LMOTS_SIG_LEN + LMS_HEIGHT * 32; // 2,496 B

/** Canonical `audren_prover.wasm` integrity pins (`0 B` proving key — zero trusted setup!). */
export const CANONICAL_WASM_BYTES = 420792;
export const CANONICAL_WASM_SHA256 = "d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999";
export const CANONICAL_PROVING_KEY_BYTES = 0;

export const POOL_OFF = {
  MAGIC: 0,
  VERSION: 8,
  PAUSED: 13,
  NEXT_BUNDLE: 16,
  CM_ROOT: 24,
  NF_ROOT: 72,
  NF_NEXT: 104,
  LEDGER_SEQ: 112,
  KEM_SEQ: 116,
  ACTIVE_GUARDS: 120,
  AUTHORITY: 128,
} as const;

export const MAGIC = {
  POOL: "AUDRPOOL",
  LEDGER: "AUDRLEDG",
  KEM_PAGE: "AUDRKEMP",
  GUARD: "AUDRGRD0",
  KEM_REG: "AUDRKREG",
  CARD: "AUDRCARD",
  PROOF_BUF: "AUDRPBUF",
  COMMIT_BUF: "AUDRCBUF",
  TICKET: "AUDRTCKT",
} as const;

export const SEEDS = {
  POOL: "audren_pool",
  VAULT: "audren_vault",
  DRAIN: "audren_drain",
  SOL_SINK: "audren_sink",
  ESCROW: "audren_escrow",
  LEDGER: "audren_ledger",
  KEM: "audren_kem",
  GUARD: "audren_guard",
  KEM_KEY: "audren_kem_key",
  TICKET: "audren_ticket",
  UNWRAP: "audren_unwrap",
  CARD: "audren_card",
} as const;

export const IX_TAG = {
  InitPool: 0x01,
  Deposit: 0x02,
  OpenPage: 0x03,
  InitOrResetBuf: 0x04,
  WriteChunk: 0x05,
  InitCommittedBuf: 0x06,
  WriteCommittedChunk: 0x07,
  VerifyAndMintTicket: 0x08,
  Transact: 0x09,
  ExecViaEscrow: 0x0a,
  Exit: 0x0b,
  CloseProofBuf: 0x0c,
  CloseTicket: 0x0d,
  RegisterKemKey: 0x0e,
  InitVaultGuard: 0x0f,
  SetPaused: 0x10,
  UpdatePool: 0x11,
  InitCard: 0x12,
  CardPay: 0x13,
  CardSwap: 0x14,
  CardSweepClose: 0x15,
  EmergencySweepCard: 0x16,
} as const;

export const SW_MODE = {
  SW128: 0,
  SW160: 1,
  SW128_DB: 2,
  SW160_DB: 3,
  SW128_N16_DB: 4,
} as const;

export const DEP_FLAGS = {
  NATIVE_SOL: 0x01,
  NEXT_LEDGER: 0x02,
  HAS_KEM: 0x04,
  NEXT_KEM: 0x08,
  SEPARATE_RENT_PAYER: 0x10,
  DYNAMIC_MEMO: 0x20,
  TOKEN_2022: 0x40,
} as const;

export const VERIFY_FLAGS = {
  HAS_AUX: 0x40,
  KEEP_BUFFER_OPEN: 0x80,
} as const;

export const TX_FLAGS = {
  NEXT_LEDGER: 0x01,
  NEXT_KEM: 0x02,
  HAS_FEE: 0x04,
  TOKEN_2022_FEE: 0x08,
  KEEP_BUFFER_OPEN: 0x80,
} as const;

export const EXIT_FLAGS = {
  HAS_FEE: 0x08,
  NEXT_LEDGER: 0x10,
  TOKEN_2022: 0x20,
  UNWRAP_SOL: 0x40,
  KEEP_BUFFER_OPEN: 0x80,
} as const;

export const ESCROW_FLAGS = {
  IS_PUBLIC_OUT: 0x01,
  OUT_KEM_CAPSULE: 0x02,
  HAS_FEE: 0x04,
  FEE_ON_OUTPUT: 0x08,
  REFUND_LEFTOVER: 0x10,
  ZERO_OUTPUT: 0x20,
  NATIVE_SOL_IN: 0x40,
  NATIVE_SOL_OUT: 0x80,
} as const;

export const ESCROW_FLAGS2 = {
  NEXT_LEDGER: 0x01,
  NEXT_KEM: 0x02,
  KEEP_BUFFER_OPEN: 0x80,
} as const;

export const PAUSE_STATE = {
  OPEN: 0,
  SOFT: 1,
  HARD_FREEZE: 2,
} as const;

export const UPDATE_ACTION = {
  PROPOSE_AUTHORITY: 1,
  ACCEPT_AUTHORITY: 2,
  RENOUNCE_AUTHORITY: 3,
  SET_GUARDIAN: 4,
  SET_VAULT_GUARD: 5,
  SET_TIMELOCK_DELAY: 6,
  QUEUE_TIMELOCK: 7,
  CANCEL_TIMELOCK: 8,
} as const;

export const AUDREN_ERROR = {
  InvalidInstruction: 7000,
  Unauthorized: 7001,
  InvalidAccountOrData: 7002,
  InvalidPublicInputs: 7010,
  ProofVerifyFailed: 7011,
  RootNotFound: 7020,
  NullifierAlreadySpent: 7021,
  InvalidImtWitness: 7022,
  TreeFull: 7023,
  InvalidTicket: 7030,
  TicketExpired: 7031,
  ChunkHashMismatch: 7032,
  ChunkDuplicate: 7033,
  ContextHashMismatch: 7034,
  SlippageOrDustViolation: 7035,
  UnsupportedMintOrAliasing: 7036,
  VaultGuardRequiredOrExceeded: 7037,
  PageRolloverAccountRequired: 7038,
  PageNotReadyToPreopen: 7039,
  PoolPaused: 7040,
  TimelockNotReady: 7041,
  ActiveGuardsBlockRenounce: 7042,
  InvalidLmsSignature: 7045,
  LmsIndexReplayed: 7046,
  InvalidRecoveryPreimage: 7047,
} as const;

export const DOM = {
  SPEND_SK: "audren/pq/spend_sk|",
  SELF_SS: "audren/pq/self_ss|",
  XWING_SEED: "audren/pq/xwing_seed|",
  KEM_ID: "audren/pq/kem_id|",
  ASSET_ID: "audren/pq/asset_kb|",
  CHAN_SS: "audren/pq/chan|",
  CHAN_VT: "audren/pq/chan_vt|",
  CHAN_ESEED0: "audren/pq/chan_eseed0|",
  CHAN_ESEED1: "audren/pq/chan_eseed1|",
  DEP_VT: "audren/pq/dep_vt|",
  DEP_PAD: "audren/pq/dep_pad|",
  DEP_EPH: "audren/pq/dep_eph|",
  DEP_BL4: "audren/pq/dep_bl4|",
  TX_VT: "audren/pq/tx_vt|",
  TX_PAD: "audren/pq/tx_pad|",
  TX_EPH: "audren/pq/tx_eph|",
  TX_RAWBL: "audren/pq/tx_rawbl|",
  CTX_TX: "audren/pq/ctx_tx|",
  CTX_ESCROW: "audren/pq/ctx_escrow|",
  CTX_EXIT: "audren/pq/ctx_exit|",
  CTX_EXIT_SOL: "audren/pq/ctx_exit_sol|",
  CARD_PAY: "audren/pq/card_pay|",
  CARD_SWAP: "audren/pq/card_swap|",
  CARD_SWEEP: "audren/pq/card_sweep|",
  CARD_SEED: "audren/pq/card_seed|",
  CARD_I: "audren/pq/card_i|",
  REC_CLOSE: "audren/pq/rec_close|",
  REC_SWEEP: "audren/pq/rec_sweep|",
  REC_HASH: "audren/pq/rec_hash|",
  REC_EPH_T: "audren/pq/rec_eph_t|",
  REC_BL_T: "audren/pq/rec_bl_t|",
  REC_EPH_R: "audren/pq/rec_eph_r|",
  REC_BL_R: "audren/pq/rec_bl_r|",
  REC_PAD_T: "audren/pq/rec_pad_t|",
  REC_PAD_R: "audren/pq/rec_pad_r|",
  MODE3_THRESHOLD: "audren/pq/mode3_threshold|",
  IMT_LEAF: "audren/pq/imt_leaf|",
  IMT_NODE: "audren/pq/imt_node|",
} as const;

export const ADDRESS_PAYLOAD_VERSION = 0x01;
export const HRP_ADDRESS_COMPACT = "aud";
export const HRP_ADDRESS_FULL = "audpq";
export const HRP_BEARER = "audb";

export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const SYSVAR_CLOCK_ID = "SysvarC1ock11111111111111111111111111111111";
export const SYSVAR_OWNER_ID = "Sysvar1111111111111111111111111111111111111";
export const COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111";
export const ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const WSOL_MINT = "So11111111111111111111111111111111111111112";
export const USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const USDC_MINT_DEVNET = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

/** AMM labels excluded from Jupiter CPI calls when quoting routes executed inside `0x0A ExecViaEscrow`. */
export const JUPITER_CPI_EXCLUDED_DEXES = [
  "SolFi",
  "SolFi V2",
  "Obric V2",
  "ZeroFi",
  "TesseraV",
  "HumidiFi",
  "GoonFi",
  "BisonFi",
  "AlphaQ",
] as const;

/** Empirically verified Compute Unit limits per instruction (`0x01..=0x16`). */
export const CU_LIMITS = {
  INIT_POOL: 80_000,
  DEPOSIT: 250_000,
  OPEN_PAGE: 40_000,
  UPLOAD_CHUNK: 15_000,
  VERIFY_TICKET: 1_250_000,
  TRANSACT: 260_000,
  EXIT: 1_350_000,
  EXEC_ESCROW_BASE: 300_000,
  REGISTER_KEM: 25_000,
  CARD_PAY: 150_000,
  CARD_SWAP_BASE: 180_000,
  CARD_SWEEP: 260_000,
  /** `0x16 EmergencySweepCard` with `closeCard: true` inserts 2 shielded notes (leftover token + recovered ATA rent) — measured `439,205 CU` in LiteSVM. */
  EMERGENCY_SWEEP_CLOSE: 500_000,
} as const;
