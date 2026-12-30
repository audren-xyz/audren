/**
 * Audren Protocol Constants & Wire Single Source of Truth (`PROTOCOL_VERSION = 1`).
 * Matches `crates/audren-core/src/lib.rs` byte-for-byte.
 */

export const PROTOCOL_VERSION = 1;
export const PROTOCOL_VERSION_STR = "1.0.0";
export const DEFAULT_PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";

/** KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`. */
export const KB_P = 0x7f00_0001;
export const MAX_NOTE_AMOUNT = 0xffff_ffff_ffff_ffffn;

/**
 * `O(1)` `<= 1`-Hash Regular Redundant 4-ary `16 × 16` MASP Forest Geometry:
 * `212` sealed depth-11 subtrees (`4^11 = 4,194,304` notes each) + `44` active redundant peaks
 * = `889,192,448` notes per epoch (unbounded multi-epoch!).
 */
export const MERKLE_DEPTH_4ARY = 11;
export const FOREST_SUBTREES = 256;
export const FOREST_DIM = 16;
export const SUBTREE_CAPACITY = 1 << (2 * MERKLE_DEPTH_4ARY); // 4,194,304
export const SEALED_SLOTS = 212;
export const ACTIVE_SLOT_BASE = SEALED_SLOTS;
export const ACTIVE_SLOTS = MERKLE_DEPTH_4ARY * 4; // 44
export const EPOCH_CAPACITY = SUBTREE_CAPACITY * SEALED_SLOTS; // 889,192,448
export const UNOCCUPIED_BASE_POS = 1 << 30;

/**
 * 256-Shard Depth-30 SHA-256 Indexed Nullifier Merkle Tree (`$0` permanent rent per spend):
 * `2^30 - 1 = 1,073,741,823` usable nullifiers PER SHARD (`2^30 = 1,073,741,824` leaf slots incl. genesis sentinel, `> 889M` epoch capacity).
 */
export const IMT_DEPTH = 30;
export const IMT_SHARDS = 256;
export const IMT_MAX_LEAVES_PER_SHARD = 1 << IMT_DEPTH;

/** Dual-Ring `RootHistory` capacities (`>= 168` appends guaranteed worst-case, up to `256` typical). */
export const HIST_OPS_CAP = 256;
export const HIST_MERGES_CAP = 64;
export const FOREST_UNDO_DELTA_LEN = 148;

/** Supported zero-knowledge SmallWood+GKR proof suites, without proximity-gap conjectures (`0 B` proving key). */
export const SUITE_1IN_UNION = 1;
export const SUITE_2IN_UNION = 3;

export const PROOF_SUITE = {
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
} as const;
export type ProofSuiteId = (typeof PROOF_SUITE)[keyof typeof PROOF_SUITE];

/** Maximum router CPI accounts supported across `0x05`, `0x0D/0x0E`, and `0x12 CardSwap`. */
export const MAX_ROUTER_ACCOUNTS = 64;

/** Canonical `audren_prover.wasm` integrity pins (`0 B` proving key — zero trusted setup!). */
export const CANONICAL_WASM_BYTES = 652_586;
export const CANONICAL_WASM_SHA256 = "5d7666e20a3f3e61334d135e5287f12a271f3d9c989d64b0d572e0261fccaa3f";
export const CANONICAL_PROVING_KEY_BYTES = 0;

/** Canonical 19 PDA seeds (`audren_*`, 100% disjoint). */
export const SEEDS = {
  CFG: "audren_cfg",
  POOL: "audren_masp",
  HIST: "audren_hist",
  CKPT: "audren_ckpt",
  IMT: "audren_imt",
  VAULT: "audren_avlt",
  VAULT_AUTH: "audren_vauth",
  VAULT_ATA: "audren_vata",
  LEAF_PAGE: "audren_leaf",
  NF_PAGE: "audren_nfp",
  MEMO_PAGE: "audren_memo",
  CT_PAGE: "audren_ct",
  STEALTH_DIR: "audren_sdir",
  PROOF_BUF: "audren_pbuf",
  PROOF_STATE: "audren_pstate",
  ESCROW_AUTH: "audren_esca",
  DEFI_TICKET: "audren_dtkt",
  CARD: "audren_crd",
  CARD_ATA: "audren_crda",
} as const;

/** Canonical 16 8-byte account magics (`AUDR*`). */
export const MAGIC = {
  CFG: "AUDRCFG1",
  IMT: "AUDRIM30",
  POOL: "AUDRMSP1",
  HIST: "AUDRHST1",
  CKPT: "AUDRCKP1",
  PROOF_STATE: "AUDRPST1",
  LEAF: "AUDRLFP1",
  NF_PAGE: "AUDRNFP1",
  CARD: "AUDRCRD1",
  CARD_CLOSED: "AUDRCDCL",
  TKT: "AUDRTKT1",
  VAULT: "AUDRVLT1",
  DIR: "AUDRSDR1",
  CTP: "AUDRCTP1",
  CMP: "AUDRMEM1",
  PRF: "AUDRPBF1",
} as const;

export const POOL_CONFIG_SIZE = 256;
/** On-chain rolling SHA-256 history authentication fields in `PoolConfig[176..256]`. */
export const POOL_CFG_MEMO_HEAD_OFF = 176;
export const POOL_CFG_CT_HEAD_OFF = 208;
export const POOL_CFG_AUTH_MEMO_COUNT_OFF = 240;
export const POOL_CFG_AUTH_CT_COUNT_OFF = 244;
export const POOL_CFG_AUTH_VERSION_OFF = 248;
export const POOL_CFG_AUTH_VERSION_V1 = 1;
export const HISTORY_CATCH_UP_MODE = 1;
export const DOM_MEMO_CHAIN = "AUDREN-MEMO-V1|";
export const DOM_MAIL_CHAIN = "AUDREN-MAIL-V1|";
export const IMT_SHARD_SIZE = 1_056;
export const MASP_POOL_HDR = 64;
export const MASP_ACT_BP_OFF = 64;
export const MASP_ROOTS_OFF = 64 + ACTIVE_SLOTS * 4; // 240
export const MASP_POOL_SIZE = MASP_ROOTS_OFF + FOREST_SUBTREES * 32; // 8,432 B

export const HIST_OPS_OFF = 64;
export const HIST_MERGES_OFF = HIST_OPS_OFF + HIST_OPS_CAP * 2; // 576
export const ROOT_HIST_SIZE = HIST_MERGES_OFF + HIST_MERGES_CAP * FOREST_UNDO_DELTA_LEN; // 10,048 B

export const ACTIVE_CKPT_HDR = 64;
export const ACTIVE_CKPT_SIZE = ACTIVE_CKPT_HDR + ACTIVE_SLOTS * 32 + ACTIVE_SLOTS * 4; // 1,648 B
export const CKPT_RING_HDR = 64;
export const CKPT_RING_CAP = 6;
export const CHECKPOINT_RING_SIZE = CKPT_RING_HDR + CKPT_RING_CAP * ACTIVE_CKPT_SIZE; // 9,952 B
export const PROOF_STATE_SIZE = 4_288;

export const LEAF_PAGE_HDR = 64;
export const LEAF_PAGE_CAP = 256;
export const LEAF_PAGE_SIZE = LEAF_PAGE_HDR + LEAF_PAGE_CAP * 32; // 8,256 B
export const NF_PAGE_HDR = 64;
export const NF_PAGE_CAP = 256;
export const NF_PAGE_SIZE = NF_PAGE_HDR + NF_PAGE_CAP * 32; // 8,256 B

export const VIEW_TAG_LEN = 3;
export const INV_REF_LEN = 11;
export const SELF_BACKUP_LEN = 55;
export const CHANNEL_MEMO_LEN = 55;
export const DEFI_MEMO_LEN = 55;
export const COMPACT_MEMO_HDR = 64;
export const COMPACT_MEMO_ENTRY = 64;
export const COMPACT_MEMO_CAP = 128;
export const COMPACT_MEMO_PAGE_SIZE = COMPACT_MEMO_HDR + COMPACT_MEMO_CAP * COMPACT_MEMO_ENTRY; // 8,256 B

export const MEMO_FLAG = {
  DEPOSIT_SB: 0,
  SPEND_CHG_SB: 1,
  DEFI_DST: 2,
  DEFI_REFUND: 3,
  CONTACT_CH: 4,
} as const;

export const KEM_MODE_XWING = 3;
export const MLKEM768_EK_LEN = 1_184;
export const MLKEM768_CT_LEN = 1_088;
export const X25519_LEN = 32;
export const XWING_PK_LEN = MLKEM768_EK_LEN + X25519_LEN; // 1,216 B
export const XWING_CT_LEN = MLKEM768_CT_LEN + X25519_LEN; // 1,120 B
export const XWING_SS_LEN = 32;
export const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
export const STEALTH_XWING_MAIL_LEN = XWING_CT_LEN + VIEW_TAG_LEN + 27 + 16; // 1,166 B

export const STEALTH_DIR_HDR = 80;
export const STEALTH_DIR_SIZE = STEALTH_DIR_HDR + XWING_PK_LEN; // 1,296 B

export const CT_PAGE_HDR = 48;
export const CT_PAGE_SIZE = 9_600;
export const CT_REC_HDR = 12;
export const CT_REC_TOTAL = CT_REC_HDR + STEALTH_XWING_MAIL_LEN; // 1,178 B
export const CT_PAGE_CAP = 8; // floor((9,600 - 48) / 1,178) = 8

export const ASSET_VAULT_SIZE = 288;
export const CARD_ACCOUNT_SIZE = 288;
export const CARD_TOMBSTONE_SIZE = 16;
export const DEFI_TICKET_SIZE = 480;
export const DEFI_REC_LEN = 146;
export const PROOF_BUF_HDR = 48;
export const PROOF_ASM_CAP = 32_768;

/** Asset kind discriminants stored in `AssetVault` and `CardAccount`. */
export const ASSET_KIND = {
  NATIVE_SOL: 0,
  SPL_TOKEN: 1,
  TOKEN_2022: 2,
} as const;
export type AssetKind = (typeof ASSET_KIND)[keyof typeof ASSET_KIND];

export const PAUSE_STATE = {
  LIVE: 0,
  SOFT: 1,
  HARD: 2,
} as const;

export const SLOTS_PER_DAY = 432_000n;
export const MAX_GUARD_SLOTS = SLOTS_PER_DAY * 30n;
export const MIN_GUARD_SINGLE = 1_000n;
export const MAX_GUARD_NET_OUTFLOW = MAX_NOTE_AMOUNT / 4n;
export const MIN_TIMELOCK_SLOTS = 100n;
export const MAX_TIMELOCK_SLOTS = SLOTS_PER_DAY * 14n;
export const TIMELOCK_GRACE_SLOTS = SLOTS_PER_DAY;
export const MAX_TICKET_EXPIRY_SLOTS = SLOTS_PER_DAY;
export const MAX_PSTATE_TTL_SLOTS = 3_600n;

/** Canonical production instruction tags (`0x01..=0x16`, fail-closed). */
export const IX_TAG = {
  InitMaspEpoch: 0x01,
  RegisterAssetVault: 0x02,
  DepositMasp: 0x03,
  SpendMasp: 0x04,
  ExecViaEscrowMasp: 0x05,
  RegisterStealthDir: 0x06,
  InitCiphertextPage: 0x07,
  InitCompactMemoPage: 0x08,
  WriteProofChunk: 0x09,
  CloseProofBuf: 0x0a,
  InitLeafPage: 0x0b,
  InitSpendingCard: 0x0c,
  OpenDefiEscrow: 0x0d,
  SettleDefiEscrow: 0x0e,
  CardPay: 0x0f,
  AdminControl: 0x10,
  CardReclaim: 0x11,
  CardSwap: 0x12,
  StartResumableSpend: 0x13,
  FinishResumableSpend: 0x14,
  CloseProofState: 0x15,
  PinCheckpoint: 0x16,
} as const;

export const DEP_FLAGS = {
  HAS_SB55: 0x01,
  HAS_XWING: 0x02,
  HAS_DEFI_DST: 0x04,
} as const;
export const DEP_DEFI_DST_MEMO_LEN = 31;

export const SPEND_FLAGS = {
  PROOF_IN_ACC: 0x01,
  HAS_CHG: 0x02,
  HAS_BOB: 0x04,
  HAS_SB55: 0x08,
  HAS_BOB_CH55: 0x10,
  HAS_BOB_XWING: 0x20,
  AUTO_CLOSE_PROOF: 0x40,
  BOUND_RELAYER: 0x80,
} as const;

export const SPEND_EXT_FLAGS = {
  HAS_PUB_AMOUNT: 0x01,
  HAS_RELAYER_FEE: 0x02,
  HAS_TARGET_SEQ: 0x04,
  HAS_MEMO_PAGE2: 0x08,
  USE_CHECKPOINT: 0x10,
  HAS_VALID_UNTIL: 0x20,
} as const;

export const FINISH_FLAGS = {
  AUTO_CLOSE_PROOF: 0x01,
  HAS_MEMO_PAGE2: 0x02,
} as const;

export const EXEC_FLAGS = {
  PROOF_IN_ACC: 0x01,
  HAS_CHG: 0x02,
  HAS_SB55: 0x04,
  PRIVATE_OUT: 0x08,
  AUTO_CLOSE_PROOF: 0x10,
  BOUND_RELAYER: 0x20,
  REFUND_LEFTOVER: 0x40,
  MEMO_PAGE2: 0x80,
} as const;

export const EXEC_EXT_FLAGS = {
  USE_CHECKPOINT: 0x01,
  HAS_VALID_UNTIL: 0x02,
} as const;

export const TKT_FLAGS = {
  PROOF_IN_ACC: 0x01,
  HAS_CHG: 0x02,
  HAS_SB55: 0x04,
  REFUND_LEFTOVER: 0x08,
  AUTO_CLOSE_PROOF: 0x10,
  BOUND_RELAYER: 0x20,
  USE_CHECKPOINT: 0x40,
} as const;

export const CARD_FLAGS = {
  CLOSE_CARD: 0x01,
  BIND_PAYER: 0x02,
  RE_SHIELD: 0x04,
} as const;
export const CARD_RESHIELD_TAIL_LEN = 100;

export const ADMIN_ACTION = {
  INSTANT_PAUSE_TIGHTEN: 0,
  SCHEDULE_TIMELOCK: 1,
  EXECUTE_TIMELOCK: 2,
  ACCEPT_AUTHORITY: 3,
  CANCEL_TIMELOCK: 4,
} as const;

export const TL_SUB = {
  SET_PAUSED: 0,
  SET_MIN_CKPT_INTERVAL: 1,
  SET_GUARDIAN: 2,
  SET_PENDING_AUTHORITY: 3,
  SET_VAULT_GUARD: 4,
} as const;

/** Canonical program error codes (`7101..=7149`). */
export const AUDREN_ERROR = {
  BadInstruction: 7101,
  BadOwner: 7102,
  BadPda: 7103,
  BadMagic: 7104,
  EpochFull: 7105,
  BadHistory: 7106,
  DoubleSpend: 7109,
  BadNote: 7110,
  BadAmount: 7111,
  BadRecipient: 7112,
  InsufficientVault: 7113,
  BadProofLen: 7114,
  BadSuite: 7115,
  BadTokenAccount: 7119,
  ForbiddenToken2022Ext: 7120,
  UnderCredit: 7121,
  OutflowCapExceeded: 7122,
  SlippageExceeded: 7124,
  EscrowFirewall: 7125,
  MemoPageFull: 7126,
  PartialFillDisallowed: 7127,
  ValueOverflow: 7130,
  RelayerMismatch: 7131,
  FreezableMint: 7132,
  EpochMismatch: 7133,
  BadLeafPage: 7134,
  CardReplay: 7135,
  TicketExpired: 7136,
  Unauthorized: 7137,
  PoolPaused: 7138,
  TimelockNotReady: 7139,
  SuiteDisabled: 7140,
  BadImtWitness: 7141,
  BadMemoPage: 7142,
  CardReclaimTooEarly: 7143,
  TimelockExpired: 7144,
  VaultTvlCapExceeded: 7145,
  CheckpointTooSoon: 7146,
  BadCheckpoint: 7147,
  MissingDepositAttester: 7148,
  ProofStateMismatch: 7149,
} as const;

/** 1,024-Tap Tweaked-SHA-256 WOTS+ Spending Card Constants. */
export const CARD_TREE_HEIGHT = 10;
export const CARD_MAX_TAPS = 1 << CARD_TREE_HEIGHT; // 1,024
export const WOTS_N = 16;
export const WOTS_CHAINS = 35; // 32 message nibbles + 3 checksum nibbles
export const WOTS_SIG_LEN = WOTS_CHAINS * WOTS_N; // 560 B
export const CARD_PROOF_LEN = 16 + WOTS_SIG_LEN + CARD_TREE_HEIGHT * 32; // 896 B
export const CARD_RECLAIM_SIG_LEN = 16 + WOTS_SIG_LEN; // 576 B

export const FVK_BYTES_LEN = 192;
export const IVK_BYTES_LEN = 128;

export const ADDRESS_PAYLOAD_VERSION = 0x01;
export const HRP_ADDRESS_COMPACT = "aud";
export const HRP_ADDRESS_FULL = "audpq";
export const HRP_BEARER = "audb";
export const HRP_FVK = "audfvk";
export const HRP_IVK = "audivk";
/** Scoped Single-Transaction View Key (`audtx1…`, BIP-350 Bech32m) — proves 1 payment with zero balance or other-TX leakage. */
export const HRP_TX_VIEW = "audtx";

export const TX_VIEW_FLAGS = {
  CLUSTER_MASK: 0x03,
  HAS_INV_REF: 0x04,
  HAS_TX_SIG: 0x08,
  HAS_CUSTOM_PID: 0x10,
} as const;

export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111";
export const SYSVAR_CLOCK_ID = "SysvarC1ock11111111111111111111111111111111";
export const SYSVAR_OWNER_ID = "Sysvar1111111111111111111111111111111111111";
export const COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111";
/**
 * Accounts Solana never lets a transaction write (its native programs and sysvars): marking one writable
 * has no effect, and a program sees it as read-only. Same list as the validator's reserved account keys.
 */
export const RESERVED_ACCOUNT_KEYS: ReadonlySet<string> = new Set([
  "AddressLookupTab1e1111111111111111111111111",
  "BPFLoader2111111111111111111111111111111111",
  "BPFLoader1111111111111111111111111111111111",
  "BPFLoaderUpgradeab1e11111111111111111111111",
  "ComputeBudget111111111111111111111111111111",
  "Config1111111111111111111111111111111111111",
  "Ed25519SigVerify111111111111111111111111111",
  "Feature111111111111111111111111111111111111",
  "LoaderV411111111111111111111111111111111111",
  "KeccakSecp256k11111111111111111111111111111",
  "Secp256r1SigVerify1111111111111111111111111",
  "StakeConfig11111111111111111111111111111111",
  "Stake11111111111111111111111111111111111111",
  "11111111111111111111111111111111",
  "Vote111111111111111111111111111111111111111",
  "ZkE1Gama1Proof11111111111111111111111111111",
  "ZkTokenProof1111111111111111111111111111111",
  "SysvarC1ock11111111111111111111111111111111",
  "SysvarEpochRewards1111111111111111111111111",
  "SysvarEpochSchedu1e111111111111111111111111",
  "SysvarFees111111111111111111111111111111111",
  "Sysvar1nstructions1111111111111111111111111",
  "SysvarLastRestartS1ot1111111111111111111111",
  "SysvarRecentB1ockHashes11111111111111111111",
  "SysvarRent111111111111111111111111111111111",
  "SysvarRewards111111111111111111111111111111",
  "SysvarS1otHashes111111111111111111111111111",
  "SysvarS1otHistory11111111111111111111111111",
  "SysvarStakeHistory1111111111111111111111111",
  "NativeLoader1111111111111111111111111111111",
  "Sysvar1111111111111111111111111111111111111",
]);
export const ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const WSOL_MINT = "So11111111111111111111111111111111111111112";
export const USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const USDC_MINT_DEVNET = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

/**
 * AMM labels excluded from Jupiter CPI calls when quoting routes executed inside `0x05`/`0x0E`/`0x12`. `Manifest` wants
 * the user account writable, which the Card or escrow address never is, and `Kipseli` refuses a program address as user.
 */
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
  "Manifest",
  "Kipseli",
] as const;

/** Empirically verified Compute Unit limits per instruction (`0x01..=0x16`, incl. worst-case Depth-30 IMT!). */
export const CU_LIMITS = {
  INIT_EPOCH: 90_000,
  REGISTER_VAULT: 80_000,
  DEPOSIT: 120_000,
  INIT_PAGE: 30_000,
  HISTORY_CATCH_UP: 60_000,
  UPLOAD_CHUNK: 20_000,
  SPEND_UNION: 1_380_000,
  START_RESUMABLE: 1_300_000,
  FINISH_RESUMABLE: 950_000,
  PIN_CHECKPOINT: 25_000,
  EXEC_ESCROW_MAX: 1_400_000,
  OPEN_TICKET: 1_390_000,
  SETTLE_TICKET_MAX: 1_400_000,
  REGISTER_STEALTH_DIR: 40_000,
  INIT_CARD: 60_000,
  CARD_PAY: 90_000,
  CARD_RECLAIM: 90_000,
  CARD_SWAP_BASE: 120_000,
  CARD_SWAP_RESHLD: 180_000,
} as const;
