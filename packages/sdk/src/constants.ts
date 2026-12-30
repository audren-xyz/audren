/**
 * Audren Protocol Constants & Wire Single Source of Truth (`PROTOCOL_VERSION = 2`).
 * Matches `crates/audren-core/src/lib.rs` byte-for-byte.
 */

export const PROTOCOL_VERSION = 2;
export const PROTOCOL_VERSION_STR = "2.0.0";
export const DEFAULT_PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";

/**
 * Genesis hashes (`getGenesisHash`, base58) of Solana's public clusters. A pool stores the one of its cluster, and Spending
 * Cards and directory entries are bound to it, so nothing signed on one cluster is valid on another. `clusterId` gives the bytes.
 */
export const CLUSTER_ID_MAINNET = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
export const CLUSTER_ID_DEVNET = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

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
 * 64-shard, depth-30 SHA-256 indexed nullifier tree (no rent per spend). Each shard holds `2^30 - 1` nullifiers besides its
 * sentinel leaf, more than an epoch has notes. `imtShardOf` names the shard of a nullifier.
 */
export const IMT_DEPTH = 30;
export const IMT_SHARDS = 64;
export const IMT_MAX_LEAVES_PER_SHARD = 1 << IMT_DEPTH;
/** Tree roots and claimed nullifiers a shard remembers. A witness stays usable while up to `IMT_RING - 1` other spends land in its shard, less the nullifiers that already waited there when it was made. */
export const IMT_RING = 32;
/** Fixed part of a nullifier witness, before its siblings. */
export const IMT_WITNESS_HDR = 76;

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
export const CANONICAL_WASM_BYTES = 654_245;
export const CANONICAL_WASM_SHA256 = "e7fc2efa6d02c98bcc2519505ff62aa55754133ba18d3c467cc9d41d44fe6043";
export const CANONICAL_PROVING_KEY_BYTES = 0;

/** Canonical 19 PDA seeds (`audren2_*`, 100% disjoint). */
export const SEEDS = {
  CFG: "audren2_cfg",
  POOL: "audren2_masp",
  HIST: "audren2_hist",
  CKPT: "audren2_ckpt",
  IMT: "audren2_imt",
  VAULT: "audren2_avlt",
  VAULT_AUTH: "audren2_vauth",
  VAULT_ATA: "audren2_vata",
  LEAF_PAGE: "audren2_leaf",
  NF_PAGE: "audren2_nfp",
  MEMO_PAGE: "audren2_memo",
  CT_PAGE: "audren2_ct",
  STEALTH_DIR: "audren2_sdir",
  PROOF_BUF: "audren2_pbuf",
  PROOF_STATE: "audren2_pstate",
  ESCROW_AUTH: "audren2_esca",
  DEFI_TICKET: "audren2_dtkt",
  CARD: "audren2_crd",
  CARD_ATA: "audren2_crda",
} as const;

/** Canonical 16 8-byte account magics (`AUDR*`). */
export const MAGIC = {
  CFG: "AUDRCFG2",
  IMT: "AUDRIMT2",
  POOL: "AUDRMSP2",
  HIST: "AUDRHST2",
  CKPT: "AUDRCKP2",
  PROOF_STATE: "AUDRPST2",
  LEAF: "AUDRLFP2",
  NF_PAGE: "AUDRNFP2",
  CARD: "AUDRCRD2",
  CARD_CLOSED: "AUDRCDC2",
  TKT: "AUDRTKT2",
  VAULT: "AUDRVLT2",
  DIR: "AUDRSDR2",
  CTP: "AUDRCTP2",
  CMP: "AUDRMEM2",
  PRF: "AUDRPBF2",
} as const;

export const POOL_CONFIG_SIZE = 288;
/** On-chain rolling SHA-256 history authentication fields in `PoolConfig[176..249]`. */
export const POOL_CFG_MEMO_HEAD_OFF = 176;
export const POOL_CFG_CT_HEAD_OFF = 208;
export const POOL_CFG_AUTH_MEMO_COUNT_OFF = 240;
export const POOL_CFG_AUTH_CT_COUNT_OFF = 244;
export const POOL_CFG_AUTH_VERSION_OFF = 248;
export const POOL_CFG_AUTH_VERSION_V1 = 1;
/** `PoolConfig[256..288]`: genesis hash of the cluster the pool is on. */
export const POOL_CFG_CLUSTER_ID_OFF = 256;
export const DOM_MEMO_CHAIN = "AUDREN-MEMO-V1|";
export const DOM_MAIL_CHAIN = "AUDREN-MAIL-V1|";
export const IMT_FRONTIER_OFF = 64;
export const IMT_ROOTS_OFF = IMT_FRONTIER_OFF + IMT_DEPTH * 32; // 1,024
export const IMT_LOG_OFF = IMT_ROOTS_OFF + IMT_RING * 32; // 2,048
export const IMT_SHARD_SIZE = IMT_LOG_OFF + IMT_RING * 32; // 3,072 B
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

/** `StealthDir[72]`: `KEM_MODE_XWING` while the entry can be paid, `DIR_REVOKED` for good once its owner switched it off. */
export const DIR_REVOKED = 0;
/** Ed25519 signature of the Solana owner over the directory text. The program only stores it; every payer checks it. */
export const STEALTH_DIR_SIG_OFF = 80;
export const STEALTH_DIR_HDR = STEALTH_DIR_SIG_OFF + 64; // 144
export const STEALTH_DIR_SIZE = STEALTH_DIR_HDR + XWING_PK_LEN; // 1,360 B

export const CT_PAGE_HDR = 48;
export const CT_PAGE_SIZE = 9_600;
export const CT_REC_HDR = 12;
export const CT_REC_TOTAL = CT_REC_HDR + STEALTH_XWING_MAIL_LEN; // 1,178 B
export const CT_PAGE_CAP = 8; // floor((9,600 - 48) / 1,178) = 8

export const ASSET_VAULT_SIZE = 288;
/** `AssetVault[27]`: which attempt of `deriveAssetId` this vault uses. Above 0 only when a colliding mint took the ones before. */
export const VAULT_ATTEMPT_OFF = 27;
export const MAX_ASSET_ID_ATTEMPT = 3;
/** Encrypted Card number, so that the owner finds the Card again with only the wallet seed. */
export const CARD_HINT_LEN = 16;
export const CARD_ACCOUNT_SIZE = 288 + CARD_HINT_LEN; // 304 B
export const CARD_TOMBSTONE_SIZE = 16;
export const DEFI_TICKET_SALT_OFF = 480;
export const DEFI_TICKET_CANCEL_HASH_OFF = 512;
export const DEFI_TICKET_SIZE = 544;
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

/** Canonical production instruction tags (`0x01..=0x17`, fail-closed). */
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
  FoldNullifiers: 0x17,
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

/** Canonical program error codes (`7101..=7151`). */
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
  DirectoryEntryFinal: 7150,
  NullifierQueueFull: 7151,
} as const;

/** 1,024-Tap Tweaked-SHA-256 WOTS+ Spending Card Constants. */
export const CARD_TREE_HEIGHT = 10;
export const CARD_MAX_TAPS = 1 << CARD_TREE_HEIGHT; // 1,024
export const WOTS_N = 16;
export const WOTS_CHAINS = 35; // 32 message nibbles + 3 checksum nibbles
export const WOTS_SIG_LEN = WOTS_CHAINS * WOTS_N; // 560 B
export const CARD_PROOF_LEN = 16 + WOTS_SIG_LEN + CARD_TREE_HEIGHT * 32; // 896 B
export const CARD_RECLAIM_SIG_LEN = 16 + WOTS_SIG_LEN; // 576 B
/** Data length of `0x11` mode 2, which sweeps SOL from a closed Card to its `reclaim_dest`. */
export const CARD_SWEEP_CLOSED_LEN = 188;

export const FVK_BYTES_LEN = 192;
export const IVK_BYTES_LEN = 128;

/** First payload byte of every Audren Bech32m string. */
export const ADDRESS_PAYLOAD_VERSION = 0x02;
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

/**
 * Compute unit limits per instruction, measured with the worst-case depth-30 nullifier tree. `FOLD_NULLIFIERS` is for each
 * witness in the instruction.
 */
export const CU_LIMITS = {
  INIT_EPOCH: 90_000,
  REGISTER_VAULT: 80_000,
  DEPOSIT: 120_000,
  INIT_PAGE: 30_000,
  FOLD_NULLIFIERS: 25_000,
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
