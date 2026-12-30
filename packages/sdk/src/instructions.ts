/**
 * Canonical Solana Instruction Builders (`0x01..=0x17`), Fiat-Shamir `domain_ctx` Helpers,
 * and Adaptive `4 kB / 8 kB / 12 kB` Proof Upload Chunk Planner.
 *
 * Matches `crates/audren-client/src/ix.rs` and `program/src/` byte-for-byte.
 */

import {
  ASSET_KIND,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  DEFAULT_PROGRAM_ID,
  DEP_FLAGS,
  DIR_REVOKED,
  EXEC_EXT_FLAGS,
  EXEC_FLAGS,
  FINISH_FLAGS,
  IMT_RING,
  IMT_WITNESS_HDR,
  IX_TAG,
  KB_P,
  KEM_MODE_XWING,
  MAX_TIMELOCK_SLOTS,
  MIN_TIMELOCK_SLOTS,
  MLKEM768_EK_LEN,
  PROOF_ASM_CAP,
  SLOTS_PER_DAY,
  SPEND_EXT_FLAGS,
  SPEND_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TKT_FLAGS,
  TOKEN_2022_PROGRAM_ID,
  XWING_PK_LEN,
  RESERVED_ACCOUNT_KEYS,
} from "./constants.js";
import { computeCardConfigHash, type PqSpendingCard } from "./card.js";
import { verifyDirectoryEntry, type DirectoryKeys } from "./directory.js";
import { checkCardPayment, checkCardSwap, checkPoolSwap, checkProofStateTtl, checkRouterCount } from "./internal.js";
import {
  assetVaultPda,
  base58Encode,
  cardAtaPda,
  cardPda,
  checkpointRingPda,
  clusterId,
  concatBytes,
  ctPagePda,
  defiTicketPda,
  deriveAssetId,
  escrowAuthPda,
  imtShardOf,
  imtShardPda,
  isByteArray,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  poolConfigPda,
  programDataPda,
  proofBufPda,
  proofStatePda,
  pubkeyBytes,
  rootHistPda,
  sha256Slices,
  stealthDirPda,
  u16le,
  u32le,
  u64le,
  utf8,
  vaultAtaPda,
  vaultAuthPda,
  type AssetRef,
  type ClusterRef,
  type PdaResult,
} from "./pda.js";
import { digestToBytes, type AssetIdKb, type DigestKb } from "./poseidon2.js";
import { isValidMlKem768PublicKey } from "./xwing.js";
import type { AccountMeta, SolanaInstruction } from "./solana-tx.js";
import { imtWitnessLen, type ImtClient } from "./trees.js";
import { hashDefiRecBundle } from "./xwing.js";

const ZERO32 = new Uint8Array(32);

function bytes32(value: Uint8Array, name: string): Uint8Array {
  if (!isByteArray(value, 32)) throw new RangeError(`${name} must be 32 bytes`);
  return value;
}

function assertCancelHash(hash: Uint8Array): Uint8Array {
  if (bytes32(hash, "cancelHash").every((b) => b === 0)) {
    throw new RangeError("cancelHash must not be zero: without it nobody could cancel the swap. Make it with ticketCancelHash.");
  }
  return hash;
}

/** The kind and id of a token as the instructions need them. */
function resolveAsset(asset: AssetRef, tokenProg: string | undefined): { assetKind: number; assetId: AssetIdKb } {
  const assetId = deriveAssetId(asset.mint, asset.decimals, asset.attempt);
  if (asset.mint === SYSTEM_PROGRAM_ID) return { assetKind: ASSET_KIND.NATIVE_SOL, assetId };
  if (tokenProg === SPL_TOKEN_PROGRAM_ID) return { assetKind: ASSET_KIND.SPL_TOKEN, assetId };
  if (tokenProg === TOKEN_2022_PROGRAM_ID) return { assetKind: ASSET_KIND.TOKEN_2022, assetId };
  throw new RangeError("tokenProg must be the owner of the mint account: the SPL Token or the Token-2022 program");
}

/** Compute exact `0x10 AdminControl` timelock action hash: `SHA256("AUDR-TL|" || epoch_le || sub_payload)`. */
export function computeTimelockHash(epoch: number, subPayload: Uint8Array): Uint8Array {
  return sha256Slices(utf8("AUDR-TL|"), u32le(epoch), subPayload);
}

/**
 * The router account keys and one writable flag per account, as the program hashes them.
 *
 * The program hashes each router account with the writable flag it has at run time, and Solana makes
 * an account that is writable in any position writable in every position. A repeated account is
 * therefore hashed as writable in all its occurrences here too, and a native program or sysvar
 * (`RESERVED_ACCOUNT_KEYS`) as read-only even if the route marks it writable. Flags that depend on the rest of the
 * transaction (an account the outer instruction marks writable, the CPI authority that must stay
 * read-only) cannot be known here: pass accounts through `normalizeRouterAccountsForHash` first, and
 * put those same normalised accounts in the instruction.
 */
function routerAccountKeysAndFlags(routerAccs: readonly AccountMeta[]): { keys: Uint8Array; flags: Uint8Array } {
  const keys = new Uint8Array(routerAccs.length * 32);
  const flags = new Uint8Array(routerAccs.length);
  const writableSomewhere = new Set<string>();
  for (const a of routerAccs) if (a.isWritable && !RESERVED_ACCOUNT_KEYS.has(a.pubkey)) writableSomewhere.add(a.pubkey);
  for (let i = 0; i < routerAccs.length; i++) {
    keys.set(pubkeyBytes(routerAccs[i].pubkey), i * 32);
    flags[i] = writableSomewhere.has(routerAccs[i].pubkey) ? 1 : 0;
  }
  return { keys, flags };
}

/**
 * Compute `(routerIxHash, routerAccsHash)` for `0x0D/0x0E` and `0x12 CardSwap`. Pass the accounts through
 * `normalizeRouterAccountsForHash` first, and put those same normalised accounts in the instruction.
 */
export function hashRouterSpec(
  routerIxData: Uint8Array,
  routerAccs: readonly AccountMeta[],
): { routerIxHash: Uint8Array; routerAccsHash: Uint8Array } {
  const { keys, flags } = routerAccountKeysAndFlags(routerAccs);
  return { routerIxHash: sha256Slices(routerIxData), routerAccsHash: sha256Slices(keys, flags) };
}

/** `"VUS|" || valid_until_slot_le`, which the program appends to a proof's context when the user sets an expiry slot. */
function validUntilParts(validUntilSlot: bigint | undefined): Uint8Array[] {
  return validUntilSlot === undefined ? [] : [utf8("VUS|"), u64le(validUntilSlot)];
}

const WHAT_IS_NEEDED = {
  feeDest: "feeDest is missing: a fee above 0 needs the account it is paid to. Pass `feeDest` of the gateway's quote.",
  recipient: "recipient is missing: a pubAmount above 0 needs the account it is paid to. Pass a wallet address for SOL, a token account otherwise.",
  assetVault: "assetVault is missing: a public amount or a fee is paid out of the token's vault. Pass `assetVaultPda(programId, epoch, assetId).address`.",
} as const;

/** An account that is optional only while its amount is 0. A proof over a missing one would be refused by the program. */
function needed(name: keyof typeof WHAT_IS_NEEDED, address: string | undefined): string {
  if (!address) throw new Error(WHAT_IS_NEEDED[name]);
  return address;
}

/** Compute `0x04 SpendMasp` & `0x13 StartResumableSpend` 32-byte Fiat-Shamir `domain_ctx` matching `program/src/spend.rs` byte-for-byte. */
export function computeSpendCtx(params: {
  programId?: string;
  epoch: number;
  suiteId: number;
  flags: number;
  targetSeq: number;
  pubAmount: bigint;
  relayerFee: bigint;
  recipient?: string;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  assetVault?: string;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
  bobXwing?: Uint8Array;
  boundRelayer?: string;
  /** Optional user-set on-chain proof expiry slot (`SPEND_EXT_FLAGS.HAS_VALID_UNTIL = 0x20`). */
  validUntilSlot?: bigint;
}): Uint8Array {
  if (params.bobCh55 && params.bobXwing) {
    throw new Error("A payment cannot carry both bobCh55 and bobXwing. Use bobXwing for the first payment to a person, bobCh55 for later ones.");
  }
  const pid = pubkeyBytes(params.programId ?? DEFAULT_PROGRAM_ID);
  const pubTotal = params.pubAmount + params.relayerFee;
  const recipK = params.pubAmount > 0n ? pubkeyBytes(needed("recipient", params.recipient)) : ZERO32;
  const feeK = params.relayerFee > 0n ? pubkeyBytes(needed("feeDest", params.feeDest)) : ZERO32;
  const vaultK = pubTotal > 0n ? pubkeyBytes(needed("assetVault", params.assetVault)) : ZERO32;
  const sbHash = params.sb55 ? sha256Slices(params.sb55.viewTag, params.sb55.backup55) : ZERO32;
  const bobMailHash = params.bobCh55
    ? sha256Slices(utf8("CH|"), params.bobCh55.viewTag, params.bobCh55.memo55)
    : params.bobXwing
      ? sha256Slices(utf8("XW|"), params.bobXwing)
      : ZERO32;
  const boundK = params.boundRelayer ? pubkeyBytes(params.boundRelayer) : ZERO32;
  const semanticFlags = params.flags & ~(SPEND_FLAGS.PROOF_IN_ACC | SPEND_FLAGS.AUTO_CLOSE_PROOF);
  return sha256Slices(
    utf8("AUDR-SPEND-CTX|"),
    pid,
    u32le(params.epoch),
    new Uint8Array([params.suiteId & 0xff, semanticFlags & 0xff]),
    u32le(params.targetSeq),
    u64le(params.pubAmount),
    u64le(params.relayerFee),
    recipK,
    feeK,
    vaultK,
    sbHash,
    bobMailHash,
    boundK,
    ...validUntilParts(params.validUntilSlot),
  );
}

/** Compute `0x05 ExecViaEscrowMasp` 32-byte Fiat-Shamir `domain_ctx` matching `program/src/defi.rs`. */
export function computeDefiCtx(params: {
  programId?: string;
  epoch: number;
  suiteId: number;
  flags: number;
  targetSeq: number;
  swapInAmount: bigint;
  relayerFee: bigint;
  minOut: bigint;
  srcVault: string;
  dstVault: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  recBundle: Uint8Array;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  routerProg: string;
  routerIxData: Uint8Array;
  routerAccs: readonly AccountMeta[];
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  boundRelayer?: string;
  /** Optional user-set on-chain proof expiry slot (`EXEC_EXT_FLAGS.HAS_VALID_UNTIL = 0x02`). */
  validUntilSlot?: bigint;
  escrowSalt: Uint8Array;
}): Uint8Array {
  checkPoolSwap({ ...params, nRouter: params.routerAccs.length });
  const pid = pubkeyBytes(params.programId ?? DEFAULT_PROGRAM_ID);
  const feeK = params.relayerFee > 0n ? pubkeyBytes(needed("feeDest", params.feeDest)) : ZERO32;
  const sbHash = params.sb55 ? sha256Slices(params.sb55.viewTag, params.sb55.backup55) : ZERO32;
  const recHash = hashDefiRecBundle(params.recBundle);
  const rIxHash = sha256Slices(params.routerIxData);
  const { keys, flags } = routerAccountKeysAndFlags(params.routerAccs);
  const boundK = params.boundRelayer ? pubkeyBytes(params.boundRelayer) : ZERO32;
  const semanticFlags =
    params.flags & ~(EXEC_FLAGS.PROOF_IN_ACC | EXEC_FLAGS.AUTO_CLOSE_PROOF | EXEC_FLAGS.MEMO_PAGE2);
  return sha256Slices(
    utf8("AUDR-DEFI-CTX|"),
    pid,
    u32le(params.epoch),
    new Uint8Array([params.suiteId & 0xff, semanticFlags & 0xff, params.routerAccs.length & 0xff]),
    u32le(params.targetSeq),
    u64le(params.swapInAmount),
    u64le(params.relayerFee),
    u64le(params.minOut),
    pubkeyBytes(params.srcVault),
    pubkeyBytes(params.dstVault),
    pubkeyBytes(params.escrowSrcAta),
    pubkeyBytes(params.escrowDstAta),
    recHash,
    feeK,
    pubkeyBytes(params.routerProg),
    rIxHash,
    keys,
    flags,
    sbHash,
    boundK,
    ...validUntilParts(params.validUntilSlot),
    bytes32(params.escrowSalt, "escrowSalt"),
  );
}

/** Compute `0x0D OpenDefiEscrow` 32-byte Fiat-Shamir `domain_ctx` matching `program/src/defi.rs`. */
export function computeTicketOpenCtx(params: {
  programId?: string;
  epoch: number;
  suiteId: number;
  flags: number;
  nRouter: number;
  targetSeq: number;
  swapInAmount: bigint;
  relayerFee: bigint;
  minOut: bigint;
  expirySlot: bigint;
  srcVault: string;
  dstVault: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  recBundle: Uint8Array;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  routerProg: string;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  boundRelayer?: string;
  escrowSalt: Uint8Array;
  cancelHash: Uint8Array;
}): Uint8Array {
  checkPoolSwap(params);
  const pid = pubkeyBytes(params.programId ?? DEFAULT_PROGRAM_ID);
  const feeK = params.relayerFee > 0n ? pubkeyBytes(needed("feeDest", params.feeDest)) : ZERO32;
  const sbHash = params.sb55 ? sha256Slices(params.sb55.viewTag, params.sb55.backup55) : ZERO32;
  const recHash = hashDefiRecBundle(params.recBundle);
  const boundK = params.boundRelayer ? pubkeyBytes(params.boundRelayer) : ZERO32;
  const semanticFlags =
    params.flags & ~(TKT_FLAGS.PROOF_IN_ACC | TKT_FLAGS.AUTO_CLOSE_PROOF | TKT_FLAGS.USE_CHECKPOINT);
  return sha256Slices(
    utf8("AUDR-TKT-OPEN|"),
    pid,
    u32le(params.epoch),
    new Uint8Array([params.suiteId & 0xff, semanticFlags & 0xff, params.nRouter & 0xff]),
    u32le(params.targetSeq),
    u64le(params.swapInAmount),
    u64le(params.relayerFee),
    u64le(params.minOut),
    u64le(params.expirySlot),
    pubkeyBytes(params.srcVault),
    pubkeyBytes(params.dstVault),
    pubkeyBytes(params.escrowSrcAta),
    pubkeyBytes(params.escrowDstAta),
    recHash,
    feeK,
    pubkeyBytes(params.routerProg),
    params.routerIxHash,
    params.routerAccsHash,
    sbHash,
    boundK,
    bytes32(params.escrowSalt, "escrowSalt"),
    assertCancelHash(params.cancelHash),
  );
}

/** Maximum payload carried in the initial `0x09 WriteProofChunk` (10,240 B Solana alloc ceiling minus 48 B `ProofBuf` header). */
const MAX_FIRST_PROOF_CHUNK_BYTES = 10_240 - 48;
/** Maximum realloc growth per subsequent `0x09 WriteProofChunk` (`program/src/lib.rs`). */
const MAX_SUBSEQUENT_PROOF_CHUNK_BYTES = 10_240;

/**
 * Adaptive proof chunking planner for `4 kB` (today), `8 kB` (`SIMD-0742`), and `12 kB` Solana transactions.
 * If `proof.length <= maxInlineBytes`, returns `{ chunks: [], inlineTail: proof }` -> true 1-TX inline execution!
 */
export function planProofChunks(
  proof: Uint8Array,
  maxChunkBytes: number,
  maxInlineBytes: number,
): { chunks: Array<{ offset: number; data: Uint8Array }>; inlineTail: Uint8Array } {
  if (!Number.isInteger(maxInlineBytes) || maxInlineBytes < 0) {
    throw new RangeError(`maxInlineBytes must be a non-negative integer (got ${maxInlineBytes})`);
  }
  if (proof.length <= maxInlineBytes) {
    return { chunks: [], inlineTail: proof.slice() };
  }
  if (!Number.isInteger(maxChunkBytes) || maxChunkBytes < 1) {
    throw new RangeError(`maxChunkBytes must be a positive integer when buffering proof chunks (got ${maxChunkBytes})`);
  }
  const tailLen = Math.min(proof.length, maxInlineBytes);
  const bufLen = proof.length - tailLen;
  if (bufLen > PROOF_ASM_CAP) {
    throw new RangeError(`Buffered proof length (${bufLen} B) exceeds on-chain PROOF_ASM_CAP (${PROOF_ASM_CAP} B)`);
  }
  const chunks: Array<{ offset: number; data: Uint8Array }> = [];
  let off = 0;
  while (off < bufLen) {
    const cap =
      off === 0
        ? Math.min(maxChunkBytes, MAX_FIRST_PROOF_CHUNK_BYTES)
        : Math.min(maxChunkBytes, MAX_SUBSEQUENT_PROOF_CHUNK_BYTES);
    const end = Math.min(off + cap, bufLen);
    chunks.push({ offset: off, data: proof.slice(off, end) });
    off = end;
  }
  return { chunks, inlineTail: proof.slice(bufLen) };
}

// =============================================================================
// All 23 Canonical Solana Instruction Builders (`0x01 ..= 0x17`)
// =============================================================================

/** `0x01 InitMaspEpoch` (`89 B`) — initializes `MaspPool`, `RootHistory`, `CheckpointRing`, and `PoolConfig`. */
export function ixInitMaspEpoch(params: {
  programId?: string;
  authorityPayer: string;
  epoch: number;
  /** Slots between scheduling and executing a change: `MIN_TIMELOCK_SLOTS` to `MAX_TIMELOCK_SLOTS`. */
  timelockDelaySlots: bigint;
  /** 1 to `SLOTS_PER_DAY`; 60 by default. */
  minCkptIntervalSlots?: bigint;
  /** The account that can pause the pool at once. */
  guardian: string;
  /** The cluster this pool is on. It can never be changed, and every Spending Card is bound to it. */
  cluster: ClusterRef;
}): SolanaInstruction {
  const { timelockDelaySlots, minCkptIntervalSlots = 60n } = params;
  const guardian = pubkeyBytes(params.guardian);
  if (guardian.every((b) => b === 0)) throw new RangeError("guardian is missing: the account that can pause the pool at once");
  if (timelockDelaySlots < MIN_TIMELOCK_SLOTS || timelockDelaySlots > MAX_TIMELOCK_SLOTS) {
    throw new RangeError(`timelockDelaySlots must be ${MIN_TIMELOCK_SLOTS}..=${MAX_TIMELOCK_SLOTS}, got ${timelockDelaySlots}`);
  }
  if (minCkptIntervalSlots < 1n || minCkptIntervalSlots > SLOTS_PER_DAY) {
    throw new RangeError(`minCkptIntervalSlots must be 1..=${SLOTS_PER_DAY}, got ${minCkptIntervalSlots}`);
  }
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const pool = maspPoolPda(pid, params.epoch);
  const hist = rootHistPda(pid, params.epoch);
  const ckpt = checkpointRingPda(pid, params.epoch);
  const cfg = poolConfigPda(pid, params.epoch);
  const authGate = params.epoch === 0 ? programDataPda(pid).address : poolConfigPda(pid, params.epoch - 1).address;
  const data = concatBytes(
    new Uint8Array([IX_TAG.InitMaspEpoch]),
    u32le(params.epoch),
    new Uint8Array([pool.bump, hist.bump, ckpt.bump, cfg.bump]),
    u64le(timelockDelaySlots),
    u64le(minCkptIntervalSlots),
    guardian,
    clusterId(params.cluster),
  );
  return {
    programId: pid,
    keys: [
      { pubkey: params.authorityPayer, isSigner: true, isWritable: true },
      { pubkey: pool.address, isSigner: false, isWritable: true },
      { pubkey: hist.address, isSigner: false, isWritable: true },
      { pubkey: ckpt.address, isSigner: false, isWritable: true },
      { pubkey: cfg.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: authGate, isSigner: false, isWritable: false },
    ],
    data,
  };
}

/**
 * `0x02 RegisterAssetVault` (`84 B`) — permissionless safe-default OR governance custom guard / TVL cap / deposit attester!
 * `findAsset` tells whether a token still needs it, and with which `attempt`.
 */
export function ixRegisterAssetVault(params: {
  programId?: string;
  payerOrAuth: string;
  epoch: number;
  /** The token (`NATIVE_SOL_ASSET` for SOL). `decimals` must be those of its mint account, or the program refuses. */
  asset: AssetRef;
  /** Owner of the mint account. Not used for SOL. */
  tokenProg?: string;
  guardEnabled?: boolean;
  allowFreezable?: boolean;
  minDeposit?: bigint;
  guardMaxOut?: bigint;
  guardMaxSingle?: bigint;
  guardWindowSlots?: bigint;
  vaultTvlCap?: bigint;
  depositAttester?: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const { mint, decimals, attempt = 0 } = params.asset;
  const { assetKind, assetId } = resolveAsset(params.asset, params.tokenProg);
  const isSol = assetKind === ASSET_KIND.NATIVE_SOL;
  const pool = maspPoolPda(pid, params.epoch);
  const cfg = poolConfigPda(pid, params.epoch);
  const vault = assetVaultPda(pid, params.epoch, assetId);
  const vauth = vaultAuthPda(pid, params.epoch, assetId);
  const vata = vaultAtaPda(pid, params.epoch, assetId);
  const attBytes = params.depositAttester ? pubkeyBytes(params.depositAttester) : ZERO32;

  const data = concatBytes(
    new Uint8Array([IX_TAG.RegisterAssetVault]),
    u32le(params.epoch),
    new Uint8Array([
      assetKind,
      vault.bump,
      vauth.bump,
      isSol ? 0 : vata.bump,
      params.guardEnabled ? 1 : 0,
      params.allowFreezable === false ? 0 : 1,
    ]),
    u64le(params.minDeposit ?? 1n),
    u64le(params.guardMaxOut ?? 0n),
    u64le(params.guardMaxSingle ?? 0n),
    u64le(params.guardWindowSlots ?? 0n),
    u64le(params.vaultTvlCap ?? 0n),
    attBytes,
    new Uint8Array([attempt]),
  );
  const keys: AccountMeta[] = [
    { pubkey: params.payerOrAuth, isSigner: true, isWritable: true },
    { pubkey: pool.address, isSigner: false, isWritable: false },
    { pubkey: cfg.address, isSigner: false, isWritable: false },
    { pubkey: vault.address, isSigner: false, isWritable: true },
    { pubkey: vauth.address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (!isSol) {
    keys.push(
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: params.tokenProg!, isSigner: false, isWritable: false },
      { pubkey: vata.address, isSigner: false, isWritable: true },
      // The vaults of the attempts before: the program checks that each belongs to another mint.
      ...Array.from({ length: attempt }, (_, i) => ({
        pubkey: assetVaultPda(pid, params.epoch, deriveAssetId(mint, decimals, i)).address,
        isSigner: false,
        isWritable: false,
      })),
    );
  }
  return { programId: pid, keys, data };
}

/** `0x03 DepositMasp` (Native SOL or SPL/Token-2022, 1-TX today! Optional `55 B` SelfBackup OR `31 B` dynamic DeFi memo, `1,166 B` X-Wing, & `depositAttester`). */
export function ixDepositMasp(params: {
  programId?: string;
  depositor: string;
  epoch: number;
  /** The token as its vault has it (`findAsset`), or `NATIVE_SOL_ASSET`. */
  asset: AssetRef;
  /** Owner of the mint account. Not used for SOL. */
  tokenProg?: string;
  userAta?: string;
  grossAmount: bigint;
  ownerPk: DigestKb;
  rho: DigestKb;
  leafPageId: number;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array; memoPageId: number };
  defiDst?: { defiNonce: Uint8Array; viewTag: Uint8Array; mask16: Uint8Array; memoPageId: number };
  xwingMail?: { mail1166: Uint8Array; ctPageId: number };
  depositAttester?: string;
}): SolanaInstruction {
  if (params.sb55 && params.defiDst) {
    throw new RangeError("ixDepositMasp cannot combine sb55 (0x01) and defiDst (0x04)");
  }
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const { assetKind, assetId } = resolveAsset(params.asset, params.tokenProg);
  const isSol = assetKind === ASSET_KIND.NATIVE_SOL;
  let flags = 0;
  if (params.sb55) flags |= DEP_FLAGS.HAS_SB55;
  if (params.xwingMail) flags |= DEP_FLAGS.HAS_XWING;
  if (params.defiDst) flags |= DEP_FLAGS.HAS_DEFI_DST;

  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.DepositMasp, flags]),
    u64le(params.grossAmount),
    digestToBytes(params.ownerPk),
    digestToBytes(params.rho),
  ];
  if (params.sb55) parts.push(params.sb55.viewTag, params.sb55.backup55);
  if (params.defiDst) {
    if (params.defiDst.defiNonce.length !== 12 || params.defiDst.viewTag.length !== 3 || params.defiDst.mask16.length !== 16) {
      throw new RangeError("ixDepositMasp defiDst requires 12 B defiNonce, 3 B viewTag, and 16 B mask16");
    }
    parts.push(params.defiDst.defiNonce, params.defiDst.viewTag, params.defiDst.mask16);
  }
  if (params.xwingMail) parts.push(params.xwingMail.mail1166);

  const cfgW = Boolean(params.sb55 || params.defiDst || params.xwingMail);
  const keys: AccountMeta[] = [
    { pubkey: params.depositor, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, params.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, params.epoch).address, isSigner: false, isWritable: true },
    { pubkey: poolConfigPda(pid, params.epoch).address, isSigner: false, isWritable: cfgW },
    { pubkey: assetVaultPda(pid, params.epoch, assetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAuthPda(pid, params.epoch, assetId).address, isSigner: false, isWritable: isSol },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (!isSol) {
    keys.push(
      { pubkey: params.userAta!, isSigner: false, isWritable: true },
      { pubkey: vaultAtaPda(pid, params.epoch, assetId).address, isSigner: false, isWritable: true },
      { pubkey: params.asset.mint, isSigner: false, isWritable: false },
      { pubkey: params.tokenProg!, isSigner: false, isWritable: false },
    );
  }
  keys.push({ pubkey: leafPagePda(pid, params.epoch, params.leafPageId).address, isSigner: false, isWritable: true });
  if (params.sb55) {
    keys.push({ pubkey: memoPagePda(pid, params.epoch, params.sb55.memoPageId).address, isSigner: false, isWritable: true });
  } else if (params.defiDst) {
    keys.push({ pubkey: memoPagePda(pid, params.epoch, params.defiDst.memoPageId).address, isSigner: false, isWritable: true });
  }
  if (params.xwingMail) {
    keys.push({ pubkey: ctPagePda(pid, params.epoch, params.xwingMail.ctPageId).address, isSigner: false, isWritable: true });
  }
  if (params.depositAttester && params.depositAttester !== SYSTEM_PROGRAM_ID) {
    keys.push({ pubkey: params.depositAttester, isSigner: true, isWritable: false });
  }
  return { programId: pid, keys, data: concatBytes(...parts) };
}

/**
 * An attested destination vault (`AssetVault.depositAttester`) co-signs every swap that pays into it, after all other
 * accounts. An attested source vault co-signs a leftover note, as the account after that; one signature serves both when
 * it is the same key. The all-zero key means the vault has no attester.
 */
function pushDepositAttesters(keys: AccountMeta[], dstAttester: string | undefined, srcAttester?: string): void {
  for (const attester of new Set([dstAttester, srcAttester])) {
    if (attester && attester !== SYSTEM_PROGRAM_ID) keys.push({ pubkey: attester, isSigner: true, isWritable: false });
  }
}

function assertValidLiveNfCount(liveNfCount: number, ixName: string): number {
  if (!Number.isInteger(liveNfCount) || liveNfCount < 0 || liveNfCount > 0xffff_ffff) {
    throw new RangeError(
      `${ixName} requires a valid non-negative integer liveNfCount (read from MaspPool.nfCount / ledger.nfCount); received ${String(liveNfCount)}.`,
    );
  }
  return liveNfCount;
}

/** `0x04 SpendMasp` (single-TX zero-conjecture `SUITE_1IN_UNION` spend, exit, `55 B` ContactChannel, `1,166 B` X-Wing, optional `CheckpointRing`). */
export function ixSpendMasp(p: {
  programId?: string;
  payer: string;
  epoch: number;
  suiteId: number;
  targetSeq?: number;
  useCheckpoint?: boolean;
  liveNextSeq: number;
  liveNfCount: number;
  nf1: Uint8Array;
  imtWit1: Uint8Array;
  cmChg?: DigestKb;
  cmBob?: DigestKb;
  pubAmount?: bigint;
  relayerFee?: bigint;
  assetKind: number;
  assetId: AssetIdKb;
  mint?: string;
  tokenProg?: string;
  recipient?: string;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
  bobXwing?: Uint8Array;
  memoPage1?: number;
  memoPage2?: number;
  ctPage?: number;
  proofBuf?: { address: string; autoClose: boolean };
  proofInline: Uint8Array;
  boundRelayer?: string;
  validUntilSlot?: bigint;
}): SolanaInstruction {
  if (p.suiteId !== SUITE_1IN_UNION) {
    throw new Error(
      `0x04 SpendMasp only supports SUITE_1IN_UNION (${SUITE_1IN_UNION}); received suiteId=${p.suiteId}. Use ixStartResumableSpend/ixFinishResumableSpend for SUITE_2IN_UNION.`,
    );
  }
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const pubAmount = p.pubAmount ?? 0n;
  const relayerFee = p.relayerFee ?? 0n;
  const hasChg = Boolean(p.cmChg);
  const hasBob = Boolean(p.cmBob);
  const hasSb55 = Boolean(p.sb55);
  const hasBobCh55 = Boolean(p.bobCh55);
  const hasBobXwing = Boolean(p.bobXwing);
  if (hasBobCh55 && hasBobXwing) {
    throw new Error("0x04 SpendMasp cannot set both bobCh55 and bobXwing.");
  }
  if (hasSb55 && !hasChg) {
    throw new Error("0x04 SpendMasp requires cmChg whenever sb55 is provided.");
  }
  if ((hasBobCh55 || hasBobXwing) && !hasBob) {
    throw new Error("0x04 SpendMasp requires cmBob whenever bobCh55 or bobXwing is provided.");
  }
  if (p.memoPage2 !== undefined && !(hasSb55 && hasBobCh55)) {
    throw new Error("0x04 SpendMasp memoPage2 requires both sb55 and bobCh55.");
  }
  if (p.useCheckpoint && (p.targetSeq === undefined || p.targetSeq === 0xffff_ffff)) {
    throw new Error("0x04 SpendMasp useCheckpoint requires an explicit non-sentinel targetSeq.");
  }

  let flags = 0;
  if (p.proofBuf) flags |= SPEND_FLAGS.PROOF_IN_ACC;
  if (hasChg) flags |= SPEND_FLAGS.HAS_CHG;
  if (hasBob) flags |= SPEND_FLAGS.HAS_BOB;
  if (hasSb55) flags |= SPEND_FLAGS.HAS_SB55;
  if (hasBobCh55) flags |= SPEND_FLAGS.HAS_BOB_CH55;
  if (hasBobXwing) flags |= SPEND_FLAGS.HAS_BOB_XWING;
  if (p.proofBuf?.autoClose) flags |= SPEND_FLAGS.AUTO_CLOSE_PROOF;
  if (p.boundRelayer) flags |= SPEND_FLAGS.BOUND_RELAYER;

  let extFlags = 0;
  if (pubAmount > 0n) extFlags |= SPEND_EXT_FLAGS.HAS_PUB_AMOUNT;
  if (relayerFee > 0n) extFlags |= SPEND_EXT_FLAGS.HAS_RELAYER_FEE;
  if (p.targetSeq !== undefined) extFlags |= SPEND_EXT_FLAGS.HAS_TARGET_SEQ;
  if (p.memoPage2 !== undefined) extFlags |= SPEND_EXT_FLAGS.HAS_MEMO_PAGE2;
  if (p.useCheckpoint) extFlags |= SPEND_EXT_FLAGS.USE_CHECKPOINT;
  if (p.validUntilSlot !== undefined) extFlags |= SPEND_EXT_FLAGS.HAS_VALID_UNTIL;

  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.SpendMasp, p.suiteId & 0xff, flags, extFlags]),
    u16le(p.proofInline.length),
    p.nf1,
    u16le(p.imtWit1.length),
  ];
  if (p.targetSeq !== undefined) parts.push(u32le(p.targetSeq));
  if (p.validUntilSlot !== undefined) parts.push(u64le(p.validUntilSlot));
  if (pubAmount > 0n) parts.push(u64le(pubAmount));
  if (relayerFee > 0n) parts.push(u64le(relayerFee));
  if (p.cmChg) parts.push(digestToBytes(p.cmChg));
  if (p.cmBob) parts.push(digestToBytes(p.cmBob));
  parts.push(p.imtWit1);
  parts.push(p.proofInline);
  if (p.sb55) parts.push(p.sb55.viewTag, p.sb55.backup55);
  if (p.bobCh55) parts.push(p.bobCh55.viewTag, p.bobCh55.memo55);
  if (p.bobXwing) parts.push(p.bobXwing);
  if (p.boundRelayer) parts.push(pubkeyBytes(p.boundRelayer));

  const poolW = hasChg || hasBob;
  const cfgW = hasSb55 || hasBobCh55 || hasBobXwing;
  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, p.epoch).address, isSigner: false, isWritable: poolW },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: cfgW },
    { pubkey: imtShardPda(pid, p.epoch, imtShardOf(p.nf1)).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (p.useCheckpoint) {
    keys.push({ pubkey: checkpointRingPda(pid, p.epoch).address, isSigner: false, isWritable: false });
  }
  if (pubAmount + relayerFee > 0n) {
    const isSol = p.assetKind === ASSET_KIND.NATIVE_SOL;
    keys.push(
      { pubkey: assetVaultPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: true },
      { pubkey: vaultAuthPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: isSol },
    );
    if (!isSol) {
      keys.push(
        { pubkey: vaultAtaPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: true },
        { pubkey: p.mint!, isSigner: false, isWritable: false },
        { pubkey: p.tokenProg!, isSigner: false, isWritable: false },
      );
    }
    if (pubAmount > 0n) keys.push({ pubkey: needed("recipient", p.recipient), isSigner: false, isWritable: true });
    if (relayerFee > 0n) keys.push({ pubkey: needed("feeDest", p.feeDest), isSigner: false, isWritable: true });
  }
  if (hasChg || hasBob) {
    const lp1 = p.liveNextSeq >>> 8;
    keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1).address, isSigner: false, isWritable: true });
    if (hasChg && hasBob && (p.liveNextSeq & 255) === 255) {
      keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1 + 1).address, isSigner: false, isWritable: true });
    }
  }
  if (hasSb55 || hasBobCh55) {
    keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage1!).address, isSigner: false, isWritable: true });
    if (p.memoPage2 !== undefined) {
      keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage2).address, isSigner: false, isWritable: true });
    }
  }
  if (hasBobXwing) {
    keys.push({ pubkey: ctPagePda(pid, p.epoch, p.ctPage!).address, isSigner: false, isWritable: true });
  }
  const liveNfCount = assertValidLiveNfCount(p.liveNfCount, "ixSpendMasp");
  const nfp1 = liveNfCount >>> 8;
  keys.push({ pubkey: nfPagePda(pid, p.epoch, nfp1).address, isSigner: false, isWritable: true });
  if (p.proofBuf) {
    keys.push({ pubkey: p.proofBuf.address, isSigner: false, isWritable: p.proofBuf.autoClose });
  }
  return { programId: pid, keys, data: concatBytes(...parts) };
}

/** `0x05 ExecViaEscrowMasp` (zero-dust Private-to-Private DeFi CPI, `SUITE_1IN_UNION`, up to 64 router accounts) */
export function ixExecViaEscrowMasp(p: {
  programId?: string;
  payer: string;
  epoch: number;
  suiteId: number;
  targetSeq: number;
  useCheckpoint?: boolean;
  liveNextSeq: number;
  liveNfCount: number;
  nf1: Uint8Array;
  imtWit1: Uint8Array;
  cmChg?: DigestKb;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  swapInAmount: bigint;
  relayerFee: bigint;
  minOut: bigint;
  refundLeftover: boolean;
  srcAssetId: AssetIdKb;
  srcMint: string;
  srcMintWritable?: boolean;
  srcTokProg: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  dstAssetId: AssetIdKb;
  dstMint: string;
  dstMintWritable?: boolean;
  dstTokProg: string;
  routerProg: string;
  routerAccs: readonly AccountMeta[];
  routerIxData: Uint8Array;
  recBundle: Uint8Array;
  /** `deriveEscrowSalt`: keeps the escrow address unguessable until the swap is sent. */
  escrowSalt: Uint8Array;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  memoPage1: number;
  memoPage2?: number;
  proofBuf?: { address: string; autoClose: boolean };
  proofInline: Uint8Array;
  boundRelayer?: string;
  validUntilSlot?: bigint;
  /** `depositAttester` of the destination vault. Required, with its signature, when that vault has one (else `7148`). */
  dstDepositAttester?: string;
  /** `depositAttester` of the source vault. Needed, with its signature, only when that vault has one and the swap may leave input over (else `7148`). */
  srcDepositAttester?: string;
}): SolanaInstruction {
  if (p.suiteId !== SUITE_1IN_UNION) {
    throw new Error(`0x05 ExecViaEscrowMasp only supports SUITE_1IN_UNION (${SUITE_1IN_UNION}); received suiteId=${p.suiteId}.`);
  }
  if (p.sb55 && !p.cmChg) {
    throw new Error("0x05 ExecViaEscrowMasp requires cmChg whenever sb55 is provided.");
  }
  if (p.useCheckpoint && p.targetSeq === 0xffff_ffff) {
    throw new Error("0x05 ExecViaEscrowMasp useCheckpoint requires an explicit non-sentinel targetSeq.");
  }
  checkPoolSwap({ ...p, nRouter: p.routerAccs.length });
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const escAuth = escrowAuthPda(pid, p.epoch, p.nf1, p.escrowSalt);
  let flags = EXEC_FLAGS.PRIVATE_OUT;
  if (p.proofBuf) flags |= EXEC_FLAGS.PROOF_IN_ACC;
  if (p.cmChg) flags |= EXEC_FLAGS.HAS_CHG;
  if (p.sb55) flags |= EXEC_FLAGS.HAS_SB55;
  if (p.proofBuf?.autoClose) flags |= EXEC_FLAGS.AUTO_CLOSE_PROOF;
  if (p.boundRelayer) flags |= EXEC_FLAGS.BOUND_RELAYER;
  if (p.refundLeftover) flags |= EXEC_FLAGS.REFUND_LEFTOVER;
  if (p.memoPage2 !== undefined) flags |= EXEC_FLAGS.MEMO_PAGE2;
  let extFlags = 0;
  if (p.useCheckpoint) extFlags |= EXEC_EXT_FLAGS.USE_CHECKPOINT;
  if (p.validUntilSlot !== undefined) extFlags |= EXEC_EXT_FLAGS.HAS_VALID_UNTIL;

  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.ExecViaEscrowMasp, p.suiteId & 0xff, flags, extFlags, escAuth.bump, p.routerAccs.length & 0xff]),
    u64le(p.swapInAmount),
    u64le(p.relayerFee),
    u64le(p.minOut),
    u16le(p.routerIxData.length),
    u16le(p.proofInline.length),
    u32le(p.targetSeq),
    p.nf1,
    u16le(p.imtWit1.length),
    p.escrowSalt,
  ];
  if (p.cmChg) parts.push(digestToBytes(p.cmChg));
  parts.push(p.recBundle, p.imtWit1);
  parts.push(p.routerIxData, p.proofInline);
  if (p.sb55) parts.push(p.sb55.viewTag, p.sb55.backup55);
  if (p.boundRelayer) parts.push(pubkeyBytes(p.boundRelayer));
  if (p.validUntilSlot !== undefined) parts.push(u64le(p.validUntilSlot));

  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: imtShardPda(pid, p.epoch, imtShardOf(p.nf1)).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: assetVaultPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAuthPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: false },
    { pubkey: vaultAtaPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: p.srcMint, isSigner: false, isWritable: p.srcMintWritable ?? (p.srcTokProg === TOKEN_2022_PROGRAM_ID) },
    { pubkey: p.srcTokProg, isSigner: false, isWritable: false },
    { pubkey: escAuth.address, isSigner: false, isWritable: false },
    { pubkey: p.escrowSrcAta, isSigner: false, isWritable: true },
    { pubkey: p.escrowDstAta, isSigner: false, isWritable: true },
    { pubkey: p.dstMint, isSigner: false, isWritable: p.dstMintWritable ?? (p.dstTokProg === TOKEN_2022_PROGRAM_ID) },
    { pubkey: p.dstTokProg, isSigner: false, isWritable: false },
    { pubkey: p.routerProg, isSigner: false, isWritable: false },
    ...p.routerAccs,
  ];
  if (p.useCheckpoint) {
    keys.push({ pubkey: checkpointRingPda(pid, p.epoch).address, isSigner: false, isWritable: false });
  }
  if (p.relayerFee > 0n) keys.push({ pubkey: needed("feeDest", p.feeDest), isSigner: false, isWritable: true });
  keys.push(
    { pubkey: assetVaultPda(pid, p.epoch, p.dstAssetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAtaPda(pid, p.epoch, p.dstAssetId).address, isSigner: false, isWritable: true },
  );
  const lp1 = p.liveNextSeq >>> 8;
  keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1).address, isSigner: false, isWritable: true });
  const maxOutputs = 1 + (p.cmChg ? 1 : 0) + (p.refundLeftover ? 1 : 0);
  if ((p.liveNextSeq & 255) + maxOutputs > 256) {
    keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1 + 1).address, isSigner: false, isWritable: true });
  }
  keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage1).address, isSigner: false, isWritable: true });
  if (p.memoPage2 !== undefined) {
    keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage2).address, isSigner: false, isWritable: true });
  }
  const liveNfCount = assertValidLiveNfCount(p.liveNfCount, "ixExecViaEscrowMasp");
  const nfp1 = liveNfCount >>> 8;
  keys.push({ pubkey: nfPagePda(pid, p.epoch, nfp1).address, isSigner: false, isWritable: true });
  if (p.proofBuf) {
    keys.push({ pubkey: p.proofBuf.address, isSigner: false, isWritable: p.proofBuf.autoClose });
  }
  pushDepositAttesters(keys, p.dstDepositAttester, p.srcDepositAttester);
  return { programId: pid, keys, data: concatBytes(...parts) };
}

/**
 * `0x06 RegisterStealthDir` (`1,315 B`) — registers the receiving keys of the Solana wallet `owner`. The keys are final:
 * registering again with the same ones only replaces the signature, and other keys are refused (`7150`).
 *
 * `signature` is that wallet's signature of `directoryText`. The program stores it unchecked, and payers refuse an entry whose
 * signature is wrong, so this throws instead of returning an instruction with a wrong one. A hardware wallet that signs
 * messages in its own envelope gives such a signature; the `audpq1…` address needs no entry.
 */
export function ixRegisterStealthDir(params: DirectoryKeys & { signature: Uint8Array }): SolanaInstruction {
  if (params.xwingPk.length !== XWING_PK_LEN) throw new RangeError(`Expected ${XWING_PK_LEN} B xwingPk`);
  if (params.ownerPk.length !== 8) throw new RangeError("Expected 8-limb canonical ownerPk");
  let ownerNonZero = 0;
  for (let i = 0; i < 8; i++) {
    const limb = params.ownerPk[i] >>> 0;
    if (limb >= KB_P) throw new RangeError(`Non-canonical ownerPk limb at index ${i}`);
    ownerNonZero |= limb;
  }
  if (ownerNonZero === 0) throw new RangeError("ownerPk must not be all-zero");
  if (!isValidMlKem768PublicKey(params.xwingPk.subarray(0, MLKEM768_EK_LEN))) {
    throw new RangeError("Invalid ML-KEM-768 encapsulation key (failed FIPS 203 §7.2 EncapsulationKeyCheck)");
  }
  let xwingNonZero = 0;
  for (let i = 0; i < params.xwingPk.length; i++) xwingNonZero |= params.xwingPk[i];
  if (xwingNonZero === 0) throw new RangeError("xwingPk must not be all-zero");
  if (!verifyDirectoryEntry(params)) {
    throw new RangeError(
      `The signature is not the one of ${params.owner} over these keys, so nobody could pay that address. Let that wallet sign ` +
        "directoryText(…) as a message and pass its 64-byte signature.",
    );
  }
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const sdir = stealthDirPda(pid, params.owner);
  return {
    programId: pid,
    keys: [
      { pubkey: params.owner, isSigner: true, isWritable: true },
      { pubkey: sdir.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(
      new Uint8Array([IX_TAG.RegisterStealthDir, KEM_MODE_XWING, sdir.bump]),
      digestToBytes(params.ownerPk),
      params.xwingPk,
      params.signature,
    ),
  };
}

/** `0x06 RegisterStealthDir` (`3 B`) — switches the receiving keys of `owner` off for good. No keys can be registered after. */
export function ixRevokeStealthDir(params: { programId?: string; owner: string }): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const sdir = stealthDirPda(pid, params.owner);
  return {
    programId: pid,
    keys: [
      { pubkey: params.owner, isSigner: true, isWritable: true },
      { pubkey: sdir.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: new Uint8Array([IX_TAG.RegisterStealthDir, DIR_REVOKED, sdir.bump]),
  };
}

/** `0x07 InitCiphertextPage` (`10 B`, idempotent) */
export function ixInitCiphertextPage(params: {
  programId?: string;
  payer: string;
  epoch: number;
  pageId: number;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const page = ctPagePda(pid, params.epoch, params.pageId);
  return {
    programId: pid,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: poolConfigPda(pid, params.epoch).address, isSigner: false, isWritable: false },
      { pubkey: page.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(new Uint8Array([IX_TAG.InitCiphertextPage]), u32le(params.epoch), u32le(params.pageId), new Uint8Array([page.bump])),
  };
}

/** `0x08 InitCompactMemoPage` (`10 B`, idempotent) */
export function ixInitCompactMemoPage(params: {
  programId?: string;
  payer: string;
  epoch: number;
  pageId: number;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const page = memoPagePda(pid, params.epoch, params.pageId);
  return {
    programId: pid,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: poolConfigPda(pid, params.epoch).address, isSigner: false, isWritable: false },
      { pubkey: page.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(new Uint8Array([IX_TAG.InitCompactMemoPage]), u32le(params.epoch), u32le(params.pageId), new Uint8Array([page.bump])),
  };
}

/** `0x09 WriteProofChunk` (`14 + chunk.length` B) */
export function ixWriteProofChunk(params: {
  programId?: string;
  authority: string;
  nonce: bigint;
  offset: number;
  totalLen: number;
  chunk: Uint8Array;
}): SolanaInstruction {
  const { offset, totalLen, chunk } = params;
  if (!Number.isInteger(totalLen) || totalLen < 1 || totalLen > PROOF_ASM_CAP) {
    throw new RangeError(`totalLen must be the length of the whole buffered part, 1..=${PROOF_ASM_CAP}, got ${totalLen}`);
  }
  if (!Number.isInteger(offset) || offset < 0 || offset + chunk.length > totalLen) {
    throw new RangeError(`The chunk covers bytes ${offset} to ${offset + chunk.length}, but totalLen is ${totalLen}`);
  }
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const pbuf = proofBufPda(pid, params.authority, params.nonce);
  return {
    programId: pid,
    keys: [
      { pubkey: params.authority, isSigner: true, isWritable: true },
      { pubkey: pbuf.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(
      new Uint8Array([IX_TAG.WriteProofChunk]),
      u64le(params.nonce),
      new Uint8Array([pbuf.bump]),
      u16le(params.offset),
      u16le(params.totalLen),
      params.chunk,
    ),
  };
}

/** `0x0A CloseProofBuf` (`1 B`) */
export function ixCloseProofBuf(params: {
  programId?: string;
  authority: string;
  nonce: bigint;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  return {
    programId: pid,
    keys: [
      { pubkey: params.authority, isSigner: true, isWritable: true },
      { pubkey: proofBufPda(pid, params.authority, params.nonce).address, isSigner: false, isWritable: true },
    ],
    data: new Uint8Array([IX_TAG.CloseProofBuf]),
  };
}

/** `0x0B InitLeafPage` (`10 B`, idempotent) */
export function ixInitLeafPage(params: {
  programId?: string;
  payer: string;
  epoch: number;
  pageId: number;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const page = leafPagePda(pid, params.epoch, params.pageId);
  return {
    programId: pid,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: page.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data: concatBytes(new Uint8Array([IX_TAG.InitLeafPage]), u32le(params.epoch), u32le(params.pageId), new Uint8Array([page.bump])),
  };
}

/** What describes a Card on chain. A `PqSpendingCard` has all of it. */
export type CardDescription = Pick<PqSpendingCard, "terms" | "cardId" | "root" | "recoveryRoot" | "hint">;

/** The Card's address, from everything it is made of. */
function cardOf(card: CardDescription): { pid: string; pda: PdaResult; mintKey: Uint8Array; isSol: boolean } {
  const { terms, cardId, root, recoveryRoot, hint } = card;
  const pid = terms.programId ?? DEFAULT_PROGRAM_ID;
  const isSol = terms.assetKind === ASSET_KIND.NATIVE_SOL;
  const configHash = computeCardConfigHash({ ...terms, cardId, wotsRoot: root, recoveryRoot, hint });
  return { pid, pda: cardPda(pid, cardId, configHash), mintKey: isSol ? ZERO32 : pubkeyBytes(terms.mintKey), isSol };
}

/** `0x0C InitSpendingCard` (`157 B`) — atomically creates canonical `card_ata = PDA(["audren2_crda", card_pda])`. */
export function ixInitSpendingCard(params: {
  payer: string;
  card: CardDescription;
  allowFreezable?: boolean;
  /** Owner of the mint account. Not used for SOL. */
  tokenProg?: string;
  /** Epoch of any pool on this cluster: its `PoolConfig` tells the program which cluster this is. */
  epoch?: number;
}): { instruction: SolanaInstruction; cardAddress: string; cardAtaAddress: string } {
  const { terms, cardId, root, recoveryRoot, hint } = params.card;
  const { pid, pda, mintKey, isSol } = cardOf(params.card);
  const reclaimDest = pubkeyBytes(terms.reclaimDest);
  const cAta = cardAtaPda(pid, pda.address);
  const data = concatBytes(
    new Uint8Array([
      IX_TAG.InitSpendingCard,
      terms.assetKind & 0xff,
      pda.bump,
      params.allowFreezable === false ? 0 : 1,
      isSol ? 0 : cAta.bump,
    ]),
    cardId,
    root,
    recoveryRoot,
    reclaimDest,
    u64le(terms.inactivitySlots),
    hint,
  );
  const keys: AccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: pda.address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (!isSol) {
    keys.push(
      { pubkey: base58Encode(mintKey), isSigner: false, isWritable: false },
      { pubkey: params.tokenProg!, isSigner: false, isWritable: false },
      { pubkey: cAta.address, isSigner: false, isWritable: true },
      { pubkey: base58Encode(reclaimDest), isSigner: false, isWritable: false },
    );
  }
  keys.push({ pubkey: poolConfigPda(pid, params.epoch ?? 0).address, isSigner: false, isWritable: false });
  return {
    instruction: { programId: pid, keys, data },
    cardAddress: pda.address,
    cardAtaAddress: isSol ? pda.address : cAta.address,
  };
}

/**
 * `0x0D OpenDefiEscrow` (TX 1 of 2-TX Heavy-DeFi Ticket, `SUITE_1IN_UNION`, optional `CheckpointRing`). `payer` pays the rent of
 * the ticket and the escrow accounts; whoever sends `ixSettleDefiEscrow` (settle, refund or cancel) receives it.
 */
export function ixOpenDefiEscrow(p: {
  programId?: string;
  payer: string;
  epoch: number;
  suiteId: number;
  targetSeq: number;
  useCheckpoint?: boolean;
  liveNextSeq: number;
  liveNfCount: number;
  nf1: Uint8Array;
  imtWit1: Uint8Array;
  cmChg?: DigestKb;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  swapInAmount: bigint;
  relayerFee: bigint;
  minOut: bigint;
  expirySlot: bigint;
  refundLeftover: boolean;
  nRouter: number;
  srcAssetId: AssetIdKb;
  srcMint: string;
  srcTokProg: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  dstAssetId: AssetIdKb;
  routerProg: string;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  recBundle: Uint8Array;
  /** `deriveEscrowSalt`: keeps the escrow address unguessable until the swap is sent. */
  escrowSalt: Uint8Array;
  /** `ticketCancelHash` of the key (`deriveTicketCancelKey`) with which the owner can end the swap at any time. */
  cancelHash: Uint8Array;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  memoPage?: number;
  proofBuf?: { address: string; autoClose: boolean };
  proofInline: Uint8Array;
  boundRelayer?: string;
  /** `depositAttester` of the destination vault. Required, with its signature, when that vault has one (else `7148`). */
  dstDepositAttester?: string;
}): SolanaInstruction {
  if (p.suiteId !== SUITE_1IN_UNION) {
    throw new Error(`0x0D OpenDefiEscrow only supports SUITE_1IN_UNION (${SUITE_1IN_UNION}); received suiteId=${p.suiteId}.`);
  }
  if (p.sb55 && !p.cmChg) {
    throw new Error("0x0D OpenDefiEscrow requires cmChg whenever sb55 is provided.");
  }
  if (p.useCheckpoint && p.targetSeq === 0xffff_ffff) {
    throw new Error("0x0D OpenDefiEscrow useCheckpoint requires an explicit non-sentinel targetSeq.");
  }
  checkPoolSwap(p);
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const ticket = defiTicketPda(pid, p.epoch, p.nf1);
  const esc = escrowAuthPda(pid, p.epoch, p.nf1, p.escrowSalt);
  const hasChg = Boolean(p.cmChg);
  const hasSb55 = Boolean(p.sb55);

  let flags = 0;
  if (p.proofBuf) flags |= TKT_FLAGS.PROOF_IN_ACC;
  if (hasChg) flags |= TKT_FLAGS.HAS_CHG;
  if (hasSb55) flags |= TKT_FLAGS.HAS_SB55;
  if (p.refundLeftover) flags |= TKT_FLAGS.REFUND_LEFTOVER;
  if (p.proofBuf?.autoClose) flags |= TKT_FLAGS.AUTO_CLOSE_PROOF;
  if (p.boundRelayer) flags |= TKT_FLAGS.BOUND_RELAYER;
  if (p.useCheckpoint) flags |= TKT_FLAGS.USE_CHECKPOINT;

  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.OpenDefiEscrow, p.suiteId & 0xff, flags, ticket.bump, esc.bump, p.nRouter & 0xff]),
    u32le(p.targetSeq),
    u64le(p.swapInAmount),
    u64le(p.relayerFee),
    u64le(p.minOut),
    u64le(p.expirySlot),
    u16le(p.proofInline.length),
    u16le(p.imtWit1.length),
    p.nf1,
    pubkeyBytes(p.routerProg),
    p.routerIxHash,
    p.routerAccsHash,
    p.recBundle,
    p.escrowSalt,
    assertCancelHash(p.cancelHash),
  ];
  if (p.cmChg) parts.push(digestToBytes(p.cmChg));
  parts.push(p.imtWit1);
  parts.push(p.proofInline);
  if (p.sb55) parts.push(p.sb55.viewTag, p.sb55.backup55);
  if (p.boundRelayer) parts.push(pubkeyBytes(p.boundRelayer));

  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, p.epoch).address, isSigner: false, isWritable: hasChg },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: hasSb55 },
    { pubkey: imtShardPda(pid, p.epoch, imtShardOf(p.nf1)).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: ticket.address, isSigner: false, isWritable: true },
    { pubkey: assetVaultPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAuthPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: false },
    { pubkey: vaultAtaPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: p.srcMint, isSigner: false, isWritable: false },
    { pubkey: p.srcTokProg, isSigner: false, isWritable: false },
    { pubkey: esc.address, isSigner: false, isWritable: false },
    { pubkey: p.escrowSrcAta, isSigner: false, isWritable: true },
    { pubkey: p.escrowDstAta, isSigner: false, isWritable: false },
    { pubkey: assetVaultPda(pid, p.epoch, p.dstAssetId).address, isSigner: false, isWritable: false },
  ];
  if (p.useCheckpoint) {
    keys.push({ pubkey: checkpointRingPda(pid, p.epoch).address, isSigner: false, isWritable: false });
  }
  if (p.relayerFee > 0n) keys.push({ pubkey: needed("feeDest", p.feeDest), isSigner: false, isWritable: true });
  if (hasChg) {
    keys.push({ pubkey: leafPagePda(pid, p.epoch, p.liveNextSeq >>> 8).address, isSigner: false, isWritable: true });
  }
  if (hasSb55) {
    keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage!).address, isSigner: false, isWritable: true });
  }
  const liveNfCount = assertValidLiveNfCount(p.liveNfCount, "ixOpenDefiEscrow");
  const nfp1 = liveNfCount >>> 8;
  keys.push({ pubkey: nfPagePda(pid, p.epoch, nfp1).address, isSigner: false, isWritable: true });
  if (p.proofBuf) {
    keys.push({ pubkey: p.proofBuf.address, isSigner: false, isWritable: p.proofBuf.autoClose });
  }
  pushDepositAttesters(keys, p.dstDepositAttester);
  return { programId: pid, keys, data: concatBytes(...parts) };
}

/**
 * `0x0E SettleDefiEscrow` (TX 2 of 2-TX Heavy-DeFi Ticket). With `executeRouter` it runs the swap. With `cancelKey` it ends the
 * swap and refunds the owner's note at once, also while the pool is paused. With neither it refunds after the expiry slot,
 * which anyone may do. In every case `payer` receives the rent of the ticket and the escrow accounts.
 */
export function ixSettleDefiEscrow(p: {
  programId?: string;
  payer: string;
  epoch: number;
  nf1: Uint8Array;
  /** `DefiTicket.escrowSalt`. */
  escrowSalt: Uint8Array;
  srcAssetId: AssetIdKb;
  srcMint: string;
  srcMintWritable?: boolean;
  srcTokProg: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  dstAssetId: AssetIdKb;
  dstMint: string;
  dstMintWritable?: boolean;
  dstTokProg: string;
  liveNextSeq: number;
  refundLeftover: boolean;
  memoPage1: number;
  memoPage2?: number;
  executeRouter?: { routerProg: string; routerAccs: readonly AccountMeta[]; routerIxData: Uint8Array };
  /** `deriveTicketCancelKey`. The transaction shows it to everyone, which is harmless: it is good for this ticket only. */
  cancelKey?: Uint8Array;
  /** `depositAttester` of the destination vault. Execute mode needs its signature (else `7148`); a refund never does. */
  dstDepositAttester?: string;
  /** `depositAttester` of the source vault. Execute mode needs its signature only when that vault has one and the swap may leave input over (else `7148`). */
  srcDepositAttester?: string;
}): SolanaInstruction {
  if (p.executeRouter && p.cancelKey) throw new RangeError("0x0E SettleDefiEscrow either runs the swap or cancels it, not both");
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const lp1 = p.liveNextSeq >>> 8;
  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: defiTicketPda(pid, p.epoch, p.nf1).address, isSigner: false, isWritable: true },
    { pubkey: assetVaultPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAtaPda(pid, p.epoch, p.srcAssetId).address, isSigner: false, isWritable: true },
    { pubkey: p.srcMint, isSigner: false, isWritable: p.srcMintWritable ?? (p.srcTokProg === TOKEN_2022_PROGRAM_ID) },
    { pubkey: p.srcTokProg, isSigner: false, isWritable: false },
    { pubkey: escrowAuthPda(pid, p.epoch, p.nf1, p.escrowSalt).address, isSigner: false, isWritable: false },
    { pubkey: p.escrowSrcAta, isSigner: false, isWritable: true },
    { pubkey: p.escrowDstAta, isSigner: false, isWritable: true },
    { pubkey: assetVaultPda(pid, p.epoch, p.dstAssetId).address, isSigner: false, isWritable: true },
    { pubkey: vaultAtaPda(pid, p.epoch, p.dstAssetId).address, isSigner: false, isWritable: true },
    { pubkey: p.dstMint, isSigner: false, isWritable: p.dstMintWritable ?? (p.dstTokProg === TOKEN_2022_PROGRAM_ID) },
    { pubkey: p.dstTokProg, isSigner: false, isWritable: false },
    { pubkey: leafPagePda(pid, p.epoch, lp1).address, isSigner: false, isWritable: true },
    { pubkey: memoPagePda(pid, p.epoch, p.memoPage1).address, isSigner: false, isWritable: true },
  ];

  if (p.executeRouter) {
    if (p.refundLeftover && (p.liveNextSeq & 255) === 255) {
      keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1 + 1).address, isSigner: false, isWritable: true });
    }
    if (p.memoPage2 !== undefined) {
      keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage2).address, isSigner: false, isWritable: true });
    }
    keys.push(
      { pubkey: p.executeRouter.routerProg, isSigner: false, isWritable: false },
      ...p.executeRouter.routerAccs,
    );
    pushDepositAttesters(keys, p.dstDepositAttester, p.srcDepositAttester);
    return {
      programId: pid,
      keys,
      data: concatBytes(
        new Uint8Array([IX_TAG.SettleDefiEscrow, 0, p.memoPage2 !== undefined ? 1 : 0]),
        p.executeRouter.routerIxData,
      ),
    };
  }
  const data = p.cancelKey
    ? concatBytes(new Uint8Array([IX_TAG.SettleDefiEscrow, 2]), bytes32(p.cancelKey, "cancelKey"))
    : new Uint8Array([IX_TAG.SettleDefiEscrow, 1]);
  return { programId: pid, keys, data };
}

/** `0x0F CardPay` (`924 B` exact!) */
export function ixCardPay(p: {
  programId?: string;
  payer: string;
  cardPda: string;
  assetKind: number;
  cardAta?: string;
  mint?: string;
  mintWritable?: boolean;
  tokenProg?: string;
  recipient: string;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  flags: number;
  leafIdx: number;
  amount: bigint;
  fee: bigint;
  expirySlot: bigint;
  proof: Uint8Array;
}): SolanaInstruction & { keys: [AccountMeta, ...AccountMeta[]] } {
  if (p.proof.length !== CARD_PROOF_LEN) throw new RangeError(`Expected ${CARD_PROOF_LEN} B Card proof`);
  checkCardPayment(p);
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const keys: [AccountMeta, ...AccountMeta[]] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: p.cardPda, isSigner: false, isWritable: true },
  ];
  if (p.assetKind !== ASSET_KIND.NATIVE_SOL) {
    keys.push(
      { pubkey: p.cardAta!, isSigner: false, isWritable: true },
      { pubkey: p.mint!, isSigner: false, isWritable: p.mintWritable ?? ((p.flags & 1) !== 0 && p.tokenProg === TOKEN_2022_PROGRAM_ID) },
      { pubkey: p.tokenProg!, isSigner: false, isWritable: false },
    );
  }
  keys.push({ pubkey: p.recipient, isSigner: false, isWritable: true });
  if (p.fee > 0n) keys.push({ pubkey: needed("feeDest", p.feeDest), isSigner: false, isWritable: true });
  return {
    programId: pid,
    keys,
    data: concatBytes(
      new Uint8Array([IX_TAG.CardPay, p.flags & 0xff]),
      u16le(p.leafIdx),
      u64le(p.amount),
      u64le(p.fee),
      u64le(p.expirySlot),
      p.proof,
    ),
  };
}

/** `0x10 AdminControl` (action `0..=4`) */
export function ixAdminControl(p: {
  programId?: string;
  signer: string;
  epoch: number;
  action: number;
  extraData: Uint8Array;
  assetVault?: string;
}): SolanaInstruction {
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const keys: AccountMeta[] = [
    { pubkey: p.signer, isSigner: true, isWritable: true },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: true },
  ];
  if (p.assetVault) keys.push({ pubkey: p.assetVault, isSigner: false, isWritable: true });
  return {
    programId: pid,
    keys,
    data: concatBytes(new Uint8Array([IX_TAG.AdminControl, p.action & 0xff]), u32le(p.epoch), p.extraData),
  };
}

/** `0x11 CardReclaim` (`mode=0`: `578 B` stateless deterministic cold-seed reclaim; `mode=1`: `2 B` inactivity timeout; see {@link ixCardSweepClosed} for `mode=2`) */
export function ixCardReclaim(p: {
  programId?: string;
  payer: string;
  cardPda: string;
  assetKind: number;
  cardAta?: string;
  mint?: string;
  mintWritable?: boolean;
  tokenProg?: string;
  reclaimDest: string;
  coldSig?: Uint8Array;
}): SolanaInstruction & { keys: [AccountMeta, ...AccountMeta[]] } {
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  if (p.coldSig && p.coldSig.length !== CARD_RECLAIM_SIG_LEN) {
    throw new RangeError(`Expected ${CARD_RECLAIM_SIG_LEN} B CardReclaim cold signature`);
  }
  const keys: [AccountMeta, ...AccountMeta[]] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: p.cardPda, isSigner: false, isWritable: true },
  ];
  if (p.assetKind !== ASSET_KIND.NATIVE_SOL) {
    keys.push(
      { pubkey: p.cardAta!, isSigner: false, isWritable: true },
      { pubkey: p.mint!, isSigner: false, isWritable: p.mintWritable ?? (p.tokenProg === TOKEN_2022_PROGRAM_ID) },
      { pubkey: p.tokenProg!, isSigner: false, isWritable: false },
    );
  }
  keys.push({ pubkey: p.reclaimDest, isSigner: false, isWritable: true });
  const data = p.coldSig
    ? concatBytes(new Uint8Array([IX_TAG.CardReclaim, 0]), p.coldSig)
    : new Uint8Array([IX_TAG.CardReclaim, 1]);
  return { programId: pid, keys, data };
}

/**
 * `0x11 CardReclaim` (`mode=2`, `188 B`): sends SOL that reached a Card after it was closed to the Card's `reclaimDest`.
 *
 * Anyone may submit it. The Card's address commits to every parameter, so the program accepts only the Card's own
 * `reclaimDest`.
 */
export function ixCardSweepClosed(p: { payer: string; card: CardDescription }): SolanaInstruction {
  const { terms, cardId, root, recoveryRoot, hint } = p.card;
  if (cardId.length !== 32 || root.length !== 32 || recoveryRoot.length !== 32) {
    throw new RangeError("ixCardSweepClosed requires 32-byte cardId, root and recoveryRoot");
  }
  const { pid, pda, mintKey } = cardOf(p.card);
  return {
    programId: pid,
    keys: [
      { pubkey: p.payer, isSigner: true, isWritable: true },
      { pubkey: pda.address, isSigner: false, isWritable: true },
      { pubkey: base58Encode(pubkeyBytes(terms.reclaimDest)), isSigner: false, isWritable: true },
    ],
    data: concatBytes(
      new Uint8Array([IX_TAG.CardReclaim, 2, pda.bump, terms.assetKind & 0xff]),
      cardId,
      mintKey,
      root,
      recoveryRoot,
      u64le(terms.inactivitySlots),
      clusterId(terms.cluster),
      hint,
    ),
  };
}

/** `0x12 CardSwap` (`926 + routerIxData.length [+ 100 if reShield]` B) */
export function ixCardSwap(p: {
  programId?: string;
  payer: string;
  cardPda: string;
  cardAta: string;
  dstAta: string;
  srcMint: string;
  srcMintWritable?: boolean;
  srcTokProg: string;
  dstMint: string;
  dstTokProg: string;
  routerProg: string;
  routerAccs: readonly AccountMeta[];
  flags: number;
  leafIdx: number;
  maxIn: bigint;
  minOut: bigint;
  expirySlot: bigint;
  proof: Uint8Array;
  routerIxData: Uint8Array;
  reShield?: {
    epoch: number;
    /** Asset id of the destination vault (`findAsset`). */
    assetId: AssetIdKb;
    ownerPk: DigestKb;
    rho: DigestKb;
    defiNonce: Uint8Array;
    viewTag: Uint8Array;
    mask16: Uint8Array;
    leafPageId: number;
    memoPageId: number;
    depositAttester?: string;
  };
}): SolanaInstruction & { keys: [AccountMeta, ...AccountMeta[]] } {
  if (p.proof.length !== CARD_PROOF_LEN) throw new RangeError(`Expected ${CARD_PROOF_LEN} B CardSwap proof`);
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  checkCardSwap({ ...p, programId: pid });
  checkRouterCount(p.routerAccs.length);
  if (p.routerIxData.length > 0xffff) {
    throw new RangeError(`ixCardSwap routerIxData exceeds u16 max (${p.routerIxData.length} B)`);
  }
  const rs = p.reShield;
  const hasReShieldFlag = (p.flags & 0x04) !== 0;
  if (hasReShieldFlag !== Boolean(rs)) {
    throw new RangeError(
      hasReShieldFlag
        ? "ixCardSwap flags sets CARD_FLAGS.RE_SHIELD (0x04) without reShield parameters"
        : "ixCardSwap reShield parameters require CARD_FLAGS.RE_SHIELD (0x04) in signed flags",
    );
  }
  if (rs && (rs.defiNonce.length !== 12 || rs.viewTag.length !== 3 || rs.mask16.length !== 16)) {
    throw new RangeError("ixCardSwap reShield requires 12 B defiNonce, 3 B viewTag, and 16 B mask16");
  }
  const flags = p.flags & 0xff;
  if (rs) {
    const expectedVaultAta = vaultAtaPda(pid, rs.epoch, rs.assetId).address;
    if (p.dstAta !== expectedVaultAta) {
      throw new RangeError(
        `ixCardSwap reShield requires canonical dstVaultAta (${expectedVaultAta}), got ${p.dstAta}`,
      );
    }
  }
  const keys: [AccountMeta, ...AccountMeta[]] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: p.cardPda, isSigner: false, isWritable: true },
    { pubkey: p.cardAta, isSigner: false, isWritable: true },
    { pubkey: p.dstAta, isSigner: false, isWritable: true },
    { pubkey: p.srcMint, isSigner: false, isWritable: p.srcMintWritable ?? ((flags & 1) !== 0 && p.srcTokProg === TOKEN_2022_PROGRAM_ID) },
    { pubkey: p.srcTokProg, isSigner: false, isWritable: false },
    { pubkey: p.dstMint, isSigner: false, isWritable: false },
    { pubkey: p.dstTokProg, isSigner: false, isWritable: false },
    { pubkey: p.routerProg, isSigner: false, isWritable: false },
    ...p.routerAccs,
  ];
  const dataParts: Uint8Array[] = [
    new Uint8Array([IX_TAG.CardSwap, flags]),
    u16le(p.leafIdx),
    u64le(p.maxIn),
    u64le(p.minOut),
    u64le(p.expirySlot),
    u16le(p.routerIxData.length),
    p.proof,
    p.routerIxData,
  ];
  if (rs) {
    keys.push(
      { pubkey: maspPoolPda(pid, rs.epoch).address, isSigner: false, isWritable: true },
      { pubkey: rootHistPda(pid, rs.epoch).address, isSigner: false, isWritable: true },
      { pubkey: poolConfigPda(pid, rs.epoch).address, isSigner: false, isWritable: true },
      { pubkey: assetVaultPda(pid, rs.epoch, rs.assetId).address, isSigner: false, isWritable: true },
      { pubkey: leafPagePda(pid, rs.epoch, rs.leafPageId).address, isSigner: false, isWritable: true },
      { pubkey: memoPagePda(pid, rs.epoch, rs.memoPageId).address, isSigner: false, isWritable: true },
    );
    if (rs.depositAttester && rs.depositAttester !== SYSTEM_PROGRAM_ID) {
      keys.push({ pubkey: rs.depositAttester, isSigner: true, isWritable: false });
    }
    dataParts.push(
      new Uint8Array([p.routerAccs.length]),
      u32le(rs.epoch),
      digestToBytes(rs.ownerPk),
      digestToBytes(rs.rho),
      rs.defiNonce,
      rs.viewTag,
      rs.mask16,
    );
  }
  return {
    programId: pid,
    keys,
    data: concatBytes(...dataParts),
  };
}

/** `0x13 StartResumableSpend` (TX A of Zero-Conjecture 2-Stage Resumable Verification for `SUITE_1IN_UNION` or `SUITE_2IN_UNION`). */
export function ixStartResumableSpend(p: {
  programId?: string;
  payer: string;
  epoch: number;
  suiteId: number;
  pstateNonce: bigint;
  /** Slots until the second transaction is due, `1..=MAX_PSTATE_TTL_SLOTS`. Defaults to 600, about four minutes. */
  ttlSlots?: bigint;
  targetSeq?: number;
  useCheckpoint?: boolean;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  cmChg?: DigestKb;
  cmBob?: DigestKb;
  pubAmount?: bigint;
  relayerFee?: bigint;
  assetId: AssetIdKb;
  recipient?: string;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
  bobXwing?: Uint8Array;
  proofBuf: string;
  boundRelayer?: string;
  validUntilSlot?: bigint;
}): { instruction: SolanaInstruction; proofStateAddress: string } {
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const is2In = p.suiteId === SUITE_2IN_UNION;
  const pubAmount = p.pubAmount ?? 0n;
  const relayerFee = p.relayerFee ?? 0n;
  const ttlSlots = p.ttlSlots ?? 600n;
  checkProofStateTtl(ttlSlots);
  const hasChg = Boolean(p.cmChg);
  const hasBob = Boolean(p.cmBob);
  const hasSb55 = Boolean(p.sb55);
  const hasBobCh55 = Boolean(p.bobCh55);
  const hasBobXwing = Boolean(p.bobXwing);
  if (hasBobCh55 && hasBobXwing) {
    throw new Error("0x13 StartResumableSpend cannot set both bobCh55 and bobXwing.");
  }
  if (hasSb55 && !hasChg) {
    throw new Error("0x13 StartResumableSpend requires cmChg whenever sb55 is provided.");
  }
  if ((hasBobCh55 || hasBobXwing) && !hasBob) {
    throw new Error("0x13 StartResumableSpend requires cmBob whenever bobCh55 or bobXwing is provided.");
  }
  if (p.useCheckpoint && (p.targetSeq === undefined || p.targetSeq === 0xffff_ffff)) {
    throw new Error("0x13 StartResumableSpend useCheckpoint requires an explicit non-sentinel targetSeq.");
  }
  const pstate = proofStatePda(pid, p.payer, p.pstateNonce);

  let flags = 0;
  if (hasChg) flags |= SPEND_FLAGS.HAS_CHG;
  if (hasBob) flags |= SPEND_FLAGS.HAS_BOB;
  if (hasSb55) flags |= SPEND_FLAGS.HAS_SB55;
  if (hasBobCh55) flags |= SPEND_FLAGS.HAS_BOB_CH55;
  if (hasBobXwing) flags |= SPEND_FLAGS.HAS_BOB_XWING;
  if (p.boundRelayer) flags |= SPEND_FLAGS.BOUND_RELAYER;

  let extFlags = 0;
  if (pubAmount > 0n) extFlags |= SPEND_EXT_FLAGS.HAS_PUB_AMOUNT;
  if (relayerFee > 0n) extFlags |= SPEND_EXT_FLAGS.HAS_RELAYER_FEE;
  if (p.targetSeq !== undefined) extFlags |= SPEND_EXT_FLAGS.HAS_TARGET_SEQ;
  if (p.useCheckpoint) extFlags |= SPEND_EXT_FLAGS.USE_CHECKPOINT;
  if (p.validUntilSlot !== undefined) extFlags |= SPEND_EXT_FLAGS.HAS_VALID_UNTIL;

  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.StartResumableSpend, p.suiteId & 0xff, flags, extFlags]),
    u64le(p.pstateNonce),
    new Uint8Array([pstate.bump]),
    u64le(ttlSlots),
    p.nf1,
  ];
  if (p.targetSeq !== undefined) parts.push(u32le(p.targetSeq));
  if (p.validUntilSlot !== undefined) parts.push(u64le(p.validUntilSlot));
  if (pubAmount > 0n) parts.push(u64le(pubAmount));
  if (relayerFee > 0n) parts.push(u64le(relayerFee));
  if (is2In) {
    if (!p.nf2) throw new Error("nf2 required for SUITE_2IN_UNION");
    parts.push(p.nf2);
  }
  if (p.cmChg) parts.push(digestToBytes(p.cmChg));
  if (p.cmBob) parts.push(digestToBytes(p.cmBob));
  if (pubAmount > 0n) parts.push(pubkeyBytes(needed("recipient", p.recipient)));
  if (relayerFee > 0n) parts.push(pubkeyBytes(needed("feeDest", p.feeDest)));
  if (p.sb55) parts.push(sha256Slices(p.sb55.viewTag, p.sb55.backup55));
  if (p.bobCh55) {
    parts.push(sha256Slices(utf8("CH|"), p.bobCh55.viewTag, p.bobCh55.memo55));
  } else if (p.bobXwing) {
    parts.push(sha256Slices(utf8("XW|"), p.bobXwing));
  }
  if (p.boundRelayer) parts.push(pubkeyBytes(p.boundRelayer));

  const histOrCkpt = p.useCheckpoint
    ? checkpointRingPda(pid, p.epoch).address
    : rootHistPda(pid, p.epoch).address;
  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: false },
    { pubkey: histOrCkpt, isSigner: false, isWritable: false },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: false },
    { pubkey: p.proofBuf, isSigner: false, isWritable: false },
    { pubkey: pstate.address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (pubAmount + relayerFee > 0n) {
    keys.push({ pubkey: assetVaultPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: false });
  }
  return {
    instruction: { programId: pid, keys, data: concatBytes(...parts) },
    proofStateAddress: pstate.address,
  };
}

/** `0x14 FinishResumableSpend` (TX B of Zero-Conjecture 2-Stage Resumable Verification — inserts fresh IMT witnesses & `NullifierPage`s, settles outputs, & refunds 100% rent!). */
export function ixFinishResumableSpend(p: {
  programId?: string;
  payer: string;
  epoch: number;
  suiteId: number;
  proofState: string;
  proofBuf: string;
  autoCloseProof?: boolean;
  liveNextSeq: number;
  liveNfCount: number;
  nf1: Uint8Array;
  imtWit1: Uint8Array;
  nf2?: { nf: Uint8Array; imtWit: Uint8Array };
  hasChg?: boolean;
  hasBob?: boolean;
  pubAmount?: bigint;
  relayerFee?: bigint;
  assetKind: number;
  assetId: AssetIdKb;
  mint?: string;
  tokenProg?: string;
  recipient?: string;
  /** The account the fee is paid to: `feeDest` of the gateway's quote. Required when there is a fee. */
  feeDest?: string;
  sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
  bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
  bobXwing?: Uint8Array;
  memoPage1?: number;
  memoPage2?: number;
  ctPage?: number;
}): SolanaInstruction {
  const pid = p.programId ?? DEFAULT_PROGRAM_ID;
  const is2In = p.suiteId === SUITE_2IN_UNION;
  const autoClose = p.autoCloseProof ?? true;
  const pubAmount = p.pubAmount ?? 0n;
  const relayerFee = p.relayerFee ?? 0n;
  const hasChg = p.hasChg ?? false;
  const hasBob = p.hasBob ?? false;
  const hasSb55 = Boolean(p.sb55);
  const hasBobCh55 = Boolean(p.bobCh55);
  const hasBobXwing = Boolean(p.bobXwing);
  if (is2In && (!p.nf2 || p.nf2.imtWit.length === 0)) {
    throw new Error("0x14 FinishResumableSpend requires nf2 and a non-empty imtWit when suiteId is SUITE_2IN_UNION.");
  }
  if (hasBobCh55 && hasBobXwing) {
    throw new Error("0x14 FinishResumableSpend cannot set both bobCh55 and bobXwing.");
  }
  if (hasSb55 && !hasChg) {
    throw new Error("0x14 FinishResumableSpend requires hasChg=true whenever sb55 is provided.");
  }
  if ((hasBobCh55 || hasBobXwing) && !hasBob) {
    throw new Error("0x14 FinishResumableSpend requires hasBob=true whenever bobCh55 or bobXwing is provided.");
  }
  if (p.memoPage2 !== undefined && !(hasSb55 && hasBobCh55)) {
    throw new Error("0x14 FinishResumableSpend memoPage2 requires both sb55 and bobCh55.");
  }

  let finFlags = 0;
  if (autoClose) finFlags |= FINISH_FLAGS.AUTO_CLOSE_PROOF;
  if (p.memoPage2 !== undefined) finFlags |= FINISH_FLAGS.HAS_MEMO_PAGE2;

  const wit2 = is2In && p.nf2 ? p.nf2.imtWit : new Uint8Array(0);
  const parts: Uint8Array[] = [
    new Uint8Array([IX_TAG.FinishResumableSpend, finFlags]),
    u16le(p.imtWit1.length),
    u16le(wit2.length),
    p.imtWit1,
    wit2,
  ];
  if (p.sb55) parts.push(p.sb55.viewTag, p.sb55.backup55);
  if (p.bobCh55) parts.push(p.bobCh55.viewTag, p.bobCh55.memo55);
  if (p.bobXwing) parts.push(p.bobXwing);

  const poolW = hasChg || hasBob;
  const cfgW = hasSb55 || hasBobCh55 || hasBobXwing;
  const keys: AccountMeta[] = [
    { pubkey: p.payer, isSigner: true, isWritable: true },
    { pubkey: maspPoolPda(pid, p.epoch).address, isSigner: false, isWritable: true },
    { pubkey: rootHistPda(pid, p.epoch).address, isSigner: false, isWritable: poolW },
    { pubkey: poolConfigPda(pid, p.epoch).address, isSigner: false, isWritable: cfgW },
    { pubkey: p.proofState, isSigner: false, isWritable: true },
    { pubkey: p.proofBuf, isSigner: false, isWritable: autoClose },
    { pubkey: imtShardPda(pid, p.epoch, imtShardOf(p.nf1)).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ];
  if (is2In && p.nf2 && imtShardOf(p.nf2.nf) !== imtShardOf(p.nf1)) {
    keys.push({ pubkey: imtShardPda(pid, p.epoch, imtShardOf(p.nf2.nf)).address, isSigner: false, isWritable: true });
  }
  if (pubAmount + relayerFee > 0n) {
    const isSol = p.assetKind === ASSET_KIND.NATIVE_SOL;
    keys.push(
      { pubkey: assetVaultPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: true },
      { pubkey: vaultAuthPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: isSol },
    );
    if (!isSol) {
      keys.push(
        { pubkey: vaultAtaPda(pid, p.epoch, p.assetId).address, isSigner: false, isWritable: true },
        { pubkey: p.mint!, isSigner: false, isWritable: false },
        { pubkey: p.tokenProg!, isSigner: false, isWritable: false },
      );
    }
    if (pubAmount > 0n) keys.push({ pubkey: needed("recipient", p.recipient), isSigner: false, isWritable: true });
    if (relayerFee > 0n) keys.push({ pubkey: needed("feeDest", p.feeDest), isSigner: false, isWritable: true });
  }
  if (hasChg || hasBob) {
    const lp1 = p.liveNextSeq >>> 8;
    keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1).address, isSigner: false, isWritable: true });
    if (hasChg && hasBob && (p.liveNextSeq & 255) === 255) {
      keys.push({ pubkey: leafPagePda(pid, p.epoch, lp1 + 1).address, isSigner: false, isWritable: true });
    }
  }
  if (hasSb55 || hasBobCh55) {
    keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage1!).address, isSigner: false, isWritable: true });
    if (p.memoPage2 !== undefined) {
      keys.push({ pubkey: memoPagePda(pid, p.epoch, p.memoPage2).address, isSigner: false, isWritable: true });
    }
  }
  if (hasBobXwing) {
    keys.push({ pubkey: ctPagePda(pid, p.epoch, p.ctPage!).address, isSigner: false, isWritable: true });
  }
  const liveNfCount = assertValidLiveNfCount(p.liveNfCount, "ixFinishResumableSpend");
  const nfp1 = liveNfCount >>> 8;
  keys.push({ pubkey: nfPagePda(pid, p.epoch, nfp1).address, isSigner: false, isWritable: true });
  if (is2In && (liveNfCount & 255) === 255) {
    keys.push({ pubkey: nfPagePda(pid, p.epoch, nfp1 + 1).address, isSigner: false, isWritable: true });
  }
  return { programId: pid, keys, data: concatBytes(...parts) };
}

/** `0x15 CloseProofState` (`1 B`) — refunds 100% `ProofState` rent back to creator payer. */
export function ixCloseProofState(params: {
  programId?: string;
  payer: string;
  proofState: string;
}): SolanaInstruction {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  return {
    programId: pid,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: params.proofState, isSigner: false, isWritable: true },
    ],
    data: new Uint8Array([IX_TAG.CloseProofState]),
  };
}

/** `0x16 PinCheckpoint` (`1 B`) — permissionless time-spaced checkpoint pin into `CheckpointRing`. */
export function ixPinCheckpoint(params?: { programId?: string; epoch?: number }): SolanaInstruction {
  const pid = params?.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = params?.epoch ?? 0;
  return {
    programId: pid,
    keys: [
      { pubkey: maspPoolPda(pid, epoch).address, isSigner: false, isWritable: false },
      { pubkey: poolConfigPda(pid, epoch).address, isSigner: false, isWritable: false },
      { pubkey: checkpointRingPda(pid, epoch).address, isSigner: false, isWritable: true },
    ],
    data: new Uint8Array([IX_TAG.PinCheckpoint]),
  };
}

/**
 * `0x17 FoldNullifiers` — moves pending nullifiers of one shard into its tree, oldest first. Needs no signer and changes
 * nothing about what is spent. Witnesses that somebody else's fold made obsolete are skipped by the program.
 */
export function ixFoldNullifiers(params: {
  programId?: string;
  epoch: number;
  shard: number;
  /** From `ImtShardClient.foldWitnesses`. */
  witnesses: readonly Uint8Array[];
}): SolanaInstruction {
  const { witnesses } = params;
  if (witnesses.length === 0 || witnesses.length > IMT_RING) {
    throw new RangeError(`ixFoldNullifiers takes 1..=${IMT_RING} witnesses, got ${witnesses.length}`);
  }
  for (const w of witnesses) {
    if (w.length < IMT_WITNESS_HDR || w.length !== imtWitnessLen(new DataView(w.buffer, w.byteOffset).getUint32(72, true))) {
      throw new RangeError("A nullifier witness has the wrong length. Take the witnesses from buildFoldInstructions or foldWitnesses.");
    }
  }
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  return {
    programId: pid,
    keys: [{ pubkey: imtShardPda(pid, params.epoch, params.shard).address, isSigner: false, isWritable: true }],
    data: concatBytes(
      new Uint8Array([IX_TAG.FoldNullifiers]),
      u32le(params.epoch),
      new Uint8Array([params.shard, witnesses.length]),
      ...witnesses,
    ),
  };
}

/** Instruction data that fits a fold into a 1,232-byte transaction of its own. */
const FOLD_DATA_BYTES = 900;

/**
 * The folds that make room in the shards of `nullifiers` before they are spent. Normally there is nothing to fold and the
 * result is empty. Put them in front of the spend, or in a transaction of their own when the spend leaves no room. Folding at
 * most `IMT_RING - 1` per shard keeps the spend's witnesses from the same `imt` valid.
 *
 * When a relayer sends the spend, let the relayer fold: a fold paid by the user would show which shard the user is about to
 * spend in.
 */
export function buildFoldInstructions(params: {
  programId?: string;
  epoch: number;
  imt: ImtClient;
  nullifiers: readonly Uint8Array[];
  /** Room for the instruction data of all folds together. */
  maxDataBytes?: number;
}): SolanaInstruction[] {
  let room = params.maxDataBytes ?? FOLD_DATA_BYTES;
  const out: SolanaInstruction[] = [];
  for (const shard of new Set(params.nullifiers.map(imtShardOf))) {
    const witnesses: Uint8Array[] = [];
    let left = room - 7;
    for (const witness of params.imt.shards[shard].foldWitnesses(IMT_RING - 1)) {
      if (witness.length > left) break;
      witnesses.push(witness);
      left -= witness.length;
    }
    if (witnesses.length === 0) continue;
    out.push(ixFoldNullifiers({ programId: params.programId, epoch: params.epoch, shard, witnesses }));
    room = left;
  }
  return out;
}
