import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  NUM_ESCROW_SHARDS,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from './constants.js';
import {
  base58Encode,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootsPdaSync,
  deriveTreePdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';

/**
 * Protocol-Agnostic Shielded DeFi Execution (`ExecViaEscrow`, `0x15`) & Aggregator Route Helpers.
 *
 * Works with any compatible PDA-signing Solana program (DEX aggregators, supply lending,
 * yield vaults, liquid staking, perp LP, RWA mint/redeem) that satisfies Audren v2 custody
 * checks and Solana Transaction v1 (`0x81`, `<= 4,096 B`, `<= 64` unique accounts) limits.
 */

/**
 * Jupiter DEX labels that reject PDA CPI callers (e.g. `InvalidRealUser` / top-level
 * instruction sysvar introspection) and are excluded by default when routing through
 * Audren's isolated `escrow` PDA.
 */
export const JUPITER_CPI_EXCLUDED_DEXES: readonly string[] = [
  'Kipseli',
  'Quantum',
  'BisonFi',
  'BisonFi Predict',
  'BinaryFi',
  'Obsidian',
  'VaultLiquidUnstake',
  'Sanctum Prop S',
];

export interface RouterAccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface RouterSwapInstruction {
  programId: string;
  accounts: RouterAccountMeta[];
  data: string; // base64
}

/** Protocol-neutral alias for `RouterAccountMeta` (arbitrary `ExecViaEscrow` / pre-instruction accounts). */
export type SolanaAccountMeta = RouterAccountMeta;

/** Protocol-neutral alias for `RouterSwapInstruction` (arbitrary Solana instruction payload). */
export type SolanaInstructionPayload = RouterSwapInstruction;

/**
 * Strip the external signer bit on `escrowAddress` AND promote `isWritable: true` on any
 * account whose pubkey is `escrowAddress`, listed in `extraWritablePubkeys`, or appears
 * with `isWritable: true` anywhere in `actionAccounts` (matching Solana's transaction-wide
 * writability union so on-chain `hash_router_accounts_arena` matches `ctx_hash` bit-for-bit).
 */
export function prepareEscrowAccountsForAudren(
  actionAccounts: readonly RouterAccountMeta[],
  escrowAddress: string,
  extraWritablePubkeys?: readonly string[],
): RouterAccountMeta[] {
  if (!Array.isArray(actionAccounts)) {
    throw new RangeError('actionAccounts must be an array');
  }
  const writableSet = new Set<string>([escrowAddress]);
  if (extraWritablePubkeys) {
    for (const pk of extraWritablePubkeys) writableSet.add(pk);
  }
  for (const meta of actionAccounts) {
    if (meta.isWritable) writableSet.add(meta.pubkey);
  }
  return actionAccounts.map((meta) => ({
    pubkey: meta.pubkey,
    isSigner: meta.pubkey === escrowAddress ? false : meta.isSigner,
    isWritable: meta.isWritable || writableSet.has(meta.pubkey),
  }));
}

export interface PreparedExecAction {
  escrowPda: string;
  vaultAuth: string;
  vaultInAta: string;
  /** Canonical output vault ATA (always derived; defaults to `inputMint` when `zeroOutput: true` and `outputMint` is omitted). */
  vaultOutAta: string;
  /** Canonical input escrow ATA (`null` when `nativeSolIn: true`). */
  escrowInAta: string | null;
  /** Canonical output escrow ATA (`null` when `nativeSolOut: true`, or `zeroOutput && nativeSolIn && outputMint === inputMint`). */
  escrowOutAta: string | null;
  routerAccounts: RouterAccountMeta[];
}

/**
 * Protocol-neutral helper (mirrors Rust `prepare_exec_via_escrow_action`) for ANY external Solana
 * DeFi program (AMMs, CLOBs, lending markets, yield vaults, LST staking, loan repayments, native
 * SOL protocols). Validates the on-chain target program denylist, forbids Audren/ElGamal custody
 * accounts from appearing in `actionAccounts`, rejects non-escrow CPI signers, enforces Solana's
 * 64-account distinct transaction ceiling pre-check, strips `isSigner` on `escrowPda`, and applies
 * Solana's transaction-wide writability promotion identically to `computeExecCtxHash` and
 * `buildExecViaEscrowInstruction`.
 */
export function prepareExecViaEscrowAction(params: {
  poolId: number;
  shardId: number;
  targetProgram: string;
  inputMint: string;
  outputMint?: string;
  inputTokenProgram?: string;
  outputTokenProgram?: string;
  nativeSolIn?: boolean;
  nativeSolOut?: boolean;
  zeroOutput?: boolean;
  refundLeftover?: boolean;
  feeOnOutput?: boolean;
  actionAccounts: readonly RouterAccountMeta[];
  payer?: string | null;
  relayerFeeRecipient?: string | null;
  extraWritablePubkeys?: readonly string[];
  programId?: string;
}): PreparedExecAction {
  if (!Number.isInteger(params.shardId) || params.shardId < 0 || params.shardId >= NUM_ESCROW_SHARDS) {
    throw new RangeError(`shardId must be in 0..${NUM_ESCROW_SHARDS - 1}, got ${params.shardId}`);
  }
  const nativeSolIn = Boolean(params.nativeSolIn);
  const nativeSolOut = Boolean(params.nativeSolOut);
  const zeroOutput = Boolean(params.zeroOutput);
  const refundLeftover = Boolean(params.refundLeftover);
  const feeOnOutput = Boolean(params.feeOnOutput);
  if (zeroOutput && nativeSolOut) {
    throw new RangeError('zeroOutput cannot be combined with nativeSolOut');
  }
  if (zeroOutput && feeOnOutput) {
    throw new RangeError('feeOnOutput cannot be combined with zeroOutput');
  }
  const inputMint = base58Encode(toPubkeyBytes(params.inputMint));
  let outputMint: string;
  if (params.outputMint !== undefined) {
    if (params.outputMint === '') {
      throw new RangeError('outputMint must not be empty');
    }
    outputMint = base58Encode(toPubkeyBytes(params.outputMint));
  } else if (zeroOutput) {
    outputMint = inputMint;
  } else {
    throw new RangeError('outputMint is required when zeroOutput is false');
  }
  if (inputMint === outputMint && nativeSolIn === nativeSolOut && !zeroOutput && refundLeftover) {
    throw new RangeError(
      'same-mint ExecViaEscrow with matching native-SOL mode cannot combine positive output with refundLeftover',
    );
  }

  const programId = base58Encode(toPubkeyBytes(params.programId ?? AUDREN_PROGRAM_ID));
  const targetProgram = base58Encode(toPubkeyBytes(params.targetProgram));
  const deniedTargets = new Set([
    programId,
    SYSTEM_PROGRAM_ID,
    CLASSIC_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID,
    ELGAMAL_REGISTRY_PROGRAM_ID,
  ]);
  if (deniedTargets.has(targetProgram)) {
    throw new Error(`targetProgram ${targetProgram} is on the on-chain ExecViaEscrow denylist`);
  }
  if (!Array.isArray(params.actionAccounts) || params.actionAccounts.length === 0 || params.actionAccounts.length > 64) {
    throw new RangeError('actionAccounts length must be in 1..=64');
  }
  const inputTp =
    params.inputTokenProgram !== undefined
      ? base58Encode(toPubkeyBytes(params.inputTokenProgram))
      : CLASSIC_TOKEN_PROGRAM_ID;
  const outputTp =
    params.outputTokenProgram !== undefined
      ? base58Encode(toPubkeyBytes(params.outputTokenProgram))
      : inputTp;
  if (nativeSolIn && (inputMint !== WSOL_MINT || inputTp !== CLASSIC_TOKEN_PROGRAM_ID)) {
    throw new RangeError('nativeSolIn requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID');
  }
  if (nativeSolOut && (outputMint !== WSOL_MINT || outputTp !== CLASSIC_TOKEN_PROGRAM_ID)) {
    throw new RangeError('nativeSolOut requires WSOL_MINT and CLASSIC_TOKEN_PROGRAM_ID');
  }

  const { address: poolPda } = derivePoolPdaSync(params.poolId, programId);
  const { address: rootsPda } = deriveRootsPdaSync(params.poolId, programId);
  const { address: treePda } = deriveTreePdaSync(params.poolId, programId);
  const { address: rentVaultPda } = deriveRentVaultPdaSync(params.poolId, programId);
  const { address: guardianPda } = deriveGuardianPdaSync(params.poolId, programId);
  const { address: vaultGuardIn } = deriveVaultGuardPdaSync(params.poolId, inputMint, programId);
  const { address: vaultGuardOut } = deriveVaultGuardPdaSync(params.poolId, outputMint, programId);
  const { address: vaultAuth } = deriveVaultAuthPdaSync(params.poolId, programId);
  const { address: escrowPda } = deriveEscrowPdaSync(params.poolId, params.shardId, programId);
  const { address: vaultInAta } = deriveAssociatedTokenAddressSync(vaultAuth, inputMint, inputTp);
  const { address: vaultOutAta } = deriveAssociatedTokenAddressSync(vaultAuth, outputMint, outputTp);
  const escrowInAta = nativeSolIn
    ? null
    : deriveAssociatedTokenAddressSync(escrowPda, inputMint, inputTp).address;
  const skipEscrowOutAta = nativeSolOut || (zeroOutput && nativeSolIn && outputMint === inputMint);
  const escrowOutAta = skipEscrowOutAta
    ? null
    : deriveAssociatedTokenAddressSync(escrowPda, outputMint, outputTp).address;

  const canonicalFeeRecipient = params.relayerFeeRecipient
    ? base58Encode(toPubkeyBytes(params.relayerFeeRecipient))
    : null;
  const canonicalPayer = params.payer ? base58Encode(toPubkeyBytes(params.payer)) : null;

  const forbidden = new Set([
    programId,
    ELGAMAL_REGISTRY_PROGRAM_ID,
    poolPda,
    rootsPda,
    treePda,
    rentVaultPda,
    guardianPda,
    vaultGuardIn,
    vaultGuardOut,
    vaultAuth,
    vaultInAta,
    vaultOutAta,
  ]);
  if (canonicalFeeRecipient) forbidden.add(canonicalFeeRecipient);

  const unionKeys = new Set<string>([
    programId,
    poolPda,
    rootsPda,
    treePda,
    rentVaultPda,
    vaultAuth,
    vaultGuardIn,
    escrowPda,
    inputMint,
    vaultInAta,
    inputTp,
    outputMint,
    vaultOutAta,
    outputTp,
    targetProgram,
    SYSTEM_PROGRAM_ID,
  ]);
  if (canonicalPayer) unionKeys.add(canonicalPayer);
  if (escrowInAta) unionKeys.add(escrowInAta);
  if (escrowOutAta) unionKeys.add(escrowOutAta);
  if (canonicalFeeRecipient) unionKeys.add(canonicalFeeRecipient);

  for (const meta of params.actionAccounts) {
    const canonicalPubkey = base58Encode(toPubkeyBytes(meta.pubkey));
    if (meta.isSigner && canonicalPubkey !== escrowPda) {
      throw new Error(`actionAccounts may not require a non-escrow CPI signer: ${meta.pubkey}`);
    }
    if (forbidden.has(canonicalPubkey)) {
      throw new Error(`actionAccounts references forbidden Audren or ElGamal account: ${meta.pubkey}`);
    }
    unionKeys.add(canonicalPubkey);
  }

  // Advisory pre-check for unique dynamic Audren v2 PDAs not yet known at route-prep time
  // (6 base distinct PDAs: nf0, bundle, sibling, subroot, memo, nf_page + optional unwrap_pda).
  const dynamicBaseKeys = 6 + (nativeSolIn ? 1 : 0);
  if (unionKeys.size + dynamicBaseKeys > 64) {
    throw new RangeError(
      'actionAccounts exceeds Solana 64-account transaction ceiling with Audren ExecViaEscrow overhead',
    );
  }

  const promoted: string[] = [escrowPda, vaultInAta, vaultOutAta];
  if (escrowInAta) promoted.push(escrowInAta);
  if (escrowOutAta) promoted.push(escrowOutAta);
  if (canonicalPayer) promoted.push(canonicalPayer);
  if (canonicalFeeRecipient) promoted.push(canonicalFeeRecipient);
  if (params.extraWritablePubkeys) {
    for (const pk of params.extraWritablePubkeys) promoted.push(base58Encode(toPubkeyBytes(pk)));
  }

  const routerAccounts = prepareEscrowAccountsForAudren(params.actionAccounts, escrowPda, promoted);
  return {
    escrowPda,
    vaultAuth,
    vaultInAta,
    vaultOutAta,
    escrowInAta,
    escrowOutAta,
    routerAccounts,
  };
}

/**
 * Compute a safe `maxAccounts` budget to request from a swap aggregator for Audren v2
 * `ExecViaEscrow` (`0x15`) inside Solana Transaction v1 (`0x81`, 64-account hard ceiling)
 * without squeezing aggregators that count shared base accounts (`escrow`, mints, token programs,
 * escrow ATAs, system, router program) inside their `maxAccounts` counter.
 *
 * - Accounts for all 25 core distinct v2 `ExecViaEscrow` accounts (including `sibling_page` PDA),
 *   optional `kem_page` (`hasOutKem`), optional `relayerFeeRecipient`, `distinctTokenPrograms`,
 *   `nativeSolIn`/`nativeSolOut`, up to 5 rollover pages, and Token-2022 `TransferHook` accounts.
 * - When `maxAccountsIncludesBaseAccounts === true` (Jupiter, DFlow, Titan, Bedrock, bloXroute),
 *   only the non-overlapping Audren overhead (`audrenUnique - sharedBase`) is subtracted from `64`.
 * - When `maxAccountsIncludesBaseAccounts === false`, full `audrenUnique` is subtracted.
 */
export function computeSafeMaxRouterAccounts(params?: {
  /** Whether the target aggregator counts shared base accounts (escrow, mints, token programs, escrow ATAs, system, router program) inside its `maxAccounts` limit. Defaults to `true`. */
  maxAccountsIncludesBaseAccounts?: boolean;
  /** True when `EXEC_FLAG_NATIVE_SOL_IN` is set (replaces `escrow_in_ata` with `audren_unwrap` PDA -> net 0). */
  nativeSolIn?: boolean;
  /** True when `EXEC_EXT_FLAG_NATIVE_SOL_OUT` is set (removes `escrow_out_ata`). */
  nativeSolOut?: boolean;
  /** True when `inputTokenProgram !== outputTokenProgram` (adds 1 extra distinct token program). */
  distinctTokenPrograms?: boolean;
  /** True when `relayerFeeRecipient` is a distinct non-payer account (default `true`). */
  hasRelayerFeeRecipient?: boolean;
  /** True when an output X-Wing KEM capsule is attached (`EXEC_FLAG_OUT_KEM_CAPSULE`, adds 1 `kem_page` PDA; default `false`). */
  hasOutKem?: boolean;
  /** Number of page rollover accounts (`next_bundle`, `next_sibling`, `next_memo`, `next_kem`, `next_nf`, `0..=5`, default `0`). */
  rolloverCount?: number;
  /** Number of Token-2022 `TransferHook` extra accounts (default `0`). */
  hookAccountCount?: number;
  /** Additional unique transaction-level accounts outside `ExecViaEscrow` (e.g. `ATAProgram`, `OpenPage` accounts, intermediate ATAs; default `2`). */
  extraTxUniqueAccounts?: number;
  /** Hard transaction account ceiling (default `64` for Solana Transaction v1 without ALTs). */
  txAccountCap?: number;
}): number {
  const includesBase = params?.maxAccountsIncludesBaseAccounts ?? true;
  const nativeSolIn = Boolean(params?.nativeSolIn);
  const nativeSolOut = Boolean(params?.nativeSolOut);
  const distinctTokenPrograms = Boolean(params?.distinctTokenPrograms);
  const hasFeeRecipient = params?.hasRelayerFeeRecipient ?? true;
  const hasOutKem = Boolean(params?.hasOutKem);
  const rolloverCount = Math.max(0, Math.min(5, Math.trunc(params?.rolloverCount ?? 0)));
  const hookAccountCount = Math.max(0, Math.trunc(params?.hookAccountCount ?? 0));
  const extraTxUnique = Math.max(0, Math.trunc(params?.extraTxUniqueAccounts ?? 2));
  const txCap = Math.max(25, Math.min(64, Math.trunc(params?.txAccountCap ?? 64)));

  // Unique Audren v2 accounts in an `ExecViaEscrow` (`0x15`) transaction (including program ID & vault_guard_in):
  // Core 25 distinct accounts when in_tok == out_tok:
  //   audren_prog, payer, pool, roots, nf0, nf1, tree, rent_vault,
  //   bundle, sibling, subroot, memo, nf_page, escrow, router_prog, sys_prog,
  //   vault_auth, in_mint, vault_in_ata, escrow_in_slot, in_tok_prog, vault_guard_in,
  //   out_mint, vault_out_ata, escrow_out_slot
  let audrenUnique = 25;
  if (distinctTokenPrograms) audrenUnique += 1;
  if (nativeSolIn) {
    // Replaces escrow_in_ata (-1) with audren_unwrap PDA (+1) -> net 0
  }
  if (nativeSolOut) {
    audrenUnique -= 1; // escrow_out_ata omitted
  }
  if (hasFeeRecipient) audrenUnique += 1;
  if (hasOutKem) audrenUnique += 1;
  audrenUnique += rolloverCount + hookAccountCount + extraTxUnique;

  // Base accounts already in `audrenUnique` that are ALSO counted inside an aggregator's
  // `maxAccounts` when `maxAccountsIncludesBaseAccounts === true`:
  //   escrow, in_mint, out_mint, in_tok_prog, sys_prog, router_prog (6)
  //   + escrow_in_ata (if !nativeSolIn) + escrow_out_ata (if !nativeSolOut)
  //   + out_tok_prog (if distinctTokenPrograms)
  let sharedBase = 6;
  if (!nativeSolIn) sharedBase += 1;
  if (!nativeSolOut) sharedBase += 1;
  if (distinctTokenPrograms) sharedBase += 1;

  const nonOverlappingOverhead = includesBase ? Math.max(0, audrenUnique - sharedBase) : audrenUnique;
  const budget = txCap - nonOverlappingOverhead;
  return Math.max(1, Math.min(64, budget));
}
