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
  deriveRootsPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  toPubkeyBytes,
} from './pda.js';

/**
 * Protocol-Agnostic Shielded DeFi Execution (`ExecViaEscrow`) & Aggregator Route Helpers.
 *
 * Works with any compatible PDA-signing Solana program (DEX aggregators, supply lending,
 * yield vaults, liquid staking, perp LP, RWA mint/redeem) that satisfies Audren custody
 * checks and transaction limits.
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
 * accounts from appearing in `actionAccounts`, strips `isSigner` on `escrowPda`, and applies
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
  if (zeroOutput && nativeSolOut) {
    throw new RangeError('zeroOutput cannot be combined with nativeSolOut');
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

  const forbidden = new Set([
    programId,
    ELGAMAL_REGISTRY_PROGRAM_ID,
    poolPda,
    rootsPda,
    guardianPda,
    vaultGuardIn,
    vaultGuardOut,
    vaultAuth,
    vaultInAta,
    vaultOutAta,
  ]);

  for (const meta of params.actionAccounts) {
    const canonicalPubkey = base58Encode(toPubkeyBytes(meta.pubkey));
    if (forbidden.has(canonicalPubkey)) {
      throw new Error(`actionAccounts references forbidden Audren or ElGamal account: ${meta.pubkey}`);
    }
  }

  const promoted: string[] = [escrowPda, vaultInAta, vaultOutAta];
  if (escrowInAta) promoted.push(escrowInAta);
  if (escrowOutAta) promoted.push(escrowOutAta);
  if (params.payer) promoted.push(params.payer);
  if (params.relayerFeeRecipient) promoted.push(params.relayerFeeRecipient);
  if (params.extraWritablePubkeys) promoted.push(...params.extraWritablePubkeys);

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
 * Compute a safe `maxAccounts` budget to request from a swap aggregator for `ExecViaEscrow`
 * (`Tag 6`) inside Solana Transaction v1 (`0x81`, 64-account hard ceiling) without squeezing
 * aggregators that include shared base accounts (`escrow`, mints, token programs, ATAs, system,
 * router program) inside their `maxAccounts` counter.
 *
 * - When `maxAccountsIncludesBaseAccounts === true` (Jupiter, DFlow, Titan, Bedrock, bloXroute),
 *   only the non-overlapping Audren overhead (`audrenTotalAccounts - sharedBaseAccounts`) is
 *   subtracted from `64`.
 * - When `maxAccountsIncludesBaseAccounts === false`, full `audrenTotalAccounts` is subtracted.
 */
export function computeSafeMaxRouterAccounts(params?: {
  /** Whether the target aggregator counts shared base accounts (escrow, mints, token programs, escrow ATAs, system, router program) inside its `maxAccounts` limit. Defaults to `true`. */
  maxAccountsIncludesBaseAccounts?: boolean;
  /** True when `EXEC_FLAG_NATIVE_SOL_IN` is set (adds `audren_unwrap` PDA, removes `escrow_in_ata`). */
  nativeSolIn?: boolean;
  /** True when `EXEC_EXT_FLAG_NATIVE_SOL_OUT` is set (removes `escrow_out_ata`). */
  nativeSolOut?: boolean;
  /** True when `inputTokenProgram !== outputTokenProgram` (adds 1 extra distinct token program). */
  distinctTokenPrograms?: boolean;
  /** True when `relayerFeeRecipient` is a distinct non-payer account (default `true`). */
  hasRelayerFeeRecipient?: boolean;
  /** Number of page rollover accounts (`next_sub`, `next_memo`, `next_nf`, `0..=3`, default `0`). */
  rolloverCount?: number;
  /** Number of Token-2022 `TransferHook` extra accounts (default `0`). */
  hookAccountCount?: number;
  /** Additional unique transaction-level accounts outside `ExecViaEscrow` (e.g. `ComputeBudgetProgram`, `ATAProgram`, `OpenPage` accounts, intermediate ATAs; default `2`). */
  extraTxUniqueAccounts?: number;
  /** Hard transaction account ceiling (default `64` for Solana Transaction v1 without ALTs). */
  txAccountCap?: number;
}): number {
  const includesBase = params?.maxAccountsIncludesBaseAccounts ?? true;
  const nativeSolIn = Boolean(params?.nativeSolIn);
  const nativeSolOut = Boolean(params?.nativeSolOut);
  const distinctTokenPrograms = Boolean(params?.distinctTokenPrograms);
  const hasFeeRecipient = params?.hasRelayerFeeRecipient ?? true;
  const rolloverCount = Math.max(0, Math.min(3, Math.trunc(params?.rolloverCount ?? 0)));
  const hookAccountCount = Math.max(0, Math.trunc(params?.hookAccountCount ?? 0));
  const extraTxUnique = Math.max(0, Math.trunc(params?.extraTxUniqueAccounts ?? 2));
  const txCap = Math.max(24, Math.min(64, Math.trunc(params?.txAccountCap ?? 64)));

  // Unique Audren-side accounts in an `ExecViaEscrow` instruction:
  // Core 22 distinct accounts when in_tok == out_tok:
  //   payer, pool, roots, vault_auth, vault_in, vault_out, in_mint, out_mint, in_tok_prog,
  //   escrow, escrow_in, escrow_out, lane, lane_rent, subtree, subroot, memo,
  //   nf0, nf1, nf_page, sys_prog, router_prog
  let audrenUnique = 22;
  if (distinctTokenPrograms) audrenUnique += 1;
  if (nativeSolIn) {
    // Replaces escrow_in_ata (-1) with audren_unwrap PDA (+1) -> net 0
  }
  if (nativeSolOut) {
    audrenUnique -= 1; // escrow_out_ata omitted
  }
  if (hasFeeRecipient) audrenUnique += 1;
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
  return Math.max(12, Math.min(64, budget));
}
