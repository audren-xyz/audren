import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  NUM_ESCROW_SHARDS,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from './constants.js';
import {
  deriveAssociatedTokenAddress,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPda,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
} from './pda.js';
import { AUDREN_AUDITED_SWAP_ROUTERS } from './relayer.js';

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

export interface RouterQuoteParams {
  inputMint: string;
  outputMint: string;
  amount: string;
  slippageBps: number;
  onlyDirectRoutes?: boolean;
  /** Cap total route accounts to fit inside Solana Transaction v1's 64-account budget (default 28). */
  maxAccounts?: number;
  /** Override DEX exclusions (defaults to `JUPITER_CPI_EXCLUDED_DEXES`; pass `[]` to disable). */
  excludeDexes?: readonly string[];
}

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

export interface RouterSwapInstructionsResponse {
  swapInstruction: RouterSwapInstruction;
  addressLookupTableAddresses?: string[];
  computeUnitLimit?: number;
}

export interface ResolvedEscrowIndices {
  escrowIdx: number;
  escrowInIdx: number;
  escrowOutIdx: number;
}

export interface FetchSwapRouteOptions {
  /** Approved router program IDs (defaults to `AUDREN_AUDITED_SWAP_ROUTERS` fail-closed). */
  allowedRouterPrograms?: readonly string[];
  /** Explicitly opt out of router program allowlist validation (use with caution). */
  allowUnverifiedRouter?: boolean;
  /** Per-request timeout in ms (default `30_000`). Ignored when `signal` is passed. */
  timeoutMs?: number;
  /** Optional external abort signal for both `/quote` and `/swap-instructions`. */
  signal?: AbortSignal;
}

/**
 * @deprecated Prefer `AudrenSwapRouter` from `@audren-xyz/sdk` for multi-aggregator routing
 * across Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute.
 *
 * Request a quote + `swap-instructions` payload from a Jupiter-compatible aggregator API
 * targeting Audren's shared sharded `escrow` PDA (e.g. `https://api.jup.ag/swap/v1`
 * or any self-hosted / custom aggregator endpoint).
 *
 * Enforces `AUDREN_AUDITED_SWAP_ROUTERS` fail-closed by default unless `allowUnverifiedRouter: true`
 * or a custom `allowedRouterPrograms` list is provided.
 */
export async function fetchAggregatorPrivateSwapRoute(
  aggregatorBaseUrl: string,
  quoteParams: RouterQuoteParams,
  escrowAddress: string,
  options?: FetchSwapRouteOptions,
): Promise<{
  quote: Record<string, unknown>;
  swap: RouterSwapInstructionsResponse;
}> {
  const trimmed = aggregatorBaseUrl.trim();
  if (!trimmed || /[?#@]/.test(trimmed)) {
    throw new Error('aggregatorBaseUrl must not contain credentials, query, or hash');
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    throw new Error('aggregatorBaseUrl is not a valid URL');
  }
  const isHttps = parsedUrl.protocol === 'https:';
  const isLoopbackHttp =
    parsedUrl.protocol === 'http:' &&
    (parsedUrl.hostname === 'localhost' || parsedUrl.hostname === '127.0.0.1');
  if (!isHttps && !isLoopbackHttp) {
    throw new Error('aggregatorBaseUrl must use https:// (or http://localhost for local dev)');
  }
  const base = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, '')}`;
  const excluded = quoteParams.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
  const timeoutMs = options?.timeoutMs ?? 30_000;
  const makeSignal = (): AbortSignal | undefined => {
    if (options?.signal) return options.signal;
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' && timeoutMs > 0) {
      return AbortSignal.timeout(timeoutMs);
    }
    return undefined;
  };
  const safeMaxAccounts =
    typeof quoteParams.maxAccounts === 'number' &&
    Number.isFinite(quoteParams.maxAccounts) &&
    quoteParams.maxAccounts >= 1
      ? Math.min(64, Math.trunc(quoteParams.maxAccounts))
      : 28;
  const qs = new URLSearchParams({
    inputMint: quoteParams.inputMint,
    outputMint: quoteParams.outputMint,
    amount: quoteParams.amount,
    slippageBps: String(quoteParams.slippageBps),
    maxAccounts: String(safeMaxAccounts),
    ...(quoteParams.onlyDirectRoutes ? { onlyDirectRoutes: 'true' } : {}),
    ...(excluded.length > 0 ? { excludeDexes: excluded.join(',') } : {}),
  });
  const quoteRes = await fetch(`${base}/quote?${qs.toString()}`, {
    signal: makeSignal(),
    redirect: 'manual',
  });
  if (quoteRes.type === 'opaqueredirect' || (quoteRes.status >= 300 && quoteRes.status < 400)) {
    await quoteRes.body?.cancel?.().catch(() => {});
    throw new Error(`Aggregator /quote returned unexpected HTTP ${quoteRes.status || 302} redirect`);
  }
  if (!quoteRes.ok) {
    await quoteRes.body?.cancel?.().catch(() => {});
    throw new Error(`Aggregator /quote failed: HTTP ${quoteRes.status}`);
  }
  const quote = (await quoteRes.json()) as Record<string, unknown>;

  const swapRes = await fetch(`${base}/swap-instructions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    signal: makeSignal(),
    redirect: 'manual',
    body: JSON.stringify({
      quoteResponse: quote,
      userPublicKey: escrowAddress,
      wrapAndUnwrapSol: false,
      useSharedAccounts: false,
      dynamicComputeUnitLimit: false,
      skipUserAccountsRpcCalls: true,
    }),
  });
  if (swapRes.type === 'opaqueredirect' || (swapRes.status >= 300 && swapRes.status < 400)) {
    await swapRes.body?.cancel?.().catch(() => {});
    throw new Error(
      `Aggregator /swap-instructions returned unexpected HTTP ${swapRes.status || 302} redirect`,
    );
  }
  if (!swapRes.ok) {
    await swapRes.body?.cancel?.().catch(() => {});
    throw new Error(`Aggregator /swap-instructions failed: HTTP ${swapRes.status}`);
  }
  const swap = (await swapRes.json()) as RouterSwapInstructionsResponse;
  const ix = swap?.swapInstruction;
  if (
    !ix ||
    typeof ix !== 'object' ||
    typeof ix.programId !== 'string' ||
    ix.programId.length === 0 ||
    typeof ix.data !== 'string' ||
    ix.data.length === 0 ||
    !Array.isArray(ix.accounts) ||
    !ix.accounts.every(
      (a) =>
        Boolean(a) &&
        typeof a === 'object' &&
        typeof a.pubkey === 'string' &&
        a.pubkey.length > 0 &&
        typeof a.isSigner === 'boolean' &&
        typeof a.isWritable === 'boolean',
    )
  ) {
    throw new Error('Aggregator /swap-instructions returned an invalid swapInstruction');
  }
  if (ix.accounts.length > 64) {
    throw new Error(`Aggregator returned ${ix.accounts.length} router accounts (exceeds ExecViaEscrow max 64)`);
  }
  const uniquePubkeys = new Set(ix.accounts.map((a) => a.pubkey)).size;
  if (uniquePubkeys > 46) {
    throw new Error(`Aggregator returned ${uniquePubkeys} unique router accounts (exceeds Tx v1 safe budget 46)`);
  }
  if (!ix.accounts.some((a) => a.pubkey === escrowAddress)) {
    throw new Error(`Aggregator swapInstruction does not reference escrow PDA ${escrowAddress}`);
  }
  if (!options?.allowUnverifiedRouter) {
    const allowed = options?.allowedRouterPrograms ?? AUDREN_AUDITED_SWAP_ROUTERS;
    const routerProg = ix.programId;
    if (!allowed.includes(routerProg)) {
      throw new Error(`Aggregator returned unapproved swap router program: ${String(routerProg)}`);
    }
  }
  return { quote, swap };
}

/**
 * Locate `(escrowIdx, escrowInIdx, escrowOutIdx)` inside an arbitrary external program
 * account list for compatible PDA-signing instructions accepted by Audren's `ExecViaEscrow`.
 */
export function resolveEscrowIndices(
  actionAccounts: readonly RouterAccountMeta[],
  escrowAddress: string,
  escrowInAta: string,
  escrowOutAta: string,
): ResolvedEscrowIndices {
  if (!Array.isArray(actionAccounts)) {
    throw new RangeError('actionAccounts must be an array');
  }
  const escrowIdx = actionAccounts.findIndex((m) => m.pubkey === escrowAddress);
  const escrowInIdx = actionAccounts.findIndex((m) => m.pubkey === escrowInAta);
  const escrowOutIdx = actionAccounts.findIndex((m) => m.pubkey === escrowOutAta);
  if (escrowIdx < 0 || escrowInIdx < 0 || escrowOutIdx < 0) {
    throw new Error(
      `Missing escrow account in action instruction (escrow=${escrowIdx}, in=${escrowInIdx}, out=${escrowOutIdx})`,
    );
  }
  return { escrowIdx, escrowInIdx, escrowOutIdx };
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

export interface PreparedEscrowAccounts {
  escrowPda: string;
  escrowInAta: string;
  escrowOutAta: string;
  escrowIdx: number;
  escrowInIdx: number;
  escrowOutIdx: number;
  accounts: RouterAccountMeta[];
}

/**
 * High-level helper (mirrors Rust `prepare_escrow_accounts`): derives the sharded `escrow`
 * PDA and its input/output ATAs, locates `(escrowIdx, escrowInIdx, escrowOutIdx)`, strips
 * the external signer bit on `escrow` so Audren can sign via `invoke_signed`, and applies
 * Solana's transaction-wide writability promotion across `escrow`, escrow ATAs, and any
 * `extraWritablePubkeys`.
 */
export async function prepareEscrowAccounts(params: {
  poolId: number;
  shardId: number;
  inputMint: string;
  outputMint: string;
  inputTokenProgram?: string;
  outputTokenProgram?: string;
  actionAccounts: readonly RouterAccountMeta[];
  extraWritablePubkeys?: readonly string[];
  programId?: string;
}): Promise<PreparedEscrowAccounts> {
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const inputTp = params.inputTokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  const outputTp = params.outputTokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  const { address: vaultAuth } = deriveVaultAuthPdaSync(params.poolId, programId);
  const { address: vaultInAta } = deriveAssociatedTokenAddressSync(
    vaultAuth,
    params.inputMint,
    inputTp,
  );
  const { address: vaultOutAta } = deriveAssociatedTokenAddressSync(
    vaultAuth,
    params.outputMint,
    outputTp,
  );
  const { address: escrowPda } = await deriveEscrowPda(params.poolId, params.shardId, programId);
  const { address: escrowInAta } = await deriveAssociatedTokenAddress(
    escrowPda,
    params.inputMint,
    inputTp,
  );
  const { address: escrowOutAta } = await deriveAssociatedTokenAddress(
    escrowPda,
    params.outputMint,
    outputTp,
  );
  const { escrowIdx, escrowInIdx, escrowOutIdx } = resolveEscrowIndices(
    params.actionAccounts,
    escrowPda,
    escrowInAta,
    escrowOutAta,
  );
  const accounts = prepareEscrowAccountsForAudren(params.actionAccounts, escrowPda, [
    escrowInAta,
    escrowOutAta,
    vaultInAta,
    vaultOutAta,
    ...(params.extraWritablePubkeys ?? []),
  ]);
  return {
    escrowPda,
    escrowInAta,
    escrowOutAta,
    escrowIdx,
    escrowInIdx,
    escrowOutIdx,
    accounts,
  };
}

export interface PreparedExecAction {
  escrowPda: string;
  vaultAuth: string;
  vaultInAta: string;
  vaultOutAta: string;
  escrowInAta: string;
  escrowOutAta: string;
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
  outputMint: string;
  inputTokenProgram?: string;
  outputTokenProgram?: string;
  actionAccounts: readonly RouterAccountMeta[];
  payer?: string | null;
  relayerFeeRecipient?: string | null;
  extraWritablePubkeys?: readonly string[];
  programId?: string;
}): PreparedExecAction {
  if (!Number.isInteger(params.shardId) || params.shardId < 0 || params.shardId >= NUM_ESCROW_SHARDS) {
    throw new RangeError(`shardId must be in 0..${NUM_ESCROW_SHARDS - 1}, got ${params.shardId}`);
  }
  const programId = params.programId ?? AUDREN_PROGRAM_ID;
  const deniedTargets = new Set([
    programId,
    SYSTEM_PROGRAM_ID,
    CLASSIC_TOKEN_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID,
    ELGAMAL_REGISTRY_PROGRAM_ID,
  ]);
  if (deniedTargets.has(params.targetProgram)) {
    throw new Error(`targetProgram ${params.targetProgram} is on the on-chain ExecViaEscrow denylist`);
  }
  if (!Array.isArray(params.actionAccounts) || params.actionAccounts.length === 0 || params.actionAccounts.length > 64) {
    throw new RangeError('actionAccounts length must be in 1..=64');
  }
  const inputTp = params.inputTokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  const outputTp = params.outputTokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID;
  const { address: poolPda } = derivePoolPdaSync(params.poolId, programId);
  const { address: rootsPda } = deriveRootsPdaSync(params.poolId, programId);
  const { address: guardianPda } = deriveGuardianPdaSync(params.poolId, programId);
  const { address: vaultGuardIn } = deriveVaultGuardPdaSync(params.poolId, params.inputMint, programId);
  const { address: vaultGuardOut } = deriveVaultGuardPdaSync(params.poolId, params.outputMint, programId);
  const { address: vaultAuth } = deriveVaultAuthPdaSync(params.poolId, programId);
  const { address: escrowPda } = deriveEscrowPdaSync(params.poolId, params.shardId, programId);
  const { address: vaultInAta } = deriveAssociatedTokenAddressSync(vaultAuth, params.inputMint, inputTp);
  const { address: vaultOutAta } = deriveAssociatedTokenAddressSync(vaultAuth, params.outputMint, outputTp);
  const { address: escrowInAta } = deriveAssociatedTokenAddressSync(escrowPda, params.inputMint, inputTp);
  const { address: escrowOutAta } = deriveAssociatedTokenAddressSync(escrowPda, params.outputMint, outputTp);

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
    if (forbidden.has(meta.pubkey)) {
      throw new Error(`actionAccounts references forbidden Audren or ElGamal account: ${meta.pubkey}`);
    }
  }

  const promoted: string[] = [
    escrowPda,
    escrowInAta,
    escrowOutAta,
    vaultInAta,
    vaultOutAta,
  ];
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
