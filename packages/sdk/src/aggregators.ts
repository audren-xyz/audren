import { ed25519 } from '@noble/curves/ed25519.js';
import {
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from './constants.js';
import { deriveAssociatedTokenAddressSync, deriveEscrowPdaSync, toPubkeyBytes } from './pda.js';
import { AUDREN_AUDITED_SWAP_ROUTERS } from './relayer.js';
import {
  JUPITER_CPI_EXCLUDED_DEXES,
  computeSafeMaxRouterAccounts,
  prepareExecViaEscrowAction,
  type PreparedExecAction,
  type RouterSwapInstruction,
} from './swap.js';

/**
 * Plug-and-Play Multi-Aggregator Swap Router for Audren v2 `ExecViaEscrow` (`0x15`).
 *
 * Abstracts away provider-specific authentication (API keys, Bearer tokens, bloXroute auth headers,
 * OKX WebCrypto HMAC-SHA256 signing, Bedrock EdDSA JWTs), endpoint paths, quote-time vs.
 * instruction-time `escrow` PDA binding, fee account styles (ATA vs. owner wallet),
 * wrapper-instruction stripping, PDA-CPI excluded venue filtering, calibrated Compute Unit
 * budgets, and `'auto'` parallel best-price racing across Jupiter, DFlow, OKX, Titan, Bedrock,
 * bloXroute, and custom operator adapters.
 *
 * Zero runtime dependencies; uses `redirect: 'manual'` everywhere for full Cloudflare Workers
 * (`workerd`), Node.js 22+, Bun, Deno, and browser compatibility.
 */

export type SwapAggregatorId = 'jupiter' | 'bedrock' | 'dflow' | 'titan' | 'okx' | 'bloxroute';
export type SwapAggregatorSelection = SwapAggregatorId | 'auto' | (string & {});

export const SINGLE_HOP_ROUTER_CU_HEADROOM = 350_000;
export const MULTI_HOP_ROUTER_CU_HEADROOM = 550_000;
export const MAX_AGGREGATOR_TX_CU_LIMIT = 1_400_000;
/** On-chain `ExecViaEscrow` (`program/src/lib.rs`) hard ceiling for CPI router account metas. */
export const MAX_EXEC_ROUTER_CPI_ACCOUNTS = 64;
/** Safe unique router account ceiling leaving headroom for Audren v2's fixed `ExecViaEscrow` accounts inside Solana Tx v1's 64-key cap. */
export const MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS = 44;

const COMPUTE_BUDGET_PROGRAM = 'ComputeBudget111111111111111111111111111111';
const ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const SYSTEM_PROGRAM = '11111111111111111111111111111111';

const WRAPPER_PROGRAMS = new Set<string>([
  COMPUTE_BUDGET_PROGRAM,
  ATA_PROGRAM,
  SYSTEM_PROGRAM,
  CLASSIC_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
]);

export interface SwapAggregatorCapabilities {
  supportsPlatformFeeBps: boolean;
  supportsSwapInstructions: boolean;
  /** True when the provider binds `escrowPubkey` at quote time (Titan, OKX, bloXroute). */
  quoteRequiresUserPubkey: boolean;
  /** Fee side charged by this aggregator in ExactIn mode. */
  feeSide: 'output' | 'input' | 'either';
  /** Whether `feeAccount` expects the token ATA (Jupiter/DFlow/Titan/bloXroute) or owner wallet (OKX/Bedrock). */
  feeAccountStyle: 'ata' | 'owner_wallet';
  /**
   * True when the aggregator natively filters PDA-incompatible venues via an explicit
   * `programAuthority=true` parameter (so `AudrenSwapRouter` does not apply Jupiter's venue
   * exclusion list by default unless the caller supplies an explicit `excludeDexes`).
   */
  nativeProgramAuthoritySupport?: boolean;
  /**
   * True when the aggregator's `maxAccounts` limit includes shared base accounts (`escrow`,
   * input/output mints, token programs, escrow ATAs, system program, router program) rather than
   * counting only router-extra accounts. Used by `computeSafeMaxRouterAccounts` so adapters are
   * not unnecessarily squeezed inside Solana Transaction v1's 64-account budget.
   */
  maxAccountsIncludesBaseAccounts?: boolean;
}

export interface SwapRouteLegSummary {
  label: string;
  ammKey?: string;
  inputMint: string;
  outputMint: string;
  inAmount: string;
  outAmount: string;
  percent?: number;
}

export interface NormalizedSwapQuote {
  provider: string;
  inputMint: string;
  outputMint: string;
  inAmount: string;
  outAmount: string;
  otherAmountThreshold: string;
  slippageBps: number;
  priceImpactPct?: string | null;
  platformFee?: {
    amount: string;
    feeBps: number;
    mint: string;
  } | null;
  routePlan: Array<{ swapInfo: SwapRouteLegSummary; percent?: number }>;
  contextSlot?: number | null;
  latencyMs: number;
  rawQuote: Record<string, unknown>;
}

export interface RequiredEscrowAta {
  ata: string;
  owner: string;
  mint: string;
  tokenProgram: string;
}

export interface NormalizedSwapInstructions {
  provider: string;
  swapInstruction: RouterSwapInstruction;
  addressLookupTableAddresses: string[];
  computeUnitLimit: number;
  /** Optional Solana Transaction v1 heap size in bytes (`32_768..=262_144`, multiple of `1024`), e.g. for bloXroute split routes. */
  heapSize?: number;
  feeAccount: string | null;
  /**
   * Canonical `escrow`-owned intermediate-hop token accounts referenced as writable inside
   * `swapInstruction.accounts` (for example, `escrow` WSOL ATA on a 2-hop `USDC -> WSOL -> JLP`
   * DFlow/Jupiter/OKX/Titan/Bedrock route). Callers & gateways must initialize any missing
   * intermediate ATAs prior to `ExecViaEscrow` because `escrow` holds 0 lamports for CPI ATA rent.
   */
  intermediateEscrowAtas?: RequiredEscrowAta[];
  /**
   * Populated when an aggregator re-routes on live state during `/swap-instructions` (e.g.
   * Order OS ADR 0109 single-call `/swap-instructions` returning flattened live quote fields).
   */
  updatedQuote?: Record<string, unknown>;
}

const COMMON_BRIDGE_MINTS = [
  WSOL_MINT,
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT
];

function collectCandidateIntermediateMints(
  quoteResponse: Record<string, unknown> | undefined,
  inputMint: string,
  outputMint: string,
  extraCandidateMints?: readonly string[],
  swapAccounts?: readonly { pubkey: string; isWritable: boolean }[],
): string[] {
  const out = new Set<string>(COMMON_BRIDGE_MINTS);
  const add = (val: unknown) => {
    if (typeof val === 'string' && val.length >= 32 && val.length <= 44) {
      out.add(val);
    }
  };
  if (extraCandidateMints) {
    for (const m of extraCandidateMints) add(m);
  }
  if (swapAccounts) {
    // Mints referenced by multi-hop swaps appear as read-only accounts inside `swapInstruction.accounts`
    for (const a of swapAccounts) {
      if (!a.isWritable) add(a.pubkey);
    }
  }
  const walk = (node: unknown, depth: number) => {
    if (depth > 10 || !node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    const rec = node as Record<string, unknown>;
    add(rec.inputMint);
    add(rec.outputMint);
    add(rec.inMint);
    add(rec.outMint);
    add(rec.fromTokenAddress);
    add(rec.toTokenAddress);
    add(rec.tokenContractAddress);
    if (rec.swapInfo) walk(rec.swapInfo, depth + 1);
    if (rec.routePlan) walk(rec.routePlan, depth + 1);
    if (rec.route) walk(rec.route, depth + 1);
    if (rec.routerResult) walk(rec.routerResult, depth + 1);
    if (rec.steps) walk(rec.steps, depth + 1);
    if (rec.routeSteps) walk(rec.routeSteps, depth + 1);
    if (rec.legs) walk(rec.legs, depth + 1);
    if (rec.dexRouterList) walk(rec.dexRouterList, depth + 1);
    if (rec.subRouterList) walk(rec.subRouterList, depth + 1);
    if (rec.fromToken) walk(rec.fromToken, depth + 1);
    if (rec.toToken) walk(rec.toToken, depth + 1);
  };
  walk(quoteResponse, 0);
  out.delete(inputMint);
  out.delete(outputMint);
  return Array.from(out);
}

/**
 * Extract ONLY explicitly declared intermediate mints from route leg / hop structures in a quote
 * or refreshed quote (never seeding `COMMON_BRIDGE_MINTS`), so `onlyDirectRoutes=true` catches
 * multi-hop routes even when the swap instruction omits an intermediate escrow ATA.
 */
function extractDeclaredRouteIntermediateMints(
  quoteResponse: unknown,
  inputMint: string,
  outputMint: string,
): string[] {
  if (!quoteResponse || typeof quoteResponse !== 'object') return [];
  const out = new Set<string>();
  const add = (val: unknown) => {
    if (typeof val === 'string' && val.length >= 32 && val.length <= 44) {
      out.add(val);
    }
  };
  const walkRouteContainer = (node: unknown, inHopOrLeg: boolean, depth: number) => {
    if (depth > 10 || !node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) walkRouteContainer(item, inHopOrLeg, depth + 1);
      return;
    }
    const rec = node as Record<string, unknown>;
    if (inHopOrLeg) {
      add(rec.inputMint);
      add(rec.outputMint);
      add(rec.inMint);
      add(rec.outMint);
      add(rec.mint);
      add(rec.fromTokenAddress);
      add(rec.toTokenAddress);
      add(rec.tokenContractAddress);
      if (rec.fromToken) walkRouteContainer(rec.fromToken, true, depth + 1);
      if (rec.toToken) walkRouteContainer(rec.toToken, true, depth + 1);
      if (rec.swapInfo) walkRouteContainer(rec.swapInfo, true, depth + 1);
    }
    if (rec.routePlan) walkRouteContainer(rec.routePlan, true, depth + 1);
    if (rec.hops) walkRouteContainer(rec.hops, true, depth + 1);
    if (rec.steps) walkRouteContainer(rec.steps, true, depth + 1);
    if (rec.routeSteps) walkRouteContainer(rec.routeSteps, true, depth + 1);
    if (rec.legs) walkRouteContainer(rec.legs, true, depth + 1);
    if (rec.dexRouterList) walkRouteContainer(rec.dexRouterList, true, depth + 1);
    if (rec.subRouterList) walkRouteContainer(rec.subRouterList, true, depth + 1);
    if (rec.route) walkRouteContainer(rec.route, inHopOrLeg, depth + 1);
    if (rec.routerResult) walkRouteContainer(rec.routerResult, inHopOrLeg, depth + 1);
  };
  walkRouteContainer(quoteResponse, false, 0);
  out.delete(inputMint);
  out.delete(outputMint);
  return Array.from(out);
}

function assertOnlyDirectRouteSatisfied(
  providerLabel: string,
  inputMint: string,
  outputMint: string,
  routePlan: readonly { swapInfo?: { inputMint?: string; outputMint?: string } }[],
  intermediateMints: readonly string[] = [],
): void {
  if (intermediateMints.length > 0) {
    throw new Error(
      `Aggregator "${providerLabel}" returned a multi-hop route (${intermediateMints.join(', ')}) despite onlyDirectRoutes=true`,
    );
  }
  for (const leg of routePlan) {
    const legIn = leg.swapInfo?.inputMint;
    const legOut = leg.swapInfo?.outputMint;
    if ((legIn && legIn !== inputMint) || (legOut && legOut !== outputMint)) {
      throw new Error(
        `Aggregator "${providerLabel}" returned a multi-hop route (${String(legIn)} -> ${String(legOut)}) despite onlyDirectRoutes=true`,
      );
    }
  }
}

/**
 * Deterministically discover any intermediate-hop canonical `escrow`-owned ATAs referenced as
 * writable inside a multi-hop DEX `swapInstruction` (e.g. `escrow` WSOL ATA in a 2-hop
 * `USDC -> WSOL -> JLP` route). Zero RPC calls, zero false positives.
 */
export function discoverIntermediateEscrowAtas(params: {
  escrowPubkey: string;
  inputMint: string;
  outputMint: string;
  swapInstruction: RouterSwapInstruction;
  quoteResponse?: Record<string, unknown>;
  candidateMints?: readonly string[];
  prebuiltEscrowAtas?: readonly RequiredEscrowAta[];
}): RequiredEscrowAta[] {
  const writablePubkeys = new Set<string>();
  for (const acc of params.swapInstruction.accounts) {
    if (acc.isWritable) writablePubkeys.add(acc.pubkey);
  }
  if (writablePubkeys.size === 0) return [];

  const found: RequiredEscrowAta[] = [];
  const seenAta = new Set<string>();
  if (params.prebuiltEscrowAtas) {
    for (const pre of params.prebuiltEscrowAtas) {
      if (
        pre.owner === params.escrowPubkey &&
        pre.mint !== params.inputMint &&
        pre.mint !== params.outputMint &&
        writablePubkeys.has(pre.ata) &&
        !seenAta.has(pre.ata)
      ) {
        seenAta.add(pre.ata);
        found.push(pre);
      }
    }
  }

  const candidateMints = collectCandidateIntermediateMints(
    params.quoteResponse,
    params.inputMint,
    params.outputMint,
    params.candidateMints,
    params.swapInstruction.accounts,
  );
  for (const mint of candidateMints) {
    for (const tokenProgram of [CLASSIC_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
      let ata: string;
      try {
        ata = deriveAssociatedTokenAddressSync(params.escrowPubkey, mint, tokenProgram).address;
      } catch {
        continue;
      }
      if (writablePubkeys.has(ata) && !seenAta.has(ata)) {
        seenAta.add(ata);
        found.push({ ata, owner: params.escrowPubkey, mint, tokenProgram });
      }
    }
  }
  return found;
}

export interface SwapAdapterQuoteRequest {
  inputMint: string;
  outputMint: string;
  amount: string;
  slippageBps: number;
  onlyDirectRoutes?: boolean;
  maxAccounts?: number;
  /** Maximum hops per route path (`1..=8`; forced to `1` when `onlyDirectRoutes === true`; defaults to `2` on Bedrock & DFlow). */
  maxHops?: number;
  /** Maximum parallel route paths (`1..=8`; defaults to `1` on Bedrock to stay within `MAX_EXEC_ROUTER_CPI_ACCOUNTS = 64`). */
  maxPaths?: number;
  /** Maximum pool splits per hop (`1..=8`; defaults to `1` on Bedrock to avoid split `AccountMeta` bloat). */
  maxRouteSplits?: number;
  /** Enable/disable JIT alternate-venue groups (`false` by default on Bedrock; JIT alternates otherwise exceed the 64 `AccountMeta` CPI cap). */
  jit?: boolean;
  excludeDexes?: readonly string[];
  platformFeeBps?: number;
  /** Fee collector owner wallet (for `feeAccountStyle: 'owner_wallet'`, e.g. OKX/Bedrock). */
  feeOwnerWallet?: string;
  /** Fee collector token ATA (for `feeAccountStyle: 'ata'`, e.g. Jupiter/DFlow/Titan). */
  feeAccountAta?: string;
  /** Isolated Audren `escrow` PDA (required at quote time for Titan & OKX). */
  escrowPubkey?: string;
  /** Optional router allowlist used by meta-aggregators (Titan) when ranking sub-providers. */
  allowedRouterPrograms?: readonly string[];
  /** Optional opt-out of router allowlist checks during meta-aggregator sub-provider ranking. */
  allowUnverifiedRouter?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface SwapAdapterInstructionsRequest {
  quoteResponse: Record<string, unknown>;
  escrowPubkey: string;
  inputMint: string;
  outputMint: string;
  onlyDirectRoutes?: boolean;
  feeAccountAta?: string;
  feeOwnerWallet?: string;
  platformFeeBps?: number;
  excludeDexes?: readonly string[];
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface SwapAggregatorAdapter {
  readonly id: string;
  readonly name: string;
  readonly capabilities: SwapAggregatorCapabilities;
  isConfigured(): boolean;
  quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote>;
  swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions>;
  /** Optional cleanup hook zeroizing cached signing material (e.g. Bedrock Ed25519 seed). */
  dispose?(): void;
}

export interface SwapProviderStatus {
  id: string;
  name: string;
  enabled: boolean;
  configured: boolean;
  isDefault: boolean;
  capabilities: SwapAggregatorCapabilities;
}

export interface SwapQuoteCandidate {
  provider: string;
  outAmount?: string;
  latencyMs?: number;
  error?: string;
}

export interface AudrenSwapQuoteRequest extends SwapAdapterQuoteRequest {
  /** Specific provider id or `'auto'` to race all active providers for best `outAmount`. */
  provider?: SwapAggregatorSelection;
  /** Used to derive `escrowPubkey` automatically if omitted (defaults to pool 0, shard 0). */
  poolId?: number;
  shardId?: number;
  programId?: string;
  /** Optional per-request router allowlist override (checked for prebuilt adapters like OKX/Titan). */
  allowedRouterPrograms?: readonly string[];
  /** Optional per-request opt-out of prebuilt router allowlist checks. */
  allowUnverifiedRouter?: boolean;
}

export interface AudrenSwapQuoteResult {
  winner: NormalizedSwapQuote;
  /** All valid, venue-filtered, allowlist-checked quotes sorted best-`outAmount`-first (winner first, then runner-ups). */
  rankedQuotes?: NormalizedSwapQuote[];
  candidates: SwapQuoteCandidate[];
  escrowPubkey: string;
}

export interface AudrenBuildSwapInstructionsRequest {
  provider: string;
  quoteResponse: Record<string, unknown>;
  escrowPubkey: string;
  inputMint: string;
  outputMint: string;
  onlyDirectRoutes?: boolean;
  feeAccountAta?: string;
  feeOwnerWallet?: string;
  platformFeeBps?: number;
  excludeDexes?: readonly string[];
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface AudrenPlanPrivateSwapRequest {
  poolId: number;
  shardId: number;
  inputMint: string;
  outputMint: string;
  amount: string;
  slippageBps: number;
  provider?: SwapAggregatorSelection;
  inputTokenProgram?: string;
  outputTokenProgram?: string;
  onlyDirectRoutes?: boolean;
  maxAccounts?: number;
  /** Maximum hops per route path (`1..=8`; forced to `1` when `onlyDirectRoutes === true`; defaults to `2` on Bedrock & DFlow). */
  maxHops?: number;
  /** Maximum parallel route paths (`1..=8`; defaults to `1` on Bedrock to stay within `MAX_EXEC_ROUTER_CPI_ACCOUNTS = 64`). */
  maxPaths?: number;
  /** Maximum pool splits per hop (`1..=8`; defaults to `1` on Bedrock to avoid split `AccountMeta` bloat). */
  maxRouteSplits?: number;
  /** Enable/disable JIT alternate-venue groups (`false` by default on Bedrock). */
  jit?: boolean;
  excludeDexes?: readonly string[];
  platformFeeBps?: number;
  feeAccountAta?: string;
  feeOwnerWallet?: string;
  extraWritablePubkeys?: readonly string[];
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
  programId?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface AudrenPlannedPrivateSwap {
  provider: string;
  quote: NormalizedSwapQuote;
  candidates: SwapQuoteCandidate[];
  instructions: NormalizedSwapInstructions;
  prepared: PreparedExecAction;
}

export interface JupiterAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://api.jup.ag` (appends `/swap/v1` if omitted). */
  apiUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface DFlowAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://quote-api.dflow.net`. */
  apiUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface OkxAdapterConfig {
  apiKey?: string;
  secretKey?: string;
  passphrase?: string;
  /** Defaults to `https://web3.okx.com`. */
  apiUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface TitanAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://api.titan.exchange/api/v1` when `apiKey` is provided. */
  apiUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface BedrockAdapterConfig {
  apiUrl?: string;
  apiKey?: string;
  /**
   * Optional Ed25519 private signing key for Order OS `EdDSA` edge JWT authentication
   * (32-byte seed hex/base64/base64url, 64-byte Ed25519 keypair, 48-byte PKCS#8 DER, or JWK JSON).
   * Takes precedence over static `apiKey` when configured.
   */
  signingKey?: string;
  jwtKeyId?: string;
  jwtIssuer?: string;
  jwtAudience?: string;
  jwtSubject?: string;
  fetchImpl?: typeof fetch;
}

export interface BloxrouteAdapterConfig {
  /**
   * bloXroute Solana Aggregator API base URL.
   * Defaults to `https://api.blox.ag` when `authHeader` is provided,
   * or `https://api-dev.blox.ag` when `usePublicTestingEndpoint: true`.
   */
  apiUrl?: string;
  /**
   * bloXroute `Authorization` header token (sent verbatim with NO `Bearer` prefix).
   */
  authHeader?: string;
  /**
   * Explicitly opt into bloXroute's keyless public testing endpoint (`https://api-dev.blox.ag`)
   * when neither `apiUrl` nor `authHeader` is configured.
   */
  usePublicTestingEndpoint?: boolean;
  /** Fee side for `platformFeeBps`: `'outputMint'` (default) or `'inputMint'`. */
  platformFeeMode?: 'outputMint' | 'inputMint';
  /** Optional positive slippage capture share in bps (`0..=10000`). */
  positiveSlippageBps?: number;
  /** Optional positive slippage capture cap in bps (`0..=10000`). */
  positiveSlippageCapBps?: number;
  /** Optional token account receiving positive slippage proceeds (defaults to `feeAccountAta`). */
  positiveSlippageAccount?: string;
  /** Exclude venues incompatible with Jito bundles (`forJitoBundle=true`). */
  forJitoBundle?: boolean;
  fetchImpl?: typeof fetch;
}

export interface AudrenSwapRouterConfig {
  jupiter?: JupiterAdapterConfig;
  dflow?: DFlowAdapterConfig;
  okx?: OkxAdapterConfig;
  titan?: TitanAdapterConfig;
  bedrock?: BedrockAdapterConfig;
  bloxroute?: BloxrouteAdapterConfig;
  customAdapters?: readonly SwapAggregatorAdapter[];
  /** Restrict active adapters to this allowlist (defaults to all registered adapters). */
  enabledProviders?: readonly string[];
  /** Default selection when `provider` is omitted in `quote()` / `planPrivateSwap()` (defaults to `'auto'`). */
  defaultProvider?: SwapAggregatorSelection;
  /** Default HTTP timeout in ms (defaults to `10_000`). */
  timeoutMs?: number;
  /** Default router program allowlist (defaults to `AUDREN_AUDITED_SWAP_ROUTERS`). */
  allowedRouterPrograms?: readonly string[];
  /** Disable fail-closed `AUDREN_AUDITED_SWAP_ROUTERS` validation by default (use with caution). */
  allowUnverifiedRouter?: boolean;
  /** Optional custom `fetch` implementation for testing or proxying. */
  fetchImpl?: typeof fetch;
}

export function computeAggregatorExecCuLimit(params: {
  reportedRouterCu?: number;
  routeHopCount?: number | null;
  forceMultiHopHeadroom?: boolean;
}): number {
  const reported =
    typeof params.reportedRouterCu === 'number' &&
    Number.isFinite(params.reportedRouterCu) &&
    params.reportedRouterCu > 0
      ? Math.trunc(params.reportedRouterCu)
      : null;
  const hopCount =
    typeof params.routeHopCount === 'number' &&
    Number.isFinite(params.routeHopCount) &&
    params.routeHopCount > 0
      ? Math.trunc(params.routeHopCount)
      : null;
  const isSingleHopDirect = !params.forceMultiHopHeadroom && hopCount === 1;
  const useMultiHopFloor =
    params.forceMultiHopHeadroom === true ||
    (hopCount !== null && hopCount > 1) ||
    (!isSingleHopDirect && reported === null);
  const minHeadroom = useMultiHopFloor ? MULTI_HOP_ROUTER_CU_HEADROOM : SINGLE_HOP_ROUTER_CU_HEADROOM;
  const routerCu = Math.max(reported ?? minHeadroom, minHeadroom);
  return Math.min(CU_LIMIT_EXEC_VIA_ESCROW_BASE + routerCu, MAX_AGGREGATOR_TX_CU_LIMIT);
}

function normalizeVenueName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * Returns the first PDA-CPI-hostile venue label present in `quote.routePlan`, or `null`
 * if every leg is safe to execute through Audren v2's `ExecViaEscrow` (`0x15`) PDA CPI.
 */
export function findExcludedCpiVenue(
  quote: Pick<NormalizedSwapQuote, 'routePlan'>,
  excludedDexes: readonly string[] = JUPITER_CPI_EXCLUDED_DEXES,
): string | null {
  const normalizedExcluded = excludedDexes
    .map((name) => ({ name, norm: normalizeVenueName(name) }))
    .filter((entry) => entry.norm.length > 0);
  if (normalizedExcluded.length === 0) return null;
  for (const leg of quote.routePlan ?? []) {
    const rawLabel = leg?.swapInfo?.label;
    const label = typeof rawLabel === 'string' ? rawLabel.trim() : '';
    if (!label) continue;
    const norm = normalizeVenueName(label);
    if (!norm) continue;
    for (const ex of normalizedExcluded) {
      if (norm === ex.norm || norm.includes(ex.norm)) {
        return label;
      }
    }
  }
  return null;
}

const U64_MAX = 0xffff_ffff_ffff_ffffn;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function attachAudrenQuoteParams<T extends Record<string, unknown>>(
  raw: T,
  onlyDirectRoutes: boolean | undefined,
): T {
  if (!onlyDirectRoutes) return raw;
  const existing = isPlainObject(raw._audrenQuoteParams) ? raw._audrenQuoteParams : {};
  return {
    ...raw,
    _audrenQuoteParams: { ...existing, onlyDirectRoutes: true },
  };
}

function stripAudrenQuoteParams(quoteResponse: unknown): unknown {
  if (!isPlainObject(quoteResponse) || !('_audrenQuoteParams' in quoteResponse)) {
    return quoteResponse;
  }
  const copy: Record<string, unknown> = { ...quoteResponse };
  delete copy._audrenQuoteParams;
  return copy;
}

function defaultFetchImpl(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return globalThis.fetch(input, init);
}

function validateAggregatorBaseUrl(raw: string, providerLabel: string): string {
  const trimmed = raw.trim();
  if (!trimmed || /[?#@]/.test(trimmed)) {
    throw new Error(`${providerLabel} base URL must not contain credentials, query, or hash`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${providerLabel} base URL is not a valid URL`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${providerLabel} base URL must not contain credentials, query, or hash`);
  }
  const isHttps = parsed.protocol === 'https:';
  const isLoopbackHttp =
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (!isHttps && !isLoopbackHttp) {
    throw new Error(`${providerLabel} base URL must use https:// (or http://localhost for local dev)`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

interface ManagedFetchSignal {
  signal: AbortSignal | undefined;
  cleanup: () => void;
}

const NOOP_CLEANUP = (): void => {};

function buildFetchSignal(signal?: AbortSignal, timeoutMs = 10_000): ManagedFetchSignal {
  const timeoutSignal =
    typeof AbortSignal !== 'undefined' &&
    typeof AbortSignal.timeout === 'function' &&
    timeoutMs > 0
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
  if (!signal) return { signal: timeoutSignal, cleanup: NOOP_CLEANUP };
  if (!timeoutSignal) return { signal, cleanup: NOOP_CLEANUP };
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([signal, timeoutSignal]), cleanup: NOOP_CLEANUP };
  }
  const ctrl = new AbortController();
  const onCallerAbort = (): void => {
    cleanup();
    if (!ctrl.signal.aborted) ctrl.abort(signal.reason);
  };
  const onTimeoutAbort = (): void => {
    cleanup();
    if (!ctrl.signal.aborted) ctrl.abort(timeoutSignal.reason);
  };
  const cleanup = (): void => {
    signal.removeEventListener('abort', onCallerAbort);
    timeoutSignal.removeEventListener('abort', onTimeoutAbort);
  };
  if (signal.aborted) {
    ctrl.abort(signal.reason);
    return { signal: ctrl.signal, cleanup: NOOP_CLEANUP };
  }
  if (timeoutSignal.aborted) {
    ctrl.abort(timeoutSignal.reason);
    return { signal: ctrl.signal, cleanup: NOOP_CLEANUP };
  }
  signal.addEventListener('abort', onCallerAbort, { once: true });
  timeoutSignal.addEventListener('abort', onTimeoutAbort, { once: true });
  return { signal: ctrl.signal, cleanup };
}

function bindManagedResponse(res: Response, managed: ManagedFetchSignal): Response {
  const signal = managed.signal;
  if (!signal || managed.cleanup === NOOP_CLEANUP) {
    return res;
  }
  const runBodyRead = async <T>(read: () => Promise<T>): Promise<T> => {
    if (signal.aborted) {
      await res.body?.cancel?.().catch(() => {});
      managed.cleanup();
      throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
    }
    let onAbort: (() => void) | null = null;
    try {
      const abortPromise = new Promise<never>((_, reject) => {
        onAbort = () => {
          void res.body?.cancel?.().catch(() => {});
          reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
        };
        signal.addEventListener('abort', onAbort, { once: true });
      });
      return await Promise.race([read(), abortPromise]);
    } finally {
      if (onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      managed.cleanup();
    }
  };
  const rawBody = res.body;
  const wrappedBody =
    rawBody && typeof rawBody.cancel === 'function'
      ? new Proxy(rawBody, {
          get(target, prop) {
            if (prop === 'cancel') {
              return (reason?: unknown) => {
                const cancelPromise = target.cancel(reason);
                cancelPromise.catch(() => {});
                if (!signal) {
                  managed.cleanup();
                  return cancelPromise;
                }
                return runBodyRead(() => cancelPromise);
              };
            }
            if (prop === 'getReader' && typeof target.getReader === 'function') {
              return (...args: unknown[]) => {
                const reader = (target.getReader as (...a: unknown[]) => ReadableStreamDefaultReader<Uint8Array>)(
                  ...args,
                );
                if (!signal) return reader;
                const raceReaderAbort = async <T>(
                  op: () => Promise<T>,
                  cleanupOnSettle: boolean,
                  onAbortSideEffect?: () => void,
                ): Promise<T> => {
                  if (signal.aborted) {
                    onAbortSideEffect?.();
                    managed.cleanup();
                    throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
                  }
                  let onAbort: (() => void) | undefined;
                  try {
                    const abortPromise = new Promise<never>((_, reject) => {
                      onAbort = () => {
                        onAbortSideEffect?.();
                        managed.cleanup();
                        reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
                      };
                      signal.addEventListener('abort', onAbort, { once: true });
                    });
                    return await Promise.race([op(), abortPromise]);
                  } finally {
                    if (onAbort) signal.removeEventListener('abort', onAbort);
                    if (cleanupOnSettle) managed.cleanup();
                  }
                };
                return new Proxy(reader, {
                  get(rTarget, rProp) {
                    if (rProp === 'read') {
                      return async () => {
                        const resChunk = await raceReaderAbort(
                          () => rTarget.read(),
                          false,
                          () => {
                            void rTarget.cancel(signal.reason).catch(() => {});
                          },
                        );
                        if (resChunk.done) {
                          managed.cleanup();
                        }
                        return resChunk;
                      };
                    }
                    if (rProp === 'cancel') {
                      return (reason?: unknown) => {
                        // Codex R12 #16: Keep the fallback deadline active while awaiting stream
                        // cancellation so a hanging `cancel()` cannot outrun the request timeout.
                        const cancelPromise = rTarget.cancel(reason);
                        cancelPromise.catch(() => {});
                        return raceReaderAbort(() => cancelPromise, true);
                      };
                    }
                    if (rProp === 'releaseLock') {
                      return () => {
                        managed.cleanup();
                        return rTarget.releaseLock();
                      };
                    }
                    const rVal = Reflect.get(rTarget, rProp, rTarget);
                    return typeof rVal === 'function' ? rVal.bind(rTarget) : rVal;
                  },
                });
              };
            }
            const val = Reflect.get(target, prop, target);
            return typeof val === 'function' ? val.bind(target) : val;
          },
        })
      : rawBody;
  return new Proxy(res, {
    get(target, prop) {
      if (prop === 'text') return () => runBodyRead(() => target.text());
      if (prop === 'json') return () => runBodyRead(() => target.json());
      if (prop === 'arrayBuffer') return () => runBodyRead(() => target.arrayBuffer());
      if (prop === 'body') return wrappedBody;
      const val = Reflect.get(target, prop, target);
      return typeof val === 'function' ? val.bind(target) : val;
    },
  });
}

async function safeAggregatorFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: Omit<RequestInit, 'signal'> & { signal?: AbortSignal | ManagedFetchSignal },
  providerLabel: string,
): Promise<Response> {
  const managed =
    init.signal && typeof init.signal === 'object' && 'cleanup' in init.signal
      ? init.signal
      : { signal: init.signal, cleanup: NOOP_CLEANUP };
  let handedOff = false;
  try {
    const res = await fetchImpl(url, {
      ...init,
      signal: managed.signal,
      // Cloudflare Workers (`workerd`) throws on `redirect: 'error'`; use `'manual'` and reject 3xx explicitly
      redirect: 'manual',
    });
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      // Codex R13 #9: Race redirect body cancellation against the managed abort signal so a
      // stalled body.cancel() can never overrun an explicit timeoutMs deadline.
      if (res.body?.cancel) {
        const cancelPromise = Promise.resolve(res.body.cancel()).catch(() => {});
        const sig = managed.signal;
        if (!sig) {
          await cancelPromise;
        } else if (!sig.aborted) {
          let onAbort: (() => void) | undefined;
          try {
            await Promise.race([
              cancelPromise,
              new Promise<void>((resolve) => {
                onAbort = () => resolve();
                sig.addEventListener('abort', onAbort, { once: true });
              }),
            ]);
          } finally {
            if (onAbort) sig.removeEventListener('abort', onAbort);
          }
        }
      }
      throw new Error(
        res.type === 'opaqueredirect'
          ? `${providerLabel} returned unexpected opaque HTTP redirect`
          : `${providerLabel} returned unexpected HTTP ${res.status} redirect`,
      );
    }
    // Codex R10 #14: Keep fallback abort listeners armed until the HTTP body is consumed or
    // cancelled so stalled response bodies still honor the timeout on runtimes without `AbortSignal.any`.
    handedOff = true;
    return bindManagedResponse(res, managed);
  } finally {
    if (!handedOff) {
      managed.cleanup();
    }
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64Any(str: string): Uint8Array {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.length % 4 === 0 ? norm : norm + '='.repeat(4 - (norm.length % 4));
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function parseEd25519Seed32(raw: string): Uint8Array {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Bedrock signingKey must not be empty');
  let bytes: Uint8Array;
  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      // Never propagate raw V8 SyntaxError snippets that could include secret key material
      throw new Error('Bedrock signingKey JWK is not valid JSON');
    }
    if (!isPlainObject(parsed)) {
      throw new Error('Bedrock signingKey JWK must be a JSON object');
    }
    if (parsed.kty !== undefined && parsed.kty !== 'OKP') {
      throw new Error('Bedrock signingKey JWK must have kty "OKP"');
    }
    if (parsed.crv !== undefined && parsed.crv !== 'Ed25519') {
      throw new Error('Bedrock signingKey JWK must have crv "Ed25519"');
    }
    if (typeof parsed.d !== 'string' || !parsed.d.trim()) {
      throw new Error('Bedrock signingKey JWK missing "d" private key field');
    }
    try {
      bytes = decodeBase64Any(parsed.d.trim());
    } catch {
      throw new Error('Bedrock signingKey JWK "d" is not valid base64');
    }
  } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
  } else {
    const body = trimmed.startsWith('-----BEGIN')
      ? trimmed.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
      : trimmed;
    try {
      bytes = decodeBase64Any(body);
    } catch {
      throw new Error('Bedrock signingKey is not valid base64 or hex');
    }
  }
  let seed: Uint8Array;
  if (bytes.byteLength === 32) {
    seed = bytes;
  } else if (bytes.byteLength === 64) {
    seed = bytes.subarray(0, 32);
    const derivedPub = ed25519.getPublicKey(seed);
    for (let i = 0; i < 32; i++) {
      if (derivedPub[i] !== bytes[32 + i]) {
        throw new Error('Bedrock 64-byte signingKey embedded public key mismatch');
      }
    }
  } else if (
    bytes.byteLength === 48 &&
    ED25519_PKCS8_PREFIX.every((b, idx) => bytes[idx] === b)
  ) {
    seed = bytes.subarray(16, 48);
  } else {
    throw new Error(`Bedrock signingKey has unsupported byte length (${bytes.byteLength})`);
  }
  if (seed.every((b) => b === 0)) {
    throw new Error('Bedrock signingKey must not be all-zero');
  }
  return seed;
}

const JWT_TEXT_ENCODER = new TextEncoder();

function signBedrockEdDsaJwt(
  seed32: Uint8Array,
  opts: { kid: string; iss: string; aud: string; sub: string },
): string {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('Bedrock EdDSA JWT signing requires WebCrypto crypto.getRandomValues');
  }
  const now = Math.floor(Date.now() / 1000);
  const reqBytes = new Uint8Array(8);
  crypto.getRandomValues(reqBytes);
  const reqId = `audren-${bytesToBase64Url(reqBytes)}`;
  const hdr = bytesToBase64Url(
    JWT_TEXT_ENCODER.encode(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: opts.kid })),
  );
  const pay = bytesToBase64Url(
    JWT_TEXT_ENCODER.encode(
      JSON.stringify({
        iss: opts.iss,
        aud: opts.aud,
        sub: opts.sub,
        iat: now,
        exp: now + 120,
        request: reqId,
      }),
    ),
  );
  const sig = ed25519.sign(JWT_TEXT_ENCODER.encode(`${hdr}.${pay}`), seed32);
  return `${hdr}.${pay}.${bytesToBase64Url(sig)}`;
}

function parsePositiveUintString(v: unknown): bigint | null {
  if (typeof v === 'bigint') {
    return v > 0n && v <= U64_MAX ? v : null;
  }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v <= 0) return null;
    return BigInt(v);
  }
  if (typeof v !== 'string') return null;
  if (!/^\d+$/.test(v) || v.length > 20) return null;
  const bi = BigInt(v);
  return bi > 0n && bi <= U64_MAX ? bi : null;
}

function parseNonNegUintString(v: unknown): bigint | null {
  if (typeof v === 'bigint') {
    return v >= 0n && v <= U64_MAX ? v : null;
  }
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) return null;
    return BigInt(v);
  }
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  if (!/^\d+$/.test(trimmed) || trimmed.length > 20) return null;
  const bi = BigInt(trimmed);
  return bi >= 0n && bi <= U64_MAX ? bi : null;
}

function validateQuoteParams(req: SwapAdapterQuoteRequest): void {
  if (typeof req.inputMint !== 'string' || !req.inputMint.trim() || typeof req.outputMint !== 'string' || !req.outputMint.trim()) {
    throw new RangeError('inputMint and outputMint must be non-empty mint pubkey strings');
  }
  try {
    toPubkeyBytes(req.inputMint.trim());
    toPubkeyBytes(req.outputMint.trim());
  } catch {
    throw new RangeError('inputMint and outputMint must be valid 32-byte Base58 Solana pubkeys');
  }
  if (req.inputMint.trim() === req.outputMint.trim()) {
    throw new RangeError('inputMint and outputMint must be distinct');
  }
  if (typeof req.amount !== 'string' || parsePositiveUintString(req.amount) === null) {
    throw new RangeError('amount must be a positive base-10 u64 integer string');
  }
  if (!Number.isInteger(req.slippageBps) || req.slippageBps < 0 || req.slippageBps >= 10_000) {
    throw new RangeError('slippageBps must be an integer between 0 and 9999');
  }
  if (
    req.platformFeeBps !== undefined &&
    (!Number.isInteger(req.platformFeeBps) || req.platformFeeBps < 0 || req.platformFeeBps > 1_000)
  ) {
    throw new RangeError('platformFeeBps must be an integer between 0 and 1000');
  }
  for (const [label, value] of [
    ['maxHops', req.maxHops],
    ['maxPaths', req.maxPaths],
    ['maxRouteSplits', req.maxRouteSplits],
  ] as const) {
    if (value !== undefined && (!Number.isInteger(value) || value < 1 || value > 8)) {
      throw new RangeError(`${label} must be an integer between 1 and 8`);
    }
  }
  if (req.jit !== undefined && typeof req.jit !== 'boolean') {
    throw new RangeError('jit must be a boolean');
  }
}

function validateQuotedSlippageAndMinOut(
  providerLabel: string,
  outBi: bigint,
  reqSlippageBps: number,
  rawSlippageBps: unknown,
  rawThreshold: unknown,
): { effectiveSlippageBps: number; thresholdBi: bigint } {
  // Codex R13 #4 + R14 #1: Fail closed across ALL swap adapters if a provider widens `slippageBps`
  // above the caller's request OR supplies an `otherAmountThreshold` below `floor(out * (10000 - slippageBps) / 10000)`.
  let effectiveSlippageBps = reqSlippageBps;
  if (rawSlippageBps !== undefined && rawSlippageBps !== null) {
    const rawSlip =
      typeof rawSlippageBps === 'number'
        ? rawSlippageBps
        : typeof rawSlippageBps === 'string' && /^\d+$/.test(rawSlippageBps.trim())
          ? Number(rawSlippageBps.trim())
          : NaN;
    if (!Number.isInteger(rawSlip) || rawSlip < 0 || rawSlip > reqSlippageBps) {
      throw new Error(
        `${providerLabel} returned slippageBps (${String(rawSlippageBps)}) exceeding requested limit (${reqSlippageBps})`,
      );
    }
    effectiveSlippageBps = rawSlip;
  }
  const exactFloor = (outBi * BigInt(10_000 - effectiveSlippageBps)) / 10_000n;
  const requiredMinOut = exactFloor > 0n ? exactFloor : 1n;
  if (rawThreshold !== undefined && rawThreshold !== null) {
    const parsedThresh = parsePositiveUintString(rawThreshold);
    if (parsedThresh === null || parsedThresh > outBi) {
      throw new Error(`${providerLabel} returned invalid otherAmountThreshold`);
    }
    if (parsedThresh < requiredMinOut) {
      throw new Error(
        `${providerLabel} returned otherAmountThreshold (${parsedThresh.toString()}) below slippage minimum (${requiredMinOut.toString()})`,
      );
    }
    return { effectiveSlippageBps, thresholdBi: parsedThresh };
  }
  return { effectiveSlippageBps, thresholdBi: requiredMinOut };
}

function isValidRouterInstruction(v: unknown): v is RouterSwapInstruction {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const ix = v as Record<string, unknown>;
  if (
    typeof ix.programId !== 'string' ||
    ix.programId.length === 0 ||
    typeof ix.data !== 'string' ||
    ix.data.length === 0 ||
    !Array.isArray(ix.accounts)
  ) {
    return false;
  }
  return ix.accounts.every(
    (a) =>
      Boolean(a) &&
      typeof a === 'object' &&
      !Array.isArray(a) &&
      typeof (a as Record<string, unknown>).pubkey === 'string' &&
      ((a as Record<string, unknown>).pubkey as string).length > 0 &&
      typeof (a as Record<string, unknown>).isSigner === 'boolean' &&
      typeof (a as Record<string, unknown>).isWritable === 'boolean',
  );
}

class PrebuiltRouteBoundsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PrebuiltRouteBoundsError';
  }
}

async function cancelBodyQuietly(res: Response): Promise<void> {
  try {
    await res.body?.cancel?.();
  } catch {
    // ignore already-locked or closed stream
  }
}

async function readBoundedText(res: Response, maxBytes = 4_096): Promise<string> {
  const reader = res.body?.getReader?.();
  if (!reader) {
    return (await res.text()).slice(0, maxBytes);
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const remaining = maxBytes - total;
        const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
        chunks.push(slice);
        total += slice.byteLength;
        if (value.byteLength >= remaining) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // already released
    }
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}

async function readSafeErrorSnippet(res: Response): Promise<string> {
  try {
    const raw = (await readBoundedText(res, 4_096)).trim();
    if (!raw) return '';
    let detail = '';
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object') {
        const candidate = parsed.error ?? parsed.message ?? parsed.errorCode ?? parsed.msg;
        if (typeof candidate === 'string' && candidate.trim()) {
          detail = candidate.trim();
        }
      }
    } catch {
      if (!raw.startsWith('<')) detail = raw.slice(0, 512);
    }
    return detail
      .replace(/https?:\/\/\S+/gi, '[redacted-url]')
      .replace(/\s+/g, ' ')
      .slice(0, 180);
  } catch {
    await cancelBodyQuietly(res);
    return '';
  }
}

function swapHttpHint(status: number): string {
  if (status === 400 || status === 404) {
    return 'no compatible swap route available for this pair or amount';
  }
  if (status === 409) {
    return 'quote expired because market price moved beyond slippage; re-quote and retry';
  }
  if (status === 429) {
    return 'aggregator rate-limited; retry shortly';
  }
  if (status >= 500) {
    return 'aggregator temporarily unavailable; retry shortly';
  }
  return '';
}

async function formatSwapHttpError(
  providerLabel: string,
  endpoint: 'quote' | 'swap-instructions',
  res: Response,
): Promise<string> {
  const snippet = await readSafeErrorSnippet(res);
  const hint = swapHttpHint(res.status);
  const detail = snippet || hint;
  return detail
    ? `${providerLabel} ${endpoint} HTTP ${res.status}: ${detail}`
    : `${providerLabel} ${endpoint} HTTP ${res.status}`;
}

function validatePrebuiltEscrowInstructionBounds(
  ixs: readonly RouterSwapInstruction[],
  escrowPubkey: string,
  providerLabel: string,
): { swapIx: RouterSwapInstruction; strippedEscrowAtas: RequiredEscrowAta[] } {
  const strippedEscrowAtas: RequiredEscrowAta[] = [];
  const seenAta = new Set<string>();
  for (const ix of ixs) {
    if (ix.programId === ATA_PROGRAM && ix.accounts.length >= 6) {
      const ata = ix.accounts[1]?.pubkey;
      const owner = ix.accounts[2]?.pubkey;
      const mint = ix.accounts[3]?.pubkey;
      const tokenProgram = ix.accounts[5]?.pubkey;
      if (
        owner === escrowPubkey &&
        ata &&
        mint &&
        (tokenProgram === CLASSIC_TOKEN_PROGRAM_ID || tokenProgram === TOKEN_2022_PROGRAM_ID) &&
        !seenAta.has(ata)
      ) {
        try {
          const derived = deriveAssociatedTokenAddressSync(owner, mint, tokenProgram).address;
          if (derived === ata) {
            seenAta.add(ata);
            strippedEscrowAtas.push({ ata, owner, mint, tokenProgram });
          }
        } catch {
          // ignore non-canonical or invalid pubkey in wrapper ix
        }
      }
    }
  }

  const nonWrapper = ixs.filter((ix) => !WRAPPER_PROGRAMS.has(ix.programId));
  if (nonWrapper.length !== 1) {
    throw new PrebuiltRouteBoundsError(
      `${providerLabel} route must expose exactly 1 non-wrapper swap instruction (got ${nonWrapper.length})`,
    );
  }
  const swapIx = nonWrapper[0]!;
  if (!swapIx.accounts.some((a) => a.pubkey === escrowPubkey)) {
    throw new Error(`${providerLabel} did not include an escrow-signed swap instruction`);
  }
  if (swapIx.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
    throw new PrebuiltRouteBoundsError(
      `${providerLabel} route requires ${swapIx.accounts.length} router accounts (exceeds ExecViaEscrow max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
    );
  }
  const uniquePubkeys = new Set(swapIx.accounts.map((a) => a.pubkey)).size;
  if (uniquePubkeys > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
    throw new PrebuiltRouteBoundsError(
      `${providerLabel} route requires ${uniquePubkeys} unique router accounts (exceeds Tx v1 safe budget ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
    );
  }
  return { swapIx, strippedEscrowAtas };
}

function extractPrebuiltRouterProgramId(rawQuote: Record<string, unknown>): string | null {
  if (typeof rawQuote.routerProgramId === 'string' && rawQuote.routerProgramId.length > 0) {
    return rawQuote.routerProgramId;
  }
  return null;
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (!signal) return new Promise((resolve) => setTimeout(resolve, ms));
  if (signal.aborted) {
    return Promise.reject(signal.reason instanceof Error ? signal.reason : new Error('Aborted'));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason instanceof Error ? signal.reason : new Error('Aborted'));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

// ---------------------------------------------------------------------------
// 1. Jupiter Swap v1 Adapter
// ---------------------------------------------------------------------------

interface JupRoutePlanItem {
  swapInfo?: {
    ammKey?: string;
    label?: string;
    inputMint?: string;
    outputMint?: string;
    inAmount?: string;
    outAmount?: string;
  };
  percent?: number;
}

interface JupQuoteRaw extends Record<string, unknown> {
  inputMint?: string;
  outputMint?: string;
  inAmount?: string;
  outAmount?: string;
  otherAmountThreshold?: string;
  slippageBps?: number;
  priceImpactPct?: string;
  contextSlot?: number;
  platformFee?: { amount?: string; feeBps?: number } | null;
  routePlan?: JupRoutePlanItem[];
}

export function createJupiterSwapAdapter(config: JupiterAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const apiKey = config.apiKey?.trim() ?? '';
  const rawUrl = config.apiUrl?.trim() ?? '';

  const resolveBase = (): string => {
    const base = validateAggregatorBaseUrl(rawUrl || 'https://api.jup.ag', 'Jupiter');
    return base.endsWith('/swap/v1') ? base : `${base}/swap/v1`;
  };

  const makeHeaders = (): Record<string, string> => ({
    accept: 'application/json',
    'content-type': 'application/json',
    ...(apiKey ? { 'x-api-key': apiKey } : {}),
  });

  const fetchWithRetry = async (
    pathAndQuery: string,
    init: { method?: string; body?: string; signal?: AbortSignal; timeoutMs?: number },
  ): Promise<Response> => {
    const base = resolveBase();
    const headers = makeHeaders();
    const retryDelays = [300, 750];
    let lastRes: Response | null = null;
    for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
      const res = await safeAggregatorFetch(
        fetchImpl,
        `${base}${pathAndQuery}`,
        {
          method: init.method ?? 'GET',
          headers,
          body: init.body,
          signal: buildFetchSignal(init.signal, init.timeoutMs ?? 10_000),
        },
        'Jupiter',
      );
      if (res.ok || (res.status !== 429 && res.status < 500)) return res;
      lastRes = res;
      if (attempt < retryDelays.length) {
        await res.body?.cancel?.().catch(() => {});
        const retryAfter = Number(res.headers.get('retry-after') ?? '');
        const delayMs =
          Number.isFinite(retryAfter) && retryAfter > 0
            ? Math.min(Math.max(retryAfter * 1000, 250), 1_500)
            : retryDelays[attempt]!;
        await sleepAbortable(delayMs, init.signal);
      }
    }
    return lastRes!;
  };

  return {
    id: 'jupiter',
    name: 'Jupiter Swap v1',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      feeSide: 'output',
      feeAccountStyle: 'ata',
      nativeProgramAuthoritySupport: false,
      maxAccountsIncludesBaseAccounts: true,
    },

    isConfigured(): boolean {
      return Boolean(apiKey || rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      if (!this.isConfigured()) {
        throw new Error('Jupiter adapter not configured (set apiKey or apiUrl)');
      }
      const t0 = Date.now();
      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const excluded = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const doFetch = async (
        directOnly: boolean,
      ): Promise<{ ok: true; data: JupQuoteRaw } | { ok: false; status: number; detail: string }> => {
        const safeMaxAccounts =
          typeof req.maxAccounts === 'number' &&
          Number.isFinite(req.maxAccounts) &&
          req.maxAccounts >= 1
            ? Math.min(64, Math.trunc(req.maxAccounts))
            : directOnly
              ? 24
              : 28;
        const qs = new URLSearchParams({
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          amount: canonicalAmount,
          slippageBps: String(req.slippageBps),
          maxAccounts: String(safeMaxAccounts),
          ...(excluded.length > 0 ? { excludeDexes: excluded.join(',') } : {}),
          ...(directOnly ? { onlyDirectRoutes: 'true' } : {}),
          ...(req.platformFeeBps && req.platformFeeBps > 0
            ? { platformFeeBps: String(req.platformFeeBps) }
            : {}),
        });
        const res = await fetchWithRetry(`/quote?${qs.toString()}`, {
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        });
        if (!res.ok) {
          const detail = await readSafeErrorSnippet(res);
          return { ok: false, status: res.status, detail };
        }
        const json = await res.json();
        if (!isPlainObject(json)) throw new Error('Jupiter returned non-object quote JSON');
        return { ok: true, data: json as JupQuoteRaw };
      };

      const wantDirect = req.onlyDirectRoutes ?? true;
      let first = await doFetch(wantDirect);
      if (
        !first.ok &&
        wantDirect &&
        req.onlyDirectRoutes === undefined &&
        !req.signal?.aborted &&
        (first.status === 400 || first.status === 404)
      ) {
        first = await doFetch(false);
      }
      if (!first.ok) {
        const detail = first.detail || swapHttpHint(first.status);
        throw new Error(
          detail ? `Jupiter quote HTTP ${first.status}: ${detail}` : `Jupiter quote HTTP ${first.status}`,
        );
      }
      const raw = first.data;
      const outBi = parsePositiveUintString(raw.outAmount);
      if (outBi === null) throw new Error('Jupiter returned invalid or zero outAmount');
      if (raw.inAmount !== undefined) {
        const inBi = parsePositiveUintString(raw.inAmount);
        if (inBi === null || inBi.toString() !== canonicalAmount) {
          throw new Error(
            `Jupiter returned mismatched inAmount (${String(raw.inAmount)} != requested ${canonicalAmount})`,
          );
        }
      }
      if (raw.inputMint !== undefined && raw.inputMint !== req.inputMint) {
        throw new Error(`Jupiter returned mismatched inputMint (${String(raw.inputMint)})`);
      }
      if (raw.outputMint !== undefined && raw.outputMint !== req.outputMint) {
        throw new Error(`Jupiter returned mismatched outputMint (${String(raw.outputMint)})`);
      }

      const routePlan = (Array.isArray(raw.routePlan) ? raw.routePlan : [])
        .filter((item): item is NonNullable<typeof item> => Boolean(item && typeof item === 'object'))
        .map((item) => {
          const si = item.swapInfo && typeof item.swapInfo === 'object' ? item.swapInfo : {};
          const leg: SwapRouteLegSummary = {
            label: typeof si.label === 'string' && si.label.trim() ? si.label.trim() : 'Jupiter',
            ammKey: si.ammKey,
            inputMint: si.inputMint ?? req.inputMint,
            outputMint: si.outputMint ?? req.outputMint,
            inAmount: si.inAmount ?? canonicalAmount,
            outAmount: si.outAmount ?? outBi.toString(),
            percent: item.percent,
          };
          return { swapInfo: leg, percent: item.percent };
        });

      const { effectiveSlippageBps, thresholdBi } = validateQuotedSlippageAndMinOut(
        'Jupiter',
        outBi,
        req.slippageBps,
        raw.slippageBps,
        raw.otherAmountThreshold,
      );
      if (req.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied('jupiter', req.inputMint, req.outputMint, routePlan);
      }

      return {
        provider: 'jupiter',
        inputMint: raw.inputMint ?? req.inputMint,
        outputMint: raw.outputMint ?? req.outputMint,
        inAmount: parsePositiveUintString(raw.inAmount)?.toString() ?? canonicalAmount,
        outAmount: outBi.toString(),
        otherAmountThreshold: thresholdBi.toString(),
        slippageBps: effectiveSlippageBps,
        priceImpactPct: raw.priceImpactPct ?? null,
        platformFee: raw.platformFee?.amount
          ? {
              amount: raw.platformFee.amount,
              feeBps: raw.platformFee.feeBps ?? req.platformFeeBps ?? 0,
              mint: req.outputMint,
            }
          : null,
        routePlan,
        contextSlot: raw.contextSlot ?? null,
        latencyMs: Date.now() - t0,
        rawQuote: attachAudrenQuoteParams(raw as Record<string, unknown>, req.onlyDirectRoutes),
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!this.isConfigured()) {
        throw new Error('Jupiter adapter not configured (set apiKey or apiUrl)');
      }
      const body: Record<string, unknown> = {
        quoteResponse: stripAudrenQuoteParams(req.quoteResponse),
        userPublicKey: req.escrowPubkey,
        wrapAndUnwrapSol: false,
        useSharedAccounts: false,
        skipUserAccountsRpcCalls: true,
        dynamicComputeUnitLimit: false,
      };
      if (req.feeAccountAta) body.feeAccount = req.feeAccountAta;

      const res = await fetchWithRetry('/swap-instructions', {
        method: 'POST',
        body: JSON.stringify(body),
        signal: req.signal,
        timeoutMs: req.timeoutMs,
      });
      if (!res.ok) {
        throw new Error(await formatSwapHttpError('Jupiter', 'swap-instructions', res));
      }
      const payloadRaw = await res.json();
      if (!isPlainObject(payloadRaw)) throw new Error('Jupiter returned non-object swap-instructions JSON');
      const payload = payloadRaw as {
        swapInstruction?: unknown;
        addressLookupTableAddresses?: unknown;
        computeUnitLimit?: number;
      };
      if (!isValidRouterInstruction(payload.swapInstruction)) {
        throw new Error('Jupiter did not return a valid swapInstruction');
      }
      const rawRoutePlan = (req.quoteResponse as JupQuoteRaw | undefined)?.routePlan;
      const routeHopCount =
        Array.isArray(rawRoutePlan) && rawRoutePlan.length > 0 ? rawRoutePlan.length : null;

      return {
        provider: 'jupiter',
        swapInstruction: payload.swapInstruction,
        addressLookupTableAddresses: Array.isArray(payload.addressLookupTableAddresses)
          ? payload.addressLookupTableAddresses.filter((x): x is string => typeof x === 'string')
          : [],
        computeUnitLimit: computeAggregatorExecCuLimit({
          reportedRouterCu: payload.computeUnitLimit,
          routeHopCount,
        }),
        feeAccount: req.feeAccountAta ?? null,
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 2. DFlow Trading API Adapter
// ---------------------------------------------------------------------------

interface DFlowLeg {
  venue?: string;
  marketKey?: string;
  inputMint?: string;
  outputMint?: string;
  inAmount?: string;
  outAmount?: string;
}

interface DFlowQuoteRaw extends Record<string, unknown> {
  inputMint?: string;
  outputMint?: string;
  inAmount?: string;
  outAmount?: string;
  minOutAmount?: string;
  otherAmountThreshold?: string;
  slippageBps?: number;
  priceImpactPct?: string;
  contextSlot?: number;
  platformFee?: { amount?: string; feeBps?: number } | null;
  routePlan?: DFlowLeg[];
}

export function createDFlowSwapAdapter(config: DFlowAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const apiKey = config.apiKey?.trim() ?? '';
  const rawUrl = config.apiUrl?.trim() ?? '';

  const resolveBase = (): string =>
    validateAggregatorBaseUrl(rawUrl || 'https://quote-api.dflow.net', 'DFlow');

  const makeHeaders = (): Record<string, string> => ({
    accept: 'application/json',
    'content-type': 'application/json',
    ...(apiKey ? { 'x-api-key': apiKey } : {}),
  });

  return {
    id: 'dflow',
    name: 'DFlow Trading API',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      feeSide: 'output',
      feeAccountStyle: 'ata',
      nativeProgramAuthoritySupport: false,
      maxAccountsIncludesBaseAccounts: true,
    },

    isConfigured(): boolean {
      return Boolean(apiKey || rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      if (!this.isConfigured()) {
        throw new Error('DFlow adapter not configured (set apiKey or apiUrl)');
      }
      const base = resolveBase();
      const t0 = Date.now();
      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const excluded = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const dflowMaxRouteLen = req.maxHops ?? 2;
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: canonicalAmount,
        slippageBps: String(req.slippageBps),
        transactionVersion: 'v1',
        ...(excluded.length > 0 ? { excludeDexes: excluded.join(',') } : {}),
        ...(req.onlyDirectRoutes
          ? { onlyDirectRoutes: 'true' }
          : { maxRouteLength: String(dflowMaxRouteLen) }),
        ...(req.platformFeeBps && req.platformFeeBps > 0
          ? { platformFeeBps: String(req.platformFeeBps) }
          : {}),
      });

      const res = await safeAggregatorFetch(
        fetchImpl,
        `${base}/quote?${qs.toString()}`,
        {
          headers: makeHeaders(),
          signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
        },
        'DFlow',
      );
      if (!res.ok) {
        throw new Error(await formatSwapHttpError('DFlow', 'quote', res));
      }
      const rawJson = await res.json();
      if (!isPlainObject(rawJson)) throw new Error('DFlow returned non-object quote JSON');
      const raw = rawJson as DFlowQuoteRaw;
      const outBi = parsePositiveUintString(raw.outAmount);
      if (outBi === null) throw new Error('DFlow returned invalid or zero outAmount');
      if (raw.inAmount !== undefined) {
        const inBi = parsePositiveUintString(raw.inAmount);
        if (inBi === null || inBi.toString() !== canonicalAmount) {
          throw new Error(
            `DFlow returned mismatched inAmount (${String(raw.inAmount)} != requested ${canonicalAmount})`,
          );
        }
      }
      if (raw.inputMint !== undefined && raw.inputMint !== req.inputMint) {
        throw new Error(`DFlow returned mismatched inputMint (${String(raw.inputMint)})`);
      }
      if (raw.outputMint !== undefined && raw.outputMint !== req.outputMint) {
        throw new Error(`DFlow returned mismatched outputMint (${String(raw.outputMint)})`);
      }

      const legs = Array.isArray(raw.routePlan)
        ? raw.routePlan.filter((l): l is NonNullable<typeof l> => Boolean(l && typeof l === 'object'))
        : [];
      const flowByMint = new Map<string, bigint>();
      for (const leg of legs) {
        const m = leg.inputMint ?? req.inputMint;
        flowByMint.set(m, (flowByMint.get(m) ?? 0n) + (parsePositiveUintString(leg.inAmount) ?? 0n));
      }
      const routePlan = legs.map((leg) => {
        const m = leg.inputMint ?? req.inputMint;
        const total = flowByMint.get(m) ?? 0n;
        const legIn = parsePositiveUintString(leg.inAmount) ?? 0n;
        const pct = total > 0n ? Number((legIn * 10_000n) / total) / 100 : 100;
        const info: SwapRouteLegSummary = {
          label: typeof leg.venue === 'string' && leg.venue.trim() ? leg.venue.trim() : 'DFlow',
          ammKey: leg.marketKey,
          inputMint: m,
          outputMint: leg.outputMint ?? req.outputMint,
          inAmount: String(leg.inAmount ?? canonicalAmount),
          outAmount: String(leg.outAmount ?? outBi.toString()),
          percent: pct,
        };
        return { swapInfo: info, percent: pct };
      });

      const primaryCheck = validateQuotedSlippageAndMinOut(
        'DFlow',
        outBi,
        req.slippageBps,
        raw.slippageBps,
        raw.minOutAmount ?? raw.otherAmountThreshold,
      );
      if (req.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied('dflow', req.inputMint, req.outputMint, routePlan);
      }
      const effectiveSlippageBps = primaryCheck.effectiveSlippageBps;
      const thresholdBi = primaryCheck.thresholdBi;
      if (
        raw.minOutAmount !== undefined &&
        raw.minOutAmount !== null &&
        raw.otherAmountThreshold !== undefined &&
        raw.otherAmountThreshold !== null
      ) {
        const altCheck = validateQuotedSlippageAndMinOut(
          'DFlow',
          outBi,
          req.slippageBps,
          raw.slippageBps,
          raw.otherAmountThreshold,
        );
        if (altCheck.thresholdBi !== thresholdBi) {
          throw new Error(
            `DFlow returned conflicting minOutAmount (${thresholdBi.toString()}) and otherAmountThreshold (${altCheck.thresholdBi.toString()})`,
          );
        }
      }

      return {
        provider: 'dflow',
        inputMint: raw.inputMint ?? req.inputMint,
        outputMint: raw.outputMint ?? req.outputMint,
        inAmount: canonicalAmount,
        outAmount: outBi.toString(),
        otherAmountThreshold: thresholdBi.toString(),
        slippageBps: effectiveSlippageBps,
        priceImpactPct: raw.priceImpactPct ?? null,
        platformFee: raw.platformFee?.amount
          ? {
              amount: String(raw.platformFee.amount),
              feeBps: raw.platformFee.feeBps ?? req.platformFeeBps ?? 0,
              mint: req.outputMint,
            }
          : null,
        routePlan,
        contextSlot: raw.contextSlot ?? null,
        latencyMs: Date.now() - t0,
        rawQuote: attachAudrenQuoteParams(raw as Record<string, unknown>, req.onlyDirectRoutes),
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!this.isConfigured()) {
        throw new Error('DFlow adapter not configured (set apiKey or apiUrl)');
      }
      const base = resolveBase();
      const res = await safeAggregatorFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: 'POST',
          headers: makeHeaders(),
          body: JSON.stringify({
            userPublicKey: req.escrowPubkey,
            quoteResponse: stripAudrenQuoteParams(req.quoteResponse),
            wrapAndUnwrapSol: false,
            transactionVersion: 'v1',
            ...(req.feeAccountAta ? { feeAccount: req.feeAccountAta } : {}),
          }),
          signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
        },
        'DFlow',
      );
      if (!res.ok) {
        throw new Error(await formatSwapHttpError('DFlow', 'swap-instructions', res));
      }
      const payloadRaw = await res.json();
      if (!isPlainObject(payloadRaw)) throw new Error('DFlow returned non-object swap-instructions JSON');
      const payload = payloadRaw as {
        swapInstruction?: unknown;
        addressLookupTableAddresses?: unknown;
        computeUnitLimit?: number;
      };
      if (!isValidRouterInstruction(payload.swapInstruction)) {
        throw new Error('DFlow did not return a valid swapInstruction');
      }
      const rawRoutePlan = (req.quoteResponse as DFlowQuoteRaw | undefined)?.routePlan;
      const routeHopCount =
        Array.isArray(rawRoutePlan) && rawRoutePlan.length > 0 ? rawRoutePlan.length : null;

      return {
        provider: 'dflow',
        swapInstruction: payload.swapInstruction,
        addressLookupTableAddresses: Array.isArray(payload.addressLookupTableAddresses)
          ? payload.addressLookupTableAddresses.filter((x): x is string => typeof x === 'string')
          : [],
        computeUnitLimit: computeAggregatorExecCuLimit({
          reportedRouterCu: payload.computeUnitLimit,
          routeHopCount,
        }),
        feeAccount: req.feeAccountAta ?? null,
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 3. OKX DEX Aggregator Adapter (Solana chainIndex=501, WebCrypto HMAC-SHA256)
// ---------------------------------------------------------------------------

const OKX_CHAIN_INDEX = '501';
const OKX_SWAP_IX_PATH = '/api/v6/dex/aggregator/swap-instruction';

interface OkxSwapIxData {
  instructionLists?: unknown[];
  addressLookupTableAccount?: unknown[];
  routerResult?: {
    toTokenAmount?: string;
    fromTokenAmount?: string;
    fromToken?: { tokenContractAddress?: string };
    toToken?: { tokenContractAddress?: string };
    priceImpactPercentage?: string;
    dexRouterList?: Array<Record<string, unknown> | null | undefined>;
  };
}

interface OkxSwapIxResponse {
  code?: string;
  msg?: string;
  data?: OkxSwapIxData | OkxSwapIxData[];
}

export function createOkxSwapAdapter(config: OkxAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const apiKey = config.apiKey?.trim() ?? '';
  const secretKey = config.secretKey?.trim() ?? '';
  const passphrase = config.passphrase?.trim() ?? '';
  const rawUrl = config.apiUrl?.trim() ?? '';
  const encoder = new TextEncoder();

  const resolveBase = (): string =>
    validateAggregatorBaseUrl(rawUrl || 'https://web3.okx.com', 'OKX');

  const signHeaders = async (
    method: string,
    requestPath: string,
    queryString: string,
  ): Promise<Record<string, string>> => {
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, '.000Z');
    const prehash = `${timestamp}${method.toUpperCase()}${requestPath}${queryString}`;
    const key = await crypto.subtle.importKey(
      'raw',
      encoder.encode(secretKey),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(prehash)));
    return {
      'OK-ACCESS-KEY': apiKey,
      'OK-ACCESS-SIGN': bytesToBase64(sig),
      'OK-ACCESS-TIMESTAMP': timestamp,
      'OK-ACCESS-PASSPHRASE': passphrase,
      accept: 'application/json',
    };
  };

  return {
    id: 'okx',
    name: 'OKX DEX Aggregator',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      feeSide: 'output',
      feeAccountStyle: 'owner_wallet',
      nativeProgramAuthoritySupport: false,
      maxAccountsIncludesBaseAccounts: false,
    },

    isConfigured(): boolean {
      return Boolean(apiKey && secretKey && passphrase);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      if (!this.isConfigured()) {
        throw new Error('OKX adapter not configured (set apiKey, secretKey, and passphrase)');
      }
      if (!req.escrowPubkey) {
        throw new Error('OKX requires escrowPubkey at quote time');
      }
      const base = resolveBase();
      const t0 = Date.now();
      const escrowPubkey = req.escrowPubkey;

      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const fetchOkxCandidate = async (directRoute: boolean): Promise<{
        entry: OkxSwapIxData;
        rr: NonNullable<OkxSwapIxData['routerResult']>;
        outBi: bigint;
        swapIx: RouterSwapInstruction;
        strippedEscrowAtas: RequiredEscrowAta[];
      }> => {
        const qs = new URLSearchParams({
          chainIndex: OKX_CHAIN_INDEX,
          amount: canonicalAmount,
          fromTokenAddress: req.inputMint,
          toTokenAddress: req.outputMint,
          slippagePercent: (req.slippageBps / 100).toString(),
          userWalletAddress: escrowPubkey,
          swapMode: 'exactIn',
          ...(directRoute ? { directRoute: 'true' } : {}),
          ...(req.platformFeeBps && req.platformFeeBps > 0 && req.feeOwnerWallet
            ? {
                feePercent: (req.platformFeeBps / 100).toFixed(4).replace(/\.?0+$/, ''),
                toTokenReferrerWalletAddress: req.feeOwnerWallet,
              }
            : {}),
        });
        const queryString = `?${qs.toString()}`;
        const headers = await signHeaders('GET', OKX_SWAP_IX_PATH, queryString);

        const res = await safeAggregatorFetch(
          fetchImpl,
          `${base}${OKX_SWAP_IX_PATH}${queryString}`,
          {
            headers,
            signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
          },
          'OKX',
        );
        if (!res.ok) {
          throw new Error(await formatSwapHttpError('OKX', 'swap-instructions', res));
        }
        const bodyRaw = await res.json();
        if (!isPlainObject(bodyRaw)) throw new Error('OKX returned non-object response JSON');
        const body = bodyRaw as OkxSwapIxResponse;
        const entry = Array.isArray(body.data) ? body.data[0] : body.data;
        const outBi = parsePositiveUintString(entry?.routerResult?.toTokenAmount);
        if (body.code !== '0' || !entry?.routerResult || outBi === null) {
          const safeCode =
            typeof body.code === 'string' && body.code.trim() ? body.code.trim().slice(0, 16) : 'unknown';
          throw new Error(`OKX API returned no valid route (code ${safeCode})`);
        }
        if (!Array.isArray(entry.instructionLists)) {
          throw new Error('OKX API returned missing instructionLists array');
        }
        const prebuiltIxs: RouterSwapInstruction[] = [];
        for (const rawIx of entry.instructionLists) {
          if (!isValidRouterInstruction(rawIx)) {
            throw new Error('OKX API returned a malformed instruction in instructionLists');
          }
          prebuiltIxs.push(rawIx);
        }
        const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
          prebuiltIxs,
          escrowPubkey,
          'OKX',
        );
        return { entry, rr: entry.routerResult, outBi, swapIx, strippedEscrowAtas };
      };

      let candidate: Awaited<ReturnType<typeof fetchOkxCandidate>>;
      try {
        candidate = await fetchOkxCandidate(Boolean(req.onlyDirectRoutes));
      } catch (err) {
        if (!req.onlyDirectRoutes && err instanceof PrebuiltRouteBoundsError && !req.signal?.aborted) {
          candidate = await fetchOkxCandidate(true);
        } else {
          throw err;
        }
      }
      const { entry, rr, outBi, swapIx, strippedEscrowAtas } = candidate;
      const outAmount = outBi.toString();
      const { thresholdBi } = validateQuotedSlippageAndMinOut(
        'OKX',
        outBi,
        req.slippageBps,
        undefined,
        undefined,
      );
      const minOut = thresholdBi.toString();

      const routePlan: Array<{ swapInfo: SwapRouteLegSummary; percent: number }> = [];
      const pushDexProtocols = (dexProtocol: unknown, fromMint: string, toMint: string) => {
        const protos = Array.isArray(dexProtocol)
          ? dexProtocol
          : dexProtocol && typeof dexProtocol === 'object'
            ? [dexProtocol]
            : [];
        for (const p of protos) {
          if (!p || typeof p !== 'object') continue;
          const rec = p as { dexName?: unknown; percent?: unknown };
          const label =
            typeof rec.dexName === 'string' && rec.dexName.trim() ? rec.dexName.trim() : 'OKX';
          const pct = Number(rec.percent ?? 100);
          routePlan.push({
            swapInfo: {
              label,
              inputMint: fromMint,
              outputMint: toMint,
              inAmount: canonicalAmount,
              outAmount,
              percent: Number.isFinite(pct) ? pct : 100,
            },
            percent: Number.isFinite(pct) ? pct : 100,
          });
        }
      };

      for (const h of Array.isArray(rr.dexRouterList) ? rr.dexRouterList : []) {
        if (!h || typeof h !== 'object') continue;
        const subList = Array.isArray(h.subRouterList)
          ? (h.subRouterList as Array<Record<string, unknown> | null | undefined>)
          : null;
        if (subList && subList.length > 0) {
          for (const sub of subList) {
            if (!sub || typeof sub !== 'object') continue;
            const fromMint =
              (sub.fromToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
              req.inputMint;
            const toMint =
              (sub.toToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
              req.outputMint;
            pushDexProtocols(sub.dexProtocol, fromMint, toMint);
          }
        } else {
          const fromMint =
            (h.fromToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
            req.inputMint;
          const toMint =
            (h.toToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
            req.outputMint;
          pushDexProtocols(h.dexProtocol, fromMint, toMint);
        }
      }
      const routeStepsSynthetic = routePlan.length === 0;
      if (routeStepsSynthetic) {
        routePlan.push({
          swapInfo: {
            label: 'OKX Aggregator',
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            inAmount: canonicalAmount,
            outAmount,
          },
          percent: 100,
        });
      }
      const discoveredIntermediateMints = Array.from(
        new Set(
          discoverIntermediateEscrowAtas({
            escrowPubkey: req.escrowPubkey,
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            swapInstruction: swapIx,
            quoteResponse: { routerResult: rr },
            prebuiltEscrowAtas: strippedEscrowAtas,
          }).map((a) => a.mint),
        ),
      );
      if (req.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied(
          'okx',
          req.inputMint,
          req.outputMint,
          routePlan,
          discoveredIntermediateMints,
        );
      }

      const feeApplied = Boolean(req.platformFeeBps && req.platformFeeBps > 0 && req.feeOwnerWallet);
      // Codex R10 #5 / R11 #7: Fail closed if OKX omits `fromTokenAmount`, `fromToken`, or `toToken`
      // instead of silently substituting `req.*` and letting exact-input validation pass an incomplete quote.
      const quotedInBi = parsePositiveUintString(rr.fromTokenAmount);
      if (quotedInBi === null) {
        throw new Error('OKX API returned missing or invalid fromTokenAmount');
      }
      if (quotedInBi.toString() !== canonicalAmount) {
        throw new Error(
          `OKX API returned mismatched inAmount/fromTokenAmount (${quotedInBi.toString()} != requested ${canonicalAmount})`,
        );
      }
      const quotedInputMint =
        typeof rr.fromToken?.tokenContractAddress === 'string' &&
        rr.fromToken.tokenContractAddress.trim().length > 0
          ? rr.fromToken.tokenContractAddress.trim()
          : null;
      const quotedOutputMint =
        typeof rr.toToken?.tokenContractAddress === 'string' &&
        rr.toToken.tokenContractAddress.trim().length > 0
          ? rr.toToken.tokenContractAddress.trim()
          : null;
      if (!quotedInputMint || !quotedOutputMint) {
        throw new Error('OKX API returned missing fromToken or toToken contract address');
      }
      if (quotedInputMint !== req.inputMint || quotedOutputMint !== req.outputMint) {
        throw new Error('OKX API returned mismatched fromToken or toToken contract address');
      }
      return {
        provider: 'okx',
        inputMint: quotedInputMint,
        outputMint: quotedOutputMint,
        inAmount: quotedInBi.toString(),
        outAmount,
        otherAmountThreshold: minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: rr.priceImpactPercentage ?? null,
        platformFee: feeApplied
          ? {
              amount: ((outBi * BigInt(req.platformFeeBps!)) / 10_000n).toString(),
              feeBps: req.platformFeeBps!,
              mint: req.outputMint,
            }
          : null,
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: attachAudrenQuoteParams(
          {
            escrowPubkey: req.escrowPubkey,
            routerProgramId: swapIx.programId,
            routerResult: rr,
            instructionLists: entry.instructionLists ?? [],
            addressLookupTableAccount: entry.addressLookupTableAccount ?? [],
            intermediateMints: discoveredIntermediateMints,
            routeStepsSynthetic,
            platformFee: feeApplied ? { feeBps: req.platformFeeBps! } : null,
          },
          req.onlyDirectRoutes,
        ),
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!req.quoteResponse || typeof req.quoteResponse !== 'object' || Array.isArray(req.quoteResponse)) {
        throw new Error('Invalid OKX quoteResponse object');
      }
      const raw = req.quoteResponse as {
        escrowPubkey?: unknown;
        instructionLists?: unknown;
        addressLookupTableAccount?: unknown;
      };
      if (raw.escrowPubkey !== undefined && raw.escrowPubkey !== req.escrowPubkey) {
        throw new Error(`OKX quote was built for ${String(raw.escrowPubkey)}, not ${req.escrowPubkey}`);
      }
      if (!Array.isArray(raw.instructionLists)) {
        throw new Error('OKX quoteResponse missing instructionLists array');
      }
      const ixs: RouterSwapInstruction[] = [];
      for (const rawIx of raw.instructionLists) {
        if (!isValidRouterInstruction(rawIx)) {
          throw new Error('OKX quoteResponse contains a malformed instruction in instructionLists');
        }
        ixs.push(rawIx);
      }
      const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
        ixs,
        req.escrowPubkey,
        'OKX',
      );
      const intermediateEscrowAtas = discoverIntermediateEscrowAtas({
        escrowPubkey: req.escrowPubkey,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        swapInstruction: swapIx,
        quoteResponse: req.quoteResponse,
        prebuiltEscrowAtas: strippedEscrowAtas,
      });
      return {
        provider: 'okx',
        swapInstruction: swapIx,
        addressLookupTableAddresses: Array.isArray(raw.addressLookupTableAccount)
          ? raw.addressLookupTableAccount.filter((x): x is string => typeof x === 'string')
          : [],
        computeUnitLimit: computeAggregatorExecCuLimit({ forceMultiHopHeadroom: true }),
        feeAccount: req.feeOwnerWallet ?? null,
        ...(intermediateEscrowAtas.length > 0 ? { intermediateEscrowAtas } : {}),
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Titan Meta-Aggregator Adapter
// ---------------------------------------------------------------------------

interface TitanAccountJson {
  pubkey?: string;
  p?: string;
  isSigner?: boolean;
  s?: boolean;
  isWritable?: boolean;
  w?: boolean;
}

interface TitanInstructionJson {
  programId?: string;
  p?: string;
  accounts?: TitanAccountJson[];
  a?: TitanAccountJson[];
  data?: string;
  d?: string;
}

interface TitanRouteJson {
  inAmount?: string | number;
  outAmount?: string | number;
  slippageBps?: number;
  contextSlot?: number;
  computeUnits?: number;
  computeUnitsSafe?: number;
  steps?: Array<{
    ammKey?: string;
    label?: string;
    inputMint?: string;
    outputMint?: string;
    inAmount?: string | number;
    outAmount?: string | number;
  }>;
  instructions?: TitanInstructionJson[];
  addressLookupTables?: string[];
}

interface TitanQuoteResponseJson extends Record<string, unknown> {
  inputMint?: string;
  outputMint?: string;
  metadata?: { ExpectedWinner?: string };
  quotes?: Record<string, TitanRouteJson>;
}

function normalizeTitanInstruction(ix: unknown): RouterSwapInstruction | null {
  if (!ix || typeof ix !== 'object' || Array.isArray(ix)) return null;
  const rec = ix as TitanInstructionJson;
  const programId = rec.programId ?? rec.p;
  const data = rec.data ?? rec.d;
  const rawAccs = rec.accounts ?? rec.a;
  if (
    typeof programId !== 'string' ||
    programId.length === 0 ||
    typeof data !== 'string' ||
    data.length === 0 ||
    !Array.isArray(rawAccs)
  ) {
    return null;
  }
  const accounts: RouterSwapInstruction['accounts'] = [];
  for (const rawAcc of rawAccs) {
    if (!rawAcc || typeof rawAcc !== 'object' || Array.isArray(rawAcc)) return null;
    const a = rawAcc as TitanAccountJson;
    const pubkey = a.pubkey ?? a.p;
    if (typeof pubkey !== 'string' || pubkey.length === 0) return null;
    accounts.push({
      pubkey,
      isSigner: Boolean(a.isSigner ?? a.s),
      isWritable: Boolean(a.isWritable ?? a.w),
    });
  }
  return { programId, data, accounts };
}

export function createTitanSwapAdapter(config: TitanAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const apiKey = config.apiKey?.trim() ?? '';
  const rawUrl = config.apiUrl?.trim() ?? '';

  const resolveBase = (): string =>
    validateAggregatorBaseUrl(rawUrl || 'https://api.titan.exchange/api/v1', 'Titan');

  return {
    id: 'titan',
    name: 'Titan Meta-Aggregator',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      feeSide: 'output',
      feeAccountStyle: 'ata',
      nativeProgramAuthoritySupport: false,
      maxAccountsIncludesBaseAccounts: true,
    },

    isConfigured(): boolean {
      return Boolean(rawUrl || apiKey);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      if (!this.isConfigured()) {
        throw new Error('Titan adapter not configured (set apiUrl or apiKey)');
      }
      if (!req.escrowPubkey) {
        throw new Error('Titan requires escrowPubkey at quote time');
      }
      const base = resolveBase();
      const t0 = Date.now();
      const escrowPubkey = req.escrowPubkey;
      const rawMaxAccounts =
        typeof req.maxAccounts === 'number' && Number.isFinite(req.maxAccounts)
          ? Math.trunc(req.maxAccounts)
          : 36;
      const defaultAccountsLimit = Math.min(Math.max(rawMaxAccounts, 16), 40);
      const excludedBase = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      // Titan labels Obsidian pools as "Obsidian V2"; include it when "Obsidian" is excluded without mutating the canonical 8-venue constant.
      const titanExcludeDexes =
        excludedBase.some((v) => v.toLowerCase() === 'obsidian') &&
        !excludedBase.some((v) => v.toLowerCase() === 'obsidian v2')
          ? [...excludedBase, 'Obsidian V2']
          : [...excludedBase];
      const allowedRouters = req.allowUnverifiedRouter
        ? null
        : (req.allowedRouterPrograms ?? null);

      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const fetchTitanCandidate = async (
        onlyDirect: boolean,
        accountsLimit: number,
      ): Promise<{
        decoded: TitanQuoteResponseJson;
        winnerKey: string;
        route: TitanRouteJson;
        routeOut: bigint;
        swapIx: RouterSwapInstruction;
        intermediateMints: string[];
        effectiveSlippageBps: number;
        thresholdBi: bigint;
      }> => {
        const qs = new URLSearchParams({
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          amount: canonicalAmount,
          slippageBps: String(req.slippageBps),
          userPublicKey: escrowPubkey,
          outputWsol: 'true',
          accountsLimitTotal: String(accountsLimit),
          ...(titanExcludeDexes.length > 0 ? { excludeDexes: titanExcludeDexes.join(',') } : {}),
          ...(onlyDirect ? { onlyDirectRoutes: 'true' } : {}),
          ...(req.platformFeeBps && req.platformFeeBps > 0 && req.feeAccountAta
            ? { feeBps: String(req.platformFeeBps), feeAccount: req.feeAccountAta }
            : {}),
        });

        const res = await safeAggregatorFetch(
          fetchImpl,
          `${base}/quote/swap?${qs.toString()}`,
          {
            headers: {
              accept: 'application/json',
              ...(apiKey ? { authorization: `Bearer ${apiKey}`, 'x-api-key': apiKey } : {}),
            },
            signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
          },
          'Titan',
        );
        if (!res.ok) {
          throw new Error(await formatSwapHttpError('Titan', 'quote', res));
        }
        const decodedRaw = await res.json();
        if (!isPlainObject(decodedRaw)) throw new Error('Titan returned non-object quote JSON');
        const decoded = decodedRaw as TitanQuoteResponseJson;
        const quotesMap =
          decoded.quotes && typeof decoded.quotes === 'object' && !Array.isArray(decoded.quotes)
            ? decoded.quotes
            : {};

        // Rank sub-providers: ExpectedWinner first (when valid), then remaining sub-providers by highest outAmount.
        const ranked: Array<{ key: string; route: TitanRouteJson; out: bigint }> = [];
        const winnerId = decoded.metadata?.ExpectedWinner;
        for (const [k, r] of Object.entries(quotesMap)) {
          const out = parsePositiveUintString(r?.outAmount);
          if (r && out !== null) {
            ranked.push({ key: k, route: r, out });
          }
        }
        if (ranked.length === 0) {
          throw new Error('Titan returned no valid quotes');
        }
        ranked.sort((a, b) => {
          if (a.key === winnerId && b.key !== winnerId) return -1;
          if (b.key === winnerId && a.key !== winnerId) return 1;
          return b.out > a.out ? 1 : b.out < a.out ? -1 : 0;
        });

        let firstErr: unknown = null;
        let firstBoundsErr: PrebuiltRouteBoundsError | null = null;
        for (const cand of ranked) {
          if (excludedBase.length > 0 && Array.isArray(cand.route.steps)) {
            const bad = findExcludedCpiVenue(
              {
                routePlan: cand.route.steps
                  .filter((s): s is NonNullable<typeof s> => Boolean(s && typeof s === 'object'))
                  .map((s) => ({
                    swapInfo: {
                      label: typeof s.label === 'string' ? s.label : '',
                      inputMint: s.inputMint ?? req.inputMint,
                      outputMint: s.outputMint ?? req.outputMint,
                      inAmount: String(s.inAmount ?? req.amount),
                      outAmount: String(s.outAmount ?? cand.out.toString()),
                    },
                  })),
              },
              excludedBase,
            );
            if (bad) {
              if (firstErr === null) {
                firstErr = new Error(`Aggregator "titan" routed via PDA-CPI-excluded venue "${bad}"`);
              }
              continue;
            }
          }
          if (!Array.isArray(cand.route.instructions) || cand.route.instructions.length === 0) {
            if (firstErr === null) {
              firstErr = new Error('Titan route missing instructions array');
            }
            continue;
          }
          const prebuiltIxs: RouterSwapInstruction[] = [];
          let hasMalformedIx = false;
          for (const rawIx of cand.route.instructions) {
            const norm = normalizeTitanInstruction(rawIx);
            if (!norm) {
              hasMalformedIx = true;
              break;
            }
            prebuiltIxs.push(norm);
          }
          if (hasMalformedIx) {
            if (firstErr === null) {
              firstErr = new Error('Titan route contained a malformed instruction');
            }
            continue;
          }
          try {
            // Claude R16 #1 + Codex R16 Adapter #1 & #5 + Codex R17 #12: Require and validate exact
            // `inAmount` AND slippage floor per candidate BEFORE locking the winner so an incomplete
            // candidate (omitting `inAmount`) or widened slippage falls through to a valid runner-up.
            const candInBi = parsePositiveUintString(cand.route.inAmount);
            if (candInBi === null || candInBi.toString() !== canonicalAmount) {
              if (firstErr === null) {
                firstErr = new Error(
                  cand.route.inAmount === undefined
                    ? 'Titan route missing inAmount'
                    : `Titan returned mismatched inAmount (${String(cand.route.inAmount)} != requested ${canonicalAmount})`,
                );
              }
              continue;
            }
            const { effectiveSlippageBps, thresholdBi } = validateQuotedSlippageAndMinOut(
              'Titan',
              cand.out,
              req.slippageBps,
              cand.route.slippageBps,
              undefined,
            );
            const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
              prebuiltIxs,
              escrowPubkey,
              'Titan',
            );
            if (allowedRouters && !allowedRouters.includes(swapIx.programId)) {
              if (firstErr === null) {
                firstErr = new Error(
                  `Aggregator "titan" returned unapproved swap router program ${swapIx.programId}`,
                );
              }
              continue;
            }
            const candSteps = Array.isArray(cand.route.steps)
              ? cand.route.steps.filter((s): s is NonNullable<typeof s> => Boolean(s && typeof s === 'object'))
              : [];
            const candIntermediates = Array.from(
              new Set(
                discoverIntermediateEscrowAtas({
                  escrowPubkey,
                  inputMint: req.inputMint,
                  outputMint: req.outputMint,
                  swapInstruction: swapIx,
                  quoteResponse: { route: cand.route },
                  prebuiltEscrowAtas: strippedEscrowAtas,
                }).map((a) => a.mint),
              ),
            );
            if (req.onlyDirectRoutes) {
              assertOnlyDirectRouteSatisfied(
                'titan',
                req.inputMint,
                req.outputMint,
                candSteps.map((s) => ({
                  swapInfo: {
                    inputMint: s.inputMint ?? req.inputMint,
                    outputMint: s.outputMint ?? req.outputMint,
                  },
                })),
                candIntermediates,
              );
            }
            return {
              decoded,
              winnerKey: cand.key,
              route: cand.route,
              routeOut: cand.out,
              swapIx,
              intermediateMints: candIntermediates,
              effectiveSlippageBps,
              thresholdBi,
            };
          } catch (err) {
            if (err instanceof PrebuiltRouteBoundsError && firstBoundsErr === null) {
              firstBoundsErr = err;
            }
            if (firstErr === null) firstErr = err;
          }
        }
        throw firstBoundsErr ?? firstErr ?? new Error('Titan returned no bounded escrow-compatible quotes');
      };

      let chosen: Awaited<ReturnType<typeof fetchTitanCandidate>>;
      try {
        chosen = await fetchTitanCandidate(Boolean(req.onlyDirectRoutes), defaultAccountsLimit);
      } catch (err) {
        if (!req.onlyDirectRoutes && err instanceof PrebuiltRouteBoundsError && !req.signal?.aborted) {
          chosen = await fetchTitanCandidate(true, Math.min(defaultAccountsLimit, 28));
        } else {
          throw err;
        }
      }
      const {
        decoded,
        winnerKey,
        route,
        routeOut,
        swapIx,
        intermediateMints: discoveredTitanIntermediates,
        effectiveSlippageBps,
        thresholdBi,
      } = chosen;
      if (decoded.inputMint !== undefined && decoded.inputMint !== req.inputMint) {
        throw new Error(`Titan returned mismatched inputMint (${String(decoded.inputMint)})`);
      }
      if (decoded.outputMint !== undefined && decoded.outputMint !== req.outputMint) {
        throw new Error(`Titan returned mismatched outputMint (${String(decoded.outputMint)})`);
      }
      const outAmount = routeOut.toString();
      const minOut = thresholdBi.toString();
      const steps = Array.isArray(route.steps)
        ? route.steps.filter((s): s is NonNullable<typeof s> => Boolean(s && typeof s === 'object'))
        : [];
      const routePlan =
        steps.length > 0
          ? steps.map((s) => ({
              swapInfo: {
                label:
                  typeof s.label === 'string' && s.label.trim()
                    ? s.label.trim()
                    : winnerKey || 'Titan',
                ammKey: s.ammKey,
                inputMint: s.inputMint ?? req.inputMint,
                outputMint: s.outputMint ?? req.outputMint,
                inAmount: String(s.inAmount ?? canonicalAmount),
                outAmount: String(s.outAmount ?? outAmount),
              },
              percent: 100,
            }))
          : [
              {
                swapInfo: {
                  label: winnerKey || 'Titan',
                  inputMint: req.inputMint,
                  outputMint: req.outputMint,
                  inAmount: canonicalAmount,
                  outAmount,
                },
                percent: 100,
              },
            ];

      const feeApplied = Boolean(req.platformFeeBps && req.platformFeeBps > 0 && req.feeAccountAta);
      return {
        provider: 'titan',
        inputMint: decoded.inputMint ?? req.inputMint,
        outputMint: decoded.outputMint ?? req.outputMint,
        inAmount: canonicalAmount,
        outAmount,
        otherAmountThreshold: minOut,
        slippageBps: effectiveSlippageBps,
        platformFee: feeApplied
          ? {
              amount: ((routeOut * BigInt(req.platformFeeBps!)) / 10_000n).toString(),
              feeBps: req.platformFeeBps!,
              mint: req.outputMint,
            }
          : null,
        routePlan,
        contextSlot: route.contextSlot ?? null,
        latencyMs: Date.now() - t0,
        rawQuote: attachAudrenQuoteParams(
          {
            winner: winnerKey,
            escrowPubkey: req.escrowPubkey,
            routerProgramId: swapIx.programId,
            route,
            intermediateMints: discoveredTitanIntermediates,
            routeStepsSynthetic: steps.length === 0,
            platformFee: feeApplied ? { feeBps: req.platformFeeBps! } : null,
          },
          req.onlyDirectRoutes,
        ),
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!req.quoteResponse || typeof req.quoteResponse !== 'object' || Array.isArray(req.quoteResponse)) {
        throw new Error('Invalid Titan quoteResponse object');
      }
      const raw = req.quoteResponse as { escrowPubkey?: unknown; route?: TitanRouteJson };
      if (raw.escrowPubkey !== undefined && raw.escrowPubkey !== req.escrowPubkey) {
        throw new Error(`Titan quote was built for ${String(raw.escrowPubkey)}, not ${req.escrowPubkey}`);
      }
      if (!raw.route || typeof raw.route !== 'object' || !Array.isArray(raw.route.instructions)) {
        throw new Error('Titan quoteResponse missing route.instructions array');
      }
      const ixs: RouterSwapInstruction[] = [];
      for (const rawIx of raw.route.instructions) {
        const norm = normalizeTitanInstruction(rawIx);
        if (!norm) {
          throw new Error('Titan quoteResponse contained a malformed instruction');
        }
        ixs.push(norm);
      }
      const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
        ixs,
        req.escrowPubkey,
        'Titan',
      );
      const intermediateEscrowAtas = discoverIntermediateEscrowAtas({
        escrowPubkey: req.escrowPubkey,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        swapInstruction: swapIx,
        quoteResponse: req.quoteResponse,
        prebuiltEscrowAtas: strippedEscrowAtas,
      });
      const routeHopCount =
        Array.isArray(raw.route.steps) && raw.route.steps.length > 0 ? raw.route.steps.length : null;
      return {
        provider: 'titan',
        swapInstruction: swapIx,
        addressLookupTableAddresses: Array.isArray(raw.route.addressLookupTables)
          ? raw.route.addressLookupTables.filter((x): x is string => typeof x === 'string')
          : [],
        computeUnitLimit: computeAggregatorExecCuLimit({
          reportedRouterCu: raw.route.computeUnitsSafe ?? raw.route.computeUnits,
          routeHopCount,
        }),
        feeAccount: req.feeAccountAta ?? null,
        ...(intermediateEscrowAtas.length > 0 ? { intermediateEscrowAtas } : {}),
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 5. Bedrock Aggregator Adapter
// ---------------------------------------------------------------------------

interface BedrockQuoteRaw extends Record<string, unknown> {
  inputMint?: string;
  outputMint?: string;
  inAmount?: string;
  amount?: string;
  outAmount?: string;
  otherAmountThreshold?: string;
  slippageBps?: number | string;
  priceImpactPct?: string;
  contextSlot?: number;
  fee?: { amount?: string; feeBps?: number; mint?: string; treasury?: string } | null;
  platformFee?: { amount?: string; feeBps?: number; mint?: string } | null;
  routePlan?: JupRoutePlanItem[];
  _audrenQuoteParams?: {
    onlyDirectRoutes?: boolean;
    maxAccounts?: number;
    jit?: boolean;
    maxPaths?: number;
    maxRouteSplits?: number;
    maxHops?: number;
    platformFeeBps?: number;
    feeAccount?: string;
  };
}

export function createBedrockSwapAdapter(config: BedrockAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const apiKey = config.apiKey?.trim() ?? '';
  const signingKeyRaw = config.signingKey?.trim() ?? '';
  const rawUrl = config.apiUrl?.trim() ?? '';
  const jwtKid = config.jwtKeyId?.trim() ?? '';
  const jwtIss = config.jwtIssuer?.trim() ?? '';
  const jwtAud = config.jwtAudience?.trim() ?? '';
  const jwtSub = config.jwtSubject?.trim() || 'audren-client';
  let cachedSeed32: Uint8Array | null = null;

  const resolveBase = (): string => {
    if (!rawUrl) throw new Error('Bedrock adapter not configured (set apiUrl)');
    return validateAggregatorBaseUrl(rawUrl, 'Bedrock');
  };

  const makeHeaders = (): Record<string, string> => {
    const baseHeaders: Record<string, string> = {
      accept: 'application/json',
      'content-type': 'application/json',
    };
    if (signingKeyRaw) {
      if (!jwtKid || !jwtIss || !jwtAud) {
        throw new Error(
          'Bedrock EdDSA JWT signing requires explicit jwtKeyId, jwtIssuer, and jwtAudience when signingKey is configured',
        );
      }
      if (!cachedSeed32) cachedSeed32 = parseEd25519Seed32(signingKeyRaw);
      baseHeaders.authorization = `Bearer ${signBedrockEdDsaJwt(cachedSeed32, {
        kid: jwtKid,
        iss: jwtIss,
        aud: jwtAud,
        sub: jwtSub,
      })}`;
    } else if (apiKey) {
      baseHeaders.authorization = `Bearer ${apiKey}`;
      baseHeaders['x-api-key'] = apiKey;
    }
    return baseHeaders;
  };

  return {
    id: 'bedrock',
    name: 'Bedrock',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      feeSide: 'either',
      feeAccountStyle: 'owner_wallet',
      nativeProgramAuthoritySupport: true,
      maxAccountsIncludesBaseAccounts: true,
    },

    isConfigured(): boolean {
      return Boolean(rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      const base = resolveBase();
      const t0 = Date.now();
      const safeMaxAccounts =
        typeof req.maxAccounts === 'number' && Number.isFinite(req.maxAccounts) && req.maxAccounts > 0
          ? Math.min(Math.max(Math.trunc(req.maxAccounts), 1), 64)
          : 28;
      const onlyDirectRoutes = Boolean(req.onlyDirectRoutes);
      const jit = req.jit ?? false;
      const maxPaths = req.maxPaths ?? 1;
      const maxRouteSplits = req.maxRouteSplits ?? 1;
      const maxHops = onlyDirectRoutes ? 1 : (req.maxHops ?? 2);
      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: canonicalAmount,
        swapMode: 'ExactIn',
        slippageBps: String(req.slippageBps),
        programAuthority: 'true',
        wrapAndUnwrapSol: 'false',
        maxAccounts: String(safeMaxAccounts),
        jit: String(jit),
        maxPaths: String(maxPaths),
        maxRouteSplits: String(maxRouteSplits),
        maxHops: String(maxHops),
        ...(onlyDirectRoutes ? { onlyDirectRoutes: 'true' } : {}),
        ...(req.platformFeeBps && req.platformFeeBps > 0 && req.feeOwnerWallet
          ? { platformFeeBps: String(req.platformFeeBps), feeAccount: req.feeOwnerWallet }
          : { platformFeeBps: '0' }),
      });

      const res = await safeAggregatorFetch(
        fetchImpl,
        `${base}/quote?${qs.toString()}`,
        {
          headers: makeHeaders(),
          signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
        },
        'Bedrock',
      );
      if (!res.ok) {
        throw new Error(await formatSwapHttpError('Bedrock', 'quote', res));
      }
      const rawJson = await res.json();
      if (!isPlainObject(rawJson)) throw new Error('Bedrock returned non-object quote JSON');
      const raw = rawJson as BedrockQuoteRaw;
      const inBi = parsePositiveUintString(raw.inAmount ?? raw.amount);
      if (inBi === null) {
        throw new Error('Bedrock returned missing or invalid inAmount');
      }
      if (inBi.toString() !== canonicalAmount) {
        throw new Error(
          `Bedrock returned mismatched inAmount (${inBi.toString()} != requested ${canonicalAmount})`,
        );
      }
      if (raw.inputMint !== undefined && raw.inputMint !== req.inputMint) {
        throw new Error(`Bedrock returned mismatched inputMint (${String(raw.inputMint)})`);
      }
      if (raw.outputMint !== undefined && raw.outputMint !== req.outputMint) {
        throw new Error(`Bedrock returned mismatched outputMint (${String(raw.outputMint)})`);
      }
      const outBi = parsePositiveUintString(raw.outAmount);
      if (outBi === null) throw new Error('Bedrock returned invalid or zero outAmount');

      const routePlan = (Array.isArray(raw.routePlan) ? raw.routePlan : [])
        .filter((item): item is NonNullable<typeof item> => Boolean(item && typeof item === 'object'))
        .map((item) => {
          const si = item.swapInfo && typeof item.swapInfo === 'object' ? item.swapInfo : {};
          return {
            swapInfo: {
              label: typeof si.label === 'string' && si.label.trim() ? si.label.trim() : 'Bedrock',
              ammKey: si.ammKey,
              inputMint: si.inputMint ?? req.inputMint,
              outputMint: si.outputMint ?? req.outputMint,
              inAmount: si.inAmount ?? inBi.toString(),
              outAmount: si.outAmount ?? outBi.toString(),
              percent: item.percent,
            },
            percent: item.percent,
          };
        });

      const feeObj = raw.fee ?? raw.platformFee;
      const { effectiveSlippageBps, thresholdBi } = validateQuotedSlippageAndMinOut(
        'Bedrock',
        outBi,
        req.slippageBps,
        raw.slippageBps,
        raw.otherAmountThreshold,
      );
      if (req.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied('bedrock', req.inputMint, req.outputMint, routePlan);
      }
      // Codex R12 #28 + R13 #4 + R17 #13: Persist the validated mint pair, `inAmount`,
      // `otherAmountThreshold`, and bounded `slippageBps` onto `rawQuote` so `swapInstructions`
      // always reconciles the original mint pair even when optional mint args are omitted.
      const rawWithParams: BedrockQuoteRaw = {
        ...raw,
        inputMint: raw.inputMint ?? req.inputMint,
        outputMint: raw.outputMint ?? req.outputMint,
        inAmount: inBi.toString(),
        otherAmountThreshold: thresholdBi.toString(),
        slippageBps: effectiveSlippageBps,
        _audrenQuoteParams: {
          ...(onlyDirectRoutes ? { onlyDirectRoutes: true } : {}),
          maxAccounts: safeMaxAccounts,
          jit,
          maxPaths,
          maxRouteSplits,
          maxHops,
          ...(req.platformFeeBps && req.platformFeeBps > 0 && req.feeOwnerWallet
            ? { platformFeeBps: req.platformFeeBps, feeAccount: req.feeOwnerWallet }
            : {}),
        },
      };
      return {
        provider: 'bedrock',
        inputMint: raw.inputMint ?? req.inputMint,
        outputMint: raw.outputMint ?? req.outputMint,
        inAmount: inBi.toString(),
        outAmount: outBi.toString(),
        otherAmountThreshold: thresholdBi.toString(),
        slippageBps: effectiveSlippageBps,
        priceImpactPct: raw.priceImpactPct ?? null,
        platformFee: feeObj?.amount
          ? {
              amount: feeObj.amount,
              feeBps: feeObj.feeBps ?? req.platformFeeBps ?? 0,
              mint: raw.fee?.mint ?? raw.platformFee?.mint ?? req.outputMint,
            }
          : null,
        routePlan,
        contextSlot: raw.contextSlot ?? null,
        latencyMs: Date.now() - t0,
        rawQuote: rawWithParams,
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!this.isConfigured()) {
        throw new Error('Bedrock adapter not configured (set apiUrl)');
      }
      const base = resolveBase();
      const origRaw = isPlainObject(req.quoteResponse)
        ? (req.quoteResponse as BedrockQuoteRaw)
        : null;
      // Codex R16 Adapter #2: Resolve effective input/output mints (supporting buildSwapInstructions
      // callers that omit optional req.inputMint/req.outputMint) and reconcile original quote mints
      // against them so an approved `minimumOut` from one mint pair can never apply to another.
      const effectiveInputMint =
        typeof req.inputMint === 'string' && req.inputMint.trim().length > 0
          ? req.inputMint.trim()
          : typeof origRaw?.inputMint === 'string' && origRaw.inputMint.trim().length > 0
            ? origRaw.inputMint.trim()
            : '';
      const effectiveOutputMint =
        typeof req.outputMint === 'string' && req.outputMint.trim().length > 0
          ? req.outputMint.trim()
          : typeof origRaw?.outputMint === 'string' && origRaw.outputMint.trim().length > 0
            ? origRaw.outputMint.trim()
            : '';
      if (!effectiveInputMint || !effectiveOutputMint) {
        throw new Error('Invalid Bedrock swap-instructions request: missing inputMint or outputMint');
      }
      if (origRaw?.inputMint !== undefined && origRaw.inputMint !== effectiveInputMint) {
        throw new Error(
          `Invalid Bedrock quoteResponse: mismatched inputMint (${String(origRaw.inputMint)} != requested ${effectiveInputMint})`,
        );
      }
      if (origRaw?.outputMint !== undefined && origRaw.outputMint !== effectiveOutputMint) {
        throw new Error(
          `Invalid Bedrock quoteResponse: mismatched outputMint (${String(origRaw.outputMint)} != requested ${effectiveOutputMint})`,
        );
      }
      const inAmountBi = parsePositiveUintString(origRaw?.inAmount ?? origRaw?.amount);
      if (inAmountBi === null) {
        throw new Error('Invalid Bedrock quoteResponse: missing positive inAmount');
      }
      if (
        origRaw?.otherAmountThreshold !== undefined &&
        origRaw?.otherAmountThreshold !== null &&
        parsePositiveUintString(origRaw.otherAmountThreshold) === null
      ) {
        throw new Error('Invalid Bedrock quoteResponse: invalid otherAmountThreshold');
      }
      const origOutBi = parsePositiveUintString(origRaw?.outAmount);
      if (origOutBi === null) {
        throw new Error('Invalid Bedrock quoteResponse: missing positive outAmount');
      }
      const rawOrigSlip = origRaw?.slippageBps;
      let slippageBps = 50;
      if (rawOrigSlip !== undefined && rawOrigSlip !== null) {
        const parsedSlippage =
          typeof rawOrigSlip === 'number'
            ? rawOrigSlip
            : typeof rawOrigSlip === 'string' && /^\d+$/.test(rawOrigSlip.trim())
              ? Number(rawOrigSlip.trim())
              : NaN;
        if (!Number.isInteger(parsedSlippage) || parsedSlippage < 0 || parsedSlippage >= 10_000) {
          throw new Error('Invalid Bedrock quoteResponse: invalid slippageBps');
        }
        slippageBps = parsedSlippage;
      }
      const { thresholdBi: origMinOut } = validateQuotedSlippageAndMinOut(
        'Bedrock quoteResponse',
        origOutBi,
        slippageBps,
        origRaw?.slippageBps,
        origRaw?.otherAmountThreshold,
      );
      const savedParams = isPlainObject(origRaw?._audrenQuoteParams)
        ? origRaw._audrenQuoteParams
        : null;
      const savedMaxAccounts =
        typeof savedParams?.maxAccounts === 'number' &&
        Number.isFinite(savedParams.maxAccounts) &&
        savedParams.maxAccounts > 0
          ? Math.min(Math.max(Math.trunc(savedParams.maxAccounts), 1), 64)
          : 28;
      const onlyDirectRoutes = Boolean(
        req.onlyDirectRoutes || savedParams?.onlyDirectRoutes === true,
      );
      const savedJit = typeof savedParams?.jit === 'boolean' ? savedParams.jit : false;
      const savedMaxPaths =
        typeof savedParams?.maxPaths === 'number' &&
        Number.isInteger(savedParams.maxPaths) &&
        savedParams.maxPaths >= 1 &&
        savedParams.maxPaths <= 8
          ? savedParams.maxPaths
          : 1;
      const savedMaxRouteSplits =
        typeof savedParams?.maxRouteSplits === 'number' &&
        Number.isInteger(savedParams.maxRouteSplits) &&
        savedParams.maxRouteSplits >= 1 &&
        savedParams.maxRouteSplits <= 8
          ? savedParams.maxRouteSplits
          : 1;
      const savedMaxHops = onlyDirectRoutes
        ? 1
        : typeof savedParams?.maxHops === 'number' &&
            Number.isInteger(savedParams.maxHops) &&
            savedParams.maxHops >= 1 &&
            savedParams.maxHops <= 8
          ? savedParams.maxHops
          : 2;

      const rawFeeBps =
        typeof req.platformFeeBps === 'number' && Number.isFinite(req.platformFeeBps)
          ? Math.trunc(req.platformFeeBps)
          : Number(
              origRaw?.fee?.feeBps ??
                origRaw?.platformFee?.feeBps ??
                savedParams?.platformFeeBps ??
                0,
            );
      const effectiveFeeBps =
        Number.isFinite(rawFeeBps) && rawFeeBps > 0 ? Math.min(Math.trunc(rawFeeBps), 1_000) : 0;
      const effectiveFeeAccount =
        req.feeOwnerWallet?.trim() ||
        (typeof origRaw?.fee?.treasury === 'string' ? origRaw.fee.treasury.trim() : '') ||
        (typeof savedParams?.feeAccount === 'string' ? savedParams.feeAccount.trim() : '');

      // Order OS ADR 0109 single-call stateless POST /swap-instructions: routes live in-process,
      // enforces `minimumOut` before LiteSVM (`409 BELOW_MIN_OUT`), and returns flattened quote
      // fields, `swapInstruction`, and intermediate `hops: [{ mint, tokenProgram }]`.
      const swapBody: Record<string, unknown> = {
        userPublicKey: req.escrowPubkey,
        inputMint: effectiveInputMint,
        outputMint: effectiveOutputMint,
        amount: inAmountBi.toString(),
        swapMode: 'ExactIn',
        slippageBps,
        programAuthority: true,
        wrapAndUnwrapSol: false,
        skipSetup: true,
        maxAccounts: savedMaxAccounts,
        jit: savedJit,
        maxPaths: savedMaxPaths,
        maxRouteSplits: savedMaxRouteSplits,
        maxHops: savedMaxHops,
        ...(origMinOut !== null ? { minimumOut: origMinOut.toString() } : {}),
        ...(onlyDirectRoutes ? { onlyDirectRoutes: true } : {}),
        ...(effectiveFeeBps > 0 && effectiveFeeAccount
          ? { platformFeeBps: effectiveFeeBps, feeAccount: effectiveFeeAccount }
          : { platformFeeBps: 0 }),
      };

      const res = await safeAggregatorFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: 'POST',
          headers: makeHeaders(),
          body: JSON.stringify(swapBody),
          signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
        },
        'Bedrock',
      );
      if (res.status === 409) {
        let errCode: string | null = null;
        try {
          const parsed = await res.json();
          if (isPlainObject(parsed) && typeof parsed.errorCode === 'string') {
            errCode = parsed.errorCode;
          }
        } catch {
          errCode = null;
        }
        const reason =
          errCode === 'BELOW_MIN_OUT'
            ? 'quote expired because market price moved beyond slippage; re-quote and retry'
            : errCode === 'QUOTE_NOT_EXECUTABLE'
              ? 'route was not executable on current pool state; re-quote and retry'
              : 'quote expired or route not executable; re-quote and retry';
        throw new Error(`Bedrock swap-instructions HTTP 409: ${reason}`);
      }
      if (!res.ok) {
        throw new Error(await formatSwapHttpError('Bedrock', 'swap-instructions', res));
      }
      const payloadRaw = await res.json();
      if (!isPlainObject(payloadRaw)) throw new Error('Bedrock returned non-object swap-instructions JSON');
      const payload = payloadRaw as BedrockQuoteRaw & {
        swapInstruction?: unknown;
        transactionConfig?: { computeUnitLimit?: number };
        addressLookupTableAddresses?: unknown;
        hops?: unknown;
      };
      if (!isValidRouterInstruction(payload.swapInstruction)) {
        throw new Error('Bedrock did not return a valid swapInstruction');
      }

      // Post-build safety checks on the live-routed response (mints, amount, slippage floor, venues).
      if (payload.inputMint !== undefined && payload.inputMint !== effectiveInputMint) {
        throw new Error('Bedrock swap-instructions returned mismatched inputMint');
      }
      if (payload.outputMint !== undefined && payload.outputMint !== effectiveOutputMint) {
        throw new Error('Bedrock swap-instructions returned mismatched outputMint');
      }
      if (payload.inAmount !== undefined) {
        const builtIn = parsePositiveUintString(payload.inAmount);
        if (builtIn === null || builtIn !== inAmountBi) {
          throw new Error('Bedrock swap-instructions returned mismatched inAmount');
        }
      }
      let validatedUpdatedOut: bigint | null = null;
      let validatedUpdatedMinOut: bigint | null = null;
      let validatedUpdatedSlippageBps: number | null = null;
      if (
        payload.outAmount !== undefined ||
        payload.otherAmountThreshold !== undefined ||
        payload.slippageBps !== undefined
      ) {
        const builtOut =
          payload.outAmount !== undefined ? parsePositiveUintString(payload.outAmount) : origOutBi;
        if (builtOut === null) {
          throw new Error('Bedrock swap-instructions returned invalid or zero outAmount');
        }
        if (builtOut < origMinOut) {
          throw new Error(
            'Bedrock swap-instructions HTTP 409: live output fell below quoted minimumOut; re-quote and retry',
          );
        }
        // Codex R19 #13: When Bedrock echoes an unchanged `outAmount` (and omits
        // `otherAmountThreshold`), inherit the already-approved tighter `origMinOut` unless a
        // tighter `payload.slippageBps` requires an even higher floor.
        const effectiveLiveThreshold = (() => {
          if (payload.otherAmountThreshold !== undefined) return payload.otherAmountThreshold;
          if (builtOut !== origOutBi) return undefined;
          const slipVal =
            payload.slippageBps === undefined
              ? slippageBps
              : typeof payload.slippageBps === 'number'
                ? payload.slippageBps
                : typeof payload.slippageBps === 'string' && /^\d+$/.test(payload.slippageBps.trim())
                  ? Number(payload.slippageBps.trim())
                  : NaN;
          if (!Number.isInteger(slipVal) || slipVal < 0 || slipVal >= 10_000) return undefined;
          const computedMin = (builtOut * BigInt(10_000 - slipVal)) / 10_000n;
          return (origMinOut >= computedMin ? origMinOut : computedMin).toString();
        })();
        const checkedLive = validateQuotedSlippageAndMinOut(
          'Bedrock swap-instructions',
          builtOut,
          slippageBps,
          payload.slippageBps,
          effectiveLiveThreshold,
        );
        if (checkedLive.thresholdBi < origMinOut) {
          throw new Error(
            'Bedrock swap-instructions HTTP 409: live otherAmountThreshold fell below quoted minimumOut; re-quote and retry',
          );
        }
        validatedUpdatedOut = builtOut;
        validatedUpdatedMinOut = checkedLive.thresholdBi;
        validatedUpdatedSlippageBps = checkedLive.effectiveSlippageBps;
      }
      if (Array.isArray(payload.routePlan)) {
        const normalizedLivePlan = payload.routePlan
          .filter((item): item is NonNullable<typeof item> =>
            Boolean(item && typeof item === 'object'),
          )
          .map((item) => ({
            swapInfo: {
              label: typeof item.swapInfo?.label === 'string' ? item.swapInfo.label : '',
              inputMint: item.swapInfo?.inputMint ?? effectiveInputMint,
              outputMint: item.swapInfo?.outputMint ?? effectiveOutputMint,
              inAmount: String(item.swapInfo?.inAmount ?? ''),
              outAmount: String(item.swapInfo?.outAmount ?? ''),
            },
          }));
        if (onlyDirectRoutes) {
          assertOnlyDirectRouteSatisfied(
            'bedrock swap-instructions',
            effectiveInputMint,
            effectiveOutputMint,
            normalizedLivePlan,
          );
        }
        const effectiveExcluded = req.excludeDexes ?? [];
        const badVenue =
          effectiveExcluded.length > 0
            ? findExcludedCpiVenue(
                { routePlan: normalizedLivePlan },
                effectiveExcluded,
              )
            : null;
        if (badVenue !== null) {
          throw new Error(`Bedrock swap-instructions routed through excluded PDA-CPI venue ${badVenue}`);
        }
      }

      const prebuiltEscrowAtas: RequiredEscrowAta[] = [];
      if (Array.isArray(payload.hops)) {
        const extraHopMints: string[] = [];
        for (const hop of payload.hops) {
          if (!isPlainObject(hop)) continue;
          const mint = typeof hop.mint === 'string' ? hop.mint.trim() : '';
          const tp = typeof hop.tokenProgram === 'string' ? hop.tokenProgram.trim() : '';
          if (!mint || mint === effectiveInputMint || mint === effectiveOutputMint) {
            continue;
          }
          extraHopMints.push(mint);
          if (tp !== CLASSIC_TOKEN_PROGRAM_ID && tp !== TOKEN_2022_PROGRAM_ID) {
            continue;
          }
          try {
            const ata = deriveAssociatedTokenAddressSync(req.escrowPubkey, mint, tp).address;
            prebuiltEscrowAtas.push({
              ata,
              owner: req.escrowPubkey,
              mint,
              tokenProgram: tp,
            });
          } catch {
            // Ignore malformed hop pubkeys; discoverIntermediateEscrowAtas still inspects swapInstruction.
          }
        }
        if (onlyDirectRoutes && extraHopMints.length > 0) {
          throw new Error(
            `Aggregator "bedrock swap-instructions" returned a multi-hop route (${extraHopMints.join(', ')}) despite onlyDirectRoutes=true`,
          );
        }
      }

      const preservedQuoteParams: NonNullable<BedrockQuoteRaw['_audrenQuoteParams']> = {
        ...(onlyDirectRoutes ? { onlyDirectRoutes: true } : {}),
        maxAccounts: savedMaxAccounts,
        jit: savedJit,
        maxPaths: savedMaxPaths,
        maxRouteSplits: savedMaxRouteSplits,
        maxHops: savedMaxHops,
        ...(effectiveFeeBps > 0 && effectiveFeeAccount
          ? { platformFeeBps: effectiveFeeBps, feeAccount: effectiveFeeAccount }
          : {}),
      };
      const hasUpdatedMetadata =
        Array.isArray(payload.routePlan) ||
        payload.contextSlot !== undefined ||
        payload.priceImpactPct !== undefined ||
        payload.fee !== undefined ||
        payload.platformFee !== undefined;
      const updatedQuote: Record<string, unknown> | undefined =
        (validatedUpdatedOut !== null &&
          validatedUpdatedMinOut !== null &&
          validatedUpdatedSlippageBps !== null) ||
        hasUpdatedMetadata
          ? {
              inputMint: payload.inputMint ?? effectiveInputMint,
              outputMint: payload.outputMint ?? effectiveOutputMint,
              inAmount: payload.inAmount ?? inAmountBi.toString(),
              outAmount: (validatedUpdatedOut ?? origOutBi).toString(),
              otherAmountThreshold: (validatedUpdatedMinOut ?? origMinOut).toString(),
              slippageBps: validatedUpdatedSlippageBps ?? slippageBps,
              _audrenQuoteParams: preservedQuoteParams,
              ...(payload.priceImpactPct !== undefined
                ? { priceImpactPct: payload.priceImpactPct }
                : origRaw?.priceImpactPct !== undefined
                  ? { priceImpactPct: origRaw.priceImpactPct }
                  : {}),
              // Codex R18 #14: Preserve original routePlan on metadata-only refreshes so
              // `discoverIntermediateEscrowAtas` never loses intermediate-hop ATAs.
              ...(Array.isArray(payload.routePlan)
                ? { routePlan: payload.routePlan }
                : Array.isArray(origRaw?.routePlan)
                  ? { routePlan: origRaw.routePlan }
                  : {}),
              ...(payload.contextSlot !== undefined
                ? { contextSlot: payload.contextSlot }
                : origRaw?.contextSlot !== undefined
                  ? { contextSlot: origRaw.contextSlot }
                  : {}),
              // Codex R19 #15 / Claude R19 #7: If the refresh supplied either `fee` or `platformFee`,
              // forward ONLY the refreshed alias(es) so an older `origRaw.fee` never shadows a newer `payload.platformFee`.
              ...(payload.fee !== undefined || payload.platformFee !== undefined
                ? {
                    ...(payload.fee !== undefined ? { fee: payload.fee } : {}),
                    ...(payload.platformFee !== undefined ? { platformFee: payload.platformFee } : {}),
                  }
                : {
                    ...(origRaw?.fee !== undefined ? { fee: origRaw.fee } : {}),
                    ...(origRaw?.platformFee !== undefined ? { platformFee: origRaw.platformFee } : {}),
                  }),
            }
          : undefined;

      const rawRoutePlan = Array.isArray(payload.routePlan)
        ? payload.routePlan
        : origRaw?.routePlan;
      const routeHopCount =
        Array.isArray(rawRoutePlan) && rawRoutePlan.length > 0 ? rawRoutePlan.length : null;

      return {
        provider: 'bedrock',
        swapInstruction: payload.swapInstruction,
        addressLookupTableAddresses: Array.isArray(payload.addressLookupTableAddresses)
          ? payload.addressLookupTableAddresses.filter((x): x is string => typeof x === 'string')
          : [],
        computeUnitLimit: computeAggregatorExecCuLimit({
          reportedRouterCu: payload.transactionConfig?.computeUnitLimit,
          routeHopCount,
        }),
        feeAccount: effectiveFeeBps > 0 && effectiveFeeAccount ? effectiveFeeAccount : (req.feeOwnerWallet ?? null),
        ...(prebuiltEscrowAtas.length > 0 ? { intermediateEscrowAtas: prebuiltEscrowAtas } : {}),
        ...(updatedQuote ? { updatedQuote } : {}),
      };
    },

    dispose(): void {
      if (cachedSeed32) {
        cachedSeed32.fill(0);
        cachedSeed32 = null;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 6. bloXroute Solana Aggregator Adapter
// ---------------------------------------------------------------------------

/** Canonical bloXroute Solana Aggregator router program ID on Solana Mainnet. */
export const BLOXROUTE_ROUTER_PROGRAM_ID = 'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD';
/** bloXroute production API base URL (requires `Authorization: <AUTH_HEADER>`, no `Bearer` prefix). */
export const BLOXROUTE_PRODUCTION_API_URL = 'https://api.blox.ag';
/** bloXroute keyless public testing API base URL (live Mainnet routing, no auth header required). */
export const BLOXROUTE_PUBLIC_TESTING_API_URL = 'https://api-dev.blox.ag';

/**
 * Valid DEX names accepted by bloXroute's `excludeDexes` parameter (`/v1/dexes`).
 * bloXroute rejects unknown DEX names with HTTP 400 `INVALID_PARAMETER`.
 */
export const BLOXROUTE_SUPPORTED_DEXES: readonly string[] = [
  'RaydiumCpmm',
  'RaydiumAmm',
  'RaydiumClmm',
  'RaydiumLaunchpad',
  'MeteoraDamm',
  'MeteoraDbc',
  'MeteoraDlmm',
  'PumpAmm',
  'PumpBonding',
  'SolFiV2',
  'OrcaWhirlpool',
  'PancakeClmm',
  'Manifest',
  'BisonFi',
  'GoonFi',
  'TesseraV',
  'SanctumInfinity',
  'SanctumRouter',
  'MemeFun',
  'Scorch',
  'ByrealClmm',
  'Kipseli',
];

/**
 * bloXroute DEX venues that introspect `Sysvar1nstructions1111111111111111111111111` or reject
 * PDA CPI callers under `ExecViaEscrow` (`0x15`), excluded by default.
 */
export const BLOXROUTE_CPI_EXCLUDED_DEXES: readonly string[] = [
  'Kipseli',
  'BisonFi',
  'GoonFi',
  'SolFiV2',
  'Scorch',
  'TesseraV',
];

const BLOXROUTE_DEX_BY_NORM = new Map<string, string>(
  BLOXROUTE_SUPPORTED_DEXES.map((name) => [normalizeVenueName(name), name]),
);

const MIN_SOLANA_HEAP_SIZE = 32_768;
const MAX_SOLANA_HEAP_SIZE = 262_144;

function normalizeAggregatorHeapSize(raw: unknown): number | undefined {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return undefined;
  const n = Math.trunc(raw);
  if (n <= MIN_SOLANA_HEAP_SIZE) return undefined;
  if (n > MAX_SOLANA_HEAP_SIZE) return MAX_SOLANA_HEAP_SIZE;
  return Math.ceil(n / 1_024) * 1_024;
}

/**
 * Filter caller-supplied `excludeDexes` strictly against bloXroute's `/v1/dexes` registry
 * so cross-aggregator lists (such as `JUPITER_CPI_EXCLUDED_DEXES`) never trigger HTTP 400.
 */
export function normalizeBloxrouteExcludeDexes(excludeDexes?: readonly string[]): string[] {
  if (excludeDexes === undefined || excludeDexes === JUPITER_CPI_EXCLUDED_DEXES) {
    return [...BLOXROUTE_CPI_EXCLUDED_DEXES];
  }
  if (excludeDexes.length === 0) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of excludeDexes) {
    if (typeof raw !== 'string') continue;
    const canonical = BLOXROUTE_DEX_BY_NORM.get(normalizeVenueName(raw));
    if (canonical && !seen.has(canonical)) {
      seen.add(canonical);
      out.push(canonical);
    }
  }
  return out;
}

/**
 * bloXroute returns u64 token amounts as raw JSON integers that can exceed JS `Number.MAX_SAFE_INTEGER`
 * (`2^53 - 1`, e.g. high-supply memecoins). Quote integer literals on known amount keys before `JSON.parse`
 * to preserve exact 64-bit precision.
 */
function parseBloxrouteJsonPreserveU64(rawText: string): unknown {
  const quoted = rawText.replace(
    /("(?:inputAmount|outputAmount|outputAmountMin|amount)"\s*:\s*)(\d+)(?=[,\s}\]])/g,
    '$1"$2"',
  );
  return JSON.parse(quoted);
}

interface BloxrouteRouteStepJson {
  platform?: string;
  platformId?: string;
  inputMint?: string;
  inputAmount?: string | number;
  outputMint?: string;
  outputAmount?: string | number;
  percent?: number;
}

interface BloxroutePlatformFeeJson {
  amount?: string | number;
  bps?: number;
  mint?: string;
  mode?: string;
}

interface BloxrouteTransactionConfigJson {
  computeUnitLimit?: number;
  loadedAccountsDataSizeLimit?: number;
  heapSize?: number;
  priorityFee?: number;
}

interface BloxrouteSwapInstructionsResponseJson extends Record<string, unknown> {
  inputMint?: string;
  inputAmount?: string | number;
  outputMint?: string;
  outputAmount?: string | number;
  outputAmountMin?: string | number;
  priceImpact?: number | string | null;
  effectivePriceImpact?: number | string | null;
  platformFee?: BloxroutePlatformFeeJson | null;
  routeSteps?: BloxrouteRouteStepJson[];
  transactionConfig?: BloxrouteTransactionConfigJson | null;
  setupInstructions?: unknown[];
  swapInstruction?: unknown;
}

function assertOnlyEscrowSigns(
  swapIx: RouterSwapInstruction,
  escrowPubkey: string,
  providerLabel: string,
): void {
  const unexpectedSigner = swapIx.accounts.find((a) => a.isSigner && a.pubkey !== escrowPubkey);
  if (unexpectedSigner) {
    throw new Error(
      `${providerLabel} swapInstruction requires non-escrow signer ${unexpectedSigner.pubkey}`,
    );
  }
}

export function createBloxrouteSwapAdapter(config: BloxrouteAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetchImpl ?? defaultFetchImpl;
  const authHeader = config.authHeader?.trim() || '';
  const rawUrl = config.apiUrl?.trim() ?? '';
  const usePublicTesting = config.usePublicTestingEndpoint === true;
  const platformFeeMode: 'outputMint' | 'inputMint' =
    config.platformFeeMode === 'inputMint' ? 'inputMint' : 'outputMint';

  const resolveBase = (): string =>
    validateAggregatorBaseUrl(
      rawUrl || (authHeader ? BLOXROUTE_PRODUCTION_API_URL : BLOXROUTE_PUBLIC_TESTING_API_URL),
      'bloXroute',
    );

  return {
    id: 'bloxroute',
    name: 'bloXroute Solana Aggregator',
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      feeSide: platformFeeMode === 'inputMint' ? 'input' : 'output',
      feeAccountStyle: 'ata',
      nativeProgramAuthoritySupport: false,
      maxAccountsIncludesBaseAccounts: true,
    },

    isConfigured(): boolean {
      return Boolean(rawUrl || authHeader || usePublicTesting);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteParams(req);
      if (!this.isConfigured()) {
        throw new Error(
          'bloXroute adapter not configured (set authHeader, apiUrl, or usePublicTestingEndpoint: true)',
        );
      }
      if (!req.escrowPubkey) {
        throw new Error('bloXroute requires escrowPubkey at quote time');
      }
      if (
        config.positiveSlippageBps !== undefined &&
        (!Number.isInteger(config.positiveSlippageBps) ||
          config.positiveSlippageBps < 0 ||
          config.positiveSlippageBps > 10_000)
      ) {
        throw new RangeError('bloXroute positiveSlippageBps must be an integer between 0 and 10000');
      }
      if (
        config.positiveSlippageCapBps !== undefined &&
        (!Number.isInteger(config.positiveSlippageCapBps) ||
          config.positiveSlippageCapBps < 0 ||
          config.positiveSlippageCapBps > 10_000)
      ) {
        throw new RangeError('bloXroute positiveSlippageCapBps must be an integer between 0 and 10000');
      }

      const base = resolveBase();
      const t0 = Date.now();
      const escrowPubkey = req.escrowPubkey;
      const rawMaxAccounts =
        typeof req.maxAccounts === 'number' && Number.isFinite(req.maxAccounts)
          ? Math.trunc(req.maxAccounts)
          : 32;
      const clampedMaxAccounts = Math.min(Math.max(rawMaxAccounts, 16), 36);
      const initialMaxAccounts = req.onlyDirectRoutes
        ? Math.min(clampedMaxAccounts, 24)
        : clampedMaxAccounts;
      const excludeDexes = normalizeBloxrouteExcludeDexes(req.excludeDexes);

      const feeApplied = Boolean(req.platformFeeBps && req.platformFeeBps > 0 && req.feeAccountAta);
      const posSlipAccount = config.positiveSlippageAccount?.trim() || req.feeAccountAta || '';
      const posSlipApplied = Boolean(
        config.positiveSlippageBps && config.positiveSlippageBps > 0 && posSlipAccount,
      );

      const canonicalAmount = parsePositiveUintString(req.amount)!.toString();
      const fetchCandidate = async (
        accountsLimit: number,
      ): Promise<{
        decoded: BloxrouteSwapInstructionsResponseJson;
        inBi: bigint;
        outBi: bigint;
        minOutBi: bigint;
        setupInstructions: RouterSwapInstruction[];
        swapIx: RouterSwapInstruction;
        strippedEscrowAtas: RequiredEscrowAta[];
      }> => {
        const qs = new URLSearchParams({
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          amount: canonicalAmount,
          payer: escrowPubkey,
          slippageBps: String(req.slippageBps),
          wrapUnwrapSol: 'false',
          maxAccounts: String(accountsLimit),
          ...(excludeDexes.length > 0 ? { excludeDexes: excludeDexes.join(',') } : {}),
          ...(config.forJitoBundle === true ? { forJitoBundle: 'true' } : {}),
          ...(feeApplied
            ? {
                platformFeeBps: String(req.platformFeeBps!),
                platformFeeMode,
                platformFeeAccount: req.feeAccountAta!,
              }
            : {}),
          ...(posSlipApplied
            ? {
                positiveSlippageBps: String(config.positiveSlippageBps!),
                positiveSlippageAccount: posSlipAccount,
                ...(config.positiveSlippageCapBps !== undefined
                  ? { positiveSlippageCapBps: String(config.positiveSlippageCapBps) }
                  : {}),
              }
            : {}),
        });

        const res = await safeAggregatorFetch(
          fetchImpl,
          `${base}/v1/swap-instructions?${qs.toString()}`,
          {
            headers: {
              accept: 'application/json',
              // bloXroute requires the raw Authorization token with NO "Bearer " prefix.
              ...(authHeader ? { authorization: authHeader } : {}),
            },
            signal: buildFetchSignal(req.signal, req.timeoutMs ?? 10_000),
          },
          'bloXroute',
        );
        if (!res.ok) {
          throw new Error(await formatSwapHttpError('bloXroute', 'swap-instructions', res));
        }
        const rawText = await res.text();
        let decodedRaw: unknown;
        try {
          decodedRaw = parseBloxrouteJsonPreserveU64(rawText);
        } catch {
          throw new Error('bloXroute returned invalid JSON');
        }
        if (!isPlainObject(decodedRaw)) {
          throw new Error('bloXroute returned non-object swap-instructions JSON');
        }
        const decoded = decodedRaw as BloxrouteSwapInstructionsResponseJson;
        if (decoded.inputMint !== undefined && decoded.inputMint !== req.inputMint) {
          throw new Error(`bloXroute returned mismatched inputMint (${String(decoded.inputMint)})`);
        }
        if (decoded.outputMint !== undefined && decoded.outputMint !== req.outputMint) {
          throw new Error(`bloXroute returned mismatched outputMint (${String(decoded.outputMint)})`);
        }
        const inBi = parsePositiveUintString(decoded.inputAmount ?? canonicalAmount);
        const outBi = parsePositiveUintString(decoded.outputAmount);
        if (inBi === null || outBi === null) {
          throw new Error('bloXroute returned invalid inputAmount or outputAmount');
        }
        if (inBi.toString() !== canonicalAmount) {
          throw new Error(
            `bloXroute returned mismatched inputAmount (${inBi.toString()} != requested ${canonicalAmount})`,
          );
        }
        const { thresholdBi: minOutBi } = validateQuotedSlippageAndMinOut(
          'bloXroute',
          outBi,
          req.slippageBps,
          undefined,
          decoded.outputAmountMin,
        );

        if (!isValidRouterInstruction(decoded.swapInstruction)) {
          throw new Error('bloXroute returned missing or malformed swapInstruction');
        }
        const rawSetups = decoded.setupInstructions ?? [];
        if (!Array.isArray(rawSetups)) {
          throw new Error('bloXroute returned malformed setupInstructions');
        }
        const setupInstructions: RouterSwapInstruction[] = [];
        for (const rawIx of rawSetups) {
          if (!isValidRouterInstruction(rawIx)) {
            throw new Error('bloXroute returned a malformed setupInstruction');
          }
          setupInstructions.push(rawIx);
        }
        const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
          [...setupInstructions, decoded.swapInstruction],
          escrowPubkey,
          'bloXroute',
        );
        assertOnlyEscrowSigns(swapIx, escrowPubkey, 'bloXroute');
        return { decoded, inBi, outBi, minOutBi, setupInstructions, swapIx, strippedEscrowAtas };
      };

      let candidate: Awaited<ReturnType<typeof fetchCandidate>>;
      try {
        candidate = await fetchCandidate(initialMaxAccounts);
      } catch (err) {
        if (
          initialMaxAccounts > 24 &&
          err instanceof PrebuiltRouteBoundsError &&
          !req.signal?.aborted
        ) {
          candidate = await fetchCandidate(24);
        } else {
          throw err;
        }
      }

      const { decoded, inBi, outBi, minOutBi, setupInstructions, swapIx, strippedEscrowAtas } = candidate;
      const outAmount = outBi.toString();
      const rawSteps = Array.isArray(decoded.routeSteps)
        ? decoded.routeSteps.filter((s): s is BloxrouteRouteStepJson => isPlainObject(s))
        : [];
      const routePlan =
        rawSteps.length > 0
          ? rawSteps.map((step) => {
              const pct =
                typeof step.percent === 'number' && Number.isFinite(step.percent)
                  ? step.percent
                  : undefined;
              return {
                swapInfo: {
                  label:
                    typeof step.platform === 'string' && step.platform.trim()
                      ? step.platform.trim()
                      : 'bloXroute',
                  ...(typeof step.platformId === 'string' && step.platformId.trim()
                    ? { ammKey: step.platformId.trim() }
                    : {}),
                  inputMint: step.inputMint ?? req.inputMint,
                  outputMint: step.outputMint ?? req.outputMint,
                  inAmount: String(step.inputAmount ?? inBi.toString()),
                  outAmount: String(step.outputAmount ?? outAmount),
                  ...(pct !== undefined ? { percent: pct } : {}),
                },
                ...(pct !== undefined ? { percent: pct } : {}),
              };
            })
          : [
              {
                swapInfo: {
                  label: 'bloXroute',
                  inputMint: req.inputMint,
                  outputMint: req.outputMint,
                  inAmount: inBi.toString(),
                  outAmount,
                },
                percent: 100,
              },
            ];

      const discoveredBloxrouteIntermediates = Array.from(
        new Set(
          discoverIntermediateEscrowAtas({
            escrowPubkey,
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            swapInstruction: swapIx,
            quoteResponse: { routeSteps: rawSteps },
            prebuiltEscrowAtas: strippedEscrowAtas,
          }).map((a) => a.mint),
        ),
      );
      if (req.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied(
          'bloxroute',
          req.inputMint,
          req.outputMint,
          routePlan,
          discoveredBloxrouteIntermediates,
        );
      }

      if (excludeDexes.length > 0) {
        const badVenue = findExcludedCpiVenue({ routePlan }, excludeDexes);
        if (badVenue) {
          throw new Error(`Aggregator "bloxroute" routed via PDA-CPI-excluded venue "${badVenue}"`);
        }
      }

      const rawPriceImpact = decoded.priceImpact ?? decoded.effectivePriceImpact;
      const priceImpactPct =
        typeof rawPriceImpact === 'number' && Number.isFinite(rawPriceImpact)
          ? String(rawPriceImpact)
          : typeof rawPriceImpact === 'string' && rawPriceImpact.trim()
            ? rawPriceImpact.trim()
            : null;

      let platformFee: NormalizedSwapQuote['platformFee'] = null;
      if (feeApplied) {
        const rawFeeAmt = decoded.platformFee?.amount;
        let explicitFeeAmt: string | null = null;
        if (rawFeeAmt !== undefined && rawFeeAmt !== null) {
          const feeBi = parseNonNegUintString(rawFeeAmt);
          if (feeBi === null) {
            throw new Error(
              `bloXroute returned invalid or out-of-range platformFee.amount (${String(rawFeeAmt)})`,
            );
          }
          explicitFeeAmt = feeBi.toString();
        }
        const feeBaseBi = platformFeeMode === 'inputMint' ? inBi : outBi;
        const feeAmt =
          explicitFeeAmt ?? ((feeBaseBi * BigInt(req.platformFeeBps!)) / 10_000n).toString();
        platformFee = {
          amount: feeAmt,
          feeBps:
            typeof decoded.platformFee?.bps === 'number' && Number.isFinite(decoded.platformFee.bps)
              ? decoded.platformFee.bps
              : req.platformFeeBps!,
          mint:
            typeof decoded.platformFee?.mint === 'string' && decoded.platformFee.mint.trim()
              ? decoded.platformFee.mint.trim()
              : platformFeeMode === 'inputMint'
                ? req.inputMint
                : req.outputMint,
        };
      }

      return {
        provider: 'bloxroute',
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: inBi.toString(),
        outAmount,
        otherAmountThreshold: minOutBi.toString(),
        slippageBps: req.slippageBps,
        priceImpactPct,
        platformFee,
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: attachAudrenQuoteParams(
          {
            escrowPubkey,
            routerProgramId: swapIx.programId,
            setupInstructions,
            swapInstruction: swapIx,
            transactionConfig: isPlainObject(decoded.transactionConfig) ? decoded.transactionConfig : null,
            routeSteps: rawSteps,
            intermediateMints: discoveredBloxrouteIntermediates,
            routeStepsSynthetic: rawSteps.length === 0,
            platformFee,
          },
          req.onlyDirectRoutes,
        ),
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapInstructions> {
      if (!isPlainObject(req.quoteResponse)) {
        throw new Error('Invalid bloXroute quoteResponse object');
      }
      const raw = req.quoteResponse as {
        escrowPubkey?: unknown;
        setupInstructions?: unknown;
        swapInstruction?: unknown;
        transactionConfig?: BloxrouteTransactionConfigJson | null;
        routeSteps?: unknown;
      };
      if (raw.escrowPubkey !== undefined && raw.escrowPubkey !== req.escrowPubkey) {
        throw new Error(
          `bloXroute quote was built for ${String(raw.escrowPubkey)}, not ${req.escrowPubkey}`,
        );
      }
      if (!isValidRouterInstruction(raw.swapInstruction)) {
        throw new Error('bloXroute quoteResponse missing valid swapInstruction');
      }
      const rawSetups = raw.setupInstructions ?? [];
      if (!Array.isArray(rawSetups)) {
        throw new Error('bloXroute quoteResponse has malformed setupInstructions');
      }
      const setupInstructions: RouterSwapInstruction[] = [];
      for (const rawIx of rawSetups) {
        if (!isValidRouterInstruction(rawIx)) {
          throw new Error('bloXroute quoteResponse contains a malformed setupInstruction');
        }
        setupInstructions.push(rawIx);
      }
      const { swapIx, strippedEscrowAtas } = validatePrebuiltEscrowInstructionBounds(
        [...setupInstructions, raw.swapInstruction],
        req.escrowPubkey,
        'bloXroute',
      );
      assertOnlyEscrowSigns(swapIx, req.escrowPubkey, 'bloXroute');

      const intermediateEscrowAtas = discoverIntermediateEscrowAtas({
        escrowPubkey: req.escrowPubkey,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        swapInstruction: swapIx,
        quoteResponse: req.quoteResponse,
        prebuiltEscrowAtas: strippedEscrowAtas,
      });

      const routeHopCount =
        Array.isArray(raw.routeSteps) && raw.routeSteps.length > 0 ? raw.routeSteps.length : null;
      const txCfg = isPlainObject(raw.transactionConfig)
        ? (raw.transactionConfig as BloxrouteTransactionConfigJson)
        : undefined;
      const heapSize = normalizeAggregatorHeapSize(txCfg?.heapSize);

      return {
        provider: 'bloxroute',
        swapInstruction: swapIx,
        addressLookupTableAddresses: [],
        computeUnitLimit: computeAggregatorExecCuLimit({
          reportedRouterCu: txCfg?.computeUnitLimit,
          routeHopCount,
        }),
        ...(heapSize !== undefined ? { heapSize } : {}),
        feeAccount: req.feeAccountAta ?? null,
        ...(intermediateEscrowAtas.length > 0 ? { intermediateEscrowAtas } : {}),
      };
    },
  };
}

// ---------------------------------------------------------------------------
// Unified Plug-and-Play Multi-Aggregator Router
// ---------------------------------------------------------------------------

export interface SwapRouterEnvLike {
  JUPITER_API_KEY?: string;
  JUPITER_API_URL?: string;
  DFLOW_API_KEY?: string;
  DFLOW_API_URL?: string;
  OKX_API_KEY?: string;
  OKX_SECRET_KEY?: string;
  OKX_PASSPHRASE?: string;
  OKX_API_URL?: string;
  TITAN_API_KEY?: string;
  TITAN_API_URL?: string;
  BEDROCK_API_URL?: string;
  BEDROCK_API_KEY?: string;
  BEDROCK_SIGNING_KEY?: string;
  BEDROCK_JWT_KID?: string;
  BEDROCK_JWT_ISS?: string;
  BEDROCK_JWT_AUD?: string;
  BEDROCK_JWT_SUB?: string;
  BLOXROUTE_API_URL?: string;
  BLOXROUTE_AUTH_HEADER?: string;
  ENABLED_AGGREGATORS?: string;
  DEFAULT_AGGREGATOR?: string;
  /** Optional comma-separated list of approved swap router program IDs (defaults to `AUDREN_AUDITED_SWAP_ROUTERS`). */
  AUDITED_SWAP_ROUTER_PROGRAMS?: string;
}

export class AudrenSwapRouter {
  private readonly adapters = new Map<string, SwapAggregatorAdapter>();
  private readonly enabledProviders: Set<string> | null;
  private readonly defaultProvider: SwapAggregatorSelection;
  private readonly defaultTimeoutMs: number;
  private readonly allowedRouterPrograms: readonly string[];
  private readonly allowUnverifiedRouter: boolean;

  constructor(config: AudrenSwapRouterConfig = {}) {
    const sharedFetch = config.fetchImpl;
    const builtins: SwapAggregatorAdapter[] = [
      createJupiterSwapAdapter({ ...config.jupiter, fetchImpl: config.jupiter?.fetchImpl ?? sharedFetch }),
      createDFlowSwapAdapter({ ...config.dflow, fetchImpl: config.dflow?.fetchImpl ?? sharedFetch }),
      createOkxSwapAdapter({ ...config.okx, fetchImpl: config.okx?.fetchImpl ?? sharedFetch }),
      createTitanSwapAdapter({ ...config.titan, fetchImpl: config.titan?.fetchImpl ?? sharedFetch }),
      createBedrockSwapAdapter({ ...config.bedrock, fetchImpl: config.bedrock?.fetchImpl ?? sharedFetch }),
      createBloxrouteSwapAdapter({ ...config.bloxroute, fetchImpl: config.bloxroute?.fetchImpl ?? sharedFetch }),
    ];
    for (const adapter of builtins) {
      this.register(adapter);
    }
    for (const custom of config.customAdapters ?? []) {
      this.register(custom);
    }
    this.enabledProviders = config.enabledProviders
      ? new Set(config.enabledProviders.map((s) => s.trim().toLowerCase()).filter(Boolean))
      : null;
    this.defaultProvider = (config.defaultProvider ?? 'auto').trim().toLowerCase() as SwapAggregatorSelection;
    this.defaultTimeoutMs = config.timeoutMs ?? 10_000;
    this.allowedRouterPrograms = config.allowedRouterPrograms ?? AUDREN_AUDITED_SWAP_ROUTERS;
    this.allowUnverifiedRouter = config.allowUnverifiedRouter ?? false;
  }

  /** Construct a router directly from Worker/Node environment variables. */
  static fromEnv(
    env: SwapRouterEnvLike,
    overrides: Partial<AudrenSwapRouterConfig> = {},
  ): AudrenSwapRouter {
    const enabledRaw = env.ENABLED_AGGREGATORS?.trim();
    const enabledProviders = enabledRaw
      ? enabledRaw
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      : undefined;
    const defaultRaw = env.DEFAULT_AGGREGATOR?.trim().toLowerCase();
    const routersRaw = env.AUDITED_SWAP_ROUTER_PROGRAMS?.trim();
    const allowedRouterPrograms = routersRaw
      ? routersRaw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
    return new AudrenSwapRouter({
      jupiter: { apiKey: env.JUPITER_API_KEY, apiUrl: env.JUPITER_API_URL },
      dflow: { apiKey: env.DFLOW_API_KEY, apiUrl: env.DFLOW_API_URL },
      okx: {
        apiKey: env.OKX_API_KEY,
        secretKey: env.OKX_SECRET_KEY,
        passphrase: env.OKX_PASSPHRASE,
        apiUrl: env.OKX_API_URL,
      },
      titan: { apiKey: env.TITAN_API_KEY, apiUrl: env.TITAN_API_URL },
      bedrock: {
        apiUrl: env.BEDROCK_API_URL,
        apiKey: env.BEDROCK_API_KEY,
        signingKey: env.BEDROCK_SIGNING_KEY?.trim(),
        jwtKeyId: env.BEDROCK_JWT_KID,
        jwtIssuer: env.BEDROCK_JWT_ISS,
        jwtAudience: env.BEDROCK_JWT_AUD,
        jwtSubject: env.BEDROCK_JWT_SUB,
      },
      bloxroute: {
        apiUrl: env.BLOXROUTE_API_URL,
        authHeader: env.BLOXROUTE_AUTH_HEADER,
      },
      ...(enabledProviders && enabledProviders.length > 0 ? { enabledProviders } : {}),
      ...(defaultRaw ? { defaultProvider: defaultRaw as SwapAggregatorSelection } : {}),
      ...(allowedRouterPrograms && allowedRouterPrograms.length > 0 ? { allowedRouterPrograms } : {}),
      ...overrides,
    });
  }

  /** Register or override a custom aggregator adapter at runtime. */
  register(adapter: SwapAggregatorAdapter): this {
    const key = adapter.id.trim().toLowerCase();
    if (!key || key === 'auto') {
      throw new RangeError(`Invalid swap aggregator id "${adapter.id}" (must be non-empty and not "auto")`);
    }
    this.adapters.set(key, adapter);
    return this;
  }

  getAdapter(id: string): SwapAggregatorAdapter | undefined {
    return this.adapters.get(id.trim().toLowerCase());
  }

  getAllowedRouterPrograms(): readonly string[] {
    return [...this.allowedRouterPrograms];
  }

  private isEnabled(id: string): boolean {
    return this.enabledProviders === null || this.enabledProviders.has(id.trim().toLowerCase());
  }

  listProviders(): SwapProviderStatus[] {
    return Array.from(this.adapters.entries()).map(([key, a]) => ({
      id: key,
      name: a.name,
      enabled: this.isEnabled(key) && a.isConfigured(),
      configured: a.isConfigured(),
      isDefault: key === this.defaultProvider,
      capabilities: a.capabilities,
    }));
  }

  private resolveActiveAdapters(): Array<{ key: string; adapter: SwapAggregatorAdapter }> {
    return Array.from(this.adapters.entries())
      .filter(([key, a]) => this.isEnabled(key) && a.isConfigured())
      .map(([key, adapter]) => ({ key, adapter }));
  }

  private checkFeeAccountForAdapter(
    adapter: SwapAggregatorAdapter,
    req: SwapAdapterQuoteRequest,
  ): string | null {
    if (!req.platformFeeBps || req.platformFeeBps <= 0) return null;
    if (!adapter.capabilities.supportsPlatformFeeBps) {
      return `Aggregator "${adapter.id}" does not support platformFeeBps`;
    }
    if (adapter.capabilities.feeAccountStyle === 'ata' && !req.feeAccountAta) {
      return `Aggregator "${adapter.id}" requires feeAccountAta when platformFeeBps > 0`;
    }
    if (adapter.capabilities.feeAccountStyle === 'owner_wallet' && !req.feeOwnerWallet) {
      return `Aggregator "${adapter.id}" requires feeOwnerWallet when platformFeeBps > 0`;
    }
    return null;
  }

  private checkPrebuiltRouterAllowlist(
    quote: NormalizedSwapQuote,
    req: Pick<AudrenSwapQuoteRequest, 'allowedRouterPrograms' | 'allowUnverifiedRouter'>,
  ): string | null {
    const allowUnverified = req.allowUnverifiedRouter ?? this.allowUnverifiedRouter;
    if (allowUnverified) return null;
    const allowed = req.allowedRouterPrograms ?? this.allowedRouterPrograms;
    const prebuiltRouter = extractPrebuiltRouterProgramId(quote.rawQuote);
    if (prebuiltRouter && !allowed.includes(prebuiltRouter)) {
      return `Aggregator "${quote.provider}" returned unapproved swap router program ${prebuiltRouter}`;
    }
    return null;
  }

  private buildAdapterQuoteRequest(
    adapter: SwapAggregatorAdapter,
    baseReq: SwapAdapterQuoteRequest,
    explicitExcludeDexes: readonly string[] | undefined,
    explicitMaxAccounts: number | undefined,
    distinctTokenPrograms?: boolean,
  ): { adapterReq: SwapAdapterQuoteRequest; effectiveExcluded: readonly string[] } {
    const effectiveExcluded =
      explicitExcludeDexes ??
      (adapter.capabilities.nativeProgramAuthoritySupport ? [] : JUPITER_CPI_EXCLUDED_DEXES);
    const effectiveMaxAccounts =
      explicitMaxAccounts ??
      computeSafeMaxRouterAccounts({
        maxAccountsIncludesBaseAccounts:
          adapter.capabilities.maxAccountsIncludesBaseAccounts ?? true,
        distinctTokenPrograms,
      });
    return {
      effectiveExcluded,
      adapterReq: {
        ...baseReq,
        maxAccounts: effectiveMaxAccounts,
        excludeDexes: effectiveExcluded,
      },
    };
  }

  async quote(req: AudrenSwapQuoteRequest & { distinctTokenPrograms?: boolean }): Promise<AudrenSwapQuoteResult> {
    validateQuoteParams(req);
    const shardId = req.shardId ?? 0;
    if (!Number.isInteger(shardId) || shardId < 0 || shardId >= 16) {
      throw new RangeError(`shardId must be an integer in 0..15, got ${String(req.shardId)}`);
    }
    const escrowPubkey =
      req.escrowPubkey ??
      deriveEscrowPdaSync(req.poolId ?? 0, shardId, req.programId ?? AUDREN_PROGRAM_ID)
        .address;
    const normalizedAmount = parsePositiveUintString(req.amount)!.toString();
    const baseAdapterReq: SwapAdapterQuoteRequest = {
      ...req,
      amount: normalizedAmount,
      escrowPubkey,
      allowedRouterPrograms: req.allowedRouterPrograms ?? this.allowedRouterPrograms,
      allowUnverifiedRouter: req.allowUnverifiedRouter ?? this.allowUnverifiedRouter,
      timeoutMs: req.timeoutMs ?? this.defaultTimeoutMs,
    };
    const chosen = (req.provider ?? this.defaultProvider).trim().toLowerCase();

    if (chosen !== 'auto') {
      const adapter = this.adapters.get(chosen);
      if (!adapter) throw new Error(`Unknown swap aggregator "${chosen}"`);
      if (!this.isEnabled(chosen)) {
        throw new Error(`Swap aggregator "${chosen}" is disabled by router configuration`);
      }
      if (!adapter.isConfigured()) {
        throw new Error(`Swap aggregator "${chosen}" is not configured`);
      }
      const { adapterReq, effectiveExcluded } = this.buildAdapterQuoteRequest(
        adapter,
        baseAdapterReq,
        req.excludeDexes,
        req.maxAccounts,
        req.distinctTokenPrograms,
      );
      const feeErr = this.checkFeeAccountForAdapter(adapter, adapterReq);
      if (feeErr) throw new Error(feeErr);
      const quote = await adapter.quote(adapterReq);
      const quotedOutBi = parsePositiveUintString(quote.outAmount);
      if (quotedOutBi === null) {
        throw new Error(`Aggregator "${chosen}" returned invalid non-positive outAmount`);
      }
      // Claude R15 M1 + Codex R15 #3: Enforce identical slippageBps & otherAmountThreshold floor
      // validation on BOTH explicit-provider and automatic selection, and materialize canonical
      // `otherAmountThreshold`/`slippageBps` onto the returned NormalizedSwapQuote.
      const { effectiveSlippageBps, thresholdBi } = validateQuotedSlippageAndMinOut(
        chosen,
        quotedOutBi,
        adapterReq.slippageBps,
        quote.slippageBps,
        quote.otherAmountThreshold,
      );
      const normalizedQuote: NormalizedSwapQuote = {
        ...quote,
        provider: chosen,
        outAmount: quotedOutBi.toString(),
        slippageBps: effectiveSlippageBps,
        otherAmountThreshold: thresholdBi.toString(),
      };
      // Codex R10 #5: Apply the same inAmount and input/output mint invariants to explicit
      // provider selection as automatic selection, using canonical numeric equality.
      const quotedInBi = parsePositiveUintString(normalizedQuote.inAmount);
      if (quotedInBi === null || quotedInBi !== BigInt(adapterReq.amount)) {
        throw new Error(
          `Aggregator "${chosen}" returned mismatched inAmount (${String(normalizedQuote.inAmount)} != requested ${adapterReq.amount})`,
        );
      }
      if (
        normalizedQuote.inputMint !== adapterReq.inputMint ||
        normalizedQuote.outputMint !== adapterReq.outputMint
      ) {
        throw new Error(`Aggregator "${chosen}" returned mismatched input/output mints`);
      }
      if (adapterReq.onlyDirectRoutes) {
        assertOnlyDirectRouteSatisfied(
          chosen,
          adapterReq.inputMint,
          adapterReq.outputMint,
          normalizedQuote.routePlan,
          extractDeclaredRouteIntermediateMints(
            normalizedQuote.rawQuote,
            adapterReq.inputMint,
            adapterReq.outputMint,
          ),
        );
      }
      const badVenue =
        effectiveExcluded.length > 0 ? findExcludedCpiVenue(normalizedQuote, effectiveExcluded) : null;
      if (badVenue) {
        throw new Error(`Aggregator "${chosen}" routed via PDA-CPI-excluded venue "${badVenue}"`);
      }
      const routerErr = this.checkPrebuiltRouterAllowlist(normalizedQuote, req);
      if (routerErr) throw new Error(routerErr);
      return {
        winner: normalizedQuote,
        rankedQuotes: [normalizedQuote],
        candidates: [{ provider: chosen, outAmount: normalizedQuote.outAmount, latencyMs: normalizedQuote.latencyMs }],
        escrowPubkey,
      };
    }

    const active = this.resolveActiveAdapters();
    if (active.length === 0) {
      throw new Error('No swap aggregators are configured on this AudrenSwapRouter');
    }

    const eligible: Array<{
      key: string;
      adapter: SwapAggregatorAdapter;
      adapterReq: SwapAdapterQuoteRequest;
      effectiveExcluded: readonly string[];
    }> = [];
    const candidates: SwapQuoteCandidate[] = [];
    for (const entry of active) {
      const { adapterReq, effectiveExcluded } = this.buildAdapterQuoteRequest(
        entry.adapter,
        baseAdapterReq,
        req.excludeDexes,
        req.maxAccounts,
        req.distinctTokenPrograms,
      );
      const feeErr = this.checkFeeAccountForAdapter(entry.adapter, adapterReq);
      if (feeErr) {
        candidates.push({ provider: entry.key, error: feeErr });
      } else {
        eligible.push({ ...entry, adapterReq, effectiveExcluded });
      }
    }

    const settled = await Promise.allSettled(eligible.map((e) => e.adapter.quote(e.adapterReq)));
    const quotes: NormalizedSwapQuote[] = [];

    settled.forEach((res, idx) => {
      const entry = eligible[idx]!;
      const id = entry.key;
      if (res.status === 'fulfilled') {
        const quotedOutBi = parsePositiveUintString(res.value.outAmount);
        if (quotedOutBi === null) {
          candidates.push({
            provider: id,
            latencyMs: res.value.latencyMs,
            error: 'Aggregator returned invalid non-positive outAmount',
          });
          return;
        }
        let checkedSlippage: { effectiveSlippageBps: number; thresholdBi: bigint };
        try {
          checkedSlippage = validateQuotedSlippageAndMinOut(
            id,
            quotedOutBi,
            entry.adapterReq.slippageBps,
            res.value.slippageBps,
            res.value.otherAmountThreshold,
          );
        } catch (slipErr) {
          candidates.push({
            provider: id,
            latencyMs: res.value.latencyMs,
            error: slipErr instanceof Error ? slipErr.message : String(slipErr),
          });
          return;
        }
        const normalizedCandidate: NormalizedSwapQuote = {
          ...res.value,
          provider: id,
          outAmount: quotedOutBi.toString(),
          slippageBps: checkedSlippage.effectiveSlippageBps,
          otherAmountThreshold: checkedSlippage.thresholdBi.toString(),
        };
        const quotedInBi = parsePositiveUintString(normalizedCandidate.inAmount);
        if (quotedInBi === null || quotedInBi !== BigInt(entry.adapterReq.amount)) {
          candidates.push({
            provider: id,
            latencyMs: normalizedCandidate.latencyMs,
            error: `Aggregator returned mismatched inAmount (${String(normalizedCandidate.inAmount)} != requested ${entry.adapterReq.amount})`,
          });
          return;
        }
        if (
          normalizedCandidate.inputMint !== entry.adapterReq.inputMint ||
          normalizedCandidate.outputMint !== entry.adapterReq.outputMint
        ) {
          candidates.push({
            provider: id,
            latencyMs: normalizedCandidate.latencyMs,
            error: 'Aggregator returned mismatched input/output mints',
          });
          return;
        }
        if (entry.adapterReq.onlyDirectRoutes) {
          try {
            assertOnlyDirectRouteSatisfied(
              id,
              entry.adapterReq.inputMint,
              entry.adapterReq.outputMint,
              normalizedCandidate.routePlan,
              extractDeclaredRouteIntermediateMints(
                normalizedCandidate.rawQuote,
                entry.adapterReq.inputMint,
                entry.adapterReq.outputMint,
              ),
            );
          } catch (directErr) {
            candidates.push({
              provider: id,
              latencyMs: normalizedCandidate.latencyMs,
              error: directErr instanceof Error ? directErr.message : String(directErr),
            });
            return;
          }
        }
        const badVenue =
          entry.effectiveExcluded.length > 0
            ? findExcludedCpiVenue(normalizedCandidate, entry.effectiveExcluded)
            : null;
        if (badVenue) {
          candidates.push({
            provider: id,
            latencyMs: normalizedCandidate.latencyMs,
            error: `Rejected PDA-CPI-excluded venue "${badVenue}"`,
          });
          return;
        }
        const routerErr = this.checkPrebuiltRouterAllowlist(normalizedCandidate, req);
        if (routerErr) {
          candidates.push({
            provider: id,
            latencyMs: normalizedCandidate.latencyMs,
            error: routerErr,
          });
          return;
        }
        quotes.push(normalizedCandidate);
        candidates.push({
          provider: id,
          outAmount: normalizedCandidate.outAmount,
          latencyMs: normalizedCandidate.latencyMs,
        });
      } else {
        candidates.push({
          provider: id,
          error: res.reason instanceof Error ? res.reason.message : String(res.reason),
        });
      }
    });

    if (quotes.length === 0) {
      throw new Error(
        `All configured swap aggregators failed: ${candidates.map((c) => `${c.provider}: ${c.error}`).join('; ')}`,
      );
    }

    quotes.sort((a, b) => {
      const diff = BigInt(b.outAmount) - BigInt(a.outAmount);
      if (diff !== 0n) return diff > 0n ? 1 : -1;
      return a.latencyMs - b.latencyMs;
    });

    return { winner: quotes[0]!, rankedQuotes: quotes, candidates, escrowPubkey };
  }

  async buildSwapInstructions(
    req: AudrenBuildSwapInstructionsRequest,
  ): Promise<NormalizedSwapInstructions> {
    const providerId = req.provider.trim().toLowerCase();
    const adapter = this.adapters.get(providerId);
    if (!adapter) throw new Error(`Unknown swap aggregator "${providerId}"`);
    if (!this.isEnabled(providerId)) {
      throw new Error(`Swap aggregator "${providerId}" is disabled by router configuration`);
    }
    if (!adapter.isConfigured()) {
      throw new Error(`Swap aggregator "${providerId}" is not configured`);
    }

    const built = await adapter.swapInstructions({
      quoteResponse: req.quoteResponse,
      escrowPubkey: req.escrowPubkey,
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      onlyDirectRoutes: req.onlyDirectRoutes,
      feeAccountAta: req.feeAccountAta,
      feeOwnerWallet: req.feeOwnerWallet,
      platformFeeBps: req.platformFeeBps,
      excludeDexes: req.excludeDexes,
      timeoutMs: req.timeoutMs ?? this.defaultTimeoutMs,
      signal: req.signal,
    });

    if (!built.swapInstruction.accounts.some((a) => a.pubkey === req.escrowPubkey)) {
      throw new Error(
        `Aggregator "${providerId}" swapInstruction does not reference escrow PDA ${req.escrowPubkey}`,
      );
    }
    if (built.swapInstruction.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
      throw new Error(
        `Aggregator "${providerId}" returned ${built.swapInstruction.accounts.length} router accounts (exceeds ExecViaEscrow max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
      );
    }
    const uniquePubkeys = new Set(built.swapInstruction.accounts.map((a) => a.pubkey)).size;
    if (uniquePubkeys > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
      throw new Error(
        `Aggregator "${providerId}" returned ${uniquePubkeys} unique router accounts (exceeds Tx v1 safe budget ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
      );
    }

    const allowUnverified = req.allowUnverifiedRouter ?? this.allowUnverifiedRouter;
    if (!allowUnverified) {
      const allowed = req.allowedRouterPrograms ?? this.allowedRouterPrograms;
      const routerProg = built.swapInstruction.programId;
      if (!allowed.includes(routerProg)) {
        throw new Error(
          `Aggregator "${providerId}" returned unapproved swap router program ${routerProg}`,
        );
      }
    }

    const mergedQuoteForAtaDiscovery = built.updatedQuote
      ? isPlainObject(req.quoteResponse)
        ? { ...req.quoteResponse, ...built.updatedQuote }
        : built.updatedQuote
      : req.quoteResponse;
    const intermediateEscrowAtas = discoverIntermediateEscrowAtas({
      escrowPubkey: req.escrowPubkey,
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      swapInstruction: built.swapInstruction,
      quoteResponse: mergedQuoteForAtaDiscovery,
      prebuiltEscrowAtas: built.intermediateEscrowAtas,
    });
    const quotePinnedDirectOnly =
      Boolean(req.onlyDirectRoutes) ||
      (isPlainObject(mergedQuoteForAtaDiscovery) &&
        isPlainObject(
          (mergedQuoteForAtaDiscovery as { _audrenQuoteParams?: unknown })._audrenQuoteParams,
        ) &&
        (mergedQuoteForAtaDiscovery as { _audrenQuoteParams: { onlyDirectRoutes?: unknown } })
          ._audrenQuoteParams.onlyDirectRoutes === true);
    if (quotePinnedDirectOnly) {
      const updatedHasRouteFields =
        isPlainObject(built.updatedQuote) &&
        (built.updatedQuote.routePlan !== undefined ||
          built.updatedQuote.hops !== undefined ||
          built.updatedQuote.steps !== undefined ||
          built.updatedQuote.routeSteps !== undefined ||
          built.updatedQuote.legs !== undefined ||
          built.updatedQuote.dexRouterList !== undefined ||
          built.updatedQuote.subRouterList !== undefined ||
          built.updatedQuote.route !== undefined ||
          built.updatedQuote.routerResult !== undefined);
      const directRouteTarget = updatedHasRouteFields
        ? built.updatedQuote
        : mergedQuoteForAtaDiscovery;
      const routeIntermediateMints = extractDeclaredRouteIntermediateMints(
        directRouteTarget,
        req.inputMint,
        req.outputMint,
      );
      const targetRoutePlan =
        isPlainObject(directRouteTarget) && Array.isArray(directRouteTarget.routePlan)
          ? (directRouteTarget.routePlan as {
              swapInfo?: { inputMint?: string; outputMint?: string };
            }[])
          : [];
      assertOnlyDirectRouteSatisfied(
        `${providerId} swap-instructions`,
        req.inputMint,
        req.outputMint,
        targetRoutePlan,
        routeIntermediateMints,
      );
      if (intermediateEscrowAtas.length > 0) {
        throw new Error(
          `Aggregator "${providerId}" swap-instructions returned intermediate escrow ATA(s) (${intermediateEscrowAtas.map((a) => a.mint).join(', ')}) despite onlyDirectRoutes=true`,
        );
      }
    }

    return {
      ...built,
      provider: providerId,
      ...(intermediateEscrowAtas.length > 0 ? { intermediateEscrowAtas } : {}),
    };
  }

  /**
   * 1-call turnkey planner: derives the sharded `escrow` PDA, quotes (single or `'auto'` race),
   * builds normalized instructions, verifies router allowlist, strips the external `escrow` signer
   * bit, and promotes Solana transaction-wide writability for `ExecViaEscrow` (`0x15`).
   */
  async planPrivateSwap(req: AudrenPlanPrivateSwapRequest): Promise<AudrenPlannedPrivateSwap> {
    const programId = req.programId ?? AUDREN_PROGRAM_ID;
    const distinctTokenPrograms = Boolean(
      req.inputTokenProgram &&
        req.outputTokenProgram &&
        req.inputTokenProgram !== req.outputTokenProgram,
    );
    const isAccountOverflowError = (err: unknown): boolean => {
      const msg = err instanceof Error ? err.message : String(err);
      return (
        /exceeds (?:ExecViaEscrow max|Tx v1 safe budget)/i.test(msg) ||
        /too many accounts/i.test(msg)
      );
    };

    type PlanAttemptShape = {
      onlyDirectRoutes?: boolean;
      maxAccounts?: number;
      maxHops?: number;
      maxPaths?: number;
      maxRouteSplits?: number;
      jit?: boolean;
    };

    const prepareForCandidate = (
      candQuote: NormalizedSwapQuote,
      instructions: NormalizedSwapInstructions,
      enforceDirectOnly: boolean,
    ): { effectiveQuote: NormalizedSwapQuote; prepared: PreparedExecAction } => {
      // Claude R15 M1 + Codex R15 #3: Validate ANY adapter's refreshed `updatedQuote` against the
      // caller's slippage limit AND original approved floor so no refreshed quote can return
      // `otherAmountThreshold > outAmount`, widened `slippageBps`, or degraded `minOut`.
      let effectiveQuote: NormalizedSwapQuote = candQuote;
      if (instructions.updatedQuote) {
        const uq = instructions.updatedQuote;
        const expectedInBi = parsePositiveUintString(req.amount)!;
        if (uq.inAmount !== undefined) {
          const updatedInBi = parsePositiveUintString(uq.inAmount);
          if (updatedInBi === null || updatedInBi !== expectedInBi) {
            throw new Error(
              `Aggregator "${candQuote.provider}" updatedQuote returned mismatched inAmount (${String(uq.inAmount)} != requested ${expectedInBi.toString()})`,
            );
          }
        }
        if (uq.inputMint !== undefined && uq.inputMint !== req.inputMint) {
          throw new Error(
            `Aggregator "${candQuote.provider}" updatedQuote returned mismatched inputMint (${String(uq.inputMint)})`,
          );
        }
        if (uq.outputMint !== undefined && uq.outputMint !== req.outputMint) {
          throw new Error(
            `Aggregator "${candQuote.provider}" updatedQuote returned mismatched outputMint (${String(uq.outputMint)})`,
          );
        }
        const origApprovedMinOut = parsePositiveUintString(candQuote.otherAmountThreshold);
        const updatedOutBi =
          uq.outAmount !== undefined
            ? parsePositiveUintString(uq.outAmount)
            : parsePositiveUintString(candQuote.outAmount);
        if (updatedOutBi === null) {
          throw new Error(`Aggregator "${candQuote.provider}" returned invalid updatedQuote outAmount`);
        }
        const maxAllowedSlippage = Math.min(req.slippageBps, candQuote.slippageBps);
        // Codex R18 #16 + R19 #14 / Claude R19 #8: When a refresh omits `otherAmountThreshold` while
        // keeping `outAmount` unchanged, preserve `max(origApprovedMinOut, floor(out * (10000 - effSlip) / 10000))`
        // so tighter approved thresholds survive metadata-only refreshes AND tighter `slippageBps` refreshes succeed.
        const effectiveUpdatedThreshold = (() => {
          if (uq.otherAmountThreshold !== undefined) return uq.otherAmountThreshold;
          if (uq.outAmount !== undefined && updatedOutBi.toString() !== candQuote.outAmount) {
            return undefined;
          }
          if (origApprovedMinOut === null) return undefined;
          const slipVal =
            uq.slippageBps === undefined
              ? maxAllowedSlippage
              : typeof uq.slippageBps === 'number'
                ? uq.slippageBps
                : typeof uq.slippageBps === 'string' && /^\d+$/.test(uq.slippageBps.trim())
                  ? Number(uq.slippageBps.trim())
                  : NaN;
          if (!Number.isInteger(slipVal) || slipVal < 0 || slipVal > maxAllowedSlippage) {
            return undefined;
          }
          const computedMin = (updatedOutBi * BigInt(10_000 - slipVal)) / 10_000n;
          return (origApprovedMinOut >= computedMin ? origApprovedMinOut : computedMin).toString();
        })();
        const checkedUpdated = validateQuotedSlippageAndMinOut(
          `${candQuote.provider} updatedQuote`,
          updatedOutBi,
          maxAllowedSlippage,
          uq.slippageBps,
          effectiveUpdatedThreshold,
        );
        if (origApprovedMinOut !== null && checkedUpdated.thresholdBi < origApprovedMinOut) {
          throw new Error(
            `Aggregator "${candQuote.provider}" updatedQuote otherAmountThreshold (${checkedUpdated.thresholdBi.toString()}) fell below approved minimum (${origApprovedMinOut.toString()})`,
          );
        }
        const refreshedRoutePlan = Array.isArray(uq.routePlan)
          ? (uq.routePlan as Array<{ swapInfo?: Partial<SwapRouteLegSummary>; percent?: number }>)
              .filter((item): item is NonNullable<typeof item> => Boolean(item && typeof item === 'object'))
              .map((item) => {
                const si = item.swapInfo && typeof item.swapInfo === 'object' ? item.swapInfo : {};
                return {
                  swapInfo: {
                    label:
                      typeof si.label === 'string' && si.label.trim()
                        ? si.label.trim()
                        : candQuote.provider,
                    ...(typeof si.ammKey === 'string' ? { ammKey: si.ammKey } : {}),
                    inputMint: typeof si.inputMint === 'string' ? si.inputMint : req.inputMint,
                    outputMint: typeof si.outputMint === 'string' ? si.outputMint : req.outputMint,
                    inAmount: String(si.inAmount ?? expectedInBi.toString()),
                    outAmount: String(si.outAmount ?? updatedOutBi.toString()),
                    ...(item.percent !== undefined ? { percent: item.percent } : {}),
                  },
                  ...(item.percent !== undefined ? { percent: item.percent } : {}),
                };
              })
          : candQuote.routePlan;
        if (enforceDirectOnly) {
          assertOnlyDirectRouteSatisfied(
            `${candQuote.provider} updatedQuote`,
            req.inputMint,
            req.outputMint,
            refreshedRoutePlan,
          );
        }
        // Codex R18 #13: Respect adapter's `nativeProgramAuthoritySupport` default exclusion policy
        // identically to initial quote selection (`quote()` line 3898).
        const candAdapter = this.adapters.get(candQuote.provider);
        const effectiveExcluded =
          req.excludeDexes ??
          (candAdapter?.capabilities.nativeProgramAuthoritySupport ? [] : JUPITER_CPI_EXCLUDED_DEXES);
        if (effectiveExcluded.length > 0) {
          const badRefreshedVenue = findExcludedCpiVenue(
            { routePlan: refreshedRoutePlan },
            effectiveExcluded,
          );
          if (badRefreshedVenue !== null) {
            throw new Error(
              `Aggregator "${candQuote.provider}" updatedQuote routed via PDA-CPI-excluded venue "${badRefreshedVenue}"`,
            );
          }
        }
        const refreshedPriceImpactPct =
          uq.priceImpactPct !== undefined
            ? uq.priceImpactPct === null
              ? null
              : String(uq.priceImpactPct)
            : candQuote.priceImpactPct;
        const refreshedContextSlot =
          typeof uq.contextSlot === 'number' && Number.isFinite(uq.contextSlot)
            ? uq.contextSlot
            : uq.contextSlot === null
              ? null
              : candQuote.contextSlot;
        let refreshedPlatformFee: NormalizedSwapQuote['platformFee'] = candQuote.platformFee;
        if (uq.fee !== undefined || uq.platformFee !== undefined) {
          // Claude R18 F1 + Codex R18 #15: Match Bedrock `quote()` (`raw.fee ?? raw.platformFee`)
          // so `fee: null` falls through to `platformFee` instead of erasing the disclosed fee.
          const rawFeeObj = uq.fee ?? uq.platformFee;
          if (rawFeeObj === null || rawFeeObj === undefined) {
            refreshedPlatformFee = null;
          } else if (isPlainObject(rawFeeObj)) {
            const rawAmt = rawFeeObj.amount;
            if (rawAmt !== undefined && rawAmt !== null && rawAmt !== '') {
              const feeBi = parseNonNegUintString(rawAmt);
              if (feeBi === null) {
                throw new Error(
                  `Aggregator "${candQuote.provider}" updatedQuote returned invalid platformFee.amount (${String(rawAmt)})`,
                );
              }
              const rawBps =
                typeof rawFeeObj.feeBps === 'number' && Number.isFinite(rawFeeObj.feeBps)
                  ? rawFeeObj.feeBps
                  : typeof rawFeeObj.bps === 'number' && Number.isFinite(rawFeeObj.bps)
                    ? rawFeeObj.bps
                    : (candQuote.platformFee?.feeBps ?? req.platformFeeBps ?? 0);
              const feeMint =
                typeof rawFeeObj.mint === 'string' && rawFeeObj.mint.trim()
                  ? rawFeeObj.mint.trim()
                  : (candQuote.platformFee?.mint ?? req.outputMint);
              refreshedPlatformFee = {
                amount: feeBi.toString(),
                feeBps: rawBps,
                mint: feeMint,
              };
            } else {
              refreshedPlatformFee = null;
            }
          }
        }
        // Codex R20 #7: Preserve original provider metadata (e.g. `routeId`, `_audrenQuoteParams`)
        // from `candQuote.rawQuote` when merging a partial `updatedQuote`, while clearing any stale
        // opposing fee alias if the refresh supplied `platformFee` without `fee` (or vice versa).
        const mergedRawBase: Record<string, unknown> = isPlainObject(candQuote.rawQuote)
          ? { ...candQuote.rawQuote }
          : {};
        if (uq.platformFee !== undefined && uq.fee === undefined) {
          delete mergedRawBase.fee;
        } else if (uq.fee !== undefined && uq.platformFee === undefined) {
          delete mergedRawBase.platformFee;
        }
        effectiveQuote = {
          ...candQuote,
          outAmount: updatedOutBi.toString(),
          otherAmountThreshold: checkedUpdated.thresholdBi.toString(),
          slippageBps: checkedUpdated.effectiveSlippageBps,
          priceImpactPct: refreshedPriceImpactPct,
          platformFee: refreshedPlatformFee,
          routePlan: refreshedRoutePlan,
          contextSlot: refreshedContextSlot,
          rawQuote: {
            ...mergedRawBase,
            ...uq,
            outAmount: updatedOutBi.toString(),
            otherAmountThreshold: checkedUpdated.thresholdBi.toString(),
            slippageBps: checkedUpdated.effectiveSlippageBps,
          },
        };
      }

      const prepared = prepareExecViaEscrowAction({
        poolId: req.poolId,
        shardId: req.shardId,
        targetProgram: instructions.swapInstruction.programId,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inputTokenProgram: req.inputTokenProgram,
        outputTokenProgram: req.outputTokenProgram,
        actionAccounts: instructions.swapInstruction.accounts,
        extraWritablePubkeys: req.extraWritablePubkeys,
        programId,
      });

      if (prepared.escrowInAta === null || prepared.escrowOutAta === null) {
        throw new Error(
          `planPrivateSwap requires canonical escrowInAta and escrowOutAta (provider=${effectiveQuote.provider})`,
        );
      }
      const routerAccountPubkeys = new Set(
        instructions.swapInstruction.accounts.map((acc) => acc.pubkey),
      );
      if (!routerAccountPubkeys.has(prepared.escrowInAta)) {
        throw new Error(
          `${effectiveQuote.provider} swap instruction accounts missing canonical escrowInAta (${prepared.escrowInAta})`,
        );
      }
      if (!routerAccountPubkeys.has(prepared.escrowOutAta)) {
        throw new Error(
          `${effectiveQuote.provider} swap instruction accounts missing canonical escrowOutAta (${prepared.escrowOutAta})`,
        );
      }

      if (enforceDirectOnly) {
        assertOnlyDirectRouteSatisfied(
          `${candQuote.provider} plan`,
          req.inputMint,
          req.outputMint,
          effectiveQuote.routePlan,
          instructions.intermediateEscrowAtas?.map((a) => a.mint) ?? [],
        );
      }

      return { effectiveQuote, prepared };
    };

    const attemptPlan = async (
      shape: PlanAttemptShape,
    ): Promise<{
      effectiveQuote: NormalizedSwapQuote;
      candidates: SwapQuoteCandidate[];
      instructions: NormalizedSwapInstructions;
      prepared: PreparedExecAction;
    }> => {
      const { winner, rankedQuotes, candidates, escrowPubkey } = await this.quote({
        provider: req.provider,
        poolId: req.poolId,
        shardId: req.shardId,
        programId,
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount,
        slippageBps: req.slippageBps,
        onlyDirectRoutes: shape.onlyDirectRoutes,
        maxAccounts: shape.maxAccounts,
        maxHops: shape.maxHops,
        maxPaths: shape.maxPaths,
        maxRouteSplits: shape.maxRouteSplits,
        jit: shape.jit,
        distinctTokenPrograms,
        excludeDexes: req.excludeDexes,
        platformFeeBps: req.platformFeeBps,
        feeAccountAta: req.feeAccountAta,
        feeOwnerWallet: req.feeOwnerWallet,
        allowedRouterPrograms: req.allowedRouterPrograms,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
        timeoutMs: req.timeoutMs,
        signal: req.signal,
      });

      const ranked = rankedQuotes && rankedQuotes.length > 0 ? rankedQuotes : [winner];
      let firstErr: unknown = null;
      let overflowErr: unknown = null;
      const effectiveOnlyDirect = Boolean(shape.onlyDirectRoutes || req.onlyDirectRoutes);
      for (const candQuote of ranked) {
        if (req.signal?.aborted) {
          throw firstErr ?? new Error('Swap planning aborted');
        }
        try {
          const instructions = await this.buildSwapInstructions({
            provider: candQuote.provider,
            quoteResponse: candQuote.rawQuote,
            escrowPubkey,
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            onlyDirectRoutes: effectiveOnlyDirect || undefined,
            feeAccountAta: req.feeAccountAta,
            feeOwnerWallet: req.feeOwnerWallet,
            platformFeeBps: req.platformFeeBps,
            excludeDexes: req.excludeDexes,
            allowedRouterPrograms: req.allowedRouterPrograms,
            allowUnverifiedRouter: req.allowUnverifiedRouter,
            timeoutMs: req.timeoutMs,
            signal: req.signal,
          });
          const { effectiveQuote, prepared } = prepareForCandidate(
            candQuote,
            instructions,
            effectiveOnlyDirect,
          );
          // Codex R19 #16: Also discover intermediate escrow ATAs from the normalized
          // `effectiveQuote.routePlan` when a custom adapter uses an opaque `rawQuote`.
          const finalIntermediateAtas =
            effectiveQuote.routePlan.length > 0
              ? discoverIntermediateEscrowAtas({
                  escrowPubkey,
                  inputMint: req.inputMint,
                  outputMint: req.outputMint,
                  swapInstruction: instructions.swapInstruction,
                  quoteResponse: { routePlan: effectiveQuote.routePlan },
                  prebuiltEscrowAtas: instructions.intermediateEscrowAtas,
                })
              : (instructions.intermediateEscrowAtas ?? []);
          if (effectiveOnlyDirect && finalIntermediateAtas.length > 0) {
            throw new Error(
              `Aggregator "${candQuote.provider}" swap-instructions required intermediate escrow ATA(s) (${finalIntermediateAtas.map((a) => a.mint).join(', ')}) despite onlyDirectRoutes=true`,
            );
          }
          const finalInstructions: NormalizedSwapInstructions =
            finalIntermediateAtas.length > 0
              ? { ...instructions, intermediateEscrowAtas: finalIntermediateAtas }
              : instructions;
          return { effectiveQuote, candidates, instructions: finalInstructions, prepared };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const candEntry = candidates.find((c) => c.provider === candQuote.provider);
          if (candEntry && !candEntry.error) {
            candEntry.error = msg;
          }
          if (firstErr === null) firstErr = err;
          if (overflowErr === null && isAccountOverflowError(err)) {
            overflowErr = err;
          }
        }
      }
      throw overflowErr ?? firstErr;
    };

    const shapes: PlanAttemptShape[] = [
      {
        onlyDirectRoutes: req.onlyDirectRoutes,
        maxAccounts: req.maxAccounts,
        maxHops: req.maxHops,
        maxPaths: req.maxPaths,
        maxRouteSplits: req.maxRouteSplits,
        jit: req.jit,
      },
    ];
    const shapeKey = (s: PlanAttemptShape): string =>
      `${String(s.onlyDirectRoutes)}:${String(s.maxAccounts)}:${String(s.maxHops)}:${String(s.maxPaths)}:${String(s.maxRouteSplits)}:${String(s.jit)}`;
    const seenShapes = new Set<string>([shapeKey(shapes[0]!)]);
    const pushShape = (s: PlanAttemptShape): void => {
      const k = shapeKey(s);
      if (!seenShapes.has(k)) {
        seenShapes.add(k);
        shapes.push(s);
      }
    };
    // Overflow tightening ladder (triggered only when every ranked candidate overflows the
    // 64 AccountMeta CPI cap or 44 unique Tx v1 account cap):
    // 1. Tighten to 1-hop direct single-path (without starving 1-hop CLMM/DLMM unique accounts).
    // 2. Step down maxAccounts to <= 28 (eliminates parallel splits on routers without maxSplits).
    // 3. Last-resort step-down to maxAccounts = 20.
    pushShape({
      onlyDirectRoutes: true,
      maxAccounts: req.maxAccounts,
      maxHops: 1,
      maxPaths: 1,
      maxRouteSplits: 1,
      jit: false,
    });
    if (req.maxAccounts === undefined || req.maxAccounts > 28) {
      pushShape({
        onlyDirectRoutes: true,
        maxAccounts: 28,
        maxHops: 1,
        maxPaths: 1,
        maxRouteSplits: 1,
        jit: false,
      });
    }
    if (req.maxAccounts === undefined || req.maxAccounts > 20) {
      pushShape({
        onlyDirectRoutes: true,
        maxAccounts: 20,
        maxHops: 1,
        maxPaths: 1,
        maxRouteSplits: 1,
        jit: false,
      });
    }

    let planned:
      | {
          effectiveQuote: NormalizedSwapQuote;
          candidates: SwapQuoteCandidate[];
          instructions: NormalizedSwapInstructions;
          prepared: PreparedExecAction;
        }
      | undefined;
    let lastErr: unknown;
    for (let i = 0; i < shapes.length; i++) {
      try {
        planned = await attemptPlan(shapes[i]!);
        break;
      } catch (err) {
        lastErr = err;
        if (!isAccountOverflowError(err) || req.signal?.aborted) {
          throw err;
        }
      }
    }
    if (!planned) {
      throw lastErr;
    }

    const { effectiveQuote, candidates, instructions, prepared } = planned;
    return {
      provider: effectiveQuote.provider,
      quote: effectiveQuote,
      candidates,
      instructions,
      prepared,
    };
  }
}
