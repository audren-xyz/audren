/**
 * Protocol-Agnostic DeFi Composition & Optional Reference Adapters:
 * - Arbitrary Solana program composability (`planArbitraryEscrowCpi` + `planEphemeralSignerDefi` + `checkDefiSettlementTxFit`)
 * - Multi-aggregator swap routing (`AudrenSwapRouter` supporting Jupiter, bloXroute/Blox, Titan,
 *   DFlow, OKX, Bedrock, `'auto'` ranked executable fallback, and `customAdapters`)
 * - Optional lending & yield examples (`KaminoPrivateClient` + `JupiterLendPrivateClient`)
 *
 * Audren is a neutral Solana primitive — none of these adapters or protocols are privileged
 * on-chain. Any compatible Solana program works through either:
 * 1. **Direct Escrow CPI** (`0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`
 *    with `~1.33M CU` free, or `0x12 CardSwap`) when the target program accepts a readonly
 *    `escrow_auth` signer (all major DEX aggregators, Kamino `KLend`, and custom AMMs/routers).
 * 2. **Disposable Ephemeral Signer (2-step sweep for variable output)** (`0x04 SpendMasp` to a
 *    seed-derived disposable burner -> TX A executes the target protocol -> client reads exact
 *    live burner ATA balance -> TX B runs `[optional ixRegisterAssetVault + 0x03 DepositMasp(exact)
 *    + CloseAccount(burner ATAs)]`) when the target protocol's Anchor IDL requires
 *    `#[account(mut)] pub signer: Signer` (e.g. Jupiter Lend Earn `jup3YeL…`, Kamino `KVault`).
 */

import {
  DEFAULT_PROGRAM_ID,
  JUPITER_CPI_EXCLUDED_DEXES,
  MAX_ROUTER_ACCOUNTS,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  RESERVED_ACCOUNT_KEYS,
} from "./constants.js";
import { fetchBounded, sanitizeRemoteText } from "./http.js";
import { hashRouterSpec, ixSettleDefiEscrow } from "./instructions.js";
import {
  associatedTokenAddress,
  base58Encode,
  deriveAssetId,
  escrowAuthPda,
  isPubkeyString,
  sha256Slices,
  utf8,
  type PdaResult,
} from "./pda.js";
import { foldTokenLabel, resolveTokenLabel, shortMintLabel } from "./tokens.js";
import {
  SOLANA_TX_V1_MAX_ACCOUNTS,
  SOLANA_TX_V1_MAX_SIZE,
  base64ToBytes,
  bytesToBase64,
  compileV1Message,
  createEd25519Signer,
  type AccountMeta,
  type Ed25519Signer,
  type SolanaInstruction,
} from "./solana-tx.js";

// ---------------------------------------------------------------------------
// Shared Constants, Program IDs & Venue Registries (Live Mainnet Verified)
// ---------------------------------------------------------------------------

export const JUPITER_V6_PROGRAM_ID = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
export const BLOXROUTE_ROUTER_PROGRAM_ID = "BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD";
export const DFLOW_ROUTER_PROGRAM_ID = "DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH";
export const TITAN_ROUTER_PROGRAM_ID = "T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT";
export const OKX_ROUTER_V2_PROGRAM_ID = "proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u";
export const OKX_ROUTER_V1_PROGRAM_ID = "6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma";
export const BEDROCK_ROUTER_PROGRAM_ID = "BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc";

export const BLOXROUTE_PRODUCTION_API_URL = "https://api.blox.ag";
export const BLOXROUTE_PUBLIC_TESTING_API_URL = "https://api-dev.blox.ag";

export const SYSVAR_INSTRUCTIONS_ID = "Sysvar1nstructions1111111111111111111111111";
const COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111";
const ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";

const WRAPPER_PROGRAM_IDS = new Set<string>([
  COMPUTE_BUDGET_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
]);

const COMMON_BRIDGE_MINTS = [
  WSOL_MINT,
  USDC_MINT,
  "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", // USDT
];

export type AggregatorVenue = "jupiter" | "dflow" | "okx" | "titan" | "bedrock" | "bloxroute";
export type AggregatorSelection = AggregatorVenue | "blox" | "auto" | (string & {});

export const SUPPORTED_AGGREGATORS: readonly AggregatorVenue[] = [
  "jupiter",
  "bloxroute",
  "titan",
  "dflow",
  "okx",
  "bedrock",
];

/** Live Mainnet verified router program IDs per aggregator venue (callers may override via `allowedRouterPrograms`). */
export const AGGREGATOR_ROUTER_PROGRAMS: Record<AggregatorVenue, readonly string[]> = {
  jupiter: [JUPITER_V6_PROGRAM_ID],
  bloxroute: [BLOXROUTE_ROUTER_PROGRAM_ID],
  dflow: [DFLOW_ROUTER_PROGRAM_ID],
  okx: [OKX_ROUTER_V2_PROGRAM_ID, OKX_ROUTER_V1_PROGRAM_ID],
  titan: [
    TITAN_ROUTER_PROGRAM_ID,
    JUPITER_V6_PROGRAM_ID,
    DFLOW_ROUTER_PROGRAM_ID,
    OKX_ROUTER_V2_PROGRAM_ID,
    OKX_ROUTER_V1_PROGRAM_ID,
  ],
  bedrock: [BEDROCK_ROUTER_PROGRAM_ID],
};

export const AUDREN_KNOWN_SWAP_ROUTERS: readonly string[] = [
  JUPITER_V6_PROGRAM_ID,
  BLOXROUTE_ROUTER_PROGRAM_ID,
  DFLOW_ROUTER_PROGRAM_ID,
  TITAN_ROUTER_PROGRAM_ID,
  OKX_ROUTER_V2_PROGRAM_ID,
  OKX_ROUTER_V1_PROGRAM_ID,
  BEDROCK_ROUTER_PROGRAM_ID,
];

/** Canonical 25 DEX labels accepted by bloXroute's `excludeDexes` query parameter (synced from `/v1/dexes`). */
export const BLOXROUTE_SUPPORTED_DEXES: readonly string[] = [
  "RaydiumCpmm",
  "RaydiumAmm",
  "RaydiumClmm",
  "RaydiumLaunchpad",
  "MeteoraDamm",
  "MeteoraDbc",
  "MeteoraDlmm",
  "PumpAmm",
  "PumpBonding",
  "SolFiV2",
  "OrcaWhirlpool",
  "PancakeClmm",
  "Manifest",
  "BisonFi",
  "GoonFi",
  "TesseraV",
  "SanctumInfinity",
  "SanctumRouter",
  "MemeFun",
  "Scorch",
  "ByrealClmm",
  "Kipseli",
  "Deriverse",
  "ZeroFi",
  "Hadron",
];

/** bloXroute venues that introspect instructions sysvar or reject PDA CPI callers. */
export const BLOXROUTE_CPI_EXCLUDED_DEXES: readonly string[] = [
  "Kipseli",
  "BisonFi",
  "GoonFi",
  "SolFiV2",
  "Scorch",
  "TesseraV",
];

const VENUE_ENDPOINTS: Record<AggregatorVenue, string> = {
  jupiter: "https://lite-api.jup.ag/swap/v1/quote",
  dflow: "https://quote-api.dflow.net/quote",
  okx: "https://web3.okx.com/api/v6/dex/aggregator/swap-instruction",
  titan: "https://api.titan.exchange/api/v1/quote/swap",
  bedrock: "https://api.bedrock.ag/v1/quote",
  bloxroute: `${BLOXROUTE_PUBLIC_TESTING_API_URL}/v1/swap-instructions`,
};

const U64_MAX = 0xffff_ffff_ffff_ffffn;

export function normalizeAggregatorId(venue: AggregatorSelection): string {
  const v = venue.trim().toLowerCase();
  if (v === "blox" || v === "box") return "bloxroute";
  if (v === "okex") return "okx";
  if (v === "dlow") return "dflow";
  return v;
}

function normalizeVenueName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, "");
}

const BLOXROUTE_DEX_BY_NORM = new Map<string, string>(
  BLOXROUTE_SUPPORTED_DEXES.map((name) => [normalizeVenueName(name), name]),
);
const JUPITER_EXCLUDED_NORM = new Set<string>(
  JUPITER_CPI_EXCLUDED_DEXES.map((name) => normalizeVenueName(name)),
);

function isJupiterDefaultExclusionList(list: readonly string[]): boolean {
  if (list === JUPITER_CPI_EXCLUDED_DEXES) return true;
  if (list.length !== JUPITER_CPI_EXCLUDED_DEXES.length) return false;
  return list.every((item) => JUPITER_EXCLUDED_NORM.has(normalizeVenueName(item)));
}

/**
 * Normalize caller-supplied `excludeDexes` for bloXroute's `/v1/dexes` registry:
 * - Omitting `excludeDexes` or passing `JUPITER_CPI_EXCLUDED_DEXES` (or a copy of it) applies `BLOXROUTE_CPI_EXCLUDED_DEXES`.
 * - Passing `[]` explicitly opts out of all exclusions.
 * - Passing custom bloXroute DEX names unions them with `BLOXROUTE_CPI_EXCLUDED_DEXES` (unless `includeDefaultCpiExclusions: false`)
 *   and throws on unrecognized DEX names when `strict` is true (default) so typos never fail silently.
 */
export function normalizeBloxrouteExcludeDexes(
  excludeDexes?: readonly string[],
  opts?: { strict?: boolean; includeDefaultCpiExclusions?: boolean },
): string[] {
  if (excludeDexes === undefined || isJupiterDefaultExclusionList(excludeDexes)) {
    return [...BLOXROUTE_CPI_EXCLUDED_DEXES];
  }
  if (excludeDexes.length === 0) return [];
  const strict = opts?.strict !== false;
  const includeDefaults = opts?.includeDefaultCpiExclusions !== false;
  const out: string[] = includeDefaults ? [...BLOXROUTE_CPI_EXCLUDED_DEXES] : [];
  const seen = new Set<string>(out);
  const unknown: string[] = [];
  for (const raw of excludeDexes) {
    if (typeof raw !== "string" || !raw.trim()) continue;
    const canonical = BLOXROUTE_DEX_BY_NORM.get(normalizeVenueName(raw));
    if (canonical) {
      if (!seen.has(canonical)) {
        seen.add(canonical);
        out.push(canonical);
      }
    } else if (!JUPITER_EXCLUDED_NORM.has(normalizeVenueName(raw))) {
      unknown.push(raw);
    }
  }
  if (strict && unknown.length > 0) {
    throw new Error(
      `Unsupported bloXroute excludeDexes venue(s): ${unknown.join(", ")} (supported: ${BLOXROUTE_SUPPORTED_DEXES.join(", ")})`,
    );
  }
  return out;
}

// ---------------------------------------------------------------------------
// Core Types
// ---------------------------------------------------------------------------

export interface SwapQuoteParams {
  venue: AggregatorVenue;
  inputMint: string;
  outputMint: string;
  amount: bigint;
  slippageBps: number;
  /** `escrowAuthPda(programId, epoch, nf1)` for Vault DeFi OR `cardPda` for `0x12 CardSwap`. */
  userAuthority: string;
  excludeDexes?: readonly string[];
}

export interface SwapRoutePlan {
  venue: string;
  routerProgramId: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  routerIxData: Uint8Array;
  remainingAccounts: AccountMeta[];
  excludedDexes: readonly string[];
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

export interface RequiredEscrowAta {
  ata: string;
  owner: string;
  mint: string;
  tokenProgram: string;
}

export interface SwapAggregatorCapabilities {
  supportsPlatformFeeBps: boolean;
  supportsSwapInstructions: boolean;
  /** True when the provider binds `escrowAuthority` at quote time (Titan, OKX, bloXroute). */
  quoteRequiresUserPubkey: boolean;
  /** True when the adapter works against a keyless public endpoint out of the box. */
  keylessPublicDefault: boolean;
  feeSide: "output" | "input" | "either";
  feeAccountStyle: "ata" | "owner_wallet";
}

export interface NormalizedSwapQuote {
  provider: string;
  inputMint: string;
  outputMint: string;
  inAmount: bigint;
  outAmount: bigint;
  minOut: bigint;
  slippageBps: number;
  /** Normalized percentage points string (e.g. `"1.25"` means `1.25%` price impact across ALL adapters). */
  priceImpactPct: string;
  routePlan: Array<{ swapInfo: SwapRouteLegSummary; percent?: number }>;
  contextSlot: number | null;
  latencyMs: number;
  rawQuote: Record<string, unknown>;
}

export interface NormalizedSwapRoutePlan extends SwapRoutePlan {
  quotedOutAmount: bigint;
  effectiveMinOut: bigint;
  /** Normalized percentage points string (e.g. `"1.25"` means `1.25%`). */
  priceImpactPct: string;
  setupInstructions: SolanaInstruction[];
  cleanupInstruction?: SolanaInstruction;
  addressLookupTableAddresses: string[];
  intermediateEscrowAtas: RequiredEscrowAta[];
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
}

export interface SwapAdapterQuoteRequest {
  inputMint: string;
  outputMint: string;
  amount: bigint;
  slippageBps: number;
  /** `escrowAuthPda(programId, epoch, nf1).address` (required at quote time for Titan, OKX, bloXroute). */
  userAuthority: string;
  onlyDirectRoutes?: boolean;
  maxAccounts?: number;
  excludeDexes?: readonly string[];
  platformFeeBps?: number;
  feeAccountAta?: string;
  feeOwnerWallet?: string;
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface SwapAdapterInstructionsRequest {
  quote: NormalizedSwapQuote;
  userAuthority: string;
  inputTokenProgram?: string;
  outputTokenProgram?: string;
  useSharedAccounts?: boolean;
  outFeeAtomic?: bigint;
  feeAccountAta?: string;
  feeOwnerWallet?: string;
  outerWritablePubkeys?: ReadonlySet<string>;
  demoteCardPda?: string;
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface SwapAggregatorAdapter {
  readonly id: string;
  readonly name: string;
  readonly capabilities: SwapAggregatorCapabilities;
  isConfigured(): boolean;
  quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote>;
  swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan>;
}

export interface SwapProviderStatus {
  id: string;
  name: string;
  configured: boolean;
  capabilities: SwapAggregatorCapabilities;
}

export interface SwapQuoteCandidate {
  provider: string;
  outAmount?: bigint;
  latencyMs?: number;
  error?: string;
}

export interface JupiterAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://api.jup.ag/swap/v1` when `apiKey` is set, or `https://lite-api.jup.ag/swap/v1` keyless. */
  apiUrl?: string;
  /** Optional explicit full quote endpoint URL override (used verbatim without path rewriting). */
  quoteUrl?: string;
  /** Optional explicit full swap-instructions endpoint URL override (used verbatim without path rewriting). */
  swapInstructionsUrl?: string;
  fetch?: typeof fetch;
}

export interface BloxrouteAdapterConfig {
  /** Defaults to `https://api.blox.ag` when `authHeader` is set, or `https://api-dev.blox.ag` when `usePublicTestingEndpoint: true`. */
  apiUrl?: string;
  /** Raw bloXroute `Authorization` header token (sent verbatim with NO `Bearer ` prefix). */
  authHeader?: string;
  /** Explicit opt-in to bloXroute's keyless public testing endpoint (`https://api-dev.blox.ag`). Defaults to `false`. */
  usePublicTestingEndpoint?: boolean;
  platformFeeMode?: "outputMint" | "inputMint";
  forJitoBundle?: boolean;
  fetch?: typeof fetch;
}

export interface TitanAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://api.titan.exchange/api/v1`. */
  apiUrl?: string;
  fetch?: typeof fetch;
}

export interface DFlowAdapterConfig {
  apiKey?: string;
  /** Defaults to `https://quote-api.dflow.net`. */
  apiUrl?: string;
  fetch?: typeof fetch;
}

export interface OkxAdapterConfig {
  apiKey?: string;
  secretKey?: string;
  passphrase?: string;
  /** Defaults to `https://web3.okx.com`. */
  apiUrl?: string;
  fetch?: typeof fetch;
}

export interface BedrockAdapterConfig {
  apiUrl?: string;
  apiKey?: string;
  bearerToken?: string;
  fetch?: typeof fetch;
}

export interface AudrenSwapRouterConfig {
  jupiter?: JupiterAdapterConfig;
  bloxroute?: BloxrouteAdapterConfig;
  titan?: TitanAdapterConfig;
  dflow?: DFlowAdapterConfig;
  okx?: OkxAdapterConfig;
  bedrock?: BedrockAdapterConfig;
  /** Plug in any custom third-party aggregator, AMM, or private solver adapter. */
  customAdapters?: readonly SwapAggregatorAdapter[];
  defaultProvider?: AggregatorSelection;
  timeoutMs?: number;
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
  fetch?: typeof fetch;
}

// ---------------------------------------------------------------------------
// Internal Validation & Helper Functions
// ---------------------------------------------------------------------------

interface RawWireIx {
  programId: string;
  accounts: Array<{ pubkey: string; isSigner?: boolean; isWritable?: boolean }>;
  data: string;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function parsePositiveBigInt(v: unknown): bigint | null {
  if (typeof v === "bigint") return v > 0n && v <= U64_MAX ? v : null;
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v <= 0) return null;
    return BigInt(v);
  }
  if (typeof v === "string") {
    const s = v.trim();
    if (!/^\d+$/.test(s)) return null;
    const bi = BigInt(s);
    return bi > 0n && bi <= U64_MAX ? bi : null;
  }
  return null;
}

/** Convert decimal-fraction price impact (e.g. Jupiter/DFlow `"0.01"` = 1%) into normalized percentage points (`"1"`). */
function normalizeFractionPriceImpactToPct(raw: unknown): string {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw.trim()) : Number.NaN;
  if (!Number.isFinite(n)) return "0";
  const pct = n * 100;
  return Number(pct.toFixed(6)).toString();
}

/** Normalize already-percentage-point price impact (e.g. bloXroute/OKX `"-0.12"` = `-0.12%`). */
function normalizeAlreadyPctPriceImpact(raw: unknown): string {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw.trim()) : Number.NaN;
  if (!Number.isFinite(n)) return "0";
  return Number(n.toFixed(6)).toString();
}

/** Enforce requested `slippageBps` floor strictly across every aggregator. */
function enforceSlippageFloor(
  providerLabel: string,
  outAmount: bigint,
  slippageBps: number,
  providerMinRaw: unknown,
): bigint {
  const floor = AudrenSwapRouter.applySlippage(outAmount, slippageBps);
  if (providerMinRaw === undefined || providerMinRaw === null || providerMinRaw === "") {
    return floor;
  }
  const providerMin = parsePositiveBigInt(providerMinRaw);
  if (providerMin === null) {
    throw new Error(`${providerLabel} returned invalid minimum output threshold (${String(providerMinRaw)})`);
  }
  if (providerMin + 1n < floor) {
    throw new Error(
      `${providerLabel} minimum output (${providerMin.toString()}) violates requested ${slippageBps} bps slippage floor (${floor.toString()})`,
    );
  }
  return providerMin > floor ? providerMin : floor;
}

function validateBaseUrl(raw: string, providerLabel: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`${providerLabel} base URL must be non-empty`);
  if (trimmed.startsWith("/")) {
    if (/[?#]/.test(trimmed)) {
      throw new Error(`${providerLabel} relative base URL must not contain query or hash`);
    }
    return trimmed.replace(/\/+$/, "");
  }
  if (/[?#@]/.test(trimmed)) {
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
  const isHttps = parsed.protocol === "https:";
  const isLoopback =
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
  if (!isHttps && !isLoopback) {
    throw new Error(`${providerLabel} base URL must use https:// (or http://localhost for local dev)`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

function validateQuoteReq(req: SwapAdapterQuoteRequest): void {
  if (!req.inputMint || !req.outputMint) throw new Error("inputMint and outputMint are required");
  if (req.inputMint === req.outputMint) throw new Error("inputMint and outputMint must differ");
  if (req.amount <= 0n || req.amount > U64_MAX) throw new RangeError("amount must be in 1..=u64::MAX");
  if (!Number.isInteger(req.slippageBps) || req.slippageBps < 0 || req.slippageBps >= 10_000) {
    throw new RangeError(`Invalid slippageBps ${req.slippageBps}`);
  }
}

/** Ceiling on any aggregator / DeFi API response body (quotes and instruction sets are a few tens of KiB). */
const AGGREGATOR_MAX_RESPONSE_BYTES = 1024 * 1024;

/**
 * One aggregator / DeFi API request: no redirects, one deadline over headers and body, and a hard
 * body ceiling. The body is read here, under those bounds, and handed back as a fresh `Response`,
 * so every `.json()` / `.text()` on the result is already bounded.
 */
async function safeFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit & { timeoutMs?: number },
  providerLabel: string,
): Promise<Response> {
  const { timeoutMs, ...rest } = init;
  const bounded = await fetchBounded(fetchImpl, url, rest, {
    label: providerLabel,
    timeoutMs: timeoutMs !== undefined && timeoutMs > 0 ? timeoutMs : 10_000,
    maxBytes: AGGREGATOR_MAX_RESPONSE_BYTES,
    redirect: "manual",
  });
  const bodyless = bounded.status === 204 || bounded.status === 205 || bounded.status === 304;
  return new Response(bodyless ? null : (bounded.bytes as unknown as BodyInit), {
    status: bounded.status,
    headers: bounded.headers,
  });
}

function isValidWireIx(v: unknown): v is RawWireIx {
  if (!isPlainObject(v)) return false;
  if (typeof v.programId !== "string" || !v.programId) return false;
  if (typeof v.data !== "string") return false;
  if (!Array.isArray(v.accounts)) return false;
  for (const a of v.accounts) {
    if (!isPlainObject(a) || typeof a.pubkey !== "string" || !a.pubkey) return false;
  }
  return true;
}

function wireIxToSolanaIx(ix: RawWireIx): SolanaInstruction {
  return {
    programId: ix.programId,
    keys: ix.accounts.map((a) => ({
      pubkey: a.pubkey,
      isSigner: Boolean(a.isSigner),
      isWritable: Boolean(a.isWritable),
    })),
    data: base64ToBytes(ix.data),
  };
}

function assertOnlyAuthoritySigns(
  ix: RawWireIx,
  authority: string,
  providerLabel: string,
): void {
  const bad = ix.accounts.find((a) => Boolean(a.isSigner) && a.pubkey !== authority);
  if (bad) {
    throw new Error(`${providerLabel} instruction requires unexpected external signer ${bad.pubkey}`);
  }
}

function assertRouterAllowed(
  programId: string,
  providerLabel: string,
  allowedRouterPrograms?: readonly string[],
  allowUnverifiedRouter?: boolean,
): void {
  if (allowUnverifiedRouter) return;
  const allow = allowedRouterPrograms ?? AUDREN_KNOWN_SWAP_ROUTERS;
  if (!allow.includes(programId)) {
    throw new Error(
      `${providerLabel} returned unapproved router program ${programId} (pass allowedRouterPrograms or allowUnverifiedRouter: true to opt in)`,
    );
  }
}

function assertDirectRouteOnly(
  providerLabel: string,
  inputMint: string,
  outputMint: string,
  routePlan: readonly { swapInfo?: { inputMint?: string; outputMint?: string } }[],
  intermediateMints: readonly string[] = [],
): void {
  if (intermediateMints.length > 0) {
    throw new Error(
      `${providerLabel} returned a multi-hop route (${intermediateMints.join(", ")}) despite onlyDirectRoutes=true`,
    );
  }
  for (const leg of routePlan) {
    const legIn = leg.swapInfo?.inputMint;
    const legOut = leg.swapInfo?.outputMint;
    if ((legIn && legIn !== inputMint) || (legOut && legOut !== outputMint)) {
      throw new Error(
        `${providerLabel} returned a multi-hop route (${String(legIn)} -> ${String(legOut)}) despite onlyDirectRoutes=true`,
      );
    }
  }
}

const MAX_SAFE_PRIORITY_FEE_MICRO_LAMPORTS = 10_000_000n;

function assertSafeComputeBudgetIx(ix: SolanaInstruction, providerLabel: string): void {
  if (ix.programId !== COMPUTE_BUDGET_PROGRAM_ID) {
    throw new Error(`${providerLabel} expected ComputeBudget instruction`);
  }
  if (ix.keys.some((k) => k.isSigner)) {
    throw new Error(`${providerLabel} ComputeBudget instruction must not require any signer`);
  }
  if (ix.data.length === 0) {
    throw new Error(`${providerLabel} ComputeBudget instruction has empty data`);
  }
  const tag = ix.data[0];
  if (tag === 3) {
    if (ix.data.length !== 9) {
      throw new Error(`${providerLabel} malformed SetComputeUnitPrice instruction`);
    }
    const microLamports = new DataView(ix.data.buffer, ix.data.byteOffset, ix.data.byteLength).getBigUint64(1, true);
    if (microLamports > MAX_SAFE_PRIORITY_FEE_MICRO_LAMPORTS) {
      throw new Error(
        `${providerLabel} SetComputeUnitPrice (${microLamports} microLamports/CU) exceeds safe cap (${MAX_SAFE_PRIORITY_FEE_MICRO_LAMPORTS})`,
      );
    }
  } else if (tag !== 0 && tag !== 1 && tag !== 2 && tag !== 4) {
    throw new Error(`${providerLabel} returned unrecognized ComputeBudget instruction tag ${tag}`);
  }
}

function validateAndFilterSetupInstructions(
  ixs: readonly SolanaInstruction[],
  userAuthority: string,
  providerLabel: string,
): SolanaInstruction[] {
  const safe: SolanaInstruction[] = [];
  for (const ix of ixs) {
    const unexpectedSigner = ix.keys.find((k) => k.isSigner && k.pubkey !== userAuthority);
    if (unexpectedSigner) {
      throw new Error(
        `${providerLabel} setupInstruction requires unexpected signer ${unexpectedSigner.pubkey}`,
      );
    }
    if (ix.programId === COMPUTE_BUDGET_PROGRAM_ID) {
      assertSafeComputeBudgetIx(ix, providerLabel);
      safe.push(ix);
      continue;
    }
    if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
      const isCreateIdempotent = ix.data.length === 1 && ix.data[0] === 1;
      const isCreate = ix.data.length === 0 || (ix.data.length === 1 && ix.data[0] === 0);
      const payer = ix.keys[0]?.pubkey;
      const owner = ix.keys[2]?.pubkey;
      if ((!isCreateIdempotent && !isCreate) || ix.keys.length < 6 || payer !== userAuthority || owner !== userAuthority) {
        throw new Error(
          `${providerLabel} setupInstruction contains unsafe ATA instruction (only ATA Create/CreateIdempotent paid by and owned by ${userAuthority} is allowed)`,
        );
      }
      safe.push(ix);
      continue;
    }
    throw new Error(
      `${providerLabel} setupInstruction targets disallowed program ${ix.programId} (only ComputeBudget and userAuthority-owned ATA creation are allowed)`,
    );
  }
  return safe;
}

function extractMainSwapIxFromList(
  ixs: readonly RawWireIx[],
  userAuthority: string,
  providerLabel: string,
): { swapIx: RawWireIx; setupInstructions: SolanaInstruction[]; strippedEscrowAtas: RequiredEscrowAta[] } {
  const nonWrapper: RawWireIx[] = [];
  const setupInstructions: SolanaInstruction[] = [];
  const strippedEscrowAtas: RequiredEscrowAta[] = [];
  for (const ix of ixs) {
    if (WRAPPER_PROGRAM_IDS.has(ix.programId)) {
      if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID && ix.accounts.length >= 6) {
        const ata = ix.accounts[1]?.pubkey;
        const owner = ix.accounts[2]?.pubkey;
        const mint = ix.accounts[3]?.pubkey;
        const tokProg = ix.accounts[5]?.pubkey;
        if (ata && owner === userAuthority && mint && tokProg) {
          strippedEscrowAtas.push({ ata, owner, mint, tokenProgram: tokProg });
        }
      }
      if (ix.programId !== COMPUTE_BUDGET_PROGRAM_ID) {
        setupInstructions.push(wireIxToSolanaIx(ix));
      }
      continue;
    }
    nonWrapper.push(ix);
  }
  if (nonWrapper.length !== 1) {
    throw new Error(
      `${providerLabel} returned ${nonWrapper.length} non-wrapper program instructions (Audren escrow CPI requires exactly 1 swap instruction)`,
    );
  }
  const swapIx = nonWrapper[0]!;
  if (swapIx.accounts.length === 0 || swapIx.accounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new Error(
      `${providerLabel} swapInstruction uses ${swapIx.accounts.length} accounts (must be 1..=${MAX_ROUTER_ACCOUNTS})`,
    );
  }
  assertOnlyAuthoritySigns(swapIx, userAuthority, providerLabel);
  return { swapIx, setupInstructions, strippedEscrowAtas };
}

/**
 * Returns the first PDA-CPI-incompatible venue label present in `quote.routePlan`, or `null`
 * if every leg is compatible with Audren's readonly-escrow CPI.
 */
export function findExcludedCpiVenue(
  quote: Pick<NormalizedSwapQuote, "routePlan">,
  excludedDexes: readonly string[] = JUPITER_CPI_EXCLUDED_DEXES,
): string | null {
  const normEx = excludedDexes
    .map((name) => normalizeVenueName(name))
    .filter((s) => s.length > 0);
  if (normEx.length === 0) return null;
  for (const leg of quote.routePlan ?? []) {
    const label = leg?.swapInfo?.label?.trim() ?? "";
    if (!label) continue;
    const norm = normalizeVenueName(label);
    if (!norm) continue;
    for (const ex of normEx) {
      if (norm === ex || norm.includes(ex)) return label;
    }
  }
  return null;
}

/**
 * Deterministically discover any intermediate-hop canonical `escrow`-owned ATAs referenced as
 * writable inside a multi-hop DEX `swapInstruction` (e.g. `escrow` WSOL ATA in a 2-hop
 * `USDC -> WSOL -> JUP` route). Zero RPC calls.
 */
export function discoverIntermediateEscrowAtas(params: {
  escrowPubkey: string;
  inputMint: string;
  outputMint: string;
  accounts: readonly AccountMeta[];
  candidateMints?: readonly string[];
  prebuiltEscrowAtas?: readonly RequiredEscrowAta[];
}): RequiredEscrowAta[] {
  // Each candidate costs two address derivations, so the untrusted account list is bounded first.
  if (params.accounts.length > MAX_ROUTER_ACCOUNTS || (params.candidateMints?.length ?? 0) > MAX_ROUTER_ACCOUNTS) {
    throw new Error(`swapInstruction uses more than ${MAX_ROUTER_ACCOUNTS} accounts`);
  }
  const writable = new Set<string>();
  const candidateMints = new Set<string>(COMMON_BRIDGE_MINTS);
  for (const a of params.accounts) {
    if (a.isWritable) writable.add(a.pubkey);
    if (a.pubkey !== params.escrowPubkey && a.pubkey.length >= 32 && a.pubkey.length <= 44) {
      candidateMints.add(a.pubkey);
    }
  }
  if (params.candidateMints) {
    for (const m of params.candidateMints) candidateMints.add(m);
  }
  candidateMints.delete(params.inputMint);
  candidateMints.delete(params.outputMint);

  const found: RequiredEscrowAta[] = [];
  const seen = new Set<string>();
  for (const pre of params.prebuiltEscrowAtas ?? []) {
    if (
      pre.owner === params.escrowPubkey &&
      pre.mint !== params.inputMint &&
      pre.mint !== params.outputMint &&
      writable.has(pre.ata) &&
      !seen.has(pre.ata)
    ) {
      seen.add(pre.ata);
      found.push(pre);
    }
  }
  for (const mint of candidateMints) {
    for (const tokProg of [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
      try {
        const ata = associatedTokenAddress(params.escrowPubkey, mint, tokProg).address;
        if (writable.has(ata) && !seen.has(ata)) {
          seen.add(ata);
          found.push({ ata, owner: params.escrowPubkey, mint, tokenProgram: tokProg });
        }
      } catch {
        // non-mint readonly account
      }
    }
  }
  return found;
}

/**
 * Gives every router account the writable flag the program will see at run time, BEFORE hashing
 * `router_accs_hash` or `computeDefiCtx`/`computeTicketOpenCtx`.
 *
 * Solana decides writability per account for the whole transaction: an account that is writable in
 * ANY position is writable in every position. So an account a route lists more than once (writable
 * here, read-only there) and an account the outer instruction marks writable (a Token-2022 mint being
 * harvested, an escrow token account) are writable in all their occurrences. A hash taken over the
 * flags as the aggregator listed them would never match on chain, and the settlement would be refused.
 * Native programs and sysvars (`RESERVED_ACCOUNT_KEYS`) are read-only whatever the route says.
 *
 * Pass `demoteEscrowAuth` (for `0x05`/`0x0E`) or `demoteCardPda` (for `0x12`): the CPI authority must
 * stay read-only in every occurrence, as the on-chain firewall requires.
 */
export function normalizeRouterAccountsForHash(
  routerAccs: readonly AccountMeta[],
  opts?: {
    outerWritablePubkeys?: ReadonlySet<string>;
    demoteCardPda?: string;
    demoteEscrowAuth?: string;
  },
): AccountMeta[] {
  const writableSomewhere = new Set<string>();
  for (const a of routerAccs) if (a.isWritable) writableSomewhere.add(a.pubkey);
  return routerAccs.map((a) => {
    const forceReadonly =
      RESERVED_ACCOUNT_KEYS.has(a.pubkey) ||
      (opts?.demoteCardPda && a.pubkey === opts.demoteCardPda) ||
      (opts?.demoteEscrowAuth && a.pubkey === opts.demoteEscrowAuth);
    return {
      pubkey: a.pubkey,
      isSigner: false,
      isWritable: forceReadonly ? false : writableSomewhere.has(a.pubkey) || Boolean(opts?.outerWritablePubkeys?.has(a.pubkey)),
    };
  });
}

function finalizeNormalizedSwapPlan(params: {
  venue: string;
  quote: NormalizedSwapQuote;
  swapIx: RawWireIx;
  userAuthority: string;
  audrenProgramId?: string;
  setupInstructions?: SolanaInstruction[];
  cleanupInstruction?: SolanaInstruction;
  addressLookupTableAddresses?: string[];
  prebuiltEscrowAtas?: readonly RequiredEscrowAta[];
  excludedDexes: readonly string[];
  outFeeAtomic?: bigint;
  outerWritablePubkeys?: ReadonlySet<string>;
  demoteCardPda?: string;
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
}): NormalizedSwapRoutePlan {
  if (
    params.swapIx.programId === SYSTEM_PROGRAM_ID ||
    (params.audrenProgramId && params.swapIx.programId === params.audrenProgramId)
  ) {
    throw new Error(`${params.venue} cannot target SystemProgram or Audren inside escrow CPI`);
  }
  assertRouterAllowed(
    params.swapIx.programId,
    params.venue,
    params.allowedRouterPrograms,
    params.allowUnverifiedRouter,
  );
  if (params.swapIx.accounts.length === 0 || params.swapIx.accounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new Error(
      `${params.venue} swapInstruction uses ${params.swapIx.accounts.length} accounts (max ${MAX_ROUTER_ACCOUNTS})`,
    );
  }
  assertOnlyAuthoritySigns(params.swapIx, params.userAuthority, params.venue);
  const rawAccs: AccountMeta[] = params.swapIx.accounts.map((a) => ({
    pubkey: a.pubkey,
    isSigner: false,
    isWritable: a.pubkey === params.userAuthority ? false : Boolean(a.isWritable),
  }));
  const remainingAccounts = normalizeRouterAccountsForHash(rawAccs, {
    outerWritablePubkeys: params.outerWritablePubkeys,
    demoteCardPda: params.demoteCardPda,
    demoteEscrowAuth: params.demoteCardPda ? undefined : params.userAuthority,
  });
  const routerIxData = base64ToBytes(params.swapIx.data);
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, remainingAccounts);
  const outFee = params.outFeeAtomic ?? 0n;
  const effectiveMinOut = params.quote.minOut > outFee ? params.quote.minOut - outFee : 0n;
  const safeSetupInstructions = validateAndFilterSetupInstructions(
    params.setupInstructions ?? [],
    params.userAuthority,
    params.venue,
  );
  const intermediateEscrowAtas = discoverIntermediateEscrowAtas({
    escrowPubkey: params.userAuthority,
    inputMint: params.quote.inputMint,
    outputMint: params.quote.outputMint,
    accounts: remainingAccounts,
    prebuiltEscrowAtas: params.prebuiltEscrowAtas,
  });
  return {
    venue: params.venue,
    routerProgramId: params.swapIx.programId,
    inputMint: params.quote.inputMint,
    outputMint: params.quote.outputMint,
    amountIn: params.quote.inAmount,
    minOut: params.quote.minOut,
    quotedOutAmount: params.quote.outAmount,
    effectiveMinOut,
    priceImpactPct: params.quote.priceImpactPct,
    routerIxData,
    remainingAccounts,
    excludedDexes: params.excludedDexes,
    setupInstructions: safeSetupInstructions,
    cleanupInstruction: params.cleanupInstruction,
    addressLookupTableAddresses: params.addressLookupTableAddresses ?? [],
    intermediateEscrowAtas,
    routerIxHash,
    routerAccsHash,
  };
}

/**
 * Validate ANY `NormalizedSwapRoutePlan` (including custom adapters) against Audren's on-chain
 * escrow CPI firewall invariants before proving or opening a `DefiTicket`.
 */
function validateAnyRoutePlan(
  plan: NormalizedSwapRoutePlan,
  userAuthority: string,
  audrenProgramId: string,
  opts?: {
    allowedRouterPrograms?: readonly string[];
    allowUnverifiedRouter?: boolean;
    requireNoIntermediateEscrowAtas?: boolean;
  },
): void {
  if (plan.routerProgramId === SYSTEM_PROGRAM_ID || plan.routerProgramId === audrenProgramId) {
    throw new Error(`${plan.venue} cannot target SystemProgram or Audren inside escrow CPI`);
  }
  assertRouterAllowed(
    plan.routerProgramId,
    plan.venue,
    opts?.allowedRouterPrograms,
    opts?.allowUnverifiedRouter,
  );
  if (plan.remainingAccounts.length === 0 || plan.remainingAccounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new Error(
      `${plan.venue} uses ${plan.remainingAccounts.length} router accounts (must be 1..=${MAX_ROUTER_ACCOUNTS})`,
    );
  }
  for (const a of plan.remainingAccounts) {
    if (a.isSigner) {
      throw new Error(`${plan.venue} remainingAccounts must not mark ${a.pubkey} as outer signer`);
    }
    if (a.pubkey === userAuthority && a.isWritable) {
      throw new Error(`${plan.venue} remainingAccounts must keep escrow authority ${userAuthority} readonly`);
    }
  }
  if (plan.setupInstructions.length > 0) {
    validateAndFilterSetupInstructions(plan.setupInstructions, userAuthority, plan.venue);
  }
  if (plan.cleanupInstruction) {
    const c = plan.cleanupInstruction;
    const unexpectedSigner = c.keys.find((k) => k.isSigner && k.pubkey !== userAuthority);
    if (unexpectedSigner) {
      throw new Error(`${plan.venue} cleanupInstruction requires unexpected signer ${unexpectedSigner.pubkey}`);
    }
    const isSafeCloseAccount =
      (c.programId === SPL_TOKEN_PROGRAM_ID || c.programId === TOKEN_2022_PROGRAM_ID) &&
      c.data.length === 1 &&
      c.data[0] === 9 &&
      c.keys.length >= 3 &&
      c.keys[1]?.pubkey === userAuthority &&
      c.keys[2]?.pubkey === userAuthority;
    if (!isSafeCloseAccount) {
      validateAndFilterSetupInstructions([c], userAuthority, `${plan.venue} cleanupInstruction`);
    }
  }
  if (opts?.requireNoIntermediateEscrowAtas && plan.intermediateEscrowAtas.length > 0) {
    throw new Error(
      `${plan.venue} route requires ${plan.intermediateEscrowAtas.length} unclosable intermediate escrow ATA(s) (${plan.intermediateEscrowAtas.map((x) => x.mint).join(", ")})`,
    );
  }
}

export interface SettlementTxFitCheck {
  ok: boolean;
  uniqueAccounts: number;
  wireBytes: number;
  error?: string;
}

/**
 * Compile a synthetic worst-case `0x0E SettleDefiEscrow` Solana Transaction v1 (`0x81`) envelope —
 * including worst-case `LeafPage` + `CompactMemoPage` rollover — BEFORE proving or funding escrow,
 * guaranteeing settlement will fit inside Solana's `64`-account & `4,096 B` Tx v1 ceilings.
 */
export function checkDefiSettlementTxFit(params: {
  audrenProgramId?: string;
  epoch?: number;
  payer: string;
  nf1: Uint8Array;
  srcMint: string;
  srcTokProg: string;
  dstMint: string;
  dstTokProg: string;
  routerProg: string;
  routerAccs: readonly AccountMeta[];
  routerIxData: Uint8Array;
  prependInstructions?: readonly SolanaInstruction[];
  maxWireBytes?: number;
}): SettlementTxFitCheck {
  const pid = params.audrenProgramId ?? DEFAULT_PROGRAM_ID;
  const epoch = params.epoch ?? 0;
  const maxBytes = params.maxWireBytes ?? SOLANA_TX_V1_MAX_SIZE;
  const escAuth = escrowAuthPda(pid, epoch, params.nf1).address;
  const escSrcAta = associatedTokenAddress(escAuth, params.srcMint, params.srcTokProg).address;
  const escDstAta = associatedTokenAddress(escAuth, params.dstMint, params.dstTokProg).address;
  // Worst-case rollover: liveNextSeq = 255 forces leafPage2 AND passing memoPage2 forces memo rollover!
  const settleIx = ixSettleDefiEscrow({
    programId: pid,
    payer: params.payer,
    epoch,
    nf1: params.nf1,
    srcAssetId: deriveAssetId(params.srcMint),
    srcMint: params.srcMint,
    srcTokProg: params.srcTokProg,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    dstAssetId: deriveAssetId(params.dstMint),
    dstMint: params.dstMint,
    dstTokProg: params.dstTokProg,
    liveNextSeq: 255,
    refundLeftover: true,
    memoPage1: 0,
    memoPage2: 1,
    executeRouter: {
      routerProg: params.routerProg,
      routerAccs: [...params.routerAccs],
      routerIxData: params.routerIxData,
    },
  });
  const allInstructions = [...(params.prependInstructions ?? []), settleIx];
  try {
    const uniqueSet = new Set<string>([params.payer]);
    for (const ix of allInstructions) {
      uniqueSet.add(ix.programId);
      for (const k of ix.keys) uniqueSet.add(k.pubkey);
    }
    const uniqueAccounts = uniqueSet.size;
    const compiled = compileV1Message({
      feePayer: params.payer,
      recentBlockhash: base58Encode(new Uint8Array(32).fill(1)),
      instructions: allInstructions,
      config: { computeUnitLimit: 1_400_000, priorityFeeLamports: 1_000n },
      maxWireSize: maxBytes,
      maxAccountLocks: SOLANA_TX_V1_MAX_ACCOUNTS,
    });
    const wireBytes = compiled.messageBytes.byteLength + compiled.numRequiredSignatures * 64;
    if (uniqueAccounts > SOLANA_TX_V1_MAX_ACCOUNTS) {
      return {
        ok: false,
        uniqueAccounts,
        wireBytes,
        error: `Settlement transaction uses ${uniqueAccounts} unique accounts under page rollover (max ${SOLANA_TX_V1_MAX_ACCOUNTS}).`,
      };
    }
    if (wireBytes > maxBytes) {
      return {
        ok: false,
        uniqueAccounts,
        wireBytes,
        error: `Settlement transaction is ${wireBytes} B (exceeds ${maxBytes} B Solana Tx v1 ceiling).`,
      };
    }
    return { ok: true, uniqueAccounts, wireBytes };
  } catch (err) {
    return {
      ok: false,
      uniqueAccounts: SOLANA_TX_V1_MAX_ACCOUNTS + 1,
      wireBytes: maxBytes + 1,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Quote raw JSON integer literals on bloXroute amount fields before `JSON.parse` so
 * 64-bit memecoin amounts above `Number.MAX_SAFE_INTEGER` preserve exact precision.
 */
function parseBloxrouteJsonPreserveU64(rawText: string): unknown {
  const quoted = rawText.replace(
    /("(?:inputAmount|outputAmount|outputAmountMin|amount)"\s*:\s*)(\d+)(?=[,\s}\]])/g,
    '$1"$2"',
  );
  return JSON.parse(quoted);
}

// ---------------------------------------------------------------------------
// 1. Jupiter Swap v1 Adapter (keyless lite-api OR api.jup.ag with x-api-key)
// ---------------------------------------------------------------------------

export function createJupiterSwapAdapter(config: JupiterAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const apiKey = config.apiKey?.trim() ?? "";
  const rawUrl = config.apiUrl?.trim() ?? "";
  const explicitQuoteUrl = config.quoteUrl?.trim() ?? "";
  const explicitSwapIxUrl = config.swapInstructionsUrl?.trim() ?? "";

  const resolveBase = (): string => {
    const def = apiKey ? "https://api.jup.ag/swap/v1" : "https://lite-api.jup.ag/swap/v1";
    const base = validateBaseUrl(rawUrl || def, "Jupiter");
    if (base.startsWith("/") || base.endsWith("/swap/v1")) return base;
    return `${base}/swap/v1`;
  };

  const resolveQuoteEndpoint = (): string =>
    explicitQuoteUrl ? validateBaseUrl(explicitQuoteUrl, "Jupiter quote") : `${resolveBase()}/quote`;

  const resolveSwapIxEndpoint = (): string =>
    explicitSwapIxUrl
      ? validateBaseUrl(explicitSwapIxUrl, "Jupiter swap-instructions")
      : `${resolveBase()}/swap-instructions`;

  const makeHeaders = (): Record<string, string> => ({
    accept: "application/json",
    "content-type": "application/json",
    ...(apiKey ? { "x-api-key": apiKey } : {}),
  });

  return {
    id: "jupiter",
    name: "Jupiter Swap v1",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      keylessPublicDefault: true,
      feeSide: "output",
      feeAccountStyle: "ata",
    },

    isConfigured(): boolean {
      return true;
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      const t0 = Date.now();
      const excl = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        slippageBps: String(req.slippageBps),
        onlyDirectRoutes: req.onlyDirectRoutes ? "true" : "false",
        maxAccounts: String(Math.min(64, Math.max(8, req.maxAccounts ?? 28))),
      });
      if (excl.length > 0) qs.set("excludeDexes", excl.join(","));
      if (req.platformFeeBps && req.platformFeeBps > 0) {
        qs.set("platformFeeBps", String(req.platformFeeBps));
      }

      const res = await safeFetch(
        fetchImpl,
        `${resolveQuoteEndpoint()}?${qs.toString()}`,
        { headers: makeHeaders(), signal: req.signal, timeoutMs: req.timeoutMs },
        "Jupiter",
      );
      if (!res.ok) {
        throw new Error(`Jupiter quote HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
      }
      const raw = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(raw)) throw new Error("Jupiter returned non-object quote JSON");
      if (raw.inputMint && raw.inputMint !== req.inputMint) throw new Error("Jupiter inputMint mismatch");
      if (raw.outputMint && raw.outputMint !== req.outputMint) throw new Error("Jupiter outputMint mismatch");
      const outBi = parsePositiveBigInt(raw.outAmount);
      if (outBi === null) throw new Error("Jupiter returned invalid or zero outAmount");
      if (raw.inAmount !== undefined && parsePositiveBigInt(raw.inAmount) !== req.amount) {
        throw new Error("Jupiter returned mismatched inAmount");
      }
      const minOut = enforceSlippageFloor("Jupiter", outBi, req.slippageBps, raw.otherAmountThreshold);
      const rawPlan = Array.isArray(raw.routePlan) ? raw.routePlan : [];
      const routePlan = rawPlan
        .filter((x): x is Record<string, unknown> => isPlainObject(x))
        .map((x) => {
          const si = isPlainObject(x.swapInfo) ? x.swapInfo : {};
          return {
            swapInfo: {
              label: typeof si.label === "string" && si.label.trim() ? si.label.trim() : "Jupiter",
              ammKey: typeof si.ammKey === "string" ? si.ammKey : undefined,
              inputMint: typeof si.inputMint === "string" ? si.inputMint : req.inputMint,
              outputMint: typeof si.outputMint === "string" ? si.outputMint : req.outputMint,
              inAmount: typeof si.inAmount === "string" ? si.inAmount : req.amount.toString(),
              outAmount: typeof si.outAmount === "string" ? si.outAmount : outBi.toString(),
              percent: typeof x.percent === "number" ? x.percent : undefined,
            },
            percent: typeof x.percent === "number" ? x.percent : undefined,
          };
        });
      if (req.onlyDirectRoutes) {
        assertDirectRouteOnly("Jupiter", req.inputMint, req.outputMint, routePlan);
      }
      const badVenue = findExcludedCpiVenue({ routePlan }, excl);
      if (badVenue) throw new Error(`Jupiter routed through CPI-excluded venue "${badVenue}"`);

      return {
        provider: "jupiter",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: outBi,
        minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: normalizeFractionPriceImpactToPct(raw.priceImpactPct),
        routePlan,
        contextSlot: typeof raw.contextSlot === "number" ? raw.contextSlot : null,
        latencyMs: Date.now() - t0,
        rawQuote: { ...raw, _audrenExcludedDexes: [...excl] },
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const useSharedAccounts =
        req.useSharedAccounts ??
        Boolean(
          req.inputTokenProgram === SPL_TOKEN_PROGRAM_ID &&
            req.outputTokenProgram === SPL_TOKEN_PROGRAM_ID,
        );
      const rawQuoteClean = { ...req.quote.rawQuote };
      const excl = Array.isArray(rawQuoteClean._audrenExcludedDexes)
        ? (rawQuoteClean._audrenExcludedDexes as string[])
        : JUPITER_CPI_EXCLUDED_DEXES;
      delete rawQuoteClean._audrenExcludedDexes;

      const body: Record<string, unknown> = {
        quoteResponse: rawQuoteClean,
        userPublicKey: req.userAuthority,
        wrapAndUnwrapSol: false,
        useSharedAccounts,
        dynamicComputeUnitLimit: false,
      };
      if (req.feeAccountAta) body.feeAccount = req.feeAccountAta;

      const res = await safeFetch(
        fetchImpl,
        resolveSwapIxEndpoint(),
        {
          method: "POST",
          headers: makeHeaders(),
          body: JSON.stringify(body),
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        },
        "Jupiter",
      );
      if (!res.ok) {
        throw new Error(
          `Jupiter swap-instructions HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`,
        );
      }
      const payload = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("Jupiter response missing valid swapInstruction");
      }
      const setups = Array.isArray(payload.setupInstructions)
        ? payload.setupInstructions.filter(isValidWireIx).map(wireIxToSolanaIx)
        : [];
      const cleanup = isValidWireIx(payload.cleanupInstruction)
        ? wireIxToSolanaIx(payload.cleanupInstruction)
        : undefined;
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter((s): s is string => typeof s === "string")
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "jupiter",
        quote: req.quote,
        swapIx: payload.swapInstruction,
        userAuthority: req.userAuthority,
        setupInstructions: setups,
        cleanupInstruction: cleanup,
        addressLookupTableAddresses: alts,
        excludedDexes: excl,
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.jupiter,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// 2. bloXroute / Blox Solana Aggregator Adapter (api.blox.ag or opt-in api-dev.blox.ag)
// ---------------------------------------------------------------------------

export function createBloxrouteSwapAdapter(config: BloxrouteAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const authHeader = config.authHeader?.trim() ?? "";
  const rawUrl = config.apiUrl?.trim() ?? "";
  const usePublicTesting = config.usePublicTestingEndpoint === true;
  const platformFeeMode = config.platformFeeMode === "inputMint" ? "inputMint" : "outputMint";

  const resolveBase = (): string =>
    validateBaseUrl(
      rawUrl || (authHeader ? BLOXROUTE_PRODUCTION_API_URL : BLOXROUTE_PUBLIC_TESTING_API_URL),
      "bloXroute",
    );

  return {
    id: "bloxroute",
    name: authHeader || rawUrl ? "bloXroute (Blox) Aggregator" : "bloXroute (Public Testing)",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      keylessPublicDefault: false,
      feeSide: platformFeeMode === "inputMint" ? "input" : "output",
      feeAccountStyle: "ata",
    },

    isConfigured(): boolean {
      return Boolean(rawUrl || authHeader || usePublicTesting);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      if (!this.isConfigured()) {
        throw new Error("bloXroute adapter not configured (set authHeader, apiUrl, or usePublicTestingEndpoint: true)");
      }
      if (!req.userAuthority) throw new Error("bloXroute requires userAuthority (escrow PDA) at quote time");
      const t0 = Date.now();
      const base = resolveBase();
      const excl = normalizeBloxrouteExcludeDexes(req.excludeDexes);
      const maxAccounts = Math.min(36, Math.max(16, req.maxAccounts ?? 28));
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        payer: req.userAuthority,
        slippageBps: String(req.slippageBps),
        wrapUnwrapSol: "false",
        maxAccounts: String(maxAccounts),
      });
      if (excl.length > 0) qs.set("excludeDexes", excl.join(","));
      if (config.forJitoBundle) qs.set("forJitoBundle", "true");
      if (req.platformFeeBps && req.platformFeeBps > 0 && req.feeAccountAta) {
        qs.set("platformFeeBps", String(req.platformFeeBps));
        qs.set("platformFeeMode", platformFeeMode);
        qs.set("platformFeeAccount", req.feeAccountAta);
      }

      const endpoint = base.startsWith("/") ? `${base}/swap-instructions` : `${base}/v1/swap-instructions`;
      const res = await safeFetch(
        fetchImpl,
        `${endpoint}?${qs.toString()}`,
        {
          headers: {
            accept: "application/json",
            // bloXroute expects the raw Authorization header token with NO "Bearer " prefix.
            ...(authHeader ? { authorization: authHeader } : {}),
          },
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        },
        "bloXroute",
      );
      if (!res.ok) {
        throw new Error(
          `bloXroute swap-instructions HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`,
        );
      }
      const decoded = parseBloxrouteJsonPreserveU64(await res.text());
      if (!isPlainObject(decoded)) throw new Error("bloXroute returned non-object JSON");
      if (decoded.inputMint && decoded.inputMint !== req.inputMint) throw new Error("bloXroute inputMint mismatch");
      if (decoded.outputMint && decoded.outputMint !== req.outputMint) throw new Error("bloXroute outputMint mismatch");
      const inBi = parsePositiveBigInt(decoded.inputAmount ?? req.amount);
      const outBi = parsePositiveBigInt(decoded.outputAmount);
      if (inBi === null || inBi !== req.amount || outBi === null) {
        throw new Error("bloXroute returned invalid inputAmount or outputAmount");
      }
      const minOut = enforceSlippageFloor("bloXroute", outBi, req.slippageBps, decoded.outputAmountMin);
      if (!isValidWireIx(decoded.swapInstruction)) {
        throw new Error("bloXroute response missing valid swapInstruction");
      }
      const rawSteps = Array.isArray(decoded.routeSteps) ? decoded.routeSteps.filter(isPlainObject) : [];
      const routePlan =
        rawSteps.length > 0
          ? rawSteps.map((s) => ({
              swapInfo: {
                label: typeof s.platform === "string" && s.platform.trim() ? s.platform.trim() : "bloXroute",
                ammKey: typeof s.platformId === "string" ? s.platformId : undefined,
                inputMint: typeof s.inputMint === "string" ? s.inputMint : req.inputMint,
                outputMint: typeof s.outputMint === "string" ? s.outputMint : req.outputMint,
                inAmount: String(s.inputAmount ?? req.amount.toString()),
                outAmount: String(s.outputAmount ?? outBi.toString()),
                percent: typeof s.percent === "number" ? s.percent : undefined,
              },
              percent: typeof s.percent === "number" ? s.percent : undefined,
            }))
          : [
              {
                swapInfo: {
                  label: "bloXroute",
                  inputMint: req.inputMint,
                  outputMint: req.outputMint,
                  inAmount: req.amount.toString(),
                  outAmount: outBi.toString(),
                },
                percent: 100,
              },
            ];
      const badVenue = findExcludedCpiVenue({ routePlan }, excl);
      if (badVenue) throw new Error(`bloXroute routed through CPI-excluded venue "${badVenue}"`);

      if (req.onlyDirectRoutes) {
        const discoveredMints = discoverIntermediateEscrowAtas({
          escrowPubkey: req.userAuthority,
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          accounts: decoded.swapInstruction.accounts.map((a) => ({
            pubkey: a.pubkey,
            isSigner: Boolean(a.isSigner),
            isWritable: Boolean(a.isWritable),
          })),
        }).map((a) => a.mint);
        assertDirectRouteOnly("bloXroute", req.inputMint, req.outputMint, routePlan, discoveredMints);
      }

      return {
        provider: "bloxroute",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: outBi,
        minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: normalizeAlreadyPctPriceImpact(decoded.priceImpact ?? decoded.effectivePriceImpact),
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: {
          escrowPubkey: req.userAuthority,
          setupInstructions: Array.isArray(decoded.setupInstructions) ? decoded.setupInstructions : [],
          swapInstruction: decoded.swapInstruction,
          routeSteps: rawSteps,
          excludedDexes: excl,
        },
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const raw = req.quote.rawQuote;
      if (raw.escrowPubkey && raw.escrowPubkey !== req.userAuthority) {
        throw new Error(`bloXroute quote was built for ${String(raw.escrowPubkey)}, not ${req.userAuthority}`);
      }
      if (!isValidWireIx(raw.swapInstruction)) {
        throw new Error("bloXroute quote missing valid swapInstruction");
      }
      const rawSetups = Array.isArray(raw.setupInstructions) ? raw.setupInstructions.filter(isValidWireIx) : [];
      const { swapIx, setupInstructions, strippedEscrowAtas } = extractMainSwapIxFromList(
        [...rawSetups, raw.swapInstruction],
        req.userAuthority,
        "bloXroute",
      );
      const excludedDexes = Array.isArray(raw.excludedDexes)
        ? (raw.excludedDexes as string[])
        : BLOXROUTE_CPI_EXCLUDED_DEXES;
      return finalizeNormalizedSwapPlan({
        venue: "bloxroute",
        quote: req.quote,
        swapIx,
        userAuthority: req.userAuthority,
        setupInstructions,
        prebuiltEscrowAtas: strippedEscrowAtas,
        excludedDexes,
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.bloxroute,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// 3. Titan Meta-Aggregator Adapter (api.titan.exchange/api/v1/quote/swap)
// ---------------------------------------------------------------------------

function normalizeTitanIx(ix: unknown): RawWireIx | null {
  if (!isPlainObject(ix)) return null;
  const programId = typeof ix.programId === "string" ? ix.programId : typeof ix.p === "string" ? ix.p : "";
  const data = typeof ix.data === "string" ? ix.data : typeof ix.d === "string" ? ix.d : "";
  const rawAccs = Array.isArray(ix.accounts) ? ix.accounts : Array.isArray(ix.a) ? ix.a : null;
  if (!programId || !rawAccs) return null;
  const accounts: RawWireIx["accounts"] = [];
  for (const a of rawAccs) {
    if (!isPlainObject(a)) return null;
    const pubkey = typeof a.pubkey === "string" ? a.pubkey : typeof a.p === "string" ? a.p : "";
    if (!pubkey) return null;
    accounts.push({
      pubkey,
      isSigner: Boolean(a.isSigner ?? a.s),
      isWritable: Boolean(a.isWritable ?? a.w),
    });
  }
  return { programId, data, accounts };
}

export function createTitanSwapAdapter(config: TitanAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const apiKey = config.apiKey?.trim() ?? "";
  const rawUrl = config.apiUrl?.trim() ?? "";

  const resolveBase = (): string =>
    validateBaseUrl(rawUrl || "https://api.titan.exchange/api/v1", "Titan");

  return {
    id: "titan",
    name: "Titan Meta-Aggregator",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      keylessPublicDefault: false,
      feeSide: "output",
      feeAccountStyle: "ata",
    },

    isConfigured(): boolean {
      return Boolean(apiKey || rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      if (!this.isConfigured()) throw new Error("Titan adapter not configured (set apiKey or apiUrl)");
      if (!req.userAuthority) throw new Error("Titan requires userAuthority (escrow PDA) at quote time");
      const t0 = Date.now();
      const base = resolveBase();
      const excl = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const titanExcl =
        excl.some((v) => v.toLowerCase() === "obsidian") &&
        !excl.some((v) => v.toLowerCase() === "obsidian v2")
          ? [...excl, "Obsidian V2"]
          : [...excl];
      const accountsLimit = Math.min(40, Math.max(16, req.maxAccounts ?? 36));
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        slippageBps: String(req.slippageBps),
        userPublicKey: req.userAuthority,
        outputWsol: "true",
        accountsLimitTotal: String(accountsLimit),
      });
      if (titanExcl.length > 0) qs.set("excludeDexes", titanExcl.join(","));
      if (req.onlyDirectRoutes) qs.set("onlyDirectRoutes", "true");
      if (req.platformFeeBps && req.platformFeeBps > 0 && req.feeAccountAta) {
        qs.set("feeBps", String(req.platformFeeBps));
        qs.set("feeAccount", req.feeAccountAta);
      }

      const res = await safeFetch(
        fetchImpl,
        `${base}/quote/swap?${qs.toString()}`,
        {
          headers: {
            accept: "application/json",
            ...(apiKey ? { authorization: `Bearer ${apiKey}`, "x-api-key": apiKey } : {}),
          },
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        },
        "Titan",
      );
      if (!res.ok) {
        throw new Error(`Titan quote HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
      }
      const decoded = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(decoded) || !isPlainObject(decoded.quotes)) {
        throw new Error("Titan returned invalid quotes object");
      }
      const winnerHint =
        isPlainObject(decoded.metadata) && typeof decoded.metadata.ExpectedWinner === "string"
          ? decoded.metadata.ExpectedWinner
          : undefined;
      const ranked: Array<{ key: string; route: Record<string, unknown>; out: bigint }> = [];
      for (const [key, r] of Object.entries(decoded.quotes)) {
        if (!isPlainObject(r)) continue;
        const out = parsePositiveBigInt(r.outAmount);
        if (out !== null) ranked.push({ key, route: r, out });
      }
      if (ranked.length === 0) throw new Error("Titan returned no valid quotes");
      ranked.sort((a, b) => {
        if (a.key === winnerHint && b.key !== winnerHint) return -1;
        if (b.key === winnerHint && a.key !== winnerHint) return 1;
        return b.out > a.out ? 1 : b.out < a.out ? -1 : 0;
      });

      const allowed = req.allowUnverifiedRouter
        ? undefined
        : (req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.titan);
      let firstErr: unknown = null;
      for (const cand of ranked) {
        const inBi = parsePositiveBigInt(cand.route.inAmount);
        if (inBi !== req.amount) {
          firstErr ??= new Error(`Titan sub-provider ${cand.key} missing or mismatched inAmount`);
          continue;
        }
        const rawIxs = Array.isArray(cand.route.instructions) ? cand.route.instructions : [];
        const normIxs: RawWireIx[] = [];
        let malformed = false;
        for (const rix of rawIxs) {
          const n = normalizeTitanIx(rix);
          if (!n) {
            malformed = true;
            break;
          }
          normIxs.push(n);
        }
        if (malformed || normIxs.length === 0) {
          firstErr ??= new Error(`Titan sub-provider ${cand.key} missing valid instructions`);
          continue;
        }
        try {
          const { swapIx } = extractMainSwapIxFromList(normIxs, req.userAuthority, "Titan");
          assertRouterAllowed(swapIx.programId, "Titan", allowed, req.allowUnverifiedRouter);
          const steps = Array.isArray(cand.route.steps) ? cand.route.steps.filter(isPlainObject) : [];
          const routePlan =
            steps.length > 0
              ? steps.map((s) => ({
                  swapInfo: {
                    label: typeof s.label === "string" && s.label.trim() ? s.label.trim() : `Titan:${cand.key}`,
                    ammKey: typeof s.ammKey === "string" ? s.ammKey : undefined,
                    inputMint: typeof s.inputMint === "string" ? s.inputMint : req.inputMint,
                    outputMint: typeof s.outputMint === "string" ? s.outputMint : req.outputMint,
                    inAmount: String(s.inAmount ?? req.amount.toString()),
                    outAmount: String(s.outAmount ?? cand.out.toString()),
                  },
                }))
              : [
                  {
                    swapInfo: {
                      label: `Titan:${cand.key}`,
                      inputMint: req.inputMint,
                      outputMint: req.outputMint,
                      inAmount: req.amount.toString(),
                      outAmount: cand.out.toString(),
                    },
                  },
                ];
          const badVenue = findExcludedCpiVenue({ routePlan }, excl);
          if (badVenue) throw new Error(`Titan routed via CPI-excluded venue "${badVenue}"`);
          if (req.onlyDirectRoutes) {
            assertDirectRouteOnly("Titan", req.inputMint, req.outputMint, routePlan);
          }

          const minOut = enforceSlippageFloor("Titan", cand.out, req.slippageBps, cand.route.otherAmountThreshold);
          return {
            provider: "titan",
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            inAmount: req.amount,
            outAmount: cand.out,
            minOut,
            slippageBps: req.slippageBps,
            priceImpactPct: normalizeAlreadyPctPriceImpact(cand.route.priceImpactPct),
            routePlan,
            contextSlot: typeof cand.route.contextSlot === "number" ? cand.route.contextSlot : null,
            latencyMs: Date.now() - t0,
            rawQuote: {
              escrowPubkey: req.userAuthority,
              subProvider: cand.key,
              instructions: normIxs,
              excludedDexes: excl,
              addressLookupTables: Array.isArray(cand.route.addressLookupTables)
                ? cand.route.addressLookupTables
                : [],
            },
          };
        } catch (err) {
          firstErr ??= err;
        }
      }
      throw firstErr instanceof Error ? firstErr : new Error("Titan returned no escrow-compatible routes");
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const raw = req.quote.rawQuote;
      if (raw.escrowPubkey && raw.escrowPubkey !== req.userAuthority) {
        throw new Error(`Titan quote was built for ${String(raw.escrowPubkey)}, not ${req.userAuthority}`);
      }
      const normIxs = Array.isArray(raw.instructions) ? raw.instructions.filter(isValidWireIx) : [];
      const { swapIx, setupInstructions, strippedEscrowAtas } = extractMainSwapIxFromList(
        normIxs,
        req.userAuthority,
        "Titan",
      );
      const alts = Array.isArray(raw.addressLookupTables)
        ? raw.addressLookupTables.filter((s): s is string => typeof s === "string")
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "titan",
        quote: req.quote,
        swapIx,
        userAuthority: req.userAuthority,
        setupInstructions,
        addressLookupTableAddresses: alts,
        prebuiltEscrowAtas: strippedEscrowAtas,
        excludedDexes: Array.isArray(raw.excludedDexes) ? (raw.excludedDexes as string[]) : JUPITER_CPI_EXCLUDED_DEXES,
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.titan,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// 4. DFlow Trading API Adapter (quote-api.dflow.net)
// ---------------------------------------------------------------------------

export function createDFlowSwapAdapter(config: DFlowAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const apiKey = config.apiKey?.trim() ?? "";
  const rawUrl = config.apiUrl?.trim() ?? "";

  const resolveBase = (): string =>
    validateBaseUrl(rawUrl || "https://quote-api.dflow.net", "DFlow");

  const makeHeaders = (): Record<string, string> => ({
    accept: "application/json",
    "content-type": "application/json",
    ...(apiKey ? { "x-api-key": apiKey } : {}),
  });

  return {
    id: "dflow",
    name: "DFlow Trading API",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      keylessPublicDefault: false,
      feeSide: "output",
      feeAccountStyle: "ata",
    },

    isConfigured(): boolean {
      return Boolean(apiKey || rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      if (!this.isConfigured()) throw new Error("DFlow adapter not configured (set apiKey or apiUrl)");
      const t0 = Date.now();
      const base = resolveBase();
      const excl = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        slippageBps: String(req.slippageBps),
        transactionVersion: "v1",
      });
      if (excl.length > 0) qs.set("excludeDexes", excl.join(","));
      if (req.onlyDirectRoutes) qs.set("onlyDirectRoutes", "true");
      else qs.set("maxRouteLength", "2");
      if (req.platformFeeBps && req.platformFeeBps > 0) {
        qs.set("platformFeeBps", String(req.platformFeeBps));
      }

      const res = await safeFetch(
        fetchImpl,
        `${base}/quote?${qs.toString()}`,
        { headers: makeHeaders(), signal: req.signal, timeoutMs: req.timeoutMs },
        "DFlow",
      );
      if (!res.ok) {
        throw new Error(`DFlow quote HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
      }
      const raw = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(raw)) throw new Error("DFlow returned non-object quote JSON");
      if (raw.inputMint && raw.inputMint !== req.inputMint) throw new Error("DFlow inputMint mismatch");
      if (raw.outputMint && raw.outputMint !== req.outputMint) throw new Error("DFlow outputMint mismatch");
      const outBi = parsePositiveBigInt(raw.outAmount);
      if (outBi === null) throw new Error("DFlow returned invalid or zero outAmount");
      if (raw.inAmount !== undefined && parsePositiveBigInt(raw.inAmount) !== req.amount) {
        throw new Error("DFlow returned mismatched inAmount");
      }
      const minOut = enforceSlippageFloor("DFlow", outBi, req.slippageBps, raw.minOutAmount ?? raw.otherAmountThreshold);
      const legs = Array.isArray(raw.routePlan) ? raw.routePlan.filter(isPlainObject) : [];
      const routePlan = legs.map((leg) => ({
        swapInfo: {
          label: typeof leg.venue === "string" && leg.venue.trim() ? leg.venue.trim() : "DFlow",
          ammKey: typeof leg.marketKey === "string" ? leg.marketKey : undefined,
          inputMint: typeof leg.inputMint === "string" ? leg.inputMint : req.inputMint,
          outputMint: typeof leg.outputMint === "string" ? leg.outputMint : req.outputMint,
          inAmount: String(leg.inAmount ?? req.amount.toString()),
          outAmount: String(leg.outAmount ?? outBi.toString()),
        },
      }));
      if (req.onlyDirectRoutes) {
        assertDirectRouteOnly("DFlow", req.inputMint, req.outputMint, routePlan);
      }
      const badVenue = findExcludedCpiVenue({ routePlan }, excl);
      if (badVenue) throw new Error(`DFlow routed via CPI-excluded venue "${badVenue}"`);

      return {
        provider: "dflow",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: outBi,
        minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: normalizeFractionPriceImpactToPct(raw.priceImpactPct),
        routePlan,
        contextSlot: typeof raw.contextSlot === "number" ? raw.contextSlot : null,
        latencyMs: Date.now() - t0,
        rawQuote: { ...raw, _audrenExcludedDexes: [...excl] },
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const base = resolveBase();
      const rawQuoteClean = { ...req.quote.rawQuote };
      const excl = Array.isArray(rawQuoteClean._audrenExcludedDexes)
        ? (rawQuoteClean._audrenExcludedDexes as string[])
        : JUPITER_CPI_EXCLUDED_DEXES;
      delete rawQuoteClean._audrenExcludedDexes;
      const res = await safeFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: "POST",
          headers: makeHeaders(),
          body: JSON.stringify({
            userPublicKey: req.userAuthority,
            quoteResponse: rawQuoteClean,
            wrapAndUnwrapSol: false,
            transactionVersion: "v1",
            ...(req.feeAccountAta ? { feeAccount: req.feeAccountAta } : {}),
          }),
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        },
        "DFlow",
      );
      if (!res.ok) {
        throw new Error(
          `DFlow swap-instructions HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`,
        );
      }
      const payload = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("DFlow response missing valid swapInstruction");
      }
      const setups = Array.isArray(payload.setupInstructions)
        ? payload.setupInstructions.filter(isValidWireIx).map(wireIxToSolanaIx)
        : [];
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter((s): s is string => typeof s === "string")
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "dflow",
        quote: req.quote,
        swapIx: payload.swapInstruction,
        userAuthority: req.userAuthority,
        setupInstructions: setups,
        addressLookupTableAddresses: alts,
        excludedDexes: excl,
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.dflow,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// 5. OKX DEX Aggregator Adapter (Solana chainIndex=501, WebCrypto HMAC-SHA256)
// ---------------------------------------------------------------------------

const OKX_CHAIN_INDEX = "501";
const OKX_SWAP_IX_PATH = "/api/v6/dex/aggregator/swap-instruction";

export function createOkxSwapAdapter(config: OkxAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const apiKey = config.apiKey?.trim() ?? "";
  const secretKey = config.secretKey?.trim() ?? "";
  const passphrase = config.passphrase?.trim() ?? "";
  const rawUrl = config.apiUrl?.trim() ?? "";
  const encoder = new TextEncoder();

  const resolveBase = (): string => validateBaseUrl(rawUrl || "https://web3.okx.com", "OKX");

  const signHeaders = async (
    method: string,
    requestPath: string,
    queryString: string,
  ): Promise<Record<string, string>> => {
    if (!apiKey || !secretKey || !passphrase) return { accept: "application/json" };
    const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, ".000Z");
    const prehash = `${timestamp}${method.toUpperCase()}${requestPath}${queryString}`;
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secretKey),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(prehash)));
    return {
      "OK-ACCESS-KEY": apiKey,
      "OK-ACCESS-SIGN": bytesToBase64(sig),
      "OK-ACCESS-TIMESTAMP": timestamp,
      "OK-ACCESS-PASSPHRASE": passphrase,
      accept: "application/json",
    };
  };

  return {
    id: "okx",
    name: "OKX DEX Aggregator",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: true,
      keylessPublicDefault: false,
      feeSide: "output",
      feeAccountStyle: "owner_wallet",
    },

    isConfigured(): boolean {
      return Boolean((apiKey && secretKey && passphrase) || rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      if (!this.isConfigured()) {
        throw new Error("OKX adapter not configured (set apiKey, secretKey, passphrase, or proxy apiUrl)");
      }
      if (!req.userAuthority) throw new Error("OKX requires userAuthority (escrow PDA) at quote time");
      const t0 = Date.now();
      const base = resolveBase();
      const qs = new URLSearchParams({
        chainIndex: OKX_CHAIN_INDEX,
        amount: req.amount.toString(),
        fromTokenAddress: req.inputMint,
        toTokenAddress: req.outputMint,
        slippagePercent: (req.slippageBps / 100).toString(),
        userWalletAddress: req.userAuthority,
        swapMode: "exactIn",
      });
      if (req.onlyDirectRoutes) qs.set("directRoute", "true");
      if (req.platformFeeBps && req.platformFeeBps > 0 && req.feeOwnerWallet) {
        qs.set("feePercent", (req.platformFeeBps / 100).toFixed(4).replace(/\.?0+$/, ""));
        qs.set("toTokenReferrerWalletAddress", req.feeOwnerWallet);
      }

      const queryString = `?${qs.toString()}`;
      const path = base.startsWith("/") ? `${base}/swap-instruction` : `${base}${OKX_SWAP_IX_PATH}`;
      const headers = await signHeaders("GET", OKX_SWAP_IX_PATH, queryString);
      const res = await safeFetch(
        fetchImpl,
        `${path}${queryString}`,
        { headers, signal: req.signal, timeoutMs: req.timeoutMs },
        "OKX",
      );
      if (!res.ok) {
        throw new Error(`OKX swap-instruction HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
      }
      const body = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(body) || body.code !== "0") {
        throw new Error(`OKX API returned no valid route (code ${String(body?.code ?? "unknown")})`);
      }
      const entry = Array.isArray(body.data) ? body.data[0] : body.data;
      if (!isPlainObject(entry) || !isPlainObject(entry.routerResult)) {
        throw new Error("OKX API returned missing routerResult");
      }
      const rr = entry.routerResult;
      const inBi = parsePositiveBigInt(rr.fromTokenAmount);
      const outBi = parsePositiveBigInt(rr.toTokenAmount);
      if (inBi !== req.amount || outBi === null) {
        throw new Error("OKX API returned mismatched fromTokenAmount or invalid toTokenAmount");
      }
      const fromAddr = isPlainObject(rr.fromToken) ? rr.fromToken.tokenContractAddress : undefined;
      const toAddr = isPlainObject(rr.toToken) ? rr.toToken.tokenContractAddress : undefined;
      if (fromAddr !== req.inputMint || toAddr !== req.outputMint) {
        throw new Error("OKX API returned mismatched token addresses");
      }
      const rawIxs = Array.isArray(entry.instructionLists) ? entry.instructionLists.filter(isValidWireIx) : [];
      const { swapIx } = extractMainSwapIxFromList(rawIxs, req.userAuthority, "OKX");
      assertRouterAllowed(
        swapIx.programId,
        "OKX",
        req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.okx,
        req.allowUnverifiedRouter,
      );

      const routePlan: Array<{ swapInfo: SwapRouteLegSummary; percent?: number }> = [];
      const dexList = Array.isArray(rr.dexRouterList) ? rr.dexRouterList.filter(isPlainObject) : [];
      for (const hop of dexList) {
        const subs = Array.isArray(hop.subRouterList) ? hop.subRouterList.filter(isPlainObject) : [hop];
        for (const sub of subs) {
          const protos = Array.isArray(sub.dexProtocol)
            ? sub.dexProtocol.filter(isPlainObject)
            : isPlainObject(sub.dexProtocol)
              ? [sub.dexProtocol]
              : [];
          for (const p of protos) {
            routePlan.push({
              swapInfo: {
                label: typeof p.dexName === "string" && p.dexName.trim() ? p.dexName.trim() : "OKX",
                inputMint: req.inputMint,
                outputMint: req.outputMint,
                inAmount: req.amount.toString(),
                outAmount: outBi.toString(),
              },
            });
          }
        }
      }
      if (routePlan.length === 0) {
        routePlan.push({
          swapInfo: {
            label: "OKX Aggregator",
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            inAmount: req.amount.toString(),
            outAmount: outBi.toString(),
          },
          percent: 100,
        });
      }
      const excl = req.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      const badVenue = findExcludedCpiVenue({ routePlan }, excl);
      if (badVenue) throw new Error(`OKX routed via CPI-excluded venue "${badVenue}"`);
      if (req.onlyDirectRoutes) {
        const discoveredMints = discoverIntermediateEscrowAtas({
          escrowPubkey: req.userAuthority,
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          accounts: swapIx.accounts.map((a) => ({
            pubkey: a.pubkey,
            isSigner: Boolean(a.isSigner),
            isWritable: Boolean(a.isWritable),
          })),
        }).map((a) => a.mint);
        assertDirectRouteOnly("OKX", req.inputMint, req.outputMint, routePlan, discoveredMints);
      }

      const minOut = enforceSlippageFloor("OKX", outBi, req.slippageBps, undefined);
      return {
        provider: "okx",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: outBi,
        minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: normalizeAlreadyPctPriceImpact(rr.priceImpactPercentage),
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: {
          escrowPubkey: req.userAuthority,
          instructionLists: rawIxs,
          excludedDexes: excl,
          addressLookupTableAccount: Array.isArray(entry.addressLookupTableAccount)
            ? entry.addressLookupTableAccount
            : [],
        },
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const raw = req.quote.rawQuote;
      if (raw.escrowPubkey && raw.escrowPubkey !== req.userAuthority) {
        throw new Error(`OKX quote was built for ${String(raw.escrowPubkey)}, not ${req.userAuthority}`);
      }
      const rawIxs = Array.isArray(raw.instructionLists) ? raw.instructionLists.filter(isValidWireIx) : [];
      const { swapIx, setupInstructions, strippedEscrowAtas } = extractMainSwapIxFromList(
        rawIxs,
        req.userAuthority,
        "OKX",
      );
      const alts = Array.isArray(raw.addressLookupTableAccount)
        ? raw.addressLookupTableAccount.filter((s): s is string => typeof s === "string")
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "okx",
        quote: req.quote,
        swapIx,
        userAuthority: req.userAuthority,
        setupInstructions,
        addressLookupTableAddresses: alts,
        prebuiltEscrowAtas: strippedEscrowAtas,
        excludedDexes: Array.isArray(raw.excludedDexes) ? (raw.excludedDexes as string[]) : JUPITER_CPI_EXCLUDED_DEXES,
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.okx,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// 6. Bedrock / Order OS Adapter (programAuthority=true)
// ---------------------------------------------------------------------------

export function createBedrockSwapAdapter(config: BedrockAdapterConfig = {}): SwapAggregatorAdapter {
  const fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  const rawUrl = config.apiUrl?.trim() ?? "";
  const apiKey = config.apiKey?.trim() ?? "";
  const bearerToken = config.bearerToken?.trim() ?? "";

  const makeHeaders = (): Record<string, string> => ({
    accept: "application/json",
    "content-type": "application/json",
    ...(apiKey ? { "x-api-key": apiKey } : {}),
    ...(bearerToken ? { authorization: `Bearer ${bearerToken}` } : {}),
  });

  return {
    id: "bedrock",
    name: "Bedrock Aggregator",
    capabilities: {
      supportsPlatformFeeBps: true,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      keylessPublicDefault: false,
      feeSide: "output",
      feeAccountStyle: "owner_wallet",
    },

    isConfigured(): boolean {
      return Boolean(rawUrl);
    },

    async quote(req: SwapAdapterQuoteRequest): Promise<NormalizedSwapQuote> {
      validateQuoteReq(req);
      if (!this.isConfigured()) throw new Error("Bedrock adapter not configured (set apiUrl)");
      const t0 = Date.now();
      const base = validateBaseUrl(rawUrl, "Bedrock");
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        slippageBps: String(req.slippageBps),
        programAuthority: "true",
      });
      if (req.onlyDirectRoutes) qs.set("maxHops", "1");
      if (req.platformFeeBps && req.platformFeeBps > 0) qs.set("feeBps", String(req.platformFeeBps));

      const res = await safeFetch(
        fetchImpl,
        `${base}/quote?${qs.toString()}`,
        { headers: makeHeaders(), signal: req.signal, timeoutMs: req.timeoutMs },
        "Bedrock",
      );
      if (!res.ok) {
        throw new Error(`Bedrock quote HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
      }
      const raw = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(raw)) throw new Error("Bedrock returned non-object quote JSON");
      if (raw.inputMint && raw.inputMint !== req.inputMint) throw new Error("Bedrock inputMint mismatch");
      if (raw.outputMint && raw.outputMint !== req.outputMint) throw new Error("Bedrock outputMint mismatch");
      if (raw.inAmount !== undefined && parsePositiveBigInt(raw.inAmount) !== req.amount) {
        throw new Error("Bedrock returned mismatched inAmount");
      }
      const outBi = parsePositiveBigInt(raw.outAmount ?? raw.outputAmount);
      if (outBi === null) throw new Error("Bedrock returned invalid outAmount");
      const minOut = enforceSlippageFloor(
        "Bedrock",
        outBi,
        req.slippageBps,
        raw.otherAmountThreshold ?? raw.minOutAmount,
      );
      return {
        provider: "bedrock",
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        inAmount: req.amount,
        outAmount: outBi,
        minOut,
        slippageBps: req.slippageBps,
        priceImpactPct: normalizeAlreadyPctPriceImpact(raw.priceImpactPct),
        routePlan: [
          {
            swapInfo: {
              label: "Bedrock",
              inputMint: req.inputMint,
              outputMint: req.outputMint,
              inAmount: req.amount.toString(),
              outAmount: outBi.toString(),
            },
            percent: 100,
          },
        ],
        contextSlot: typeof raw.contextSlot === "number" ? raw.contextSlot : null,
        latencyMs: Date.now() - t0,
        rawQuote: raw,
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      if (!this.isConfigured()) throw new Error("Bedrock adapter not configured (set apiUrl)");
      const base = validateBaseUrl(rawUrl, "Bedrock");
      const res = await safeFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: "POST",
          headers: makeHeaders(),
          body: JSON.stringify({
            quoteResponse: req.quote.rawQuote,
            userPublicKey: req.userAuthority,
            programAuthority: true,
            skipSetup: true,
            wrapAndUnwrapSol: false,
            ...(req.feeOwnerWallet ? { feeAccount: req.feeOwnerWallet } : {}),
          }),
          signal: req.signal,
          timeoutMs: req.timeoutMs,
        },
        "Bedrock",
      );
      if (!res.ok) {
        throw new Error(
          `Bedrock swap-instructions HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`,
        );
      }
      const payload = (await res.json()) as Record<string, unknown>;
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("Bedrock response missing valid swapInstruction");
      }
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter((s): s is string => typeof s === "string")
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "bedrock",
        quote: req.quote,
        swapIx: payload.swapInstruction,
        userAuthority: req.userAuthority,
        addressLookupTableAddresses: alts,
        excludedDexes: [],
        outFeeAtomic: req.outFeeAtomic,
        outerWritablePubkeys: req.outerWritablePubkeys,
        demoteCardPda: req.demoteCardPda,
        allowedRouterPrograms: req.allowedRouterPrograms ?? AGGREGATOR_ROUTER_PROGRAMS.bedrock,
        allowUnverifiedRouter: req.allowUnverifiedRouter,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// AudrenSwapRouter — Plug-and-Play Multi-Aggregator Router + Ranked Auto Fallback
// ---------------------------------------------------------------------------

export class AudrenSwapRouter {
  readonly programId: string;
  private readonly adapters = new Map<string, SwapAggregatorAdapter>();
  private readonly defaultProvider: AggregatorSelection;
  private readonly defaultTimeoutMs: number;
  private readonly defaultAllowedRouters?: readonly string[];
  private readonly defaultAllowUnverifiedRouter: boolean;

  constructor(programId: string = DEFAULT_PROGRAM_ID, config: AudrenSwapRouterConfig = {}) {
    this.programId = programId;
    this.defaultProvider = config.defaultProvider ?? "auto";
    this.defaultTimeoutMs = config.timeoutMs ?? 10_000;
    this.defaultAllowedRouters = config.allowedRouterPrograms;
    this.defaultAllowUnverifiedRouter = Boolean(config.allowUnverifiedRouter);

    const sharedFetch = config.fetch;
    const builtins: SwapAggregatorAdapter[] = [
      createJupiterSwapAdapter({ fetch: sharedFetch, ...config.jupiter }),
      createBloxrouteSwapAdapter({ fetch: sharedFetch, ...config.bloxroute }),
      createTitanSwapAdapter({ fetch: sharedFetch, ...config.titan }),
      createDFlowSwapAdapter({ fetch: sharedFetch, ...config.dflow }),
      createOkxSwapAdapter({ fetch: sharedFetch, ...config.okx }),
      createBedrockSwapAdapter({ fetch: sharedFetch, ...config.bedrock }),
    ];
    for (const adapter of builtins) {
      this.adapters.set(adapter.id, adapter);
    }
    for (const custom of config.customAdapters ?? []) {
      this.adapters.set(normalizeAggregatorId(custom.id), custom);
    }
  }

  /** Register or replace any custom DEX aggregator, AMM, or private solver adapter. */
  registerAdapter(adapter: SwapAggregatorAdapter): this {
    this.adapters.set(normalizeAggregatorId(adapter.id), adapter);
    return this;
  }

  /** Inspect all registered aggregators and whether each is configured in the current environment. */
  listProviders(): SwapProviderStatus[] {
    return Array.from(this.adapters.values()).map((a) => ({
      id: a.id,
      name: a.name,
      configured: a.isConfigured(),
      capabilities: a.capabilities,
    }));
  }

  /** Derive the unique per-spend isolated Escrow Authority PDA `["audren_esca", epoch, nf1]`. */
  deriveEscrowAuthority(epoch: number, nf1: Uint8Array): PdaResult {
    return escrowAuthPda(this.programId, epoch, nf1);
  }

  buildQuoteUrl(params: SwapQuoteParams): string {
    const venue = normalizeAggregatorId(params.venue) as AggregatorVenue;
    const base = VENUE_ENDPOINTS[venue] ?? VENUE_ENDPOINTS.jupiter;
    if (venue === "okx") {
      const q = new URLSearchParams({
        chainIndex: OKX_CHAIN_INDEX,
        amount: params.amount.toString(),
        fromTokenAddress: params.inputMint,
        toTokenAddress: params.outputMint,
        slippagePercent: (params.slippageBps / 100).toString(),
        userWalletAddress: params.userAuthority,
        swapMode: "exactIn",
      });
      return `${base}?${q.toString()}`;
    }
    const q = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: params.amount.toString(),
      slippageBps: String(params.slippageBps),
    });
    if (venue === "jupiter") {
      const excl = params.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      if (excl.length > 0) q.set("excludeDexes", excl.join(","));
      q.set("onlyDirectRoutes", "false");
    } else if (venue === "bloxroute") {
      q.set("payer", params.userAuthority);
      q.set("wrapUnwrapSol", "false");
    } else if (venue === "titan") {
      q.set("userPublicKey", params.userAuthority);
      q.set("outputWsol", "true");
    }
    return `${base}?${q.toString()}`;
  }

  static applySlippage(quotedOut: bigint, slippageBps: number): bigint {
    if (slippageBps < 0 || slippageBps >= 10_000) throw new RangeError(`Invalid slippageBps ${slippageBps}`);
    return (quotedOut * BigInt(10_000 - slippageBps)) / 10_000n;
  }

  /**
   * Quote a specific aggregator (`"jupiter"`, `"bloxroute"`/`"blox"`, `"titan"`, `"dflow"`,
   * `"okx"`, `"bedrock"`, or custom id) — or `"auto"` to race configured aggregators in
   * parallel and return ranked candidates sorted highest-`outAmount`-first.
   */
  async quote(
    req: SwapAdapterQuoteRequest & { provider?: AggregatorSelection; excludeQuoteTimePubkeyProviders?: boolean },
  ): Promise<{
    winner: NormalizedSwapQuote;
    rankedQuotes: NormalizedSwapQuote[];
    candidates: SwapQuoteCandidate[];
  }> {
    validateQuoteReq(req);
    const sel = normalizeAggregatorId(req.provider ?? this.defaultProvider);
    const timeoutMs = req.timeoutMs ?? this.defaultTimeoutMs;
    const targets: SwapAggregatorAdapter[] = [];
    if (sel === "auto") {
      for (const a of this.adapters.values()) {
        if (!a.isConfigured()) continue;
        if (req.excludeQuoteTimePubkeyProviders && a.capabilities.quoteRequiresUserPubkey) continue;
        targets.push(a);
      }
      if (targets.length === 0) throw new Error("No swap aggregator adapters are configured");
    } else {
      const found = this.adapters.get(sel);
      if (!found) {
        throw new Error(
          `Unknown swap aggregator "${sel}" (registered: ${Array.from(this.adapters.keys()).join(", ")})`,
        );
      }
      if (!found.isConfigured()) {
        throw new Error(`Swap aggregator "${sel}" is registered but not configured with credentials/API URL`);
      }
      targets.push(found);
    }

    const candidates: SwapQuoteCandidate[] = [];
    const quotes: NormalizedSwapQuote[] = [];
    await Promise.all(
      targets.map(async (adapter) => {
        try {
          const q = await adapter.quote({
            ...req,
            timeoutMs,
            allowedRouterPrograms: req.allowedRouterPrograms ?? this.defaultAllowedRouters,
            allowUnverifiedRouter: req.allowUnverifiedRouter ?? this.defaultAllowUnverifiedRouter,
          });
          // Shared cross-adapter invariants (guards custom adapters too!)
          if (q.inputMint !== req.inputMint || q.outputMint !== req.outputMint || q.inAmount !== req.amount) {
            throw new Error(`${adapter.id} quote mismatched requested mints or inAmount`);
          }
          enforceSlippageFloor(adapter.id, q.outAmount, req.slippageBps, q.minOut);
          quotes.push(q);
          candidates.push({ provider: adapter.id, outAmount: q.outAmount, latencyMs: q.latencyMs });
        } catch (err) {
          candidates.push({
            provider: adapter.id,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }),
    );

    if (quotes.length === 0) {
      const summary = candidates.map((c) => `${c.provider}: ${c.error ?? "failed"}`).join("; ");
      throw new Error(`All swap aggregators failed to quote (${summary})`);
    }
    quotes.sort((a, b) => (b.outAmount > a.outAmount ? 1 : b.outAmount < a.outAmount ? -1 : a.latencyMs - b.latencyMs));
    return { winner: quotes[0]!, rankedQuotes: quotes, candidates };
  }

  /** Compile and firewall-validate executable Audren CPI instructions for a previously fetched quote. */
  async swapInstructions(
    req: SwapAdapterInstructionsRequest & { requireNoIntermediateEscrowAtas?: boolean },
  ): Promise<NormalizedSwapRoutePlan> {
    const id = normalizeAggregatorId(req.quote.provider);
    const adapter = this.adapters.get(id);
    if (!adapter) throw new Error(`Unknown swap aggregator "${id}"`);
    const isBuiltin = (SUPPORTED_AGGREGATORS as readonly string[]).includes(id);
    const plan = await adapter.swapInstructions({
      ...req,
      timeoutMs: req.timeoutMs ?? this.defaultTimeoutMs,
      allowedRouterPrograms: req.allowedRouterPrograms ?? this.defaultAllowedRouters,
      allowUnverifiedRouter:
        req.allowUnverifiedRouter ?? (isBuiltin ? this.defaultAllowUnverifiedRouter : true),
    });
    validateAnyRoutePlan(plan, req.userAuthority, this.programId, {
      allowedRouterPrograms: req.allowedRouterPrograms ?? this.defaultAllowedRouters,
      allowUnverifiedRouter:
        req.allowUnverifiedRouter ?? (isBuiltin ? this.defaultAllowUnverifiedRouter : true),
      requireNoIntermediateEscrowAtas: req.requireNoIntermediateEscrowAtas,
    });
    return plan;
  }

  /**
   * One-call private swap planner: derives `escrowAuthPda(epoch, nf1)`, quotes the chosen venue
   * (or `'auto'` parallel race), and compiles instructions in ranked best-output order — automatically
   * falling back to the next valid candidate if the top quote fails CPI firewall, intermediate-ATA,
   * or Solana Tx v1 settlement-size validation!
   *
   * The escrow address appears on chain when the swap settles, so whoever sees it beforehand can tie the
   * swap to the caller. In an `'auto'` race every aggregator therefore quotes for a throwaway address. Only
   * the one being compiled learns the escrow address, and one that binds the address into its quote is asked
   * again: its new quote must still pay at least the minimum output of the one that won.
   */
  async planPrivateSwap(
    req: Omit<SwapAdapterQuoteRequest, "userAuthority"> & {
      epoch: number;
      nf1: Uint8Array;
      provider?: AggregatorSelection;
      inputTokenProgram?: string;
      outputTokenProgram?: string;
      useSharedAccounts?: boolean;
      outFeeAtomic?: bigint;
      outerWritablePubkeys?: ReadonlySet<string>;
      requireNoIntermediateEscrowAtas?: boolean;
      verifySettlementTxFit?: boolean;
      settlementPayer?: string;
    },
  ): Promise<{
    escrowAuthority: PdaResult;
    quote: NormalizedSwapQuote;
    candidates: SwapQuoteCandidate[];
    plan: NormalizedSwapRoutePlan;
  }> {
    const escrowAuthority = this.deriveEscrowAuthority(req.epoch, req.nf1);
    const isRace = normalizeAggregatorId(req.provider ?? this.defaultProvider) === "auto";
    const { rankedQuotes, candidates } = await this.quote({
      ...req,
      userAuthority: isRace ? base58Encode(crypto.getRandomValues(new Uint8Array(32))) : escrowAuthority.address,
    });
    const failures: string[] = [];
    for (const rankedQuote of rankedQuotes) {
      let candidateQuote = rankedQuote;
      try {
        if (isRace && this.adapters.get(rankedQuote.provider)?.capabilities.quoteRequiresUserPubkey) {
          candidateQuote = (await this.quote({ ...req, provider: rankedQuote.provider, userAuthority: escrowAuthority.address })).winner;
          if (candidateQuote.outAmount < rankedQuote.minOut) {
            throw new Error("the price fell below the quoted minimum output before the route was built");
          }
        }
        const plan = await this.swapInstructions({
          quote: candidateQuote,
          userAuthority: escrowAuthority.address,
          inputTokenProgram: req.inputTokenProgram,
          outputTokenProgram: req.outputTokenProgram,
          useSharedAccounts: req.useSharedAccounts,
          outFeeAtomic: req.outFeeAtomic,
          feeAccountAta: req.feeAccountAta,
          feeOwnerWallet: req.feeOwnerWallet,
          outerWritablePubkeys: req.outerWritablePubkeys,
          allowedRouterPrograms: req.allowedRouterPrograms,
          allowUnverifiedRouter: req.allowUnverifiedRouter,
          requireNoIntermediateEscrowAtas: req.requireNoIntermediateEscrowAtas,
          timeoutMs: req.timeoutMs,
          signal: req.signal,
        });
        if (req.verifySettlementTxFit) {
          const syntheticPayer = base58Encode(sha256Slices(utf8("audren/synthetic-settle-payer/v1")));
          const fit = checkDefiSettlementTxFit({
            audrenProgramId: this.programId,
            epoch: req.epoch,
            payer: req.settlementPayer ?? syntheticPayer,
            nf1: req.nf1,
            srcMint: req.inputMint,
            srcTokProg: req.inputTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            dstMint: req.outputMint,
            dstTokProg: req.outputTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            routerProg: plan.routerProgramId,
            routerAccs: plan.remainingAccounts,
            routerIxData: plan.routerIxData,
          });
          if (!fit.ok) {
            throw new Error(fit.error ?? "Settlement transaction exceeds Solana Tx v1 limits");
          }
        }
        return { escrowAuthority, quote: candidateQuote, candidates, plan };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`${rankedQuote.provider}: ${msg}`);
        const entry = candidates.find((c) => c.provider === rankedQuote.provider);
        if (entry) entry.error = msg;
      }
    }
    throw new Error(`No aggregator produced an executable Audren escrow plan (${failures.join("; ")})`);
  }

  /**
   * Convenience wrapper for direct Jupiter Swap v1 routing
   * (preserves independent `quoteBaseUrl` and `swapInstructionsUrl` overrides verbatim).
   */
  async fetchJupiterSwapRoute(
    params: Omit<SwapQuoteParams, "venue"> & {
      quoteBaseUrl?: string;
      swapInstructionsUrl?: string;
      apiKey?: string;
      fetch?: typeof fetch;
      maxAccounts?: number;
      outFeeAtomic?: bigint;
      inputTokenProgram?: string;
      outputTokenProgram?: string;
      useSharedAccounts?: boolean;
    },
  ): Promise<NormalizedSwapRoutePlan> {
    const adapter = createJupiterSwapAdapter({
      quoteUrl: params.quoteBaseUrl,
      swapInstructionsUrl: params.swapInstructionsUrl,
      apiKey: params.apiKey,
      fetch: params.fetch,
    });
    const quote = await adapter.quote({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: params.amount,
      slippageBps: params.slippageBps,
      userAuthority: params.userAuthority,
      excludeDexes: params.excludeDexes,
      maxAccounts: params.maxAccounts,
    });
    return adapter.swapInstructions({
      quote,
      userAuthority: params.userAuthority,
      inputTokenProgram: params.inputTokenProgram,
      outputTokenProgram: params.outputTokenProgram,
      useSharedAccounts: params.useSharedAccounts,
      outFeeAtomic: params.outFeeAtomic,
    });
  }
}

// ---------------------------------------------------------------------------
// Generic Protocol-Neutral Composition Primitives (Arbitrary Solana Programs)
// ---------------------------------------------------------------------------

export type DefiExecutionLane = "direct-escrow-cpi" | "ephemeral-signer";

export interface ArbitraryEscrowCpiPlan {
  executionLane: "direct-escrow-cpi";
  escrowAuthority: PdaResult;
  routerProgramId: string;
  routerIxData: Uint8Array;
  remainingAccounts: AccountMeta[];
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
}

/**
 * Normalize ANY compatible Solana program instruction (DEX, lending market, staking pool,
 * custom Anchor/Pinocchio contract) whose authority signer is readonly (`isWritable = false`)
 * for Audren's `0x05 ExecViaEscrowMasp` or `0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`.
 */
export function planArbitraryEscrowCpi(params: {
  audrenProgramId: string;
  epoch: number;
  nf1: Uint8Array;
  targetProgramId: string;
  routerIxData: Uint8Array;
  remainingAccounts: readonly AccountMeta[];
  outerWritablePubkeys?: ReadonlySet<string>;
}): ArbitraryEscrowCpiPlan {
  if (params.targetProgramId === SYSTEM_PROGRAM_ID || params.targetProgramId === params.audrenProgramId) {
    throw new Error("targetProgramId cannot be SystemProgram or the Audren program itself");
  }
  if (params.remainingAccounts.length === 0 || params.remainingAccounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new RangeError(
      `remainingAccounts length (${params.remainingAccounts.length}) must be in 1..=${MAX_ROUTER_ACCOUNTS}`,
    );
  }
  const escrowAuthority = escrowAuthPda(params.audrenProgramId, params.epoch, params.nf1);
  if (!params.remainingAccounts.some((a) => a.pubkey === escrowAuthority.address)) {
    throw new Error(
      `remainingAccounts must include escrowAuthority (${escrowAuthority.address}) so Audren's invoke_signed CPI can pass the escrow signer`,
    );
  }
  const remainingAccounts = normalizeRouterAccountsForHash(params.remainingAccounts, {
    outerWritablePubkeys: params.outerWritablePubkeys,
    demoteEscrowAuth: escrowAuthority.address,
  });
  const { routerIxHash, routerAccsHash } = hashRouterSpec(params.routerIxData, remainingAccounts);
  return {
    executionLane: "direct-escrow-cpi",
    escrowAuthority,
    routerProgramId: params.targetProgramId,
    routerIxData: params.routerIxData,
    remainingAccounts,
    routerIxHash,
    routerAccsHash,
  };
}

/**
 * Deterministically derive a seed-recoverable disposable Ed25519 burner signer for
 * 2-step Ephemeral Signer DeFi flows (`0x04 SpendMasp` -> target protocol -> sweep `0x03 DepositMasp`).
 * Because it is derived from the user's 32-byte recovery seed + nonce, any interrupted flow can
 * always be swept back from seed alone without losing funds or ATA rent.
 */
export function deriveDefiBurnerSigner(masterSeed32: Uint8Array, nonce: number | bigint): Ed25519Signer {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed32 must be 32 bytes");
  const nonceBytes = writeU64Le(BigInt(nonce));
  const burnerSeed = sha256Slices(utf8("audren/defi-burner/v1|"), masterSeed32, nonceBytes);
  return createEd25519Signer(burnerSeed);
}

export interface EphemeralSignerDefiPlan {
  executionLane: "ephemeral-signer";
  protocolName: string;
  targetProgramId: string;
  ephemeralSigner: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  /** Caller planning metadata (NOT enforced on-chain by `0x03 DepositMasp` — check live output balance before sweeping!). */
  expectedMinOutMetadata: bigint;
  /** Target protocol instructions signed by `ephemeralSigner` (Step A); sweep exact live ATA balance in Step B via `0x03 DepositMasp` + `CloseAccount`. */
  instructions: SolanaInstruction[];
  /** Human-readable explanation of why this flow uses a seed-derived disposable signer & 2-step sweep. */
  reason: string;
}

/**
 * Package ANY Solana program instruction sequence that requires a mutable `#[account(mut)] pub signer`
 * into Audren's seed-recoverable 2-step Ephemeral Signer flow:
 * 1. `0x04 SpendMasp` unshields exact `amountIn` into a seed-derived disposable `ephemeralSigner` ATA.
 * 2. Step A (`ephemeralSigner` signs): execute `instructions`.
 * 3. Step B (`ephemeralSigner` signs): read exact live output ATA balance via RPC, optionally
 *    register the output mint's `AssetVault` if not yet initialized (`ixRegisterAssetVault`),
 *    re-shield **100%** of the exact balance via `0x03 DepositMasp`, and close both disposable ATAs.
 * Note: burner funding, protocol accounts, token pair, amounts, and timing are public on Solana.
 */
export function planEphemeralSignerDefi(params: {
  protocolName: string;
  targetProgramId: string;
  ephemeralSigner: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  instructions: SolanaInstruction[];
  reason?: string;
}): EphemeralSignerDefiPlan {
  if (!params.ephemeralSigner?.trim()) throw new Error("ephemeralSigner pubkey is required");
  return {
    executionLane: "ephemeral-signer",
    protocolName: params.protocolName,
    targetProgramId: params.targetProgramId,
    ephemeralSigner: params.ephemeralSigner,
    inputMint: params.inputMint,
    outputMint: params.outputMint,
    amountIn: params.amountIn,
    expectedMinOutMetadata: params.minOut,
    instructions: params.instructions,
    reason:
      params.reason ??
      "Target Anchor instruction declares #[account(mut)] pub signer; execute via a seed-derived disposable burner, read exact live output ATA balance, and sweep 100% into 0x03 DepositMasp + CloseAccount.",
  };
}

// ---------------------------------------------------------------------------
// Optional Reference Adapter: Kamino Finance (`KLend` Direct CPI + `KVault` Planning)
// ---------------------------------------------------------------------------

function writeU64Le(v: bigint): Uint8Array {
  if (v < 0n || v > U64_MAX) throw new RangeError(`u64 out of range: ${v}`);
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(0, v, true);
  return out;
}

export interface KaminoActionPlan {
  kind: "kamino-lending-deposit" | "kamino-lending-withdraw" | "kamino-vault-deposit" | "kamino-vault-withdraw";
  executionLane: DefiExecutionLane;
  instructionsBuilt: boolean;
  programId: string;
  reserveOrVault: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  /** `escrowAuthPda` for `KLend` Direct Escrow CPI, or explicit `ephemeralSigner` for `KVault` planning metadata. */
  authority: string;
  /** Alias for `authority`. */
  escrowAuthorityPda: string;
}

export interface KaminoLendReserveAccounts {
  reserve: string;
  lendingMarket: string;
  lendingMarketAuthority: string;
  reserveLiquidityMint: string;
  reserveLiquiditySupply: string;
  reserveCollateralMint: string;
  collateralTokenProgram?: string;
  liquidityTokenProgram?: string;
}

export class KaminoPrivateClient {
  /** Live Mainnet Kamino Lending (`KLend`) program ID — `owner` is readonly, natively compatible with Audren Direct Escrow CPI (`0x05`/`0x0D`–`0x0E`). */
  static readonly KLEND_PROGRAM_ID = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD";
  /** Live Mainnet Kamino Vaults (`KVault`) program ID — `user` is `#[account(mut)]`, requires a disposable signer flow. */
  static readonly KVAULT_PROGRAM_ID = "KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd";
  /** `sha256("global:refresh_reserve")[..8]` from official Kamino `klend.json` IDL. */
  static readonly KLEND_REFRESH_RESERVE_DISC = new Uint8Array([2, 218, 138, 235, 79, 201, 25, 102]);
  /** `sha256("global:deposit_reserve_liquidity")[..8]` from official Kamino `klend.json` IDL. */
  static readonly KLEND_DEPOSIT_RESERVE_LIQUIDITY_DISC = new Uint8Array([169, 201, 30, 126, 6, 205, 102, 68]);
  /** `sha256("global:redeem_reserve_collateral")[..8]` from official Kamino `klend.json` IDL. */
  static readonly KLEND_REDEEM_RESERVE_COLLATERAL_DISC = new Uint8Array([234, 117, 181, 125, 185, 142, 220, 29]);

  readonly audrenProgramId: string;
  private readonly router: AudrenSwapRouter;

  constructor(audrenProgramId: string = DEFAULT_PROGRAM_ID) {
    this.audrenProgramId = audrenProgramId;
    this.router = new AudrenSwapRouter(audrenProgramId);
  }

  /**
   * Build the permissionless Kamino `KLend` `refreshReserve` instruction (exact 6-account IDL layout)
   * to prepend in TX 2 right before `ixSettleDefiEscrow` when executing a `KLend` Direct Escrow supply or redeem.
   * Unused oracle slots default to `KLEND_PROGRAM_ID` per Anchor `Option<Account>` convention.
   */
  buildRefreshReserveInstruction(params: {
    reserve: string;
    lendingMarket: string;
    pythOracle?: string;
    switchboardPriceOracle?: string;
    switchboardTwapOracle?: string;
    scopePrices?: string;
    remainingAccounts?: readonly AccountMeta[];
  }): SolanaInstruction {
    const pid = KaminoPrivateClient.KLEND_PROGRAM_ID;
    return {
      programId: pid,
      keys: [
        { pubkey: params.reserve, isSigner: false, isWritable: true },
        { pubkey: params.lendingMarket, isSigner: false, isWritable: false },
        { pubkey: params.pythOracle ?? pid, isSigner: false, isWritable: false },
        { pubkey: params.switchboardPriceOracle ?? pid, isSigner: false, isWritable: false },
        { pubkey: params.switchboardTwapOracle ?? pid, isSigner: false, isWritable: false },
        { pubkey: params.scopePrices ?? pid, isSigner: false, isWritable: false },
        ...(params.remainingAccounts ?? []),
      ],
      data: new Uint8Array(KaminoPrivateClient.KLEND_REFRESH_RESERVE_DISC),
    };
  }

  /**
   * Build the exact 12-account Kamino `KLend` `depositReserveLiquidity` instruction targeting
   * Audren's readonly `escrow_auth` PDA (`0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`).
   * Automatically promotes Token-2022 mints & escrow ATAs into `outerWritablePubkeys` so
   * `routerAccsHash` matches compiled `ixSettleDefiEscrow` account writability.
   * Note: prepend permissionless Kamino `refresh_reserve` in TX 2 right before `ixSettleDefiEscrow`.
   */
  buildDirectEscrowSupply(params: {
    epoch: number;
    nf1: Uint8Array;
    reserveAccounts: KaminoLendReserveAccounts;
    liquidityAmount: bigint;
    outerWritablePubkeys?: ReadonlySet<string>;
  }): ArbitraryEscrowCpiPlan {
    const escrow = this.router.deriveEscrowAuthority(params.epoch, params.nf1);
    const liqTok = params.reserveAccounts.liquidityTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const collTok = params.reserveAccounts.collateralTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const escSrcAta = associatedTokenAddress(escrow.address, params.reserveAccounts.reserveLiquidityMint, liqTok).address;
    const escDstAta = associatedTokenAddress(escrow.address, params.reserveAccounts.reserveCollateralMint, collTok).address;
    const data = new Uint8Array(16);
    data.set(KaminoPrivateClient.KLEND_DEPOSIT_RESERVE_LIQUIDITY_DISC, 0);
    data.set(writeU64Le(params.liquidityAmount), 8);

    const outerWritable = new Set<string>(params.outerWritablePubkeys ?? []);
    outerWritable.add(escSrcAta);
    outerWritable.add(escDstAta);
    if (liqTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.reserveLiquidityMint);
    if (collTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.reserveCollateralMint);

    const accounts: AccountMeta[] = [
      { pubkey: escrow.address, isSigner: false, isWritable: false }, // owner (readonly CPI signer!)
      { pubkey: params.reserveAccounts.reserve, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.lendingMarket, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.lendingMarketAuthority, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserveLiquidityMint, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserveLiquiditySupply, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.reserveCollateralMint, isSigner: false, isWritable: true },
      { pubkey: escSrcAta, isSigner: false, isWritable: true },
      { pubkey: escDstAta, isSigner: false, isWritable: true },
      { pubkey: collTok, isSigner: false, isWritable: false },
      { pubkey: liqTok, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_INSTRUCTIONS_ID, isSigner: false, isWritable: false },
    ];
    return planArbitraryEscrowCpi({
      audrenProgramId: this.audrenProgramId,
      epoch: params.epoch,
      nf1: params.nf1,
      targetProgramId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      routerIxData: data,
      remainingAccounts: accounts,
      outerWritablePubkeys: outerWritable,
    });
  }

  /**
   * Build the exact 12-account Kamino `KLend` `redeemReserveCollateral` instruction (`cToken -> underlying`)
   * targeting Audren's readonly `escrow_auth` PDA (`0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`).
   * Automatically promotes Token-2022 mints & escrow ATAs into `outerWritablePubkeys`.
   */
  buildDirectEscrowRedeem(params: {
    epoch: number;
    nf1: Uint8Array;
    reserveAccounts: KaminoLendReserveAccounts;
    collateralAmount: bigint;
    outerWritablePubkeys?: ReadonlySet<string>;
  }): ArbitraryEscrowCpiPlan {
    const escrow = this.router.deriveEscrowAuthority(params.epoch, params.nf1);
    const liqTok = params.reserveAccounts.liquidityTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const collTok = params.reserveAccounts.collateralTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const escSrcAta = associatedTokenAddress(escrow.address, params.reserveAccounts.reserveCollateralMint, collTok).address;
    const escDstAta = associatedTokenAddress(escrow.address, params.reserveAccounts.reserveLiquidityMint, liqTok).address;
    const data = new Uint8Array(16);
    data.set(KaminoPrivateClient.KLEND_REDEEM_RESERVE_COLLATERAL_DISC, 0);
    data.set(writeU64Le(params.collateralAmount), 8);

    const outerWritable = new Set<string>(params.outerWritablePubkeys ?? []);
    outerWritable.add(escSrcAta);
    outerWritable.add(escDstAta);
    if (liqTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.reserveLiquidityMint);
    if (collTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.reserveCollateralMint);

    const accounts: AccountMeta[] = [
      { pubkey: escrow.address, isSigner: false, isWritable: false }, // owner (readonly CPI signer!)
      { pubkey: params.reserveAccounts.lendingMarket, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserve, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.lendingMarketAuthority, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserveLiquidityMint, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserveCollateralMint, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.reserveLiquiditySupply, isSigner: false, isWritable: true },
      { pubkey: escSrcAta, isSigner: false, isWritable: true },
      { pubkey: escDstAta, isSigner: false, isWritable: true },
      { pubkey: collTok, isSigner: false, isWritable: false },
      { pubkey: liqTok, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_INSTRUCTIONS_ID, isSigner: false, isWritable: false },
    ];
    return planArbitraryEscrowCpi({
      audrenProgramId: this.audrenProgramId,
      epoch: params.epoch,
      nf1: params.nf1,
      targetProgramId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      routerIxData: data,
      remainingAccounts: accounts,
      outerWritablePubkeys: outerWritable,
    });
  }

  /** Planning metadata for Kamino Vaults (`KVault`); pair with Kamino's vault SDK instructions signed by `ephemeralSigner`. */
  planPrivateVaultDeposit(params: {
    epoch: number;
    nf1: Uint8Array;
    vaultAddress: string;
    depositMint: string;
    shareMint: string;
    amount: bigint;
    minSharesOut: bigint;
    /** Required outer disposable signer (a PDA cannot sign a top-level `KVault` transaction). */
    ephemeralSigner: string;
  }): KaminoActionPlan {
    if (!params.ephemeralSigner?.trim()) {
      throw new Error("Kamino KVault deposit requires an explicit ephemeralSigner (a PDA cannot sign #[account(mut)] pub user)");
    }
    return {
      kind: "kamino-vault-deposit",
      executionLane: "ephemeral-signer",
      instructionsBuilt: false,
      programId: KaminoPrivateClient.KVAULT_PROGRAM_ID,
      reserveOrVault: params.vaultAddress,
      inputMint: params.depositMint,
      outputMint: params.shareMint,
      amountIn: params.amount,
      minOut: params.minSharesOut,
      authority: params.ephemeralSigner,
      escrowAuthorityPda: params.ephemeralSigner,
    };
  }

  /** Planning metadata for Kamino Vaults (`KVault`) withdraw; pair with Kamino's vault SDK instructions signed by `ephemeralSigner`. */
  planPrivateVaultWithdraw(params: {
    epoch: number;
    nf1: Uint8Array;
    vaultAddress: string;
    shareMint: string;
    withdrawMint: string;
    sharesAmount: bigint;
    minUnderlyingOut: bigint;
    /** Required outer disposable signer. */
    ephemeralSigner: string;
  }): KaminoActionPlan {
    if (!params.ephemeralSigner?.trim()) {
      throw new Error("Kamino KVault withdraw requires an explicit ephemeralSigner (a PDA cannot sign #[account(mut)] pub user)");
    }
    return {
      kind: "kamino-vault-withdraw",
      executionLane: "ephemeral-signer",
      instructionsBuilt: false,
      programId: KaminoPrivateClient.KVAULT_PROGRAM_ID,
      reserveOrVault: params.vaultAddress,
      inputMint: params.shareMint,
      outputMint: params.withdrawMint,
      amountIn: params.sharesAmount,
      minOut: params.minUnderlyingOut,
      authority: params.ephemeralSigner,
      escrowAuthorityPda: params.ephemeralSigner,
    };
  }

  planPrivateLendingSupply(params: {
    epoch: number;
    nf1: Uint8Array;
    reserveAddress: string;
    liquidityMint: string;
    collateralMint: string;
    amount: bigint;
    minCollateralOut: bigint;
  }): KaminoActionPlan {
    const escrow = this.router.deriveEscrowAuthority(params.epoch, params.nf1).address;
    return {
      kind: "kamino-lending-deposit",
      executionLane: "direct-escrow-cpi",
      instructionsBuilt: false,
      programId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      reserveOrVault: params.reserveAddress,
      inputMint: params.liquidityMint,
      outputMint: params.collateralMint,
      amountIn: params.amount,
      minOut: params.minCollateralOut,
      authority: escrow,
      escrowAuthorityPda: escrow,
    };
  }

  planPrivateLendingRedeem(params: {
    epoch: number;
    nf1: Uint8Array;
    reserveAddress: string;
    collateralMint: string;
    liquidityMint: string;
    collateralAmount: bigint;
    minLiquidityOut: bigint;
  }): KaminoActionPlan {
    const escrow = this.router.deriveEscrowAuthority(params.epoch, params.nf1).address;
    return {
      kind: "kamino-lending-withdraw",
      executionLane: "direct-escrow-cpi",
      instructionsBuilt: false,
      programId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      reserveOrVault: params.reserveAddress,
      inputMint: params.collateralMint,
      outputMint: params.liquidityMint,
      amountIn: params.collateralAmount,
      minOut: params.minLiquidityOut,
      authority: escrow,
      escrowAuthorityPda: escrow,
    };
  }
}

// ---------------------------------------------------------------------------
// Optional Reference Adapter: Jupiter Lend Earn (`jup3YeL…` — `jlUSDC`, `jlWSOL`, …)
// ---------------------------------------------------------------------------

export interface JupiterLendEarnToken {
  symbol: string;
  name: string;
  /** Receipt/share token mint (e.g. `jlUSDC` = `9BEcn9aPEmhSPbPQeFGjidRiEKki46fVQDyPpSQXPA2D`). */
  shareMint: string;
  /** Underlying SPL asset mint (e.g. USDC). */
  assetMint: string;
  decimals: number;
  /** `true` only for share mints pinned in this SDK; every other row is API-supplied and unverified. */
  verified: boolean;
}

/** Share mints this SDK pins, with the label and underlying asset each one is shown under. */
const JUPITER_LEND_PINNED_SHARES: ReadonlyMap<string, { symbol: string; name: string; assetMint: string; decimals: number }> = new Map([
  ["9BEcn9aPEmhSPbPQeFGjidRiEKki46fVQDyPpSQXPA2D", { symbol: "jlUSDC", name: "Jupiter Lend USDC", assetMint: USDC_MINT, decimals: 6 }],
  ["2uQsyo1fXXQkDtcpXnLofWy88PxcvnfH2L8FPSE62FVU", { symbol: "jlWSOL", name: "Jupiter Lend WSOL", assetMint: WSOL_MINT, decimals: 9 }],
]);
const JUPITER_LEND_PINNED_LABELS: ReadonlySet<string> = new Set(
  Array.from(JUPITER_LEND_PINNED_SHARES.values()).flatMap((p) => [foldTokenLabel(p.symbol), foldTokenLabel(p.name)]),
);

export interface JupiterLendActionPlan extends EphemeralSignerDefiPlan {
  kind: "jupiter-lend-earn-deposit" | "jupiter-lend-earn-redeem";
  shareMint: string;
  assetMint: string;
}

function bytesPrefixEq(buf: Uint8Array, prefix: Uint8Array): boolean {
  if (buf.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (buf[i] !== prefix[i]) return false;
  }
  return true;
}

export class JupiterLendPrivateClient {
  /** Live Mainnet Jupiter Lend Earn (`jl*` shares) program ID. */
  static readonly EARN_PROGRAM_ID = "jup3YeL8QhtSx1e253b2FDvsMNC87fDrgQZivbrndc9";
  /** Live Mainnet Jupiter Lend Liquidity layer program ID. */
  static readonly LIQUIDITY_PROGRAM_ID = "jupeiUmn818Jg1ekPURTpr4mFo29p46vygyykFJ3wZC";
  /** Live Mainnet Jupiter Lend Borrow (`VaultT1`) program ID. */
  static readonly BORROW_PROGRAM_ID = "jupr81YtYssSyPt8jbnGuiWon5f6x9TcDEFxYe3Bdzi";
  /** `sha256("global:deposit")[..8]` from `jup-ag/jupiter-lend` `lending.json`. */
  static readonly EARN_DEPOSIT_DISC = new Uint8Array([242, 35, 198, 137, 82, 225, 242, 182]);
  /** `sha256("global:redeem")[..8]` from `jup-ag/jupiter-lend` `lending.json`. */
  static readonly EARN_REDEEM_DISC = new Uint8Array([184, 12, 86, 149, 70, 196, 97, 225]);
  /** Canonical Mainnet `jlUSDC` share mint (underlying: USDC). */
  static readonly JL_USDC_SHARE_MINT = "9BEcn9aPEmhSPbPQeFGjidRiEKki46fVQDyPpSQXPA2D";
  /** Canonical Mainnet `jlWSOL` share mint (underlying: WSOL). */
  static readonly JL_WSOL_SHARE_MINT = "2uQsyo1fXXQkDtcpXnLofWy88PxcvnfH2L8FPSE62FVU";

  readonly audrenProgramId: string;
  private readonly apiKey: string;
  private readonly apiUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(
    audrenProgramId: string = DEFAULT_PROGRAM_ID,
    opts: { apiKey?: string; apiUrl?: string; fetch?: typeof fetch } = {},
  ) {
    this.audrenProgramId = audrenProgramId;
    this.apiKey = opts.apiKey?.trim() ?? "";
    const def = this.apiKey ? "https://api.jup.ag/lend/v1" : "https://lite-api.jup.ag/lend/v1";
    this.apiUrl = validateBaseUrl(opts.apiUrl?.trim() || def, "Jupiter Lend");
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private headers(): Record<string, string> {
    return {
      accept: "application/json",
      "content-type": "application/json",
      ...(this.apiKey ? { "x-api-key": this.apiKey } : {}),
    };
  }

  /** Fetch live Jupiter Lend Earn vaults (`jlUSDC`, `jlWSOL`, `jlUSDT`, etc.). */
  async fetchEarnTokens(opts?: { timeoutMs?: number; signal?: AbortSignal }): Promise<JupiterLendEarnToken[]> {
    const res = await safeFetch(
      this.fetchImpl,
      `${this.apiUrl}/earn/tokens`,
      { headers: this.headers(), timeoutMs: opts?.timeoutMs, signal: opts?.signal },
      "Jupiter Lend",
    );
    if (!res.ok) {
      throw new Error(`Jupiter Lend earn/tokens HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
    }
    const rows = (await res.json()) as unknown;
    if (!Array.isArray(rows)) throw new Error("Jupiter Lend earn/tokens returned non-array JSON");
    const out: JupiterLendEarnToken[] = [];
    const seenShareMints = new Set<string>();
    for (const r of rows.slice(0, 512)) {
      if (!isPlainObject(r)) continue;
      // A row is kept only if both mints are real addresses and decimals are stated: nothing is guessed.
      const shareMint = r.address;
      const assetMint = r.assetAddress;
      if (!isPubkeyString(shareMint) || !isPubkeyString(assetMint)) continue;
      if (typeof r.decimals !== "number" || !Number.isInteger(r.decimals) || r.decimals < 0 || r.decimals > 18) continue;
      if (seenShareMints.has(shareMint)) continue;
      const pinned = JUPITER_LEND_PINNED_SHARES.get(shareMint);
      if (pinned) {
        // A pinned share mint is shown under the pinned label and decimals, and only for its real underlying asset.
        if (assetMint !== pinned.assetMint || r.decimals !== pinned.decimals) continue;
        seenShareMints.add(shareMint);
        out.push({ symbol: pinned.symbol, name: pinned.name, shareMint, assetMint, decimals: pinned.decimals, verified: true });
        continue;
      }
      // Any other row's label is text the API supplied: it goes through the same rule as mint
      // metadata, and may not reuse a pinned share label either.
      const label = resolveTokenLabel({
        mint: shareMint,
        cluster: "mainnet-beta",
        embeddedSymbol: sanitizeRemoteText(r.symbol, 16),
        embeddedName: sanitizeRemoteText(r.name, 48),
      });
      const reusesPinned =
        JUPITER_LEND_PINNED_LABELS.has(foldTokenLabel(label.symbol)) || JUPITER_LEND_PINNED_LABELS.has(foldTokenLabel(label.name));
      const short = shortMintLabel(shareMint);
      seenShareMints.add(shareMint);
      out.push({
        symbol: reusesPinned ? short : label.symbol,
        name: reusesPinned ? `Unverified token ${short}` : label.name,
        shareMint,
        assetMint,
        decimals: r.decimals,
        verified: false,
      });
    }
    return out;
  }

  /**
   * Fetch and STRICTLY validate Jupiter Lend Earn instructions:
   * - Rejects ALL SystemProgram, SPL Token, Token-2022, and unrecognized program instructions
   *   so a compromised upstream cannot smuggle `System.Transfer` or `Token.Approve` signed by the burner!
   * - Permits ONLY ComputeBudget, ATA `CreateIdempotent` (`data = [1]`) with `payer === owner === ephemeralSigner`,
   *   and the canonical Earn instruction matching the exact expected Anchor discriminator and signer ATAs!
   */
  private async fetchEarnInstructions(params: {
    endpoint: "deposit-instructions" | "redeem-instructions";
    body: Record<string, string>;
    ephemeralSigner: string;
    expectedDisc: Uint8Array;
    expectedAmount: bigint;
    expectedSrcAta: string;
    expectedDstAta: string;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<SolanaInstruction[]> {
    const res = await safeFetch(
      this.fetchImpl,
      `${this.apiUrl}/earn/${params.endpoint}`,
      {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify(params.body),
        timeoutMs: params.timeoutMs,
        signal: params.signal,
      },
      "Jupiter Lend",
    );
    if (!res.ok) {
      throw new Error(`Jupiter Lend ${params.endpoint} HTTP ${res.status}: ${sanitizeRemoteText(await res.text().catch(() => ""), 200)}`);
    }
    const payload = (await res.json()) as Record<string, unknown>;
    if (!isPlainObject(payload) || !Array.isArray(payload.instructions) || payload.instructions.length === 0) {
      throw new Error(`Jupiter Lend ${params.endpoint} returned empty instructions`);
    }
    const ixs: SolanaInstruction[] = [];
    let earnIxCount = 0;
    for (const rawIx of payload.instructions) {
      if (!isValidWireIx(rawIx)) throw new Error(`Jupiter Lend ${params.endpoint} returned malformed instruction`);
      assertOnlyAuthoritySigns(rawIx, params.ephemeralSigner, "Jupiter Lend");
      const solIx = wireIxToSolanaIx(rawIx);
      if (solIx.programId === COMPUTE_BUDGET_PROGRAM_ID) {
        assertSafeComputeBudgetIx(solIx, `Jupiter Lend ${params.endpoint}`);
        ixs.push(solIx);
        continue;
      }
      if (solIx.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
        const isCreateIdempotent = solIx.data.length === 1 && solIx.data[0] === 1;
        const payerOk = solIx.keys[0]?.pubkey === params.ephemeralSigner;
        const ownerOk = solIx.keys[2]?.pubkey === params.ephemeralSigner;
        if (!isCreateIdempotent || !payerOk || !ownerOk || solIx.keys.length < 6) {
          throw new Error(`Jupiter Lend ${params.endpoint} returned unsafe ATA instruction (only CreateIdempotent for ephemeralSigner allowed)`);
        }
        ixs.push(solIx);
        continue;
      }
      if (solIx.programId === JupiterLendPrivateClient.EARN_PROGRAM_ID) {
        if (!bytesPrefixEq(solIx.data, params.expectedDisc)) {
          throw new Error(`Jupiter Lend ${params.endpoint} returned unexpected Earn discriminator`);
        }
        if (solIx.data.length < 16) {
          throw new Error(`Jupiter Lend ${params.endpoint} Earn instruction data too short (${solIx.data.length} B)`);
        }
        const wireAmount = new DataView(solIx.data.buffer, solIx.data.byteOffset, solIx.data.byteLength).getBigUint64(8, true);
        if (wireAmount !== params.expectedAmount) {
          throw new Error(
            `Jupiter Lend ${params.endpoint} Earn amount mismatch: wire=${wireAmount} != expected=${params.expectedAmount}`,
          );
        }
        if (
          solIx.keys.length < 3 ||
          solIx.keys[0]?.pubkey !== params.ephemeralSigner ||
          solIx.keys[1]?.pubkey !== params.expectedSrcAta ||
          solIx.keys[2]?.pubkey !== params.expectedDstAta
        ) {
          throw new Error(
            `Jupiter Lend ${params.endpoint} Earn accounts do not match ephemeralSigner and its canonical source/destination ATAs`,
          );
        }
        earnIxCount += 1;
        ixs.push(solIx);
        continue;
      }
      throw new Error(
        `Jupiter Lend ${params.endpoint} returned disallowed program ${solIx.programId} (only Earn, ComputeBudget, and signer-owned ATA CreateIdempotent are permitted)`,
      );
    }
    if (earnIxCount !== 1) {
      throw new Error(`Jupiter Lend ${params.endpoint} expected exactly 1 canonical Earn instruction (got ${earnIxCount})`);
    }
    return ixs;
  }

  /**
   * Fetch strictly validated Jupiter Lend Earn **deposit** instructions (`USDC -> jlUSDC`)
   * targeting a seed-derived disposable `ephemeralSigner`. After executing Step A, read the exact
   * live `jl*` ATA balance and sweep 100% into Audren `0x03 DepositMasp` + `CloseAccount` in Step B.
   */
  async fetchPrivateEarnDeposit(params: {
    assetMint: string;
    shareMint: string;
    amount: bigint;
    minSharesOut: bigint;
    ephemeralSigner: string;
    assetTokenProgram?: string;
    shareTokenProgram?: string;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<JupiterLendActionPlan> {
    if (!params.ephemeralSigner?.trim()) throw new Error("ephemeralSigner pubkey is required");
    if (params.amount <= 0n || params.amount > U64_MAX) throw new RangeError("amount must be in 1..=u64::MAX");
    const srcAta = associatedTokenAddress(
      params.ephemeralSigner,
      params.assetMint,
      params.assetTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
    ).address;
    const dstAta = associatedTokenAddress(
      params.ephemeralSigner,
      params.shareMint,
      params.shareTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
    ).address;
    const instructions = await this.fetchEarnInstructions({
      endpoint: "deposit-instructions",
      body: {
        asset: params.assetMint,
        signer: params.ephemeralSigner,
        amount: params.amount.toString(),
      },
      ephemeralSigner: params.ephemeralSigner,
      expectedDisc: JupiterLendPrivateClient.EARN_DEPOSIT_DISC,
      expectedAmount: params.amount,
      expectedSrcAta: srcAta,
      expectedDstAta: dstAta,
      timeoutMs: params.timeoutMs,
      signal: params.signal,
    });
    return {
      ...planEphemeralSignerDefi({
        protocolName: "Jupiter Lend Earn",
        targetProgramId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
        ephemeralSigner: params.ephemeralSigner,
        inputMint: params.assetMint,
        outputMint: params.shareMint,
        amountIn: params.amount,
        minOut: params.minSharesOut,
        instructions,
        reason:
          "Jupiter Lend Earn deposit declares #[account(mut)] pub signer and mints variable shares; execute Step A from a seed-derived disposable signer, read exact live jl* balance, and sweep 100% into 0x03 DepositMasp + CloseAccount in Step B.",
      }),
      kind: "jupiter-lend-earn-deposit",
      shareMint: params.shareMint,
      assetMint: params.assetMint,
    };
  }

  /**
   * Fetch strictly validated Jupiter Lend Earn **redeem** instructions (`jlUSDC -> USDC`)
   * targeting a seed-derived disposable `ephemeralSigner`. After Step A, read the exact live
   * underlying ATA balance and sweep 100% back into Audren `0x03 DepositMasp` + `CloseAccount`.
   */
  async fetchPrivateEarnRedeem(params: {
    assetMint: string;
    shareMint: string;
    shares: bigint;
    minAssetOut: bigint;
    ephemeralSigner: string;
    assetTokenProgram?: string;
    shareTokenProgram?: string;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<JupiterLendActionPlan> {
    if (!params.ephemeralSigner?.trim()) throw new Error("ephemeralSigner pubkey is required");
    if (params.shares <= 0n || params.shares > U64_MAX) throw new RangeError("shares must be in 1..=u64::MAX");
    const srcAta = associatedTokenAddress(
      params.ephemeralSigner,
      params.shareMint,
      params.shareTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
    ).address;
    const dstAta = associatedTokenAddress(
      params.ephemeralSigner,
      params.assetMint,
      params.assetTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
    ).address;
    const instructions = await this.fetchEarnInstructions({
      endpoint: "redeem-instructions",
      body: {
        asset: params.assetMint,
        signer: params.ephemeralSigner,
        shares: params.shares.toString(),
      },
      ephemeralSigner: params.ephemeralSigner,
      expectedDisc: JupiterLendPrivateClient.EARN_REDEEM_DISC,
      expectedAmount: params.shares,
      expectedSrcAta: srcAta,
      expectedDstAta: dstAta,
      timeoutMs: params.timeoutMs,
      signal: params.signal,
    });
    return {
      ...planEphemeralSignerDefi({
        protocolName: "Jupiter Lend Earn",
        targetProgramId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
        ephemeralSigner: params.ephemeralSigner,
        inputMint: params.shareMint,
        outputMint: params.assetMint,
        amountIn: params.shares,
        minOut: params.minAssetOut,
        instructions,
        reason:
          "Jupiter Lend Earn redeem declares #[account(mut)] pub signer and returns variable underlying; execute Step A from a seed-derived disposable signer, read exact live underlying balance, and sweep 100% into 0x03 DepositMasp + CloseAccount in Step B.",
      }),
      kind: "jupiter-lend-earn-redeem",
      shareMint: params.shareMint,
      assetMint: params.assetMint,
    };
  }
}
