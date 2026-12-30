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
 *    with `~1.3M CU` free, or `0x12 CardSwap`) when the target program accepts a readonly
 *    `escrow_auth` signer (all major DEX aggregators, Kamino `KLend`, and custom AMMs/routers).
 * 2. **Disposable Ephemeral Signer (2-step sweep for variable output)** (`0x04 SpendMasp` to a
 *    seed-derived disposable burner -> TX A executes the target protocol -> client reads exact
 *    live burner ATA balance -> TX B runs `[optional ixRegisterAssetVault + 0x03 DepositMasp(exact)
 *    + CloseAccount(burner ATAs)]`) when the target protocol's Anchor IDL requires
 *    `#[account(mut)] pub signer: Signer` (e.g. Jupiter Lend Earn `jup3YeL…`, Kamino `KVault`).
 */

import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  DEFAULT_PROGRAM_ID,
  JUPITER_CPI_EXCLUDED_DEXES,
  MAX_ROUTER_ACCOUNTS,
  RESERVED_ACCOUNT_KEYS,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
} from "./constants.js";
import { fetchBounded, sanitizeRemoteText } from "./http.js";
import { hashRouterSpec, ixSettleDefiEscrow } from "./instructions.js";
import { isNotCreated, tokenBalance } from "./internal.js";
import {
  assetVaultPda,
  associatedTokenAddress,
  base58Encode,
  bytesEqual,
  cardAtaPda,
  checkpointRingPda,
  concatBytes,
  defiTicketPda,
  deriveAssetId,
  escrowAuthPda,
  findProgramAddress,
  imtShardOf,
  imtShardPda,
  isPubkeyString,
  maspPoolPda,
  poolConfigPda,
  pubkeyBytes,
  rootHistPda,
  sha256Slices,
  u64le,
  U64_MAX,
  utf8,
  vaultAtaPda,
  vaultAuthPda,
  type AssetRef,
  type PdaResult,
} from "./pda.js";
import type { AssetIdKb } from "./poseidon2.js";
import {
  computeGrossForToken2022Net,
  computeToken2022TransferFee,
  foldTokenLabel,
  parseMintAccountData,
  resolveTokenLabel,
  shortMintLabel,
  USDT_MINT_MAINNET,
} from "./tokens.js";
import {
  SOLANA_TX_V1_MAX_ACCOUNTS,
  SOLANA_TX_V1_MAX_SIZE,
  base64ToBytes,
  buildCreateAtaIdempotentIx,
  bytesToBase64,
  compileV1Message,
  createEd25519Signer,
  serializeV1Transaction,
  type AccountMeta,
  type CompiledV1Message,
  type Ed25519Signer,
  type SolanaInstruction,
  type SolanaRpcClient,
} from "./solana-tx.js";
import { findAsset, type ParsedAssetVault } from "./trees.js";
import { describeTransactionError } from "./tx-error.js";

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

const WRAPPER_PROGRAM_IDS = new Set<string>([
  COMPUTE_BUDGET_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
]);

const COMMON_BRIDGE_MINTS = [WSOL_MINT, USDC_MINT, USDT_MINT_MAINNET];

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

/** bloXroute venues that introspect instructions sysvar, reject PDA CPI callers, or want the user account writable. */
export const BLOXROUTE_CPI_EXCLUDED_DEXES: readonly string[] = [
  "Kipseli",
  "Manifest",
  "BisonFi",
  "GoonFi",
  "SolFiV2",
  "Scorch",
  "TesseraV",
];

export function normalizeAggregatorId(venue: AggregatorSelection): string {
  const v = venue.trim().toLowerCase();
  return v === "blox" ? "bloxroute" : v;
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
  /** True when the provider builds the route for one address already at quote time (Titan, OKX, bloXroute). */
  quoteRequiresUserPubkey: boolean;
  /**
   * True when the adapter never tells its provider `userAuthority`: it asks with a throwaway address and moves the
   * route to `userAuthority` itself. All built-in adapters do. When an adapter does not say so, `planPrivateSwap`
   * assumes that its provider learns the escrow address, and reports it in `escrowAddressSharedWith`: that provider can
   * tell which swap on chain it quoted.
   */
  keepsUserAuthorityPrivate?: boolean;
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
  /**
   * Percentage points as a decimal string (`"1.25"` means `1.25%`), or `"unknown"` when the provider reported none.
   * `"unknown"` is not zero: show it as not reported. A positive number is a loss, as Jupiter and DFlow state it. OKX
   * states a loss as negative, so its sign is turned around; bloXroute and Titan do not document theirs.
   */
  priceImpactPct: string;
  routePlan: Array<{ swapInfo: SwapRouteLegSummary; percent?: number }>;
  contextSlot: number | null;
  latencyMs: number;
  rawQuote: Record<string, unknown>;
}

export interface NormalizedSwapRoutePlan extends SwapRoutePlan {
  quotedOutAmount: bigint;
  effectiveMinOut: bigint;
  /** Percentage points as a decimal string (`"1.25"` means `1.25%`), or `"unknown"` when the provider reported none. */
  priceImpactPct: string;
  setupInstructions: SolanaInstruction[];
  cleanupInstruction?: SolanaInstruction;
  addressLookupTableAddresses: string[];
  /** Token accounts of the escrow for intermediate mints. The route needs them to exist, so create them before it settles. */
  intermediateEscrowAtas: RequiredEscrowAta[];
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
}

export interface SwapAdapterQuoteRequest {
  inputMint: string;
  outputMint: string;
  amount: bigint;
  slippageBps: number;
  /** The address that holds the input: the swap's escrow, or a Spending Card. The built-in adapters never send it to their provider. */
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
  /**
   * Further accounts that the transaction marks writable outside the route. The swap's own token accounts, and a
   * Token-2022 mint among its two mints, are always included. A custom adapter passes this set, which then has them,
   * to `normalizeRouterAccountsForHash`.
   */
  outerWritablePubkeys?: ReadonlySet<string>;
  /** The card's address, the same as `userAuthority`, when the route is for `0x12 CardSwap`. Needs `dstAta`, which implies it. */
  demoteCardPda?: string;
  /** The card's own token account. Defaults to `cardAtaPda` of the Audren program. */
  cardAta?: string;
  /** The token account a card's swap pays into, as in `ixCardSwap`. Audren refuses one that belongs to the card (`7125`). */
  dstAta?: string;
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
  /** Set when this quote promises more than two other aggregators, which agree with each other, expect. It is ranked last. */
  warning?: string;
}

/** Everything about a planned swap that the ticket holds, under the names the instruction builders use. */
export interface PrivateSwapTerms {
  programId: string;
  epoch: number;
  nf1: Uint8Array;
  escrowSalt: Uint8Array;
  srcAssetId: AssetIdKb;
  srcMint: string;
  srcTokProg: string;
  srcVault: string;
  escrowSrcAta: string;
  dstAssetId: AssetIdKb;
  dstMint: string;
  dstTokProg: string;
  dstVault: string;
  escrowDstAta: string;
  /** What leaves the vault: the `amount` the swap was planned for. */
  swapInAmount: bigint;
  minOut: bigint;
  /** Input that the route does not use comes back as a private note. */
  refundLeftover: true;
  nRouter: number;
  routerProg: string;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  dstDepositAttester?: string;
  srcDepositAttester?: string;
}

/** What `planPrivateSwap` reads from Solana. `SolanaRpcClient` provides it. */
export type SwapPlanRpc = Pick<SolanaRpcClient, "call" | "getAccountInfo" | "getMultipleAccountsRich">;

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
  /** The only programs a route may use. Binds every adapter, custom ones included. */
  allowedRouterPrograms?: readonly string[];
  /**
   * Without a list: `true` accepts any router program from any adapter, `false` only `AUDREN_KNOWN_SWAP_ROUTERS`.
   * When neither option is set, built-in adapters accept their own routers only and custom adapters any program.
   */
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

/** An address for a message. Text that is no address came from outside and is never repeated. */
function shownKey(value: unknown): string {
  return isPubkeyString(value) ? value : "(not a valid address)";
}

/** Longest label or code taken over from an aggregator. */
const REMOTE_LABEL_MAX_CHARS = 64;

function shownLabel(value: unknown, fallback = "unnamed"): string {
  return sanitizeRemoteText(value, REMOTE_LABEL_MAX_CHARS) || fallback;
}

/** An error for a list of failures or a candidate's diagnosis. Adapters may put provider text in it. */
function shownError(err: unknown): string {
  return sanitizeRemoteText(err instanceof Error ? err.message : String(err), 400) || "failed";
}

/** The JSON body of an aggregator response. The parser's own message would quote the body, so it is replaced. */
async function readJson(res: Response, providerLabel: string, parse: (text: string) => unknown = JSON.parse): Promise<unknown> {
  const text = await res.text();
  try {
    return parse(text);
  } catch {
    throw new Error(`${providerLabel} returned a non-JSON body (HTTP ${res.status})`);
  }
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

/** What `priceImpactPct` says when the provider reported no number. Never `"0"`, which would read as "no impact". */
const PRICE_IMPACT_UNKNOWN = "unknown";

/**
 * The first of `values` that states a number, in percentage points. `scale` is 100 for providers that state a fraction and
 * -1 for those that state a loss as negative. bloXroute may wrap the number in `{ percent, infinity }`.
 */
function readPriceImpactPct(values: readonly unknown[], scale = 1): string {
  for (const value of values) {
    const wrapped = value as { percent?: unknown; infinity?: unknown } | null | undefined;
    const raw = typeof value === "object" && (wrapped?.infinity ?? "INF_NOT") === "INF_NOT" ? wrapped?.percent : value;
    const n = typeof raw === "number" ? raw : typeof raw === "string" && raw.trim() !== "" ? Number(raw) : Number.NaN;
    if (Number.isFinite(n)) return Number((n * scale).toFixed(6)).toString();
  }
  return PRICE_IMPACT_UNKNOWN;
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
    throw new Error(`${providerLabel} returned an invalid minimum output threshold`);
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

/** Most instructions, and accounts of one instruction, that any Solana transaction can carry. */
const MAX_WIRE_INSTRUCTIONS = 64;
const MAX_WIRE_ACCOUNTS = 255;

/** Every address must be one: later checks compare and derive addresses and name them in messages. */
function isValidWireIx(v: unknown): v is RawWireIx {
  if (!isPlainObject(v)) return false;
  if (!isPubkeyString(v.programId)) return false;
  if (typeof v.data !== "string") return false;
  if (!Array.isArray(v.accounts) || v.accounts.length > MAX_WIRE_ACCOUNTS) return false;
  return v.accounts.every((a) => isPlainObject(a) && isPubkeyString(a.pubkey));
}

/** A list of instructions from an aggregator. One that is malformed refuses the route: leaving it out would change what the route does. */
function readWireIxs(raw: unknown, providerLabel: string): RawWireIx[] {
  if (!Array.isArray(raw)) return [];
  if (raw.length > MAX_WIRE_INSTRUCTIONS || !raw.every(isValidWireIx)) {
    throw new Error(`${providerLabel} returned a malformed instruction list`);
  }
  return raw;
}

/** The seed of the per-user account in Pump's programs, the one account derived from the user that swaps are known to list. */
const USER_VOLUME_SEED = utf8("user_volume_accumulator");

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  for (let at = haystack.indexOf(needle[0]!); at >= 0 && at + needle.length <= haystack.length; at = haystack.indexOf(needle[0]!, at + 1)) {
    if (needle.every((b, i) => haystack[at + i] === b)) return true;
  }
  return false;
}

/**
 * The address an aggregator is asked with instead of the escrow, so that it cannot tell which swap on chain it quoted.
 * It is derived like an escrow address, from random bytes: it belongs to no note, and nobody holds a key for it.
 */
function throwawayRouteUser(): string {
  return escrowAuthPda(DEFAULT_PROGRAM_ID, 0, crypto.getRandomValues(new Uint8Array(32)), crypto.getRandomValues(new Uint8Array(32))).address;
}

/**
 * Which of the `listed` accounts belong to the user `from`, and what they are for `to`: the address itself, Pump's
 * per-user accounts, and the associated token accounts of both.
 */
function userAccountMoves(listed: ReadonlySet<string>, from: string, to: string, mints: readonly string[]): Map<string, string> {
  const owners = new Map<string, string>([[from, to]]);
  const volumeAccount = (user: string, program: string): string => findProgramAddress([USER_VOLUME_SEED, pubkeyBytes(user)], program).address;
  for (const program of listed) {
    const own = volumeAccount(from, program);
    if (listed.has(own)) owners.set(own, volumeAccount(to, program));
  }
  const moves = new Map(owners);
  for (const mint of new Set([...mints, ...COMMON_BRIDGE_MINTS, ...listed])) {
    for (const tokenProgram of [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
      for (const [owner, newOwner] of owners) {
        const ata = associatedTokenAddress(owner, mint, tokenProgram).address;
        if (listed.has(ata)) moves.set(ata, associatedTokenAddress(newOwner, mint, tokenProgram).address);
      }
    }
  }
  return moves;
}

/**
 * Moves a route that was built for `from` to `to`. Every check of the route then runs on the result.
 *
 * Refused when instruction data contains one of the moved addresses, since its meaning there is unknown. An account
 * derived from `from` in a way that `userAccountMoves` does not know is an address like any other here; its program
 * would refuse it at settlement. The test run of `planPrivateSwap` finds that before anything is locked.
 */
function rebindRoute(
  ixs: readonly RawWireIx[],
  from: string,
  to: string,
  mints: readonly string[],
  providerLabel: string,
): RawWireIx[] {
  if (from === to) return [...ixs];
  const listed = new Set(ixs.flatMap((ix) => ix.accounts.map((a) => a.pubkey)));
  // Each listed account costs a few address derivations, so the untrusted list is bounded first.
  if (listed.size > 2 * MAX_ROUTER_ACCOUNTS) {
    throw new Error(`${providerLabel} route uses ${listed.size} accounts (max ${MAX_ROUTER_ACCOUNTS})`);
  }
  const moves = userAccountMoves(listed, from, to, mints);
  const needles = [...moves.keys()].map((key) => pubkeyBytes(key));
  const namesUser = (data: Uint8Array): boolean => needles.some((needle) => containsBytes(data, needle));
  if (ixs.some((ix) => namesUser(base64ToBytes(ix.data)))) {
    throw new Error(
      `${providerLabel} built a route that only works for the temporary address it was asked with. Nothing was sent and your funds have not moved. Choose another aggregator`,
    );
  }
  return ixs.map((ix) => ({
    ...ix,
    accounts: ix.accounts.map((a) => ({ ...a, pubkey: moves.get(a.pubkey) ?? a.pubkey })),
  }));
}

/** The mints a quote and its setup instructions name besides the input and output: where the route may stop over. */
function stopoverMints(quote: NormalizedSwapQuote, setupInstructions: readonly SolanaInstruction[] = []): string[] {
  const mints = new Set<string>();
  for (const leg of quote.routePlan ?? []) {
    for (const mint of [leg?.swapInfo?.inputMint, leg?.swapInfo?.outputMint]) if (isPubkeyString(mint)) mints.add(mint);
  }
  for (const ix of setupInstructions) {
    const mint = ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID ? ix.keys[3]?.pubkey : undefined;
    if (mint !== undefined) mints.add(mint);
  }
  mints.delete(quote.inputMint);
  mints.delete(quote.outputMint);
  if (mints.size > MAX_ROUTER_ACCOUNTS) throw new Error(`the route names more than ${MAX_ROUTER_ACCOUNTS} mints`);
  return [...mints];
}

const routeMints = (quote: NormalizedSwapQuote): string[] => [quote.inputMint, quote.outputMint, ...stopoverMints(quote)];

/** `rebindRoute` for the providers that build the route at quote time: the quote carries the address it was built for. */
function rebindQuotedRoute(ixs: readonly RawWireIx[], req: SwapAdapterInstructionsRequest, providerLabel: string): RawWireIx[] {
  const builtFor = req.quote.rawQuote.escrowPubkey ?? req.userAuthority;
  if (!isPubkeyString(builtFor)) throw new Error(`${providerLabel} quote does not say which address it was built for`);
  return rebindRoute(ixs, builtFor, req.userAuthority, routeMints(req.quote), providerLabel);
}

/** One leg of a route, for display and the venue checks. Its text is cut and cleaned, its numbers are numbers. */
function readRouteLeg(
  raw: { label?: unknown; ammKey?: unknown; inputMint?: unknown; outputMint?: unknown; inAmount?: unknown; outAmount?: unknown; percent?: unknown },
  fallback: { label: string; inputMint: string; outputMint: string; inAmount: bigint; outAmount: bigint },
): { swapInfo: SwapRouteLegSummary; percent?: number } {
  // A mint that is stated but is no address must not pass for the requested one.
  const mint = (value: unknown, requested: string): string => (typeof value === "string" ? shownKey(value) : requested);
  const percent = typeof raw.percent === "number" ? raw.percent : undefined;
  return {
    swapInfo: {
      label: shownLabel(raw.label, fallback.label),
      ammKey: isPubkeyString(raw.ammKey) ? raw.ammKey : undefined,
      inputMint: mint(raw.inputMint, fallback.inputMint),
      outputMint: mint(raw.outputMint, fallback.outputMint),
      inAmount: (parsePositiveBigInt(raw.inAmount) ?? fallback.inAmount).toString(),
      outAmount: (parsePositiveBigInt(raw.outAmount) ?? fallback.outAmount).toString(),
      percent,
    },
    percent,
  };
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
    throw new Error(`${providerLabel} instruction requires unexpected external signer ${shownKey(bad.pubkey)}`);
  }
}

interface RouterPolicy {
  allowedRouterPrograms?: readonly string[];
  allowUnverifiedRouter?: boolean;
}

/** A list always binds. Without one, `allowUnverifiedRouter: true` accepts any program, and else `known` does the limiting. */
function assertRouterAllowed(
  programId: string,
  providerLabel: string,
  policy: RouterPolicy,
  known: readonly string[] = AUDREN_KNOWN_SWAP_ROUTERS,
): void {
  if (policy.allowedRouterPrograms === undefined && policy.allowUnverifiedRouter) return;
  if (!(policy.allowedRouterPrograms ?? known).includes(programId)) {
    throw new Error(
      `${providerLabel} returned unapproved router program ${shownKey(programId)} (add it to allowedRouterPrograms to accept it, or pass allowUnverifiedRouter: true without a list)`,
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
      `${providerLabel} returned a multi-hop route (${intermediateMints.map(shownKey).join(", ")}) despite onlyDirectRoutes=true`,
    );
  }
  for (const leg of routePlan) {
    const legIn = leg.swapInfo?.inputMint;
    const legOut = leg.swapInfo?.outputMint;
    if ((legIn && legIn !== inputMint) || (legOut && legOut !== outputMint)) {
      throw new Error(
        `${providerLabel} returned a multi-hop route (${shownKey(legIn)} -> ${shownKey(legOut)}) despite onlyDirectRoutes=true`,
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
        `${providerLabel} setupInstruction requires unexpected signer ${shownKey(unexpectedSigner.pubkey)}`,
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
      `${providerLabel} setupInstruction targets disallowed program ${shownKey(ix.programId)} (only ComputeBudget and userAuthority-owned ATA creation are allowed)`,
    );
  }
  return safe;
}

function extractMainSwapIxFromList(
  ixs: readonly RawWireIx[],
  userAuthority: string,
  providerLabel: string,
): { swapIx: RawWireIx; setupInstructions: SolanaInstruction[] } {
  const nonWrapper: RawWireIx[] = [];
  const setupInstructions: SolanaInstruction[] = [];
  for (const ix of ixs) {
    if (WRAPPER_PROGRAM_IDS.has(ix.programId)) {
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
  return { swapIx, setupInstructions };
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

/**
 * The accounts of a swap that the Audren instruction around the route marks writable: the token accounts of `authority`,
 * and a Token-2022 mint, whose withheld fees are collected there. The program hashes a route with the flags the whole
 * transaction gives it, so a route hashed without them opens and can then never settle. A mint counts as Token-2022
 * when the caller says so or when the route lists its Token-2022 account. One account too many does no harm: the route
 * then lists it as writable itself.
 */
function outerWritableAccounts(p: {
  authority: string;
  mints: readonly { mint: string; tokenProgram?: string }[];
  listed: ReadonlySet<string>;
  further?: Iterable<string>;
}): Set<string> {
  const writable = new Set<string>(p.further ?? []);
  for (const { mint, tokenProgram } of p.mints) {
    writable.add(associatedTokenAddress(p.authority, mint, SPL_TOKEN_PROGRAM_ID).address);
    const token2022Account = associatedTokenAddress(p.authority, mint, TOKEN_2022_PROGRAM_ID).address;
    writable.add(token2022Account);
    if (tokenProgram === TOKEN_2022_PROGRAM_ID || p.listed.has(token2022Account)) writable.add(mint);
  }
  return writable;
}

/** `outerWritableAccounts` of a swap request, for a route that lists `accounts`. */
function swapWritableAccounts(req: SwapAdapterInstructionsRequest, accounts: readonly { pubkey: string }[] = []): Set<string> {
  const card = cardTokenAccounts(req);
  return outerWritableAccounts({
    authority: req.userAuthority,
    mints: [
      { mint: req.quote.inputMint, tokenProgram: req.inputTokenProgram },
      { mint: req.quote.outputMint, tokenProgram: req.outputTokenProgram },
    ],
    listed: new Set(accounts.map((a) => a.pubkey)),
    further: [...(req.outerWritablePubkeys ?? []), ...(card ? [card.cardAta, card.dstAta] : [])],
  });
}

const isCardSwap = (req: SwapAdapterInstructionsRequest): boolean =>
  req.demoteCardPda !== undefined || req.cardAta !== undefined || req.dstAta !== undefined;

/**
 * The token accounts of a Spending Card's swap, or undefined when the request is not for a card. A card's tokens sit in
 * its `cardAtaPda` account and the output goes to an account of somebody else, while an aggregator builds every route
 * for the associated token accounts of the user it is given: `replaces` maps those to the real ones.
 */
function cardTokenAccounts(req: SwapAdapterInstructionsRequest): { cardAta: string; dstAta: string; replaces: Map<string, string> } | undefined {
  const card = req.userAuthority;
  if (!isCardSwap(req)) return undefined;
  if ((req.demoteCardPda ?? card) !== card) throw new Error("demoteCardPda and userAuthority must both be the address of the card that swaps");
  const cardAta = req.cardAta ?? cardAtaPda(DEFAULT_PROGRAM_ID, card).address;
  const { dstAta } = req;
  if (!isPubkeyString(cardAta)) throw new Error("cardAta is not a valid address");
  if (!isPubkeyString(dstAta)) {
    throw new Error(
      "A card swap needs dstAta: the token account that receives the output, which must not belong to the card. Nothing was signed and no tap was used",
    );
  }
  const replaces = new Map<string, string>();
  for (const program of [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]) {
    replaces.set(associatedTokenAddress(card, req.quote.inputMint, program).address, cardAta);
    replaces.set(associatedTokenAddress(card, req.quote.outputMint, program).address, dstAta);
  }
  if (dstAta === card || dstAta === cardAta || replaces.has(dstAta)) {
    throw new Error(
      "dstAta belongs to the card, and Audren refuses a card swap that pays into the card (7125). Nothing was signed and no tap was used. Pass a token account of another owner, or the vault's account to put the output back into the vault",
    );
  }
  return { cardAta, dstAta, replaces };
}

/** The token accounts of the user, besides the input's and output's, that a route needs. A card cannot have any. */
function stopoverAccounts(
  venue: string,
  req: SwapAdapterInstructionsRequest,
  accounts: readonly AccountMeta[],
  setupInstructions: readonly SolanaInstruction[],
): RequiredEscrowAta[] {
  const found = discoverIntermediateEscrowAtas({
    escrowPubkey: req.userAuthority,
    inputMint: req.quote.inputMint,
    outputMint: req.quote.outputMint,
    accounts,
    candidateMints: stopoverMints(req.quote, setupInstructions),
  });
  if (found.length > 0 && isCardSwap(req)) {
    throw new Error(
      `${venue} route goes through another token account of the card (${found.map((x) => x.mint).join(", ")}), which Audren refuses (7125). Nothing was signed and no tap was used. Ask for the quote with onlyDirectRoutes`,
    );
  }
  return found;
}

function finalizeNormalizedSwapPlan(params: {
  venue: string;
  req: SwapAdapterInstructionsRequest;
  swapIx: RawWireIx;
  setupInstructions?: SolanaInstruction[];
  cleanupInstruction?: SolanaInstruction;
  addressLookupTableAddresses?: string[];
  excludedDexes: readonly string[];
  /** The provider's own routers, accepted when the request names none. */
  knownRouters: readonly string[];
}): NormalizedSwapRoutePlan {
  const { venue, req, swapIx } = params;
  const { quote, userAuthority } = req;
  if (swapIx.programId === SYSTEM_PROGRAM_ID) {
    throw new Error(`${venue} cannot target SystemProgram or Audren inside escrow CPI`);
  }
  assertRouterAllowed(swapIx.programId, venue, req, params.knownRouters);
  if (swapIx.accounts.length === 0 || swapIx.accounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new Error(`${venue} swapInstruction uses ${swapIx.accounts.length} accounts (max ${MAX_ROUTER_ACCOUNTS})`);
  }
  assertOnlyAuthoritySigns(swapIx, userAuthority, venue);
  if (!swapIx.accounts.some((a) => a.pubkey === userAuthority)) {
    throw new Error(`${venue} swapInstruction does not name the account that holds the swap's input, so it could not spend it`);
  }
  const card = cardTokenAccounts(req);
  const rawAccs: AccountMeta[] = swapIx.accounts.map((a) => ({
    pubkey: card?.replaces.get(a.pubkey) ?? a.pubkey,
    isSigner: false,
    isWritable: a.pubkey === userAuthority ? false : Boolean(a.isWritable),
  }));
  const remainingAccounts = normalizeRouterAccountsForHash(rawAccs, {
    outerWritablePubkeys: swapWritableAccounts(req, swapIx.accounts),
    demoteEscrowAuth: userAuthority,
  });
  const routerIxData = base64ToBytes(swapIx.data);
  const outFee = req.outFeeAtomic ?? 0n;
  if (outFee >= quote.minOut) {
    throw new Error(`${venue} minimum output ${quote.minOut} does not cover the output fee ${outFee}`);
  }
  // The two token accounts of a card's swap exist already, so what the aggregator would do to its own is left out.
  const setupInstructions = validateAndFilterSetupInstructions(params.setupInstructions ?? [], userAuthority, venue).filter(
    (ix) => !(ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID && card?.replaces.has(ix.keys[1]!.pubkey)),
  );
  return {
    venue,
    routerProgramId: swapIx.programId,
    inputMint: quote.inputMint,
    outputMint: quote.outputMint,
    amountIn: quote.inAmount,
    minOut: quote.minOut,
    quotedOutAmount: quote.outAmount,
    effectiveMinOut: quote.minOut - outFee,
    priceImpactPct: quote.priceImpactPct,
    routerIxData,
    remainingAccounts,
    excludedDexes: params.excludedDexes,
    setupInstructions,
    cleanupInstruction: card ? undefined : params.cleanupInstruction,
    addressLookupTableAddresses: params.addressLookupTableAddresses ?? [],
    intermediateEscrowAtas: stopoverAccounts(venue, req, remainingAccounts, setupInstructions),
    ...hashRouterSpec(routerIxData, remainingAccounts),
  };
}

/**
 * The accounts that `0x05`, `0x0D` and `0x0E` use themselves for a swap between `assets`. The program refuses a route
 * that lists one, so that no router can touch the vaults while it runs. Leaf, memo and nullifier pages change with the
 * pool and are not known here; they belong to the program, and `planPrivateSwap` finds them by that.
 */
function settlementAccounts(programId: string, epoch: number, assets: Iterable<AssetRef>, nf1?: Uint8Array): Set<string> {
  const own = [maspPoolPda(programId, epoch), rootHistPda(programId, epoch), poolConfigPda(programId, epoch), checkpointRingPda(programId, epoch)];
  if (nf1) own.push(defiTicketPda(programId, epoch, nf1), imtShardPda(programId, epoch, imtShardOf(nf1)));
  for (const { mint, decimals, attempt } of assets) {
    const assetId = deriveAssetId(mint, decimals, attempt);
    own.push(assetVaultPda(programId, epoch, assetId), vaultAuthPda(programId, epoch, assetId), vaultAtaPda(programId, epoch, assetId));
  }
  return new Set(own.map((pda) => pda.address));
}

/** What the router knows about the settlement of a route, besides the request. */
interface SettlementContext {
  programId: string;
  epoch: number;
  /** For an escrow. Input and output of the settlement; a card swap uses no vault that a route could list. */
  assets?: readonly AssetRef[];
  nf1?: Uint8Array;
  /** Those who sign the settlement, as far as known. A route may not list them either. */
  signers?: readonly (string | undefined)[];
  requireNoIntermediateEscrowAtas?: boolean;
}

/**
 * Validate ANY `NormalizedSwapRoutePlan` (including custom adapters) against Audren's on-chain
 * escrow CPI firewall invariants before proving or opening a `DefiTicket`. Returns the plan with every token account
 * of the escrow that the route needs besides the input's and output's in `intermediateEscrowAtas`.
 */
function validateAnyRoutePlan(
  plan: NormalizedSwapRoutePlan,
  req: SwapAdapterInstructionsRequest,
  routerPolicy: RouterPolicy,
  settlement: SettlementContext,
): NormalizedSwapRoutePlan {
  const { quote, userAuthority } = req;
  const outFeeAtomic = req.outFeeAtomic ?? 0n;
  // A custom adapter fills this in, so it is no more than a claim here.
  const venue = shownLabel(plan.venue);
  if (plan.routerProgramId === SYSTEM_PROGRAM_ID || plan.routerProgramId === settlement.programId) {
    throw new Error(`${venue} cannot target SystemProgram or Audren inside escrow CPI`);
  }
  assertRouterAllowed(plan.routerProgramId, venue, routerPolicy);
  // `effectiveMinOut` is the only limit the program puts on the swap's price.
  const leastOut = quote.minOut - outFeeAtomic;
  if (leastOut <= 0n) {
    throw new Error(`${venue} minimum output ${quote.minOut} does not cover the output fee ${outFeeAtomic}`);
  }
  if (!(plan.effectiveMinOut >= leastOut)) {
    throw new Error(`${venue} route enforces a minimum output of ${typeof plan.effectiveMinOut === "bigint" ? plan.effectiveMinOut : "nothing"}, below the quoted ${leastOut}`);
  }
  if (plan.remainingAccounts.length === 0 || plan.remainingAccounts.length > MAX_ROUTER_ACCOUNTS) {
    throw new Error(
      `${venue} uses ${plan.remainingAccounts.length} router accounts (must be 1..=${MAX_ROUTER_ACCOUNTS})`,
    );
  }
  if (!isPubkeyString(plan.routerProgramId) || !plan.remainingAccounts.every((a) => isPubkeyString(a.pubkey))) {
    throw new Error(`${venue} route names a program or account that is not a valid address`);
  }
  for (const a of plan.remainingAccounts) {
    if (a.isSigner) {
      throw new Error(`${venue} remainingAccounts must not mark ${a.pubkey} as outer signer`);
    }
    if (a.pubkey === userAuthority && a.isWritable) {
      throw new Error(`${venue} remainingAccounts must keep escrow authority ${userAuthority} readonly`);
    }
  }
  const card = cardTokenAccounts(req);
  const listed = new Set(plan.remainingAccounts.map((a) => a.pubkey));
  if (!listed.has(userAuthority)) {
    throw new Error(`${venue} route does not list the account that holds the swap's input, so it could not spend it`);
  }
  const reserved = settlementAccounts(settlement.programId, settlement.epoch, settlement.assets ?? [], settlement.nf1);
  for (const signer of settlement.signers ?? []) if (signer !== undefined) reserved.add(signer);
  const taken = [...listed].find((key) => reserved.has(key));
  if (taken !== undefined) throw new Error(refusedAccount(venue, taken));

  if (card && (!listed.has(card.cardAta) || !listed.has(card.dstAta) || [...listed].some((key) => card.replaces.has(key)))) {
    throw new Error(`${venue} route does not spend from the card's own token account ${card.cardAta} and pay into ${card.dstAta}. Nothing was signed and no tap was used`);
  }

  // The program hashes the accounts with the flags the finished transaction gives them. A plan made with any others
  // opens, and is then refused when it settles.
  const normalized = normalizeRouterAccountsForHash(plan.remainingAccounts, {
    outerWritablePubkeys: swapWritableAccounts(req, plan.remainingAccounts),
    demoteEscrowAuth: userAuthority,
  });
  const expected = hashRouterSpec(plan.routerIxData, normalized);
  const asListed = hashRouterSpec(plan.routerIxData, plan.remainingAccounts);
  const matches = (hash: Uint8Array, stated: unknown): boolean => stated instanceof Uint8Array && bytesEqual(hash, stated);
  if (
    !matches(expected.routerIxHash, plan.routerIxHash) ||
    !matches(expected.routerAccsHash, plan.routerAccsHash) ||
    !matches(expected.routerAccsHash, asListed.routerAccsHash)
  ) {
    throw new Error(
      `${venue} route carries hashes that do not match its data and accounts, so the program would refuse to settle it. Nothing was sent and your funds have not moved. The adapter has to hash the accounts it returns, after normalizeRouterAccountsForHash with the request's outerWritablePubkeys${req.inputTokenProgram && req.outputTokenProgram ? "" : ". For a Token-2022 token, also pass inputTokenProgram or outputTokenProgram"}`,
    );
  }

  if (plan.setupInstructions.length > 0) {
    validateAndFilterSetupInstructions(plan.setupInstructions, userAuthority, venue);
  }
  if (plan.cleanupInstruction) {
    const c = plan.cleanupInstruction;
    const unexpectedSigner = c.keys.find((k) => k.isSigner && k.pubkey !== userAuthority);
    if (unexpectedSigner) {
      throw new Error(`${venue} cleanupInstruction requires unexpected signer ${shownKey(unexpectedSigner.pubkey)}`);
    }
    const isSafeCloseAccount =
      (c.programId === SPL_TOKEN_PROGRAM_ID || c.programId === TOKEN_2022_PROGRAM_ID) &&
      c.data.length === 1 &&
      c.data[0] === 9 &&
      c.keys.length >= 3 &&
      c.keys[1]?.pubkey === userAuthority &&
      c.keys[2]?.pubkey === userAuthority;
    if (!isSafeCloseAccount) {
      validateAndFilterSetupInstructions([c], userAuthority, `${venue} cleanupInstruction`);
    }
  }

  const found = stopoverAccounts(venue, req, plan.remainingAccounts, plan.setupInstructions);
  const stated = plan.intermediateEscrowAtas ?? [];
  const intermediateEscrowAtas = [...stated, ...found.filter((x) => !stated.some((y) => y.ata === x.ata))];
  if (settlement.requireNoIntermediateEscrowAtas) {
    if (intermediateEscrowAtas.length > 0) {
      throw new Error(
        `${venue} route requires ${intermediateEscrowAtas.length} unclosable intermediate escrow ATA(s) (${intermediateEscrowAtas.map((x) => shownKey(x.mint)).join(", ")})`,
      );
    }
    // The router may hold another token in its own accounts. The setup may not create one of the escrow, and a leg whose
    // token is no address cannot be checked.
    const created = stopoverMints({ ...quote, routePlan: [] }, plan.setupInstructions)[0];
    if (created !== undefined) throw new Error(`${venue} route creates an unclosable intermediate escrow ATA (${shownKey(created)})`);
    const named = (quote.routePlan ?? []).flatMap((leg) => [leg?.swapInfo?.inputMint, leg?.swapInfo?.outputMint]);
    const unclear = named.find((mint) => mint !== undefined && !isPubkeyString(mint));
    if (unclear !== undefined) throw new Error(`${venue} route names a token that is no address (${shownKey(unclear)}), so its token accounts cannot be checked`);
  }
  return { ...plan, intermediateEscrowAtas, priceImpactPct: readPriceImpactPct([plan.priceImpactPct]) };
}

/** Every mint for which the escrow of this plan has a token account. */
const planMints = (plan: NormalizedSwapRoutePlan): string[] => [
  plan.inputMint,
  plan.outputMint,
  ...plan.intermediateEscrowAtas.map((x) => x.mint),
];

const refusedAccount = (venue: string, key: string): string =>
  `${venue} route lists ${key}, an account that Audren itself uses to settle, so the program would refuse it. Nothing was sent and your funds have not moved. Use a route without that account`;

/**
 * Refuses a route that lists any account the Audren program owns, as the program itself does when the route runs. The
 * escrow's own accounts do not exist yet; they are left out, so that the RPC does not learn the escrow address.
 */
async function assertRouteUsesNothingOfAudren(
  rpc: SwapPlanRpc,
  programId: string,
  plan: NormalizedSwapRoutePlan,
  escrow: string,
): Promise<void> {
  const listed = new Set(plan.remainingAccounts.map((a) => a.pubkey));
  const own = userAccountMoves(listed, escrow, escrow, planMints(plan));
  const keys = [...listed].filter((key) => !own.has(key));
  if (keys.length === 0) return;
  const accounts = await rpc.getMultipleAccountsRich(keys).catch((err: unknown) => {
    throw new Error(`the RPC did not return the accounts of this route (${shownError(err)})`, { cause: err });
  });
  const at = accounts.findIndex((acc) => acc?.owner === programId);
  if (at >= 0) throw new Error(refusedAccount(shownLabel(plan.venue), keys[at]!));
}

export interface SettlementTxFitCheck {
  ok: boolean;
  uniqueAccounts: number;
  /** Absent when no transaction can be built from these instructions at all. */
  wireBytes?: number;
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
  escrowSalt: Uint8Array;
  srcAsset: AssetRef;
  srcTokProg: string;
  dstAsset: AssetRef;
  dstTokProg: string;
  routerProg: string;
  routerAccs: readonly AccountMeta[];
  routerIxData: Uint8Array;
  prependInstructions?: readonly SolanaInstruction[];
  maxWireBytes?: number;
  /**
   * `depositAttester` of the destination vault, as `parseAssetVault` returns it. It signs the settlement, which adds
   * up to one account and 97 bytes. The all-zero key means the vault has none.
   */
  dstDepositAttester?: string;
  /** The same of the source vault, when it signs too because the swap may leave input over. */
  srcDepositAttester?: string;
}): SettlementTxFitCheck {
  const pid = params.audrenProgramId ?? DEFAULT_PROGRAM_ID;
  const epoch = params.epoch ?? 0;
  const maxBytes = params.maxWireBytes ?? SOLANA_TX_V1_MAX_SIZE;
  const { srcAsset, dstAsset } = params;
  const escAuth = escrowAuthPda(pid, epoch, params.nf1, params.escrowSalt).address;
  const escSrcAta = associatedTokenAddress(escAuth, srcAsset.mint, params.srcTokProg).address;
  const escDstAta = associatedTokenAddress(escAuth, dstAsset.mint, params.dstTokProg).address;
  // Worst-case rollover: liveNextSeq = 255 forces leafPage2 AND passing memoPage2 forces memo rollover!
  const settleIx = ixSettleDefiEscrow({
    programId: pid,
    payer: params.payer,
    epoch,
    nf1: params.nf1,
    escrowSalt: params.escrowSalt,
    srcAssetId: deriveAssetId(srcAsset.mint, srcAsset.decimals, srcAsset.attempt),
    srcMint: srcAsset.mint,
    srcTokProg: params.srcTokProg,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    dstAssetId: deriveAssetId(dstAsset.mint, dstAsset.decimals, dstAsset.attempt),
    dstMint: dstAsset.mint,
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
    dstDepositAttester: params.dstDepositAttester,
    srcDepositAttester: params.srcDepositAttester,
  });
  const instructions = [...(params.prependInstructions ?? []), settleIx];
  const unique = new Set<string>([params.payer]);
  for (const ix of instructions) {
    unique.add(ix.programId);
    for (const k of ix.keys) unique.add(k.pubkey);
  }
  const uniqueAccounts = unique.size;
  // Compiled without size limits so that a transaction over a ceiling is measured, not refused. Every optional
  // setting is present, as a wallet or gateway may send it.
  let compiled: CompiledV1Message;
  try {
    compiled = compileV1Message({
      feePayer: params.payer,
      recentBlockhash: base58Encode(new Uint8Array(32).fill(1)),
      instructions,
      config: { computeUnitLimit: 1_400_000, priorityFeeLamports: 1_000n, heapSize: 262_144 },
      maxWireSize: Infinity,
      maxAccountLocks: Infinity,
    });
  } catch (err) {
    return { ok: false, uniqueAccounts, error: err instanceof Error ? err.message : String(err) };
  }
  const wireBytes = compiled.messageBytes.byteLength + compiled.numRequiredSignatures * 64;
  let error: string | undefined;
  if (uniqueAccounts > SOLANA_TX_V1_MAX_ACCOUNTS) {
    error = `Settlement transaction uses ${uniqueAccounts} unique accounts under page rollover (max ${SOLANA_TX_V1_MAX_ACCOUNTS}).`;
  } else if (wireBytes > maxBytes) {
    error = `Settlement transaction is ${wireBytes} B (exceeds the ${maxBytes} B limit).`;
  }
  return { ok: error === undefined, uniqueAccounts, wireBytes, ...(error !== undefined ? { error } : {}) };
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
      keepsUserAuthorityPrivate: true,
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
      const raw = await readJson(res, "Jupiter");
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
        .map((x) =>
          readRouteLeg(
            { ...(isPlainObject(x.swapInfo) ? x.swapInfo : {}), percent: x.percent },
            { label: "Jupiter", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: outBi },
          ),
        );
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
        priceImpactPct: readPriceImpactPct([raw.priceImpactPct], 100),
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

      const routeUser = throwawayRouteUser();
      const body: Record<string, unknown> = {
        quoteResponse: rawQuoteClean,
        userPublicKey: routeUser,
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
      const payload = await readJson(res, "Jupiter");
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("Jupiter response missing valid swapInstruction");
      }
      const rawSetups = readWireIxs(payload.setupInstructions, "Jupiter");
      const rawCleanup = readWireIxs(payload.cleanupInstruction ? [payload.cleanupInstruction] : [], "Jupiter");
      const [swapIx, ...others] = rebindRoute(
        [payload.swapInstruction, ...rawSetups, ...rawCleanup],
        routeUser,
        req.userAuthority,
        routeMints(req.quote),
        "Jupiter",
      );
      const setups = others.slice(0, rawSetups.length).map(wireIxToSolanaIx);
      const cleanup = others.slice(rawSetups.length).map(wireIxToSolanaIx)[0];
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter(isPubkeyString)
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "jupiter",
        req,
        swapIx: swapIx!,
        setupInstructions: setups,
        cleanupInstruction: cleanup,
        addressLookupTableAddresses: alts,
        excludedDexes: excl,
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.jupiter,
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
      keepsUserAuthorityPrivate: true,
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
      const routeUser = throwawayRouteUser();
      const t0 = Date.now();
      const base = resolveBase();
      const excl = normalizeBloxrouteExcludeDexes(req.excludeDexes);
      const maxAccounts = Math.min(36, Math.max(16, req.maxAccounts ?? 28));
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount.toString(),
        payer: routeUser,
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
      const decoded = await readJson(res, "bloXroute", parseBloxrouteJsonPreserveU64);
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
          ? rawSteps.map((s) =>
              readRouteLeg(
                { ...s, label: s.platform, ammKey: s.platformId, inAmount: s.inputAmount, outAmount: s.outputAmount },
                { label: "bloXroute", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: outBi },
              ),
            )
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
          escrowPubkey: routeUser,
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
        priceImpactPct: readPriceImpactPct([decoded.priceImpact, decoded.priceImpactPercent, decoded.effectivePriceImpact]),
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: {
          // The throwaway address the route was built for; `swapInstructions` moves the route from there.
          escrowPubkey: routeUser,
          setupInstructions: readWireIxs(decoded.setupInstructions, "bloXroute"),
          swapInstruction: decoded.swapInstruction,
          routeSteps: rawSteps,
          excludedDexes: excl,
        },
      };
    },

    async swapInstructions(req: SwapAdapterInstructionsRequest): Promise<NormalizedSwapRoutePlan> {
      const raw = req.quote.rawQuote;
      if (!isValidWireIx(raw.swapInstruction)) {
        throw new Error("bloXroute quote missing valid swapInstruction");
      }
      const { swapIx, setupInstructions } = extractMainSwapIxFromList(
        rebindQuotedRoute([...readWireIxs(raw.setupInstructions, "bloXroute"), raw.swapInstruction], req, "bloXroute"),
        req.userAuthority,
        "bloXroute",
      );
      const excludedDexes = Array.isArray(raw.excludedDexes)
        ? (raw.excludedDexes as string[])
        : BLOXROUTE_CPI_EXCLUDED_DEXES;
      return finalizeNormalizedSwapPlan({
        venue: "bloxroute",
        req,
        swapIx,
        setupInstructions,
        excludedDexes,
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.bloxroute,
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
  const normalized = { programId, data, accounts };
  return isValidWireIx(normalized) ? normalized : null;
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
      keepsUserAuthorityPrivate: true,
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
      const routeUser = throwawayRouteUser();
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
        userPublicKey: routeUser,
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
      const decoded = await readJson(res, "Titan");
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

      let firstErr: unknown = null;
      for (const [i, cand] of ranked.entries()) {
        // Errors name it by its rank: the name is free text of the provider.
        const which = `sub-provider #${i + 1}`;
        const subProvider = shownLabel(cand.key);
        const inBi = parsePositiveBigInt(cand.route.inAmount);
        if (inBi !== req.amount) {
          firstErr ??= new Error(`Titan ${which} missing or mismatched inAmount`);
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
          firstErr ??= new Error(`Titan ${which} missing valid instructions`);
          continue;
        }
        try {
          const { swapIx } = extractMainSwapIxFromList(normIxs, routeUser, "Titan");
          assertRouterAllowed(swapIx.programId, "Titan", req, AGGREGATOR_ROUTER_PROGRAMS.titan);
          const steps = Array.isArray(cand.route.steps) ? cand.route.steps.filter(isPlainObject) : [];
          const whole = {
            label: `Titan:${subProvider}`,
            inputMint: req.inputMint,
            outputMint: req.outputMint,
            inAmount: req.amount,
            outAmount: cand.out,
          };
          const routePlan = (steps.length > 0 ? steps : [{}]).map((s) => readRouteLeg(s, whole));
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
            priceImpactPct: readPriceImpactPct([cand.route.priceImpactPct]),
            routePlan,
            contextSlot: typeof cand.route.contextSlot === "number" ? cand.route.contextSlot : null,
            latencyMs: Date.now() - t0,
            rawQuote: {
              escrowPubkey: routeUser,
              subProvider,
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
      const { swapIx, setupInstructions } = extractMainSwapIxFromList(
        rebindQuotedRoute(readWireIxs(raw.instructions, "Titan"), req, "Titan"),
        req.userAuthority,
        "Titan",
      );
      const alts = Array.isArray(raw.addressLookupTables)
        ? raw.addressLookupTables.filter(isPubkeyString)
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "titan",
        req,
        swapIx,
        setupInstructions,
        addressLookupTableAddresses: alts,
        excludedDexes: Array.isArray(raw.excludedDexes) ? (raw.excludedDexes as string[]) : JUPITER_CPI_EXCLUDED_DEXES,
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.titan,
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
      keepsUserAuthorityPrivate: true,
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
      const raw = await readJson(res, "DFlow");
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
      const routePlan = legs.map((leg) =>
        readRouteLeg(
          { ...leg, label: leg.venue, ammKey: leg.marketKey },
          { label: "DFlow", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: outBi },
        ),
      );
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
        priceImpactPct: readPriceImpactPct([raw.priceImpactPct], 100),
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
      const routeUser = throwawayRouteUser();
      const res = await safeFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: "POST",
          headers: makeHeaders(),
          body: JSON.stringify({
            userPublicKey: routeUser,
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
      const payload = await readJson(res, "DFlow");
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("DFlow response missing valid swapInstruction");
      }
      const [swapIx, ...setups] = rebindRoute(
        [payload.swapInstruction, ...readWireIxs(payload.setupInstructions, "DFlow")],
        routeUser,
        req.userAuthority,
        routeMints(req.quote),
        "DFlow",
      );
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter(isPubkeyString)
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "dflow",
        req,
        swapIx: swapIx!,
        setupInstructions: setups.map(wireIxToSolanaIx),
        addressLookupTableAddresses: alts,
        excludedDexes: excl,
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.dflow,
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
      keepsUserAuthorityPrivate: true,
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
      const routeUser = throwawayRouteUser();
      const t0 = Date.now();
      const base = resolveBase();
      const qs = new URLSearchParams({
        chainIndex: OKX_CHAIN_INDEX,
        amount: req.amount.toString(),
        fromTokenAddress: req.inputMint,
        toTokenAddress: req.outputMint,
        slippagePercent: (req.slippageBps / 100).toString(),
        userWalletAddress: routeUser,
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
      const body = await readJson(res, "OKX");
      if (!isPlainObject(body) || body.code !== "0") {
        const code = isPlainObject(body) && typeof body.code === "string" && /^\d{1,10}$/.test(body.code) ? body.code : "unknown";
        throw new Error(`OKX API returned no valid route (code ${code})`);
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
      const rawIxs = readWireIxs(entry.instructionLists, "OKX");
      const { swapIx } = extractMainSwapIxFromList(rawIxs, routeUser, "OKX");
      assertRouterAllowed(swapIx.programId, "OKX", req, AGGREGATOR_ROUTER_PROGRAMS.okx);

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
            routePlan.push(
              readRouteLeg(
                { label: p.dexName },
                { label: "OKX", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount, outAmount: outBi },
              ),
            );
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
          escrowPubkey: routeUser,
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
        priceImpactPct: readPriceImpactPct([rr.priceImpactPercent, rr.priceImpactPercentage], -1),
        routePlan,
        contextSlot: null,
        latencyMs: Date.now() - t0,
        rawQuote: {
          escrowPubkey: routeUser,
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
      const { swapIx, setupInstructions } = extractMainSwapIxFromList(
        rebindQuotedRoute(readWireIxs(raw.instructionLists, "OKX"), req, "OKX"),
        req.userAuthority,
        "OKX",
      );
      const alts = Array.isArray(raw.addressLookupTableAccount)
        ? raw.addressLookupTableAccount.filter(isPubkeyString)
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "okx",
        req,
        swapIx,
        setupInstructions,
        addressLookupTableAddresses: alts,
        excludedDexes: Array.isArray(raw.excludedDexes) ? (raw.excludedDexes as string[]) : JUPITER_CPI_EXCLUDED_DEXES,
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.okx,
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
      keepsUserAuthorityPrivate: true,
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
      const raw = await readJson(res, "Bedrock");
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
        priceImpactPct: readPriceImpactPct([raw.priceImpactPct]),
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
      const routeUser = throwawayRouteUser();
      const res = await safeFetch(
        fetchImpl,
        `${base}/swap-instructions`,
        {
          method: "POST",
          headers: makeHeaders(),
          body: JSON.stringify({
            quoteResponse: req.quote.rawQuote,
            userPublicKey: routeUser,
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
      const payload = await readJson(res, "Bedrock");
      if (!isPlainObject(payload) || !isValidWireIx(payload.swapInstruction)) {
        throw new Error("Bedrock response missing valid swapInstruction");
      }
      const [swapIx] = rebindRoute(
        [payload.swapInstruction],
        routeUser,
        req.userAuthority,
        routeMints(req.quote),
        "Bedrock",
      );
      const alts = Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter(isPubkeyString)
        : [];
      return finalizeNormalizedSwapPlan({
        venue: "bedrock",
        req,
        swapIx: swapIx!,
        addressLookupTableAddresses: alts,
        excludedDexes: [],
        knownRouters: AGGREGATOR_ROUTER_PROGRAMS.bedrock,
      });
    },
  };
}

// ---------------------------------------------------------------------------
// Test run of a route before the swap is opened
// ---------------------------------------------------------------------------

/** What the test run of a route needs besides the route. Read once per plan. */
interface RouteTestBench {
  rpc: SwapPlanRpc;
  feePayer: string;
  /** Owner of the source vault's token account, which holds the input of every swap. It stands in for the escrow. */
  standIn: string;
  /** Moves the input from the vault into `inputAccount`, as the program funds the escrow. */
  fund: SolanaInstruction;
  inputAccount: string;
  inputBefore: bigint;
  /** What reaches the escrow, and so what the route may take. */
  netInput: bigint;
  /** Why the settlement could not return this much unused input to the vault, or `undefined` when it can. */
  leftoverProblem: (amount: bigint) => string | undefined;
  inputMint: string;
  inputTokenProgram: string;
  outputMint: string;
  outputTokenProgram: string;
  outputAccount: string;
  outputBefore: bigint;
  /** What the output token itself takes when `amount` moves from the escrow into the vault. */
  transferFee: (amount: bigint) => bigint;
  /** The least output that settles at a given `effectiveMinOut`, before the output token's own transfer fee. */
  leastOutput: (effectiveMinOut: bigint) => bigint;
}

/** Compute units a settlement leaves for the router. */
const ROUTER_COMPUTE_UNITS = 1_300_000;
/** Lamports the simulated fee payer must hold: the fee and the rent of a few token accounts. */
const TEST_RUN_LAMPORTS = 20_000_000n;

const NOTHING_MOVED = "Nothing was sent and your funds have not moved";

/** One token of a swap, as its mint and its vault describe it. */
interface SwapSide {
  asset: Required<AssetRef>;
  assetId: AssetIdKb;
  tokenProgram: string;
  minDeposit: bigint;
  /** The vault's deposit attester when it will co-sign the settlement. */
  attester?: string;
  /** What the token itself takes when `amount` moves. */
  transferFee: (amount: bigint) => bigint;
  /** What has to move so that `net` arrives. */
  grossFor: (net: bigint) => bigint;
}

/**
 * Finds the vaults of a swap and what a test run of its routes needs, before any aggregator is asked. Throws when the
 * swap could not settle (no vault for a token, a deposit attester that was not given) or when no route could be tested.
 */
async function prepareRouteTest(
  programId: string,
  req: {
    epoch: number;
    inputMint: string;
    outputMint: string;
    amount: bigint;
    rpc: SwapPlanRpc;
    dstDepositAttester?: string;
    srcDepositAttester?: string;
  },
): Promise<{ src: SwapSide; dst: SwapSide; bench: RouteTestBench }> {
  /** The key that will sign. The all-zero key is how a vault says that it has no attester. */
  const signing = (name: "dstDepositAttester" | "srcDepositAttester"): string | undefined => {
    const key = req[name];
    if (key !== undefined && !isPubkeyString(key)) throw new Error(`${name} is not a valid address`);
    return key === SYSTEM_PROGRAM_ID ? undefined : key;
  };
  const [dstSigner, srcSigner] = [signing("dstDepositAttester"), signing("srcDepositAttester")];
  const { rpc, epoch } = req;
  const stop = (what: string, cause?: unknown): Error => new Error(`${what}. ${NOTHING_MOVED}`, { cause });
  const read = <T>(what: string, answer: Promise<T>): Promise<T> =>
    answer.catch((err: unknown) => {
      throw stop(`The RPC did not return ${what} (${shownError(err)}). Try again, or use another RPC endpoint`, err);
    });

  // A simulation needs a fee payer that exists and holds SOL. The current leader's identity always does, and
  // naming it says nothing about the caller.
  const [leader, epochInfo] = await Promise.all([
    rpc.call<unknown>("getSlotLeader", [{ commitment: "confirmed" }]).catch(() => undefined),
    rpc.call<{ epoch?: unknown }>("getEpochInfo", [{ commitment: "confirmed" }]).catch(() => undefined),
  ]);
  const feePayer = isPubkeyString(leader) ? leader : SYSTEM_PROGRAM_ID;
  const [inputMintAcc, outputMintAcc, payerAcc] = await read(
    "the two tokens of this swap",
    rpc.getMultipleAccountsRich([req.inputMint, req.outputMint, feePayer]),
  );
  const solanaEpoch = typeof epochInfo?.epoch === "number" ? epochInfo.epoch : undefined;

  const tokenOf = async (side: "input" | "output", mint: string, acc: typeof inputMintAcc) => {
    const info = acc ? parseMintAccountData(mint, acc.owner, acc.data, solanaEpoch) : undefined;
    if (!info?.initialized) throw stop(`The RPC knows no token ${mint}, the ${side} of this swap. Check its address and the network`);
    const found = await read(`the vault of the ${side} token ${mint}`, findAsset(rpc, { mint, decimals: info.decimals, programId, epoch }));
    if (!found.vault) {
      throw stop(
        side === "input"
          ? `Audren holds no ${mint} yet, so there is nothing to swap`
          : `The output token ${mint} is not registered in Audren yet, so a swap into it cannot settle. Anybody can register it: send ixRegisterAssetVault with the asset that findAsset returns, then plan the swap again`,
      );
    }
    if (info.transferFeeEpochUnknown) {
      throw stop(`The RPC did not return the transfer fee of the ${side} token ${mint}, which this swap depends on. Try again, or use another RPC endpoint`);
    }
    const vault: ParsedAssetVault = found.vault;
    const [feeBps, feeMax] = info.hasTransferFee ? [info.transferFeeBps, info.transferFeeMax ?? 0n] : [0, 0n];
    return {
      asset: found.asset,
      assetId: found.assetId,
      tokenProgram: info.tokenProgram,
      minDeposit: vault.minDeposit,
      attester: vault.depositAttester === SYSTEM_PROGRAM_ID ? undefined : vault.depositAttester,
      transferFee: (amount: bigint) => computeToken2022TransferFee(amount, feeBps, feeMax),
      grossFor: (net: bigint) => computeGrossForToken2022Net(net, feeBps, feeMax),
    };
  };
  const [src, dst] = await Promise.all([
    tokenOf("input", req.inputMint, inputMintAcc),
    tokenOf("output", req.outputMint, outputMintAcc),
  ]);
  if (dst.attester !== undefined && dstSigner !== dst.attester) {
    throw stop(
      `The vault this swap pays into only accepts deposits that ${dst.attester} co-signs, and ${dstSigner === undefined ? "no dstDepositAttester was given" : "another dstDepositAttester was given"}. Pass that key as dstDepositAttester if it will sign the settlement, or swap into another token`,
    );
  }
  if (srcSigner !== undefined && src.attester !== undefined && srcSigner !== src.attester) {
    throw stop(`srcDepositAttester is not the key that co-signs deposits of the input token, which is ${src.attester}. Pass that key if it will sign the settlement, or leave the option out`);
  }
  const netInput = req.amount - src.transferFee(req.amount);
  if (netInput <= 0n) throw stop(`The transfer fee of the input token ${req.inputMint} takes the whole amount. Swap a larger amount`);
  if (!payerAcc || payerAcc.owner !== SYSTEM_PROGRAM_ID || payerAcc.data.length > 0 || payerAcc.lamports < TEST_RUN_LAMPORTS) {
    throw stop("The RPC named no account that could pay for a test run of the route, and a swap is never opened untested. Try again, or use another RPC endpoint");
  }

  const standIn = vaultAuthPda(programId, epoch, src.assetId).address;
  const vaultAccount = vaultAtaPda(programId, epoch, src.assetId).address;
  const inputAccount = associatedTokenAddress(standIn, req.inputMint, src.tokenProgram).address;
  const outputAccount = associatedTokenAddress(standIn, req.outputMint, dst.tokenProgram).address;
  const [vaultAcc, inputAcc, outputAcc] = await read("the token accounts for a test run", rpc.getMultipleAccountsRich([vaultAccount, inputAccount, outputAccount]));
  const balanceOf = (acc: typeof vaultAcc, mint: string, tokenProgram: string): bigint => {
    const balance = tokenBalance(acc, { mint, owner: standIn, tokenProgram });
    if (balance === undefined) throw stop(`The RPC returned no readable token account of the Audren vault for ${mint}, so the route cannot be tested. Try again, or use another RPC endpoint`);
    return balance;
  };
  const balanceBefore = (acc: typeof vaultAcc, mint: string, tokenProgram: string): bigint => (isNotCreated(acc) ? 0n : balanceOf(acc, mint, tokenProgram));
  if (balanceOf(vaultAcc, req.inputMint, src.tokenProgram) < req.amount) {
    throw stop(`The Audren vault of ${req.inputMint} holds less than ${req.amount} on this RPC, so the route cannot be tested. Check the amount, or use another RPC endpoint`);
  }
  return {
    src: { ...src, attester: srcSigner && src.attester },
    dst,
    bench: {
      rpc,
      feePayer,
      standIn,
      fund: {
        programId: src.tokenProgram,
        keys: [
          { pubkey: vaultAccount, isSigner: false, isWritable: true },
          { pubkey: req.inputMint, isSigner: false, isWritable: false },
          { pubkey: inputAccount, isSigner: false, isWritable: true },
          { pubkey: standIn, isSigner: true, isWritable: false },
        ],
        data: concatBytes(new Uint8Array([12]), u64le(req.amount), new Uint8Array([src.asset.decimals])), // TransferChecked
      },
      inputAccount,
      inputBefore: balanceBefore(inputAcc, req.inputMint, src.tokenProgram),
      netInput,
      leftoverProblem: (amount) => {
        if (src.attester !== undefined && srcSigner === undefined) {
          return `the route does not use the whole input, and the rest may only go back to its vault when ${src.attester} co-signs. Pass that key as srcDepositAttester if it will sign the settlement`;
        }
        const net = amount - src.transferFee(amount);
        return net <= 0n || net < src.minDeposit ? "the route leaves a rest of the input that is too small for the vault to take back, so the settlement would fail. Try another amount" : undefined;
      },
      inputMint: req.inputMint,
      inputTokenProgram: src.tokenProgram,
      outputMint: req.outputMint,
      outputTokenProgram: dst.tokenProgram,
      outputAccount,
      outputBefore: balanceBefore(outputAcc, req.outputMint, dst.tokenProgram),
      transferFee: dst.transferFee,
      leastOutput: (effectiveMinOut) => dst.grossFor(effectiveMinOut > dst.minDeposit ? effectiveMinOut : dst.minDeposit),
    },
  };
}

/**
 * Runs a finished route in a simulation, with the source vault in place of the escrow, funded as the escrow will be.
 * Returns what it delivers, and throws unless the settlement would accept that and what is left of the input. The RPC
 * sees the route but not the escrow address.
 *
 * When the RPC gives no result, the same transaction without the route shows whether the route or the RPC is to blame.
 */
async function testRunRoute(bench: RouteTestBench, plan: NormalizedSwapRoutePlan, escrow: string): Promise<bigint> {
  const { rpc, feePayer, standIn } = bench;
  const listed = new Set(plan.remainingAccounts.map((a) => a.pubkey));
  const moves = userAccountMoves(listed, escrow, standIn, planMints(plan));
  const prepare = [
    buildCreateAtaIdempotentIx({ payer: feePayer, owner: standIn, mint: bench.inputMint, tokenProgramId: bench.inputTokenProgram }).instruction,
    bench.fund,
    buildCreateAtaIdempotentIx({ payer: feePayer, owner: standIn, mint: bench.outputMint, tokenProgramId: bench.outputTokenProgram }).instruction,
  ];
  for (const extra of plan.intermediateEscrowAtas) {
    prepare.push(buildCreateAtaIdempotentIx({ payer: feePayer, owner: standIn, mint: extra.mint, tokenProgramId: extra.tokenProgram }).instruction);
  }
  const route: SolanaInstruction = {
    programId: plan.routerProgramId,
    keys: plan.remainingAccounts.map((a) => ({
      pubkey: moves.get(a.pubkey) ?? a.pubkey,
      isSigner: a.pubkey === escrow,
      isWritable: a.isWritable,
    })),
    data: plan.routerIxData,
  };

  /** `moved` is set only when the transaction ran and both token accounts could be read. */
  const simulate = async (instructions: SolanaInstruction[]): Promise<{ err: unknown; moved?: { delivered: bigint; leftover: bigint } }> => {
    const compiled = compileV1Message({
      feePayer,
      recentBlockhash: base58Encode(new Uint8Array(32).fill(1)),
      instructions,
      config: { computeUnitLimit: ROUTER_COMPUTE_UNITS },
    });
    const wire = serializeV1Transaction(compiled, Array.from({ length: compiled.numRequiredSignatures }, () => new Uint8Array(64)));
    const res = await rpc.call<{ value?: { err?: unknown; accounts?: unknown } }>("simulateTransaction", [
      bytesToBase64(wire),
      {
        encoding: "base64",
        commitment: "confirmed",
        sigVerify: false,
        replaceRecentBlockhash: true,
        accounts: { encoding: "base64", addresses: [bench.outputAccount, bench.inputAccount] },
      },
    ]);
    const err = res?.value?.err;
    if (err !== null) return { err };
    const accounts: unknown[] = Array.isArray(res.value?.accounts) ? res.value.accounts : [];
    const balanceAfter = (acc: unknown, mint: string, tokenProgram: string): bigint | undefined =>
      isPlainObject(acc) && typeof acc.owner === "string" && Array.isArray(acc.data) && typeof acc.data[0] === "string"
        ? tokenBalance({ owner: acc.owner, data: base64ToBytes(acc.data[0]) }, { mint, owner: standIn, tokenProgram })
        : undefined;
    const outputAfter = balanceAfter(accounts[0], bench.outputMint, bench.outputTokenProgram);
    const inputAfter = balanceAfter(accounts[1], bench.inputMint, bench.inputTokenProgram);
    if (outputAfter === undefined || inputAfter === undefined) return { err };
    return { err, moved: { delivered: outputAfter - bench.outputBefore, leftover: inputAfter - bench.inputBefore } };
  };

  for (let attempt = 0; attempt < 2; attempt++) {
    const run = await simulate([...prepare, route]).catch(() => undefined);
    if (run?.moved) {
      const { delivered, leftover } = run.moved;
      const least = bench.leastOutput(plan.effectiveMinOut);
      if (delivered < least) {
        throw new Error(`the route delivers ${delivered > 0n ? delivered : 0n} in a test run, less than the ${least} it has to`);
      }
      const problem = leftover > 0n ? bench.leftoverProblem(leftover) : undefined;
      if (problem !== undefined) throw new Error(problem);
      return delivered;
    }
    const without = await simulate(prepare).catch(() => undefined);
    if (!without?.moved) {
      throw new Error(
        without?.err
          ? `the test of this route could not be set up, because Solana refuses to move the input token out of its vault (${describeTransactionError(without.err)})`
          : "the RPC did not run the test of this route; try again, or use another RPC endpoint",
      );
    }
    if (run) {
      throw new Error(
        run.err === null
          ? "the route leaves no readable token accounts in a test run"
          : `the route fails in a test run (${describeTransactionError(run.err)})`,
      );
    }
  }
  throw new Error("the route could not be test-run, although the RPC runs other transactions");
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
  private readonly defaultAllowUnverifiedRouter?: boolean;

  constructor(programId: string = DEFAULT_PROGRAM_ID, config: AudrenSwapRouterConfig = {}) {
    this.programId = programId;
    this.defaultProvider = config.defaultProvider ?? "auto";
    this.defaultTimeoutMs = config.timeoutMs ?? 10_000;
    this.defaultAllowedRouters = config.allowedRouterPrograms;
    this.defaultAllowUnverifiedRouter = config.allowUnverifiedRouter;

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

  /**
   * Which router programs a route may use. A list, of the request or else of the router's configuration, binds
   * every adapter. Without a list the developer's own adapters may use any program unless told otherwise, since
   * the program they target is the developer's choice; built-in adapters are held to their known routers.
   */
  private routerPolicy(req: RouterPolicy, adapterId: string): RouterPolicy {
    const allowedRouterPrograms = req.allowedRouterPrograms ?? this.defaultAllowedRouters;
    if (allowedRouterPrograms !== undefined) return { allowedRouterPrograms, allowUnverifiedRouter: false };
    const isBuiltin = (SUPPORTED_AGGREGATORS as readonly string[]).includes(normalizeAggregatorId(adapterId));
    return {
      allowedRouterPrograms: undefined,
      allowUnverifiedRouter: req.allowUnverifiedRouter ?? this.defaultAllowUnverifiedRouter ?? !isBuiltin,
    };
  }

  static applySlippage(quotedOut: bigint, slippageBps: number): bigint {
    if (slippageBps < 0 || slippageBps >= 10_000) throw new RangeError(`Invalid slippageBps ${slippageBps}`);
    return (quotedOut * BigInt(10_000 - slippageBps)) / 10_000n;
  }

  /**
   * Quote a specific aggregator (`"jupiter"`, `"bloxroute"`/`"blox"`, `"titan"`, `"dflow"`,
   * `"okx"`, `"bedrock"`, or custom id) — or `"auto"` to race configured aggregators in
   * parallel and return ranked candidates sorted highest-`outAmount`-first.
   *
   * A quote is only a claim. When one promises, even at its minimum, more than every other aggregator expects while
   * the next two agree with each other, it is ranked last and its candidate carries a `warning`. With one or two
   * quotes nothing tells which is right, so the order stays; `planPrivateSwap` tests the route itself.
   */
  async quote(
    req: SwapAdapterQuoteRequest & { provider?: AggregatorSelection; excludeProviders?: readonly string[] },
  ): Promise<{
    winner: NormalizedSwapQuote;
    rankedQuotes: NormalizedSwapQuote[];
    candidates: SwapQuoteCandidate[];
  }> {
    validateQuoteReq(req);
    const sel = normalizeAggregatorId(req.provider ?? this.defaultProvider);
    const timeoutMs = req.timeoutMs ?? this.defaultTimeoutMs;
    const targets: SwapAggregatorAdapter[] = [];
    const excluded = new Set((req.excludeProviders ?? []).map(normalizeAggregatorId));
    if (sel === "auto") {
      const configured = [...this.adapters.values()].filter((a) => a.isConfigured());
      if (configured.length === 0) throw new Error("No swap aggregator adapters are configured");
      targets.push(...configured.filter((a) => !excluded.has(normalizeAggregatorId(a.id))));
      if (targets.length === 0) throw new Error("Every configured swap aggregator is excluded. Try again later, or configure another one");
    } else {
      if (excluded.has(sel)) throw new Error(`Swap aggregator "${sel}" is both chosen and excluded. Choose another one, or "auto"`);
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
          const answer = await adapter.quote({ ...req, timeoutMs, ...this.routerPolicy(req, adapter.id) });
          const q = { ...answer, priceImpactPct: readPriceImpactPct([answer.priceImpactPct]) };
          // Shared cross-adapter invariants (guards custom adapters too!)
          if (q.inputMint !== req.inputMint || q.outputMint !== req.outputMint || q.inAmount !== req.amount) {
            throw new Error(`${adapter.id} quote mismatched requested mints or inAmount`);
          }
          enforceSlippageFloor(adapter.id, q.outAmount, req.slippageBps, q.minOut);
          quotes.push(q);
          candidates.push({ provider: adapter.id, outAmount: q.outAmount, latencyMs: q.latencyMs });
        } catch (err) {
          candidates.push({ provider: adapter.id, error: shownError(err) });
        }
      }),
    );

    if (quotes.length === 0) {
      const summary = candidates.map((c) => `${c.provider}: ${c.error ?? "failed"}`).join("; ");
      throw new Error(`All swap aggregators failed to quote (${summary})`);
    }
    quotes.sort((a, b) => (b.outAmount > a.outAmount ? 1 : b.outAmount < a.outAmount ? -1 : a.latencyMs - b.latencyMs));
    const [first, second, third] = quotes;
    if (
      first && second && third &&
      first.minOut > second.outAmount &&
      AudrenSwapRouter.applySlippage(second.outAmount, req.slippageBps) <= third.outAmount
    ) {
      quotes.push(quotes.shift()!);
      const entry = candidates.find((c) => c.provider === first.provider);
      if (entry) entry.warning = "promises more than the other aggregators, which agree with each other";
    }
    return { winner: quotes[0]!, rankedQuotes: quotes, candidates };
  }

  /**
   * The route of a card swap (`0x12 CardSwap`) for a quote of `quote()`: built by the quote's aggregator and checked
   * against what the program accepts. Pass its result to `ixCardSwap`. For a swap out of the vault use `planPrivateSwap`.
   */
  async planCardSwap(
    req: Omit<SwapAdapterInstructionsRequest, "userAuthority" | "demoteCardPda" | "dstAta"> & {
      /** The card's address. */
      card: string;
      /** The token account the swap pays into, as in `ixCardSwap`. Audren refuses one that belongs to the card (`7125`). */
      dstAta: string;
      requireNoIntermediateEscrowAtas?: boolean;
      epoch?: number;
    },
  ): Promise<NormalizedSwapRoutePlan> {
    const { epoch = 0, requireNoIntermediateEscrowAtas, card, ...request } = req;
    if (!isPubkeyString(card) || !isPubkeyString(req.dstAta)) throw new Error("planCardSwap needs the addresses of the card and of the token account that receives the output (dstAta)");
    const id = normalizeAggregatorId(req.quote.provider);
    const adapter = this.adapters.get(id);
    if (!adapter) throw new Error(`Unknown swap aggregator "${id}"`);
    return this.buildRoute(adapter, { ...request, userAuthority: card, demoteCardPda: card }, { epoch, requireNoIntermediateEscrowAtas });
  }

  /** The one way from a quote to a plan: completes the request, asks the adapter, and checks what comes back. */
  private async buildRoute(
    adapter: SwapAggregatorAdapter,
    request: SwapAdapterInstructionsRequest,
    settlement: Omit<SettlementContext, "programId">,
  ): Promise<NormalizedSwapRoutePlan> {
    const routerPolicy = this.routerPolicy(request, adapter.id);
    const cardAta = request.cardAta ?? (isCardSwap(request) ? cardAtaPda(this.programId, request.userAuthority).address : undefined);
    const req: SwapAdapterInstructionsRequest = {
      ...request,
      timeoutMs: request.timeoutMs ?? this.defaultTimeoutMs,
      ...routerPolicy,
      ...(cardAta === undefined ? {} : { cardAta }),
    };
    req.outerWritablePubkeys = swapWritableAccounts(req);
    return validateAnyRoutePlan(await adapter.swapInstructions(req), req, routerPolicy, { ...settlement, programId: this.programId });
  }

  /**
   * Plans a swap out of the vault: finds both vaults, asks the chosen aggregator (or `"auto"`, all of them), and returns
   * the best route that a simulation against the current chain state has shown to work. Prove and open the escrow only
   * with such a plan. Every route is tested, those of custom adapters too; when none can be tested, this throws.
   *
   * `escrowSalt` comes from `deriveDefiEphemeralRandom`, new for every plan. The escrow address depends on it, so an
   * address that was only quoted says nothing about the note. The built-in adapters do not send it at all. A custom
   * adapter that does not declare `keepsUserAuthorityPrivate` gets it once its route is built, and is then listed in
   * `escrowAddressSharedWith`. When such an adapter binds the address into its quote, it is asked again: the new quote
   * must still pay at least the minimum output of the one that won, and that minimum is what the settlement enforces.
   *
   * `amount` is what leaves the vault. When the input token takes a transfer fee, less reaches the escrow, and the route
   * is quoted and built for that.
   *
   * If the settlement fails all the same, cancel the ticket (`ixSettleDefiEscrow` with `cancelKey`), which returns the
   * input to the vault at once, and plan again with that aggregator in `excludeProviders`.
   */
  async planPrivateSwap(
    req: Omit<SwapAdapterQuoteRequest, "userAuthority"> & {
      epoch: number;
      nf1: Uint8Array;
      escrowSalt: Uint8Array;
      /** Reads both vaults and tests every route, e.g. a `SolanaRpcClient`. It is not told the escrow address. */
      rpc: SwapPlanRpc;
      provider?: AggregatorSelection;
      /** Aggregators to leave out, for example the one whose route just failed to settle. */
      excludeProviders?: readonly string[];
      useSharedAccounts?: boolean;
      /** Taken off the minimum output. Defaults to the output token's own transfer fee on that minimum. */
      outFeeAtomic?: bigint;
      outerWritablePubkeys?: ReadonlySet<string>;
      /**
       * Refuse a route that needs a token account of the escrow for another token, because nothing closes it. A route
       * that goes through another token inside the router's own accounts is fine.
       */
      requireNoIntermediateEscrowAtas?: boolean;
      verifySettlementTxFit?: boolean;
      settlementPayer?: string;
      /**
       * The key that will co-sign the settlement, when the destination vault has a deposit attester. It is checked
       * against the vault, and a plan without it stops with a message that names the key.
       */
      dstDepositAttester?: string;
      /**
       * The same for the source vault. It has to sign only for a route that leaves input over, because the rest goes
       * back to that vault; without it, such a route is not chosen.
       */
      srcDepositAttester?: string;
    },
  ): Promise<{
    escrowAuthority: PdaResult;
    /** What the ticket is bound to. Spread it into `computeTicketOpenCtx`, `ixOpenDefiEscrow` and `ixSettleDefiEscrow`. */
    terms: PrivateSwapTerms;
    /** The escrow's token accounts. Create all of them before the ticket is opened. */
    accounts: RequiredEscrowAta[];
    /** `executeRouter` of `ixSettleDefiEscrow`. */
    execute: { routerProg: string; routerAccs: AccountMeta[]; routerIxData: Uint8Array };
    quote: NormalizedSwapQuote;
    candidates: SwapQuoteCandidate[];
    plan: NormalizedSwapRoutePlan;
    /** What the route paid out in the test run, before the output token's own transfer fee. */
    testedOutAmount: bigint;
    /** Providers that learned the escrow address, also when their route was not chosen. Empty with the built-in ones. */
    escrowAddressSharedWith: string[];
  }> {
    if (!req.rpc) {
      throw new Error("planPrivateSwap needs rpc, for example new SolanaRpcClient(url): it tests each route on the current chain state before any funds are locked");
    }
    const escrowAuthority = escrowAuthPda(this.programId, req.epoch, req.nf1, req.escrowSalt);
    // Adapters get the request without what identifies the note.
    const { epoch: _epoch, nf1: _nf1, escrowSalt: _salt, rpc: _rpc, ...quoteReq } = req;
    validateQuoteReq({ ...quoteReq, userAuthority: escrowAuthority.address });
    const { src, dst, bench } = await prepareRouteTest(this.programId, req);
    quoteReq.amount = bench.netInput;
    const isRace = normalizeAggregatorId(req.provider ?? this.defaultProvider) === "auto";
    const sharedWith = new Set<string>();
    const keepsPrivate = (provider: string): boolean =>
      this.adapters.get(normalizeAggregatorId(provider))?.capabilities.keepsUserAuthorityPrivate === true;
    const share = (provider: string): void => {
      if (!keepsPrivate(provider)) sharedWith.add(provider);
    };

    const { rankedQuotes, candidates } = await this.quote({
      ...quoteReq,
      userAuthority: isRace ? throwawayRouteUser() : escrowAuthority.address,
    });

    const failures: string[] = [];
    let best: { quote: NormalizedSwapQuote; plan: NormalizedSwapRoutePlan; testedOutAmount: bigint } | undefined;
    for (const rankedQuote of rankedQuotes) {
      // A quote is the most its aggregator promises, so a route that claims less than the best one delivered is not
      // tested. Nor does another provider learn the escrow address only because it might be better.
      if (best && (rankedQuote.outAmount <= best.testedOutAmount || !keepsPrivate(rankedQuote.provider))) continue;
      let candidateQuote = rankedQuote;
      try {
        const adapter = this.adapters.get(normalizeAggregatorId(rankedQuote.provider));
        share(rankedQuote.provider);
        if (isRace && adapter?.capabilities.quoteRequiresUserPubkey && !keepsPrivate(rankedQuote.provider)) {
          candidateQuote = (await this.quote({ ...quoteReq, provider: rankedQuote.provider, userAuthority: escrowAuthority.address })).winner;
          if (candidateQuote.outAmount < rankedQuote.minOut) {
            throw new Error("the price fell below the quoted minimum output before the route was built");
          }
          if (candidateQuote.minOut < rankedQuote.minOut) candidateQuote = { ...candidateQuote, minOut: rankedQuote.minOut };
        }
        const request = {
          quote: candidateQuote,
          userAuthority: escrowAuthority.address,
          inputTokenProgram: src.tokenProgram,
          outputTokenProgram: dst.tokenProgram,
          useSharedAccounts: req.useSharedAccounts,
          outFeeAtomic: req.outFeeAtomic ?? bench.transferFee(candidateQuote.minOut),
          feeAccountAta: req.feeAccountAta,
          feeOwnerWallet: req.feeOwnerWallet,
          outerWritablePubkeys: req.outerWritablePubkeys,
          allowedRouterPrograms: req.allowedRouterPrograms,
          allowUnverifiedRouter: req.allowUnverifiedRouter,
          requireNoIntermediateEscrowAtas: req.requireNoIntermediateEscrowAtas,
          timeoutMs: req.timeoutMs,
          signal: req.signal,
        };
        if (!adapter) throw new Error(`Unknown swap aggregator "${shownLabel(rankedQuote.provider)}"`);
        const plan = await this.buildRoute(adapter, request, {
          epoch: req.epoch,
          assets: [src.asset, dst.asset],
          nf1: req.nf1,
          signers: [req.settlementPayer, dst.attester, src.attester],
          requireNoIntermediateEscrowAtas: req.requireNoIntermediateEscrowAtas,
        });
        await assertRouteUsesNothingOfAudren(req.rpc, this.programId, plan, escrowAuthority.address);
        if (req.verifySettlementTxFit) {
          const syntheticPayer = base58Encode(sha256Slices(utf8("audren/synthetic-settle-payer/v1")));
          const fit = checkDefiSettlementTxFit({
            audrenProgramId: this.programId,
            epoch: req.epoch,
            payer: req.settlementPayer ?? syntheticPayer,
            nf1: req.nf1,
            escrowSalt: req.escrowSalt,
            srcAsset: src.asset,
            srcTokProg: src.tokenProgram,
            dstAsset: dst.asset,
            dstTokProg: dst.tokenProgram,
            routerProg: plan.routerProgramId,
            routerAccs: plan.remainingAccounts,
            routerIxData: plan.routerIxData,
            dstDepositAttester: dst.attester,
            srcDepositAttester: src.attester,
          });
          if (!fit.ok) {
            throw new Error(fit.error ?? "Settlement transaction exceeds Solana Tx v1 limits");
          }
        }
        const testedOutAmount = await testRunRoute(bench, plan, escrowAuthority.address);
        if (!best || testedOutAmount > best.testedOutAmount) best = { quote: candidateQuote, plan, testedOutAmount };
      } catch (err) {
        const msg = shownError(err);
        failures.push(`${rankedQuote.provider}: ${msg}`);
        const entry = candidates.find((c) => c.provider === rankedQuote.provider);
        if (entry) entry.error = msg;
      }
    }
    if (!best) {
      throw new Error(`No aggregator produced a route that works (${failures.join("; ")}). ${NOTHING_MOVED}`);
    }
    const { plan } = best;
    const owner = escrowAuthority.address;
    const escrowAccount = (mint: string, tokenProgram: string): RequiredEscrowAta => ({ ata: associatedTokenAddress(owner, mint, tokenProgram).address, owner, mint, tokenProgram });
    const input = escrowAccount(req.inputMint, src.tokenProgram);
    const output = escrowAccount(req.outputMint, dst.tokenProgram);
    return {
      escrowAuthority,
      terms: {
        programId: this.programId,
        epoch: req.epoch,
        nf1: req.nf1,
        escrowSalt: req.escrowSalt,
        srcAssetId: src.assetId,
        srcMint: req.inputMint,
        srcTokProg: src.tokenProgram,
        srcVault: assetVaultPda(this.programId, req.epoch, src.assetId).address,
        escrowSrcAta: input.ata,
        dstAssetId: dst.assetId,
        dstMint: req.outputMint,
        dstTokProg: dst.tokenProgram,
        dstVault: assetVaultPda(this.programId, req.epoch, dst.assetId).address,
        escrowDstAta: output.ata,
        swapInAmount: req.amount,
        minOut: plan.effectiveMinOut,
        refundLeftover: true,
        nRouter: plan.remainingAccounts.length,
        routerProg: plan.routerProgramId,
        routerIxHash: plan.routerIxHash,
        routerAccsHash: plan.routerAccsHash,
        dstDepositAttester: dst.attester,
        srcDepositAttester: src.attester,
      },
      accounts: [input, output, ...plan.intermediateEscrowAtas],
      execute: { routerProg: plan.routerProgramId, routerAccs: plan.remainingAccounts, routerIxData: plan.routerIxData },
      ...best,
      candidates,
      escrowAddressSharedWith: [...sharedWith],
    };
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
 *
 * The escrow's token accounts, and the mint of a Token-2022 one, are marked writable as the settlement marks them. Name
 * such a mint in `outerWritablePubkeys` when the instruction lists it without the escrow's token account for it.
 */
export function planArbitraryEscrowCpi(params: {
  audrenProgramId: string;
  epoch: number;
  nf1: Uint8Array;
  escrowSalt: Uint8Array;
  /** Input and output of the settlement. The program refuses a CPI that lists one of their vault accounts. */
  assets: readonly [AssetRef, AssetRef];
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
  const escrowAuthority = escrowAuthPda(params.audrenProgramId, params.epoch, params.nf1, params.escrowSalt);
  if (!params.remainingAccounts.some((a) => a.pubkey === escrowAuthority.address)) {
    throw new Error(
      `remainingAccounts must include escrowAuthority (${escrowAuthority.address}) so Audren's invoke_signed CPI can pass the escrow signer`,
    );
  }
  const listed = new Set(params.remainingAccounts.map((a) => a.pubkey));
  const reserved = settlementAccounts(params.audrenProgramId, params.epoch, params.assets, params.nf1);
  const taken = [...listed].find((key) => reserved.has(key));
  if (taken !== undefined) throw new Error(refusedAccount("The", taken));
  const remainingAccounts = normalizeRouterAccountsForHash(params.remainingAccounts, {
    outerWritablePubkeys: outerWritableAccounts({
      authority: escrowAuthority.address,
      // Any listed account may be a mint. The escrow's token accounts show which ones are.
      mints: [...listed].map((mint) => ({ mint })),
      listed,
      further: params.outerWritablePubkeys,
    }),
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
  const nonceBytes = u64le(BigInt(nonce));
  const burnerSeed = sha256Slices(utf8("audren/defi-burner/v2|"), masterSeed32, nonceBytes);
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
}

export interface KaminoLendReserveAccounts {
  reserve: string;
  lendingMarket: string;
  lendingMarketAuthority: string;
  /** The token the reserve lends out, and the share token it gives for it. */
  liquidity: AssetRef;
  reserveLiquiditySupply: string;
  collateral: AssetRef;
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

  constructor(audrenProgramId: string = DEFAULT_PROGRAM_ID) {
    this.audrenProgramId = audrenProgramId;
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
    escrowSalt: Uint8Array;
    reserveAccounts: KaminoLendReserveAccounts;
    liquidityAmount: bigint;
    outerWritablePubkeys?: ReadonlySet<string>;
  }): ArbitraryEscrowCpiPlan {
    const escrow = escrowAuthPda(this.audrenProgramId, params.epoch, params.nf1, params.escrowSalt);
    const liqTok = params.reserveAccounts.liquidityTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const collTok = params.reserveAccounts.collateralTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const escSrcAta = associatedTokenAddress(escrow.address, params.reserveAccounts.liquidity.mint, liqTok).address;
    const escDstAta = associatedTokenAddress(escrow.address, params.reserveAccounts.collateral.mint, collTok).address;
    const data = new Uint8Array(16);
    data.set(KaminoPrivateClient.KLEND_DEPOSIT_RESERVE_LIQUIDITY_DISC, 0);
    data.set(u64le(params.liquidityAmount), 8);

    const outerWritable = new Set<string>(params.outerWritablePubkeys ?? []);
    outerWritable.add(escSrcAta);
    outerWritable.add(escDstAta);
    if (liqTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.liquidity.mint);
    if (collTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.collateral.mint);

    const accounts: AccountMeta[] = [
      { pubkey: escrow.address, isSigner: false, isWritable: false }, // owner (readonly CPI signer!)
      { pubkey: params.reserveAccounts.reserve, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.lendingMarket, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.lendingMarketAuthority, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.liquidity.mint, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserveLiquiditySupply, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.collateral.mint, isSigner: false, isWritable: true },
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
      escrowSalt: params.escrowSalt,
      assets: [params.reserveAccounts.liquidity, params.reserveAccounts.collateral],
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
    escrowSalt: Uint8Array;
    reserveAccounts: KaminoLendReserveAccounts;
    collateralAmount: bigint;
    outerWritablePubkeys?: ReadonlySet<string>;
  }): ArbitraryEscrowCpiPlan {
    const escrow = escrowAuthPda(this.audrenProgramId, params.epoch, params.nf1, params.escrowSalt);
    const liqTok = params.reserveAccounts.liquidityTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const collTok = params.reserveAccounts.collateralTokenProgram ?? SPL_TOKEN_PROGRAM_ID;
    const escSrcAta = associatedTokenAddress(escrow.address, params.reserveAccounts.collateral.mint, collTok).address;
    const escDstAta = associatedTokenAddress(escrow.address, params.reserveAccounts.liquidity.mint, liqTok).address;
    const data = new Uint8Array(16);
    data.set(KaminoPrivateClient.KLEND_REDEEM_RESERVE_COLLATERAL_DISC, 0);
    data.set(u64le(params.collateralAmount), 8);

    const outerWritable = new Set<string>(params.outerWritablePubkeys ?? []);
    outerWritable.add(escSrcAta);
    outerWritable.add(escDstAta);
    if (liqTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.liquidity.mint);
    if (collTok === TOKEN_2022_PROGRAM_ID) outerWritable.add(params.reserveAccounts.collateral.mint);

    const accounts: AccountMeta[] = [
      { pubkey: escrow.address, isSigner: false, isWritable: false }, // owner (readonly CPI signer!)
      { pubkey: params.reserveAccounts.lendingMarket, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.reserve, isSigner: false, isWritable: true },
      { pubkey: params.reserveAccounts.lendingMarketAuthority, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.liquidity.mint, isSigner: false, isWritable: false },
      { pubkey: params.reserveAccounts.collateral.mint, isSigner: false, isWritable: true },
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
      escrowSalt: params.escrowSalt,
      assets: [params.reserveAccounts.liquidity, params.reserveAccounts.collateral],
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
    };
  }

  planPrivateLendingSupply(params: {
    epoch: number;
    nf1: Uint8Array;
    escrowSalt: Uint8Array;
    reserveAddress: string;
    liquidityMint: string;
    collateralMint: string;
    amount: bigint;
    minCollateralOut: bigint;
  }): KaminoActionPlan {
    const escrow = escrowAuthPda(this.audrenProgramId, params.epoch, params.nf1, params.escrowSalt).address;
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
    };
  }

  planPrivateLendingRedeem(params: {
    epoch: number;
    nf1: Uint8Array;
    escrowSalt: Uint8Array;
    reserveAddress: string;
    collateralMint: string;
    liquidityMint: string;
    collateralAmount: bigint;
    minLiquidityOut: bigint;
  }): KaminoActionPlan {
    const escrow = escrowAuthPda(this.audrenProgramId, params.epoch, params.nf1, params.escrowSalt).address;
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
    const rows = await readJson(res, "Jupiter Lend");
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
   * - Permits ONLY ComputeBudget, ATA `CreateIdempotent` (`data = [1]`) with `payer === owner === ephemeralSigner`
   *   for the asset's or the share's account,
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
    const payload = await readJson(res, "Jupiter Lend");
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
        const ata = solIx.keys[1]?.pubkey;
        const ataOk = ata === params.expectedSrcAta || ata === params.expectedDstAta;
        if (!isCreateIdempotent || !payerOk || !ownerOk || !ataOk || solIx.keys.length < 6) {
          throw new Error(`Jupiter Lend ${params.endpoint} returned unsafe ATA instruction (only CreateIdempotent of ephemeralSigner's asset and share accounts allowed)`);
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
        `Jupiter Lend ${params.endpoint} returned disallowed program ${shownKey(solIx.programId)} (only Earn, ComputeBudget, and signer-owned ATA CreateIdempotent are permitted)`,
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
