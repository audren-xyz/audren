/**
 * HTTP client for any Audren Gateway (`https://gateway.audren.xyz`,
 * `https://devnet-gateway.audren.xyz`, or any self-hosted `audren-gateway/v1` endpoint).
 *
 * Supports all three on-chain fee settlement modes:
 * 1. `transfer` (`ASSET_MODE_PRIVATE`): shielded `cm2` fee note verified via gateway read-only FVK.
 * 2. `withdraw` (`ASSET_MODE_PUBLIC` / `WITHDRAW_FLAG_UNWRAP_WSOL`): public fee deduction.
 * 3. `exec_escrow` (`ExecViaEscrow` `0x15`): input-leg fee or `EXEC_FLAG_FEE_ON_OUTPUT`.
 */

import type { RouterAccountMeta, RouterSwapInstruction } from './swap.js';
import { PROTOCOL_VERSION, WSOL_MINT } from './constants.js';
import { base58Decode, deriveRootsPdaSync, isValidAudrenAddress, toPubkeyBytes } from './pda.js';
import {
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  BALANCE_PROOF_SCHEMA,
  MAX_BALANCE_PROOF_SUB_PROOFS,
  MAX_VERIFIER_DOMAIN_BYTES,
  decodeBalanceProofHeader,
  encodeBalanceProofHeader,
  parseStrictBalanceProofJson,
  sanitizeBalanceProofInputString,
  type ThresholdBalanceProof,
} from './balance-proof.js';

const MAX_TIMEOUT_MS = 2_147_483_647;
const MAX_GATEWAY_RESPONSE_BYTES = 1_048_576;
const MAX_GATEWAY_ERROR_MSG_CHARS = 512;
const VALID_GATEWAY_ERROR_CODE_RE = /^[A-Z0-9_]{1,64}$/;

function sanitizeGatewayErrorMessage(raw: string): string {
  const cleaned = raw.replace(/[\x00-\x1f\x7f-\x9f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (cleaned.length <= MAX_GATEWAY_ERROR_MSG_CHARS) return cleaned;
  return `${cleaned.slice(0, MAX_GATEWAY_ERROR_MSG_CHARS - 3)}...`;
}

function sanitizeGatewayErrorCode(raw: unknown): string | undefined {
  return typeof raw === 'string' && VALID_GATEWAY_ERROR_CODE_RE.test(raw) ? raw : undefined;
}

async function readResponseTextBounded(res: Response, maxBytes: number): Promise<string> {
  const cl = res.headers?.get?.('content-length');
  if (cl && /^\d+$/.test(cl) && Number(cl) > maxBytes) {
    await res.body?.cancel?.().catch(() => {});
    throw new AudrenGatewayError(`Gateway response exceeded ${maxBytes} byte limit`, {
      status: res.status || 502,
      code: 'RESPONSE_TOO_LARGE',
    });
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    const byteLen = new TextEncoder().encode(text).byteLength;
    if (byteLen > maxBytes) {
      throw new AudrenGatewayError(`Gateway response exceeded ${maxBytes} byte limit`, {
        status: res.status || 502,
        code: 'RESPONSE_TOO_LARGE',
      });
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new AudrenGatewayError(`Gateway response exceeded ${maxBytes} byte limit`, {
          status: res.status || 502,
          code: 'RESPONSE_TOO_LARGE',
        });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function normalizeTimeoutMs(raw: number | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) {
    throw new RangeError(`timeoutMs must be a non-negative finite number (got ${typeof raw})`);
  }
  return Math.min(MAX_TIMEOUT_MS, Math.trunc(raw));
}

function normalizeHoldingsProofHeaderInput(raw: string | ThresholdBalanceProof): string {
  if (typeof raw !== 'string') {
    const encoded = encodeBalanceProofHeader(raw);
    const decoded = decodeBalanceProofHeader(encoded);
    if (
      decoded.schema !== BALANCE_PROOF_SCHEMA ||
      decoded.proofs.length === 0 ||
      decoded.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'holdingsProof must use audren-balance-proof/v2 with 1..=8 sub-proofs',
      );
    }
    return encoded;
  }
  const cleaned = sanitizeBalanceProofInputString(raw);
  if (!cleaned) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'holdingsProof header string must not be empty',
    );
  }
  if (cleaned.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = parseStrictBalanceProofJson(cleaned);
    } catch (err) {
      if (err instanceof AudrenBalanceProofError) throw err;
      throw new AudrenBalanceProofError('INVALID_FORMAT', 'invalid holdingsProof JSON string', {
        cause: err,
      });
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'holdingsProof JSON string must decode to an object',
      );
    }
    const header = encodeBalanceProofHeader(parsed as ThresholdBalanceProof);
    const decoded = decodeBalanceProofHeader(header);
    if (
      decoded.schema !== BALANCE_PROOF_SCHEMA ||
      decoded.proofs.length === 0 ||
      decoded.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS
    ) {
      throw new AudrenBalanceProofError(
        'INVALID_FORMAT',
        'holdingsProof must use audren-balance-proof/v2 with 1..=8 sub-proofs',
      );
    }
    return header;
  }
  // Validate compact base64url header strictly so malformed inputs fail fast client-side.
  const decoded = decodeBalanceProofHeader(cleaned);
  if (
    decoded.schema !== BALANCE_PROOF_SCHEMA ||
    decoded.proofs.length === 0 ||
    decoded.proofs.length > MAX_BALANCE_PROOF_SUB_PROOFS
  ) {
    throw new AudrenBalanceProofError(
      'INVALID_FORMAT',
      'holdingsProof must use audren-balance-proof/v2 with 1..=8 sub-proofs',
    );
  }
  return cleaned;
}

export type RelayCluster = 'mainnet' | 'devnet';
export type RelayOperation = 'transfer' | 'withdraw' | 'exec_escrow';

/** Canonical `audren-gateway/v1` machine-readable HTTP error codes. */
export type AudrenGatewayErrorCode =
  | 'INVALID_REQUEST'
  | 'CLUSTER_MISMATCH'
  | 'FIREWALL_REJECTED'
  | 'DUPLICATE_NULLIFIER'
  | 'INVALID_PAGE_PDA'
  | 'AMOUNT_TOO_SMALL'
  | 'COST_CEILING_EXCEEDED'
  | 'TX_TOO_LARGE'
  | 'AUTH_REQUIRED'
  | 'FEE_REQUIRED'
  | 'INSUFFICIENT_FEE'
  | 'PAYMENT_REQUIRED'
  | 'GEO_BLOCKED'
  | 'HOLDINGS_PROOF_REQUIRED'
  | 'INVALID_HOLDINGS_PROOF'
  | 'POLICY_DENIED'
  | 'NOT_FOUND'
  | 'NULLIFIER_IN_FLIGHT'
  | 'PAYLOAD_TOO_LARGE'
  | 'SIMULATION_FAILED'
  | 'SIMULATION_INCOMPLETE'
  | 'TRANSACTION_REVERTED'
  | 'DEADLINE_EXCEEDED'
  | 'RATE_LIMITED'
  | 'OUTFLOW_CAP_EXCEEDED'
  | 'REVERT_BURN_CIRCUIT_BREAKER'
  | 'INTERNAL_ERROR'
  | 'LANE_ROLLOVER_BUSY'
  | 'POOL_PAUSED'
  | 'POOL_HARD_FROZEN'
  | 'GUARD_UNAVAILABLE'
  | 'FEE_OVERFLOW'
  | 'RPC_UNAVAILABLE'
  | 'RPC_CLUSTER_MISMATCH'
  | 'SLOT_SKEW'
  | 'SCREENING_UNAVAILABLE'
  | 'PRICE_FEED_UNAVAILABLE'
  | 'HOLDINGS_VERIFICATION_UNAVAILABLE'
  | 'POLICY_ERROR'
  | 'LOW_BALANCE'
  | 'UNSUPPORTED_MEDIA_TYPE'
  | 'TIMEOUT'
  | 'NETWORK_ERROR'
  | 'INVALID_RESPONSE'
  | 'INVALID_FEE_QUOTE'
  | 'INVALID_SUBMIT_RESPONSE'
  | 'GATEWAY_ERROR'
  | 'RESPONSE_TOO_LARGE'
  | 'UNEXPECTED_REDIRECT';

export interface RelayLimitsInfo {
  maxBodyBytes: number;
  maxTxOutflowLamports: string;
  maxPriorityFeeLamports: string;
  sponsoredPerIpPerHour: number;
  sponsoredPerIpPerDay: number;
  sponsoredCooldownSec: number;
  selfPayPerIpPer10m: number;
  [key: string]: unknown;
}

export interface RelayAdminStatsSnapshot {
  utcDay: string;
  totalTxs: number;
  sponsoredTxs: number;
  selfPayingTxs: number;
  exemptTxs: number;
  sponsoredLamports: string;
  dailyBudgetLamports: string;
  burnedRevertLamports: string;
  revertCount: number;
  activeInflightNullifiers: number;
  pendingBroadcasts: number;
  [key: string]: unknown;
}

export interface RelayAdminStatsResponse {
  ok: boolean;
  cluster?: RelayCluster;
  stats?: RelayAdminStatsSnapshot;
  [key: string]: unknown;
}

export interface RelayAdminRefillEntry {
  payerPubkey: string;
  action:
    | 'unwrapped'
    | 'sent_unconfirmed'
    | 'skipped_healthy'
    | 'skipped_low_wsol'
    | 'skipped_locked'
    | 'failed'
    | (string & {});
  signature?: string;
  netGainLamports?: string;
  reason?: string;
  [key: string]: unknown;
}

export interface RelayAdminRefillResponse {
  ok: boolean;
  cluster?: RelayCluster;
  results?: RelayAdminRefillEntry[];
  [key: string]: unknown;
}

export interface RelayRentSchedule {
  nullifierRentLamports: string;
  nfPageRentPerNfLamports: string;
  noteRentPerLeafLamports: string;
  kemRentPerCapsuleLamports: string;
  ataRentLamports: string;
  swapBaselineLamports: string;
}

export interface RelayRootHistoryInfo {
  poolId: number;
  pda: string;
  rootsPda: string;
  vkId: number | null;
  latestSlot?: string | number;
  stableSlot?: string | number;
  stableEpochId?: string | number;
  epochInterval?: string | number;
  slotCount?: number;
  epochCount?: number;
}

export interface RelayAuthInfo {
  mode: 'none' | 'apikey' | 'jwt' | 'either' | string;
  required: boolean;
  infoRequiresAuth: boolean;
  [key: string]: unknown;
}

export interface HoldingsGatePolicyInfo {
  mode: 'require_proof' | 'sponsor_if_proven';
  mint: string;
  minThreshold: string;
  verifierDomain: string;
  poolId: number;
  requireExpiry: boolean;
  challengeBucketSec: number | null;
  grantFeeExempt: boolean;
  tierLabel: string;
  maxSubProofs?: number;
  maxProofAgeSec?: number | null;
  maxRootAgeSlots?: string | null;
  commitment?: 'confirmed' | 'finalized';
}

const MULTI_TENANT_PUBLIC_SUFFIXES = new Set([
  'workers.dev',
  'pages.dev',
  'vercel.app',
  'netlify.app',
  'herokuapp.com',
  'onrender.com',
  'fly.dev',
  'github.io',
  'appspot.com',
  'cloudfront.net',
  'amazonaws.com',
  'azurewebsites.net',
  'run.app',
  'web.app',
  'firebaseapp.com',
  'railway.app',
  'deno.dev',
  'val.run',
  'koyeb.app',
  'fastly.net',
]);

const GENERIC_CCTLD_SECOND_LEVEL_LABELS = new Set([
  'ac',
  'co',
  'com',
  'ed',
  'edu',
  'go',
  'gob',
  'gov',
  'gr',
  'id',
  'lg',
  'mil',
  'ne',
  'net',
  'or',
  'org',
  'sch',
]);

function isSharedParentSuffix(domain: string): boolean {
  if (!domain.includes('.')) return true;
  if (MULTI_TENANT_PUBLIC_SUFFIXES.has(domain)) return true;
  const labels = domain.split('.');
  // Reject 2-label ccTLD public suffixes such as co.za, co.uk, com.br, com.au, co.kr, org.jp, etc.
  if (
    labels.length === 2 &&
    labels[1]!.length === 2 &&
    GENERIC_CCTLD_SECOND_LEVEL_LABELS.has(labels[0]!)
  ) {
    return true;
  }
  // Reject nested multi-tenant cloud roots (e.g., <account>.workers.dev, <region>.amazonaws.com).
  if (labels.length >= 2) {
    const tail2 = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
    if (MULTI_TENANT_PUBLIC_SUFFIXES.has(tail2)) return true;
  }
  return false;
}

/**
 * Validates that an advertised Gateway `policy.holdingsGate.verifierDomain` belongs to the
 * Gateway URL's own origin (exact hostname match or non-shared registrable parent domain, e.g.
 * `gateway.audren.xyz` -> `audren.xyz`). Prevents malicious custom Gateways from harvesting
 * stateless VIP proofs for unrelated victim verifier domains or shared hosting suffixes.
 */
export function isGatewayVerifierDomainAllowed(
  gatewayUrl: string,
  verifierDomain: string,
): boolean {
  if (typeof gatewayUrl !== 'string' || typeof verifierDomain !== 'string') return false;
  let gwHost: string;
  try {
    gwHost = new URL(gatewayUrl.trim()).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return false;
  }
  const domain = verifierDomain.trim().toLowerCase().replace(/\.$/, '');
  if (!gwHost || !domain || domain.length > MAX_VERIFIER_DOMAIN_BYTES) return false;
  if (
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/.test(
      domain,
    )
  ) {
    return false;
  }
  if (gwHost === domain) return true;
  if (isSharedParentSuffix(domain)) return false;
  return gwHost.endsWith(`.${domain}`);
}

export interface RelayAllowedPreIxRule {
  programId: string;
  discriminatorPrefixHex: string;
  maxDataLen: number;
}

export interface RelayInfoResponse {
  spec: 'audren-gateway/v1';
  configured: boolean;
  protocolVersion: number;
  cluster: RelayCluster;
  programId: string;
  allowedPoolIds: number[];
  relayerPubkey: string | null;
  relayerPubkeys?: string[];
  lowBalance?: boolean;
  /** Explicit escrow shard IDs (`0..=15`) permitted by this Gateway (omitted or all 16 when unrestricted). */
  escrowShards?: number[];
  feeOwner: string | null;
  relayerShieldedAddress?: string | null;
  rootsPda: string;
  rootHistory?: RelayRootHistoryInfo;
  balanceSol: null;
  rentSchedule?: RelayRentSchedule | null;
  feeModel: 'free' | 'offchain' | 'onchain' | 'hybrid';
  acceptedFeeMints: string[];
  capabilities: string[];
  auth: RelayAuthInfo;
  limits: RelayLimitsInfo;
  supportedOperations?: {
    transfer?: {
      maxBatchSize?: number;
      shieldedCm2Fee?: boolean;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
  policy: {
    baseSwapFeeBps?: number;
    maxSelfPayBps?: number;
    microSwapFeeBps?: number;
    selfPayMarginBps?: number;
    geoBlocking?: boolean;
    geoRestricted: boolean;
    screeningEnabled: boolean;
    allowPublicOnboardingSubsidy: boolean;
    allowMicroSubsidy: boolean;
    customTargetAllowlist?: boolean;
    allowedTargetPrograms: string[] | null;
    /** Advertised zero-signer preparatory instruction allowlist (empty array means none permitted). */
    allowedPreIxRules?: RelayAllowedPreIxRule[];
    /** Advertised Mode 3 ZK holdings gate / VIP fee-sponsorship policy (when enabled on the Gateway). */
    holdingsGate?: HoldingsGatePolicyInfo;
    [key: string]: unknown;
  };
  termsUrl?: string | null;
  policyUrl?: string | null;
  aggregators?: unknown;
  allowedPreIxPrograms?: string[];
  [key: string]: unknown;
}

export interface RelayFeeQuoteRequest {
  cluster?: RelayCluster;
  op: RelayOperation;
  /** Target pool ID (defaults to Gateway's first configured pool when omitted). */
  poolId?: number;
  /** Required for `withdraw` / `exec_escrow` and priced self-pay transfers; omit on sponsored transfers to avoid revealing hidden shielded mints. */
  mint?: string;
  amount?: string | bigint;
  unwrapWsol?: boolean;
  feeOnOutput?: boolean;
  outputCount?: number;
  /** Number of X-Wing KEM capsules attached (`0..=2`), used for v2 KEM page rent estimation. */
  kemCount?: number;
  omitNf1?: boolean;
  missingAtaCount?: number;
  extraAtaMints?: string[];
  relayerPubkey?: string;
  /** Optional `ExecViaEscrow` (`0x15`) target program ID for operator per-protocol toll/bps schedules. */
  targetProgramId?: string;
}

export interface RelayFeeQuoteResponse {
  ok: boolean;
  cluster: RelayCluster;
  op: RelayOperation;
  relayerPubkey: string | null;
  feeOwner: string | null;
  billingMode: 'self_paying' | 'sponsored';
  feeSide: 'in' | 'out' | 'shielded_cm2';
  feeMint: string;
  feeTokenProgram: string | null;
  feeDecimals: number;
  feeRecipient: string | null;
  feeShieldedAddress: string | null;
  feeRecipientExists: boolean;
  needsFeeAtaSetup: boolean;
  relayerFee: string;
  /** Minimum flat fee floor in base units of `feeMint` (independent of `amount` / percentage bps). */
  minFlatFeeUnits: string;
  feeBps: number;
  /** Maximum percentage fee ceiling in bps for this mint/op, or `null` when unbounded. */
  maxFeeBps: number | null;
  estimatedRelayCostLamports: string;
  estimatedRelayCostUsd: number | null;
  /** Optional worst-case Token-2022 transfer fee config of `feeMint` (present for Token-2022 fee mints, `null` otherwise). */
  feeMintTransferFee?: { bps: number; maxFee: string } | null;
  validUntilUnix: number;
  reason: string;
  [key: string]: unknown;
}

export interface RelaySetupAta {
  owner: string;
  mint: string;
  tokenProgram: string;
}

export interface RelayInstructionPayload {
  instructionDataB64: string;
  accounts: RouterAccountMeta[];
}

export interface RelayInnocenceProof {
  aspId: string;
  aspRootHex: string;
  proofB64: string;
}

export interface RelaySubmitRequest {
  cluster?: RelayCluster;
  /** Single-instruction wire payload (omit when passing batched `instructions`). */
  instructionDataB64?: string;
  /** Single-instruction accounts (omit when passing batched `instructions`). */
  accounts?: RouterAccountMeta[];
  /**
   * Optional multi-instruction batch (up to 2 free or 1 paid parallel `2 -> 1` private `Transact`
   * merges packed into one Solana Transaction v1 `0x81`).
   */
  instructions?: RelayInstructionPayload[];
  setupAtas?: RelaySetupAta[];
  /** Optional zero-signer crank pre-instructions allowlisted strictly for `ExecViaEscrow` (`0x15`). */
  preInstructions?: RouterSwapInstruction[];
  computeUnitLimit?: number;
  /** Optional Solana Transaction v1 heap size in bytes (`32_768..=262_144`, multiple of `1024`), e.g. for bloXroute split routes. */
  heapSize?: number;
  priorityFeeLamports?: string | bigint | number;
  /**
   * Optional upper bound on Solana `lastValidBlockHeight`; gateway rejects with `408 DEADLINE_EXCEEDED`
   * before broadcast if blockhash refresh would exceed this deadline.
   * Note: Solana `getLatestBlockhash` returns `lastValidBlockHeight ≈ currentBlockHeight + 150`,
   * so callers should set `maxValidBlockHeight >= currentBlockHeight + 150 + slack`.
   */
  maxValidBlockHeight?: number | bigint;
  /** Optional forward-compatible Layer 2 Proof-of-Innocence attestation payload. */
  innocenceProof?: RelayInnocenceProof;
}

export interface RelaySubmitResponse {
  ok: true;
  /** `'confirmed'` on HTTP 200; `'sent_unconfirmed'` on HTTP 202 when broadcast confirmation timed out or upstream transport returned an ambiguous result (tx may still land or expire). */
  status: 'confirmed' | 'sent_unconfirmed';
  signature: string;
  cluster: RelayCluster;
  relayerPubkey: string;
  slot?: number;
  openedPagesCount: number;
  feeMode: 'self_paying' | 'sponsored' | 'exempt';
  /** `true` when this response replayed the stored signature of an identical canonical submission after a dropped HTTP response. */
  idempotentReplay?: boolean;
  warning?: string;
  [key: string]: unknown;
}

export const AUDREN_DEFAULT_GATEWAY_URL = 'https://gateway.audren.xyz';
export const AUDREN_DEFAULT_DEVNET_GATEWAY_URL = 'https://devnet-gateway.audren.xyz';
export const AUDREN_DEFAULT_GATEWAY_TIMEOUT_MS = 45_000;

export interface AudrenGatewayClientOptions {
  timeoutMs?: number;
  /** Sent as `x-api-key` on authenticated gateway endpoints (`/v1/info`, `/v1/fee-quote`, `/v1/relay/submit`, `/v1/stats`, `/v1/admin/refill`; omitted on `GET /health`). */
  apiKey?: string;
  /** Sent as `Authorization: Bearer <token>` on authenticated gateway endpoints (omitted on `GET /health`). */
  bearerToken?: string;
  /**
   * Sent as `X-Audren-Holdings-Proof` on `/v1/fee-quote` and `/v1/relay/submit`
   * (automatically omitted on `GET /health` and `GET /v1/info` to avoid leaking nullifiers
   * or triggering unnecessary CORS preflights during discovery).
   */
  holdingsProof?: ThresholdBalanceProof | string;
  /** Additional static headers merged into every gateway request (e.g., `payment-signature`, `x-kyc-token`). */
  headers?: Record<string, string>;
  /** Optional custom `fetch` implementation. Defaults dynamically to `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
}

export interface RelayRequestOptions {
  /** Optional per-request `x-api-key` header (overrides constructor `apiKey`). */
  apiKey?: string;
  /** Optional per-request `Authorization: Bearer <token>` header (overrides constructor `bearerToken`). */
  bearerToken?: string;
  /**
   * Optional per-request Mode 3 holdings proof sent as `X-Audren-Holdings-Proof`
   * (overrides constructor `holdingsProof`; pass `null` to omit a constructor default).
   */
  holdingsProof?: ThresholdBalanceProof | string | null;
  /** Optional per-request timeout in milliseconds (overrides constructor `timeoutMs`). */
  timeoutMs?: number;
  /** Additional per-request headers. */
  headers?: HeadersInit;
  /** Optional per-request `AbortSignal`. */
  signal?: AbortSignal;
}

/** Audited production swap aggregator router programs supported by Audren `ExecViaEscrow`. */
export const AUDREN_AUDITED_SWAP_ROUTERS: readonly string[] = [
  'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4', // Jupiter Swap v1
  'DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH', // DFlow Trading API
  '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma', // OKX DEX Router (v1)
  'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT', // Titan Meta-Aggregator
  'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u', // OKX DEX Aggregation Router V2/V6
  'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', // Bedrock (Order OS)
  'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD', // bloXroute Solana Aggregator
];

export interface RelayHealthResponse {
  ok: boolean;
  spec?: string;
  version?: string;
  protocolVersion?: number;
  cluster?: RelayCluster;
  programId?: string;
  rootsPda?: string;
  timestamp?: string;
  [key: string]: unknown;
}

export class AudrenGatewayError extends Error {
  readonly status: number;
  readonly code?: AudrenGatewayErrorCode | (string & {});
  readonly retryAfterSec?: number;
  readonly signature?: string;
  readonly details?: Record<string, unknown>;
  /** Lowercased HTTP response headers (e.g. `payment-required`, `www-authenticate`, `retry-after`, `x-audren-holdings-challenge`). */
  readonly headers?: Record<string, string>;
  /** 64-hex Mode 3 holdings challenge returned in `X-Audren-Holdings-Challenge` on `403 HOLDINGS_PROOF_REQUIRED` / `INVALID_HOLDINGS_PROOF`. */
  readonly holdingsChallenge?: string;
  /** Payment terms returned in `Payment-Required` on `402 PAYMENT_REQUIRED` (e.g., x402). */
  readonly paymentRequired?: string;

  constructor(
    message: string,
    opts: {
      status: number;
      code?: AudrenGatewayErrorCode | (string & {});
      retryAfterSec?: number;
      signature?: string;
      details?: Record<string, unknown>;
      headers?: Record<string, string>;
      cause?: unknown;
    },
  ) {
    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = 'AudrenGatewayError';
    this.status = opts.status;
    this.code = opts.code;
    this.retryAfterSec = opts.retryAfterSec;
    this.signature = opts.signature;
    this.details = opts.details;
    this.headers = opts.headers;
    this.holdingsChallenge = opts.headers?.['x-audren-holdings-challenge'];
    this.paymentRequired = opts.headers?.['payment-required'];
  }
}

const GATEWAY_CLIENT_INSPECT = Symbol.for('nodejs.util.inspect.custom');
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const HOLDINGS_PROOF_HEADER_LOWER = BALANCE_PROOF_HTTP_HEADER.toLowerCase();
const HEALTH_OMIT_DEFAULT_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'x-api-key',
  HOLDINGS_PROOF_HEADER_LOWER,
]);
const NON_PROOF_ROUTE_OMIT_DEFAULT_HEADERS: ReadonlySet<string> = new Set([
  HOLDINGS_PROOF_HEADER_LOWER,
]);

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64Strict(b64: string): Uint8Array {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new Error('Invalid base64 string');
  }
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((b64.length / 4) * 3 - pad);
  let oi = 0;
  for (let i = 0; i < b64.length; i += 4) {
    const c0 = B64_ALPHABET.indexOf(b64[i]!);
    const c1 = B64_ALPHABET.indexOf(b64[i + 1]!);
    const c2 = b64[i + 2] === '=' ? 0 : B64_ALPHABET.indexOf(b64[i + 2]!);
    const c3 = b64[i + 3] === '=' ? 0 : B64_ALPHABET.indexOf(b64[i + 3]!);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[oi++] = (n >>> 16) & 0xff;
    if (oi < out.length) out[oi++] = (n >>> 8) & 0xff;
    if (oi < out.length) out[oi++] = n & 0xff;
  }
  return out;
}

/**
 * Validate a canonical Solana transaction identifier string.
 *
 * Currently enforces 64-byte Base58 Ed25519 transaction signatures (live Solana Mainnet/Devnet).
 * Isolated here as a single upgrade point if a future Solana SIMD adopts 32-byte message-hash
 * transaction identifiers alongside typed PQ signers (`SIMD-0759` discussion).
 */
export function isValidSolanaTxId(txId: unknown): txId is string {
  if (typeof txId !== 'string' || txId.length === 0 || txId !== txId.trim() || txId.length > 128) {
    return false;
  }
  try {
    return base58Decode(txId, 128).byteLength === 64;
  } catch {
    return false;
  }
}

/**
 * Preflight preparatory instructions (`preInstructions`) against a Gateway's advertised
 * `info.policy.allowedPreIxRules` BEFORE generating a client Groth16 proof so incompatible
 * Gateways fail fast with zero wasted proving time.
 *
 * Returns `{ compatible: true }` when `preInstructions` is empty, when the Gateway does not
 * advertise `allowedPreIxRules` (older Gateway versions), or when every instruction matches a
 * rule within its `maxCount` cap.
 */
export function checkGatewayPreIxCompatibility(
  info: RelayInfoResponse | null | undefined,
  preInstructions: readonly RouterSwapInstruction[] | undefined,
): { compatible: true } | { compatible: false; reason: string; programId: string } {
  if (!preInstructions || preInstructions.length === 0) return { compatible: true };
  if (preInstructions.length > 2) {
    return {
      compatible: false,
      programId: preInstructions[0]!.programId,
      reason: `Gateway v1 permits at most 2 preparatory instructions (got ${preInstructions.length}).`,
    };
  }
  const rules = info?.policy?.allowedPreIxRules;
  if (!Array.isArray(rules)) return { compatible: true };
  for (const ix of preInstructions) {
    if (!Array.isArray(ix.accounts) || ix.accounts.length > 24) {
      return {
        compatible: false,
        programId: ix.programId,
        reason: `Gateway v1 preparatory instructions allow at most 24 accounts (program ${ix.programId} has ${Array.isArray(ix.accounts) ? ix.accounts.length : 0}).`,
      };
    }
    if (ix.accounts.some((a) => a && a.isSigner)) {
      return {
        compatible: false,
        programId: ix.programId,
        reason: `Gateway v1 preparatory instructions cannot require signers (program ${ix.programId}). Switch to Direct Self-Pay or remove signer requirements.`,
      };
    }
    let dataBytes: Uint8Array;
    try {
      dataBytes = decodeBase64Strict(ix.data);
    } catch {
      return {
        compatible: false,
        programId: ix.programId,
        reason: `Malformed base64 preparatory instruction data for program ${ix.programId}.`,
      };
    }
    const dataHex = bytesToHex(dataBytes);
    const matched = rules.some(
      (r) =>
        r !== null &&
        typeof r === 'object' &&
        r.programId === ix.programId &&
        typeof r.discriminatorPrefixHex === 'string' &&
        r.discriminatorPrefixHex.length > 0 &&
        typeof r.maxDataLen === 'number' &&
        Number.isSafeInteger(r.maxDataLen) &&
        dataHex.startsWith(r.discriminatorPrefixHex.toLowerCase()) &&
        dataBytes.byteLength <= r.maxDataLen,
    );
    if (!matched) {
      return {
        compatible: false,
        programId: ix.programId,
        reason:
          rules.length === 0
            ? `This gateway's policy does not allow preparatory instructions (needed by ${ix.programId}). Switch to Direct Self-Pay or choose a gateway with ALLOWED_PRE_IX_RULES_JSON configured.`
            : `This gateway's policy does not allow the preparatory instruction for program ${ix.programId}. Switch to Direct Self-Pay or choose another gateway.`,
      };
    }
  }
  return { compatible: true };
}

export class AudrenGatewayClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  #defaultHeaders: ReadonlyArray<readonly [string, string]>;
  #customFetch?: typeof globalThis.fetch;

  constructor(
    baseUrl: string = AUDREN_DEFAULT_GATEWAY_URL,
    options?: AudrenGatewayClientOptions,
  ) {
    const trimmed = typeof baseUrl === 'string' ? baseUrl.trim() : '';
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new RangeError('AudrenGatewayClient baseUrl is not a valid URL');
    }
    const isHttps = parsed.protocol === 'https:';
    const isLoopbackHttp =
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' ||
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === '[::1]');
    if (!isHttps && !isLoopbackHttp) {
      throw new RangeError(
        'AudrenGatewayClient baseUrl must use https:// (or http://localhost for local dev)',
      );
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new RangeError(
        'AudrenGatewayClient baseUrl must not include credentials, query parameters, or hash',
      );
    }
    this.baseUrl = `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
    this.timeoutMs = normalizeTimeoutMs(options?.timeoutMs, AUDREN_DEFAULT_GATEWAY_TIMEOUT_MS);
    this.#customFetch = options?.fetch;

    const merged = new Headers();
    if (options?.headers) {
      for (const [key, value] of Object.entries(options.headers)) {
        if (typeof value === 'string') {
          merged.set(key, value);
        }
      }
    }
    const apiKey = options?.apiKey?.trim();
    if (apiKey) {
      merged.set('x-api-key', apiKey);
    }
    const bearerToken = options?.bearerToken?.trim();
    if (bearerToken) {
      merged.set('authorization', `Bearer ${bearerToken}`);
    }
    if (options?.holdingsProof !== undefined) {
      merged.set(BALANCE_PROOF_HTTP_HEADER, normalizeHoldingsProofHeaderInput(options.holdingsProof));
    }
    const pairs: Array<readonly [string, string]> = [];
    merged.forEach((value, key) => {
      pairs.push([key, value]);
    });
    this.#defaultHeaders = pairs;
  }

  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      timeoutMs: this.timeoutMs,
      hasAuthHeaders: this.#defaultHeaders.some(
        ([k]) => k === 'authorization' || k === 'x-api-key',
      ),
    };
  }

  [GATEWAY_CLIENT_INSPECT](): string {
    return `AudrenGatewayClient ${JSON.stringify(this.toJSON())}`;
  }

  private buildHeaders(
    requestHeaders?: HeadersInit,
    omitHeaders?: ReadonlySet<string>,
    omitDefaultHeaders?: ReadonlySet<string>,
  ): Headers | undefined {
    const headers = new Headers();
    for (const [key, value] of this.#defaultHeaders) {
      const lower = key.toLowerCase();
      if (omitHeaders?.has(lower) || omitDefaultHeaders?.has(lower)) continue;
      headers.set(key, value);
    }
    if (requestHeaders) {
      const extra = new Headers(requestHeaders);
      extra.forEach((value, key) => {
        if (omitHeaders?.has(key.toLowerCase())) return;
        headers.set(key, value);
      });
    }
    return Array.from(headers.keys()).length > 0 ? headers : undefined;
  }

  private async requestJson<T>(
    path: string,
    init?: RequestInit & {
      omitHeaders?: ReadonlySet<string>;
      omitDefaultHeaders?: ReadonlySet<string>;
      timeoutMs?: number;
    },
  ): Promise<T> {
    const { data } = await this.requestJsonWithStatus<T>(path, init);
    return data;
  }

  private async requestJsonWithStatus<T>(
    path: string,
    init?: RequestInit & {
      omitHeaders?: ReadonlySet<string>;
      omitDefaultHeaders?: ReadonlySet<string>;
      timeoutMs?: number;
    },
  ): Promise<{ status: number; data: T }> {
    const controller = new AbortController();
    let timedOut = false;
    const effectiveTimeoutMs = normalizeTimeoutMs(init?.timeoutMs, this.timeoutMs);
    const timer =
      effectiveTimeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            controller.abort(new Error(`Gateway request timed out after ${effectiveTimeoutMs} ms`));
          }, effectiveTimeoutMs)
        : null;
    const onCallerAbort = () => controller.abort(init?.signal?.reason);
    if (init?.signal) {
      if (init.signal.aborted) {
        if (timer !== null) clearTimeout(timer);
        controller.abort(init.signal.reason);
      } else {
        init.signal.addEventListener('abort', onCallerAbort, { once: true });
      }
    }
    const fetchFn = this.#customFetch ?? globalThis.fetch;
    const { omitHeaders, omitDefaultHeaders, timeoutMs: _ignoredTimeout, ...fetchInit } = init ?? {};
    const headers = this.buildHeaders(fetchInit.headers, omitHeaders, omitDefaultHeaders);
    let res: Response;
    let text: string;
    try {
      res = await fetchFn(`${this.baseUrl}${path}`, {
        ...fetchInit,
        ...(headers ? { headers } : {}),
        redirect: 'manual',
        signal: controller.signal,
      });
      if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
        await res.body?.cancel?.().catch(() => {});
        throw new AudrenGatewayError(
          res.type === 'opaqueredirect'
            ? 'Gateway returned unexpected opaque HTTP redirect'
            : `Gateway returned unexpected HTTP ${res.status} redirect`,
          {
            status: res.status || 302,
            code: 'UNEXPECTED_REDIRECT',
          },
        );
      }
      text = await readResponseTextBounded(res, MAX_GATEWAY_RESPONSE_BYTES);
    } catch (err) {
      if (err instanceof AudrenGatewayError) throw err;
      if (timedOut) {
        throw new AudrenGatewayError(`Gateway request timed out after ${effectiveTimeoutMs} ms`, {
          status: 0,
          code: 'TIMEOUT',
        });
      }
      if (init?.signal?.aborted) {
        throw err;
      }
      const rawMsg =
        err instanceof Error
          ? err.message
          : typeof err === 'object' && err !== null && 'message' in err && typeof (err as { message?: unknown }).message === 'string'
            ? (err as { message: string }).message
            : String(err);
      const sentHoldingsHeader = Boolean(headers?.has(BALANCE_PROOF_HTTP_HEADER));
      const corsHint =
        sentHoldingsHeader && /failed to fetch|load failed|networkerror/i.test(rawMsg)
          ? ' (if calling from a browser, verify the gateway allows "x-audren-holdings-proof" in CORS Access-Control-Allow-Headers / CORS_EXTRA_ALLOW_HEADERS)'
          : '';
      throw new AudrenGatewayError(`Could not reach gateway: ${rawMsg}${corsHint}`, {
        status: 0,
        code: 'NETWORK_ERROR',
        cause: err,
      });
    } finally {
      if (timer !== null) clearTimeout(timer);
      init?.signal?.removeEventListener('abort', onCallerAbort);
    }
    let parsed: unknown = null;
    let parseFailed = false;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parseFailed = true;
    }
    if (!res.ok) {
      const obj =
        parsed && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : undefined;
      const rawErr =
        obj && 'error' in obj
          ? obj.error
          : obj && 'message' in obj
            ? obj.message
            : undefined;
      const rawMsg =
        typeof rawErr === 'string' && rawErr.trim().length > 0
          ? rawErr
          : rawErr !== undefined && rawErr !== null && typeof rawErr === 'object'
            ? JSON.stringify(rawErr)
            : `Gateway HTTP ${res.status}${res.status >= 500 ? ' (gateway temporarily unavailable; retry shortly)' : ''}`;
      const msg = sanitizeGatewayErrorMessage(rawMsg) || `Gateway HTTP ${res.status}`;
      const code = sanitizeGatewayErrorCode(obj?.code);
      const retryHeader = res.headers?.get?.('retry-after');
      const retryAfterSec =
        obj && typeof obj.retryAfterSec === 'number'
          ? obj.retryAfterSec
          : retryHeader && /^\d+$/.test(retryHeader)
            ? Number(retryHeader)
            : undefined;
      const signature =
        obj && typeof obj.signature === 'string' && isValidSolanaTxId(obj.signature)
          ? obj.signature
          : undefined;
      const responseHeaders: Record<string, string> = {};
      res.headers?.forEach?.((value, key) => {
        responseHeaders[key.toLowerCase()] = value;
      });
      throw new AudrenGatewayError(msg, {
        status: res.status,
        code,
        retryAfterSec,
        signature,
        details: obj,
        ...(Object.keys(responseHeaders).length > 0 ? { headers: responseHeaders } : {}),
      });
    }
    if (parseFailed || !parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new AudrenGatewayError('Gateway returned invalid or empty JSON object', {
        status: res.status,
        code: 'INVALID_RESPONSE',
      });
    }
    const obj = parsed as Record<string, unknown>;
    if (obj.ok === false) {
      const msg =
        typeof obj.error === 'string' && obj.error.trim().length > 0
          ? sanitizeGatewayErrorMessage(obj.error) || 'Gateway returned ok: false'
          : 'Gateway returned ok: false';
      throw new AudrenGatewayError(msg, {
        status: res.status,
        code: sanitizeGatewayErrorCode(obj.code) ?? 'GATEWAY_ERROR',
        signature: typeof obj.signature === 'string' ? obj.signature : undefined,
        details: obj,
      });
    }
    return { status: res.status, data: parsed as T };
  }

  private mergeRequestOptions(
    baseHeaders?: Record<string, string>,
    options?: RelayRequestOptions,
    omitDefaultHeaders?: ReadonlySet<string>,
  ):
    | (RequestInit & {
        omitHeaders?: ReadonlySet<string>;
        omitDefaultHeaders?: ReadonlySet<string>;
        timeoutMs?: number;
      })
    | undefined {
    if (!baseHeaders && !options && !omitDefaultHeaders) return undefined;
    const headers = new Headers(baseHeaders);
    let omitHeaders: Set<string> | undefined;
    if (options?.headers) {
      const extra = new Headers(options.headers);
      extra.forEach((value, key) => {
        headers.set(key, value);
      });
    }
    const apiKey = options?.apiKey?.trim();
    if (apiKey) {
      headers.set('x-api-key', apiKey);
    }
    const bearerToken = options?.bearerToken?.trim();
    if (bearerToken) {
      headers.set('authorization', `Bearer ${bearerToken}`);
    }
    if (options?.holdingsProof === null) {
      headers.delete(BALANCE_PROOF_HTTP_HEADER);
      omitHeaders = new Set([HOLDINGS_PROOF_HEADER_LOWER]);
    } else if (options?.holdingsProof !== undefined) {
      headers.set(BALANCE_PROOF_HTTP_HEADER, normalizeHoldingsProofHeaderInput(options.holdingsProof));
    }
    const hasHeaders = Array.from(headers.keys()).length > 0;
    return {
      ...(hasHeaders ? { headers } : {}),
      ...(omitHeaders ? { omitHeaders } : {}),
      ...(omitDefaultHeaders ? { omitDefaultHeaders } : {}),
      ...(options?.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options?.signal ? { signal: options.signal } : {}),
    };
  }

  async getHealth(options?: RelayRequestOptions): Promise<RelayHealthResponse> {
    return this.requestJson<RelayHealthResponse>(
      '/health',
      this.mergeRequestOptions(undefined, options, HEALTH_OMIT_DEFAULT_HEADERS),
    );
  }

  async getInfo(cluster?: RelayCluster, options?: RelayRequestOptions): Promise<RelayInfoResponse> {
    const query = cluster ? `?cluster=${encodeURIComponent(cluster)}` : '';
    const info = await this.requestJson<RelayInfoResponse>(
      `/v1/info${query}`,
      this.mergeRequestOptions(undefined, options, NON_PROOF_ROUTE_OMIT_DEFAULT_HEADERS),
    );
    if (info.spec !== 'audren-gateway/v1') {
      throw new AudrenGatewayError(
        `Gateway discovery response has invalid or missing spec (${String(info.spec)})`,
        { status: 502, code: 'INVALID_RESPONSE', details: info as unknown as Record<string, unknown> },
      );
    }
    if (
      typeof info.protocolVersion !== 'number' ||
      !Number.isInteger(info.protocolVersion) ||
      info.protocolVersion !== PROTOCOL_VERSION
    ) {
      throw new AudrenGatewayError(
        `Gateway discovery response has invalid or unsupported protocolVersion (${String(info.protocolVersion)})`,
        { status: 502, code: 'INVALID_RESPONSE', details: info as unknown as Record<string, unknown> },
      );
    }
    if (info.cluster !== 'mainnet' && info.cluster !== 'devnet') {
      throw new AudrenGatewayError(
        `Gateway discovery response has invalid cluster (${String(info.cluster)})`,
        { status: 502, code: 'INVALID_RESPONSE', details: info as unknown as Record<string, unknown> },
      );
    }
    if (cluster !== undefined && info.cluster !== cluster) {
      throw new AudrenGatewayError(
        `Gateway discovery cluster mismatch: expected "${cluster}", got "${info.cluster}"`,
        { status: 502, code: 'INVALID_RESPONSE', details: info as unknown as Record<string, unknown> },
      );
    }
    const assertInfoPubkey = (field: string, value: unknown, allowNull: boolean): void => {
      if (allowNull && value === null) return;
      if (typeof value !== 'string' || value.trim().length === 0) {
        throw new AudrenGatewayError(`Gateway discovery response has invalid or missing ${field}`, {
          status: 502,
          code: 'INVALID_RESPONSE',
          details: info as unknown as Record<string, unknown>,
        });
      }
      try {
        toPubkeyBytes(value);
      } catch {
        throw new AudrenGatewayError(`Gateway discovery response has malformed ${field} pubkey`, {
          status: 502,
          code: 'INVALID_RESPONSE',
          details: info as unknown as Record<string, unknown>,
        });
      }
    };
    assertInfoPubkey('programId', info.programId, false);
    assertInfoPubkey('rootsPda', info.rootsPda, false);
    assertInfoPubkey('relayerPubkey', info.relayerPubkey, true);
    assertInfoPubkey('feeOwner', info.feeOwner, true);
    if (info.relayerPubkeys !== undefined) {
      if (!Array.isArray(info.relayerPubkeys)) {
        throw new AudrenGatewayError('Gateway discovery response has invalid relayerPubkeys', {
          status: 502,
          code: 'INVALID_RESPONSE',
          details: info as unknown as Record<string, unknown>,
        });
      }
      for (const pk of info.relayerPubkeys) assertInfoPubkey('relayerPubkeys[]', pk, false);
    }
    if (
      !Array.isArray(info.allowedPoolIds) ||
      info.allowedPoolIds.length === 0 ||
      !info.allowedPoolIds.every(
        (id) => typeof id === 'number' && Number.isInteger(id) && id >= 0 && id <= 0xffff_ffff,
      )
    ) {
      throw new AudrenGatewayError('Gateway discovery response has invalid or missing allowedPoolIds', {
        status: 502,
        code: 'INVALID_RESPONSE',
        details: info as unknown as Record<string, unknown>,
      });
    }
    if (
      info.feeModel !== 'free' &&
      info.feeModel !== 'offchain' &&
      info.feeModel !== 'onchain' &&
      info.feeModel !== 'hybrid'
    ) {
      throw new AudrenGatewayError(
        `Gateway discovery response has invalid or missing feeModel (${String(info.feeModel)})`,
        { status: 502, code: 'INVALID_RESPONSE', details: info as unknown as Record<string, unknown> },
      );
    }
    if (!Array.isArray(info.acceptedFeeMints)) {
      throw new AudrenGatewayError('Gateway discovery response has invalid or missing acceptedFeeMints', {
        status: 502,
        code: 'INVALID_RESPONSE',
        details: info as unknown as Record<string, unknown>,
      });
    }
    for (const mint of info.acceptedFeeMints) assertInfoPubkey('acceptedFeeMints[]', mint, false);
    const ALLOWED_CAPABILITIES = new Set([
      'auto-open-page',
      'v1-tx',
      'fee-quote',
      'batch-private',
      'shielded-cm2-fee',
      'holdings-gate',
      'idempotent-retry',
      'deadline-block-height',
    ]);
    if (
      !Array.isArray(info.capabilities) ||
      !info.capabilities.every((c) => typeof c === 'string' && ALLOWED_CAPABILITIES.has(c)) ||
      (info.configured === true &&
        (!info.capabilities.includes('auto-open-page') || !info.capabilities.includes('v1-tx')))
    ) {
      throw new AudrenGatewayError('Gateway discovery response has invalid or missing capabilities', {
        status: 502,
        code: 'INVALID_RESPONSE',
        details: info as unknown as Record<string, unknown>,
      });
    }
    const failInvalidInfo = (msg: string): never => {
      throw new AudrenGatewayError(msg, {
        status: 502,
        code: 'INVALID_RESPONSE',
        details: info as unknown as Record<string, unknown>,
      });
    };
    const isNonNegSafeInt = (v: unknown): v is number =>
      typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
    const isCanonicalU64Str = (v: unknown): v is string =>
      typeof v === 'string' && /^(?:0|[1-9]\d*)$/.test(v) && BigInt(v) <= U64_MAX;

    if (!info.auth || typeof info.auth !== 'object' || Array.isArray(info.auth)) {
      failInvalidInfo('Gateway discovery response has missing or invalid auth object');
    }
    if (
      (info.auth.mode !== 'none' &&
        info.auth.mode !== 'apikey' &&
        info.auth.mode !== 'jwt' &&
        info.auth.mode !== 'either') ||
      typeof info.auth.required !== 'boolean' ||
      typeof info.auth.infoRequiresAuth !== 'boolean'
    ) {
      failInvalidInfo('Gateway discovery response has missing or invalid auth fields');
    }
    if (!info.limits || typeof info.limits !== 'object' || Array.isArray(info.limits)) {
      failInvalidInfo('Gateway discovery response has missing or invalid limits object');
    }
    if (
      !isNonNegSafeInt(info.limits.maxBodyBytes) ||
      !isCanonicalU64Str(info.limits.maxTxOutflowLamports) ||
      !isCanonicalU64Str(info.limits.maxPriorityFeeLamports) ||
      !isNonNegSafeInt(info.limits.sponsoredPerIpPerHour) ||
      !isNonNegSafeInt(info.limits.sponsoredPerIpPerDay) ||
      !isNonNegSafeInt(info.limits.sponsoredCooldownSec) ||
      !isNonNegSafeInt(info.limits.selfPayPerIpPer10m)
    ) {
      failInvalidInfo('Gateway discovery response has missing or invalid limits fields');
    }
    if (!info.policy || typeof info.policy !== 'object' || Array.isArray(info.policy)) {
      failInvalidInfo('Gateway discovery response has missing or invalid policy object');
    }
    if (
      typeof info.policy.geoRestricted !== 'boolean' ||
      typeof info.policy.screeningEnabled !== 'boolean' ||
      typeof info.policy.allowPublicOnboardingSubsidy !== 'boolean' ||
      typeof info.policy.allowMicroSubsidy !== 'boolean' ||
      (info.policy.allowedTargetPrograms !== null &&
        !Array.isArray(info.policy.allowedTargetPrograms))
    ) {
      failInvalidInfo('Gateway discovery response has missing or invalid policy fields');
    }
    if (Array.isArray(info.policy.allowedTargetPrograms)) {
      for (const prog of info.policy.allowedTargetPrograms) {
        assertInfoPubkey('policy.allowedTargetPrograms[]', prog, false);
      }
    }
    if (info.policy.allowedPreIxRules !== undefined) {
      if (!Array.isArray(info.policy.allowedPreIxRules)) {
        failInvalidInfo('Gateway discovery response has invalid policy.allowedPreIxRules (expected array)');
      }
      for (const rule of info.policy.allowedPreIxRules) {
        if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
          failInvalidInfo('Gateway discovery response has invalid policy.allowedPreIxRules[] entry');
        }
        assertInfoPubkey('policy.allowedPreIxRules[].programId', rule.programId, false);
        if (
          typeof rule.discriminatorPrefixHex !== 'string' ||
          rule.discriminatorPrefixHex.length === 0 ||
          rule.discriminatorPrefixHex.length % 2 !== 0 ||
          !/^[0-9a-fA-F]+$/.test(rule.discriminatorPrefixHex) ||
          !isNonNegSafeInt(rule.maxDataLen) ||
          rule.maxDataLen <= 0
        ) {
          failInvalidInfo('Gateway discovery response has invalid policy.allowedPreIxRules[] fields');
        }
      }
    }
    // Codex R18 #21: Enforce exact biconditional binding between `capabilities` containing
    // `'holdings-gate'` and `policy.holdingsGate` presence (`gateway-v1.md:131`).
    const hasHoldingsCapability = info.capabilities.includes('holdings-gate');
    if (hasHoldingsCapability !== (info.policy.holdingsGate !== undefined)) {
      failInvalidInfo(
        'Gateway discovery response must advertise policy.holdingsGate if and only if capabilities includes "holdings-gate"',
      );
    }
    if (info.policy.holdingsGate !== undefined) {
      const hg = info.policy.holdingsGate;
      if (!hg || typeof hg !== 'object' || Array.isArray(hg)) {
        throw failInvalidInfo('Gateway discovery response has invalid policy.holdingsGate object');
      }
      if (
        (hg.mode !== 'sponsor_if_proven' && hg.mode !== 'require_proof') ||
        typeof hg.minThreshold !== 'string' ||
        !/^[1-9]\d*$/.test(hg.minThreshold) ||
        BigInt(hg.minThreshold) > U64_MAX ||
        typeof hg.verifierDomain !== 'string' ||
        hg.verifierDomain.length === 0 ||
        hg.verifierDomain.length > 128 ||
        !isNonNegSafeInt(hg.poolId) ||
        hg.poolId > 0xffff_ffff ||
        typeof hg.requireExpiry !== 'boolean' ||
        (hg.challengeBucketSec !== null &&
          (!isNonNegSafeInt(hg.challengeBucketSec) || hg.challengeBucketSec < 60)) ||
        typeof hg.grantFeeExempt !== 'boolean' ||
        typeof hg.tierLabel !== 'string' ||
        hg.tierLabel.trim().length === 0 ||
        (hg.maxSubProofs !== undefined &&
          (!isNonNegSafeInt(hg.maxSubProofs) || hg.maxSubProofs < 1 || hg.maxSubProofs > 8)) ||
        (hg.maxProofAgeSec !== undefined &&
          hg.maxProofAgeSec !== null &&
          (!isNonNegSafeInt(hg.maxProofAgeSec) || hg.maxProofAgeSec < 1)) ||
        (hg.maxRootAgeSlots !== undefined &&
          hg.maxRootAgeSlots !== null &&
          !isCanonicalU64Str(hg.maxRootAgeSlots)) ||
        (hg.commitment !== undefined &&
          hg.commitment !== 'confirmed' &&
          hg.commitment !== 'finalized')
      ) {
        throw failInvalidInfo('Gateway discovery response has invalid policy.holdingsGate fields');
      }
      assertInfoPubkey('policy.holdingsGate.mint', hg.mint, false);
    }
    if (info.escrowShards !== undefined) {
      if (
        !Array.isArray(info.escrowShards) ||
        info.escrowShards.length === 0 ||
        !info.escrowShards.every((s) => isNonNegSafeInt(s) && s <= 15)
      ) {
        failInvalidInfo('Gateway discovery response has invalid escrowShards');
      }
    }
    const primaryPoolId = info.allowedPoolIds[0]!;
    const expectedPrimaryRootsPda = deriveRootsPdaSync(primaryPoolId, info.programId).address;
    if (info.rootsPda !== expectedPrimaryRootsPda) {
      failInvalidInfo('Gateway discovery response rootsPda does not match derived primary pool GlobalRootHistory PDA');
    }
    if (info.rootHistory !== undefined) {
      const rh = info.rootHistory;
      if (!rh || typeof rh !== 'object' || Array.isArray(rh)) {
        throw failInvalidInfo('Gateway discovery response has invalid rootHistory object');
      }
      if (
        !isNonNegSafeInt(rh.poolId) ||
        rh.poolId > 0xffff_ffff ||
        rh.poolId !== primaryPoolId ||
        (rh.vkId !== null && (!isNonNegSafeInt(rh.vkId) || rh.vkId > 255))
      ) {
        throw failInvalidInfo('Gateway discovery response has invalid rootHistory fields');
      }
      assertInfoPubkey('rootHistory.pda', rh.pda, false);
      assertInfoPubkey('rootHistory.rootsPda', rh.rootsPda, false);
      if (rh.pda !== info.rootsPda || rh.rootsPda !== info.rootsPda) {
        failInvalidInfo('Gateway discovery response rootHistory PDA disagrees with rootsPda');
      }
      // Codex R16 Gateway #5 + R17 #19 / Claude R17 #2: Enforce exact compile-time/runtime/OpenAPI/conformance
      // parity on optional non-null `rootHistory` telemetry fields (`slotCount` 0..=104, `epochCount` 0..=44,
      // and slots/interval as non-negative safe integers or canonical u64 decimal strings).
      if (rh.slotCount !== undefined && (!isNonNegSafeInt(rh.slotCount) || rh.slotCount > 104)) {
        failInvalidInfo('Gateway discovery response has invalid rootHistory.slotCount');
      }
      if (rh.epochCount !== undefined && (!isNonNegSafeInt(rh.epochCount) || rh.epochCount > 44)) {
        failInvalidInfo('Gateway discovery response has invalid rootHistory.epochCount');
      }
      for (const [k, v] of [
        ['latestSlot', rh.latestSlot],
        ['stableSlot', rh.stableSlot],
        ['stableEpochId', rh.stableEpochId],
        ['epochInterval', rh.epochInterval],
      ] as const) {
        if (v !== undefined && !isNonNegSafeInt(v) && !isCanonicalU64Str(v)) {
          failInvalidInfo(`Gateway discovery response has invalid rootHistory.${k}`);
        }
      }
    }
    if (
      info.relayerShieldedAddress !== undefined &&
      info.relayerShieldedAddress !== null &&
      (typeof info.relayerShieldedAddress !== 'string' || !isValidAudrenAddress(info.relayerShieldedAddress))
    ) {
      failInvalidInfo('Gateway discovery response has invalid relayerShieldedAddress');
    }
    if (info.lowBalance !== undefined && typeof info.lowBalance !== 'boolean') {
      failInvalidInfo('Gateway discovery response has invalid lowBalance flag');
    }
    if (info.termsUrl !== undefined && info.termsUrl !== null && typeof info.termsUrl !== 'string') {
      failInvalidInfo('Gateway discovery response has invalid termsUrl');
    }
    if (info.policyUrl !== undefined && info.policyUrl !== null && typeof info.policyUrl !== 'string') {
      failInvalidInfo('Gateway discovery response has invalid policyUrl');
    }
    if (info.balanceSol !== null) {
      failInvalidInfo('Gateway discovery response has invalid balanceSol (expected null)');
    }
    if (typeof info.configured !== 'boolean') {
      failInvalidInfo('Gateway discovery response has missing or invalid configured flag');
    }
    if (info.rentSchedule !== undefined && info.rentSchedule !== null) {
      if (typeof info.rentSchedule !== 'object' || Array.isArray(info.rentSchedule)) {
        failInvalidInfo('Gateway discovery response has invalid rentSchedule');
      }
      if (
        !isCanonicalU64Str(info.rentSchedule.nullifierRentLamports) ||
        !isCanonicalU64Str(info.rentSchedule.nfPageRentPerNfLamports) ||
        !isCanonicalU64Str(info.rentSchedule.noteRentPerLeafLamports) ||
        !isCanonicalU64Str(info.rentSchedule.kemRentPerCapsuleLamports) ||
        !isCanonicalU64Str(info.rentSchedule.ataRentLamports) ||
        !isCanonicalU64Str(info.rentSchedule.swapBaselineLamports)
      ) {
        failInvalidInfo('Gateway discovery response has missing or invalid rentSchedule fields');
      }
    }
    return info;
  }

  async getStats(options?: RelayRequestOptions): Promise<RelayAdminStatsResponse> {
    return this.requestJson<RelayAdminStatsResponse>(
      '/v1/stats',
      this.mergeRequestOptions(undefined, options, NON_PROOF_ROUTE_OMIT_DEFAULT_HEADERS),
    );
  }

  /**
   * Operator-private manual WSOL unwrap refill (`POST /v1/admin/refill`).
   * Requires `Authorization: Bearer <ADMIN_TOKEN>` (`bearerToken` in client or per-request options).
   */
  async postAdminRefill(options?: RelayRequestOptions): Promise<RelayAdminRefillResponse> {
    const reqInit = this.mergeRequestOptions(
      undefined,
      options,
      NON_PROOF_ROUTE_OMIT_DEFAULT_HEADERS,
    );
    return this.requestJson<RelayAdminRefillResponse>('/v1/admin/refill', {
      method: 'POST',
      ...reqInit,
    });
  }

  async getFeeQuote(
    params: RelayFeeQuoteRequest,
    options?: RelayRequestOptions,
  ): Promise<RelayFeeQuoteResponse> {
    const query: Record<string, string> = {
      op: params.op,
    };
    if (params.mint) {
      query.mint = params.mint;
    }
    // Privacy invariant: NEVER transmit private transfer amounts to the relayer.
    let canonicalReqAmount: bigint | null = null;
    if (params.op !== 'transfer' && params.amount !== undefined) {
      if (typeof params.amount === 'bigint') {
        if (params.amount < 0n || params.amount > U64_MAX) {
          throw new RangeError('amount must be a non-negative u64 bigint');
        }
        canonicalReqAmount = params.amount;
      } else if (typeof params.amount === 'string') {
        if (!/^(0|[1-9]\d*)$/.test(params.amount)) {
          throw new RangeError('amount must be a canonical non-negative base-10 integer string');
        }
        const parsed = BigInt(params.amount);
        if (parsed > U64_MAX) {
          throw new RangeError('amount exceeds u64::MAX');
        }
        canonicalReqAmount = parsed;
      } else {
        throw new RangeError('amount must be a bigint or canonical base-10 integer string');
      }
      query.amount = canonicalReqAmount.toString();
    }
    if (params.cluster) query.cluster = params.cluster;
    if (params.poolId !== undefined) query.poolId = String(params.poolId);
    if (params.unwrapWsol !== undefined) query.unwrapWsol = String(params.unwrapWsol);
    if (params.feeOnOutput !== undefined) query.feeOnOutput = String(params.feeOnOutput);
    if (params.outputCount !== undefined) query.outputCount = String(params.outputCount);
    if (params.kemCount !== undefined) query.kemCount = String(params.kemCount);
    if (params.omitNf1 !== undefined) query.omitNf1 = String(params.omitNf1);
    if (params.missingAtaCount !== undefined) {
      query.missingAtaCount = String(params.missingAtaCount);
    }
    if (params.extraAtaMints && params.extraAtaMints.length > 0) {
      query.extraAtaMints = params.extraAtaMints.join(',');
    }
    if (params.relayerPubkey) {
      query.relayerPubkey = params.relayerPubkey;
    }
    if (params.targetProgramId) {
      query.targetProgramId = params.targetProgramId;
    }
    const qs = new URLSearchParams(query);
    const quote = await this.requestJson<RelayFeeQuoteResponse>(
      `/v1/fee-quote?${qs.toString()}`,
      this.mergeRequestOptions(undefined, options),
    );
    if ((quote as unknown as { ok?: unknown }).ok !== true) {
      throw new AudrenGatewayError('Gateway fee quote response omitted ok: true', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.cluster !== 'mainnet' && quote.cluster !== 'devnet') {
      throw new AudrenGatewayError('Gateway returned invalid or missing cluster in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (typeof quote.feeMint !== 'string' || quote.feeMint.length === 0) {
      throw new AudrenGatewayError('Gateway returned missing feeMint in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    try {
      toPubkeyBytes(quote.feeMint);
    } catch {
      throw new AudrenGatewayError('Gateway returned invalid feeMint pubkey in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    const expectedFeeMint =
      params.op === 'withdraw' && params.unwrapWsol === true
        ? WSOL_MINT
        : params.mint && params.mint.length > 0
          ? params.mint
          : null;
    if (expectedFeeMint !== null && quote.feeMint !== expectedFeeMint) {
      throw new AudrenGatewayError('Gateway returned mismatched feeMint in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.billingMode !== 'self_paying' && quote.billingMode !== 'sponsored') {
      throw new AudrenGatewayError('Gateway returned invalid billingMode in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.feeSide !== 'in' && quote.feeSide !== 'out' && quote.feeSide !== 'shielded_cm2') {
      throw new AudrenGatewayError('Gateway returned invalid feeSide in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      typeof quote.feeRecipientExists !== 'boolean' ||
      typeof quote.needsFeeAtaSetup !== 'boolean'
    ) {
      throw new AudrenGatewayError('Gateway returned invalid boolean flags in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    for (const [field, val] of [
      ['relayerPubkey', quote.relayerPubkey],
      ['feeOwner', quote.feeOwner],
      ['feeRecipient', quote.feeRecipient],
      ['feeTokenProgram', quote.feeTokenProgram],
    ] as const) {
      if (!(field in quote) || val === undefined) {
        throw new AudrenGatewayError(`Gateway omitted required ${field} in fee quote`, {
          status: 502,
          code: 'INVALID_FEE_QUOTE',
        });
      }
      if (val !== null) {
        if (typeof val !== 'string') {
          throw new AudrenGatewayError(`Gateway returned non-string ${field} in fee quote`, {
            status: 502,
            code: 'INVALID_FEE_QUOTE',
          });
        }
        try {
          toPubkeyBytes(val);
        } catch {
          throw new AudrenGatewayError(`Gateway returned invalid ${field} pubkey in fee quote`, {
            status: 502,
            code: 'INVALID_FEE_QUOTE',
          });
        }
      }
    }
    if (
      !('feeShieldedAddress' in quote) ||
      (quote.feeShieldedAddress !== null &&
        (typeof quote.feeShieldedAddress !== 'string' || !isValidAudrenAddress(quote.feeShieldedAddress)))
    ) {
      throw new AudrenGatewayError('Gateway returned invalid or missing feeShieldedAddress in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      typeof quote.feeDecimals !== 'number' ||
      !Number.isInteger(quote.feeDecimals) ||
      quote.feeDecimals < 0 ||
      quote.feeDecimals > 255
    ) {
      throw new AudrenGatewayError('Gateway returned invalid or missing feeDecimals in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      typeof quote.estimatedRelayCostLamports !== 'string' ||
      !/^(0|[1-9]\d*)$/.test(quote.estimatedRelayCostLamports) ||
      BigInt(quote.estimatedRelayCostLamports) > U64_MAX
    ) {
      throw new AudrenGatewayError(
        'Gateway returned invalid or missing estimatedRelayCostLamports in fee quote',
        { status: 502, code: 'INVALID_FEE_QUOTE' },
      );
    }
    if (
      !('estimatedRelayCostUsd' in quote) ||
      (quote.estimatedRelayCostUsd !== null &&
        (typeof quote.estimatedRelayCostUsd !== 'number' ||
          !Number.isFinite(quote.estimatedRelayCostUsd) ||
          quote.estimatedRelayCostUsd < 0))
    ) {
      throw new AudrenGatewayError(
        'Gateway returned invalid or missing estimatedRelayCostUsd in fee quote',
        { status: 502, code: 'INVALID_FEE_QUOTE' },
      );
    }
    if (
      typeof quote.validUntilUnix !== 'number' ||
      !Number.isSafeInteger(quote.validUntilUnix) ||
      quote.validUntilUnix <= 0
    ) {
      throw new AudrenGatewayError('Gateway returned invalid or missing validUntilUnix in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (typeof quote.reason !== 'string') {
      throw new AudrenGatewayError('Gateway returned invalid or missing reason in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.feeMintTransferFee !== undefined && quote.feeMintTransferFee !== null) {
      const tf = quote.feeMintTransferFee;
      if (
        typeof tf !== 'object' ||
        Array.isArray(tf) ||
        typeof tf.bps !== 'number' ||
        !Number.isInteger(tf.bps) ||
        tf.bps < 0 ||
        tf.bps > 10_000 ||
        typeof tf.maxFee !== 'string' ||
        !/^(0|[1-9]\d*)$/.test(tf.maxFee) ||
        BigInt(tf.maxFee) > U64_MAX
      ) {
        throw new AudrenGatewayError('Gateway returned invalid feeMintTransferFee in fee quote', {
          status: 502,
          code: 'INVALID_FEE_QUOTE',
        });
      }
    }
    const feeRaw = quote.relayerFee;
    if (
      typeof feeRaw !== 'string' ||
      !/^(0|[1-9]\d*)$/.test(feeRaw) ||
      BigInt(feeRaw) > U64_MAX
    ) {
      throw new AudrenGatewayError('Gateway returned invalid relayerFee in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      quote.billingMode === 'self_paying' &&
      quote.feeSide === 'shielded_cm2' &&
      BigInt(feeRaw) > 0n &&
      quote.feeShieldedAddress === null
    ) {
      throw new AudrenGatewayError('Gateway returned paid shielded_cm2 fee quote with null feeShieldedAddress', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    const feeUnits = BigInt(feeRaw);
    if (
      typeof quote.feeBps !== 'number' ||
      !Number.isInteger(quote.feeBps) ||
      quote.feeBps < 0 ||
      quote.feeBps > 10_000
    ) {
      throw new AudrenGatewayError('Gateway returned invalid feeBps in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      typeof quote.minFlatFeeUnits !== 'string' ||
      !/^(0|[1-9]\d*)$/.test(quote.minFlatFeeUnits) ||
      BigInt(quote.minFlatFeeUnits) > U64_MAX
    ) {
      throw new AudrenGatewayError('Gateway returned invalid or missing minFlatFeeUnits in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (!('maxFeeBps' in quote)) {
      throw new AudrenGatewayError('Gateway omitted required maxFeeBps in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (
      quote.maxFeeBps !== null &&
      (typeof quote.maxFeeBps !== 'number' ||
        !Number.isInteger(quote.maxFeeBps) ||
        quote.maxFeeBps < 0 ||
        quote.maxFeeBps > 10_000)
    ) {
      throw new AudrenGatewayError('Gateway returned invalid maxFeeBps in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.maxFeeBps !== null && quote.feeBps > quote.maxFeeBps) {
      throw new AudrenGatewayError('Gateway feeBps exceeds declared maxFeeBps in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (quote.op !== params.op) {
      throw new AudrenGatewayError('Gateway returned mismatched op in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (params.cluster && quote.cluster !== params.cluster) {
      throw new AudrenGatewayError('Gateway returned mismatched cluster in fee quote', {
        status: 502,
        code: 'INVALID_FEE_QUOTE',
      });
    }
    if (canonicalReqAmount !== null && canonicalReqAmount > 0n) {
      if (feeUnits >= canonicalReqAmount) {
        throw new AudrenGatewayError('Gateway quoted relayerFee >= requested amount', {
          status: 502,
          code: 'INVALID_FEE_QUOTE',
        });
      }
      if (
        quote.maxFeeBps !== null &&
        feeUnits * 10_000n > canonicalReqAmount * BigInt(quote.maxFeeBps)
      ) {
        throw new AudrenGatewayError('Gateway quoted relayerFee exceeding declared maxFeeBps', {
          status: 502,
          code: 'INVALID_FEE_QUOTE',
        });
      }
    }
    return quote;
  }

  async submitRelayedInstruction(
    params: RelaySubmitRequest,
    options?: RelayRequestOptions,
  ): Promise<RelaySubmitResponse> {
    const hasBatch = Array.isArray(params.instructions) && params.instructions.length > 0;
    const hasAnySingle = Boolean(params.instructionDataB64 !== undefined || params.accounts !== undefined);
    const hasSingle = Boolean(params.instructionDataB64 && params.accounts);
    if (hasBatch && hasAnySingle) {
      throw new Error(
        'RelaySubmitRequest cannot combine batch `instructions` with single `instructionDataB64`/`accounts`',
      );
    }
    if (!hasBatch && !hasSingle) {
      throw new Error('RelaySubmitRequest requires either (instructionDataB64, accounts) or non-empty instructions');
    }
    let serializedPriorityFee: string | undefined;
    if (params.priorityFeeLamports !== undefined) {
      if (typeof params.priorityFeeLamports === 'bigint') {
        if (params.priorityFeeLamports < 0n || params.priorityFeeLamports > U64_MAX) {
          throw new RangeError('priorityFeeLamports bigint must be in 0..=2^64-1');
        }
        serializedPriorityFee = params.priorityFeeLamports.toString();
      } else if (typeof params.priorityFeeLamports === 'number') {
        if (!Number.isSafeInteger(params.priorityFeeLamports) || params.priorityFeeLamports < 0) {
          throw new RangeError('priorityFeeLamports number must be a non-negative safe integer');
        }
        serializedPriorityFee = String(params.priorityFeeLamports);
      } else if (typeof params.priorityFeeLamports === 'string') {
        const trimmed = params.priorityFeeLamports.trim();
        if (!/^\d+$/.test(trimmed)) {
          throw new RangeError(
            'priorityFeeLamports string must be an unsigned base-10 integer in 0..=2^64-1',
          );
        }
        const stripped = trimmed.replace(/^0+(?=\d)/, '');
        if (stripped.length > 20) {
          throw new RangeError('priorityFeeLamports string must be in 0..=2^64-1');
        }
        const parsed = BigInt(stripped);
        if (parsed > U64_MAX) {
          throw new RangeError('priorityFeeLamports string must be in 0..=2^64-1');
        }
        serializedPriorityFee = parsed.toString();
      } else {
        throw new RangeError(
          'priorityFeeLamports must be a string, bigint, or non-negative safe integer',
        );
      }
    }
    let serializedMaxValidBlockHeight: number | undefined;
    if (params.maxValidBlockHeight !== undefined) {
      if (typeof params.maxValidBlockHeight === 'bigint') {
        if (
          params.maxValidBlockHeight <= 0n ||
          params.maxValidBlockHeight > BigInt(Number.MAX_SAFE_INTEGER)
        ) {
          throw new RangeError('maxValidBlockHeight bigint must be a positive safe integer');
        }
        serializedMaxValidBlockHeight = Number(params.maxValidBlockHeight);
      } else if (
        typeof params.maxValidBlockHeight === 'number' &&
        Number.isSafeInteger(params.maxValidBlockHeight) &&
        params.maxValidBlockHeight > 0
      ) {
        serializedMaxValidBlockHeight = params.maxValidBlockHeight;
      } else {
        throw new RangeError(
          `maxValidBlockHeight must be a positive safe integer or bigint (got ${typeof params.maxValidBlockHeight})`,
        );
      }
    }
    const wirePayload = {
      ...params,
      ...(serializedPriorityFee !== undefined ? { priorityFeeLamports: serializedPriorityFee } : {}),
      ...(serializedMaxValidBlockHeight !== undefined
        ? { maxValidBlockHeight: serializedMaxValidBlockHeight }
        : {}),
    };
    const reqInit = this.mergeRequestOptions({ 'content-type': 'application/json' }, options);
    const { status: httpStatus, data: resp } = await this.requestJsonWithStatus<RelaySubmitResponse>(
      '/v1/relay/submit',
      {
        method: 'POST',
        ...reqInit,
        body: JSON.stringify(wirePayload),
      },
    );
    if (
      typeof resp.signature !== 'string' ||
      resp.signature.length === 0 ||
      resp.signature !== resp.signature.trim() ||
      resp.signature.length > 128
    ) {
      throw new AudrenGatewayError('Gateway returned invalid or missing signature in submit response', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (!isValidSolanaTxId(resp.signature)) {
      throw new AudrenGatewayError(
        'Gateway returned malformed base58 or invalid byte length signature in submit response',
        {
          status: 502,
          code: 'INVALID_SUBMIT_RESPONSE',
          details: resp as unknown as Record<string, unknown>,
        },
      );
    }
    if (resp.ok !== true) {
      throw new AudrenGatewayError('Gateway submit response omitted ok: true', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (resp.cluster !== 'mainnet' && resp.cluster !== 'devnet') {
      throw new AudrenGatewayError('Gateway submit response returned invalid or missing cluster', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (params.cluster && resp.cluster !== params.cluster) {
      throw new AudrenGatewayError('Gateway submit response returned mismatched cluster', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (resp.status !== 'confirmed' && resp.status !== 'sent_unconfirmed') {
      throw new AudrenGatewayError('Gateway returned invalid status in submit response', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (
      (httpStatus === 200 && resp.status !== 'confirmed') ||
      (httpStatus === 202 && resp.status !== 'sent_unconfirmed') ||
      (httpStatus !== 200 && httpStatus !== 202)
    ) {
      throw new AudrenGatewayError(
        `Gateway HTTP ${httpStatus} disagrees with submit status "${resp.status}"`,
        {
          status: 502,
          code: 'INVALID_SUBMIT_RESPONSE',
          signature: resp.signature,
          details: resp as unknown as Record<string, unknown>,
        },
      );
    }
    if (
      typeof resp.relayerPubkey !== 'string' ||
      resp.relayerPubkey.length === 0
    ) {
      throw new AudrenGatewayError('Gateway submit response omitted valid relayerPubkey', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    try {
      if (base58Decode(resp.relayerPubkey, 64).byteLength !== 32) {
        throw new Error('bad pubkey len');
      }
    } catch {
      throw new AudrenGatewayError('Gateway submit response returned invalid relayerPubkey', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (
      typeof resp.openedPagesCount !== 'number' ||
      !Number.isInteger(resp.openedPagesCount) ||
      resp.openedPagesCount < 0
    ) {
      throw new AudrenGatewayError('Gateway submit response returned invalid or missing openedPagesCount', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (
      resp.feeMode !== 'self_paying' &&
      resp.feeMode !== 'sponsored' &&
      resp.feeMode !== 'exempt'
    ) {
      throw new AudrenGatewayError('Gateway submit response returned invalid or missing feeMode', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    // Codex R13 #7: Enforce Gateway v1 receipt contract parity with conformance CLI:
    // `idempotentReplay` must be boolean when present, and `slot` must be a non-negative safe
    // integer whenever present AND required on fresh HTTP 200 `confirmed` receipts.
    if (resp.idempotentReplay !== undefined && typeof resp.idempotentReplay !== 'boolean') {
      throw new AudrenGatewayError('Gateway submit response returned non-boolean idempotentReplay', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (resp.idempotentReplay === true && resp.openedPagesCount !== 0) {
      throw new AudrenGatewayError('Gateway idempotentReplay receipt must report openedPagesCount === 0', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (resp.warning !== undefined && typeof resp.warning !== 'string') {
      throw new AudrenGatewayError('Gateway submit response returned non-string warning', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    const isValidSlot =
      typeof resp.slot === 'number' && Number.isSafeInteger(resp.slot) && resp.slot >= 0;
    if (resp.slot !== undefined && !isValidSlot) {
      throw new AudrenGatewayError('Gateway submit response returned invalid slot', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    if (resp.status === 'confirmed' && resp.idempotentReplay !== true && !isValidSlot) {
      throw new AudrenGatewayError('Gateway confirmed submit response omitted valid slot', {
        status: 502,
        code: 'INVALID_SUBMIT_RESPONSE',
        signature: resp.signature,
        details: resp as unknown as Record<string, unknown>,
      });
    }
    return resp;
  }
}
