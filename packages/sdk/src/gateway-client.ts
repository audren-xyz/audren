/**
 * `AudrenGatewayClient` — Zero-Indexer, Dynamic Multi-Asset `audren-gateway/v1` HTTP Client.
 *
 * Compatible with ANY independent community-operated Audren Gateway (`audren-xyz/gateway`),
 * supporting arbitrary Native SOL, Classic SPL, and Token-2022 quotes (zero hardcoded mints!),
 * automatic ATA & sequential page initialization, `0x09 WriteProofChunk` relay (`4 kB / 8 kB / 12 kB`),
 * `0x04`/`0x05`/`0x0D`/`0x0E`/`0x13`/`0x14` Vault/DeFi settlement, 1-TX `0x0F`/`0x11`/`0x12` Card relay, and idempotent operations.
 */

import { PROTOCOL_VERSION, SYSTEM_PROGRAM_ID, USDC_MINT, USDC_MINT_DEVNET, WSOL_MINT } from "./constants.js";
import {
  HTTP_DEFAULT_TIMEOUT_MS,
  HTTP_MAX_JSON_BYTES,
  decodeUtf8,
  fetchBounded,
  normalizeRemoteBaseUrl,
  parseBoundedJson,
  sanitizeRemoteJson,
  sanitizeRemoteText,
  type BoundedResponse,
} from "./http.js";
import { isFeePayerSignature, isPubkeyString, parseU64Decimal } from "./pda.js";
import { USDS_MINT_MAINNET, USDT_MINT_MAINNET } from "./tokens.js";

/**
 * Error raised for any gateway answer that is not a well-formed success. A gateway is a third-party,
 * user-selectable service, so `code`, `message` and `details` are sanitised and length-bounded before
 * they are exposed: `code` is `[A-Z0-9_]{1,64}` (else `HTTP_<status>`), `message` is plain text of at
 * most 300 characters, and `details` is a small flat object of primitives.
 */
export class GatewayClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;
  /**
   * The text the gateway itself sent with its error, sanitised and truncated, or `null` when it sent
   * none (`message` is then this client's own description of the failed request).
   */
  readonly gatewayMessage: string | null;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>, gatewayMessage: string | null = null) {
    super(message);
    this.name = "GatewayClientError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.gatewayMessage = gatewayMessage;
  }
}

export interface GatewayInfo {
  protocol: "audren-gateway/v1";
  /** Version of the Audren program the gateway speaks (`PROTOCOL_VERSION`). */
  protocolVersion: typeof PROTOCOL_VERSION;
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  epoch: number;
  maspPoolPda: string;
  poolConfigPda: string;
  checkpointRingPda?: string;
  feePayer: string;
  feeOwner?: string;
  feeAtas?: Record<string, string>;
  supportedMints: string[];
  mintPolicy?: "any" | "allowlist";
  pricingMode?: "cost-recovery" | "subsidized";
  autoCreateAtas?: boolean;
  checkpointSeqs?: number[];
  maxConcurrentProofs?: number;
  availableProofSlots?: number;
  maxTxSize?: number;
  txVersion?: number;
  signerScheme?: string;
  nextSeq: number;
  nfCount?: number;
  /** The ledger pages the next notes, nullifiers, memos and mails go to. */
  leafPageSeq?: number;
  nfPageSeq?: number;
  memoPageSeq?: number;
  ctPageSeq?: number;
  zeroIndexerGma: true;
  relayMode?: "operator-signed" | "passthrough";
}

export interface GatewayHealth {
  ok: boolean;
  ready?: boolean;
  blockers?: string[];
  relayMode?: "operator-signed" | "passthrough";
  pricingMode?: "cost-recovery" | "subsidized";
  mintPolicy?: "any" | "allowlist";
  maxConcurrentProofs?: number;
  availableProofSlots?: number;
  operatorBalanceLamports?: string;
  epoch: number;
  paused?: number;
  checkpointSeqs?: number[];
  forestRootHex?: string;
  cmRootHex?: string;
  nfRootHex?: string;
  nextSeq: number;
  nfCount?: number;
  /** The ledger pages the next notes, nullifiers, memos and mails go to. */
  leafPageSeq?: number;
  nfPageSeq?: number;
  memoPageSeq?: number;
  ctPageSeq?: number;
  /** Ledger pages the next settlements need that do not exist yet; the gateway opens them by itself. */
  ledgerPagesToOpen?: number;
}

export type GatewayQuoteOperation =
  | "spend"
  | "transact"
  | "swap"
  | "heavy_swap"
  | "exit"
  | "card_pay"
  | "card_swap"
  | "card_reclaim";

export interface GatewayQuoteRequest {
  operation: GatewayQuoteOperation;
  mint: string;
  isNativeSol?: boolean;
  isResumable?: boolean;
  amount?: string;
  suiteId?: 1 | 3;
  hasXwing?: boolean;
  kemCount?: number;
  nOut?: 0 | 1 | 2 | 3;
  createRecipientAta?: boolean;
  createEscrowAta?: boolean;
  extraAtaCount?: number;
  /**
   * How many of the spend's nullifiers are the first in their shard (0 to the number of inputs), which
   * opens an account for the shard. The gateway charges its rent only when its daily allowance for new
   * ledger accounts is used up. Left out, the gateway counts every input as a new shard until all are open.
   * `ledger.imt.countNewShards(nullifiers)` gives the number.
   */
  newImtShards?: number;
}

export interface GatewayQuoteResponse {
  quoteId: string;
  /**
   * When the quote stops being valid, on THIS device's clock: `AudrenGatewayClient.quote` works it out from
   * how long the gateway said the quote is good for, so a device clock that is minutes off does not matter.
   */
  expiresAtMs: number;
  /** When the gateway issued the quote, on the gateway's own clock. */
  issuedAtMs?: number;
  operation?: string;
  suiteId?: number;
  estimatedTxCount?: number;
  baseFeeLamports: string;
  amortizedLedgerRentLamports?: string;
  amortizedKemRentLamports?: string;
  /** Convenience sum of `amortizedLedgerRentLamports + amortizedKemRentLamports`. */
  amortizedPageRentLamports: string;
  /** Rent for ledger accounts this operation is the first to need, charged once the gateway's daily allowance is used up. */
  ledgerOpenRentLamports?: string;
  ataCreationRentLamports?: string;
  quotedLamportsTotal?: string;
  totalFeeAtomic: string;
  feeDenomination?: "lamports" | "micro-usdc" | "atomic";
  feeMint: string;
  /** Where the fee goes: the gateway's token account for `feeMint`, or its wallet for a fee in native SOL. */
  feeAta: string;
  /** Whether that token account exists; absent for a fee in native SOL. A missing one is created by the relay that pays into it. */
  feeAtaExists?: boolean;
  /** The same address as `feeAta`, under the name the instruction builders take it by. */
  feeDest: string;
  mintDecimals?: number;
  tokenProgram?: string;
  pricingMode?: "cost-recovery" | "subsidized";
  pricingSource?: "native-sol" | "stablecoin" | "operator-rate" | "jupiter-price" | "subsidized";
  priceTimestampMs?: number;
  transferFeeBps?: number;
}

export interface GatewayEnsureAtaSpec {
  owner: string;
  mint: string;
  tokenProgram?: string;
}

export type GatewayRelayVaultKind =
  | "spend"
  | "resumable_spend"
  | "transact"
  | "escrow"
  | "heavy_open"
  | "heavy_settle"
  | "exit";

interface GatewayRelayVaultBase {
  operationId?: string;
  /** Raw Audren settlement instruction data (base64) — for `resumable_spend`, this is `0x14 FinishResumableSpend`. */
  settlementIxBase64: string;
  /** Full Solana AccountMeta list for the settlement instruction. */
  settlementAccounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  computeUnitLimit?: number;
  /** Optional allowlisted ATA creation specs (`owner`, `mint`, `tokenProgram`); arbitrary pre-settlement instructions are rejected by `audren-gateway/v1`. */
  ensureAtas?: GatewayEnsureAtaSpec[];
  quoteId?: string;
}

export type GatewayRelayVaultRequest =
  | (GatewayRelayVaultBase & {
      kind: "resumable_spend";
      /** `1 = SUITE_1IN_UNION` or `3 = SUITE_2IN_UNION` (only `resumable_spend` supports `suiteId = 3`). */
      suiteId?: 1 | 3;
      /** Proof bytes to stage via `0x09 WriteProofChunk` into the operator's `ProofBuf` before TX A (`0x13`). */
      proofBase64: string;
      /** Raw `0x13 StartResumableSpend` instruction data (base64). */
      startIxBase64: string;
      /** Solana AccountMeta list for `0x13 StartResumableSpend`. */
      startAccounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
    })
  | (GatewayRelayVaultBase & {
      kind: "heavy_settle";
      suiteId?: 1;
      proofBase64?: string;
    })
  | (GatewayRelayVaultBase & {
      kind: "spend" | "transact" | "escrow" | "heavy_open" | "exit";
      suiteId?: 1;
      /** Proof bytes to stage via `0x09 WriteProofChunk` into the operator's `ProofBuf` before settling. */
      proofBase64: string;
    });

export interface GatewayRelayCardBase {
  operationId?: string;
  computeUnitLimit?: number;
  ensureAtas?: GatewayEnsureAtaSpec[];
  quoteId?: string;
}

export type RelayAccountMeta = { pubkey: string; isSigner: boolean; isWritable: boolean };

export type GatewayRelayCardRequest =
  | (GatewayRelayCardBase & {
      serializedTxBase64: string;
      instructionBase64?: never;
      accounts?: readonly RelayAccountMeta[];
    })
  | (GatewayRelayCardBase & {
      instructionBase64: string;
      accounts: readonly [RelayAccountMeta, ...RelayAccountMeta[]];
      serializedTxBase64?: never;
    });

/**
 * What a gateway SAYS happened to a relayed operation. `status` is the gateway's own report and proves
 * nothing about Solana: a gateway can answer `"confirmed"` without broadcasting, or fail a request it
 * then lands. Decide settlement from chain state you read yourself (the spent nullifier in a ledger
 * synced from your RPC, or `SolanaRpcClient.confirmTransaction`) — see `reconcilePendingOperations`.
 * Every entry of `signatures` is validated as a base58 transaction signature (64-byte Ed25519, or
 * 2,420-byte ML-DSA-44 from a typed-signer relayer).
 */
export interface GatewayRelayResponse {
  ok: true;
  operationId?: string;
  idempotentReplay?: boolean;
  status: "confirmed" | "submitted" | "in_progress";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  uploadTxCount?: number;
}

/** Gateway-reported operation state (unverified — see `GatewayRelayResponse`). `error` is sanitised text. */
export interface GatewayOperationStatus {
  ok: true;
  operationId: string;
  kind: GatewayRelayVaultKind | "card";
  status: "in_progress" | "submitted" | "confirmed" | "failed";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  uploadTxCount?: number;
  error?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface GatewayLedgerPagesRequest {
  fromLeafPage?: number;
  fromNfPage?: number;
  fromMemoPage?: number;
  fromCtPage?: number;
  /** Optional snapshot pin returned by page 1 (`snapshotNextSeq`); Gateway returns 409 if pool advanced mid-pagination. */
  snapshotNextSeq?: number;
  /** Optional versioned snapshot pin binding pool, active cursors, and rolling history heads; Gateway returns 409 if shifted. */
  snapshotId?: string;
  /** Maximum pages returned per kind per request (`1..100`, default `50`). */
  limit?: number;
}

export interface GatewayLedgerPagesResponse {
  protocol: "audren-gateway/v1";
  epoch: number;
  programId: string;
  cluster: "mainnet-beta" | "devnet" | "localnet";
  snapshotNextSeq: number;
  snapshotId?: string;
  nextSeq: number;
  nfCount: number;
  leafPageCount: number;
  nfPageCount: number;
  memoPageCount: number;
  ctPageCount: number;
  poolBase64: string;
  configBase64: string;
  checkpointRingBase64: string | null;
  leafPages: Array<{ pageId: number; dataBase64: string }>;
  nfPages: Array<{ pageId: number; dataBase64: string }>;
  memoPages: Array<{ pageId: number; dataBase64: string | null }>;
  ctPages: Array<{ pageId: number; dataBase64: string | null }>;
  hasMore: boolean;
  nextCursor: {
    fromLeafPage: number;
    fromNfPage: number;
    fromMemoPage: number;
    fromCtPage: number;
  };
}

export interface GatewayWitnessResponse {
  epoch: number;
  nextSeq: number;
  nfCount: number;
  /** The ledger pages the next notes, nullifiers, memos and mails go to. */
  leafPageSeq?: number;
  nfPageSeq?: number;
  memoPageSeq?: number;
  ctPageSeq?: number;
  forestRootHex: string;
  cmRootHex: string;
  nfRootHex: string;
  witness0Base64: string;
  witness1Base64?: string;
}

// =============================================================================
// Untrusted-response normalisation
// =============================================================================

const MIN_QUOTE_VALIDITY_MS = 5_000;
const MAX_QUOTE_VALIDITY_MS = 24 * 60 * 60 * 1000;
const GATEWAY_CODE = /^[A-Z0-9_]{1,64}$/;
const GATEWAY_ID = /^[A-Za-z0-9_.:\-]{1,128}$/;
const MAX_RELAY_SIGNATURES = 64;
const RELAY_STATUSES = ["confirmed", "submitted", "in_progress"] as const;
const OPERATION_STATUSES = ["in_progress", "submitted", "confirmed", "failed"] as const;
const GATEWAY_CLUSTERS = ["mainnet-beta", "devnet", "localnet"] as const;

function malformed(what: string): GatewayClientError {
  return new GatewayClientError(502, "GATEWAY_MALFORMED_RESPONSE", `Gateway returned a malformed response: ${what}`);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function sanitizeDetails(v: unknown): Record<string, unknown> | undefined {
  if (!isRecord(v)) return undefined;
  const out: Record<string, unknown> = {};
  let n = 0;
  for (const [k, val] of Object.entries(v)) {
    if (n >= 16) break;
    const key = sanitizeRemoteText(k, 64);
    if (!key || key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (typeof val === "string") out[key] = sanitizeRemoteText(val, 200);
    else if (typeof val === "number" && Number.isFinite(val)) out[key] = val;
    else if (typeof val === "boolean" || val === null) out[key] = val;
    else continue;
    n++;
  }
  return n > 0 ? out : undefined;
}

function normalizeSignatures(v: unknown, field: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > MAX_RELAY_SIGNATURES) throw malformed(`${field} is not a short array`);
  for (const sig of v) {
    if (!isFeePayerSignature(sig)) throw malformed(`${field} holds a value that is not a transaction signature`);
  }
  return v as string[];
}

function optionalSlot(v: unknown): number | undefined {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
}

function optionalCount(v: unknown): number | undefined {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= 1_000_000 ? v : undefined;
}

function normalizeRelayResponse(raw: unknown): GatewayRelayResponse {
  if (!isRecord(raw)) throw malformed("relay body is not an object");
  const status = raw.status;
  if (!RELAY_STATUSES.includes(status as (typeof RELAY_STATUSES)[number])) throw malformed("relay status");
  const signatures = normalizeSignatures(raw.signatures, "signatures");
  if (raw.finalSignature !== undefined && !isFeePayerSignature(raw.finalSignature)) throw malformed("finalSignature");
  if (raw.operationId !== undefined && (typeof raw.operationId !== "string" || !GATEWAY_ID.test(raw.operationId))) {
    throw malformed("operationId");
  }
  return {
    ok: true,
    status: status as GatewayRelayResponse["status"],
    signatures,
    ...(raw.operationId !== undefined ? { operationId: raw.operationId as string } : {}),
    ...(raw.idempotentReplay === true ? { idempotentReplay: true } : {}),
    ...(raw.finalSignature !== undefined ? { finalSignature: raw.finalSignature as string } : {}),
    ...(optionalSlot(raw.slot) !== undefined ? { slot: optionalSlot(raw.slot) } : {}),
    ...(optionalCount(raw.uploadTxCount) !== undefined ? { uploadTxCount: optionalCount(raw.uploadTxCount) } : {}),
  };
}

function normalizeOperationStatus(raw: unknown, operationId: string): GatewayOperationStatus {
  if (!isRecord(raw)) throw malformed("operation body is not an object");
  const status = raw.status;
  if (!OPERATION_STATUSES.includes(status as (typeof OPERATION_STATUSES)[number])) throw malformed("operation status");
  if (raw.operationId !== operationId) throw malformed("operationId does not match the one requested");
  const signatures = normalizeSignatures(raw.signatures, "signatures");
  if (raw.finalSignature !== undefined && !isFeePayerSignature(raw.finalSignature)) throw malformed("finalSignature");
  const kind = sanitizeRemoteText(raw.kind, 32) as GatewayOperationStatus["kind"];
  const errorText = sanitizeRemoteText(raw.error, 300);
  const ms = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);
  return {
    ok: true,
    operationId,
    kind,
    status: status as GatewayOperationStatus["status"],
    signatures,
    ...(raw.finalSignature !== undefined ? { finalSignature: raw.finalSignature as string } : {}),
    ...(optionalSlot(raw.slot) !== undefined ? { slot: optionalSlot(raw.slot) } : {}),
    ...(optionalCount(raw.uploadTxCount) !== undefined ? { uploadTxCount: optionalCount(raw.uploadTxCount) } : {}),
    ...(errorText ? { error: errorText } : {}),
    createdAtMs: ms(raw.createdAtMs),
    updatedAtMs: ms(raw.updatedAtMs),
  };
}

function normalizeInfo(raw: unknown): GatewayInfo {
  if (!isRecord(raw)) throw malformed("info body is not an object");
  if (raw.protocol !== "audren-gateway/v1") throw malformed("protocol is not audren-gateway/v1");
  if (raw.protocolVersion !== PROTOCOL_VERSION) {
    throw new GatewayClientError(
      502,
      "GATEWAY_PROTOCOL_VERSION",
      `This gateway does not support Audren protocol version ${PROTOCOL_VERSION}, which this app uses. Nothing was sent. Choose another gateway, or ask its operator to update it.`,
    );
  }
  if (!GATEWAY_CLUSTERS.includes(raw.cluster as (typeof GATEWAY_CLUSTERS)[number])) throw malformed("cluster");
  for (const field of ["programId", "maspPoolPda", "poolConfigPda", "feePayer"] as const) {
    if (!isPubkeyString(raw[field])) throw malformed(`${field} is not a Solana address`);
  }
  for (const field of ["checkpointRingPda", "feeOwner"] as const) {
    if (raw[field] !== undefined && raw[field] !== null && !isPubkeyString(raw[field])) {
      throw malformed(`${field} is not a Solana address`);
    }
  }
  if (typeof raw.epoch !== "number" || !Number.isSafeInteger(raw.epoch) || raw.epoch < 0 || raw.epoch > 0xffff_ffff) {
    throw malformed("epoch");
  }
  if (!Array.isArray(raw.supportedMints) || raw.supportedMints.length > 4096 || !raw.supportedMints.every(isPubkeyString)) {
    throw malformed("supportedMints");
  }
  return sanitizeRemoteJson(raw) as GatewayInfo;
}

function normalizeQuote(raw: unknown): GatewayQuoteResponse {
  if (!isRecord(raw)) throw malformed("quote body is not an object");
  if (typeof raw.quoteId !== "string" || !GATEWAY_ID.test(raw.quoteId)) throw malformed("quoteId");
  if (typeof raw.expiresAtMs !== "number" || !Number.isFinite(raw.expiresAtMs) || raw.expiresAtMs < 0) {
    throw malformed("expiresAtMs");
  }
  if (raw.issuedAtMs !== undefined && (typeof raw.issuedAtMs !== "number" || !Number.isFinite(raw.issuedAtMs) || raw.issuedAtMs < 0)) {
    throw malformed("issuedAtMs");
  }
  if (parseU64Decimal(raw.totalFeeAtomic) === null) throw malformed("totalFeeAtomic is not a u64 decimal string");
  if (parseU64Decimal(raw.baseFeeLamports) === null) throw malformed("baseFeeLamports is not a u64 decimal string");
  for (const field of [
    "amortizedLedgerRentLamports",
    "amortizedKemRentLamports",
    "amortizedPageRentLamports",
    "ataCreationRentLamports",
    "ledgerOpenRentLamports",
    "quotedLamportsTotal",
  ] as const) {
    if (raw[field] !== undefined && parseU64Decimal(raw[field]) === null) {
      throw malformed(`${field} is not a u64 decimal string`);
    }
  }
  if (!isPubkeyString(raw.feeMint)) throw malformed("feeMint is not a Solana address");
  if (!isPubkeyString(raw.feeAta)) throw malformed("feeAta is not a Solana address");
  if (raw.tokenProgram !== undefined && !isPubkeyString(raw.tokenProgram)) throw malformed("tokenProgram");
  if (
    raw.mintDecimals !== undefined &&
    (typeof raw.mintDecimals !== "number" || !Number.isInteger(raw.mintDecimals) || raw.mintDecimals < 0 || raw.mintDecimals > 18)
  ) {
    throw malformed("mintDecimals");
  }
  if (
    raw.transferFeeBps !== undefined &&
    (typeof raw.transferFeeBps !== "number" || !Number.isInteger(raw.transferFeeBps) || raw.transferFeeBps < 0 || raw.transferFeeBps > 10_000)
  ) {
    throw malformed("transferFeeBps");
  }
  if (raw.feeAtaExists !== undefined && typeof raw.feeAtaExists !== "boolean") throw malformed("feeAtaExists is not a boolean");
  const ledgerRent = parseU64Decimal(raw.amortizedLedgerRentLamports) ?? 0n;
  const kemRent = parseU64Decimal(raw.amortizedKemRentLamports) ?? 0n;
  const q = sanitizeRemoteJson(raw) as GatewayQuoteResponse;
  return {
    ...q,
    ...(q.pricingSource !== undefined ? { pricingSource: sanitizeRemoteText(q.pricingSource, 32) as GatewayQuoteResponse["pricingSource"] } : {}),
    ...(q.operation !== undefined ? { operation: sanitizeRemoteText(q.operation, 32) } : {}),
    amortizedPageRentLamports: q.amortizedPageRentLamports ?? (ledgerRent + kemRent).toString(),
    feeDest: q.feeAta,
  };
}

// =============================================================================
// Fee ceiling
// =============================================================================

/**
 * What a relay fee may cost before the caller has to opt in explicitly. A gateway recovers Solana
 * transaction fees and amortised rent, a few thousand to a few million lamports, and the rent of a ledger
 * page (about 0.025 SOL) when the payment is the first to need one. Anything above the ceiling is a
 * mistake, a hostile gateway or several new pages at once, and is for the caller to accept.
 */
export interface GatewayFeePolicy {
  /** Ceiling for a fee paid in SOL / WSOL (default 0.05 SOL). */
  maxLamports: bigint;
  /** Ceiling for a fee paid in a 6-decimal USD stablecoin, in atomic units (default 10.000000). */
  maxUsdStableAtomic: bigint;
  /** Ceiling for a fee paid in any other mint, in basis points of the amount moved (default 1,000 = 10%). */
  maxShareBps: number;
}

export const DEFAULT_GATEWAY_FEE_POLICY: Readonly<GatewayFeePolicy> = Object.freeze({
  maxLamports: 50_000_000n,
  maxUsdStableAtomic: 10_000_000n,
  maxShareBps: 1_000,
});

const FEE_ABOVE_LIMIT =
  "Gateway fee is above the limit for relaying a transaction. If this payment is the first to need a new ledger page, the fee includes that page's rent and a payment a little later may not; you can also submit directly on Solana.";

const USD_STABLE_MINTS: ReadonlySet<string> = new Set([USDC_MINT, USDC_MINT_DEVNET, USDT_MINT_MAINNET, USDS_MINT_MAINNET]);

export type GatewayFeeRejection =
  | "malformed_fee"
  | "fee_mint_mismatch"
  | "above_lamport_ceiling"
  | "above_stablecoin_ceiling"
  | "above_share_ceiling"
  | "share_unknown";

export type GatewayFeeVerdict =
  | { ok: true; feeAtomic: bigint }
  | {
      ok: false;
      code: GatewayFeeRejection;
      /** Parsed fee, or `null` when the gateway's value was not a u64 decimal string. */
      feeAtomic: bigint | null;
      /** The ceiling the fee was measured against, in the fee mint's atomic units, when one applies. */
      ceilingAtomic?: bigint;
      reason: string;
    };

/**
 * Judges a gateway-quoted fee against `GatewayFeePolicy` BEFORE a proof is built around it.
 *
 * - The fee must be denominated in the mint being moved (`SYSTEM_PROGRAM_ID` for native SOL).
 * - SOL/WSOL and USD-stablecoin fees are held to an absolute ceiling, independent of the payment size.
 * - A fee in any other mint has no price the client can check, so it is held to a share of
 *   `amountAtomic`; without an amount the verdict is `share_unknown`, never a silent pass.
 * A zero fee always passes.
 */
export function evaluateGatewayFee(params: {
  quote: { totalFeeAtomic: string; feeMint: string };
  /** Mint being moved (`WSOL_MINT` or `SYSTEM_PROGRAM_ID` with `isNativeSol` for native SOL). */
  mint: string;
  isNativeSol?: boolean;
  /** Amount the user is moving, in the mint's atomic units. */
  amountAtomic?: bigint;
  policy?: Partial<GatewayFeePolicy>;
}): GatewayFeeVerdict {
  const policy: GatewayFeePolicy = { ...DEFAULT_GATEWAY_FEE_POLICY, ...(params.policy ?? {}) };
  const feeAtomic = parseU64Decimal(params.quote.totalFeeAtomic);
  if (feeAtomic === null) {
    return { ok: false, code: "malformed_fee", feeAtomic: null, reason: "Gateway fee is not a valid unsigned amount." };
  }
  const nativeSol = Boolean(params.isNativeSol) || params.mint === SYSTEM_PROGRAM_ID;
  const expectedFeeMint = nativeSol ? SYSTEM_PROGRAM_ID : params.mint;
  const feeMintOk = params.quote.feeMint === expectedFeeMint || (nativeSol && params.quote.feeMint === WSOL_MINT);
  if (!feeMintOk) {
    return {
      ok: false,
      code: "fee_mint_mismatch",
      feeAtomic,
      reason: "Gateway quoted its fee in a different token than the one being moved.",
    };
  }
  if (feeAtomic === 0n) return { ok: true, feeAtomic };
  if (nativeSol || params.mint === WSOL_MINT) {
    return feeAtomic <= policy.maxLamports
      ? { ok: true, feeAtomic }
      : {
          ok: false,
          code: "above_lamport_ceiling",
          feeAtomic,
          ceilingAtomic: policy.maxLamports,
          reason: FEE_ABOVE_LIMIT,
        };
  }
  if (USD_STABLE_MINTS.has(params.mint)) {
    return feeAtomic <= policy.maxUsdStableAtomic
      ? { ok: true, feeAtomic }
      : {
          ok: false,
          code: "above_stablecoin_ceiling",
          feeAtomic,
          ceilingAtomic: policy.maxUsdStableAtomic,
          reason: FEE_ABOVE_LIMIT,
        };
  }
  if (params.amountAtomic === undefined || params.amountAtomic <= 0n) {
    return {
      ok: false,
      code: "share_unknown",
      feeAtomic,
      reason:
        "This token has no price the wallet can check, and no amount was given to measure the fee against. Pass `amountAtomic` (kept local), or `enforceFeePolicy: false` to judge the fee yourself.",
    };
  }
  const ceilingAtomic = (params.amountAtomic * BigInt(policy.maxShareBps)) / 10_000n;
  return feeAtomic <= ceilingAtomic
    ? { ok: true, feeAtomic }
    : {
        ok: false,
        code: "above_share_ceiling",
        feeAtomic,
        ceilingAtomic,
        reason: `Gateway fee is more than ${policy.maxShareBps / 100}% of the amount being moved.`,
      };
}

/** Thrown by `AudrenGatewayClient.quote` when the quoted fee breaks the fee policy. Carries the quote for an explicit override. */
export class GatewayFeeError extends Error {
  readonly verdict: Extract<GatewayFeeVerdict, { ok: false }>;
  readonly quote: GatewayQuoteResponse;

  constructor(verdict: Extract<GatewayFeeVerdict, { ok: false }>, quote: GatewayQuoteResponse) {
    super(verdict.reason);
    this.name = "GatewayFeeError";
    this.verdict = verdict;
    this.quote = quote;
  }
}

// =============================================================================
// Client
// =============================================================================

export interface AudrenGatewayClientOptions {
  fetch?: typeof fetch;
  apiKey?: string;
  headers?: Record<string, string>;
  /** Deadline for info, health, quote, witness and operation-status calls (default 15 s). */
  timeoutMs?: number;
  /** Deadline for `relayVault` / `relayCard`, which stage and settle a proof before answering (default 180 s). */
  relayTimeoutMs?: number;
}

/** Body ceiling for `GET /v1/ledger/pages` (up to 100 pages per kind, base64). */
const LEDGER_PAGES_MAX_BYTES = 16 * 1024 * 1024;
const RELAY_DEFAULT_TIMEOUT_MS = 180_000;
const LEDGER_PAGES_TIMEOUT_MS = 60_000;

export class AudrenGatewayClient {
  /** Normalised gateway origin + path (https, or http on loopback). */
  readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly relayTimeoutMs: number;

  constructor(baseUrl: string, opts?: AudrenGatewayClientOptions) {
    this.baseUrl = normalizeRemoteBaseUrl(baseUrl, "Gateway");
    this.fetchImpl = opts?.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = opts?.timeoutMs ?? HTTP_DEFAULT_TIMEOUT_MS;
    this.relayTimeoutMs = opts?.relayTimeoutMs ?? RELAY_DEFAULT_TIMEOUT_MS;
    this.headers = {
      "content-type": "application/json",
      ...(opts?.apiKey ? { "x-api-key": opts.apiKey } : {}),
      ...(opts?.headers ?? {}),
    };
  }

  private errorFrom(resp: BoundedResponse, method: string, path: string): GatewayClientError {
    const text = decodeUtf8(resp.bytes);
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    const route = path.split("?")[0];
    if (isRecord(parsed)) {
      const code = typeof parsed.error === "string" && GATEWAY_CODE.test(parsed.error) ? parsed.error : `HTTP_${resp.status}`;
      const said = sanitizeRemoteText(parsed.message, 300);
      return new GatewayClientError(
        resp.status,
        code,
        said || `Gateway ${method} ${route} failed (${resp.status}).`,
        sanitizeDetails(parsed.details),
        said || null,
      );
    }
    const snippet = sanitizeRemoteText(text, 200);
    return new GatewayClientError(
      resp.status,
      `HTTP_${resp.status}`,
      `Gateway ${method} ${route} failed (${resp.status})${snippet ? `: ${snippet}` : "."}`,
      undefined,
      snippet || null,
    );
  }

  private async req(
    method: "GET" | "POST",
    path: string,
    body: unknown,
    bounds: { timeoutMs: number; maxBytes: number },
  ): Promise<unknown> {
    const resp = await fetchBounded(
      this.fetchImpl,
      `${this.baseUrl}${path}`,
      { method, headers: this.headers, body: body !== undefined ? JSON.stringify(body) : undefined },
      // A gateway never needs to redirect: following one would re-send the request body to a host the user did not choose.
      { label: `Gateway ${method} ${path.split("?")[0]}`, timeoutMs: bounds.timeoutMs, maxBytes: bounds.maxBytes, redirect: "manual" },
    );
    if (!resp.ok) throw this.errorFrom(resp, method, path);
    return parseBoundedJson<unknown>(resp, "Gateway");
  }

  private control(): { timeoutMs: number; maxBytes: number } {
    return { timeoutMs: this.timeoutMs, maxBytes: HTTP_MAX_JSON_BYTES };
  }

  async info(): Promise<GatewayInfo> {
    return normalizeInfo(await this.req("GET", "/v1/info", undefined, this.control()));
  }

  async health(): Promise<GatewayHealth> {
    const raw = await this.req("GET", "/v1/health", undefined, this.control());
    if (!isRecord(raw) || typeof raw.ok !== "boolean") throw malformed("health body");
    const blockers = Array.isArray(raw.blockers)
      ? raw.blockers.slice(0, 16).map((b) => sanitizeRemoteText(b, 200)).filter((b) => b.length > 0)
      : undefined;
    return { ...(sanitizeRemoteJson(raw) as GatewayHealth), ...(blockers ? { blockers } : {}) };
  }

  /**
   * Optional public read-only paginated ledger pages (`GET /v1/ledger/pages`).
   * Zero user keys or filters are ever sent; callers MUST verify returned bytes locally via
   * `AudrenLedgerState.fromGmaVerified(...)` (or `syncLedgerFromGateway`).
   */
  async ledgerPages(params?: GatewayLedgerPagesRequest): Promise<GatewayLedgerPagesResponse> {
    const q = new URLSearchParams();
    if (params?.fromLeafPage !== undefined) q.set("fromLeafPage", String(Math.max(0, Math.trunc(params.fromLeafPage))));
    if (params?.fromNfPage !== undefined) q.set("fromNfPage", String(Math.max(0, Math.trunc(params.fromNfPage))));
    if (params?.fromMemoPage !== undefined) q.set("fromMemoPage", String(Math.max(0, Math.trunc(params.fromMemoPage))));
    if (params?.fromCtPage !== undefined) q.set("fromCtPage", String(Math.max(0, Math.trunc(params.fromCtPage))));
    if (params?.snapshotNextSeq !== undefined) q.set("snapshotNextSeq", String(Math.max(0, Math.trunc(params.snapshotNextSeq))));
    if (params?.snapshotId !== undefined && params.snapshotId.length > 0) q.set("snapshotId", params.snapshotId);
    if (params?.limit !== undefined) q.set("limit", String(Math.min(100, Math.max(1, Math.trunc(params.limit)))));
    const qs = q.toString();
    const raw = await this.req("GET", `/v1/ledger/pages${qs ? `?${qs}` : ""}`, undefined, {
      timeoutMs: Math.max(this.timeoutMs, LEDGER_PAGES_TIMEOUT_MS),
      maxBytes: LEDGER_PAGES_MAX_BYTES,
    });
    if (!isRecord(raw)) throw malformed("ledger pages body is not an object");
    for (const field of ["leafPages", "nfPages", "memoPages", "ctPages"] as const) {
      const pages = raw[field];
      if (!Array.isArray(pages) || pages.length > 100) throw malformed(`${field} is not an array of at most 100 pages`);
    }
    return raw as unknown as GatewayLedgerPagesResponse;
  }

  /**
   * Fetches a fee quote and validates every field of it. Unless `opts.enforceFeePolicy` is `false`,
   * a fee that breaks `GatewayFeePolicy` throws `GatewayFeeError` (which carries the quote, so a caller
   * can show it and let the user override). A fee in a mint the client cannot price is judged against
   * `opts.amountAtomic` (kept local) or, failing that, `body.amount`; with neither, the quote is
   * refused with the `share_unknown` verdict.
   */
  async quote(
    body: GatewayQuoteRequest,
    opts?: {
      enforceFeePolicy?: boolean;
      feePolicy?: Partial<GatewayFeePolicy>;
      /** Amount being moved, used only on this side to judge the fee. It is never sent to the gateway. */
      amountAtomic?: bigint;
    },
  ): Promise<GatewayQuoteResponse> {
    const wire = {
      ...body,
      ...(body.kemCount === undefined && body.hasXwing !== undefined ? { kemCount: body.hasXwing ? 1 : 0 } : {}),
    };
    const askedAtMs = Date.now();
    const quote = normalizeQuote(await this.req("POST", "/v1/quote", wire, this.control()));
    // The gateway issued the quote after it was asked, so counting its lifetime from the request is on the safe side.
    if (quote.issuedAtMs !== undefined) quote.expiresAtMs = askedAtMs + (quote.expiresAtMs - quote.issuedAtMs);
    // A usable quote is valid for at least a few seconds (a proof still has to be built) and at most a day.
    const remainingMs = quote.expiresAtMs - Date.now();
    if (remainingMs < MIN_QUOTE_VALIDITY_MS) {
      throw malformed(
        quote.issuedAtMs !== undefined ? "quote is expired or about to expire" : "quote is expired or about to expire, or this device's clock is ahead",
      );
    }
    if (remainingMs > MAX_QUOTE_VALIDITY_MS) throw malformed("quote expiry is implausibly far in the future");
    if (opts?.enforceFeePolicy !== false) {
      const verdict = evaluateGatewayFee({
        quote,
        mint: body.mint,
        isNativeSol: body.isNativeSol,
        amountAtomic:
          opts?.amountAtomic ?? (body.amount !== undefined ? (parseU64Decimal(body.amount) ?? undefined) : undefined),
        policy: opts?.feePolicy,
      });
      if (!verdict.ok) throw new GatewayFeeError(verdict, quote);
    }
    return quote;
  }

  /**
   * Asks the gateway for IMT non-membership witnesses. This reveals the exact nullifiers of the notes
   * about to be spent to the gateway; prefer witnesses built locally from a ledger synced over RPC.
   */
  async witness(nf0Hex: string, nf1Hex?: string): Promise<GatewayWitnessResponse> {
    const raw = await this.req("POST", "/v1/witness", { nf0Hex, ...(nf1Hex ? { nf1Hex } : {}) }, this.control());
    if (!isRecord(raw) || typeof raw.witness0Base64 !== "string") throw malformed("witness body");
    return raw as unknown as GatewayWitnessResponse;
  }

  private relayBounds(): { timeoutMs: number; maxBytes: number } {
    return { timeoutMs: this.relayTimeoutMs, maxBytes: HTTP_MAX_JSON_BYTES };
  }

  /** Relays a Vault settlement. The returned status is gateway-reported — see `GatewayRelayResponse`. */
  async relayVault(body: GatewayRelayVaultRequest): Promise<GatewayRelayResponse> {
    return normalizeRelayResponse(await this.req("POST", "/v1/relay/vault", body, this.relayBounds()));
  }

  /** Relays a Spending Card transaction. The returned status is gateway-reported — see `GatewayRelayResponse`. */
  async relayCard(body: GatewayRelayCardRequest): Promise<GatewayRelayResponse> {
    const raw = body as {
      serializedTxBase64?: unknown;
      instructionBase64?: unknown;
      accounts?: unknown;
    };
    const hasSer = typeof raw.serializedTxBase64 === "string" && raw.serializedTxBase64.length > 0;
    const hasIx = typeof raw.instructionBase64 === "string" && raw.instructionBase64.length > 0;
    if (hasSer && hasIx) {
      throw new RangeError("relayCard accepts either serializedTxBase64 or instructionBase64, not both.");
    }
    if (!hasSer && !hasIx) {
      throw new RangeError("relayCard requires either serializedTxBase64 or instructionBase64 with non-empty accounts[].");
    }
    if (hasIx && (!Array.isArray(raw.accounts) || raw.accounts.length === 0)) {
      throw new RangeError("relayCard with instructionBase64 requires a non-empty accounts[] list.");
    }
    return normalizeRelayResponse(await this.req("POST", "/v1/relay/card", body, this.relayBounds()));
  }

  async getOperation(operationId: string): Promise<GatewayOperationStatus | null> {
    try {
      const res = await this.req("GET", `/v1/operations/${encodeURIComponent(operationId)}`, undefined, this.control());
      return normalizeOperationStatus(res, operationId);
    } catch (e) {
      if (e instanceof GatewayClientError && e.status === 404) return null;
      throw e;
    }
  }

  /**
   * Polls `/v1/operations/:id` until the GATEWAY reports a terminal state (`confirmed` or `failed`) or
   * `timeoutMs` elapses, and returns the latest report. The report is unverified: neither state is
   * proof of what happened on Solana. Confirm settlement from chain state read through your own RPC.
   */
  async waitForOperation(
    operationId: string,
    opts?: { timeoutMs?: number; pollMs?: number },
  ): Promise<GatewayOperationStatus | null> {
    const deadline = Date.now() + (opts?.timeoutMs ?? 60_000);
    const pollMs = opts?.pollMs ?? 1_500;
    let latest: GatewayOperationStatus | null = null;
    while (Date.now() < deadline) {
      const next = await this.getOperation(operationId);
      if (next) {
        latest = next;
        if (next.status === "confirmed" || next.status === "failed") {
          return next;
        }
      }
      await new Promise((r) => setTimeout(r, pollMs));
    }
    return latest;
  }
}
