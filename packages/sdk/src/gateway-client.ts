/**
 * `AudrenGatewayClient` — Zero-Indexer, Dynamic Multi-Asset `audren-gateway/v1` HTTP Client.
 *
 * Compatible with ANY independent community-operated Audren Gateway (`audren-xyz/gateway`),
 * supporting arbitrary Native SOL, Classic SPL, and Token-2022 quotes (zero hardcoded mints!),
 * automatic ATA & sequential page initialization, `0x09 WriteProofChunk` relay (`4 kB / 8 kB / 12 kB`),
 * `0x04`/`0x05`/`0x0D`/`0x0E` Vault/DeFi settlement, 1-TX `0x0F`/`0x11`/`0x12` Card relay, and idempotent operations.
 */

export class GatewayClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "GatewayClientError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface GatewayInfo {
  protocol: "audren-gateway/v1";
  protocolVersion: 1;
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
  autoInitPages?: boolean;
  checkpointSeqs?: number[];
  maxConcurrentProofs?: number;
  availableProofSlots?: number;
  maxTxSize?: number;
  txVersion?: number;
  signerScheme?: string;
  nextSeq: number;
  nfCount?: number;
  activeLeafPage?: number;
  activeMemoPage?: number;
  activeCtPage?: number;
  zeroIndexerGma: true;
  proofExpirySupported?: boolean;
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
  forestSnapshotHashHex?: string;
  nextSeq: number;
  nfCount?: number;
  activeLeafPage?: number;
  activeMemoPage?: number;
  activeCtPage?: number;
  preopenActionsPending?: number;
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
  hasCompactMemo?: boolean;
  createRecipientAta?: boolean;
  createEscrowAta?: boolean;
  createEscrowAtas?: boolean;
  extraAtaCount?: number;
}

export interface GatewayQuoteResponse {
  quoteId: string;
  expiresAtMs: number;
  operation?: string;
  suiteId?: number;
  estimatedTxCount?: number;
  baseFeeLamports: string;
  amortizedLedgerRentLamports?: string;
  amortizedKemRentLamports?: string;
  /** Convenience sum of `amortizedLedgerRentLamports + amortizedKemRentLamports`. */
  amortizedPageRentLamports: string;
  ataCreationRentLamports?: string;
  quotedLamportsTotal?: string;
  totalFeeAtomic: string;
  feeDenomination?: "lamports" | "micro-usdc" | "atomic";
  feeMint: string;
  feeDest: string;
  feeDestExists?: boolean;
  feeAta?: string;
  feeAtaExists?: boolean;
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
      /** Index in `startAccounts` for operator's `ProofBuf` PDA (`default: 4`). */
      startProofBufAccountIndex?: number;
      /** Index in `startAccounts` for operator's `ProofState` PDA (`default: 5`). */
      startProofStateAccountIndex?: number;
      /** Index in `settlementAccounts` for operator's `ProofState` PDA (`default: 4`). */
      proofStateAccountIndex?: number;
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
  /** Maximum pages returned per kind per request (`1..100`, default `50`). */
  limit?: number;
}

export interface GatewayLedgerPagesResponse {
  protocol: "audren-gateway/v1";
  epoch: number;
  programId: string;
  cluster: "mainnet-beta" | "devnet" | "localnet";
  snapshotNextSeq: number;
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
  forestRootHex: string;
  cmRootHex: string;
  nfRootHex: string;
  activeLeafPage?: number;
  activeMemoPage?: number;
  activeCtPage?: number;
  witness0Base64: string;
  witness1Base64?: string;
}

export class AudrenGatewayClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly headers: Record<string, string>;

  constructor(
    baseUrl: string,
    opts?: { fetch?: typeof fetch; apiKey?: string; headers?: Record<string, string> },
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = opts?.fetch ?? globalThis.fetch.bind(globalThis);
    this.headers = {
      "content-type": "application/json",
      ...(opts?.apiKey ? { "x-api-key": opts.apiKey } : {}),
      ...(opts?.headers ?? {}),
    };
  }

  private async req<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      try {
        const parsed = JSON.parse(txt) as { error?: string; message?: string; details?: Record<string, unknown> };
        if (parsed?.error || parsed?.message) {
          throw new GatewayClientError(
            resp.status,
            parsed.error ?? `HTTP_${resp.status}`,
            parsed.message ?? txt,
            parsed.details,
          );
        }
      } catch (e) {
        if (e instanceof GatewayClientError) throw e;
      }
      throw new GatewayClientError(resp.status, `HTTP_${resp.status}`, `Gateway ${method} ${path} failed (${resp.status}): ${txt}`);
    }
    return (await resp.json()) as T;
  }

  info(): Promise<GatewayInfo> {
    return this.req("GET", "/v1/info");
  }

  health(): Promise<GatewayHealth> {
    return this.req("GET", "/v1/health");
  }

  /**
   * Optional public read-only paginated ledger pages (`GET /v1/ledger/pages`).
   * Zero user keys or filters are ever sent; callers MUST verify returned bytes locally via
   * `AudrenLedgerState.fromGmaVerified(...)` (or `syncLedgerFromGateway`).
   */
  ledgerPages(params?: GatewayLedgerPagesRequest): Promise<GatewayLedgerPagesResponse> {
    const q = new URLSearchParams();
    if (params?.fromLeafPage !== undefined) q.set("fromLeafPage", String(Math.max(0, Math.trunc(params.fromLeafPage))));
    if (params?.fromNfPage !== undefined) q.set("fromNfPage", String(Math.max(0, Math.trunc(params.fromNfPage))));
    if (params?.fromMemoPage !== undefined) q.set("fromMemoPage", String(Math.max(0, Math.trunc(params.fromMemoPage))));
    if (params?.fromCtPage !== undefined) q.set("fromCtPage", String(Math.max(0, Math.trunc(params.fromCtPage))));
    if (params?.snapshotNextSeq !== undefined) q.set("snapshotNextSeq", String(Math.max(0, Math.trunc(params.snapshotNextSeq))));
    if (params?.limit !== undefined) q.set("limit", String(Math.min(100, Math.max(1, Math.trunc(params.limit)))));
    const qs = q.toString();
    return this.req("GET", `/v1/ledger/pages${qs ? `?${qs}` : ""}`);
  }

  async quote(body: GatewayQuoteRequest): Promise<GatewayQuoteResponse> {
    const wire = {
      ...body,
      ...(body.kemCount === undefined && body.hasXwing !== undefined ? { kemCount: body.hasXwing ? 1 : 0 } : {}),
      ...(body.createEscrowAta === undefined && body.createEscrowAtas !== undefined
        ? { createEscrowAta: body.createEscrowAtas }
        : {}),
    };
    const res = await this.req<GatewayQuoteResponse>("POST", "/v1/quote", wire);
    const dest = res.feeDest ?? res.feeAta ?? "";
    const ledgerRent = BigInt(res.amortizedLedgerRentLamports ?? "0");
    const kemRent = BigInt(res.amortizedKemRentLamports ?? "0");
    const combinedPageRent = res.amortizedPageRentLamports ?? (ledgerRent + kemRent).toString();
    return {
      ...res,
      amortizedPageRentLamports: combinedPageRent,
      feeDest: dest,
      feeAta: res.feeAta ?? dest,
      feeDestExists: res.feeDestExists ?? res.feeAtaExists,
    };
  }

  witness(nf0Hex: string, nf1Hex?: string): Promise<GatewayWitnessResponse> {
    return this.req("POST", "/v1/witness", { nf0Hex, ...(nf1Hex ? { nf1Hex } : {}) });
  }

  relayVault(body: GatewayRelayVaultRequest): Promise<GatewayRelayResponse> {
    return this.req("POST", "/v1/relay/vault", body);
  }

  relayCard(body: GatewayRelayCardRequest): Promise<GatewayRelayResponse> {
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
    return this.req("POST", "/v1/relay/card", body);
  }

  async getOperation(operationId: string): Promise<GatewayOperationStatus | null> {
    const resp = await this.fetchImpl(
      `${this.baseUrl}/v1/operations/${encodeURIComponent(operationId)}`,
      { method: "GET", headers: this.headers },
    );
    if (resp.status === 404) return null;
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      throw new GatewayClientError(resp.status, `HTTP_${resp.status}`, `Gateway GET /v1/operations/${operationId} failed (${resp.status}): ${txt}`);
    }
    return (await resp.json()) as GatewayOperationStatus;
  }

  /**
   * Poll `/v1/operations/:id` until the relayed operation reaches a terminal state (`confirmed` or `failed`)
   * or `timeoutMs` elapses. Returns the latest observed status without ever mislabeling `submitted`/`in_progress` as confirmed.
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
