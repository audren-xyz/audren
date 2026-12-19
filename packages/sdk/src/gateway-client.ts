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
  feePayer: string;
  feeOwner?: string;
  feeAtas?: Record<string, string>;
  supportedMints: string[];
  mintPolicy?: "any" | "allowlist";
  pricingMode?: "cost-recovery" | "subsidized";
  autoCreateAtas?: boolean;
  autoInitPages?: boolean;
  allowCompactSuite?: boolean;
  nextSeq: number;
  activeLeafPage: number;
  activeMemoPage: number;
  activeCtPage: number;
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
  operatorBalanceLamports?: string;
  epoch: number;
  paused: number;
  allowCompactSuite: boolean;
  forestSnapshotHashHex: string;
  nextSeq: number;
  activeLeafPage: number;
  activeMemoPage: number;
  activeCtPage: number;
  preopenActionsPending?: number;
}

export interface GatewayQuoteRequest {
  operation: "spend" | "defi" | "heavy_defi" | "exit" | "card_pay" | "card_swap" | "card_reclaim";
  mint: string;
  amount?: string;
  suiteId?: 1 | 2 | 4;
  hasXwing?: boolean;
  kemCount?: number;
  hasCompactMemo?: boolean;
  createRecipientAta?: boolean;
  createEscrowAtas?: boolean;
  extraAtaCount?: number;
}

export interface GatewayQuoteResponse {
  quoteId: string;
  expiresAtMs: number;
  operation?: string;
  baseFeeLamports: string;
  amortizedPageRentLamports: string;
  ataCreationRentLamports?: string;
  quotedLamportsTotal?: string;
  totalFeeAtomic: string;
  feeDenomination?: "lamports" | "atomic";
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

export interface GatewayRelayVaultRequest {
  operationId?: string;
  kind: "spend" | "defi" | "open_defi_ticket" | "settle_defi_ticket";
  suiteId?: 1 | 2 | 4;
  /** Optional proof bytes to stage via `0x09 WriteProofChunk` into the operator's `ProofBuf` before settling. */
  proofBase64?: string;
  /** Inline suffix length to keep inside the settlement instruction (`0` to put full proof in `ProofBuf`). */
  inlineTailBytes?: number;
  /** Raw Audren settlement instruction data (base64). */
  settlementIxBase64: string;
  /** Full Solana AccountMeta list for the settlement instruction. */
  settlementAccounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  /** Optional index in `settlementAccounts` to substitute with the operator's staged `ProofBuf` PDA. */
  proofBufAccountIndex?: number;
  computeUnitLimit?: number;
  ensureAtas?: GatewayEnsureAtaSpec[];
  /** Optional pre-settlement setup instructions (e.g. `0x02 RegisterAssetVault` or page init). */
  setupInstructions?: Array<{
    programId: string;
    keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
    dataBase64: string;
  }>;
  quoteId?: string;
}

export interface GatewayRelayCardRequest {
  operationId?: string;
  instructionBase64?: string;
  serializedTxBase64?: string;
  accounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  computeUnitLimit?: number;
  ensureAtas?: GatewayEnsureAtaSpec[];
  quoteId?: string;
}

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
  kind: "spend" | "defi" | "open_defi_ticket" | "settle_defi_ticket" | "card";
  status: "in_progress" | "submitted" | "confirmed" | "failed";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  uploadTxCount?: number;
  error?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface GatewayWitnessResponse {
  epoch: number;
  nextSeq: number;
  forestSnapshotHashHex: string;
  activeLeafPage: number;
  activeMemoPage: number;
  activeCtPage: number;
  shard1: number;
  shard1NextIdx: number;
  shard1RootHex: string;
  witness1Base64: string;
  shard2?: number;
  shard2NextIdx?: number;
  shard2RootHex?: string;
  witness2Base64?: string;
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

  async quote(body: GatewayQuoteRequest): Promise<GatewayQuoteResponse> {
    const wire = {
      ...body,
      ...(body.kemCount === undefined && body.hasXwing !== undefined ? { kemCount: body.hasXwing ? 1 : 0 } : {}),
    };
    const res = await this.req<GatewayQuoteResponse>("POST", "/v1/quote", wire);
    const dest = res.feeDest ?? res.feeAta ?? "";
    return {
      ...res,
      feeDest: dest,
      feeAta: res.feeAta ?? dest,
      feeDestExists: res.feeDestExists ?? res.feeAtaExists,
    };
  }

  witness(nf1Hex: string, nf2Hex?: string): Promise<GatewayWitnessResponse> {
    return this.req("POST", "/v1/witness", { nf1Hex, ...(nf2Hex ? { nf2Hex } : {}) });
  }

  relayVault(body: GatewayRelayVaultRequest): Promise<GatewayRelayResponse> {
    return this.req("POST", "/v1/relay/vault", body);
  }

  relayCard(body: GatewayRelayCardRequest): Promise<GatewayRelayResponse> {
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
}
