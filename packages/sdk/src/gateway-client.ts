/**
 * `AudrenGatewayClient` — Zero-Indexer `audren-gateway/v1` HTTP Client.
 *
 * Compatible with ANY independent community-operated Audren Gateway (`audren-xyz/gateway`),
 * supporting fee quotes (incl. amortized page-rollover rent), Vault proof relay, 1-TX Card relay,
 * and optional IMT witness fast-path (always cross-verified locally against on-chain `PoolState`).
 */

export interface GatewayInfo {
  protocol: "audren-gateway/v1";
  protocolVersion: 1;
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  poolPda: string;
  feePayer: string;
  feeAtas?: Record<string, string>;
  supportedMints: string[];
  pooledBuffersAvailable: number;
  ledgerPageSeq: number;
  kemPageSeq: number;
  zeroIndexerGma: true;
  relayMode?: "operator-signed" | "passthrough";
}

export interface GatewayQuoteRequest {
  operation: "transact" | "swap" | "exit" | "card_pay" | "card_swap" | "emergency_sweep";
  mint: string;
  amount?: string;
  nOut?: 1 | 2 | 3;
  kemCount?: 0 | 1 | 2;
}

export interface GatewayQuoteResponse {
  quoteId: string;
  expiresAtMs: number;
  baseFeeLamports: string;
  amortizedLedgerRentLamports: string;
  amortizedKemRentLamports: string;
  quotedLamportsTotal?: string;
  totalFeeAtomic: string;
  feeDenomination?: "lamports" | "micro-usdc";
  feeMint: string;
  feeAta: string;
}

export interface GatewayRelayVaultRequest {
  /** Optional client-generated idempotency key (`4..96` URL-safe ASCII) for safe retry & status lookup. */
  operationId?: string;
  kind: "transact" | "escrow" | "exit";
  mode: number;
  proofBase64: string;
  pubInputsBase64: string;
  auxBase64?: string;
  /** Either a pre-signed Solana tx OR a raw Audren settlement instruction (`settlementAccounts` present). */
  settlementIxBase64: string;
  /** When supplied, the Gateway executes full pooled upload + `0x08` + settlement signing & confirmation! */
  settlementAccounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  /** For `0x09`/`0x0A`: the index in `settlementAccounts` to substitute with the minted `VerifiedTicket` PDA. */
  ticketAccountIndex?: number;
  /** For `0x09`/`0x0A` with KEMs or `0x0B`: the index in `settlementAccounts` to substitute with the leased `ProofBuffer`. */
  bufferAccountIndex?: number;
  /** Compute unit limit for the final settlement transaction. */
  computeUnitLimit?: number;
  quoteId?: string;
}

export interface GatewayRelayCardRequest {
  /** Optional client-generated idempotency key (`4..96` URL-safe ASCII) for safe retry & status lookup. */
  operationId?: string;
  /** Raw `CardPay`/`CardSwap` instruction bytes when `accounts` is set (operator-signed relay). */
  instructionBase64?: string;
  /** Pre-signed serialized Solana tx (legacy or v1), or raw instruction bytes. */
  serializedTxBase64?: string;
  accounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  computeUnitLimit?: number;
  quoteId?: string;
}

export interface GatewayRelayResponse {
  ok: true;
  operationId?: string;
  idempotentReplay?: boolean;
  status: "confirmed" | "submitted" | "in_progress";
  signatures: string[];
  finalSignature: string;
  slot?: number;
  uploadTxCount?: number;
}

export interface GatewayOperationStatus {
  ok: true;
  operationId: string;
  kind: "transact" | "escrow" | "exit" | "card";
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
  cmRootHex: string;
  nfRootHex: string;
  ledgerPageSeq: number;
  kemPageSeq: number;
  witness0Base64: string;
  witness1Base64: string;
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
      throw new Error(`Gateway ${method} ${path} failed (${resp.status}): ${txt}`);
    }
    return (await resp.json()) as T;
  }

  info(): Promise<GatewayInfo> {
    return this.req("GET", "/v1/info");
  }

  health(): Promise<{ ok: boolean; cmRootHex: string; nfRootHex: string; ledgerPageSeq: number; kemPageSeq: number }> {
    return this.req("GET", "/v1/health");
  }

  quote(body: GatewayQuoteRequest): Promise<GatewayQuoteResponse> {
    return this.req("POST", "/v1/quote", body);
  }

  witness(nf0Hex: string, nf1Hex: string): Promise<GatewayWitnessResponse> {
    return this.req("POST", "/v1/witness", { nf0Hex, nf1Hex });
  }

  relayVault(body: GatewayRelayVaultRequest): Promise<GatewayRelayResponse> {
    return this.req("POST", "/v1/relay/vault", body);
  }

  relayCard(body: GatewayRelayCardRequest): Promise<GatewayRelayResponse> {
    return this.req("POST", "/v1/relay/card", body);
  }

  /** Fetch the status of a previously submitted idempotent `operationId`, or `null` if unknown (404). */
  async getOperation(operationId: string): Promise<GatewayOperationStatus | null> {
    const resp = await this.fetchImpl(
      `${this.baseUrl}/v1/operations/${encodeURIComponent(operationId)}`,
      { method: "GET", headers: this.headers },
    );
    if (resp.status === 404) return null;
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      throw new Error(`Gateway GET /v1/operations/${operationId} failed (${resp.status}): ${txt}`);
    }
    return (await resp.json()) as GatewayOperationStatus;
  }
}
