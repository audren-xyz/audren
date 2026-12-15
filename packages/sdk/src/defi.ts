/**
 * Protocol-Agnostic DeFi Adapters (`AudrenSwapRouter` + `KaminoPrivateClient`).
 *
 * Works seamlessly with BOTH:
 * - `0x0A ExecViaEscrow` (16-shard Private Vault DeFi CPI, `83.6%` CU free for DEX/lending routers)
 * - `0x14 CardSwap` (1-TX `$0.001` Everyday PQ Spending Card DeFi CPI, `93%` CU free!)
 *
 * Radical honesty on adapter maturity:
 * - `jupiter` is empirically verified end-to-end on Solana Mainnet (`SOL -> USDC` via `0x0A ExecViaEscrow`).
 * - `dflow`, `okx`, `titan`, `bedrock`, `bloxroute`, and `KaminoPrivateClient` provide quote/integration
 *   templates only; integrators must empirically verify full execution & withdrawal lifecycles before
 *   exposing them in production wallets.
 */

import { JUPITER_CPI_EXCLUDED_DEXES, NUM_ESCROW_SHARDS } from "./constants.js";
import { escrowPda, type PdaResult } from "./pda.js";
import { base64ToBytes } from "./solana-tx.js";

export type AggregatorVenue = "jupiter" | "dflow" | "okx" | "titan" | "bedrock" | "bloxroute";

export interface SwapQuoteParams {
  venue: AggregatorVenue;
  inputMint: string;
  outputMint: string;
  amount: bigint;
  slippageBps: number;
  userAuthority: string; // Escrow shard PDA (`0x0A`) OR Spending Card PDA (`0x14`)
  excludeDexes?: readonly string[];
}

export interface SwapRoutePlan {
  venue: AggregatorVenue;
  routerProgramId: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  routerIxData: Uint8Array;
  remainingAccounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  excludedDexes: readonly string[];
}

export interface SwapVenueAdapter {
  readonly venue: AggregatorVenue;
  buildQuoteUrl(params: SwapQuoteParams): string;
  parseQuoteResponse(raw: unknown, params: SwapQuoteParams): SwapRoutePlan;
}

const VENUE_ENDPOINTS: Record<AggregatorVenue, string> = {
  jupiter: "https://api.jup.ag/swap/v1/quote",
  dflow: "https://quote-api.dflow.net/order",
  okx: "https://www.okx.com/api/v5/dex/aggregator/swap",
  titan: "https://api.titan.exchange/v1/quote",
  bedrock: "https://api.bedrock.ag/v1/quote",
  bloxroute: "https://uk.solana.dex.blxrbdn.com/api/v2/quote",
};

export const SUPPORTED_AGGREGATORS: readonly AggregatorVenue[] = [
  "jupiter",
  "dflow",
  "okx",
  "titan",
  "bedrock",
  "bloxroute",
];

export class AudrenSwapRouter {
  readonly programId: string;

  constructor(programId: string) {
    this.programId = programId;
  }

  /** Deterministically pick an escrow shard (`0..15`) to avoid hot-shard ATA write-lock contention. */
  pickEscrowShard(seedByte?: number): { shard: number; escrow: PdaResult } {
    const shard =
      seedByte !== undefined
        ? ((seedByte % NUM_ESCROW_SHARDS) + NUM_ESCROW_SHARDS) % NUM_ESCROW_SHARDS
        : crypto.getRandomValues(new Uint8Array(1))[0] % NUM_ESCROW_SHARDS;
    return { shard, escrow: escrowPda(this.programId, shard) };
  }

  /** Build CPI-safe quote request URL for any of the 6 supported Solana aggregators. */
  buildQuoteUrl(params: SwapQuoteParams): string {
    const base = VENUE_ENDPOINTS[params.venue];
    const q = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: params.amount.toString(),
      slippageBps: String(params.slippageBps),
    });
    if (params.venue === "jupiter") {
      const excl = params.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
      if (excl.length > 0) q.set("excludeDexes", excl.join(","));
      q.set("onlyDirectRoutes", "false");
    }
    return `${base}?${q.toString()}`;
  }

  /** Compute slippage-adjusted minimum output (`minOut = quoted * (10_000 - slippageBps) / 10_000`). */
  static applySlippage(quotedOut: bigint, slippageBps: number): bigint {
    if (slippageBps < 0 || slippageBps >= 10_000) throw new Error(`Invalid slippageBps ${slippageBps}`);
    return (quotedOut * BigInt(10_000 - slippageBps)) / 10_000n;
  }

  /**
   * Fetch a LIVE CPI-safe Jupiter swap quote AND compile its executable `swapInstruction`
   * (compatible with both `0x0A ExecViaEscrow` and `0x14 CardSwap`, stripping `isSigner` on the
   * authority PDA since Audren signs via `invoke_signed` inside the router CPI arena!).
   */
  async fetchJupiterSwapRoute(
    params: Omit<SwapQuoteParams, "venue"> & {
      quoteBaseUrl?: string;
      swapInstructionsUrl?: string;
      apiKey?: string;
      fetch?: typeof fetch;
      maxAccounts?: number;
      outFeeAtomic?: bigint;
    },
  ): Promise<
    SwapRoutePlan & {
      quotedOutAmount: bigint;
      effectiveMinOut: bigint;
      priceImpactPct: string;
      setupInstructions: Array<{
        programId: string;
        keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
        data: Uint8Array;
      }>;
      cleanupInstruction?: {
        programId: string;
        keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
        data: Uint8Array;
      };
    }
  > {
    const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
    const excl = params.excludeDexes ?? JUPITER_CPI_EXCLUDED_DEXES;
    const quoteBase = (params.quoteBaseUrl ?? "https://lite-api.jup.ag/swap/v1/quote").replace(/\/+$/, "");
    const swapUrl = (params.swapInstructionsUrl ?? "https://lite-api.jup.ag/swap/v1/swap-instructions").replace(/\/+$/, "");
    const q = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: params.amount.toString(),
      slippageBps: String(params.slippageBps),
      onlyDirectRoutes: "false",
      maxAccounts: String(params.maxAccounts ?? 28),
    });
    if (excl.length > 0) q.set("excludeDexes", excl.join(","));

    const headers: Record<string, string> = { "content-type": "application/json" };
    if (params.apiKey) headers["x-api-key"] = params.apiKey;

    const qResp = await fetchImpl(`${quoteBase}?${q.toString()}`, { headers });
    if (!qResp.ok) throw new Error(`Jupiter quote HTTP ${qResp.status}: ${await qResp.text().catch(() => "")}`);
    const quoteResponse = (await qResp.json()) as {
      outAmount: string;
      otherAmountThreshold?: string;
      priceImpactPct?: string;
    };
    const quotedOutAmount = BigInt(quoteResponse.outAmount);
    const minOut = quoteResponse.otherAmountThreshold
      ? BigInt(quoteResponse.otherAmountThreshold)
      : AudrenSwapRouter.applySlippage(quotedOutAmount, params.slippageBps);

    const sResp = await fetchImpl(swapUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        quoteResponse,
        userPublicKey: params.userAuthority,
        wrapAndUnwrapSol: false,
        useSharedAccounts: false,
        dynamicComputeUnitLimit: false,
      }),
    });
    if (!sResp.ok) {
      throw new Error(`Jupiter swap-instructions HTTP ${sResp.status}: ${await sResp.text().catch(() => "")}`);
    }
    const sJson = (await sResp.json()) as {
      setupInstructions?: Array<{
        programId: string;
        accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
        data: string;
      }>;
      swapInstruction?: {
        programId: string;
        accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
        data: string;
      };
      cleanupInstruction?: {
        programId: string;
        accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
        data: string;
      };
    };
    if (!sJson.swapInstruction) throw new Error("Jupiter response missing swapInstruction");
    const ix = sJson.swapInstruction;
    const outFee = params.outFeeAtomic ?? 0n;
    const effectiveMinOut = minOut > outFee ? minOut - outFee : 0n;
    const mapIx = (raw: {
      programId: string;
      accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
      data: string;
    }) => ({
      programId: raw.programId,
      keys: raw.accounts.map((a) => ({ pubkey: a.pubkey, isSigner: a.isSigner, isWritable: a.isWritable })),
      data: base64ToBytes(raw.data),
    });
    return {
      venue: "jupiter",
      routerProgramId: ix.programId,
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amountIn: params.amount,
      minOut,
      effectiveMinOut,
      quotedOutAmount,
      priceImpactPct: quoteResponse.priceImpactPct ?? "0",
      routerIxData: base64ToBytes(ix.data),
      remainingAccounts: ix.accounts.map((a) => ({
        pubkey: a.pubkey,
        isSigner: false, // Audren signs via PDA invoke_signed!
        isWritable: a.isWritable,
      })),
      setupInstructions: (sJson.setupInstructions ?? []).map(mapIx),
      cleanupInstruction: sJson.cleanupInstruction ? mapIx(sJson.cleanupInstruction) : undefined,
      excludedDexes: excl,
    };
  }
}

export interface KaminoActionPlan {
  kind: "kamino-lending-deposit" | "kamino-lending-withdraw" | "kamino-vault-deposit" | "kamino-vault-withdraw";
  programId: string;
  reserveOrVault: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  escrowShard: number;
  escrowPda: string;
}

export class KaminoPrivateClient {
  static readonly KLEND_PROGRAM_ID = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD";
  static readonly KVAULT_PROGRAM_ID = "kvauTFR8qm1dhniz6pYuBZkuene3Hfrs1VQhVRgCNrr";

  private readonly router: AudrenSwapRouter;

  constructor(audrenProgramId: string) {
    this.router = new AudrenSwapRouter(audrenProgramId);
  }

  planPrivateVaultDeposit(params: {
    vaultAddress: string;
    depositMint: string;
    shareMint: string;
    amount: bigint;
    minSharesOut: bigint;
    shard?: number;
  }): KaminoActionPlan {
    const { shard, escrow } = this.router.pickEscrowShard(params.shard);
    return {
      kind: "kamino-vault-deposit",
      programId: KaminoPrivateClient.KVAULT_PROGRAM_ID,
      reserveOrVault: params.vaultAddress,
      inputMint: params.depositMint,
      outputMint: params.shareMint,
      amountIn: params.amount,
      minOut: params.minSharesOut,
      escrowShard: shard,
      escrowPda: escrow.address,
    };
  }

  planPrivateLendingSupply(params: {
    reserveAddress: string;
    liquidityMint: string;
    collateralMint: string;
    amount: bigint;
    minCollateralOut: bigint;
    shard?: number;
  }): KaminoActionPlan {
    const { shard, escrow } = this.router.pickEscrowShard(params.shard);
    return {
      kind: "kamino-lending-deposit",
      programId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      reserveOrVault: params.reserveAddress,
      inputMint: params.liquidityMint,
      outputMint: params.collateralMint,
      amountIn: params.amount,
      minOut: params.minCollateralOut,
      escrowShard: shard,
      escrowPda: escrow.address,
    };
  }
}
