/**
 * Protocol-Agnostic DeFi Adapters (`AudrenSwapRouter` + `KaminoPrivateClient`).
 *
 * Works seamlessly with ALL THREE Audren DeFi lanes:
 * - `0x05 ExecViaEscrowMasp` (1-step Private Vault DeFi CPI with ephemeral DeFi keys & zero-dust refunds)
 * - `0x0D OpenDefiEscrow` + `0x0E SettleDefiEscrow` (2-TX Heavy-DeFi Ticket leaving **`~1.33M CU`** free for any Solana DEX aggregator, lending protocol, or custom program!)
 * - `0x12 CardSwap` (1-TX Everyday WOTS+ Spending Card swap)
 */

import { JUPITER_CPI_EXCLUDED_DEXES, SPL_TOKEN_PROGRAM_ID } from "./constants.js";
import { escrowAuthPda, type PdaResult } from "./pda.js";
import { base64ToBytes, type AccountMeta } from "./solana-tx.js";

export type AggregatorVenue = "jupiter" | "dflow" | "okx" | "titan" | "bedrock" | "bloxroute";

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
  venue: AggregatorVenue;
  routerProgramId: string;
  inputMint: string;
  outputMint: string;
  amountIn: bigint;
  minOut: bigint;
  routerIxData: Uint8Array;
  remainingAccounts: AccountMeta[];
  excludedDexes: readonly string[];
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

/**
 * Propagate outer-transaction writable account flags onto `routerAccs` BEFORE hashing `router_accs_hash`
 * or `computeDefiCtx`! On Solana, if a mint (e.g. Token-2022 TransferFee harvest) is writable in the
 * outer transaction, Solana runtime promotes every readonly occurrence to `isWritable = true`.
 * For `0x12 CardSwap`, pass `demoteCardPda` so `card_pda` matches on-chain `ra.is_writable() && a != card_pda`.
 */
export function normalizeRouterAccountsForHash(
  routerAccs: readonly AccountMeta[],
  opts?: { outerWritablePubkeys?: ReadonlySet<string>; demoteCardPda?: string },
): AccountMeta[] {
  return routerAccs.map((a) => ({
    pubkey: a.pubkey,
    isSigner: false,
    isWritable:
      opts?.demoteCardPda && a.pubkey === opts.demoteCardPda
        ? false
        : Boolean(a.isWritable || opts?.outerWritablePubkeys?.has(a.pubkey)),
  }));
}

export class AudrenSwapRouter {
  readonly programId: string;

  constructor(programId: string) {
    this.programId = programId;
  }

  /** Derive the unique per-spend isolated Escrow Authority PDA `["audren_esca", epoch, nf1]`. */
  deriveEscrowAuthority(epoch: number, nf1: Uint8Array): PdaResult {
    return escrowAuthPda(this.programId, epoch, nf1);
  }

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

  static applySlippage(quotedOut: bigint, slippageBps: number): bigint {
    if (slippageBps < 0 || slippageBps >= 10_000) throw new RangeError(`Invalid slippageBps ${slippageBps}`);
    return (quotedOut * BigInt(10_000 - slippageBps)) / 10_000n;
  }

  /**
   * Fetch a LIVE CPI-safe Jupiter swap quote AND compile its executable `swapInstruction`
   * (supports up to 64 router accounts in `0x05`, `0x0D/0x0E`, and `0x12 CardSwap`).
   */
  async fetchJupiterSwapRoute(
    params: Omit<SwapQuoteParams, "venue"> & {
      quoteBaseUrl?: string;
      swapInstructionsUrl?: string;
      apiKey?: string;
      fetch?: typeof fetch;
      maxAccounts?: number;
      outFeeAtomic?: bigint;
      /**
       * Optional token program IDs (`SPL_TOKEN_PROGRAM_ID` vs `TOKEN_2022_PROGRAM_ID`).
       * When BOTH are classic `SPL_TOKEN_PROGRAM_ID`, `useSharedAccounts` automatically defaults to `true`
       * (multi-hop swaps with zero intermediate escrow ATA rent); otherwise defaults safely to `false`.
       */
      inputTokenProgram?: string;
      outputTokenProgram?: string;
      useSharedAccounts?: boolean;
    },
  ): Promise<
    SwapRoutePlan & {
      quotedOutAmount: bigint;
      effectiveMinOut: bigint;
      priceImpactPct: string;
      setupInstructions: Array<{ programId: string; keys: AccountMeta[]; data: Uint8Array }>;
      cleanupInstruction?: { programId: string; keys: AccountMeta[]; data: Uint8Array };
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

    const effectiveSharedAccounts =
      params.useSharedAccounts ??
      Boolean(
        params.inputTokenProgram === SPL_TOKEN_PROGRAM_ID &&
          params.outputTokenProgram === SPL_TOKEN_PROGRAM_ID,
      );

    const sResp = await fetchImpl(swapUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        quoteResponse,
        userPublicKey: params.userAuthority,
        wrapAndUnwrapSol: false,
        useSharedAccounts: effectiveSharedAccounts,
        dynamicComputeUnitLimit: false,
      }),
    });
    if (!sResp.ok) {
      throw new Error(`Jupiter swap-instructions HTTP ${sResp.status}: ${await sResp.text().catch(() => "")}`);
    }
    const sJson = (await sResp.json()) as {
      setupInstructions?: Array<{ programId: string; accounts: AccountMeta[]; data: string }>;
      swapInstruction?: { programId: string; accounts: AccountMeta[]; data: string };
      cleanupInstruction?: { programId: string; accounts: AccountMeta[]; data: string };
    };
    if (!sJson.swapInstruction) throw new Error("Jupiter response missing swapInstruction");
    const ix = sJson.swapInstruction;
    const outFee = params.outFeeAtomic ?? 0n;
    const effectiveMinOut = minOut > outFee ? minOut - outFee : 0n;
    const mapIx = (raw: { programId: string; accounts: AccountMeta[]; data: string }) => ({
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
        isSigner: false,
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
  escrowAuthorityPda: string;
}

export class KaminoPrivateClient {
  static readonly KLEND_PROGRAM_ID = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD";
  static readonly KVAULT_PROGRAM_ID = "kvauTFR8qm1dhniz6pYuBZkuene3Hfrs1VQhVRgCNrr";

  private readonly router: AudrenSwapRouter;

  constructor(audrenProgramId: string) {
    this.router = new AudrenSwapRouter(audrenProgramId);
  }

  planPrivateVaultDeposit(params: {
    epoch: number;
    nf1: Uint8Array;
    vaultAddress: string;
    depositMint: string;
    shareMint: string;
    amount: bigint;
    minSharesOut: bigint;
  }): KaminoActionPlan {
    return {
      kind: "kamino-vault-deposit",
      programId: KaminoPrivateClient.KVAULT_PROGRAM_ID,
      reserveOrVault: params.vaultAddress,
      inputMint: params.depositMint,
      outputMint: params.shareMint,
      amountIn: params.amount,
      minOut: params.minSharesOut,
      escrowAuthorityPda: this.router.deriveEscrowAuthority(params.epoch, params.nf1).address,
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
    return {
      kind: "kamino-lending-deposit",
      programId: KaminoPrivateClient.KLEND_PROGRAM_ID,
      reserveOrVault: params.reserveAddress,
      inputMint: params.liquidityMint,
      outputMint: params.collateralMint,
      amountIn: params.amount,
      minOut: params.minCollateralOut,
      escrowAuthorityPda: this.router.deriveEscrowAuthority(params.epoch, params.nf1).address,
    };
  }
}
