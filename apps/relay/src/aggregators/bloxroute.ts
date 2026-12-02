import {
  createBloxrouteSwapAdapter,
  type BloxrouteAdapterConfig,
} from '@audren-xyz/sdk'
import type { Env } from '../env'
import type { NormalizedQuote, NormalizedSwapInstructions } from '../types'
import type {
  AdapterQuoteRequest,
  AdapterSwapInstructionsRequest,
  AggregatorAdapter,
} from './types'

/**
 * bloXroute Solana Aggregator Adapter (`BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD`).
 *
 * Delegates directly to `@audren-xyz/sdk`'s `createBloxrouteSwapAdapter` so u64 precision,
 * raw `Authorization` header (NO `Bearer` prefix), `wrapUnwrapSol=false`, `platformFeeBps` /
 * `platformFeeMode=outputMint` / `platformFeeAccount` ATA, strict `/v1/dexes` CPI exclusion
 * filtering, `maxAccounts` 32 -> 24 bounds retry, non-escrow signer rejection, and Solana
 * Transaction v1 `heapSize` propagation share a single source of truth.
 */
function buildSdkAdapter(env: Env) {
  const cfg: BloxrouteAdapterConfig = {
    apiUrl: env.BLOXROUTE_API_URL?.trim() || undefined,
    authHeader: env.BLOXROUTE_AUTH_HEADER?.trim() || env.BLOXROUTE_API_KEY?.trim() || undefined,
  }
  return createBloxrouteSwapAdapter(cfg)
}

export const bloxrouteAdapter: AggregatorAdapter = {
  id: 'bloxroute',
  name: 'bloXroute Solana Aggregator',
  capabilities: {
    supportsPlatformFeeBps: true,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: true,
    feeSide: 'output',
    feeAccountStyle: 'ata',
  },

  isConfigured(env: Env): boolean {
    return buildSdkAdapter(env).isConfigured()
  },

  async quote(env: Env, req: AdapterQuoteRequest): Promise<NormalizedQuote> {
    const sdk = buildSdkAdapter(env)
    const quoted = await sdk.quote({
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      amount: req.amount,
      slippageBps: req.slippageBps,
      onlyDirectRoutes: req.onlyDirectRoutes,
      maxAccounts: req.maxAccounts,
      platformFeeBps: req.platformFeeBps,
      feeAccountAta: req.relayerFeeAta,
      feeOwnerWallet: req.relayerOwner,
      escrowPubkey: req.escrowPubkey,
      allowedRouterPrograms: req.allowedRouterPrograms
        ? Array.from(req.allowedRouterPrograms)
        : undefined,
    })
    return {
      ...quoted,
      provider: 'bloxroute',
    }
  },

  async swapInstructions(
    env: Env,
    req: AdapterSwapInstructionsRequest,
  ): Promise<NormalizedSwapInstructions> {
    const sdk = buildSdkAdapter(env)
    const built = await sdk.swapInstructions({
      quoteResponse: req.quoteResponse,
      escrowPubkey: req.escrowPubkey,
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      feeAccountAta: req.feeAccountAta,
      feeOwnerWallet: req.feeOwnerWallet,
      platformFeeBps: req.platformFeeBps,
    })
    return {
      provider: 'bloxroute',
      swapInstruction: built.swapInstruction,
      addressLookupTableAddresses: built.addressLookupTableAddresses,
      computeUnitLimit: built.computeUnitLimit,
      ...(built.heapSize !== undefined ? { heapSize: built.heapSize } : {}),
      feeAccount: built.feeAccount,
    }
  },
}
