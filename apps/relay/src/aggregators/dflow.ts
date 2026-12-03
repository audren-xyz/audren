import type { Env } from '../env'
import type { NormalizedQuote, NormalizedSwapInstructions, RouteLegSummary } from '../types'
import { JUPITER_CPI_EXCLUDED_DEXES } from './jupiter'
import {
  computeAggregatorExecCuLimit,
  type AdapterQuoteRequest,
  type AdapterSwapInstructionsRequest,
  type AggregatorAdapter,
} from './types'

/**
 * DFlow Trading API Adapter (`https://quote-api.dflow.net`).
 *
 * Uses DFlow imperative flow:
 *   - GET  /quote?inputMint&outputMint&amount&slippageBps&platformFeeBps&transactionVersion=v1
 *   - POST /swap-instructions { userPublicKey, quoteResponse, wrapAndUnwrapSol: false, feeAccount }
 */
interface DflowLeg {
  venue?: string
  marketKey?: string
  inputMint?: string
  outputMint?: string
  inAmount?: string
  outAmount?: string
}

interface DflowQuoteRaw extends Record<string, unknown> {
  inputMint?: string
  outputMint?: string
  inAmount?: string
  outAmount?: string
  minOutAmount?: string
  otherAmountThreshold?: string
  slippageBps?: number
  priceImpactPct?: string
  contextSlot?: number
  platformFee?: { amount?: string; feeBps?: number } | null
  routePlan?: DflowLeg[]
}

function dflowHeaders(env: Env): Record<string, string> {
  const apiKey = env.DFLOW_API_KEY?.trim()
  return {
    accept: 'application/json',
    'content-type': 'application/json',
    ...(apiKey ? { 'x-api-key': apiKey } : {}),
  }
}

export const dflowAdapter: AggregatorAdapter = {
  id: 'dflow',
  name: 'DFlow Trading API',
  capabilities: {
    supportsPlatformFeeBps: true,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: false,
    feeSide: 'output',
    feeAccountStyle: 'ata',
  },

  isConfigured(env: Env): boolean {
    return Boolean(env.DFLOW_API_KEY?.trim() || env.DFLOW_API_URL?.trim())
  },

  async quote(env: Env, req: AdapterQuoteRequest): Promise<NormalizedQuote> {
    const base = (env.DFLOW_API_URL?.trim() || 'https://quote-api.dflow.net').replace(/\/+$/, '')
    const t0 = Date.now()
    const qs = new URLSearchParams({
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      amount: req.amount,
      slippageBps: String(req.slippageBps),
      transactionVersion: 'v1',
      excludeDexes: JUPITER_CPI_EXCLUDED_DEXES,
      ...(req.onlyDirectRoutes ? { onlyDirectRoutes: 'true' } : { maxRouteLength: '2' }),
      ...(req.platformFeeBps && req.platformFeeBps > 0
        ? { platformFeeBps: String(req.platformFeeBps) }
        : {}),
    })

    const res = await fetch(`${base}/quote?${qs.toString()}`, {
      headers: dflowHeaders(env),
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    })
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`DFlow quote unexpected HTTP ${res.status} redirect`)
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`DFlow quote HTTP ${res.status}`)
    }
    const raw = (await res.json()) as DflowQuoteRaw
    if (!raw.outAmount || !/^\d+$/.test(String(raw.outAmount)) || BigInt(raw.outAmount) <= 0n) {
      throw new Error('DFlow returned zero outAmount')
    }

    const parseUintOrZero = (v: unknown): bigint => {
      const s = String(v ?? '').trim()
      return /^\d+$/.test(s) ? BigInt(s) : 0n
    }
    const legs = Array.isArray(raw.routePlan)
      ? raw.routePlan.filter((l): l is NonNullable<typeof l> => Boolean(l && typeof l === 'object'))
      : []
    const flowByMint = new Map<string, bigint>()
    for (const leg of legs) {
      const m = leg.inputMint ?? req.inputMint
      flowByMint.set(m, (flowByMint.get(m) ?? 0n) + parseUintOrZero(leg.inAmount))
    }

    const routePlan = legs.map((leg) => {
      const m = leg.inputMint ?? req.inputMint
      const total = flowByMint.get(m) ?? 0n
      const legIn = parseUintOrZero(leg.inAmount)
      const pct = total > 0n ? Number((legIn * 10_000n) / total) / 100 : 100
      const info: RouteLegSummary = {
        label: typeof leg.venue === 'string' && leg.venue.trim() ? leg.venue.trim() : 'DFlow',
        ammKey: leg.marketKey,
        inputMint: m,
        outputMint: leg.outputMint ?? req.outputMint,
        inAmount: String(leg.inAmount ?? req.amount),
        outAmount: String(leg.outAmount ?? raw.outAmount),
        percent: pct,
      }
      return { swapInfo: info, percent: pct }
    })

    return {
      provider: 'dflow',
      inputMint: raw.inputMint ?? req.inputMint,
      outputMint: raw.outputMint ?? req.outputMint,
      inAmount: String(raw.inAmount ?? req.amount),
      outAmount: String(raw.outAmount),
      otherAmountThreshold: String(raw.minOutAmount ?? raw.otherAmountThreshold ?? raw.outAmount),
      slippageBps: raw.slippageBps ?? req.slippageBps,
      priceImpactPct: raw.priceImpactPct ?? null,
      platformFee: raw.platformFee?.amount
        ? {
            amount: String(raw.platformFee.amount),
            feeBps: raw.platformFee.feeBps ?? req.platformFeeBps ?? 0,
            mint: req.outputMint,
          }
        : null,
      routePlan,
      contextSlot: raw.contextSlot ?? null,
      latencyMs: Date.now() - t0,
      rawQuote: raw,
    }
  },

  async swapInstructions(
    env: Env,
    req: AdapterSwapInstructionsRequest,
  ): Promise<NormalizedSwapInstructions> {
    const base = (env.DFLOW_API_URL?.trim() || 'https://quote-api.dflow.net').replace(/\/+$/, '')
    const res = await fetch(`${base}/swap-instructions`, {
      method: 'POST',
      headers: dflowHeaders(env),
      redirect: 'manual',
      body: JSON.stringify({
        userPublicKey: req.escrowPubkey,
        quoteResponse: req.quoteResponse,
        wrapAndUnwrapSol: false,
        transactionVersion: 'v1',
        ...(req.feeAccountAta ? { feeAccount: req.feeAccountAta } : {}),
      }),
      signal: AbortSignal.timeout(10_000),
    })
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`DFlow swap-instructions unexpected HTTP ${res.status} redirect`)
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`DFlow swap-instructions HTTP ${res.status}`)
    }
    const payload = (await res.json()) as {
      swapInstruction?: {
        programId: string
        accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
        data: string
      }
      addressLookupTableAddresses?: string[]
      computeUnitLimit?: number
    }
    if (
      !payload.swapInstruction ||
      typeof payload.swapInstruction !== 'object' ||
      typeof payload.swapInstruction.programId !== 'string' ||
      typeof payload.swapInstruction.data !== 'string' ||
      !Array.isArray(payload.swapInstruction.accounts) ||
      !payload.swapInstruction.accounts.every(
        (a) =>
          a &&
          typeof a === 'object' &&
          typeof a.pubkey === 'string' &&
          typeof a.isSigner === 'boolean' &&
          typeof a.isWritable === 'boolean',
      )
    ) {
      throw new Error('DFlow returned malformed swapInstruction')
    }
    const rawRoutePlan = (req.quoteResponse as DflowQuoteRaw | undefined)?.routePlan
    const routeHopCount =
      Array.isArray(rawRoutePlan) && rawRoutePlan.length > 0 ? rawRoutePlan.length : null

    return {
      provider: 'dflow',
      swapInstruction: payload.swapInstruction,
      addressLookupTableAddresses: payload.addressLookupTableAddresses ?? [],
      computeUnitLimit: computeAggregatorExecCuLimit({
        reportedRouterCu: payload.computeUnitLimit,
        routeHopCount,
      }),
      feeAccount: req.feeAccountAta ?? null,
    }
  },
}
