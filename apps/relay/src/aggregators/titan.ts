import type { Env } from '../env'
import type {
  EncodedRouterInstruction,
  NormalizedQuote,
  NormalizedSwapInstructions,
  RouteLegSummary,
} from '../types'
import {
  computeAggregatorExecCuLimit,
  type AdapterQuoteRequest,
  type AdapterSwapInstructionsRequest,
  type AggregatorAdapter,
} from './types'

/**
 * Titan Meta-Aggregator Adapter.
 *
 * Titan's `/quote/swap` returns both quotes and pre-built swap instructions for `userPublicKey`
 * (our isolated `swap_escrow` PDA) in a single round-trip, optionally charging `feeBps` into
 * `feeAccount`. Because Titan builds instructions at quote time, `quote()` caches the winning
 * provider's swap instruction inside `rawQuote` and `swapInstructions()` unwraps it cleanly.
 */
interface TitanAccountJson {
  pubkey?: string
  p?: string
  isSigner?: boolean
  s?: boolean
  isWritable?: boolean
  w?: boolean
}

interface TitanInstructionJson {
  programId?: string
  p?: string
  accounts?: TitanAccountJson[]
  a?: TitanAccountJson[]
  data?: string
  d?: string
}

interface TitanRouteJson {
  inAmount?: string | number
  outAmount?: string | number
  slippageBps?: number
  contextSlot?: number
  computeUnits?: number
  steps?: Array<{
    ammKey?: string
    label?: string
    inputMint?: string
    outputMint?: string
    inAmount?: string | number
    outAmount?: string | number
  }>
  instructions?: TitanInstructionJson[]
  addressLookupTables?: string[]
}

interface TitanQuoteResponseJson extends Record<string, unknown> {
  inputMint?: string
  outputMint?: string
  metadata?: { ExpectedWinner?: string }
  quotes?: Record<string, TitanRouteJson>
}

const COMPUTE_BUDGET_PROGRAM = 'ComputeBudget111111111111111111111111111111'
const ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL'
const SYSTEM_PROGRAM = '11111111111111111111111111111111'
const CLASSIC_TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'
const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'

function normalizeTitanInstruction(ix: unknown): EncodedRouterInstruction | null {
  if (!ix || typeof ix !== 'object' || Array.isArray(ix)) return null
  const rec = ix as TitanInstructionJson
  const programId = rec.programId ?? rec.p
  const data = rec.data ?? rec.d
  const rawAccs = rec.accounts ?? rec.a
  if (
    typeof programId !== 'string' ||
    programId.length === 0 ||
    typeof data !== 'string' ||
    data.length === 0 ||
    !Array.isArray(rawAccs)
  ) {
    return null
  }
  const accounts: EncodedRouterInstruction['accounts'] = []
  for (const rawAcc of rawAccs) {
    if (!rawAcc || typeof rawAcc !== 'object' || Array.isArray(rawAcc)) return null
    const a = rawAcc as {
      pubkey?: unknown
      p?: unknown
      isSigner?: unknown
      s?: unknown
      isWritable?: unknown
      w?: unknown
    }
    const pubkey = a.pubkey ?? a.p
    if (typeof pubkey !== 'string' || pubkey.length === 0) return null
    accounts.push({
      pubkey,
      isSigner: Boolean(a.isSigner ?? a.s),
      isWritable: Boolean(a.isWritable ?? a.w),
    })
  }
  return { programId, data, accounts }
}

export const titanAdapter: AggregatorAdapter = {
  id: 'titan',
  name: 'Titan Meta-Aggregator',
  capabilities: {
    supportsPlatformFeeBps: true,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: true,
    feeSide: 'output',
    feeAccountStyle: 'ata',
  },

  isConfigured(env: Env): boolean {
    return Boolean(env.TITAN_API_URL?.trim())
  },

  async quote(env: Env, req: AdapterQuoteRequest): Promise<NormalizedQuote> {
    const base = env.TITAN_API_URL?.trim().replace(/\/+$/, '')
    if (!base) throw new Error('Titan adapter not configured (set TITAN_API_URL)')
    if (!req.escrowPubkey) throw new Error('Titan requires escrowPubkey at quote time')

    const t0 = Date.now()
    const qs = new URLSearchParams({
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      amount: req.amount,
      slippageBps: String(req.slippageBps),
      userPublicKey: req.escrowPubkey,
      ...(req.onlyDirectRoutes ? { onlyDirectRoutes: 'true' } : {}),
      ...(req.platformFeeBps && req.platformFeeBps > 0 && req.relayerFeeAta
        ? { feeBps: String(req.platformFeeBps), feeAccount: req.relayerFeeAta }
        : {}),
    })

    const res = await fetch(`${base}/quote/swap?${qs.toString()}`, {
      headers: {
        accept: 'application/json',
        ...(env.TITAN_API_KEY ? { authorization: `Bearer ${env.TITAN_API_KEY}`, 'x-api-key': env.TITAN_API_KEY } : {}),
      },
      signal: AbortSignal.timeout(10_000),
    })
    if (!res.ok) {
      throw new Error(`Titan quote HTTP ${res.status}`)
    }

    const decoded = (await res.json()) as TitanQuoteResponseJson
    const quotesMap =
      decoded.quotes && typeof decoded.quotes === 'object' && !Array.isArray(decoded.quotes)
        ? decoded.quotes
        : {}
    const parsePosUint = (v: unknown): bigint | null => {
      const s = String(v ?? '').trim()
      if (!/^\d+$/.test(s)) return null
      const bi = BigInt(s)
      return bi > 0n ? bi : null
    }
    const winnerId = decoded.metadata?.ExpectedWinner
    let winnerKey = ''
    let route: TitanRouteJson | undefined
    let routeOut: bigint | null = null
    if (typeof winnerId === 'string' && Object.hasOwn(quotesMap, winnerId)) {
      const candidate = quotesMap[winnerId]
      const candidateOut = parsePosUint(candidate?.outAmount)
      if (candidate && candidateOut !== null) {
        winnerKey = winnerId
        route = candidate
        routeOut = candidateOut
      }
    }
    if (!route || routeOut === null) {
      let bestOut = 0n
      for (const [k, r] of Object.entries(quotesMap)) {
        const out = parsePosUint(r?.outAmount)
        if (out !== null && out > bestOut) {
          bestOut = out
          winnerKey = k
          route = r
          routeOut = out
        }
      }
    }
    if (!route || routeOut === null) {
      throw new Error('Titan returned no valid quotes')
    }

    const outAmount = routeOut.toString()
    const minOut = (
      (BigInt(outAmount) * BigInt(10_000 - req.slippageBps)) /
      10_000n
    ).toString()

    const steps = Array.isArray(route.steps)
      ? route.steps.filter((s): s is NonNullable<typeof s> => Boolean(s && typeof s === 'object'))
      : []
    const routePlan =
      steps.length > 0
        ? steps.map((s) => {
            const info: RouteLegSummary = {
              label:
                typeof s.label === 'string' && s.label.trim()
                  ? s.label.trim()
                  : winnerKey || 'Titan',
              ammKey: s.ammKey,
              inputMint: s.inputMint ?? req.inputMint,
              outputMint: s.outputMint ?? req.outputMint,
              inAmount: String(s.inAmount ?? req.amount),
              outAmount: String(s.outAmount ?? outAmount),
            }
            return { swapInfo: info, percent: 100 }
          })
        : [
            {
              swapInfo: {
                label: winnerKey || 'Titan',
                inputMint: req.inputMint,
                outputMint: req.outputMint,
                inAmount: req.amount,
                outAmount,
              },
              percent: 100,
            },
          ]

    return {
      provider: 'titan',
      inputMint: decoded.inputMint ?? req.inputMint,
      outputMint: decoded.outputMint ?? req.outputMint,
      inAmount: String(route.inAmount ?? req.amount),
      outAmount,
      otherAmountThreshold: minOut,
      slippageBps: route.slippageBps ?? req.slippageBps,
      platformFee:
        req.platformFeeBps && req.platformFeeBps > 0
          ? {
              amount: ((BigInt(outAmount) * BigInt(req.platformFeeBps)) / 10_000n).toString(),
              feeBps: req.platformFeeBps,
              mint: req.outputMint,
            }
          : null,
      routePlan,
      contextSlot: route.contextSlot ?? null,
      latencyMs: Date.now() - t0,
      rawQuote: {
        winner: winnerKey,
        escrowPubkey: req.escrowPubkey,
        route,
        platformFee:
          req.platformFeeBps && req.platformFeeBps > 0 ? { feeBps: req.platformFeeBps } : null,
      },
    }
  },

  async swapInstructions(
    _env: Env,
    req: AdapterSwapInstructionsRequest,
  ): Promise<NormalizedSwapInstructions> {
    if (!req.quoteResponse || typeof req.quoteResponse !== 'object' || Array.isArray(req.quoteResponse)) {
      throw new Error('Invalid Titan quoteResponse object')
    }
    const raw = req.quoteResponse as {
      escrowPubkey?: unknown
      route?: TitanRouteJson
    }
    if (typeof raw.escrowPubkey === 'string' && raw.escrowPubkey !== req.escrowPubkey) {
      throw new Error(`Titan quote was built for ${raw.escrowPubkey}, not ${req.escrowPubkey}`)
    }
    if (!raw.route || typeof raw.route !== 'object' || !Array.isArray(raw.route.instructions)) {
      throw new Error('Titan quoteResponse missing route.instructions array')
    }
    const ixs = raw.route.instructions
      .map(normalizeTitanInstruction)
      .filter((x): x is EncodedRouterInstruction => x !== null)

    // Pick the primary router swap instruction (exclude ComputeBudget / ATA / System / Token wrappers)
    const swapIx = ixs.find(
      (ix) =>
        ix.programId !== COMPUTE_BUDGET_PROGRAM &&
        ix.programId !== ATA_PROGRAM &&
        ix.programId !== SYSTEM_PROGRAM &&
        ix.programId !== CLASSIC_TOKEN_PROGRAM &&
        ix.programId !== TOKEN_2022_PROGRAM &&
        ix.accounts.some((a) => a.pubkey === req.escrowPubkey),
    )
    if (!swapIx) {
      throw new Error('Titan route did not expose a single escrow-signed swapInstruction')
    }

    const routeHopCount =
      Array.isArray(raw.route?.steps) && raw.route.steps.length > 0 ? raw.route.steps.length : null

    return {
      provider: 'titan',
      swapInstruction: swapIx,
      addressLookupTableAddresses: Array.isArray(raw.route?.addressLookupTables)
        ? raw.route.addressLookupTables.filter((x): x is string => typeof x === 'string')
        : [],
      computeUnitLimit: computeAggregatorExecCuLimit({
        reportedRouterCu: raw.route?.computeUnits,
        routeHopCount,
      }),
      feeAccount: req.feeAccountAta ?? null,
    }
  },
}
