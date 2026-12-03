import {
  MAX_EXEC_ROUTER_CPI_ACCOUNTS,
  MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS,
} from '@audren-xyz/sdk'
import type { Env } from '../env'
import { findExcludedCpiVenue, JUPITER_CPI_EXCLUDED_DEXES } from './jupiter'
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
  computeUnitsSafe?: number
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
    const escrowPubkey = req.escrowPubkey
    const rawMaxAccounts =
      typeof req.maxAccounts === 'number' && Number.isFinite(req.maxAccounts)
        ? Math.trunc(req.maxAccounts)
        : 36
    const defaultAccountsLimit = Math.min(Math.max(rawMaxAccounts, 16), 40)
    const U64_MAX = 0xffff_ffff_ffff_ffffn

    const parsePosUint = (v: unknown): bigint | null => {
      if (typeof v === 'number') {
        return Number.isSafeInteger(v) && v > 0 ? BigInt(v) : null
      }
      if (typeof v !== 'string') return null
      if (!/^\d+$/.test(v) || v.length > 20) return null
      const bi = BigInt(v)
      return bi > 0n && bi <= U64_MAX ? bi : null
    }

    const extractBoundedEscrowIx = (
      routeCandidate: TitanRouteJson,
    ): { ok: true; ix: EncodedRouterInstruction } | { ok: false; boundsExceeded: boolean; reason: string } => {
      if (Array.isArray(routeCandidate.steps)) {
        const badVenue = findExcludedCpiVenue({
          routePlan: routeCandidate.steps
            .filter((s): s is NonNullable<typeof s> => Boolean(s && typeof s === 'object'))
            .map((s) => ({
              swapInfo: {
                label: typeof s.label === 'string' ? s.label : '',
                inputMint: s.inputMint ?? req.inputMint,
                outputMint: s.outputMint ?? req.outputMint,
                inAmount: String(s.inAmount ?? req.amount),
                outAmount: String(s.outAmount ?? ''),
              },
            })),
        })
        if (badVenue) {
          return {
            ok: false,
            boundsExceeded: false,
            reason: `Aggregator "titan" routed via PDA-CPI-excluded venue "${badVenue}"`,
          }
        }
      }
      if (!Array.isArray(routeCandidate.instructions) || routeCandidate.instructions.length === 0) {
        return {
          ok: false,
          boundsExceeded: false,
          reason: 'Titan route missing instructions array',
        }
      }
      const ixs: EncodedRouterInstruction[] = []
      for (const rawIx of routeCandidate.instructions) {
        const norm = normalizeTitanInstruction(rawIx)
        if (!norm) {
          return {
            ok: false,
            boundsExceeded: false,
            reason: 'Titan route contained a malformed instruction',
          }
        }
        ixs.push(norm)
      }
      const nonWrap = ixs.filter(
        (ix) =>
          ix.programId !== COMPUTE_BUDGET_PROGRAM &&
          ix.programId !== ATA_PROGRAM &&
          ix.programId !== SYSTEM_PROGRAM &&
          ix.programId !== CLASSIC_TOKEN_PROGRAM &&
          ix.programId !== TOKEN_2022_PROGRAM,
      )
      if (nonWrap.length !== 1) {
        return {
          ok: false,
          boundsExceeded: true,
          reason: `Titan returned ${nonWrap.length} non-wrapper swap instructions (ExecViaEscrow requires 1)`,
        }
      }
      const ix = nonWrap[0]
      if (!ix.accounts.some((a) => a.pubkey === escrowPubkey)) {
        return { ok: false, boundsExceeded: false, reason: 'Titan swap instruction does not reference escrow PDA' }
      }
      if (ix.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
        return {
          ok: false,
          boundsExceeded: true,
          reason: `Titan route uses ${ix.accounts.length} router accounts (max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
        }
      }
      const uniq = new Set(ix.accounts.map((a) => a.pubkey)).size
      if (uniq > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
        return {
          ok: false,
          boundsExceeded: true,
          reason: `Titan route uses ${uniq} unique router accounts (max ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
        }
      }
      if (req.allowedRouterPrograms && !req.allowedRouterPrograms.has(ix.programId)) {
        return {
          ok: false,
          boundsExceeded: false,
          reason: `Aggregator "titan" returned unapproved swap router program ${ix.programId}`,
        }
      }
      return { ok: true, ix }
    }

    const fetchTitan = async (onlyDirect: boolean, accountsLimit: number) => {
      const qs = new URLSearchParams({
        inputMint: req.inputMint,
        outputMint: req.outputMint,
        amount: req.amount,
        slippageBps: String(req.slippageBps),
        userPublicKey: escrowPubkey,
        outputWsol: 'true',
        accountsLimitTotal: String(accountsLimit),
        excludeDexes: `${JUPITER_CPI_EXCLUDED_DEXES},Obsidian V2`,
        ...(onlyDirect ? { onlyDirectRoutes: 'true' } : {}),
        ...(req.platformFeeBps && req.platformFeeBps > 0 && req.relayerFeeAta
          ? { feeBps: String(req.platformFeeBps), feeAccount: req.relayerFeeAta }
          : {}),
      })

      const titanKey = env.TITAN_API_KEY?.trim()
      const res = await fetch(`${base}/quote/swap?${qs.toString()}`, {
        headers: {
          accept: 'application/json',
          ...(titanKey
            ? { authorization: `Bearer ${titanKey}`, 'x-api-key': titanKey }
            : {}),
        },
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      })
      if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
        await res.body?.cancel?.().catch(() => {})
        throw new Error(`Titan quote unexpected HTTP ${res.status} redirect`)
      }
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {})
        throw new Error(`Titan quote HTTP ${res.status}`)
      }
      const decodedRaw = await res.json()
      if (!decodedRaw || typeof decodedRaw !== 'object' || Array.isArray(decodedRaw)) {
        throw new Error('Titan returned non-object quote JSON')
      }
      const decoded = decodedRaw as TitanQuoteResponseJson
      const quotesMap =
        decoded.quotes && typeof decoded.quotes === 'object' && !Array.isArray(decoded.quotes)
          ? decoded.quotes
          : {}
      const winnerId = decoded.metadata?.ExpectedWinner
      const ranked: Array<{ key: string; route: TitanRouteJson; out: bigint }> = []
      for (const [k, r] of Object.entries(quotesMap)) {
        const out = parsePosUint(r?.outAmount)
        if (r && out !== null) ranked.push({ key: k, route: r, out })
      }
      if (ranked.length === 0) throw new Error('Titan returned no valid quotes')
      ranked.sort((a, b) => {
        if (a.key === winnerId && b.key !== winnerId) return -1
        if (b.key === winnerId && a.key !== winnerId) return 1
        return b.out > a.out ? 1 : b.out < a.out ? -1 : 0
      })

      let firstFailure: { boundsExceeded: boolean; reason: string } | null = null
      let firstBoundsFailure: { boundsExceeded: boolean; reason: string } | null = null
      for (const cand of ranked) {
        const check = extractBoundedEscrowIx(cand.route)
        if (check.ok) {
          return { ok: true as const, decoded, winnerKey: cand.key, route: cand.route, routeOut: cand.out }
        }
        if (check.boundsExceeded && !firstBoundsFailure) firstBoundsFailure = check
        if (!firstFailure) firstFailure = check
      }
      return {
        ok: false as const,
        error: firstBoundsFailure ?? firstFailure ?? { boundsExceeded: false, reason: 'Titan returned no valid quotes' },
      }
    }

    let fetched = await fetchTitan(Boolean(req.onlyDirectRoutes), defaultAccountsLimit)
    if (!fetched.ok && fetched.error.boundsExceeded && !req.onlyDirectRoutes) {
      fetched = await fetchTitan(true, Math.min(defaultAccountsLimit, 28))
    }
    if (!fetched.ok) {
      throw new Error(fetched.error.reason)
    }
    const { decoded, winnerKey, route, routeOut } = fetched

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
    if (raw.escrowPubkey !== undefined && raw.escrowPubkey !== req.escrowPubkey) {
      throw new Error(`Titan quote was built for ${String(raw.escrowPubkey)}, not ${req.escrowPubkey}`)
    }
    if (!raw.route || typeof raw.route !== 'object' || !Array.isArray(raw.route.instructions)) {
      throw new Error('Titan quoteResponse missing route.instructions array')
    }
    const ixs: EncodedRouterInstruction[] = []
    for (const rawIx of raw.route.instructions) {
      const norm = normalizeTitanInstruction(rawIx)
      if (!norm) {
        throw new Error(
          'Titan route did not expose a single escrow-signed swapInstruction (malformed instruction entry)',
        )
      }
      ixs.push(norm)
    }

    const nonWrap = ixs.filter(
      (ix) =>
        ix.programId !== COMPUTE_BUDGET_PROGRAM &&
        ix.programId !== ATA_PROGRAM &&
        ix.programId !== SYSTEM_PROGRAM &&
        ix.programId !== CLASSIC_TOKEN_PROGRAM &&
        ix.programId !== TOKEN_2022_PROGRAM,
    )
    if (nonWrap.length !== 1 || !nonWrap[0].accounts.some((a) => a.pubkey === req.escrowPubkey)) {
      throw new Error('Titan route did not expose a single escrow-signed swapInstruction')
    }
    const swapIx = nonWrap[0]
    if (swapIx.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
      throw new Error(
        `Titan route uses ${swapIx.accounts.length} router accounts (max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
      )
    }
    const uniq = new Set(swapIx.accounts.map((a) => a.pubkey)).size
    if (uniq > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
      throw new Error(
        `Titan route uses ${uniq} unique router accounts (max ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
      )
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
        reportedRouterCu: raw.route?.computeUnitsSafe ?? raw.route?.computeUnits,
        routeHopCount,
      }),
      feeAccount: req.feeAccountAta ?? null,
    }
  },
}
