import {
  MAX_EXEC_ROUTER_CPI_ACCOUNTS,
  MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS,
} from '@audren-xyz/sdk'
import { toBase64, utf8 } from '../solana/codec'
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
 * OKX DEX Aggregator Adapter (Solana `chainIndex=501`).
 *
 * Uses OKX's `/api/v6/dex/aggregator/swap-instruction` endpoint with WebCrypto HMAC-SHA256
 * authentication (`OK-ACCESS-SIGN`) and native referrer fee (`feePercent` +
 * `toTokenReferrerWalletAddress`).
 */
const OKX_CHAIN_INDEX = '501'
const OKX_SWAP_IX_PATH = '/api/v6/dex/aggregator/swap-instruction'

async function signOkxHeaders(
  env: Env,
  method: string,
  requestPath: string,
  queryString: string,
): Promise<Record<string, string>> {
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, '.000Z')
  const prehash = `${timestamp}${method.toUpperCase()}${requestPath}${queryString}`
  const secretKey = (env.OKX_SECRET_KEY ?? '').trim()
  const keyBytes = new Uint8Array(utf8(secretKey))
  const prehashBytes = new Uint8Array(utf8(prehash))
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, prehashBytes))
  return {
    'OK-ACCESS-KEY': (env.OKX_API_KEY ?? '').trim(),
    'OK-ACCESS-SIGN': toBase64(sig),
    'OK-ACCESS-TIMESTAMP': timestamp,
    'OK-ACCESS-PASSPHRASE': (env.OKX_PASSPHRASE ?? '').trim(),
    accept: 'application/json',
  }
}

interface OkxIxAccount {
  pubkey: string
  isSigner: boolean
  isWritable: boolean
}

interface OkxSwapIxData {
  instructionLists?: Array<{
    programId: string
    data: string
    accounts: OkxIxAccount[]
  }>
  addressLookupTableAccount?: string[]
  routerResult?: {
    toTokenAmount?: string
    fromTokenAmount?: string
    priceImpactPercentage?: string
    dexRouterList?: Array<{
      dexProtocol?: { dexName?: string; percent?: string }
      fromToken?: { tokenContractAddress?: string }
      toToken?: { tokenContractAddress?: string }
    }>
  }
}

interface OkxSwapIxResponse {
  code?: string
  msg?: string
  data?: OkxSwapIxData | OkxSwapIxData[]
}

const OKX_WRAPPER_PROGRAMS = new Set([
  'ComputeBudget111111111111111111111111111111',
  'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL',
  '11111111111111111111111111111111',
  'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
  'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb',
])

function isValidEncodedIx(v: unknown): v is EncodedRouterInstruction {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false
  const ix = v as Record<string, unknown>
  if (
    typeof ix.programId !== 'string' ||
    ix.programId.length === 0 ||
    typeof ix.data !== 'string' ||
    ix.data.length === 0 ||
    !Array.isArray(ix.accounts)
  ) {
    return false
  }
  return ix.accounts.every(
    (a) =>
      Boolean(a) &&
      typeof a === 'object' &&
      !Array.isArray(a) &&
      typeof (a as Record<string, unknown>).pubkey === 'string' &&
      ((a as Record<string, unknown>).pubkey as string).length > 0 &&
      typeof (a as Record<string, unknown>).isSigner === 'boolean' &&
      typeof (a as Record<string, unknown>).isWritable === 'boolean',
  )
}

export const okxAdapter: AggregatorAdapter = {
  id: 'okx',
  name: 'OKX DEX Aggregator',
  capabilities: {
    supportsPlatformFeeBps: true,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: true,
    feeSide: 'output',
    feeAccountStyle: 'owner_wallet',
  },

  isConfigured(env: Env): boolean {
    return Boolean(env.OKX_API_KEY?.trim() && env.OKX_SECRET_KEY?.trim() && env.OKX_PASSPHRASE?.trim())
  },

  async quote(env: Env, req: AdapterQuoteRequest): Promise<NormalizedQuote> {
    if (!this.isConfigured(env)) {
      throw new Error('OKX adapter not configured (set OKX_API_KEY, OKX_SECRET_KEY, OKX_PASSPHRASE)')
    }
    if (!req.escrowPubkey) throw new Error('OKX requires escrowPubkey at quote time')

    const base = (env.OKX_API_URL?.trim() || 'https://web3.okx.com').replace(/\/+$/, '')
    const t0 = Date.now()
    const escrowPubkey = req.escrowPubkey

    const fetchOkxEntry = async (directRoute: boolean): Promise<OkxSwapIxData> => {
      const qs = new URLSearchParams({
        chainIndex: OKX_CHAIN_INDEX,
        amount: req.amount,
        // Keep WSOL mint literal as-is so OKX swaps SPL WSOL directly without native SOL wrap/unwrap
        fromTokenAddress: req.inputMint,
        toTokenAddress: req.outputMint,
        slippagePercent: (req.slippageBps / 100).toString(),
        userWalletAddress: escrowPubkey,
        swapMode: 'exactIn',
        ...(directRoute ? { directRoute: 'true' } : {}),
        ...(req.platformFeeBps && req.platformFeeBps > 0 && req.relayerOwner
          ? {
              feePercent: (req.platformFeeBps / 100).toFixed(4).replace(/\.?0+$/, ''),
              toTokenReferrerWalletAddress: req.relayerOwner,
            }
          : {}),
      })
      const queryString = `?${qs.toString()}`
      const headers = await signOkxHeaders(env, 'GET', OKX_SWAP_IX_PATH, queryString)

      const res = await fetch(`${base}${OKX_SWAP_IX_PATH}${queryString}`, {
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      })
      if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
        await res.body?.cancel?.().catch(() => {})
        throw new Error(`OKX swap-instruction unexpected HTTP ${res.status} redirect`)
      }
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {})
        throw new Error(`OKX swap-instruction HTTP ${res.status}`)
      }
      const body = (await res.json()) as OkxSwapIxResponse
      const entry = Array.isArray(body.data) ? body.data[0] : body.data
      if (body.code !== '0' || !entry?.routerResult?.toTokenAmount) {
        throw new Error('OKX API returned no valid route')
      }
      return entry
    }

    const extractBoundedEscrowIx = (
      entry: OkxSwapIxData,
    ): { ok: true } | { ok: false; reason: string } => {
      const list = Array.isArray(entry.instructionLists)
        ? entry.instructionLists.filter(isValidEncodedIx)
        : []
      const nonWrapper = list.filter((ix) => !OKX_WRAPPER_PROGRAMS.has(ix.programId))
      if (nonWrapper.length !== 1) {
        return {
          ok: false,
          reason: `OKX returned ${nonWrapper.length} non-wrapper swap instructions (ExecViaEscrow requires 1)`,
        }
      }
      const ix = nonWrapper[0]
      if (!ix.accounts.some((a) => a.pubkey === escrowPubkey)) {
        return { ok: false, reason: 'OKX swap instruction does not reference escrow PDA' }
      }
      if (ix.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
        return {
          ok: false,
          reason: `OKX route uses ${ix.accounts.length} router accounts (max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
        }
      }
      const uniqueCount = new Set(ix.accounts.map((a) => a.pubkey)).size
      if (uniqueCount > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
        return {
          ok: false,
          reason: `OKX route uses ${uniqueCount} unique router accounts (max ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
        }
      }
      return { ok: true }
    }

    let entry = await fetchOkxEntry(Boolean(req.onlyDirectRoutes))
    let check = extractBoundedEscrowIx(entry)
    if (!check.ok && !req.onlyDirectRoutes) {
      entry = await fetchOkxEntry(true)
      check = extractBoundedEscrowIx(entry)
    }
    if (!check.ok) {
      throw new Error(check.reason)
    }

    const rr = entry.routerResult!
    const outAmount = String(rr.toTokenAmount).trim()
    if (!/^\d+$/.test(outAmount) || BigInt(outAmount) <= 0n) {
      throw new Error('OKX returned invalid or zero outAmount')
    }
    const minOut = ((BigInt(outAmount) * BigInt(10_000 - req.slippageBps)) / 10_000n).toString()

    // Extract venue labels from both flat `dexRouterList` and nested `subRouterList` / array `dexProtocol`
    const routePlan: Array<{ swapInfo: RouteLegSummary; percent: number }> = []
    const pushDexProtocols = (
      dexProtocol: unknown,
      fromMint: string,
      toMint: string,
    ) => {
      const protos = Array.isArray(dexProtocol)
        ? dexProtocol
        : dexProtocol && typeof dexProtocol === 'object'
          ? [dexProtocol]
          : []
      for (const p of protos) {
        if (!p || typeof p !== 'object') continue
        const rec = p as { dexName?: unknown; percent?: unknown }
        const label = typeof rec.dexName === 'string' && rec.dexName.trim() ? rec.dexName.trim() : 'OKX'
        const pct = Number(rec.percent ?? 100)
        routePlan.push({
          swapInfo: {
            label,
            inputMint: fromMint,
            outputMint: toMint,
            inAmount: req.amount,
            outAmount,
            percent: Number.isFinite(pct) ? pct : 100,
          },
          percent: Number.isFinite(pct) ? pct : 100,
        })
      }
    }
    const hops = Array.isArray(rr.dexRouterList) ? rr.dexRouterList : []
    for (const h of hops as Array<Record<string, unknown> | null | undefined>) {
      if (!h || typeof h !== 'object') continue
      const subList = Array.isArray(h.subRouterList)
        ? (h.subRouterList as Array<Record<string, unknown> | null | undefined>)
        : null
      if (subList && subList.length > 0) {
        for (const sub of subList) {
          if (!sub || typeof sub !== 'object') continue
          const fromMint =
            (sub.fromToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
            req.inputMint
          const toMint =
            (sub.toToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
            req.outputMint
          pushDexProtocols(sub.dexProtocol, fromMint, toMint)
        }
      } else {
        const fromMint =
          (h.fromToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
          req.inputMint
        const toMint =
          (h.toToken as { tokenContractAddress?: string } | undefined)?.tokenContractAddress ??
          req.outputMint
        pushDexProtocols(h.dexProtocol, fromMint, toMint)
      }
    }
    if (routePlan.length === 0) {
      routePlan.push({
        swapInfo: {
          label: 'OKX Aggregator',
          inputMint: req.inputMint,
          outputMint: req.outputMint,
          inAmount: req.amount,
          outAmount,
        },
        percent: 100,
      })
    }

    return {
      provider: 'okx',
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      inAmount: req.amount,
      outAmount,
      otherAmountThreshold: minOut,
      slippageBps: req.slippageBps,
      priceImpactPct: rr.priceImpactPercentage ?? null,
      platformFee:
        req.platformFeeBps && req.platformFeeBps > 0
          ? {
              amount: ((BigInt(outAmount) * BigInt(req.platformFeeBps)) / 10_000n).toString(),
              feeBps: req.platformFeeBps,
              mint: req.outputMint,
            }
          : null,
      routePlan,
      contextSlot: null,
      latencyMs: Date.now() - t0,
      rawQuote: {
        escrowPubkey: req.escrowPubkey,
        instructionLists: entry.instructionLists ?? [],
        addressLookupTableAccount: entry.addressLookupTableAccount ?? [],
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
      throw new Error('Invalid OKX quoteResponse object')
    }
    const raw = req.quoteResponse as {
      escrowPubkey?: unknown
      instructionLists?: unknown
      addressLookupTableAccount?: unknown
    }
    if (raw.escrowPubkey !== undefined && raw.escrowPubkey !== req.escrowPubkey) {
      throw new Error(`OKX quote was built for ${String(raw.escrowPubkey)}, not ${req.escrowPubkey}`)
    }
    if (!Array.isArray(raw.instructionLists)) {
      throw new Error('OKX quoteResponse missing instructionLists array')
    }
    const ixs = raw.instructionLists.filter(isValidEncodedIx)
    const nonWrapper = ixs.filter((ix) => !OKX_WRAPPER_PROGRAMS.has(ix.programId))
    if (nonWrapper.length !== 1) {
      throw new Error(
        `OKX response returned ${nonWrapper.length} non-wrapper swap instructions (ExecViaEscrow requires 1)`,
      )
    }
    const swapIx = nonWrapper[0]
    if (!swapIx.accounts.some((a) => a.pubkey === req.escrowPubkey)) {
      throw new Error('OKX response did not include an escrow-signed swap instruction')
    }
    if (swapIx.accounts.length > MAX_EXEC_ROUTER_CPI_ACCOUNTS) {
      throw new Error(
        `OKX route uses ${swapIx.accounts.length} router accounts (max ${MAX_EXEC_ROUTER_CPI_ACCOUNTS})`,
      )
    }
    const uniqueCount = new Set(swapIx.accounts.map((a) => a.pubkey)).size
    if (uniqueCount > MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS) {
      throw new Error(
        `OKX route uses ${uniqueCount} unique router accounts (max ${MAX_TX_V1_UNIQUE_ROUTER_ACCOUNTS})`,
      )
    }
    return {
      provider: 'okx',
      swapInstruction: swapIx,
      addressLookupTableAddresses: Array.isArray(raw.addressLookupTableAccount)
        ? raw.addressLookupTableAccount.filter((x): x is string => typeof x === 'string')
        : [],
      computeUnitLimit: computeAggregatorExecCuLimit({ forceMultiHopHeadroom: true }),
      feeAccount: req.feeOwnerWallet ?? req.feeAccountAta ?? null,
    }
  },
}
