import { ed25519 } from '@noble/curves/ed25519.js'
import { toBase64, utf8 } from '../solana/codec'
import type { Env } from '../env'
import type {
  EncodedRouterInstruction,
  NormalizedQuote,
  NormalizedSwapInstructions,
  RouteLegSummary,
} from '../types'
import { findExcludedCpiVenue } from './jupiter'
import {
  computeAggregatorExecCuLimit,
  type AdapterQuoteRequest,
  type AdapterSwapInstructionsRequest,
  type AggregatorAdapter,
} from './types'

/**
 * Bedrock Aggregator Adapter.
 *
 *   - GET  /quote?inputMint&outputMint&amount&swapMode=ExactIn&slippageBps&platformFeeBps&feeAccount&programAuthority=true&wrapAndUnwrapSol=false
 *   - POST /swap-instructions { userPublicKey, quoteResponse, programAuthority: true, wrapAndUnwrapSol: false, skipUserAccountsRpcCalls: true }
 *
 * Note: Bedrock sets `feeAccount` to the fee collector OWNER wallet (not the ATA) and
 * emits a single zero-ALT `trade` instruction compatible with Audren's `ExecViaEscrow` PDA CPI.
 */
interface BedrockQuoteRaw extends Record<string, unknown> {
  inputMint?: string
  outputMint?: string
  inAmount?: string
  outAmount?: string
  otherAmountThreshold?: string
  slippageBps?: number | string
  priceImpactPct?: string
  contextSlot?: number
  fee?: { amount?: string; feeBps?: number; mint?: string } | null
  platformFee?: { amount?: string; feeBps?: number } | null
  routePlan?: Array<{
    swapInfo?: {
      ammKey?: string
      label?: string
      inputMint?: string
      outputMint?: string
      inAmount?: string
      outAmount?: string
    }
    percent?: number
  }>
}

const U64_MAX = 0xffff_ffff_ffff_ffffn

const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v)
}

function parsePositiveUint(v: unknown): bigint | null {
  if (typeof v === 'number') {
    return Number.isSafeInteger(v) && v > 0 ? BigInt(v) : null
  }
  if (typeof v !== 'string') return null
  if (!/^\d+$/.test(v) || v.length > 20) return null
  const bi = BigInt(v)
  return bi > 0n && bi <= U64_MAX ? bi : null
}

function isValidRouterInstruction(ix: unknown): ix is EncodedRouterInstruction {
  if (!isPlainObject(ix)) return false
  if (typeof ix.programId !== 'string' || ix.programId.length === 0) return false
  if (typeof ix.data !== 'string' || ix.data.length === 0) return false
  if (!Array.isArray(ix.accounts)) return false
  for (const a of ix.accounts) {
    if (!isPlainObject(a)) return false
    if (typeof a.pubkey !== 'string' || a.pubkey.length === 0) return false
    if (typeof a.isSigner !== 'boolean' || typeof a.isWritable !== 'boolean') return false
  }
  return true
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function decodeBase64Any(str: string): Uint8Array {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/')
  const padded = norm.length % 4 === 0 ? norm : norm + '='.repeat(4 - (norm.length % 4))
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function parseBedrockSeed32(raw: string): Uint8Array {
  const trimmed = raw.trim()
  if (!trimmed) throw new Error('Bedrock signing key must not be empty')
  let bytes: Uint8Array
  if (trimmed.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      // Never propagate raw V8 SyntaxError snippets that could include secret key material
      throw new Error('Bedrock JWK signing key is not valid JSON')
    }
    if (!isPlainObject(parsed)) {
      throw new Error('Bedrock JWK signing key must be a JSON object')
    }
    if (parsed.kty !== undefined && parsed.kty !== 'OKP') {
      throw new Error('Bedrock JWK signing key must have kty "OKP"')
    }
    if (parsed.crv !== undefined && parsed.crv !== 'Ed25519') {
      throw new Error('Bedrock JWK signing key must have crv "Ed25519"')
    }
    if (typeof parsed.d !== 'string' || !parsed.d.trim()) {
      throw new Error('Invalid Bedrock JWK signing key')
    }
    try {
      bytes = decodeBase64Any(parsed.d.trim())
    } catch {
      throw new Error('Bedrock JWK signing key "d" is not valid base64')
    }
  } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    bytes = new Uint8Array(32)
    for (let i = 0; i < 32; i++) bytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16)
  } else {
    const body = trimmed.startsWith('-----BEGIN')
      ? trimmed.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
      : trimmed
    try {
      bytes = decodeBase64Any(body)
    } catch {
      throw new Error('Bedrock signing key is not valid base64 or hex')
    }
  }
  let seed: Uint8Array | null = null
  if (bytes.byteLength === 32) {
    seed = bytes
  } else if (bytes.byteLength === 64) {
    seed = bytes.subarray(0, 32)
    const derivedPub = ed25519.getPublicKey(seed)
    for (let i = 0; i < 32; i++) {
      if (derivedPub[i] !== bytes[32 + i]) {
        throw new Error('Bedrock 64-byte signing key embedded public key mismatch')
      }
    }
  } else if (bytes.byteLength === 48 && ED25519_PKCS8_PREFIX.every((b, idx) => bytes[idx] === b)) {
    seed = bytes.subarray(16, 48)
  }
  if (!seed || seed.every((b) => b === 0)) {
    throw new Error('Invalid Bedrock Ed25519 signing key')
  }
  return seed
}

function bedrockHeaders(env: Env): Record<string, string> {
  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/json',
  }
  const signingKey = env.BEDROCK_SIGNING_KEY?.trim() || env.ORDER_OS_SIGNING_KEY?.trim()
  if (signingKey) {
    const seed32 = parseBedrockSeed32(signingKey)
    const now = Math.floor(Date.now() / 1000)
    const reqBytes = new Uint8Array(8)
    crypto.getRandomValues(reqBytes)
    const hdr = toBase64Url(
      utf8(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: env.BEDROCK_JWT_KID?.trim() || 'k256-app-order-os-1' })),
    )
    const pay = toBase64Url(
      utf8(
        JSON.stringify({
          iss: env.BEDROCK_JWT_ISS?.trim() || 'k256-gateway',
          aud: env.BEDROCK_JWT_AUD?.trim() || 'k256-order-os',
          sub: env.BEDROCK_JWT_SUB?.trim() || 'gateway',
          iat: now,
          exp: now + 120,
          request: `audren-${toBase64Url(reqBytes)}`,
        }),
      ),
    )
    const sig = ed25519.sign(utf8(`${hdr}.${pay}`), seed32)
    headers.authorization = `Bearer ${hdr}.${pay}.${toBase64Url(sig)}`
  } else if (env.BEDROCK_API_KEY?.trim()) {
    const key = env.BEDROCK_API_KEY.trim()
    headers.authorization = `Bearer ${key}`
    headers['x-api-key'] = key
  }
  return headers
}

export const bedrockAdapter: AggregatorAdapter = {
  id: 'bedrock',
  name: 'Bedrock',
  capabilities: {
    supportsPlatformFeeBps: true,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: false,
    feeSide: 'either',
    feeAccountStyle: 'owner_wallet',
  },

  isConfigured(env: Env): boolean {
    return Boolean(env.BEDROCK_API_URL?.trim())
  },

  async quote(env: Env, req: AdapterQuoteRequest): Promise<NormalizedQuote> {
    const base = env.BEDROCK_API_URL?.trim().replace(/\/+$/, '')
    if (!base) throw new Error('Bedrock adapter not configured (set BEDROCK_API_URL)')

    const t0 = Date.now()
    const safeMaxAccounts =
      typeof req.maxAccounts === 'number' && Number.isFinite(req.maxAccounts) && req.maxAccounts > 0
        ? Math.min(Math.max(Math.trunc(req.maxAccounts), 1), 64)
        : 28
    const qs = new URLSearchParams({
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      amount: req.amount,
      swapMode: 'ExactIn',
      slippageBps: String(req.slippageBps),
      programAuthority: 'true',
      wrapAndUnwrapSol: 'false',
      maxAccounts: String(safeMaxAccounts),
      ...(req.onlyDirectRoutes ? { onlyDirectRoutes: 'true' } : {}),
      ...(req.platformFeeBps && req.platformFeeBps > 0 && req.relayerOwner
        ? {
            platformFeeBps: String(req.platformFeeBps),
            feeAccount: req.relayerOwner,
          }
        : { platformFeeBps: '0' }),
    })

    const res = await fetch(`${base}/quote?${qs.toString()}`, {
      headers: bedrockHeaders(env),
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    })
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock quote unexpected HTTP ${res.status} redirect`)
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock quote HTTP ${res.status}`)
    }
    const rawJson = await res.json()
    if (!isPlainObject(rawJson)) {
      throw new Error('Bedrock returned non-object quote JSON')
    }
    const raw = rawJson as BedrockQuoteRaw
    const outBi = parsePositiveUint(raw.outAmount)
    if (outBi === null) {
      throw new Error('Bedrock returned zero outAmount')
    }
    const outAmount = outBi.toString()

    const routePlan = (Array.isArray(raw.routePlan) ? raw.routePlan : [])
      .filter((item): item is NonNullable<typeof item> => Boolean(item && typeof item === 'object'))
      .map((item) => {
        const si = item.swapInfo && typeof item.swapInfo === 'object' ? item.swapInfo : {}
        const leg: RouteLegSummary = {
          label: typeof si.label === 'string' && si.label.trim() ? si.label.trim() : 'Bedrock',
          ammKey: si.ammKey,
          inputMint: si.inputMint ?? req.inputMint,
          outputMint: si.outputMint ?? req.outputMint,
          inAmount: si.inAmount ?? req.amount,
          outAmount: si.outAmount ?? outAmount,
          percent: item.percent,
        }
        return { swapInfo: leg, percent: item.percent }
      })

    const feeObj = raw.fee ?? raw.platformFee
    const parsedSlippage = Number(raw.slippageBps)
    return {
      provider: 'bedrock',
      inputMint: raw.inputMint ?? req.inputMint,
      outputMint: raw.outputMint ?? req.outputMint,
      inAmount: raw.inAmount ?? req.amount,
      outAmount,
      otherAmountThreshold: raw.otherAmountThreshold ?? outAmount,
      slippageBps: Number.isFinite(parsedSlippage) && parsedSlippage >= 0 ? parsedSlippage : req.slippageBps,
      priceImpactPct: raw.priceImpactPct ?? null,
      platformFee: feeObj?.amount
        ? {
            amount: feeObj.amount,
            feeBps: feeObj.feeBps ?? req.platformFeeBps ?? 0,
            mint: raw.fee?.mint ?? req.outputMint,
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
    const base = env.BEDROCK_API_URL?.trim().replace(/\/+$/, '')
    if (!base) throw new Error('Bedrock adapter not configured (set BEDROCK_API_URL)')

    const postSwapIx = (quoteResponse: Record<string, unknown>) =>
      fetch(`${base}/swap-instructions`, {
        method: 'POST',
        headers: bedrockHeaders(env),
        redirect: 'manual',
        body: JSON.stringify({
          userPublicKey: req.escrowPubkey,
          quoteResponse,
          programAuthority: true,
          wrapAndUnwrapSol: false,
          skipUserAccountsRpcCalls: true,
        }),
        signal: AbortSignal.timeout(10_000),
      })

    let activeQuote = req.quoteResponse
    let res = await postSwapIx(activeQuote)
    if (res.status === 409) {
      let errBody: Record<string, unknown> | null = null
      try {
        const parsed = await res.json()
        if (isPlainObject(parsed)) {
          errBody = parsed
        }
      } catch {
        errBody = null
      }
      const freshQuote =
        errBody?.errorCode === 'QUOTE_NOT_EXECUTABLE' && isPlainObject(errBody.freshQuote)
          ? (errBody.freshQuote as BedrockQuoteRaw)
          : null
      const origRaw = req.quoteResponse as BedrockQuoteRaw | undefined
      const origMinOut = parsePositiveUint(origRaw?.otherAmountThreshold ?? origRaw?.outAmount)
      const origIn = origRaw?.inAmount !== undefined ? parsePositiveUint(origRaw.inAmount) : null
      const freshOut = parsePositiveUint(freshQuote?.outAmount)
      const freshMinOut = parsePositiveUint(freshQuote?.otherAmountThreshold ?? freshQuote?.outAmount)
      const freshIn = freshQuote?.inAmount !== undefined ? parsePositiveUint(freshQuote.inAmount) : null
      const freshBadVenue =
        freshQuote && Array.isArray(freshQuote.routePlan)
          ? findExcludedCpiVenue({
              routePlan: freshQuote.routePlan
                .filter((item): item is NonNullable<typeof item> => Boolean(item && typeof item === 'object'))
                .map((item) => ({
                  swapInfo: {
                    label: typeof item.swapInfo?.label === 'string' ? item.swapInfo.label : '',
                    inputMint: item.swapInfo?.inputMint ?? req.inputMint,
                    outputMint: item.swapInfo?.outputMint ?? req.outputMint,
                    inAmount: String(item.swapInfo?.inAmount ?? ''),
                    outAmount: String(item.swapInfo?.outAmount ?? ''),
                  },
                })),
            })
          : null
      const inAmountOk =
        origRaw?.inAmount === undefined ||
        (origIn !== null && freshIn !== null && freshIn === origIn)
      if (
        freshQuote &&
        origMinOut !== null &&
        freshOut !== null &&
        freshMinOut !== null &&
        freshOut >= origMinOut &&
        freshMinOut >= origMinOut &&
        inAmountOk &&
        freshQuote.inputMint === req.inputMint &&
        freshQuote.outputMint === req.outputMint &&
        freshBadVenue === null
      ) {
        activeQuote = freshQuote
        res = await postSwapIx(activeQuote)
      } else {
        throw new Error('Bedrock swap-instructions HTTP 409')
      }
    }
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock swap-instructions unexpected HTTP ${res.status} redirect`)
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock swap-instructions HTTP ${res.status}`)
    }
    const payloadRaw = await res.json()
    if (!isPlainObject(payloadRaw)) {
      throw new Error('Bedrock returned non-object swap-instructions JSON')
    }
    const payload = payloadRaw as {
      swapInstruction?: unknown
      transactionConfig?: { computeUnitLimit?: number }
      addressLookupTableAddresses?: unknown
    }
    if (!isValidRouterInstruction(payload.swapInstruction)) {
      throw new Error('Bedrock did not return swapInstruction')
    }

    const rawRoutePlan = (activeQuote as BedrockQuoteRaw | undefined)?.routePlan
    const routeHopCount =
      Array.isArray(rawRoutePlan) && rawRoutePlan.length > 0 ? rawRoutePlan.length : null

    return {
      provider: 'bedrock',
      swapInstruction: payload.swapInstruction,
      addressLookupTableAddresses: Array.isArray(payload.addressLookupTableAddresses)
        ? payload.addressLookupTableAddresses.filter((x): x is string => typeof x === 'string')
        : [],
      computeUnitLimit: computeAggregatorExecCuLimit({
        reportedRouterCu: payload.transactionConfig?.computeUnitLimit,
        routeHopCount,
      }),
      feeAccount: req.feeAccountAta ?? req.feeOwnerWallet ?? null,
    }
  },
}
