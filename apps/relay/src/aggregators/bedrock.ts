import { ed25519 } from '@noble/curves/ed25519.js'
import { CLASSIC_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, deriveAssociatedTokenAddressSync } from '@audren-xyz/sdk'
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
 * Bedrock Aggregator Adapter (Order OS ADR 0109 stateless single-call API).
 *
 *   - GET  /quote?inputMint&outputMint&amount&swapMode=ExactIn&slippageBps&platformFeeBps&feeAccount&programAuthority=true&wrapAndUnwrapSol=false
 *   - POST /swap-instructions { userPublicKey, inputMint, outputMint, amount, swapMode: 'ExactIn', slippageBps, minimumOut, programAuthority: true, wrapAndUnwrapSol: false, skipSetup: true, maxAccounts, ... }
 *
 * Note: Bedrock sets `feeAccount` to the fee collector OWNER wallet (not the ATA) and
 * emits a single zero-ALT `trade` instruction compatible with Audren's `ExecViaEscrow` PDA CPI.
 */
interface BedrockQuoteRaw extends Record<string, unknown> {
  inputMint?: string
  outputMint?: string
  inAmount?: string
  amount?: string
  outAmount?: string
  otherAmountThreshold?: string
  slippageBps?: number | string
  priceImpactPct?: string
  contextSlot?: number
  fee?: { amount?: string; feeBps?: number; mint?: string; treasury?: string } | null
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
  _audrenQuoteParams?: {
    onlyDirectRoutes?: boolean
    maxAccounts?: number
    platformFeeBps?: number
    feeAccount?: string
  }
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
  const signingKey = env.BEDROCK_SIGNING_KEY?.trim()
  if (signingKey) {
    const kid = env.BEDROCK_JWT_KID?.trim()
    const iss = env.BEDROCK_JWT_ISS?.trim()
    const aud = env.BEDROCK_JWT_AUD?.trim()
    if (!kid || !iss || !aud) {
      throw new Error(
        'BEDROCK_SIGNING_KEY requires explicit BEDROCK_JWT_KID, BEDROCK_JWT_ISS, and BEDROCK_JWT_AUD',
      )
    }
    const seed32 = parseBedrockSeed32(signingKey)
    const now = Math.floor(Date.now() / 1000)
    const reqBytes = new Uint8Array(8)
    crypto.getRandomValues(reqBytes)
    const hdr = toBase64Url(
      utf8(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid })),
    )
    const pay = toBase64Url(
      utf8(
        JSON.stringify({
          iss,
          aud,
          sub: env.BEDROCK_JWT_SUB?.trim() || 'audren-relay',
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
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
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
    const rawWithParams: BedrockQuoteRaw = {
      ...raw,
      _audrenQuoteParams: {
        ...(req.onlyDirectRoutes ? { onlyDirectRoutes: true } : {}),
        maxAccounts: safeMaxAccounts,
        ...(req.platformFeeBps && req.platformFeeBps > 0 && req.relayerOwner
          ? { platformFeeBps: req.platformFeeBps, feeAccount: req.relayerOwner }
          : {}),
      },
    }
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
      rawQuote: rawWithParams,
    }
  },

  async swapInstructions(
    env: Env,
    req: AdapterSwapInstructionsRequest,
  ): Promise<NormalizedSwapInstructions> {
    const base = env.BEDROCK_API_URL?.trim().replace(/\/+$/, '')
    if (!base) throw new Error('Bedrock adapter not configured (set BEDROCK_API_URL)')

    const origRaw = isPlainObject(req.quoteResponse)
      ? (req.quoteResponse as BedrockQuoteRaw)
      : null
    const inAmountBi = parsePositiveUint(origRaw?.inAmount ?? origRaw?.amount)
    if (inAmountBi === null) {
      throw new Error('Invalid Bedrock quoteResponse: missing positive inAmount')
    }
    const origMinOut = parsePositiveUint(origRaw?.otherAmountThreshold ?? origRaw?.outAmount)
    const parsedSlippage = Number(origRaw?.slippageBps)
    const slippageBps =
      Number.isFinite(parsedSlippage) && parsedSlippage >= 0 && parsedSlippage <= 10_000
        ? Math.trunc(parsedSlippage)
        : 50
    const savedParams = isPlainObject(origRaw?._audrenQuoteParams)
      ? origRaw._audrenQuoteParams
      : null
    const safeMaxAccounts =
      typeof savedParams?.maxAccounts === 'number' &&
      Number.isFinite(savedParams.maxAccounts) &&
      savedParams.maxAccounts > 0
        ? Math.min(Math.max(Math.trunc(savedParams.maxAccounts), 1), 64)
        : 28
    const onlyDirectRoutes = savedParams?.onlyDirectRoutes === true

    const rawFeeBps =
      typeof req.platformFeeBps === 'number' && Number.isFinite(req.platformFeeBps)
        ? Math.trunc(req.platformFeeBps)
        : Number(
            origRaw?.fee?.feeBps ??
              origRaw?.platformFee?.feeBps ??
              savedParams?.platformFeeBps ??
              0,
          )
    const effectiveFeeBps =
      Number.isFinite(rawFeeBps) && rawFeeBps > 0 ? Math.min(Math.trunc(rawFeeBps), 1_000) : 0
    const effectiveFeeAccount =
      req.feeOwnerWallet?.trim() ||
      (typeof origRaw?.fee?.treasury === 'string' ? origRaw.fee.treasury.trim() : '') ||
      (typeof savedParams?.feeAccount === 'string' ? savedParams.feeAccount.trim() : '')

    // Order OS ADR 0109 single-call stateless POST /swap-instructions
    const swapBody: Record<string, unknown> = {
      userPublicKey: req.escrowPubkey,
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      amount: inAmountBi.toString(),
      swapMode: 'ExactIn',
      slippageBps,
      programAuthority: true,
      wrapAndUnwrapSol: false,
      skipSetup: true,
      maxAccounts: safeMaxAccounts,
      ...(origMinOut !== null ? { minimumOut: origMinOut.toString() } : {}),
      ...(onlyDirectRoutes ? { onlyDirectRoutes: true } : {}),
      ...(effectiveFeeBps > 0 && effectiveFeeAccount
        ? { platformFeeBps: effectiveFeeBps, feeAccount: effectiveFeeAccount }
        : { platformFeeBps: 0 }),
    }

    const res = await fetch(`${base}/swap-instructions`, {
      method: 'POST',
      headers: bedrockHeaders(env),
      redirect: 'manual',
      body: JSON.stringify(swapBody),
      signal: AbortSignal.timeout(10_000),
    })
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock swap-instructions unexpected HTTP ${res.status} redirect`)
    }
    if (res.status === 409) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error('Bedrock swap-instructions HTTP 409')
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Bedrock swap-instructions HTTP ${res.status}`)
    }
    const payloadRaw = await res.json()
    if (!isPlainObject(payloadRaw)) {
      throw new Error('Bedrock returned non-object swap-instructions JSON')
    }
    const payload = payloadRaw as BedrockQuoteRaw & {
      swapInstruction?: unknown
      transactionConfig?: { computeUnitLimit?: number }
      addressLookupTableAddresses?: unknown
      hops?: unknown
    }
    if (!isValidRouterInstruction(payload.swapInstruction)) {
      throw new Error('Bedrock did not return swapInstruction')
    }

    if (payload.inputMint !== undefined && payload.inputMint !== req.inputMint) {
      throw new Error('Bedrock swap-instructions returned mismatched inputMint')
    }
    if (payload.outputMint !== undefined && payload.outputMint !== req.outputMint) {
      throw new Error('Bedrock swap-instructions returned mismatched outputMint')
    }
    if (payload.inAmount !== undefined) {
      const builtIn = parsePositiveUint(payload.inAmount)
      if (builtIn === null || builtIn !== inAmountBi) {
        throw new Error('Bedrock swap-instructions returned mismatched inAmount')
      }
    }
    if (origMinOut !== null) {
      if (payload.outAmount !== undefined) {
        const builtOut = parsePositiveUint(payload.outAmount)
        if (builtOut === null || builtOut < origMinOut) {
          throw new Error('Bedrock swap-instructions HTTP 409')
        }
      }
      if (payload.otherAmountThreshold !== undefined) {
        const builtMinOut = parsePositiveUint(payload.otherAmountThreshold)
        if (builtMinOut === null || builtMinOut < origMinOut) {
          throw new Error('Bedrock swap-instructions HTTP 409')
        }
      }
    }
    if (Array.isArray(payload.routePlan)) {
      const badVenue = findExcludedCpiVenue({
        routePlan: payload.routePlan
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
      if (badVenue !== null) {
        throw new Error(`Bedrock swap-instructions routed through excluded PDA-CPI venue ${badVenue}`)
      }
    }

    const intermediateEscrowAtas: Array<{
      ata: string
      owner: string
      mint: string
      tokenProgram: string
    }> = []
    if (Array.isArray(payload.hops)) {
      for (const hop of payload.hops) {
        if (!isPlainObject(hop)) continue
        const mint = typeof hop.mint === 'string' ? hop.mint.trim() : ''
        const tp = typeof hop.tokenProgram === 'string' ? hop.tokenProgram.trim() : ''
        if (
          !mint ||
          mint === req.inputMint ||
          mint === req.outputMint ||
          (tp !== CLASSIC_TOKEN_PROGRAM_ID && tp !== TOKEN_2022_PROGRAM_ID)
        ) {
          continue
        }
        try {
          const ata = deriveAssociatedTokenAddressSync(req.escrowPubkey, mint, tp).address
          intermediateEscrowAtas.push({
            ata,
            owner: req.escrowPubkey,
            mint,
            tokenProgram: tp,
          })
        } catch {
          // Ignore malformed hop pubkeys.
        }
      }
    }

    const updatedQuote: Record<string, unknown> | undefined =
      payload.outAmount !== undefined
        ? {
            inputMint: payload.inputMint ?? req.inputMint,
            outputMint: payload.outputMint ?? req.outputMint,
            inAmount: payload.inAmount ?? inAmountBi.toString(),
            outAmount: payload.outAmount,
            ...(payload.otherAmountThreshold !== undefined
              ? { otherAmountThreshold: payload.otherAmountThreshold }
              : {}),
            ...(payload.slippageBps !== undefined ? { slippageBps: payload.slippageBps } : {}),
            ...(payload.priceImpactPct !== undefined ? { priceImpactPct: payload.priceImpactPct } : {}),
            ...(Array.isArray(payload.routePlan) ? { routePlan: payload.routePlan } : {}),
            ...(payload.contextSlot !== undefined ? { contextSlot: payload.contextSlot } : {}),
            ...(payload.fee !== undefined ? { fee: payload.fee } : {}),
          }
        : undefined

    const rawRoutePlan = Array.isArray(payload.routePlan) ? payload.routePlan : origRaw?.routePlan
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
      feeAccount:
        effectiveFeeBps > 0 && effectiveFeeAccount
          ? effectiveFeeAccount
          : (req.feeAccountAta ?? req.feeOwnerWallet ?? null),
      ...(intermediateEscrowAtas.length > 0 ? { intermediateEscrowAtas } : {}),
      ...(updatedQuote ? { updatedQuote } : {}),
    }
  },
}
