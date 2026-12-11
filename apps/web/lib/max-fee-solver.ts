import {
  AudrenGatewayError,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
  base58Decode,
  computeToken2022NetAmount,
  planConsolidationPairs,
  planMultiNoteSpend,
  selectInputNotes,
  type AudrenGatewayClient,
  type OwnedNote,
  type RelayInfoResponse,
  type Token2022TransferFee,
} from '@audren-xyz/sdk'

const U64_MAX = 0xffff_ffff_ffff_ffffn

// Codex R21 #11 + R23 #6/#7: Shared auto-consolidation and gateway batch-merge policy helpers used
// identically by execution (`handleAutoConsolidateAndRun` / `handleBatchMergeNotes`), Kamino fee
// preview, and Kamino Max so all three agree on reachable note counts and per-round pair limits.
export const MAX_AUTO_CONSOLIDATION_ROUNDS = 16
export const MAX_PARALLEL_MERGE_PAIRS = 2

export function maxAutoConsolidationMerges(
  maxPairsPerRound: number,
  hasPreferredNote = false,
  maxRounds: number = MAX_AUTO_CONSOLIDATION_ROUNDS,
): number {
  const rounds = Math.max(0, Math.trunc(maxRounds))
  const pairs = Math.max(1, Math.min(MAX_PARALLEL_MERGE_PAIRS, Math.trunc(maxPairsPerRound)))
  if (rounds <= 0) return 0
  if (pairs <= 1) return rounds
  // With 2 merges/round:
  // - No preferred note: reducing `k -> 2` notes cuts 2 notes/round all the way (`4 -> 2`), so
  //   up to `2 * rounds` merges fit (32 merges -> 34 notes).
  // - With preferred note: reducing `m -> 1` other note can only do 1 merge on the final `2 -> 1`
  //   round, so at most `2 * rounds - 1` merges fit (31 merges -> 32 others + 1 preferred = 33 notes).
  return hasPreferredNote ? Math.max(1, rounds * pairs - 1) : rounds * pairs
}

export function resolveGatewayBatchMergeConfig(
  info: RelayInfoResponse | null | undefined,
): {
  gatewayAllowsZeroFeeBatch: boolean
  candidateMaxBatch: number
  relayMaxBatch: number
} {
  if (!info) {
    return { gatewayAllowsZeroFeeBatch: false, candidateMaxBatch: 1, relayMaxBatch: 1 }
  }
  const rawMaxBatch = info.supportedOperations?.transfer?.maxBatchSize
  const advertisedMaxBatch =
    typeof rawMaxBatch === 'number' && Number.isFinite(rawMaxBatch) && rawMaxBatch >= 1
      ? Math.trunc(rawMaxBatch)
      : null
  const supportsBatchPrivate =
    (advertisedMaxBatch !== null && advertisedMaxBatch > 1) ||
    (Array.isArray(info.capabilities) && info.capabilities.includes('batch-private'))
  const gatewayAllowsZeroFeeBatch =
    supportsBatchPrivate && (info.feeModel === 'free' || info.feeModel === 'offchain')
  const relayMaxBatch =
    advertisedMaxBatch !== null
      ? advertisedMaxBatch
      : info.relayerShieldedAddress || gatewayAllowsZeroFeeBatch
        ? MAX_PARALLEL_MERGE_PAIRS
        : 1
  return {
    gatewayAllowsZeroFeeBatch,
    candidateMaxBatch: Math.max(1, Math.min(MAX_PARALLEL_MERGE_PAIRS, relayMaxBatch)),
    relayMaxBatch,
  }
}

export function resolveGatewayEffectiveMaxBatchPairs(
  info: RelayInfoResponse | null | undefined,
  perMergeFee: bigint,
): number {
  if (perMergeFee > 0n) return 1
  const { gatewayAllowsZeroFeeBatch, candidateMaxBatch } = resolveGatewayBatchMergeConfig(info)
  return gatewayAllowsZeroFeeBatch ? candidateMaxBatch : 1
}

export interface MaxFeeQuoteLike {
  billingMode?: string | null
  relayerFee?: string | null
  feeBps?: number | null
  maxFeeBps?: number | null
  minFlatFeeUnits?: string | null
  feeTokenProgram?: string | null
  feeMintTransferFee?: { bps?: unknown; maxFee?: unknown } | null
}

function parseBigIntSafe(raw: string | null | undefined): bigint | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) return null
  try {
    return BigInt(trimmed)
  } catch {
    return null
  }
}

export function computeSwapGrossMinOut(
  outAmount: bigint,
  slippageBps: number,
  otherAmountThreshold?: unknown,
): bigint {
  if (outAmount <= 0n) return 0n
  const clampedSlip = Math.max(0, Math.min(9_999, Math.trunc(slippageBps)))
  const rawBySlip = (outAmount * BigInt(10_000 - clampedSlip)) / 10_000n
  const fallbackMin = rawBySlip > 0n ? rawBySlip : 1n
  const rawThresh =
    typeof otherAmountThreshold === 'bigint'
      ? otherAmountThreshold
      : typeof otherAmountThreshold === 'string' && /^\d+$/.test(otherAmountThreshold.trim())
        ? BigInt(otherAmountThreshold.trim())
        : null
  if (rawThresh !== null && rawThresh > 0n && rawThresh <= outAmount && rawThresh >= fallbackMin) {
    return rawThresh
  }
  return fallbackMin
}

export function decodeCheckedRpcAccountsChunk(
  accounts: unknown,
  expectedLength: number,
  decodeBase64: (b64: string) => Uint8Array,
  contextLabel = 'RPC batch fetch',
): Array<Uint8Array | null> {
  if (!Array.isArray(accounts) || accounts.length !== expectedLength) {
    throw new Error(
      `${contextLabel} returned ${Array.isArray(accounts) ? accounts.length : 'invalid'} accounts for ${expectedLength} requested`,
    )
  }
  const out = new Array<Uint8Array | null>(expectedLength)
  for (let i = 0; i < expectedLength; i++) {
    const entry = accounts[i]
    if (entry === null) {
      out[i] = null
    } else if (typeof entry === 'string') {
      // Valid 0-byte Solana accounts (System accounts, NullifierPDA, escrow shards) base64-encode as "".
      out[i] = entry.length === 0 ? new Uint8Array(0) : decodeBase64(entry)
    } else {
      throw new Error(`${contextLabel} returned invalid account entry at index ${i}`)
    }
  }
  return out
}

export function extractRpcProxyError(json: unknown): string | null {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return null
  const err = (json as { error?: unknown }).error
  return typeof err === 'string' && err.trim().length > 0 ? err : null
}

export function validateCheckedRpcAccountsAndOwners(
  resOk: boolean,
  json: unknown,
  expectedLength: number,
): { accounts: Array<string | null>; owners: Array<string | null> } | null {
  if (!resOk || !json || typeof json !== 'object' || Array.isArray(json)) {
    return null
  }
  const rec = json as { accounts?: unknown; owners?: unknown }
  if (
    !Array.isArray(rec.accounts) ||
    rec.accounts.length !== expectedLength ||
    !Array.isArray(rec.owners) ||
    rec.owners.length !== expectedLength
  ) {
    return null
  }
  for (let i = 0; i < expectedLength; i++) {
    const a = rec.accounts[i]
    const o = rec.owners[i]
    if (a === null) {
      if (o !== null) return null
    } else if (typeof a === 'string') {
      // Every existing Solana account (including 0-byte "" accounts) must carry a canonical 32-byte base58 owner pubkey.
      if (typeof o !== 'string' || o.length < 32 || o.length > 44) return null
      try {
        if (base58Decode(o).byteLength !== 32) return null
      } catch {
        return null
      }
    } else {
      return null
    }
  }
  return {
    accounts: rec.accounts as Array<string | null>,
    owners: rec.owners as Array<string | null>,
  }
}

// Exact parity with Gateway v1 `pricing.ts:grossUpToken2022Amount` (2 hops)
export function grossUpT22Fee(
  netRequired: bigint,
  fee: Token2022TransferFee | null,
): bigint {
  if (netRequired <= 0n || !fee || fee.bps <= 0n || fee.maxFee <= 0n) return netRequired
  const effectiveBps = fee.bps * 2n
  if (effectiveBps >= 10_000n) return netRequired + 2n * fee.maxFee
  const denom = 10_000n - effectiveBps
  const byBps = (netRequired * 10_000n + denom - 1n) / denom
  const byCap = netRequired + 2n * fee.maxFee
  let gross = byBps < byCap ? byBps : byCap
  const netAfter = (g: bigint): bigint => {
    const afterOne = computeToken2022NetAmount(g, fee)
    const singleFee = g > afterOne ? g - afterOne : 0n
    const totalFee = singleFee * 2n
    return g > totalFee ? g - totalFee : 0n
  }
  for (let i = 0; i < 6 && netAfter(gross) < netRequired; i++) {
    gross += 1n
  }
  return gross
}

// Invert monotonic `grossUpT22Fee` so raw pre-gross-up floor/toll match Gateway `pricing.ts`
export function invertGrossUpT22Fee(
  grossTarget: bigint,
  fee: Token2022TransferFee | null,
): bigint {
  if (grossTarget <= 0n || !fee || fee.bps <= 0n || fee.maxFee <= 0n) return grossTarget
  let lo = 0n
  let hi = grossTarget
  while (lo < hi) {
    const mid = (lo + hi + 1n) >> 1n
    if (grossUpT22Fee(mid, fee) <= grossTarget) {
      lo = mid
    } else {
      hi = mid - 1n
    }
  }
  return lo
}

// Exact O(log N) solver for BOTH:
//   - `mode === 'pass'`: largest `c in [1, budget]` where `grossFee(c) < c` AND `grossFee(c) <= floor(c * cap / 10_000)`
//   - `mode === 'hit'`:  largest `c in [1, budget]` where `grossFee(c) >= c` OR `grossFee(c) > floor(c * cap / 10_000)`
// Uses exact period-20,000 monotonicity of `gap(c) = floor(c * cap / 10_000) - grossFee(c)` across
// the proportional Token-2022 region.
function solveConstDHit(
  cLo: bigint,
  cHi: bigint,
  bps: bigint,
  cap: bigint,
  offset: bigint,
  strictEq = false,
): bigint {
  if (cLo > cHi) return 0n
  const off = strictEq ? offset + 1n : offset
  if (bps === cap) return off >= 1n ? cHi : 0n
  if (bps > cap) {
    if (off >= 1n) return cHi
    const D = bps - cap
    const defLo = (10_000n + D - 1n) / D
    if (cHi >= defLo) return cHi
    const kHi = (cHi * cap) / 10_000n
    const kLo = (cLo * cap) / 10_000n
    for (let k = kHi; k >= kLo; k--) {
      const rK = cap > 0n ? ((k + 1n) * 10_000n - 1n) / cap : cHi
      const cCand = cHi < rK ? cHi : rK
      const lK = cap > 0n ? (k * 10_000n + cap - 1n) / cap : 1n
      const minC = cLo > lK ? cLo : lK
      if (cCand >= minC && (cCand * bps) / 10_000n > k) return cCand
    }
    return 0n
  }
  const D = cap - bps
  if (off <= 0n) return 0n
  const defHi = ((off - 1n) * 10_000n - 1n) / D
  const uncLoRaw = ((off - 1n) * 10_000n + D - 1n) / D
  const uncLo = cLo > uncLoRaw ? cLo : uncLoRaw
  const uncHiRaw = (off * 10_000n - 1n) / D
  const uncHi = cHi < uncHiRaw ? cHi : uncHiRaw
  if (uncLo <= uncHi) {
    const mHi = (uncHi * bps) / 10_000n
    const mLo = (uncLo * bps) / 10_000n
    for (let m = mHi; m >= mLo; m--) {
      const rM = ((m + 1n) * 10_000n - 1n) / bps
      const uM = ((m + off) * 10_000n - 1n) / cap
      let cCand = uncHi < rM ? uncHi : rM
      if (uM < cCand) cCand = uM
      const lM = (m * 10_000n + bps - 1n) / bps
      const minC = uncLo > lM ? uncLo : lM
      if (cCand >= minC) return cCand
    }
  }
  if (defHi >= cLo) return cHi < defHi ? cHi : defHi
  return 0n
}

function solveConstDPass(
  cLo: bigint,
  cHi: bigint,
  bps: bigint,
  cap: bigint,
  offset: bigint,
): bigint {
  if (cLo > cHi) return 0n
  if (bps === cap) return offset <= 0n ? cHi : 0n
  if (bps > cap) {
    if (offset >= 1n) return 0n
    const D = bps - cap
    const uncHiRaw = (10_000n + D - 1n) / D - 1n
    const uncHi = cHi < uncHiRaw ? cHi : uncHiRaw
    if (uncHi < cLo) return 0n
    const kHi = (uncHi * cap) / 10_000n
    const kLo = (cLo * cap) / 10_000n
    for (let k = kHi; k >= kLo; k--) {
      const rK = cap > 0n ? ((k + 1n) * 10_000n - 1n) / cap : uncHi
      const uK = ((k + 1n) * 10_000n - 1n) / bps
      let cCand = uncHi < rK ? uncHi : rK
      if (uK < cCand) cCand = uK
      const lK = cap > 0n ? (k * 10_000n + cap - 1n) / cap : 1n
      const minC = cLo > lK ? cLo : lK
      if (cCand >= minC) return cCand
    }
    return 0n
  }
  const D = cap - bps
  if (offset <= 0n) return cHi
  const defLo = (offset * 10_000n + D - 1n) / D
  if (cHi >= defLo) return cHi
  const uncLoRaw = ((offset - 1n) * 10_000n + D - 1n) / D
  const uncLo = cLo > uncLoRaw ? cLo : uncLoRaw
  const uncHi = cHi < defLo - 1n ? cHi : defLo - 1n
  if (uncLo <= uncHi) {
    const mHi = (uncHi * bps) / 10_000n
    const mLo = (uncLo * bps) / 10_000n
    for (let m = mHi; m >= mLo; m--) {
      const rM = ((m + 1n) * 10_000n - 1n) / bps
      const cCand = uncHi < rM ? uncHi : rM
      const lM = (m * 10_000n + bps - 1n) / bps
      const minC = uncLo > lM ? uncLo : lM
      if (cCand >= minC && (cCand * cap) / 10_000n >= m + offset) return cCand
    }
  }
  return 0n
}

export function solveExactFeeBoundary(
  budget: bigint,
  rawBaseFloor: bigint,
  rawFlatToll: bigint,
  bps: bigint,
  maxFeeBps: bigint | null,
  activeT22Fee: Token2022TransferFee | null,
  mode: 'hit' | 'pass',
): bigint {
  if (budget <= 0n) return 0n
  const effT22 = Boolean(activeT22Fee && activeT22Fee.bps > 0n && activeT22Fee.maxFee > 0n)
  const t22Fee = effT22 ? activeT22Fee : null
  const rawFeeAt = (c: bigint): bigint => {
    const pct = (c * bps) / 10_000n
    return (pct > rawBaseFloor ? pct : rawBaseFloor) + rawFlatToll
  }
  const grossFeeAt = (c: bigint): bigint => grossUpT22Fee(rawFeeAt(c), t22Fee)
  const dAt = (c: bigint): bigint => grossFeeAt(c) - rawFeeAt(c)

  const flatEndRaw = bps > 0n ? ((rawBaseFloor + 1n) * 10_000n - 1n) / bps : budget
  const flatEnd = flatEndRaw < budget ? flatEndRaw : budget
  let best = 0n

  if (flatEnd >= 1n) {
    const gFlat = grossFeeAt(1n)
    if (mode === 'hit') {
      const c1 = flatEnd < gFlat ? flatEnd : gFlat
      const c2 =
        maxFeeBps !== null && maxFeeBps > 0n && gFlat > 0n
          ? (gFlat * 10_000n - 1n) / maxFeeBps < flatEnd
            ? (gFlat * 10_000n - 1n) / maxFeeBps
            : flatEnd
          : 0n
      best = c1 > c2 ? c1 : c2
    } else {
      if (
        flatEnd > gFlat &&
        (maxFeeBps === null || (flatEnd * maxFeeBps) / 10_000n >= gFlat)
      ) {
        best = flatEnd
      }
    }
  }

  if (bps <= 0n || budget <= flatEnd) return best
  const cStart = flatEnd + 1n
  const effCapMain = maxFeeBps !== null && maxFeeBps < 10_000n ? maxFeeBps : 10_000n

  if (!t22Fee) {
    if (mode === 'hit') {
      const h1 = solveConstDHit(cStart, budget, bps, effCapMain, rawFlatToll, effCapMain === 10_000n)
      if (h1 > best) best = h1
      if (effCapMain !== 10_000n) {
        const h2 = solveConstDHit(cStart, budget, bps, 10_000n, rawFlatToll, true)
        if (h2 > best) best = h2
      }
    } else {
      const p1 = solveConstDPass(cStart, budget, bps, effCapMain, rawFlatToll)
      if (p1 > best && grossFeeAt(p1) < p1) best = p1
    }
    return best
  }

  const firstCGeD = (targetD: bigint, loBound = cStart, hiBound = budget): bigint => {
    if (dAt(hiBound) < targetD) return hiBound + 1n
    let lo = loBound
    let hi = hiBound
    while (lo < hi) {
      const mid = (lo + hi) >> 1n
      if (dAt(mid) >= targetD) hi = mid
      else lo = mid + 1n
    }
    return lo
  }

  const solveWindow = (wLo: bigint, wHi: bigint, effCap: bigint): bigint => {
    if (wLo > wHi) return 0n
    let curC = wHi
    while (curC >= wLo) {
      const curD = dAt(curC)
      const c1 = firstCGeD(curD, wLo, curC)
      if (mode === 'hit') {
        const cand = solveConstDHit(c1, curC, bps, effCap, rawFlatToll + curD, effCap === 10_000n)
        if (cand > 0n) return cand
      } else {
        const cand = solveConstDPass(c1, curC, bps, effCap, rawFlatToll + curD)
        if (cand > 0n && grossFeeAt(cand) < cand) return cand
      }
      curC = c1 - 1n
    }
    return 0n
  }

  const dCap = 2n * t22Fee.maxFee
  let cPropHi = budget
  if (dAt(budget) === dCap) {
    const cCapStart = firstCGeD(dCap, cStart, budget)
    const capChecks = mode === 'hit' && effCapMain !== 10_000n ? [effCapMain, 10_000n] : [effCapMain]
    for (const ec of capChecks) {
      if (budget <= best) break
      if (mode === 'hit') {
        const cand = solveConstDHit(cCapStart, budget, bps, ec, rawFlatToll + dCap, ec === 10_000n)
        if (cand > best) best = cand
      } else {
        const cand = solveConstDPass(cCapStart, budget, bps, ec, rawFlatToll + dCap)
        if (cand > best && grossFeeAt(cand) < cand) best = cand
      }
    }
    cPropHi = cCapStart - 1n
  }

  if (cPropHi >= cStart && cPropHi > best) {
    const A = 10_000n - 2n * t22Fee.bps
    const PERIOD = 20_000n
    const searchProp = (effCap: bigint) => {
      if (cPropHi <= best) return
      if (bps >= effCap) {
        if (mode === 'hit') {
          const topLo = cPropHi - PERIOD + 1n > cStart ? cPropHi - PERIOD + 1n : cStart
          const c1 = solveWindow(topLo, cPropHi, effCap)
          if (c1 > best) best = c1
          if (best < cStart) {
            const botHi = cStart + PERIOD - 1n < cPropHi ? cStart + PERIOD - 1n : cPropHi
            const c2 = solveWindow(cStart, botHi, effCap)
            if (c2 > best) best = c2
          }
        } else if (rawFlatToll === 0n && dAt(cStart) === 0n) {
          const c2Raw = firstCGeD(1n, cStart, cPropHi) - 1n
          const c2 = c2Raw < cPropHi ? c2Raw : cPropHi
          const cand = solveConstDPass(cStart, c2, bps, effCap, 0n)
          if (cand > best && grossFeeAt(cand) < cand) best = cand
        }
        return
      }
      if (A <= 0n) return
      const propDen = A * effCap - 10_000n * bps
      const span = cPropHi - cStart + 1n
      if (
        span <= PERIOD ||
        propDen === 0n ||
        (mode === 'pass' && propDen > 0n) ||
        (mode === 'hit' && propDen < 0n)
      ) {
        const wLo = cPropHi - PERIOD + 1n > cStart ? cPropHi - PERIOD + 1n : cStart
        const cand = solveWindow(wLo, cPropHi, effCap)
        if (cand > best) best = cand
        return
      }
      const numFull = span / PERIOD
      let loB = 0n
      let hiB = numFull - 1n
      let foundVal = 0n
      while (loB <= hiB) {
        const mid = (loB + hiB) >> 1n
        const wHi = cPropHi - mid * PERIOD
        const wLo = wHi - PERIOD + 1n
        const cand = solveWindow(wLo, wHi, effCap)
        if (cand > 0n) {
          foundVal = cand
          hiB = mid - 1n
        } else {
          loB = mid + 1n
        }
      }
      if (foundVal > best) {
        best = foundVal
        return
      }
      if (foundVal === 0n) {
        const remHi = cPropHi - numFull * PERIOD
        if (remHi >= cStart && remHi > best) {
          const cand = solveWindow(cStart, remHi, effCap)
          if (cand > best) best = cand
        }
      }
    }
    searchProp(effCapMain)
    if (mode === 'hit' && effCapMain !== 10_000n) {
      searchProp(10_000n)
    }
  }
  return best
}

function extractTariffModel(
  grossQuotedAmount: bigint,
  fq: MaxFeeQuoteLike,
  mintStr: string,
): {
  grossQuotedFee: bigint
  bps: bigint
  activeT22Fee: Token2022TransferFee | null
  rawBaseFloor: bigint
  rawFlatToll: bigint
  gatewayMaxFeeBps: bigint | null
} {
  const grossQuotedFee = parseBigIntSafe(fq.relayerFee || '0') ?? 0n
  const bps =
    typeof fq.feeBps === 'number' && Number.isFinite(fq.feeBps)
      ? BigInt(Math.max(0, Math.min(2_000, Math.trunc(fq.feeBps))))
      : 0n
  const rawTf = fq.feeMintTransferFee
  const activeT22Fee: Token2022TransferFee | null =
    fq.feeTokenProgram === TOKEN_2022_PROGRAM_ID &&
    mintStr !== WSOL_MINT &&
    rawTf &&
    typeof rawTf === 'object' &&
    typeof rawTf.bps === 'number' &&
    Number.isInteger(rawTf.bps) &&
    rawTf.bps >= 0 &&
    rawTf.bps <= 10_000 &&
    typeof rawTf.maxFee === 'string' &&
    /^(?:0|[1-9]\d*)$/.test(rawTf.maxFee)
      ? { epoch: 0n, bps: BigInt(rawTf.bps), maxFee: BigInt(rawTf.maxFee) }
      : null
  const grossMinFlat =
    typeof fq.minFlatFeeUnits === 'string' && /^\d+$/.test(fq.minFlatFeeUnits)
      ? BigInt(fq.minFlatFeeUnits)
      : 0n
  const rawMinFlat = invertGrossUpT22Fee(grossMinFlat, activeT22Fee)
  const rawQuotedFee = invertGrossUpT22Fee(grossQuotedFee, activeT22Fee)
  const bpsFeeAtGross = grossQuotedAmount > 0n ? (grossQuotedAmount * bps) / 10_000n : 0n

  let rawFlatToll = 0n
  let rawBaseFloor = rawMinFlat
  if (grossQuotedAmount > 0n && rawQuotedFee > rawMinFlat) {
    const inferredToll = rawQuotedFee > bpsFeeAtGross ? rawQuotedFee - bpsFeeAtGross : 0n
    if (rawMinFlat > 0n) {
      rawFlatToll = inferredToll <= rawMinFlat ? inferredToll : rawMinFlat
      rawBaseFloor = rawMinFlat - rawFlatToll
    } else {
      rawFlatToll = inferredToll
      rawBaseFloor = 0n
    }
  }
  const gatewayMaxFeeBps: bigint | null =
    typeof fq.maxFeeBps === 'number' && Number.isFinite(fq.maxFeeBps) && fq.maxFeeBps > 0
      ? BigInt(Math.trunc(fq.maxFeeBps))
      : null
  return { grossQuotedFee, bps, activeT22Fee, rawBaseFloor, rawFlatToll, gatewayMaxFeeBps }
}

// Codex R24 #1: Pure-arithmetic tariff evaluator matching `solveInputSideMaxDetailedFromQuote`
// so `tryExactZeroChangeTotal` can filter doomed 2-output-rejected candidates in O(1) without
// burning `MAX_LIVE_STEP_CHECKS` on candidates that submission will immediately reject.
function evaluateTariffForCandidate(
  cand: bigint,
  grossQuotedAmount: bigint,
  fq: MaxFeeQuoteLike,
  mintStr: string,
  enforceWallet15PctCap = true,
): { accepted: boolean; fee: bigint } {
  if (cand <= 0n) return { accepted: false, fee: 0n }
  if (fq.billingMode !== 'self_paying') return { accepted: true, fee: 0n }
  const { grossQuotedFee, bps, activeT22Fee, rawBaseFloor, rawFlatToll, gatewayMaxFeeBps } =
    extractTariffModel(grossQuotedAmount, fq, mintStr)
  if (grossQuotedFee <= 0n) return { accepted: true, fee: 0n }
  const effectivePaidCapBps: bigint | null = enforceWallet15PctCap
    ? gatewayMaxFeeBps !== null && gatewayMaxFeeBps < 1_500n
      ? gatewayMaxFeeBps
      : 1_500n
    : gatewayMaxFeeBps
  const pct = (cand * bps) / 10_000n
  const rawFee = (pct > rawBaseFloor ? pct : rawBaseFloor) + rawFlatToll
  const grossFee = grossUpT22Fee(rawFee, activeT22Fee)
  if (rawFee >= cand || grossFee >= cand) return { accepted: false, fee: grossFee }
  if (effectivePaidCapBps !== null) {
    const cap = (cand * effectivePaidCapBps) / 10_000n
    if (rawFee > cap || grossFee > cap) return { accepted: false, fee: grossFee }
  }
  return { accepted: true, fee: grossFee }
}

// Solve exact fixed point `netMax + fee(netMax) <= availableBudget` for input-side Swap / Kamino Max
// while enforcing BOTH the gateway's `maxFeeBps` AND the wallet's 15% (`1_500 bps`) hard submission guard.
export function solveInputSideMaxDetailedFromQuote(
  availableBudget: bigint,
  grossQuotedAmount: bigint,
  fq: MaxFeeQuoteLike,
  mintStr: string,
  enforceWallet15PctCap = true,
): { amount: bigint; fee: bigint; exactZeroChange: boolean } {
  if (availableBudget <= 0n) return { amount: 0n, fee: 0n, exactZeroChange: false }
  if (fq.billingMode !== 'self_paying') return { amount: availableBudget, fee: 0n, exactZeroChange: true }
  const { grossQuotedFee, bps, activeT22Fee, rawBaseFloor, rawFlatToll, gatewayMaxFeeBps } =
    extractTariffModel(grossQuotedAmount, fq, mintStr)
  if (grossQuotedFee <= 0n) return { amount: availableBudget, fee: 0n, exactZeroChange: true }

  const effectivePaidCapBps: bigint | null = enforceWallet15PctCap
    ? gatewayMaxFeeBps !== null && gatewayMaxFeeBps < 1_500n
      ? gatewayMaxFeeBps
      : 1_500n
    : gatewayMaxFeeBps

  const rawFeeFor = (cand: bigint): bigint => {
    const pct = (cand * bps) / 10_000n
    return (pct > rawBaseFloor ? pct : rawBaseFloor) + rawFlatToll
  }
  const grossFeeFor = (cand: bigint): bigint => grossUpT22Fee(rawFeeFor(cand), activeT22Fee)
  const feeAcceptable = (cand: bigint): boolean => {
    const rawFee = rawFeeFor(cand)
    const grossFee = grossUpT22Fee(rawFee, activeT22Fee)
    if (rawFee >= cand || grossFee >= cand) return false
    if (effectivePaidCapBps !== null) {
      const cap = (cand * effectivePaidCapBps) / 10_000n
      if (rawFee > cap || grossFee > cap) return false
    }
    return true
  }

  let lo = 0n
  let hi = availableBudget
  while (lo < hi) {
    const mid = (lo + hi + 1n) >> 1n
    if (mid + grossFeeFor(mid) <= availableBudget) {
      lo = mid
    } else {
      hi = mid - 1n
    }
  }
  if (lo <= 0n) return { amount: 0n, fee: 0n, exactZeroChange: false }
  if (feeAcceptable(lo)) {
    const loFee = grossFeeFor(lo)
    return { amount: lo, fee: loFee, exactZeroChange: lo + loFee === availableBudget }
  }
  const bestPass = solveExactFeeBoundary(
    lo,
    rawBaseFloor,
    rawFlatToll,
    bps,
    effectivePaidCapBps,
    activeT22Fee,
    'pass',
  )
  if (bestPass > 0n && bestPass + grossFeeFor(bestPass) <= availableBudget && feeAcceptable(bestPass)) {
    const passFee = grossFeeFor(bestPass)
    return { amount: bestPass, fee: passFee, exactZeroChange: bestPass + passFee === availableBudget }
  }
  return { amount: 0n, fee: 0n, exactZeroChange: false }
}

export function findLargestUnacceptableCandidate(
  availableBudget: bigint,
  isUnacceptable: (cand: bigint) => boolean,
  rawBaseFloor: bigint,
  rawFlatToll: bigint,
  bps: bigint,
  maxFeeBps: bigint | null,
  activeT22Fee: Token2022TransferFee | null,
): bigint {
  if (availableBudget <= 0n) return 0n
  if (isUnacceptable(availableBudget)) return availableBudget
  const solved = solveExactFeeBoundary(
    availableBudget,
    rawBaseFloor,
    rawFlatToll,
    bps,
    maxFeeBps,
    activeT22Fee,
    'hit',
  )
  return solved > 0n && isUnacceptable(solved) ? solved : 0n
}

/**
 * Find the largest candidate in `[1, availableBudget]` where `feeAcceptable(cand)` is FALSE
 * (so a hybrid gateway with micro-subsidy sponsors it at zero fee). Returns `0n` if none exists.
 */
export function solveMaxSponsoredInputFromQuote(
  availableBudget: bigint,
  grossQuotedAmount: bigint,
  fq: MaxFeeQuoteLike,
  mintStr: string,
): bigint {
  if (availableBudget <= 0n || fq.billingMode !== 'self_paying') return 0n
  const { grossQuotedFee, bps, activeT22Fee, rawBaseFloor, rawFlatToll, gatewayMaxFeeBps } =
    extractTariffModel(grossQuotedAmount, fq, mintStr)
  if (grossQuotedFee <= 0n) return 0n
  const isUnacceptable = (cand: bigint): boolean => {
    const pct = (cand * bps) / 10_000n
    const rawFee = (pct > rawBaseFloor ? pct : rawBaseFloor) + rawFlatToll
    const grossFee = grossUpT22Fee(rawFee, activeT22Fee)
    if (rawFee >= cand || grossFee >= cand) return true
    if (gatewayMaxFeeBps !== null) {
      const cap = (cand * gatewayMaxFeeBps) / 10_000n
      if (rawFee > cap || grossFee > cap) return true
    }
    return false
  }
  return findLargestUnacceptableCandidate(
    availableBudget,
    isUnacceptable,
    rawBaseFloor,
    rawFlatToll,
    bps,
    gatewayMaxFeeBps,
    activeT22Fee,
  )
}

/**
 * Codex R17 #2 & #4: Exact maximum spendable 2-note budget attainable by consolidating ANY top-k
 * prefix (`k = 3..N`, paying `k - 2` merge fees — or preserving `preferredNote` and merging top
 * `others` paying `k - 1` merge fees, matching `wallet-planner.ts:maxAttainableNetAmount`) when
 * it beats the direct top-2 pair. Returns `0n` when direct 2-note pair is already >= consolidation.
 */
export function computeBestKaminoMergedBudget<T extends { amount: bigint }>(
  notes: readonly T[],
  perMergeFee: bigint,
  preferredNote?: T | null,
  maxMerges: number = MAX_AUTO_CONSOLIDATION_ROUNDS,
): bigint {
  if (notes.length <= 2) return 0n
  const effectiveMaxMerges = Math.max(0, Math.trunc(maxMerges))
  if (effectiveMaxMerges <= 0) return 0n
  if (preferredNote) {
    const othersDesc = notes
      .filter((n) => n !== preferredNote)
      .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
    const directPair = preferredNote.amount + (othersDesc[0]?.amount ?? 0n)
    let accOthers = 0n
    let best = 0n
    const maxOthers = Math.min(othersDesc.length, effectiveMaxMerges + 1)
    for (let i = 0; i < maxOthers; i++) {
      const n = othersDesc[i]!
      accOthers += n.amount
      const k = i + 1
      if (k >= 2) {
        const fees = perMergeFee * BigInt(k - 1)
        if (accOthers > fees && n.amount > perMergeFee) {
          const mergedOther = accOthers - fees > U64_MAX ? U64_MAX : accOthers - fees
          const cand = preferredNote.amount + mergedOther
          if (cand > directPair && cand > best) {
            best = cand
          }
        } else {
          break
        }
      }
    }
    return best
  }
  const sortedDesc = [...notes].sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
  const pairSum = sortedDesc[0]!.amount + sortedDesc[1]!.amount
  const maxTwoNotes = U64_MAX * 2n
  let runningSum = pairSum
  let best = 0n
  const maxK = Math.min(sortedDesc.length, effectiveMaxMerges + 2)
  for (let k = 3; k <= maxK; k++) {
    const n = sortedDesc[k - 1]!
    runningSum += n.amount
    const totalMergeFees = perMergeFee * BigInt(k - 2)
    if (runningSum > totalMergeFees && n.amount > perMergeFee) {
      const rawNet = runningSum - totalMergeFees
      const net = rawNet > maxTwoNotes ? maxTwoNotes : rawNet
      if (net > pairSum && net > best) {
        best = net
      }
    } else {
      break
    }
  }
  return best
}

// Codex R21 #4 & #5 + R22 #3: Collect all distinct achievable 1-note and 2-note totals `<= maxBudget`
// sorted strictly descending. Deduplicates note amounts FIRST (keeping at most 2 copies of any
// identical amount, which suffices for all 1-note `a`, same-amount `a + a`, and distinct `a + b`
// sums) so wallets with >= 64 duplicate notes never truncate distinct smaller notes.
export function collectAchievableSpendTotals(
  notes: readonly { amount: bigint }[],
  maxBudget: bigint,
  preferredNote?: { amount: bigint } | null,
): bigint[] {
  if (notes.length === 0 || maxBudget <= 0n) return []
  const totals = new Set<bigint>()
  if (preferredNote) {
    if (preferredNote.amount > 0n && preferredNote.amount <= maxBudget) {
      totals.add(preferredNote.amount)
    }
    for (const n of notes) {
      if (n === preferredNote) continue
      const sum = preferredNote.amount + n.amount
      if (sum > 0n && sum <= maxBudget) totals.add(sum)
    }
  } else {
    const counts = new Map<bigint, number>()
    for (const n of notes) {
      if (n.amount <= 0n || n.amount > maxBudget) continue
      const c = counts.get(n.amount) ?? 0
      if (c < 2) counts.set(n.amount, c + 1)
    }
    const allDistinctDesc = Array.from(counts.keys()).sort((a, b) => (a > b ? -1 : a < b ? 1 : 0))
    const distinctDesc = allDistinctDesc.slice(0, 256)
    const compact: bigint[] = []
    for (const amt of distinctDesc) {
      const c = counts.get(amt) ?? 1
      compact.push(amt)
      if (c >= 2) compact.push(amt)
    }
    for (let i = 0; i < compact.length; i++) {
      const a = compact[i]!
      totals.add(a)
      for (let j = i + 1; j < compact.length; j++) {
        const s = a + compact[j]!
        if (s > 0n && s <= maxBudget) totals.add(s)
      }
    }
    // Codex R23 #5: When a wallet holds >256 distinct note amounts, include every smaller distinct
    // single note and its pairings with the top 4 distinct notes in O(D) without quadratic blowup
    // (while `solveExecMaxAcrossBudgets` also runs fallback search over any uncovered gap).
    if (allDistinctDesc.length > 256) {
      const anchors = distinctDesc.slice(0, 4)
      for (let k = 256; k < allDistinctDesc.length; k++) {
        const tailAmt = allDistinctDesc[k]!
        totals.add(tailAmt)
        for (const anchor of anchors) {
          const s = anchor + tailAmt
          if (s > 0n && s <= maxBudget) totals.add(s)
        }
      }
    }
  }
  return Array.from(totals).sort((a, b) => (a > b ? -1 : a < b ? 1 : 0))
}

// Codex R21 #6 / Claude R21 #2 / Codex R22 #7: Simulate exact post-merge notes for Kamino fee
// preview using the same `selectInputNotes` + `planMultiNoteSpend` rules as
// `handleAutoConsolidateAndRun`. `covered` is `true` ONLY when the post-merge notes actually cover
// `targetAmount` in <= 2 notes (so unfundable amounts never fabricate a 1-output preview).
export function simulateKaminoConsolidatedSelection(params: {
  notes: readonly OwnedNote[]
  targetAmount: bigint
  perMergeFee: bigint
  maxPairsPerRound: number
  economyMode: boolean
  preferredNote?: OwnedNote | null
  stableBundleIndex?: bigint | null
  maxRounds?: number
}): { selectedTotal: bigint; selectedCount: number; postMergeNotes: OwnedNote[]; covered: boolean } | null {
  const {
    notes,
    targetAmount,
    perMergeFee,
    maxPairsPerRound,
    economyMode,
    preferredNote = null,
    stableBundleIndex,
    maxRounds = MAX_AUTO_CONSOLIDATION_ROUNDS,
  } = params
  let curNotes: OwnedNote[] = [...notes]
  const rounds = Math.min(maxRounds, Math.max(0, curNotes.length - 2))
  let syntheticIdx = 0
  const strategy = economyMode ? 'economy' : 'privacy_consolidate'
  for (let r = 0; r <= rounds; r++) {
    const sel = selectInputNotes(curNotes, targetAmount, {
      strategy,
      preferredNote,
      stableBundleIndex,
    })
    if (sel) {
      return {
        selectedTotal: sel.reduce((s: bigint, n: OwnedNote) => s + n.amount, 0n),
        selectedCount: sel.length,
        postMergeNotes: curNotes,
        covered: true,
      }
    }
    if (r === rounds || curNotes.length < 3) break
    const plan = planMultiNoteSpend(curNotes, targetAmount, {
      strategy,
      preferredNote,
      stableBundleIndex,
      maxBatchPairs: Math.max(1, maxPairsPerRound),
      consolidationFeePerTx: perMergeFee,
    })
    let pairs: Array<[OwnedNote, OwnedNote]>
    if (plan.status === 'needs_consolidation' && plan.mergePairs.length > 0) {
      pairs = plan.mergePairs
    } else {
      const mergePool = preferredNote ? curNotes.filter((n) => n !== preferredNote) : curNotes
      pairs = planConsolidationPairs(mergePool, Math.max(1, maxPairsPerRound), {
        stableBundleIndex,
      }).filter(([a, b]) => a.amount + b.amount > perMergeFee)
    }
    if (pairs.length === 0) break
    const consumed = new Set<OwnedNote>()
    const created: OwnedNote[] = []
    for (const [a, b] of pairs) {
      const mergedAmt = a.amount + b.amount - perMergeFee
      if (mergedAmt <= 0n) continue
      consumed.add(a)
      consumed.add(b)
      syntheticIdx += 1
      created.push({
        ...a,
        amount: mergedAmt,
        bundleIndex: BigInt(1_000_000_000 + syntheticIdx),
        slotInBundle: 0,
      })
    }
    if (created.length === 0) break
    curNotes = [...curNotes.filter((n) => !consumed.has(n)), ...created]
  }
  // Fallback: if exact `targetAmount` exceeds post-merge max pair (e.g., 2-output fee pushed
  // target above post-merge net while 1-output zero-change fits post-merge net), return the
  // largest 2-note post-merge pair with `covered: false` so callers distinguish unfundable inputs
  // from 2-output -> 1-output zero-change reconciliation.
  if (curNotes.length >= 2) {
    if (preferredNote) {
      const others = curNotes
        .filter((n) => n !== preferredNote)
        .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
      if (others.length > 0) {
        return {
          selectedTotal: preferredNote.amount + others[0]!.amount,
          selectedCount: 2,
          postMergeNotes: curNotes,
          covered: false,
        }
      }
    } else {
      const desc = [...curNotes].sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
      return {
        selectedTotal: desc[0]!.amount + desc[1]!.amount,
        selectedCount: 2,
        postMergeNotes: curNotes,
        covered: false,
      }
    }
  }
  return null
}

export interface InputSideExecSelection<TSelection = unknown> {
  totalIn: bigint
  omitNf1: boolean
  selection?: TSelection
}

export interface ConvergedInputSideExecQuote<TQuote, TSelection = unknown> {
  quote: TQuote
  fee: bigint
  outputCount: 1 | 2
  omitNf1: boolean
  totalIn: bigint
  selection?: TSelection
}

export type ConvergeInputSideExecOutcome<TQuote, TSelection = unknown> =
  | { status: 'ok'; result: ConvergedInputSideExecQuote<TQuote, TSelection> }
  | {
      status: 'insufficient'
      lastQuote?: TQuote
      lastFee?: bigint
      lastOutputCount?: 1 | 2
      lastOmitNf1?: boolean
    }
  | {
      status: 'error'
      error: unknown
      lastQuote?: TQuote
      lastFee?: bigint
      lastOutputCount?: 1 | 2
      lastOmitNf1?: boolean
    }
  | { status: 'aborted' }

/** Shared gateway `AMOUNT_TOO_SMALL` / `maxFeeBps` rejection detector across Max, Preview, and Submit. */
export function isAmountTooSmallGatewayError(err: unknown): boolean {
  return (
    (err instanceof AudrenGatewayError &&
      (err.code === 'AMOUNT_TOO_SMALL' ||
        (err.status === 400 && /too small|maxFeeBps|fee cap/i.test(err.message)))) ||
    (typeof err === 'object' &&
      err !== null &&
      (err as { code?: unknown }).code === 'AMOUNT_TOO_SMALL')
  )
}

/**
 * Shared 15% wallet safety-ceiling & output-coverage guard matching `handleShieldedSwap` and
 * `handleKaminoDefiExec` verbatim so previews NEVER approve or start paid consolidation for a
 * fee that submission will reject (Codex R32 #3).
 */
export function checkExecFeeSafetyCeiling(params: {
  relayerFee: bigint
  feeOnOutput: boolean
  amountIn: bigint
  grossMinOut: bigint
}): 'ok' | 'exceeds_output' | 'exceeds_15pct' {
  const { relayerFee, feeOnOutput, amountIn, grossMinOut } = params
  if (relayerFee <= 0n) return 'ok'
  if (feeOnOutput && grossMinOut <= relayerFee) return 'exceeds_output'
  const feeDenom = feeOnOutput ? grossMinOut : amountIn
  if (feeDenom <= 0n || relayerFee * 100n > feeDenom * 15n) return 'exceeds_15pct'
  return 'ok'
}

/**
 * Deterministic fingerprint of a wallet's spendable note set (including each note's stability
 * relative to `stableBundleIndex`), used to invalidate Swap/Kamino fee previews and consolidation
 * targets synchronously whenever incoming/spent notes change (Codex R32 #4).
 */
export function buildNotesFingerprint(
  notes: readonly OwnedNote[],
  stableBundleIndex?: bigint | null,
): string {
  if (notes.length === 0) return '0'
  const entries = notes
    .map((n) => {
      const isStable =
        stableBundleIndex !== undefined &&
        stableBundleIndex !== null &&
        n.bundleIndex < stableBundleIndex
          ? 1
          : 0
      return `${n.bundleIndex.toString()}.${n.slotInBundle}:${n.amount.toString()}:${isStable}`
    })
    .sort()
  return `${notes.length}:${entries.join(',')}`
}

/**
 * Multi-aggregator intermediate-mint extractor matching `packages/sdk/src/aggregators.ts`
 * (`collectCandidateIntermediateMints`) across Jupiter (`routePlan`), Titan (`route.steps` /
 * `route.instructions`), OKX (`routerResult.dexRouterList`), DFlow, Bedrock, and bloXroute.
 * Also reports `hasExplicitRoute` so known direct routes never add a phantom WSOL fallback ATA
 * (Codex R33 #4).
 */
export function extractSwapRouteIntermediateMints(params: {
  inMint: string
  outMint: string
  routePlan?: readonly unknown[]
  rawQuote?: unknown
  isValidPubkey: (s: string) => boolean
}): { intermediateMints: string[]; hasExplicitRoute: boolean } {
  const { inMint, outMint, routePlan, rawQuote, isValidPubkey } = params
  const mints = new Set<string>()
  let hasExplicitRoute = false

  const addMint = (v: unknown) => {
    if (typeof v === 'string' && isValidPubkey(v) && v !== inMint && v !== outMint) {
      mints.add(v)
    }
  }
  const rawRec =
    rawQuote && typeof rawQuote === 'object' && !Array.isArray(rawQuote)
      ? (rawQuote as Record<string, unknown>)
      : null
  const routeStepsSynthetic = rawRec?.routeStepsSynthetic === true
  const hasExplicitPrebuiltIntermediates = Array.isArray(rawRec?.intermediateMints)
  if (hasExplicitPrebuiltIntermediates) {
    // Codex R34 #4: Prebuilt SDK adapters (Titan, OKX, bloXroute) run `discoverIntermediateEscrowAtas`
    // directly on the actual swap instruction at quote time and publish authoritative `intermediateMints`.
    hasExplicitRoute = true
    for (const m of rawRec!.intermediateMints as unknown[]) addMint(m)
  }

  const walk = (node: unknown, depth: number, countAsExplicit: boolean) => {
    if (depth > 10 || !node || typeof node !== 'object') return
    if (Array.isArray(node)) {
      if (node.length > 0 && countAsExplicit) hasExplicitRoute = true
      for (const item of node) walk(item, depth + 1, countAsExplicit)
      return
    }
    const rec = node as Record<string, unknown>
    addMint(rec.inputMint)
    addMint(rec.outputMint)
    addMint(rec.inMint)
    addMint(rec.outMint)
    addMint(rec.fromTokenAddress)
    addMint(rec.toTokenAddress)
    addMint(rec.tokenContractAddress)
    if (rec.swapInfo) {
      if (countAsExplicit) hasExplicitRoute = true
      walk(rec.swapInfo, depth + 1, countAsExplicit)
    }
    if (rec.routePlan) walk(rec.routePlan, depth + 1, countAsExplicit)
    if (rec.route) walk(rec.route, depth + 1, countAsExplicit)
    if (rec.routerResult) walk(rec.routerResult, depth + 1, countAsExplicit)
    if (rec.steps) walk(rec.steps, depth + 1, true)
    if (rec.routeSteps) walk(rec.routeSteps, depth + 1, true)
    if (rec.legs) walk(rec.legs, depth + 1, true)
    if (rec.dexRouterList) walk(rec.dexRouterList, depth + 1, true)
    if (rec.subRouterList) walk(rec.subRouterList, depth + 1, true)
    if (rec.fromToken) walk(rec.fromToken, depth + 1, countAsExplicit)
    if (rec.toToken) walk(rec.toToken, depth + 1, countAsExplicit)
  }

  // Codex R34 #4: Detect raw prebuilt quotes lacking real step arrays (e.g. Titan `route.instructions`
  // with omitted `steps`, bloXroute with empty `routeSteps`, or OKX with empty `dexRouterList`) so a
  // synthesized 1-leg `routePlan` fallback never masks missing WSOL intermediates when `intermediateMints`
  // was not already populated by the SDK adapter.
  const rawRouteObj =
    rawRec?.route && typeof rawRec.route === 'object' && !Array.isArray(rawRec.route)
      ? (rawRec.route as Record<string, unknown>)
      : null
  const rawRouterResult =
    rawRec?.routerResult &&
    typeof rawRec.routerResult === 'object' &&
    !Array.isArray(rawRec.routerResult)
      ? (rawRec.routerResult as Record<string, unknown>)
      : null
  const lacksRealPrebuiltSteps =
    !hasExplicitPrebuiltIntermediates &&
    (routeStepsSynthetic ||
      (rawRouteObj !== null &&
        Array.isArray(rawRouteObj.instructions) &&
        (!Array.isArray(rawRouteObj.steps) || rawRouteObj.steps.length === 0)) ||
      (rawRec !== null &&
        rawRec.swapInstruction !== undefined &&
        (!Array.isArray(rawRec.routeSteps) || rawRec.routeSteps.length === 0)) ||
      (rawRouterResult !== null &&
        (!Array.isArray(rawRouterResult.dexRouterList) ||
          rawRouterResult.dexRouterList.length === 0)))

  if (Array.isArray(routePlan) && routePlan.length > 0) {
    walk(routePlan, 0, !lacksRealPrebuiltSteps)
  }
  if (rawRec) {
    walk(rawRec, 0, !lacksRealPrebuiltSteps)
  }
  return { intermediateMints: Array.from(mints), hasExplicitRoute }
}

/**
 * Canonical input-side ExecViaEscrow fee-quote convergence engine shared by Swap Max, Kamino Max,
 * Swap Fee Preview, Kamino Fee Preview, Swap Submit, and Kamino Submit (Codex R31 #1-#3, R32 #2).
 *
 * Guarantees identical state transitions across all 6 callers:
 * - Zero-change 1-output reconciliation against current `totalIn` OR expanded `selectForNeed(amount + f1)`
 *   across BOTH `omitNf1 = true` and `omitNf1 = false` when economy mode is enabled, including
 *   checking cheaper 1-output zero-change alternatives BEFORE expanding to 2-output change spends.
 * - 4-entry per-`(outputCount, omitNf1)` quote cache so convergence performs at most 4 quotes.
 * - 4-pass input expansion & re-quote convergence loop with `AMOUNT_TOO_SMALL` 2->1 zero-change rescue
 *   on BOTH initial quotes AND post-expansion re-quotes.
 * - Strict post-loop invariant: `totalIn >= amount + fee`, `!(outputCount === 1 && totalIn > amount + fee)`,
 *   and `omitNf1 === curSelOmit`.
 */
export async function convergeInputSideExecFeeQuote<TQuote, TSelection = unknown>(params: {
  amount: bigint
  maxBudget?: bigint
  /** When `true`, economy mode allows `omitNf1 = true` (1-nullifier) spends; `false` disables probing `omitNf1 = true`. */
  allowOmitNf1?: boolean
  selectForNeed: (
    need: bigint,
  ) =>
    | Promise<InputSideExecSelection<TSelection> | null>
    | InputSideExecSelection<TSelection>
    | null
  quoteOnce: (outputCount: 1 | 2, omitNf1: boolean) => Promise<TQuote>
  parseFee: (q: TQuote) => bigint
  isActive: () => boolean
  isRetryableTwoOutError?: (err: unknown) => boolean
  onQuoteFetched?: (q: TQuote, outputCount: 1 | 2, omitNf1: boolean) => void
}): Promise<ConvergeInputSideExecOutcome<TQuote, TSelection>> {
  const {
    amount,
    maxBudget,
    allowOmitNf1,
    selectForNeed,
    quoteOnce,
    parseFee,
    isActive,
    isRetryableTwoOutError = isAmountTooSmallGatewayError,
    onQuoteFetched,
  } = params

  if (amount <= 0n || (maxBudget !== undefined && amount > maxBudget)) {
    return { status: 'insufficient' }
  }
  const initSel = await selectForNeed(amount)
  if (!isActive()) return { status: 'aborted' }
  if (!initSel || initSel.totalIn < amount) {
    return { status: 'insufficient' }
  }

  let totalIn = initSel.totalIn
  let curSel = initSel.selection
  let curSelOmit = initSel.omitNf1
  let curOmit = curSelOmit
  let curOut: 1 | 2 = totalIn > amount ? 2 : 1
  let curQuote: TQuote | undefined
  let curFee = 0n
  let lastQuote: TQuote | undefined
  let lastFee: bigint | undefined
  let lastOutputCount: 1 | 2 | undefined
  let lastOmitNf1: boolean | undefined

  // At most 4 distinct (outputCount, omitNf1) pairs exist for a fixed `amount`.
  const qCache = new Map<string, { ok: true; q: TQuote; fee: bigint } | { ok: false; err: unknown }>()

  const fetchQ = async (outCnt: 1 | 2, omitNf1: boolean): Promise<{ q: TQuote; fee: bigint } | null> => {
    const key = `${outCnt}|${omitNf1 ? 1 : 0}`
    const cached = qCache.get(key)
    if (cached) {
      if (!isActive()) return null
      if (!cached.ok) throw cached.err
      return { q: cached.q, fee: cached.fee }
    }
    try {
      const q = await quoteOnce(outCnt, omitNf1)
      if (!isActive()) return null
      const fee = parseFee(q)
      qCache.set(key, { ok: true, q, fee })
      lastQuote = q
      lastFee = fee
      lastOutputCount = outCnt
      lastOmitNf1 = omitNf1
      onQuoteFetched?.(q, outCnt, omitNf1)
      return { q, fee }
    } catch (err) {
      if (isActive()) qCache.set(key, { ok: false, err })
      throw err
    }
  }

  const insufficient = (): ConvergeInputSideExecOutcome<TQuote, TSelection> => ({
    status: 'insufficient',
    lastQuote,
    lastFee,
    lastOutputCount,
    lastOmitNf1,
  })

  const tryOneOutForOmit = async (
    omit: boolean,
    allowExpand: boolean,
    maxAcceptedFee?: bigint,
    hintExp?: InputSideExecSelection<TSelection> | null,
  ): Promise<{ matched: boolean; exp?: InputSideExecSelection<TSelection> | null; threw?: boolean }> => {
    let q1: { q: TQuote; fee: bigint } | null
    try {
      q1 = await fetchQ(1, omit)
    } catch {
      return { matched: false, threw: true }
    }
    if (!q1) return { matched: false }
    if (maxAcceptedFee !== undefined && q1.fee > maxAcceptedFee) {
      return { matched: false }
    }
    const need1 = amount + q1.fee
    if (maxBudget !== undefined && need1 > maxBudget) {
      return { matched: false }
    }
    // Codex R34 #2: A 1-note selection (`selOmit === true`) can validly execute as `omit === false`
    // (1 real note + 1 dummy nullifier, matching default privacy mode), whereas a 2-note selection
    // (`selOmit === false`) can NEVER run as `omit === true`. Accepting `!omit || selOmit` lets
    // `[202_789_975, 110M, 92_789_975]` settle at exact `1-out / omitNf1=false` fee `2_789_975`
    // instead of failing `AMOUNT_TOO_SMALL` or overpaying `2-out` `3_834_569`.
    const canRunWithOmit = (selOmit: boolean) => !omit || selOmit
    if (totalIn === need1 && canRunWithOmit(curSelOmit)) {
      curSelOmit = omit
      curOmit = omit
      curQuote = q1.q
      curFee = q1.fee
      curOut = 1
      return { matched: true }
    }
    if (!allowExpand) return { matched: false }
    if (hintExp && hintExp.totalIn === need1 && canRunWithOmit(hintExp.omitNf1)) {
      totalIn = hintExp.totalIn
      curSel = hintExp.selection
      curSelOmit = omit
      curOmit = omit
      curQuote = q1.q
      curFee = q1.fee
      curOut = 1
      return { matched: true }
    }
    const exp1 = await selectForNeed(need1)
    if (!isActive() || !exp1) return { matched: false, exp: null }
    if (exp1.totalIn === need1 && canRunWithOmit(exp1.omitNf1)) {
      totalIn = exp1.totalIn
      curSel = exp1.selection
      curSelOmit = omit
      curOmit = omit
      curQuote = q1.q
      curFee = q1.fee
      curOut = 1
      return { matched: true, exp: exp1 }
    }
    return { matched: false, exp: exp1 }
  }

  const tryZeroChangeOneOutput = async (
    allowExpand: boolean,
    maxAcceptedFee?: bigint,
  ): Promise<boolean> => {
    if (!allowExpand) {
      const r = await tryOneOutForOmit(curSelOmit, false, maxAcceptedFee)
      return r.matched
    }
    if (allowOmitNf1 === false) {
      const r = await tryOneOutForOmit(false, true, maxAcceptedFee)
      return r.matched
    }
    // Try cheaper 1-nullifier (`omitNf1 = true`) first when economy mode is known enabled;
    // otherwise try `curOmit` first and fall back to `!curOmit` whenever economy expansion can
    // hit an exact zero-change 2-note or 1-note spend (Codex R31 #2, Codex R32 #2a/#2b).
    const firstOmit = allowOmitNf1 === true ? true : curOmit
    const firstRes = await tryOneOutForOmit(firstOmit, true, maxAcceptedFee)
    if (!isActive()) return false
    if (firstRes.matched) return true

    const shouldTryAlt =
      allowOmitNf1 === true ||
      firstOmit === true ||
      firstRes.exp?.omitNf1 === true ||
      firstRes.threw === true
    if (shouldTryAlt) {
      const secondRes = await tryOneOutForOmit(!firstOmit, true, maxAcceptedFee, firstRes.exp)
      if (!isActive()) return false
      if (secondRes.matched) return true
    }
    return false
  }

  try {
    const first = await fetchQ(curOut, curOmit)
    if (!first) return { status: 'aborted' }
    curQuote = first.q
    curFee = first.fee
  } catch (firstErr) {
    if (!isActive()) return { status: 'aborted' }
    if (
      (curOut === 2 || (curOut === 1 && !curOmit && allowOmitNf1 !== false)) &&
      isRetryableTwoOutError(firstErr)
    ) {
      const rescued = await tryZeroChangeOneOutput(true)
      if (!isActive()) return { status: 'aborted' }
      if (!rescued) {
        return { status: 'error', error: firstErr, lastQuote, lastFee, lastOutputCount, lastOmitNf1 }
      }
    } else {
      return { status: 'error', error: firstErr, lastQuote, lastFee, lastOutputCount, lastOmitNf1 }
    }
  }

  if (curOut === 2) {
    if (allowOmitNf1 === true && totalIn >= amount + curFee) {
      // Economy mode (Codex R33 #3 + Codex R34 #3): Check whether a strictly cheaper exact
      // 1-output zero-change selection exists (1-note or 2-note) BOTH when `totalIn > amount + curFee`
      // AND at exact equality `totalIn === amount + curFee` (e.g. `[203_407_201, 110M, 92_789_975]`).
      await tryZeroChangeOneOutput(true, curFee)
      if (!isActive()) return { status: 'aborted' }
    }
    if (curOut === 2 && totalIn <= amount + curFee) {
      await tryZeroChangeOneOutput(false)
      if (!isActive()) return { status: 'aborted' }
    }
  }

  for (let pass = 0; pass < 4; pass++) {
    const needed = amount + curFee
    if (totalIn < needed) {
      // Codex R32 #2b: Before expanding to a higher-fee 2-output spend (e.g. `[201M, 202.362608M]`
      // at `200M`), check whether an exact zero-change 1-output selection exists at fee <= `curFee`.
      const cheaperOneOut = await tryZeroChangeOneOutput(true, curFee)
      if (!isActive()) return { status: 'aborted' }
      if (cheaperOneOut) break

      if (maxBudget !== undefined && needed > maxBudget) {
        const rescued = await tryZeroChangeOneOutput(true)
        if (!isActive()) return { status: 'aborted' }
        if (rescued) break
        return insufficient()
      }
      const exp = await selectForNeed(needed)
      if (!isActive()) return { status: 'aborted' }
      if (!exp || exp.totalIn < needed) {
        const rescued = await tryZeroChangeOneOutput(true)
        if (!isActive()) return { status: 'aborted' }
        if (rescued) break
        return insufficient()
      }
      totalIn = exp.totalIn
      curSel = exp.selection
      curSelOmit = exp.omitNf1
    }

    const nextOmit = curSelOmit
    const nextOut: 1 | 2 = totalIn > amount + curFee ? 2 : 1
    if (nextOmit === curOmit && nextOut <= curOut) {
      if (curOut === 2 && allowOmitNf1 === true && totalIn >= amount + curFee) {
        await tryZeroChangeOneOutput(true, curFee)
        if (!isActive()) return { status: 'aborted' }
      }
      if (curOut === 2 && nextOut < curOut && totalIn <= amount + curFee) {
        await tryZeroChangeOneOutput(false)
        if (!isActive()) return { status: 'aborted' }
      }
      if (totalIn >= amount + curFee) break
    }

    curOmit = nextOmit
    curOut = nextOut
    try {
      const nextQ = await fetchQ(curOut, curOmit)
      if (!nextQ) return { status: 'aborted' }
      curQuote = nextQ.q
      curFee = nextQ.fee
    } catch (nextErr) {
      if (!isActive()) return { status: 'aborted' }
      // Codex R31 #3: When a post-expansion re-quote fails (e.g. AMOUNT_TOO_SMALL under maxFeeBps),
      // reconcile against 1-output zero-change (including economy 1-note rescue) before propagating.
      if (
        (curOut === 2 || (curOut === 1 && !curOmit && allowOmitNf1 !== false)) &&
        isRetryableTwoOutError(nextErr)
      ) {
        const rescued = await tryZeroChangeOneOutput(true)
        if (!isActive()) return { status: 'aborted' }
        if (rescued) break
      }
      return { status: 'error', error: nextErr, lastQuote, lastFee, lastOutputCount, lastOmitNf1 }
    }
  }

  const finalNeeded = amount + curFee
  if (
    curQuote === undefined ||
    totalIn < finalNeeded ||
    (curOut === 1 && totalIn > finalNeeded) ||
    curOmit !== curSelOmit ||
    (maxBudget !== undefined && finalNeeded > maxBudget)
  ) {
    return insufficient()
  }
  return {
    status: 'ok',
    result: {
      quote: curQuote,
      fee: curFee,
      outputCount: curOut,
      omitNf1: curOmit,
      totalIn,
      selection: curSel,
    },
  }
}

export interface ExecMaxBudgetSpec {
  budget: bigint
  omitNf1: boolean
  selectedTotalFor: (spendPlusFee: bigint) => bigint
  omitNf1For: (spendPlusFee: bigint) => boolean
  /**
   * Optional strict lower bound on `spend + fee` (e.g., `kaminoMaxPair` for a merged Kamino budget)
   * so a merged budget never accepts an amount that submission would route directly without merging.
   */
  minSpendPlusFee?: bigint
  /**
   * Optional exact distinct achievable 1-note and 2-note totals `<= budget` sorted descending.
   */
  achievableTotals?: readonly bigint[]
  /**
   * Required exact finder returning the largest integer `c` with `floorExclusive < c <= upperCand`
   * whose actual note selection retains positive change (`selectedTotalFor(c) > c`), or `0n` if
   * none exists. Use `createExactPositiveChangeFinder(notes, opts)` for `OwnedNote[]` wallets,
   * `createConstantBudgetPositiveChangeFinder(budget)` for constant/merged budgets, or
   * `createExactPositiveChangeFinderFromTotals(exactTotals, maxCoverable)` for sorted exact sets.
   */
  findPositiveChangeBelow: (upperCand: bigint, floorExclusive: bigint) => bigint
}

// Codex R16 #1-#6 + R17 #1/#5: Unified exact ExecViaEscrow Max solver shared by Swap Max and Kamino Max.
// NEVER accepts an unverified extrapolated candidate: every returned amount > 0n is backed by a live
// quote at its exact `(amount, outputCount, omitNf1)` verifying budget, note selection, and the 15% cap.
// When a flat-floor probe hides a flat toll and live verification sees a higher fee, it re-solves
// from the revealing live quote (both paid and hybrid-sponsored) and live-verifies the refined result.
export async function solveExecMaxAcrossBudgets(params: {
  client: AudrenGatewayClient
  cluster: 'mainnet' | 'devnet'
  mint: string
  feeModel: string | null | undefined
  missingAtaCount: number
  extraAtaMints: string[]
  targetProgramId?: string
  pinnedRelayer?: string
  economyMode?: boolean
  budgets: ExecMaxBudgetSpec[]
  isCurrent: () => boolean
  onHydrateQuote?: (fq: Awaited<ReturnType<AudrenGatewayClient['getFeeQuote']>>) => void
}): Promise<{
  bestAmt: bigint
  feeMintMismatch: boolean
  sawAmountTooSmall: boolean
}> {
  const isAmountTooSmallErr = isAmountTooSmallGatewayError

  const isOptionalZeroFeeQuoteNotFound = (err: unknown): boolean => {
    if (params.feeModel !== 'free' && params.feeModel !== 'offchain') return false
    if (err instanceof AudrenGatewayError) {
      return err.status === 404 || err.code === 'NOT_FOUND'
    }
    if (typeof err === 'object' && err !== null) {
      const e = err as { status?: unknown; code?: unknown }
      return e.status === 404 || e.code === 'NOT_FOUND'
    }
    return false
  }

  const callQuote = async (
    amount: bigint | undefined,
    outputCount: 1 | 2,
    omitNf1: boolean,
  ): Promise<Awaited<ReturnType<AudrenGatewayClient['getFeeQuote']>>> => {
    try {
      return await params.client.getFeeQuote({
        cluster: params.cluster,
        op: 'exec_escrow',
        mint: params.mint,
        ...(amount !== undefined ? { amount: amount.toString() } : {}),
        feeOnOutput: false,
        outputCount,
        omitNf1,
        ...(params.missingAtaCount > 0
          ? { missingAtaCount: params.missingAtaCount, extraAtaMints: params.extraAtaMints }
          : {}),
        ...(params.targetProgramId ? { targetProgramId: params.targetProgramId } : {}),
        ...(params.pinnedRelayer ? { relayerPubkey: params.pinnedRelayer } : {}),
      })
    } catch (err) {
      // Codex R25 #3: Mirror Swap/Kamino submission (`gateway-v1.md:48`): `/v1/fee-quote` is
      // optional on `free` and `offchain` gateways; a 404/`NOT_FOUND` means zero on-chain fee.
      if (isOptionalZeroFeeQuoteNotFound(err)) {
        return {
          billingMode: 'sponsored',
          feeMint: params.mint,
          relayerFee: '0',
          minFlatFeeUnits: '0',
          feeBps: 0,
          maxFeeBps: null,
          reason: 'Zero-fee gateway (optional /v1/fee-quote not enabled).',
        } as unknown as Awaited<ReturnType<AudrenGatewayClient['getFeeQuote']>>
      }
      throw err
    }
  }

  let sawAmountTooSmall = false
  const fetchTariff = async (
    probeAmt: bigint,
    outputCount: 1 | 2,
    omitNf1: boolean,
  ): Promise<{
    fq: Awaited<ReturnType<AudrenGatewayClient['getFeeQuote']>>
    quotedAmt: bigint
    usedFallback: boolean
  } | null> => {
    try {
      const fq = await callQuote(probeAmt, outputCount, omitNf1)
      return { fq, quotedAmt: probeAmt, usedFallback: false }
    } catch (err) {
      if (!params.isCurrent()) return null
      if (!isAmountTooSmallErr(err)) throw err
      sawAmountTooSmall = true
      // Codex R17 #5: Never multiply `probeAmt * 10n` past U64_MAX; probe strictly within u64.
      const fallbackAmounts: Array<bigint | undefined> = [
        1_000_000_000_000n,
        1_000_000_000_000_000_000n,
        U64_MAX,
        undefined,
      ].filter((candRef) => candRef === undefined || (candRef > probeAmt && candRef <= U64_MAX))
      for (const candRef of fallbackAmounts) {
        try {
          const fq = await callQuote(candRef, outputCount, omitNf1)
          return { fq, quotedAmt: candRef ?? 0n, usedFallback: true }
        } catch (refErr) {
          if (!params.isCurrent()) return null
          if (!isAmountTooSmallErr(refErr)) throw refErr
        }
      }
      return null
    }
  }

  type LiveVerifyOutcome = {
    ok: boolean
    revealingFq?: Awaited<ReturnType<AudrenGatewayClient['getFeeQuote']>>
    revealingOut?: 1 | 2
    revealingOmit?: boolean
  }

  const verifyExactCandidate = async (
    cand: bigint,
    b: ExecMaxBudgetSpec,
  ): Promise<LiveVerifyOutcome> => {
    if (cand <= 0n || cand > b.budget || cand > U64_MAX) return { ok: false }
    let lastRevealing: LiveVerifyOutcome = { ok: false }
    const out = await convergeInputSideExecFeeQuote({
      amount: cand,
      maxBudget: b.budget,
      allowOmitNf1: params.economyMode,
      selectForNeed: (need) => {
        const totalIn = b.selectedTotalFor(need)
        if (totalIn < need) return null
        return { totalIn, omitNf1: b.omitNf1For(need) }
      },
      quoteOnce: (outCnt, omitNf1) => callQuote(cand, outCnt, omitNf1),
      parseFee: (fq) =>
        fq.billingMode === 'sponsored' ? 0n : (parseBigIntSafe(fq.relayerFee || '0') ?? 0n),
      isActive: params.isCurrent,
      isRetryableTwoOutError: isAmountTooSmallErr,
      onQuoteFetched: (fq, outCnt, omitNf1) => {
        lastRevealing = { ok: false, revealingFq: fq, revealingOut: outCnt, revealingOmit: omitNf1 }
      },
    })
    if (out.status !== 'ok') {
      return out.status === 'aborted' ? { ok: false } : lastRevealing
    }
    const { fee } = out.result
    const finalTotalNeeded = cand + fee
    // Codex R18 #3: Merged budgets MUST strictly exceed `minSpendPlusFee` (direct pair cap),
    // otherwise submission executes directly without running consolidation.
    const meetsMinFloor = b.minSpendPlusFee === undefined || finalTotalNeeded > b.minSpendPlusFee
    const convergedOk =
      finalTotalNeeded <= b.budget &&
      fee * 100n <= cand * 15n &&
      meetsMinFloor
    return convergedOk ? { ok: true } : lastRevealing
  }

  let bestAmt = 0n
  let hydrated = false

  // Codex R25 #1 + R26 #1 + Claude/Codex R27 #1 + Codex R28 #1: Delegate directly to the budget's
  // exact `findPositiveChangeBelow` oracle (zero finite step caps or heuristic skips) and verify
  // the returned candidate against `b.selectedTotalFor(cand) > cand`.
  const findLargestPositiveChangeBelow = (
    b: ExecMaxBudgetSpec,
    upperCand: bigint,
    floorExclusive: bigint,
  ): bigint => {
    const hi = upperCand > U64_MAX ? U64_MAX : upperCand
    if (hi <= floorExclusive) return 0n
    const exactCand = b.findPositiveChangeBelow(hi, floorExclusive)
    if (exactCand > floorExclusive && exactCand <= hi && b.selectedTotalFor(exactCand) > exactCand) {
      return exactCand
    }
    return 0n
  }

  // Codex R17 #1 + R18 #1/#2/#5: Verify any extrapolated candidate live; clamp to U64_MAX; if a
  // flat-floor probe hid a flat toll, re-solve from the revealing live quote and live-verify that too!
  const verifyAndCommitCandidate = async (
    rawCand: bigint,
    b: ExecMaxBudgetSpec,
    twoOutBudget: bigint,
    allowRefine = true,
  ): Promise<void> => {
    const cand = rawCand > U64_MAX ? U64_MAX : rawCand
    if (cand <= bestAmt || cand > b.budget) return
    const v = await verifyExactCandidate(cand, b)
    if (!params.isCurrent()) return
    if (v.ok) {
      if (cand > bestAmt) bestAmt = cand
      return
    }
    if (!allowRefine || !v.revealingFq) return
    const capBudget = v.revealingOut === 2 ? twoOutBudget : b.budget
    const refinedPaid = solveInputSideMaxDetailedFromQuote(
      capBudget,
      cand,
      v.revealingFq,
      params.mint,
      true,
    )
    const refinedPaidCand = refinedPaid.amount > U64_MAX ? U64_MAX : refinedPaid.amount
    if (refinedPaidCand > bestAmt && refinedPaidCand !== cand) {
      await verifyAndCommitCandidate(refinedPaidCand, b, twoOutBudget, false)
    }
    if (params.feeModel === 'hybrid' || bestAmt === 0n) {
      const refinedSp = solveMaxSponsoredInputFromQuote(
        cand < capBudget ? cand : capBudget,
        cand,
        v.revealingFq,
        params.mint,
      )
      const refinedSpCand = refinedSp > U64_MAX ? U64_MAX : refinedSp
      if (refinedSpCand > bestAmt && refinedSpCand !== cand) {
        await verifyAndCommitCandidate(refinedSpCand, b, twoOutBudget, false)
        if (b.selectedTotalFor(refinedSpCand) === refinedSpCand && refinedSpCand > bestAmt + 1n) {
          const refPosChange = findLargestPositiveChangeBelow(b, refinedSpCand - 1n, bestAmt)
          if (refPosChange > bestAmt) {
            await verifyAndCommitCandidate(refPosChange, b, twoOutBudget, false)
          }
        }
      }
    }
  }

  for (const b of params.budgets) {
    if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
    const maxSpendForBudget = b.budget > U64_MAX ? U64_MAX : b.budget
    if (b.budget <= 0n || maxSpendForBudget <= bestAmt) continue

    const twoOutBudget =
      b.selectedTotalFor(b.budget) === b.budget && b.budget > 1n ? b.budget - 1n : b.budget
    const probe1Amt = maxSpendForBudget

    // 1) Evaluate 1-output (exact zero-change) against `b.budget`
    const t1 = await fetchTariff(probe1Amt, 1, b.omitNf1)
    if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
    if (t1) {
      if (!hydrated) {
        hydrated = true
        if (t1.fq.feeMint && t1.fq.feeMint !== params.mint) {
          return { bestAmt: maxSpendForBudget, feeMintMismatch: true, sawAmountTooSmall: false }
        }
        params.onHydrateQuote?.(t1.fq)
      }
      if (
        t1.fq.billingMode === 'sponsored' &&
        !t1.usedFallback &&
        b.selectedTotalFor(probe1Amt) === probe1Amt &&
        (b.minSpendPlusFee === undefined || probe1Amt > b.minSpendPlusFee)
      ) {
        if (probe1Amt > bestAmt) bestAmt = probe1Amt
        continue
      }
      const solved1 = solveInputSideMaxDetailedFromQuote(
        b.budget,
        t1.quotedAmt,
        t1.fq,
        params.mint,
        true,
      )
      const cand1 = solved1.amount > U64_MAX ? U64_MAX : solved1.amount
      // Codex R19 #1: Do not require `selectedTotal === b.budget` — a slightly smaller valid pair
      // (e.g. `b.budget - 1`) can satisfy exact zero-change (`selectedTotal === cand1 + fee1`).
      // `verifyAndCommitCandidate` live-verifies exact note selection, `omitNf1`, and `outputCount`.
      if (cand1 > bestAmt && solved1.amount + solved1.fee <= b.budget) {
        await verifyAndCommitCandidate(cand1, b, twoOutBudget, true)
      }
    }

    // 2) Evaluate 2-output strictly capped at `twoOutBudget = b.budget - 1` so a 2-output quote
    //    can NEVER return a zero-change 1-output spend.
    const maxTwoOutSpend = twoOutBudget > U64_MAX ? U64_MAX : twoOutBudget
    if (twoOutBudget <= 0n || maxTwoOutSpend <= bestAmt) continue

    const twoOutOmit = b.omitNf1For(twoOutBudget)
    const probe2Amt = maxTwoOutSpend
    const t2 = await fetchTariff(probe2Amt, 2, twoOutOmit)
    if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
    if (t2) {
      if (!hydrated) {
        hydrated = true
        if (t2.fq.feeMint && t2.fq.feeMint !== params.mint) {
          return { bestAmt: maxSpendForBudget, feeMintMismatch: true, sawAmountTooSmall: false }
        }
        params.onHydrateQuote?.(t2.fq)
      }

      if (
        t2.fq.billingMode === 'sponsored' &&
        !t2.usedFallback &&
        (b.minSpendPlusFee === undefined || probe2Amt > b.minSpendPlusFee)
      ) {
        if (b.selectedTotalFor(probe2Amt) > probe2Amt) {
          if (probe2Amt > bestAmt) bestAmt = probe2Amt
          continue
        }
        // Codex R25 #1: `probe2Amt` itself matched an exact note/pair total (0 change -> 1-output),
        // so probe the largest `c < probe2Amt` with positive change (`selectedTotalFor(c) > c`),
        // which triggers 2-output hybrid micro-sponsorship at zero fee.
        const posChangeSponsored = findLargestPositiveChangeBelow(b, probe2Amt - 1n, bestAmt)
        if (posChangeSponsored > bestAmt) {
          await verifyAndCommitCandidate(posChangeSponsored, b, twoOutBudget, true)
        }
      }

      // 2a) Paid 2-output max <= min(twoOutBudget, U64_MAX) (live-verified + refined if flat-floor hid toll)
      const solved2 = solveInputSideMaxDetailedFromQuote(
        twoOutBudget,
        t2.quotedAmt,
        t2.fq,
        params.mint,
        true,
      )
      const cand2 = solved2.amount > U64_MAX ? U64_MAX : solved2.amount
      if (cand2 > bestAmt && cand2 <= twoOutBudget) {
        const total2 = cand2 + solved2.fee
        // Codex R19 #1: Route directly through `verifyAndCommitCandidate` without discarding exact
        // zero-change pairs (`sel2 === total2`) or expanded-input selections.
        if (total2 <= b.budget) {
          await verifyAndCommitCandidate(cand2, b, twoOutBudget, true)
        }
      }

      // 2b) Hybrid micro-subsidized candidate <= min(twoOutBudget, U64_MAX) (and 1-output <= min(b.budget, U64_MAX))
      if (params.feeModel === 'hybrid' || bestAmt === 0n) {
        const rawSp2 = solveMaxSponsoredInputFromQuote(
          twoOutBudget,
          t2.quotedAmt,
          t2.fq,
          params.mint,
        )
        const spCand2 = rawSp2 > U64_MAX ? U64_MAX : rawSp2
        const rawSp1 = t1
          ? solveMaxSponsoredInputFromQuote(b.budget, t1.quotedAmt, t1.fq, params.mint)
          : 0n
        const spCand1 = rawSp1 > U64_MAX ? U64_MAX : rawSp1
        const spCandSet = new Set<bigint>()
        if (spCand2 > bestAmt) {
          spCandSet.add(spCand2)
          if (b.selectedTotalFor(spCand2) === spCand2 && spCand2 > bestAmt + 1n) {
            const pos2 = findLargestPositiveChangeBelow(b, spCand2 - 1n, bestAmt)
            if (pos2 > bestAmt) spCandSet.add(pos2)
          }
        }
        if (spCand1 > bestAmt) spCandSet.add(spCand1)
        const spCandidates = Array.from(spCandSet).sort((a, c) => (a > c ? -1 : a < c ? 1 : 0))
        for (const spCand of spCandidates) {
          if (spCand <= bestAmt) break
          // Codex R18 #2/#3: Always verify hybrid candidates through `verifyAndCommitCandidate` so
          // merged-budget floor checks, multi-input expansion, and paid-fallback refinements match submission.
          await verifyAndCommitCandidate(spCand, b, twoOutBudget, true)
        }
      }
    }

    // Codex R20 #4 + R21 #4/#5: When a smaller achievable note-pair/single-note total `< b.budget`
    // can fund an exact 1-output zero-change spend (including past >16 unsolvable larger pairs or
    // across non-monotone settlement-tier boundaries in `selectInputNotesForMint`), evaluate exact
    // zero-change candidates using pure integer arithmetic against `t1` (0 extra RPC calls unless a
    // candidate satisfies exact zero-change and beats `bestAmt`).
    if (t1 && b.budget > bestAmt + 1n) {
      const testedTotals = new Set<bigint>()
      let liveStepChecks = 0
      const MAX_LIVE_STEP_CHECKS = 8
      const tryExactZeroChangeTotal = async (stepTotal: bigint): Promise<boolean> => {
        if (
          stepTotal <= bestAmt ||
          stepTotal >= b.budget ||
          testedTotals.has(stepTotal) ||
          liveStepChecks >= MAX_LIVE_STEP_CHECKS
        ) {
          return false
        }
        if (b.minSpendPlusFee !== undefined && stepTotal <= b.minSpendPlusFee) {
          return false
        }
        testedTotals.add(stepTotal)
        const solvedStep = solveInputSideMaxDetailedFromQuote(
          stepTotal,
          t1.quotedAmt,
          t1.fq,
          params.mint,
          true,
        )
        const candStep = solvedStep.amount > U64_MAX ? U64_MAX : solvedStep.amount
        // Pure-arithmetic filter (0 RPC calls): only live-verify totals whose 1-output tariff
        // produces an exact zero-change match AND whose note selector actually reaches `stepTotal`
        // under submission's exact two-phase rule (Codex R23 #4 + R24 #1):
        // - Case A (`initialSel === stepTotal`): lands on `stepTotal` immediately (`totalIn === cand + fee1`).
        // - Case B (`initialSel === candStep`): starts at `outputCount = 1`, expands directly via `fee1`
        //   to `selectedTotalFor(stepTotal) === stepTotal`.
        // - Case C (`candStep < initialSel < stepTotal`): starts at `outputCount = 2`; submission only
        //   expands if `t2` accepts `candStep` AND `selectedTotalFor(candStep + fee2) === stepTotal`
        //   (if `t2` rejects `candStep`, submission never expands and fails unless `initialSel === stepTotal`).
        const initialSel = b.selectedTotalFor(candStep)
        let landsOnStepTotal = false
        if (initialSel === stepTotal) {
          landsOnStepTotal = true
        } else if (initialSel === candStep) {
          landsOnStepTotal = b.selectedTotalFor(stepTotal) === stepTotal
        } else if (initialSel > candStep && initialSel < stepTotal) {
          if (!t2) {
            landsOnStepTotal = b.selectedTotalFor(stepTotal) === stepTotal
          } else {
            const t2Eval = evaluateTariffForCandidate(candStep, t2.quotedAmt, t2.fq, params.mint, true)
            if (t2Eval.accepted) {
              const expandedNeed = candStep + t2Eval.fee
              const expandedSel =
                expandedNeed <= b.budget ? b.selectedTotalFor(expandedNeed) : 0n
              if (expandedNeed > b.budget || expandedSel < expandedNeed) {
                // Codex R30 #1: 2-output expansion fails -> falls back to 1-output zero-change `stepTotal`.
                landsOnStepTotal = b.selectedTotalFor(stepTotal) === stepTotal
              } else {
                landsOnStepTotal =
                  expandedNeed > initialSel &&
                  expandedNeed <= stepTotal &&
                  expandedSel === stepTotal
              }
            } else {
              landsOnStepTotal = b.selectedTotalFor(stepTotal) === stepTotal
            }
          }
        }
        if (
          candStep <= bestAmt ||
          solvedStep.amount + solvedStep.fee !== stepTotal ||
          !landsOnStepTotal
        ) {
          return false
        }
        liveStepChecks += 1
        await verifyAndCommitCandidate(candStep, b, twoOutBudget, true)
        return true
      }

      const runFallbackSearch = async () => {
        const knownTotals = new Set<bigint>([b.budget])
        const minTotal = b.selectedTotalFor(1n)
        if (minTotal > 0n && minTotal <= b.budget) knownTotals.add(minTotal)

        // 1) Monotone descending step-down (up to 256 pure-math steps, 0 RPC calls on unsolvable sums)
        let upper = b.budget
        for (
          let step = 0;
          step < 256 && upper > bestAmt + 1n && liveStepChecks < MAX_LIVE_STEP_CHECKS;
          step++
        ) {
          let stepTotal = 0n
          const directBelow = b.selectedTotalFor(upper - 1n)
          if (directBelow > 0n && directBelow < upper) {
            stepTotal = directBelow
          } else {
            let lo = bestAmt + 1n
            let hi = upper - 1n
            let found = 0n
            while (lo <= hi) {
              const mid = (lo + hi) >> 1n
              const st = b.selectedTotalFor(mid)
              if (st > 0n && st <= b.budget) knownTotals.add(st)
              if (st > 0n && st < upper) {
                found = st
                lo = mid + 1n
              } else {
                hi = mid - 1n
              }
            }
            stepTotal = found
          }
          if (stepTotal <= bestAmt || stepTotal >= upper) break
          knownTotals.add(stepTotal)
          if (b.minSpendPlusFee !== undefined && stepTotal <= b.minSpendPlusFee) break
          await tryExactZeroChangeTotal(stepTotal)
          if (!params.isCurrent()) return
          upper = stepTotal
        }

        // 2) Codex R22 #4: Algebraic jump-point difference probe! When an unsettled single note `u`
        //    pairs with a smaller settled note `s` to produce total `B = u + s`, `selectedTotalFor`
        //    drops immediately at `x = u + 1 = B - s + 1`. Probing `B - A + 1` (and `B - A`) across
        //    known totals finds even a 1-lamport-wide non-monotone settlement-boundary island in O(1).
        if (b.budget > bestAmt + 1n && liveStepChecks < MAX_LIVE_STEP_CHECKS) {
          const discovered = new Set<bigint>()
          const probedDiffs = new Set<bigint>()
          const recordKnown = (s: bigint) => {
            if (s > 0n && s <= b.budget && !knownTotals.has(s)) {
              knownTotals.add(s)
              if (s > bestAmt && s < b.budget && !testedTotals.has(s)) {
                discovered.add(s)
              }
            }
          }
          let diffProbes = 0
          const MAX_DIFF_PROBES = 256
          const probeDiffPoint = (x: bigint) => {
            if (diffProbes >= MAX_DIFF_PROBES || x <= bestAmt || x >= b.budget || probedDiffs.has(x)) {
              return
            }
            probedDiffs.add(x)
            diffProbes += 1
            const st = b.selectedTotalFor(x)
            if (st > 0n && st < b.budget && !testedTotals.has(st)) {
              discovered.add(st)
            }
            recordKnown(st)
          }
          for (let wave = 0; wave < 3 && diffProbes < MAX_DIFF_PROBES; wave++) {
            const arr = Array.from(knownTotals).sort((a, c) => (a > c ? -1 : a < c ? 1 : 0))
            const beforeCount = knownTotals.size
            for (let i = 0; i < arr.length && diffProbes < MAX_DIFF_PROBES; i++) {
              const hiT = arr[i]!
              for (let j = i + 1; j < arr.length && diffProbes < MAX_DIFF_PROBES; j++) {
                const loT = arr[j]!
                const diff = hiT - loT
                if (diff > 0n) {
                  probeDiffPoint(diff + 1n)
                  probeDiffPoint(diff)
                }
              }
            }
            if (knownTotals.size === beforeCount) break
          }

          // 3) Largest-width-first interval exploration (up to 128 pure-local probes)
          const minLo =
            b.minSpendPlusFee !== undefined && b.minSpendPlusFee > bestAmt
              ? b.minSpendPlusFee + 1n
              : bestAmt + 1n
          if (minLo < b.budget) {
            const queue: Array<[bigint, bigint]> = [[minLo, b.budget - 1n]]
            let probes = 0
            const MAX_PROBES = 128
            while (queue.length > 0 && probes < MAX_PROBES) {
              let bestIdx = 0
              for (let i = 1; i < queue.length; i++) {
                const cur = queue[i]!
                const top = queue[bestIdx]!
                const wCur = cur[1] - cur[0]
                const wTop = top[1] - top[0]
                if (wCur > wTop || (wCur === wTop && cur[1] > top[1])) {
                  bestIdx = i
                }
              }
              const [lo, hi] = queue.splice(bestIdx, 1)[0]!
              if (hi <= bestAmt || lo > hi) continue
              const mid = (lo + hi) >> 1n
              const st = b.selectedTotalFor(mid)
              probes += 1
              if (st > bestAmt && st < b.budget && !testedTotals.has(st)) {
                discovered.add(st)
              }
              if (mid + 1n <= hi) queue.push([mid + 1n, hi])
              if (lo <= mid - 1n) queue.push([lo, mid - 1n])
            }
          }

          const sortedDiscovered = Array.from(discovered).sort((a, c) =>
            a > c ? -1 : a < c ? 1 : 0,
          )
          for (const s of sortedDiscovered) {
            if (s <= bestAmt || liveStepChecks >= MAX_LIVE_STEP_CHECKS) break
            await tryExactZeroChangeTotal(s)
            if (!params.isCurrent()) return
          }
        }
      }

      if (b.achievableTotals && b.achievableTotals.length > 0) {
        for (const total of b.achievableTotals) {
          if (total <= bestAmt || liveStepChecks >= MAX_LIVE_STEP_CHECKS) break
          if (total >= b.budget) continue
          await tryExactZeroChangeTotal(total)
          if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
        }
        // Codex R23 #5: Even when `achievableTotals` found a positive candidate, still run the
        // local black-box fallback over any remaining `(bestAmt, b.budget)` gap (skipping already-
        // tested totals in O(1) with 0 extra RPC calls unless a strictly higher valid candidate is found).
        if (b.budget > bestAmt + 1n && liveStepChecks < MAX_LIVE_STEP_CHECKS) {
          await runFallbackSearch()
          if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
        }
      } else {
        await runFallbackSearch()
        if (!params.isCurrent()) return { bestAmt: 0n, feeMintMismatch: false, sawAmountTooSmall }
      }
    }
  }

  return { bestAmt, feeMintMismatch: false, sawAmountTooSmall }
}

// Codex R25 #4 + R26 #6: Single source of truth for the Kamino Max button label so Relayed > 2-note
// mode never advertises a Direct-only 2-pair ceiling (`kaminoDirectReachableMax`) before quoting.
export function formatKaminoMaxButtonLabel(params: {
  quoting: boolean
  useRelayer: boolean
  noteCount: number
  formattedPairMax: string
  formattedDirectReachableMax: string
  symbol: string
}): string {
  if (params.quoting) return 'Quoting max…'
  if (params.useRelayer && params.noteCount > 2) return 'Max'
  const shown = params.useRelayer ? params.formattedPairMax : params.formattedDirectReachableMax
  return `Max (${shown} ${params.symbol})`
}

export function createConstantBudgetPositiveChangeFinder(
  budget: bigint,
): (upperCand: bigint, floorExclusive: bigint) => bigint {
  return (upperCand: bigint, floorExclusive: bigint): bigint => {
    const hi = upperCand > U64_MAX ? U64_MAX : upperCand
    const maxPos = budget > 0n ? budget - 1n : 0n
    const cand = hi < maxPos ? hi : maxPos
    return cand > floorExclusive ? cand : 0n
  }
}

export function createExactPositiveChangeFinderFromTotals(
  exactTotals: readonly bigint[],
  maxCoverable: bigint,
): (upperCand: bigint, floorExclusive: bigint) => bigint {
  const cap = maxCoverable > U64_MAX ? U64_MAX : maxCoverable
  const uniqueDesc = Array.from(new Set(exactTotals.filter((t) => t > 0n && t <= cap))).sort(
    (a, b) => (a > b ? -1 : a < b ? 1 : 0),
  )
  return (upperCand: bigint, floorExclusive: bigint): bigint => {
    const cappedHi = upperCand > U64_MAX ? U64_MAX : upperCand
    const hi = cappedHi > cap ? cap : cappedHi
    const lo = floorExclusive + 1n
    if (hi < lo) return 0n
    let l = 0
    let r = uniqueDesc.length
    while (l < r) {
      const m = (l + r) >>> 1
      if (uniqueDesc[m]! > hi) l = m + 1
      else r = m
    }
    if (l >= uniqueDesc.length || uniqueDesc[l]! !== hi) return hi
    let runLo = l
    let runHi = uniqueDesc.length - 1
    while (runLo < runHi) {
      const m = (runLo + runHi + 1) >>> 1
      if (uniqueDesc[m]! === hi - BigInt(m - l)) runLo = m
      else runHi = m - 1
    }
    const gap = uniqueDesc[runLo]! - 1n
    return gap >= lo ? gap : 0n
  }
}

// Claude/Codex R27 #1: Exact O(N log N) pre-indexed finder matching `selectInputNotes`
// (`packages/sdk/src/wallet-planner.ts:233-357`) across all three strategies (`privacy_consolidate`,
// `economy`, `largest_first`), `preferredNote`, and `stableBundleIndex`.
// Computes the EXACT set of amounts `x` where `sum(selectInputNotes(notes, x, opts)) === x` from
// the complete O(N) anchor-based candidate family, enabling O(log N) exact positive-change lookup
// at ANY wallet size (e.g. 50,000 notes) and ANY interior gap or pending-note depth.
export function createExactPositiveChangeFinder(
  sameMintNotes: readonly OwnedNote[],
  options: {
    strategy?: 'privacy_consolidate' | 'economy' | 'largest_first'
    economyMode?: boolean
    preferredNote?: OwnedNote | null
    stableBundleIndex?: bigint | null
  } = {},
): (upperCand: bigint, floorExclusive: bigint) => bigint {
  const strategy: 'privacy_consolidate' | 'economy' | 'largest_first' =
    options.strategy ?? (options.economyMode ? 'economy' : 'privacy_consolidate')
  const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => {
    if (a.byteLength !== b.byteLength) return false
    for (let i = 0; i < a.byteLength; i++) {
      if (a[i] !== b[i]) return false
    }
    return true
  }
  const sameNote = (a: OwnedNote, b: OwnedNote): boolean =>
    a.poolId === b.poolId &&
    a.bundleIndex === b.bundleIndex &&
    a.slotInBundle === b.slotInBundle &&
    sameBytes(a.commitment, b.commitment) &&
    sameBytes(a.nullifier, b.nullifier)

  const seen = new Set<string>()
  const normalized: OwnedNote[] = []
  for (const n of sameMintNotes) {
    if (n.spent || !n.authenticated || n.amount <= 0n) continue
    const key = `${n.poolId}:${n.bundleIndex}:${n.slotInBundle}`
    if (seen.has(key)) continue
    seen.add(key)
    normalized.push(n)
  }
  if (normalized.length === 0) return () => 0n

  const cmpAsc = (a: OwnedNote, b: OwnedNote): number => {
    if (a.amount !== b.amount) return a.amount < b.amount ? -1 : 1
    if (a.bundleIndex !== b.bundleIndex) return a.bundleIndex < b.bundleIndex ? -1 : 1
    return a.slotInBundle - b.slotInBundle
  }
  const cmpDesc = (a: OwnedNote, b: OwnedNote): number => {
    if (a.amount !== b.amount) return a.amount > b.amount ? -1 : 1
    if (a.bundleIndex !== b.bundleIndex) return a.bundleIndex < b.bundleIndex ? -1 : 1
    return a.slotInBundle - b.slotInBundle
  }
  const isSettled = (n: OwnedNote): boolean =>
    options.stableBundleIndex === null || options.stableBundleIndex === undefined
      ? true
      : n.bundleIndex < options.stableBundleIndex

  const asc = [...normalized].sort(cmpAsc)
  const desc = [...normalized].sort(cmpDesc)
  const settledAsc = asc.filter(isSettled)
  const settledDesc = desc.filter(isSettled)
  const preferred = options.preferredNote
    ? (normalized.find((n) => sameNote(n, options.preferredNote!)) ?? null)
    : null
  if (options.preferredNote && !preferred) return () => 0n

  const maxCoverable = (() => {
    if (normalized.length === 1) return asc[0]!.amount
    if (preferred) {
      const largestOther = desc[0] === preferred ? desc[1] : desc[0]
      return largestOther ? preferred.amount + largestOther.amount : preferred.amount
    }
    return desc[0]!.amount + desc[1]!.amount
  })()

  const lowerBound = (arr: readonly OwnedNote[], minAmt: bigint, skip?: OwnedNote | null): OwnedNote | null => {
    let l = 0
    let r = arr.length
    while (l < r) {
      const m = (l + r) >>> 1
      if (arr[m]!.amount < minAmt) l = m + 1
      else r = m
    }
    if (l < arr.length && skip && arr[l] === skip) l += 1
    return l < arr.length ? arr[l]! : null
  }
  const firstOther = (arr: readonly OwnedNote[], skip: OwnedNote): OwnedNote | null => {
    if (arr.length === 0) return null
    if (arr[0] !== skip) return arr[0]!
    return arr.length > 1 ? arr[1]! : null
  }

  const hasExactNotePair = (arr: readonly OwnedNote[], target: bigint): boolean => {
    let l = 0
    let r = arr.length - 1
    while (l < r) {
      const sum = arr[l]!.amount + arr[r]!.amount
      if (sum === target) return true
      if (sum < target) l += 1
      else r -= 1
    }
    return false
  }
  const hasExactSingle = (arr: readonly OwnedNote[], target: bigint): boolean => {
    const hit = lowerBound(arr, target)
    return hit !== null && hit.amount === target
  }

  // Exact mirror of `selectInputNotes` (`packages/sdk/src/wallet-planner.ts:256-380`).
  const fastSelectedTotal = (requiredAmount: bigint): bigint => {
    if (normalized.length === 1) {
      const only = asc[0]!
      return requiredAmount <= 0n || only.amount >= requiredAmount ? only.amount : 0n
    }
    if (strategy === 'economy') {
      if (preferred) {
        if (requiredAmount <= 0n || preferred.amount >= requiredAmount) return preferred.amount
        const deficit = requiredAmount - preferred.amount
        const settledPartner = lowerBound(settledAsc, deficit, preferred)
        if (settledPartner) return preferred.amount + settledPartner.amount
        const partner = lowerBound(asc, deficit, preferred)
        if (partner) return preferred.amount + partner.amount
        return 0n
      }
      if (requiredAmount <= 0n) return (settledDesc[0] ?? desc[0]!).amount
      if (hasExactSingle(settledAsc, requiredAmount) || hasExactSingle(asc, requiredAmount)) {
        return requiredAmount
      }
      if (hasExactNotePair(settledAsc, requiredAmount) || hasExactNotePair(asc, requiredAmount)) {
        return requiredAmount
      }
      const smallestSettled = lowerBound(settledAsc, requiredAmount)
      if (smallestSettled) return smallestSettled.amount
      const smallestAny = lowerBound(asc, requiredAmount)
      if (smallestAny) return smallestAny.amount
      if (settledDesc.length >= 2 && settledDesc[0]!.amount + settledDesc[1]!.amount >= requiredAmount) {
        const primary = settledDesc[0]!
        const deficit = requiredAmount - primary.amount
        const partner = lowerBound(settledAsc, deficit, primary)
        return primary.amount + (partner ?? settledDesc[1]!).amount
      }
      if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
        const primary = desc[0]!
        const deficit = requiredAmount - primary.amount
        const partner = lowerBound(asc, deficit, primary)
        return primary.amount + (partner ?? desc[1]!).amount
      }
      return 0n
    }
    if (strategy === 'largest_first') {
      const primary = preferred ?? settledDesc[0] ?? desc[0]!
      if (requiredAmount <= 0n || primary.amount >= requiredAmount) return primary.amount
      const deficit = requiredAmount - primary.amount
      const topSettledOther = firstOther(settledDesc, primary)
      if (topSettledOther && topSettledOther.amount >= deficit) return primary.amount + topSettledOther.amount
      const topOther = firstOther(desc, primary)
      if (topOther && topOther.amount >= deficit) return primary.amount + topOther.amount
      if (preferred) return 0n
      if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
        return desc[0]!.amount + desc[1]!.amount
      }
      return 0n
    }
    // `privacy_consolidate`
    const primary =
      preferred ??
      (requiredAmount > 0n
        ? (lowerBound(settledAsc, requiredAmount) ??
          lowerBound(asc, requiredAmount) ??
          settledDesc[0] ??
          desc[0]!)
        : (settledDesc[0] ?? desc[0]!))
    const primarySettled = isSettled(primary)
    if (requiredAmount <= 0n || primary.amount >= requiredAmount) {
      const canPair = (partner: OwnedNote): boolean => {
        const changeAmt =
          requiredAmount > 0n
            ? primary.amount + partner.amount - requiredAmount
            : primary.amount + partner.amount
        return changeAmt <= U64_MAX
      }
      const sOther = firstOther(settledAsc, primary)
      if (sOther && canPair(sOther)) return primary.amount + sOther.amount
      const anyOther = !primarySettled ? firstOther(asc, primary) : null
      if (anyOther && canPair(anyOther)) return primary.amount + anyOther.amount
      return primary.amount
    }
    const deficit = requiredAmount - primary.amount
    const bestSettled = lowerBound(settledAsc, deficit, primary)
    if (bestSettled) return primary.amount + bestSettled.amount
    const bestAny = lowerBound(asc, deficit, primary)
    if (bestAny) return primary.amount + bestAny.amount
    if (preferred) return 0n
    if (settledDesc.length >= 2 && settledDesc[0]!.amount + settledDesc[1]!.amount >= requiredAmount) {
      return settledDesc[0]!.amount + settledDesc[1]!.amount
    }
    if (desc[0]!.amount + desc[1]!.amount >= requiredAmount) {
      return desc[0]!.amount + desc[1]!.amount
    }
    return 0n
  }

  // Exact positive-change finder matching `selectInputNotes` for every wallet size:
  // - In `economy` mode with `N <= 256`, include all pair sums (`<= 32,640`, < 2 ms) for O(log K) lookup;
  //   for `economy` with `N > 256`, step down directly with O(N) `fastSelectedTotal(c)`.
  // - In `privacy_consolidate` / `largest_first`, the O(N) anchor-sum superset is already complete.
  if (strategy === 'economy' && normalized.length > 256) {
    return (upperCand: bigint, floorExclusive: bigint): bigint => {
      let c = upperCand > maxCoverable ? maxCoverable : upperCand
      while (c > floorExclusive) {
        if (fastSelectedTotal(c) > c) return c
        c -= 1n
      }
      return 0n
    }
  }

  const candidates = new Set<bigint>()
  if (strategy === 'economy') {
    for (let i = 0; i < normalized.length; i++) {
      const a = normalized[i]!.amount
      if (a > 0n && a <= maxCoverable) candidates.add(a)
      for (let j = i + 1; j < normalized.length; j++) {
        const s = a + normalized[j]!.amount
        if (s > 0n && s <= maxCoverable) candidates.add(s)
      }
    }
  } else {
    const addAnchorSums = (anchor: OwnedNote | undefined | null) => {
      if (!anchor) return
      for (const n of normalized) {
        if (n === anchor) continue
        const s = anchor.amount + n.amount
        if (s > 0n && s <= maxCoverable) candidates.add(s)
      }
    }
    for (const n of normalized) {
      if (n.amount > 0n && n.amount <= maxCoverable) candidates.add(n.amount)
    }
    addAnchorSums(preferred)
    addAnchorSums(settledDesc[0])
    addAnchorSums(desc[0])
    addAnchorSums(settledAsc[0])
    addAnchorSums(asc[0])
    if (settledAsc.length >= 2) candidates.add(settledAsc[0]!.amount + settledAsc[1]!.amount)
    if (asc.length >= 2) candidates.add(asc[0]!.amount + asc[1]!.amount)
    if (settledDesc.length >= 2) candidates.add(settledDesc[0]!.amount + settledDesc[1]!.amount)
    if (desc.length >= 2) candidates.add(desc[0]!.amount + desc[1]!.amount)
  }

  const exactTotalsDesc: bigint[] = []
  for (const c of candidates) {
    if (c > 0n && c <= maxCoverable && fastSelectedTotal(c) === c) {
      exactTotalsDesc.push(c)
    }
  }
  return createExactPositiveChangeFinderFromTotals(exactTotalsDesc, maxCoverable)
}

// Codex R29 #1: Exact `ExecMaxBudgetSpec` builder for Kamino multi-note consolidation budgets.
// Mirrors `simulateKaminoConsolidatedSelection` (and `handleAutoConsolidateAndRun`) instead of
// assuming constant `selectedTotal === bestMergedBudget`: consolidation stops as soon as 2 notes
// cover `targetAmount`, so intermediate totals (e.g. 45,000,000 from [15M, 15M, 15M, 1]) are
// exact zero-change 1-output spends rather than 2-output spends with change.
export function createKaminoMergedBudgetSpec(params: {
  notes: readonly OwnedNote[]
  bestMergedBudget: bigint
  kaminoMaxPair: bigint
  perMergeFee: bigint
  maxPairsPerRound: number
  economyMode: boolean
  preferredNote?: OwnedNote | null
  stableBundleIndex?: bigint | null
  maxRounds?: number
}): ExecMaxBudgetSpec {
  const {
    notes,
    bestMergedBudget,
    kaminoMaxPair,
    perMergeFee,
    maxPairsPerRound,
    economyMode,
    preferredNote = null,
    stableBundleIndex = null,
    maxRounds = MAX_AUTO_CONSOLIDATION_ROUNDS,
  } = params

  const simCache = new Map<bigint, ReturnType<typeof simulateKaminoConsolidatedSelection>>()
  const simFor = (amt: bigint) => {
    const cached = simCache.get(amt)
    if (cached !== undefined) return cached
    const res = simulateKaminoConsolidatedSelection({
      notes,
      targetAmount: amt,
      perMergeFee,
      maxPairsPerRound,
      economyMode,
      preferredNote,
      stableBundleIndex,
      maxRounds,
    })
    if (simCache.size < 512) simCache.set(amt, res)
    return res
  }

  // Precompute all prefix-count consolidation thresholds T_k (sorted strictly descending) where
  // `planMultiNoteSpend`'s `neededCount` changes (at most `maxAutoConsolidationMerges + 2 <= 34`).
  const effectiveMaxMerges = maxAutoConsolidationMerges(
    Math.max(1, maxPairsPerRound),
    Boolean(preferredNote),
    maxRounds,
  )
  const thresholdSet = new Set<bigint>()
  if (kaminoMaxPair > 0n) thresholdSet.add(kaminoMaxPair)
  if (bestMergedBudget > 0n) thresholdSet.add(bestMergedBudget)
  const maxTwoNotes = U64_MAX * 2n
  if (preferredNote) {
    const othersDesc = notes
      .filter((n) => n !== preferredNote)
      .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
    let accOthers = 0n
    const maxK = Math.min(othersDesc.length, effectiveMaxMerges + 1)
    for (let k = 1; k <= maxK; k++) {
      const n = othersDesc[k - 1]!
      accOthers += n.amount
      if (k === 1) {
        const pairAmt = preferredNote.amount + accOthers
        if (pairAmt > 0n && pairAmt <= bestMergedBudget) thresholdSet.add(pairAmt)
      } else {
        const fees = perMergeFee * BigInt(k - 1)
        if (preferredNote.amount + accOthers > fees && n.amount > perMergeFee) {
          const rawNet = preferredNote.amount + accOthers - fees
          const net = rawNet > maxTwoNotes ? maxTwoNotes : rawNet
          if (net > kaminoMaxPair && net <= bestMergedBudget) thresholdSet.add(net)
        } else {
          break
        }
      }
    }
  } else {
    const sortedDesc = [...notes].sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
    let runningSum = 0n
    const maxK = Math.min(sortedDesc.length, effectiveMaxMerges + 2)
    for (let k = 1; k <= maxK; k++) {
      const n = sortedDesc[k - 1]!
      runningSum += n.amount
      if (k >= 3) {
        const fees = perMergeFee * BigInt(k - 2)
        if (runningSum > fees && n.amount > perMergeFee) {
          const rawNet = runningSum - fees
          const net = rawNet > maxTwoNotes ? maxTwoNotes : rawNet
          if (net > kaminoMaxPair && net <= bestMergedBudget) thresholdSet.add(net)
        } else {
          break
        }
      }
    }
  }
  const thresholdsDesc = Array.from(thresholdSet).sort((a, b) => (a > b ? -1 : a < b ? 1 : 0))

  const selectedTotalFor = (amt: bigint): bigint => {
    const sim = simFor(amt)
    return sim && sim.covered ? sim.selectedTotal : 0n
  }

  const omitNf1For = (amt: bigint): boolean => {
    if (!economyMode) return false
    const sim = simFor(amt)
    return Boolean(sim && sim.covered && sim.selectedCount <= 1)
  }

  const findPositiveChangeBelow = (upperCand: bigint, floorExclusive: bigint): bigint => {
    const cappedHi = upperCand > U64_MAX ? U64_MAX : upperCand
    let cur = cappedHi > bestMergedBudget ? bestMergedBudget : cappedHi
    const minAllowedFloor = floorExclusive > kaminoMaxPair ? floorExclusive : kaminoMaxPair
    if (cur <= minAllowedFloor) return 0n

    for (let iter = 0; iter < 64 && cur > minAllowedFloor; iter++) {
      const sim = simFor(cur)
      if (!sim || !sim.covered) {
        const nextThresh = thresholdsDesc.find((t) => t < cur) ?? 0n
        if (nextThresh <= minAllowedFloor) return 0n
        cur = nextThresh
        continue
      }
      if (sim.selectedTotal > cur) {
        return cur
      }
      // `cur` is an exact zero-change consolidation spend (`sim.selectedTotal === cur`).
      // Bound the exact search over `sim.postMergeNotes` above the next lower prefix threshold `T_j`
      // so consolidation round/prefix boundaries are never skipped.
      const prevThresh = thresholdsDesc.find((t) => t < cur) ?? 0n
      const subFloor = prevThresh > minAllowedFloor ? prevThresh : minAllowedFloor
      const postFinder = createExactPositiveChangeFinder(sim.postMergeNotes, {
        economyMode,
        preferredNote,
        stableBundleIndex,
      })
      const cand = postFinder(cur - 1n, subFloor)
      if (cand > subFloor) {
        const simCand = simFor(cand)
        if (simCand && simCand.covered && simCand.selectedTotal > cand) {
          return cand
        }
        // `cand` switched to an earlier consolidation round / prefix: continue from `cand`.
        cur = cand
        continue
      }
      // No positive-change candidate strictly above `subFloor`: step to `prevThresh` if above floor.
      if (prevThresh > minAllowedFloor) {
        cur = prevThresh
        continue
      }
      return 0n
    }
    return 0n
  }

  return {
    budget: bestMergedBudget,
    omitNf1: omitNf1For(bestMergedBudget),
    selectedTotalFor,
    omitNf1For,
    minSpendPlusFee: kaminoMaxPair,
    achievableTotals: thresholdsDesc,
    findPositiveChangeBelow,
  }
}

// Codex R30 #2 + R31 #1/#2/#3 + Claude R31 #1: Exact input-side ExecViaEscrow fee preview engine
// shared by Kamino Preview and Swap Preview.
// - Step A tries direct 1-or-2 note selection FIRST via `convergeInputSideExecFeeQuote` so directly
//   fundable 1-output zero-change spends (e.g. `[50M, 49M, 50M]` at `98_328_410`) NEVER trigger
//   unnecessary consolidation (`consolidationTarget: null`).
// - Step B runs ONLY when direct selection cannot fund `rawUnits + fee` and `canConsolidate` is true:
//   it computes the exact `consolidationTarget = rawUnits + consolFee` and then replays the exact
//   post-merge `convergeInputSideExecFeeQuote` on `sim(consolidationTarget).postMergeNotes` so the
//   displayed fee, outputCount, and omitNf1 match `handleKaminoDefiExec` / `handleShieldedSwap` 1-for-1.
export async function resolveKaminoInputSideFeePreview<
  TQuote extends { billingMode?: string; relayerFee?: string },
>(params: {
  rawUnits: bigint
  economyMode: boolean
  selectDirect: (targetAmt: bigint) => readonly OwnedNote[] | null
  selectFromNotes?: (notes: readonly OwnedNote[], targetAmt: bigint) => readonly OwnedNote[] | null
  preferredNote?: OwnedNote | null
  stableBundleIndex?: bigint | null
  resolveConsolidated: (targetAmt: bigint) => Promise<{
    selectedTotal: bigint
    selectedCount: number
    covered: boolean
    postMergeNotes?: readonly OwnedNote[]
  } | null>
  canConsolidate: boolean
  quoteOnce: (outputCount: 1 | 2, omitNf1: boolean) => Promise<TQuote>
  isActive: () => boolean
}): Promise<{
  fq: TQuote
  outputCount: 1 | 2
  omitNf1: boolean
  relayerFee: bigint
  totalIn: bigint
  consolidationTarget: bigint | null
} | null> {
  const {
    rawUnits,
    economyMode,
    selectDirect,
    selectFromNotes,
    preferredNote = null,
    stableBundleIndex = null,
    resolveConsolidated,
    canConsolidate,
    quoteOnce,
    isActive,
  } = params

  const parseFqFee = (q: TQuote): bigint =>
    q.billingMode === 'sponsored' ? 0n : (parseBigIntSafe(q.relayerFee || '0') ?? 0n)

  const isAuthOrHoldingsErr = (err: unknown): boolean =>
    err instanceof AudrenGatewayError &&
    (err.code === 'HOLDINGS_PROOF_REQUIRED' ||
      err.code === 'INVALID_HOLDINGS_PROOF' ||
      err.code === 'HOLDINGS_VERIFICATION_UNAVAILABLE' ||
      err.code === 'AUTH_REQUIRED')

  const isAmountTooSmallErr = isAmountTooSmallGatewayError

  // Cache per-(outputCount, omitNf1) quotes for this fixed `rawUnits` so Step A + B.1 + B.2 never
  // issue duplicate HTTP quote calls (at most 4 total quotes across the entire resolution).
  const quoteCache = new Map<string, { ok: true; value: TQuote } | { ok: false; err: unknown }>()
  const cachedQuoteOnce = async (outCnt: 1 | 2, omitNf1: boolean): Promise<TQuote> => {
    const key = `${outCnt}|${omitNf1 ? 1 : 0}`
    const hit = quoteCache.get(key)
    if (hit) {
      if (hit.ok) return hit.value
      throw hit.err
    }
    try {
      const value = await quoteOnce(outCnt, omitNf1)
      quoteCache.set(key, { ok: true, value })
      return value
    } catch (err) {
      quoteCache.set(key, { ok: false, err })
      throw err
    }
  }

  const pickNotes =
    selectFromNotes ??
    ((ns: readonly OwnedNote[], targetAmt: bigint) =>
      selectInputNotes(ns, targetAmt, {
        strategy: economyMode ? 'economy' : 'privacy_consolidate',
        preferredNote,
        stableBundleIndex,
      }))

  // Step A: Direct 1-or-2-note spend WITHOUT consolidation (Codex R31 #1)
  const directOutcome = await convergeInputSideExecFeeQuote({
    amount: rawUnits,
    allowOmitNf1: economyMode,
    selectForNeed: (need) => {
      const sel = selectDirect(need)
      if (!sel) return null
      return {
        totalIn: sel.reduce((s, n) => s + n.amount, 0n),
        omitNf1: economyMode && sel.length <= 1,
        selection: sel,
      }
    },
    quoteOnce: cachedQuoteOnce,
    parseFee: parseFqFee,
    isActive,
    isRetryableTwoOutError: isAmountTooSmallErr,
  })
  if (directOutcome.status === 'aborted') return null
  if (directOutcome.status === 'ok') {
    const r = directOutcome.result
    return {
      fq: r.quote,
      outputCount: r.outputCount,
      omitNf1: r.omitNf1,
      relayerFee: r.fee,
      totalIn: r.totalIn,
      consolidationTarget: null,
    }
  }
  // Claude R32 #1: NEVER swallow `AMOUNT_TOO_SMALL` into `null` (which callers interpret as
  // "Insufficient balance — lower the amount"). If direct selection hit `AMOUNT_TOO_SMALL` and
  // consolidation cannot rescue an exact 1-output spend, propagate the `AMOUNT_TOO_SMALL` error.
  let directAmountTooSmallErr: unknown = null
  if (directOutcome.status === 'error') {
    if (isAuthOrHoldingsErr(directOutcome.error)) throw directOutcome.error
    if (canConsolidate && isAmountTooSmallErr(directOutcome.error)) {
      directAmountTooSmallErr = directOutcome.error
    } else {
      throw directOutcome.error
    }
  }

  if (!canConsolidate) return null

  // Step B.1: Multi-note consolidation convergence to compute exact `consolidationTarget`.
  const simOutcome = await convergeInputSideExecFeeQuote({
    amount: rawUnits,
    allowOmitNf1: economyMode,
    selectForNeed: async (need) => {
      const direct = selectDirect(need)
      if (direct) {
        return {
          totalIn: direct.reduce((s, n) => s + n.amount, 0n),
          omitNf1: economyMode && direct.length <= 1,
          selection: null as readonly OwnedNote[] | null,
        }
      }
      const sim = await resolveConsolidated(need)
      if (!isActive() || !sim || !sim.covered || sim.selectedTotal < need) return null
      return {
        totalIn: sim.selectedTotal,
        omitNf1: economyMode && sim.selectedCount <= 1,
        selection: sim.postMergeNotes ?? null,
      }
    },
    quoteOnce: cachedQuoteOnce,
    parseFee: parseFqFee,
    isActive,
    isRetryableTwoOutError: isAmountTooSmallErr,
  })
  if (simOutcome.status === 'aborted') return null
  if (simOutcome.status === 'error') {
    throw simOutcome.error
  }
  if (simOutcome.status !== 'ok') {
    if (directAmountTooSmallErr !== null) throw directAmountTooSmallErr
    return null
  }

  const consolidationTarget = rawUnits + simOutcome.result.fee
  // Step B.2 (Claude R31 #1): Replay exact post-merge `handleKaminoDefiExec`/`handleShieldedSwap`
  // selection on `resolveConsolidated(consolidationTarget).postMergeNotes` so preview shows the
  // exact fee, output count, and nullifier count that submission will actually charge!
  const finalSim = await resolveConsolidated(consolidationTarget)
  if (!isActive()) return null
  if (!finalSim || !finalSim.covered || finalSim.selectedTotal < consolidationTarget) {
    if (directAmountTooSmallErr !== null) throw directAmountTooSmallErr
    return null
  }
  if (finalSim.postMergeNotes) {
    const postNotes = finalSim.postMergeNotes
    const postOutcome = await convergeInputSideExecFeeQuote({
      amount: rawUnits,
      allowOmitNf1: economyMode,
      selectForNeed: (need) => {
        const sel = pickNotes(postNotes, need)
        if (!sel) return null
        return {
          totalIn: sel.reduce((s, n) => s + n.amount, 0n),
          omitNf1: economyMode && sel.length <= 1,
          selection: sel,
        }
      },
      quoteOnce: cachedQuoteOnce,
      parseFee: parseFqFee,
      isActive,
      isRetryableTwoOutError: isAmountTooSmallErr,
    })
    if (postOutcome.status === 'aborted') return null
    if (postOutcome.status === 'error') {
      throw postOutcome.error
    }
    if (postOutcome.status !== 'ok') {
      if (directAmountTooSmallErr !== null) throw directAmountTooSmallErr
      return null
    }
    const pr = postOutcome.result
    return {
      fq: pr.quote,
      outputCount: pr.outputCount,
      omitNf1: pr.omitNf1,
      relayerFee: pr.fee,
      totalIn: pr.totalIn,
      consolidationTarget,
    }
  }

  const r = simOutcome.result
  return {
    fq: r.quote,
    outputCount: r.outputCount,
    omitNf1: r.omitNf1,
    relayerFee: r.fee,
    totalIn: r.totalIn,
    consolidationTarget,
  }
}

export const resolveExecInputSideFeePreview = resolveKaminoInputSideFeePreview
