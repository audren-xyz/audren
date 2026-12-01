'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  BALANCE_PROOF_SCHEMA,
  WSOL_MINT,
  assembleThresholdBalanceProof,
  base58Encode,
  buildThresholdBalanceWitnesses,
  decodeBalanceProofHeader,
  encodeBalanceProofHeader,
  filterNotesByMint,
  fromBase64,
  generateBalanceProofChallenge,
  planThresholdBalanceProof,
  sanitizeBalanceProofInputString,
  toHex,
  verifyHoldings,
  verifyThresholdBalanceProofCrypto,
  type AudrenKeys,
  type MerklePath4Ary,
  type OwnedNote,
  type ThresholdBalanceProof,
  type VerifiedBalanceProofSummary,
} from '@/lib/audren-crypto'
import { proveJoinsplitInBrowser } from '@/lib/audren-prover'
import { MODE3_OFFLINE_SAMPLES, type Mode3OfflineSample } from '@/lib/mode3-samples'
import { WELL_KNOWN_TOKENS, shortHash } from '@/lib/protocol'

export interface Mode3TokenMeta {
  symbol: string
  decimals: number
  decimalsKnown?: boolean
}

export interface Mode3WitnessBatch {
  rootRingKind: number
  rootRingIdx: number
  superRoot: bigint
  paths: MerklePath4Ary[]
}

export interface Mode3HoldingsPanelProps {
  /** Active Solana cluster for live RPC verification. */
  cluster: 'mainnet' | 'devnet'
  /** Allow switching clusters directly inside the panel (used on standalone no-wallet Verify tab). */
  allowClusterSwitch?: boolean
  /** Show the client-side WASM Prover panel (requires keys, unspentNotes, and buildWitnesses). */
  showProver?: boolean
  keys?: AudrenKeys | null
  unspentNotes?: readonly OwnedNote[]
  /** Optional epoch-settled lane counts so the prover prioritizes durable epoch-ring roots. */
  stableLaneCounts?: readonly bigint[]
  getTokenMeta?: (mintB58: string) => Mode3TokenMeta
  buildWitnesses?: (notes: readonly OwnedNote[]) => Promise<Mode3WitnessBatch>
  /** Optional proof JSON or compact header preloaded into the verifier. */
  initialVerifyInput?: string
  /** Monotonic counter so re-opening the same proof from Sandbox always refreshes state. */
  initialVerifyNonce?: number
  /** Whether the preloaded proof uses an offline synthetic root (cannot verify live on RPC). */
  initialVerifyIsOffline?: boolean
  /** Optional preset sample ID from URL (`?mode=verify&sample=vip-sol`). */
  initialSampleId?: string | null
  /** Optional jump handler to open the Free Devnet Sandbox for generating a live Devnet proof. */
  onOpenSandbox?: () => void
}

function defaultGetTokenMeta(mintB58: string): Mode3TokenMeta {
  if (mintB58 === WSOL_MINT) return { symbol: 'SOL', decimals: 9, decimalsKnown: true }
  const wk = Object.prototype.hasOwnProperty.call(WELL_KNOWN_TOKENS, mintB58)
    ? WELL_KNOWN_TOKENS[mintB58]
    : undefined
  if (wk) return { symbol: wk.symbol, decimals: wk.decimals, decimalsKnown: true }
  return { symbol: shortHash(mintB58, 4, 4), decimals: 0, decimalsKnown: false }
}

const U64_MAX = 0xffff_ffff_ffff_ffffn
const USDC_MAINNET_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
const USDC_DEVNET_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU'
const CLASSIC_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'
const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'

function normalizeHostnameInput(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .trim()
}

function validateDomainUi(domain: string): string | null {
  const clean = normalizeHostnameInput(domain)
  if (!clean) return 'Enter the website or app hostname asking for the proof (for example: audren.xyz).'
  if (clean.length > 128) return 'Verifier domain must be 128 characters or fewer.'
  for (let i = 0; i < clean.length; i++) {
    const c = clean.charCodeAt(i)
    if (c < 0x21 || c > 0x7e) {
      return 'Verifier domain must contain only standard ASCII characters with no spaces.'
    }
  }
  return null
}

function formatBaseUnits(amount: bigint, decimals: number): string {
  if (decimals <= 0) return amount.toString()
  const scale = 10n ** BigInt(decimals)
  const whole = amount / scale
  const frac = (amount % scale).toString().padStart(decimals, '0').replace(/0+$/, '')
  if (!frac) return whole.toString()
  const truncated = frac.slice(0, Math.min(frac.length, 6))
  if (whole === 0n && amount > 0n && /^0*$/.test(truncated)) {
    return `${whole.toString()}.${frac}`
  }
  return `${whole.toString()}.${truncated}`
}

function formatExactBaseUnits(amount: bigint, decimals: number): string {
  if (decimals <= 0) return amount.toString()
  const scale = 10n ** BigInt(decimals)
  const whole = amount / scale
  const frac = (amount % scale).toString().padStart(decimals, '0').replace(/0+$/, '')
  return frac ? `${whole.toString()}.${frac}` : whole.toString()
}

function formatThresholdLabel(amount: bigint, meta: Mode3TokenMeta): string {
  if (amount === 1n) {
    return `holds ${meta.symbol} (exact amount hidden)`
  }
  if (meta.decimalsKnown === false) {
    return `>= ${amount.toString()} base units of ${meta.symbol} (token decimals unverified)`
  }
  return `>= ${formatBaseUnits(amount, meta.decimals)} ${meta.symbol}`
}

function parseHumanToBaseUnits(
  raw: string,
  decimals: number,
): { value: bigint } | { error: string } {
  const s = raw.trim().replace(/,/g, '')
  if (!s) return { error: 'Enter a minimum amount.' }
  if (s.startsWith('-')) return { error: 'Amount must be greater than 0.' }
  if (s === '0' || /^0+\.?0*$/.test(s)) {
    return {
      error: 'Minimum must be greater than 0 (switch to "Hidden asset" mode to prove you hold any non-zero amount).',
    }
  }
  const normalized = s.startsWith('.') ? `0${s}` : s.endsWith('.') ? s.slice(0, -1) : s
  if (!/^\d+(\.\d+)?$/.test(normalized)) {
    return { error: 'Enter a valid number (for example: 20 or 0.5).' }
  }
  const [wholePart = '0', fracPart = ''] = normalized.split('.')
  if (fracPart.length > decimals) {
    return { error: `Enter an amount with at most ${decimals} decimal places.` }
  }
  try {
    const val = BigInt(`${wholePart}${fracPart.padEnd(decimals, '0')}`)
    if (val <= 0n) return { error: 'Amount must be greater than 0.' }
    if (val > U64_MAX) return { error: 'Amount exceeds the maximum supported Solana token amount.' }
    return { value: val }
  } catch {
    return { error: 'Enter a valid positive number.' }
  }
}

function parseProofInputFriendly(raw: string): ThresholdBalanceProof {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new Error('Paste a holdings proof token (or click one of the sample proofs above to try it out).')
  }
  if (/^https?:\/\//i.test(trimmed)) {
    throw new Error(
      'That looks like a URL, not a holdings proof. Paste the X-Audren-Holdings-Proof token or JSON payload instead.',
    )
  }
  if (/^aud1[a-z0-9]{20,}$/i.test(trimmed)) {
    throw new Error(
      'That is an Audren private receiving address (aud1…), not a holdings proof. Paste a Mode 3 proof token or try a sample above.',
    )
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(trimmed)) {
    throw new Error(
      'That looks like a Solana address, not a holdings proof. Mode 3 proofs are ~1,600-character tokens or JSON payloads (try a sample above to see one).',
    )
  }

  const cleaned = sanitizeBalanceProofInputString(trimmed)
  if (!cleaned) {
    throw new Error('Paste a holdings proof token or JSON payload.')
  }

  if (cleaned.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = JSON.parse(cleaned)
    } catch {
      throw new Error(
        'Incomplete or malformed JSON: make sure you copied the entire proof from the opening "{" to the closing "}".',
      )
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Proof JSON must be a JSON object.')
    }
    const obj = parsed as Record<string, unknown>
    if (
      typeof obj.commitment === 'string' &&
      typeof obj.stealthOwner === 'string' &&
      obj.schema !== BALANCE_PROOF_SCHEMA
    ) {
      throw new Error(
        'That looks like a Mode 1 single-payment receipt. Use the Single-Note Receipt verifier inside Wallet → Proofs / Audit instead.',
      )
    }
    if (obj.schema !== BALANCE_PROOF_SCHEMA) {
      throw new Error(
        `Unrecognized proof format (expected "${BALANCE_PROOF_SCHEMA}", got "${String(obj.schema ?? 'none')}").`,
      )
    }
    if (
      typeof obj.programId !== 'string' ||
      typeof obj.poolId !== 'number' ||
      typeof obj.mint !== 'string' ||
      typeof obj.minThreshold !== 'string' ||
      typeof obj.verifierDomain !== 'string' ||
      typeof obj.challengeHex !== 'string' ||
      !Array.isArray(obj.proofs) ||
      obj.proofs.length === 0
    ) {
      throw new Error(
        'Incomplete holdings proof JSON: required fields (mint, minThreshold, verifierDomain, challengeHex, or proofs) are missing.',
      )
    }
    return parsed as ThresholdBalanceProof
  }

  if (cleaned.length < 100) {
    throw new Error(
      'Could not decode that text as a Mode 3 proof token. Make sure you copied the full X-Audren-Holdings-Proof token (or click a sample proof above).',
    )
  }

  try {
    return decodeBalanceProofHeader(cleaned)
  } catch (err) {
    const detail = err instanceof Error ? err.message : ''
    if (/base64url|json payload|balance proof header/i.test(detail)) {
      throw new Error(
        'Could not decode that text as a Mode 3 proof token. Make sure you copied the full X-Audren-Holdings-Proof token (or click a sample proof above).',
      )
    }
    throw err
  }
}

const EMPTY_NOTES: readonly OwnedNote[] = []

function nowMs(): number {
  return performance.now()
}

function nowUnixSec(): number {
  return Math.floor(Date.now() / 1000)
}

export function Mode3HoldingsPanel({
  cluster: initialCluster,
  allowClusterSwitch = false,
  showProver = false,
  keys = null,
  unspentNotes = EMPTY_NOTES,
  stableLaneCounts,
  getTokenMeta = defaultGetTokenMeta,
  buildWitnesses,
  initialVerifyInput = '',
  initialVerifyNonce = 0,
  initialVerifyIsOffline = false,
  initialSampleId = null,
  onOpenSandbox,
}: Mode3HoldingsPanelProps) {
  const [verifyCluster, setVerifyCluster] = useState<'mainnet' | 'devnet'>(initialCluster)
  const activeCluster = allowClusterSwitch ? verifyCluster : initialCluster

  const mintGroups = useMemo(() => {
    const byMint = new Map<string, { mint: string; notes: OwnedNote[]; total: bigint }>()
    for (const n of unspentNotes) {
      if (n.spent) continue
      const m = base58Encode(n.mint)
      const prev = byMint.get(m)
      if (prev) {
        prev.notes.push(n)
        prev.total += n.amount
      } else {
        byMint.set(m, { mint: m, notes: [n], total: n.amount })
      }
    }
    return Array.from(byMint.values()).sort((a, b) => (b.total > a.total ? 1 : -1))
  }, [unspentNotes])

  // Prover state
  const [selectedMint, setSelectedMint] = useState<string>('')
  const [proofKind, setProofKind] = useState<'ownership' | 'threshold'>('threshold')
  const [thresholdText, setThresholdText] = useState<string>('')
  const [verifierDomain, setVerifierDomain] = useState<string>('audren.xyz')
  const [challengeHex, setChallengeHex] = useState<string>('')
  const [expirySec, setExpirySec] = useState<number>(900)
  const [hideArity, setHideArity] = useState<boolean>(true)
  const [proving, setProving] = useState<boolean>(false)
  const [proveProgress, setProveProgress] = useState<string | null>(null)
  const [proveError, setProveError] = useState<string | null>(null)
  const [generatedProofJson, setGeneratedProofJson] = useState<string>('')
  const [generatedHeader, setGeneratedHeader] = useState<string>('')
  const [generatedElapsedMs, setGeneratedElapsedMs] = useState<number | null>(null)
  const [copiedKey, setCopiedKey] = useState<'json' | 'header' | null>(null)
  const proveSeqRef = useRef(0)
  const proveAbortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    if (!showProver) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      setChallengeHex((cur) => cur || toHex(generateBalanceProofChallenge()))
    })
    return () => {
      active = false
    }
  }, [showProver])

  useEffect(() => {
    return () => {
      proveAbortRef.current?.abort()
    }
  }, [])

  // Verifier state
  const [verifyInput, setVerifyInput] = useState<string>(initialVerifyInput)
  const [showPolicyFields, setShowPolicyFields] = useState<boolean>(false)
  const [expectedDomain, setExpectedDomain] = useState<string>('')
  const [expectedChallenge, setExpectedChallenge] = useState<string>('')
  const [expectedMint, setExpectedMint] = useState<string>('')
  const [expectedThresholdInput, setExpectedThresholdInput] = useState<string>('')
  const [thresholdInputMode, setThresholdInputMode] = useState<'token' | 'base'>('token')
  const [requireExpiry, setRequireExpiry] = useState<boolean>(false)
  const [activeSample, setActiveSample] = useState<Mode3OfflineSample | null>(null)
  const [isOfflineSynthetic, setIsOfflineSynthetic] = useState<boolean>(initialVerifyIsOffline)
  const [untamperedBackup, setUntamperedBackup] = useState<string | null>(null)
  const [verifying, setVerifying] = useState<boolean>(false)
  const [verifyVerdict, setVerifyVerdict] = useState<'valid' | 'invalid' | 'error' | null>(null)
  const [verifyErrorCode, setVerifyErrorCode] = useState<string | null>(null)
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null)
  const [verifiedClaim, setVerifiedClaim] = useState<{
    summary: VerifiedBalanceProofSummary
    verifierDomain: string
    challengeHex: string
    meta: Mode3TokenMeta
    mode: 'live' | 'offline'
    cluster: 'mainnet' | 'devnet'
  } | null>(null)
  const verifySeqRef = useRef(0)

  useEffect(() => {
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyCluster(initialCluster)
      setVerifyVerdict(null)
      setVerifyErrorCode(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
    })
    return () => {
      active = false
    }
  }, [initialCluster])

  const activeGroup = useMemo(() => {
    return mintGroups.find((g) => g.mint === selectedMint) ?? mintGroups[0] ?? null
  }, [mintGroups, selectedMint])

  const activeMeta = activeGroup ? getTokenMeta(activeGroup.mint) : null

  const maxProvableUnits = activeGroup
    ? [...activeGroup.notes]
        .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
        .slice(0, 16)
        .reduce((acc, n) => acc + n.amount, 0n)
    : 0n

  const parsedThreshold = useMemo(() => {
    if (!activeGroup || !activeMeta) return null
    if (proofKind === 'ownership') return { value: 1n }
    return thresholdText.trim() ? parseHumanToBaseUnits(thresholdText, activeMeta.decimals) : null
  }, [activeGroup, activeMeta, proofKind, thresholdText])

  const plannedThresholdUnits =
    parsedThreshold && 'value' in parsedThreshold ? parsedThreshold.value : null

  const livePlan =
    activeGroup && plannedThresholdUnits
      ? planThresholdBalanceProof(
          filterNotesByMint(activeGroup.notes, activeGroup.mint),
          plannedThresholdUnits,
          stableLaneCounts ? { stableLaneCounts } : undefined,
        )
      : null

  const normalizedProverDomain = normalizeHostnameInput(verifierDomain)
  const domainWasUrlNormalized =
    verifierDomain.trim().length > 0 && normalizedProverDomain !== verifierDomain.trim()

  const proverDisabledReason = useMemo(() => {
    if (!activeGroup || !activeMeta) return null
    if (proofKind === 'threshold' && activeMeta.decimalsKnown === false) {
      return `Token decimals for ${activeMeta.symbol} are unknown. Resolve metadata on the balance card or switch to "Hidden asset" mode.`
    }
    if (proofKind === 'threshold' && !thresholdText.trim()) {
      return `Enter a minimum ${activeMeta.symbol} amount (or tap 25% / 50% / 100%).`
    }
    if (proofKind === 'threshold' && parsedThreshold && 'error' in parsedThreshold) {
      return parsedThreshold.error
    }
    if (!livePlan) {
      return `Threshold exceeds your max provable ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} (top 16 unspent notes).`
    }
    const domErr = validateDomainUi(verifierDomain)
    if (domErr) return domErr
    const cleanChal = challengeHex.trim().replace(/^0x/i, '')
    if (!/^[0-9a-fA-F]{64}$/.test(cleanChal)) {
      return 'Challenge must be 64 hex characters (click "New challenge" to generate one).'
    }
    return null
  }, [
    activeGroup,
    activeMeta,
    proofKind,
    thresholdText,
    parsedThreshold,
    livePlan,
    maxProvableUnits,
    verifierDomain,
    challengeHex,
  ])

  const verifierPreviewMint = useMemo(() => {
    if (expectedMint.trim()) return expectedMint.trim()
    try {
      const parsedMint = verifyInput.trim() ? parseProofInputFriendly(verifyInput).mint : ''
      return typeof parsedMint === 'string' && parsedMint.trim() ? parsedMint.trim() : WSOL_MINT
    } catch {
      return WSOL_MINT
    }
  }, [expectedMint, verifyInput])

  const verifierPreviewMeta = getTokenMeta(verifierPreviewMint)
  const effectiveThresholdInputMode: 'token' | 'base' =
    verifierPreviewMeta.decimalsKnown === false ? 'base' : thresholdInputMode

  const copyText = useCallback((value: string, tag: 'json' | 'header') => {
    if (!value) return
    void navigator.clipboard?.writeText(value).then(() => {
      setCopiedKey(tag)
      setTimeout(() => setCopiedKey((cur) => (cur === tag ? null : cur)), 1_500)
    })
  }, [])

  const handleGenerateProof = async () => {
    if (!keys || !activeGroup || !activeMeta || !buildWitnesses || proving) return
    setProveError(null)
    const domErr = validateDomainUi(verifierDomain)
    if (domErr) {
      setProveError(domErr)
      return
    }
    const cleanDomain = normalizeHostnameInput(verifierDomain)
    const cleanChallenge = challengeHex.trim().replace(/^0x/i, '')
    if (!/^[0-9a-fA-F]{64}$/.test(cleanChallenge)) {
      setProveError('Challenge must be 64 hex characters (click "New challenge").')
      return
    }
    if (!plannedThresholdUnits || plannedThresholdUnits < 1n) {
      setProveError('Enter a positive threshold amount.')
      return
    }
    if (!livePlan) {
      setProveError(
        `Insufficient unspent ${activeMeta.symbol} notes (max ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} across top 16 notes).`,
      )
      return
    }

    const mySeq = ++proveSeqRef.current
    proveAbortRef.current?.abort()
    const controller = new AbortController()
    proveAbortRef.current = controller

    setProving(true)
    setProveProgress('Syncing Merkle witness…')
    const t0 = nowMs()
    try {
      const flatNotes = livePlan.chunks.flatMap((ch) => ch.notes)
      const witnessBatch = await buildWitnesses(flatNotes)
      if (proveSeqRef.current !== mySeq || controller.signal.aborted) return

      let pathOffset = 0
      const subInputs = livePlan.chunks.map((chunk) => {
        const chunkPaths = witnessBatch.paths.slice(pathOffset, pathOffset + chunk.notes.length)
        pathOffset += chunk.notes.length
        return {
          notes: chunk.notes,
          merklePaths: chunkPaths,
          subThreshold: chunk.subThreshold,
          superRoot: witnessBatch.superRoot,
          rootRingKind: witnessBatch.rootRingKind,
          rootRingIdx: witnessBatch.rootRingIdx,
        }
      })

      const expiresAtUnix = expirySec > 0 ? nowUnixSec() + expirySec : 0
      const bundle = buildThresholdBalanceWitnesses({
        keys,
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        mint: activeGroup.mint,
        minThreshold: plannedThresholdUnits,
        verifierDomain: cleanDomain,
        challenge: cleanChallenge,
        expiresAtUnix,
        omitNf1: !hideArity,
        subInputs,
      })

      const provedOutputs = []
      for (let i = 0; i < bundle.subWitnesses.length; i++) {
        if (proveSeqRef.current !== mySeq || controller.signal.aborted) return
        setProveProgress(
          `Generating proof ${i + 1} of ${bundle.subWitnesses.length} on your device…`,
        )
        const sw = bundle.subWitnesses[i]!
        const { result } = await proveJoinsplitInBrowser(sw.witness)
        if (proveSeqRef.current !== mySeq || controller.signal.aborted) return
        provedOutputs.push(result)
      }
      if (proveSeqRef.current !== mySeq || controller.signal.aborted) return

      const proof = assembleThresholdBalanceProof(bundle, provedOutputs)
      const header = encodeBalanceProofHeader(proof)
      const prettyJson = JSON.stringify(proof, null, 2)
      setGeneratedProofJson(prettyJson)
      setGeneratedHeader(header)
      setGeneratedElapsedMs(Math.round(nowMs() - t0))
    } catch (err) {
      if (proveSeqRef.current !== mySeq || controller.signal.aborted) return
      setProveError(
        err instanceof Error ? err.message : 'Could not generate holdings proof. Try syncing first.',
      )
    } finally {
      if (proveSeqRef.current === mySeq) {
        setProving(false)
        setProveProgress(null)
      }
    }
  }

  const handleCancelProve = () => {
    proveSeqRef.current += 1
    proveAbortRef.current?.abort()
    setProving(false)
    setProveProgress(null)
    setProveError('Proof generation cancelled.')
  }

  const runVerification = useCallback(
    async (
      mode: 'live' | 'offline',
      overrides?: {
        rawInput?: string
        domain?: string
        challenge?: string
        mint?: string
        thresholdStr?: string
        thresholdMode?: 'token' | 'base'
        requireExp?: boolean
        clusterOverride?: 'mainnet' | 'devnet'
      },
    ) => {
      const mySeq = ++verifySeqRef.current
      const targetCluster = overrides?.clusterOverride ?? activeCluster
      setVerifying(true)
      setVerifyVerdict(null)
      setVerifyErrorCode(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
      const t0 = nowMs()
      try {
        const raw = overrides?.rawInput ?? verifyInput
        const proof = parseProofInputFriendly(raw)
        const rawDom = overrides?.domain ?? expectedDomain
        const rawChal = overrides?.challenge ?? expectedChallenge
        const rawMint = overrides?.mint ?? expectedMint
        const rawThr = overrides?.thresholdStr ?? expectedThresholdInput
        const thrMode = overrides?.thresholdMode ?? effectiveThresholdInputMode
        const reqExp = overrides?.requireExp ?? requireExpiry

        const expDomain = rawDom.trim() ? normalizeHostnameInput(rawDom) : proof.verifierDomain
        const expChallenge = (rawChal.trim() || proof.challengeHex).replace(/^0x/i, '')
        const expMint = rawMint.trim() || proof.mint
        let meta: Mode3TokenMeta = getTokenMeta(expMint)

        let expThresholdBase: string
        if (!rawThr.trim()) {
          expThresholdBase = proof.minThreshold
        } else if (thrMode === 'base' || meta.decimalsKnown === false) {
          const cleanInt = rawThr.trim().replace(/,/g, '')
          if (!/^\d+$/.test(cleanInt) || BigInt(cleanInt) < 1n || BigInt(cleanInt) > U64_MAX) {
            throw new Error(
              meta.decimalsKnown === false
                ? `Token decimals for ${meta.symbol} are unknown. Enter a whole integer in base units.`
                : 'Expected minimum threshold must be a positive whole number in base units.',
            )
          }
          expThresholdBase = cleanInt
        } else {
          const parsedUnits = parseHumanToBaseUnits(rawThr, meta.decimals)
          if ('error' in parsedUnits) {
            throw new Error(parsedUnits.error)
          }
          expThresholdBase = parsedUnits.value.toString()
        }

        const expectation = {
          programId: AUDREN_PROGRAM_ID,
          poolId: 0,
          mint: expMint,
          minThreshold: expThresholdBase,
          verifierDomain: expDomain,
          challenge: expChallenge,
          nowUnix: nowUnixSec(),
          requireExpiry: reqExp,
        }

        if (mode === 'offline') {
          const summary = verifyThresholdBalanceProofCrypto(proof, expectation)
          if (verifySeqRef.current !== mySeq) return
          const elapsed = Math.round(nowMs() - t0)
          const thresholdDisp = formatThresholdLabel(summary.provenThreshold, meta)
          setVerifyVerdict('valid')
          setVerifiedClaim({
            summary,
            verifierDomain: expDomain,
            challengeHex: expChallenge,
            meta,
            mode: 'offline',
            cluster: targetCluster,
          })
          setVerifyDetail(
            `Cryptographic proof valid (${elapsed} ms, offline check only; live Solana unspentness not queried) · ${thresholdDisp}`,
          )
          return
        }

        let resolvedOnChainDecimals: number | null = null
        const summary = await verifyHoldings(proof, expectation, {
          commitment: 'confirmed',
          fetchMultipleAccountsWithOwner: async (addresses, commitment) => {
            const needMintDecimals = meta.decimalsKnown === false
            const queryAddrs = needMintDecimals ? [...addresses, expMint] : [...addresses]
            const res = await fetch('/api/rpc/accounts', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                cluster: targetCluster,
                addresses: queryAddrs,
                commitment,
              }),
            })
            const json = (await res.json().catch(() => ({}))) as {
              accounts?: Array<string | null>
              owners?: Array<string | null>
              error?: string
            }
            if (
              !res.ok ||
              !Array.isArray(json.accounts) ||
              !Array.isArray(json.owners) ||
              json.owners.length !== json.accounts.length ||
              json.accounts.length !== queryAddrs.length
            ) {
              throw new AudrenBalanceProofError(
                'RPC_ERROR',
                json.error ?? `Solana RPC proxy returned HTTP ${res.status}`,
              )
            }
            if (needMintDecimals) {
              const mintB64 = json.accounts[queryAddrs.length - 1]
              const mintOwner = json.owners[queryAddrs.length - 1]
              if (
                typeof mintB64 === 'string' &&
                mintB64.length > 0 &&
                (mintOwner === CLASSIC_TOKEN_PROGRAM_ID || mintOwner === TOKEN_2022_PROGRAM_ID)
              ) {
                const mintBytes = fromBase64(mintB64)
                if (mintBytes.byteLength >= 82 && mintBytes[45] === 1 && mintBytes[44]! <= 18) {
                  resolvedOnChainDecimals = mintBytes[44]!
                }
              }
            }
            return json.accounts.slice(0, addresses.length).map((rawB64, idx) => {
              const owner = json.owners![idx]
              const hasData = rawB64 !== null && rawB64 !== undefined
              const hasOwner = typeof owner === 'string' && owner.length > 0
              if (!hasData && (owner === null || owner === undefined)) {
                return null
              }
              if (!hasData || !hasOwner || typeof rawB64 !== 'string') {
                throw new AudrenBalanceProofError(
                  'RPC_ERROR',
                  'Solana RPC proxy returned a malformed account entry.',
                )
              }
              return {
                owner,
                data: rawB64 === '' ? new Uint8Array(0) : fromBase64(rawB64),
              }
            })
          },
        })

        if (verifySeqRef.current !== mySeq) return
        if (resolvedOnChainDecimals !== null) {
          meta = { ...meta, decimals: resolvedOnChainDecimals, decimalsKnown: true }
        }
        const elapsed = Math.round(nowMs() - t0)
        const thresholdDisp = formatThresholdLabel(summary.provenThreshold, meta)
        setVerifyVerdict('valid')
        setVerifiedClaim({
          summary,
          verifierDomain: expDomain,
          challengeHex: expChallenge,
          meta,
          mode: 'live',
          cluster: targetCluster,
        })
        setVerifyDetail(
          `Confirmed live & unspent on Solana ${targetCluster === 'mainnet' ? 'Mainnet' : 'Devnet'} (${elapsed} ms · 1 RPC check) · ${thresholdDisp}`,
        )
      } catch (err) {
        if (verifySeqRef.current !== mySeq) return
        setVerifiedClaim(null)
        const isRpcOutage =
          (err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR') ||
          (err instanceof TypeError && /failed to fetch|networkerror|load failed/i.test(err.message))
        if (isRpcOutage) {
          setVerifyVerdict('error')
          setVerifyErrorCode('RPC_ERROR')
          setVerifyDetail(
            `${err instanceof Error ? err.message : 'Could not reach Solana RPC'}. Check your internet connection or click "Verify crypto (offline)" to inspect the math without RPC.`,
          )
          return
        }
        setVerifyVerdict('invalid')
        setVerifyErrorCode(err instanceof AudrenBalanceProofError ? err.code : null)
        setVerifyDetail(err instanceof Error ? err.message : 'Holdings proof verification failed.')
      } finally {
        if (verifySeqRef.current === mySeq) {
          setVerifying(false)
        }
      }
    },
    [
      verifyInput,
      expectedDomain,
      expectedChallenge,
      expectedMint,
      expectedThresholdInput,
      effectiveThresholdInputMode,
      requireExpiry,
      getTokenMeta,
      activeCluster,
    ],
  )

  const handleLoadOfflineSample = useCallback(
    (sample: Mode3OfflineSample) => {
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyInput(sample.header)
      setExpectedDomain('')
      setExpectedChallenge('')
      setExpectedMint('')
      setExpectedThresholdInput('')
      setRequireExpiry(false)
      setActiveSample(sample)
      setIsOfflineSynthetic(true)
      setUntamperedBackup(null)
      void runVerification('offline', {
        rawInput: sample.header,
        domain: '',
        challenge: '',
        mint: '',
        thresholdStr: '',
        requireExp: false,
      })
    },
    [runVerification],
  )

  // Handle Sandbox -> Verifier handoff (including repeat clicks via nonce)
  useEffect(() => {
    if (!initialVerifyInput) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyInput(initialVerifyInput)
      setActiveSample(null)
      setIsOfflineSynthetic(initialVerifyIsOffline)
      setExpectedDomain('')
      setExpectedChallenge('')
      setExpectedMint('')
      setExpectedThresholdInput('')
      setRequireExpiry(false)
      setUntamperedBackup(null)
      setVerifyVerdict(null)
      setVerifyErrorCode(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
    })
    return () => {
      active = false
    }
  }, [initialVerifyInput, initialVerifyNonce, initialVerifyIsOffline])

  // Auto-load requested preset sample from landing page deep-link (?mode=verify&sample=vip-sol)
  const loadedInitialSampleRef = useRef<string | null>(null)
  useEffect(() => {
    if (!initialSampleId || initialVerifyInput || loadedInitialSampleRef.current === initialSampleId) {
      return
    }
    const found = MODE3_OFFLINE_SAMPLES.find((s) => s.id === initialSampleId)
    if (!found) return
    loadedInitialSampleRef.current = initialSampleId
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      handleLoadOfflineSample(found)
    })
    return () => {
      active = false
    }
  }, [initialSampleId, initialVerifyInput, handleLoadOfflineSample])

  const handleLoadGeneratedIntoVerifier = (autoVerifyLive: boolean) => {
    if (!generatedHeader) return
    verifySeqRef.current += 1
    setVerifying(false)
    setVerifyInput(generatedHeader)
    setActiveSample(null)
    setIsOfflineSynthetic(false)
    setExpectedDomain('')
    setExpectedChallenge('')
    setExpectedMint('')
    setExpectedThresholdInput('')
    setRequireExpiry(expirySec > 0)
    setUntamperedBackup(null)
    setVerifyVerdict(null)
    setVerifyErrorCode(null)
    setVerifyDetail(null)
    setVerifiedClaim(null)
    if (autoVerifyLive) {
      void runVerification('live', {
        rawInput: generatedHeader,
        domain: '',
        challenge: '',
        mint: '',
        thresholdStr: '',
        requireExp: expirySec > 0,
      })
    }
  }

  const handleTamperOneBit = () => {
    if (!verifyInput.trim() || untamperedBackup !== null) return
    try {
      const parsed = parseProofInputFriendly(verifyInput)
      if (!parsed.proofs?.[0]?.proofHex) {
        setVerifyVerdict('invalid')
        setVerifyDetail('This proof does not contain a Groth16 proof hex payload to tamper with.')
        return
      }
      const backup = verifyInput
      const hex = parsed.proofs[0].proofHex
      const flippedChar = hex[0] === '0' ? '1' : '0'
      const mutated: ThresholdBalanceProof = {
        ...parsed,
        proofs: parsed.proofs.map((p, idx) =>
          idx === 0 ? { ...p, proofHex: flippedChar + hex.slice(1) } : p,
        ),
      }
      const mutatedStr = encodeBalanceProofHeader(mutated)
      setUntamperedBackup(backup)
      setVerifyInput(mutatedStr)
      void runVerification('offline', { rawInput: mutatedStr })
    } catch (err) {
      setVerifyVerdict('invalid')
      setVerifiedClaim(null)
      setVerifyDetail(
        err instanceof Error ? err.message : 'Paste a valid proof before testing 1-bit tamper.',
      )
    }
  }

  const handleRestoreUntampered = () => {
    if (!untamperedBackup) return
    const restored = untamperedBackup
    setVerifyInput(restored)
    setUntamperedBackup(null)
    void runVerification(isOfflineSynthetic ? 'offline' : 'live', { rawInput: restored })
  }

  const otherCluster: 'mainnet' | 'devnet' = activeCluster === 'mainnet' ? 'devnet' : 'mainnet'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {showProver && (
        <div className="lv-receipt-drawer">
          <div className="lv-receipt-head">
            <span className="lv-box-title">Prove your holdings (zero transaction fees, exact balance hidden)</span>
            <span className="lv-wallet-pill mono">Zero on-chain tx</span>
          </div>
          <p className="lv-receipt-copy">
            Prove you hold a shielded token (or at least a minimum amount like ≥ 20 SOL or ≥ 300
            USDC) without revealing your exact balance, wallet address, or other tokens. Proofs
            cannot spend your funds.
          </p>

          {!activeGroup || !activeMeta ? (
            <p className="lv-receipt-copy">
              Shield SOL or a token first to create a live zero-knowledge holdings proof from your
              private balance.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                <select
                  className="lv-select mono"
                  style={{ flex: '1 1 200px' }}
                  disabled={proving}
                  value={activeGroup.mint}
                  onChange={(e) => {
                    setSelectedMint(e.target.value)
                    setThresholdText('')
                    setProveError(null)
                  }}
                >
                  {mintGroups.map((g) => {
                    const meta = getTokenMeta(g.mint)
                    const amountStr =
                      meta.decimalsKnown === false
                        ? `${g.total.toString()} base units`
                        : formatBaseUnits(g.total, meta.decimals)
                    return (
                      <option key={g.mint} value={g.mint}>
                        {meta.symbol} · {amountStr} ({g.notes.length}{' '}
                        {g.notes.length === 1 ? 'note' : 'notes'})
                      </option>
                    )
                  })}
                </select>
                <div className="lv-priority-btns">
                  <button
                    type="button"
                    disabled={proving}
                    className={`lv-mini-btn ${proofKind === 'ownership' ? 'is-active' : ''}`}
                    onClick={() => {
                      setProofKind('ownership')
                      setProveError(null)
                    }}
                  >
                    Hidden asset (amount secret)
                  </button>
                  <button
                    type="button"
                    disabled={proving}
                    className={`lv-mini-btn ${proofKind === 'threshold' ? 'is-active' : ''}`}
                    onClick={() => {
                      setProofKind('threshold')
                      setProveError(null)
                    }}
                  >
                    At least X {activeMeta.symbol}
                  </button>
                </div>
              </div>

              {proofKind === 'threshold' && (
                <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                  <input
                    type="text"
                    inputMode="decimal"
                    disabled={proving}
                    className="lv-input mono"
                    style={{ flex: '1 1 180px' }}
                    value={thresholdText}
                    onChange={(e) => {
                      setThresholdText(e.target.value)
                      setProveError(null)
                    }}
                    placeholder={`Minimum ${activeMeta.symbol} to prove (e.g. 20)`}
                  />
                  {[25, 50, 100].map((pct) => (
                    <button
                      key={pct}
                      type="button"
                      disabled={proving}
                      className="lv-mini-btn"
                      onClick={() => {
                        const units = (maxProvableUnits * BigInt(pct)) / 100n
                        setThresholdText(
                          formatExactBaseUnits(units > 0n ? units : 1n, activeMeta.decimals),
                        )
                        setProveError(null)
                      }}
                    >
                      {pct}%
                    </button>
                  ))}
                </div>
              )}

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                  gap: '8px',
                }}
              >
                <input
                  type="text"
                  disabled={proving}
                  className="lv-input mono"
                  value={verifierDomain}
                  onChange={(e) => setVerifierDomain(e.target.value)}
                  placeholder="App or website domain (e.g. audren.xyz)"
                  aria-label="Verifier domain"
                />
                <select
                  className="lv-select mono"
                  disabled={proving}
                  value={String(expirySec)}
                  onChange={(e) => setExpirySec(Number(e.target.value))}
                  aria-label="Proof expiry"
                >
                  <option value="900">Expires in 15 min</option>
                  <option value="3600">Expires in 1 hour</option>
                  <option value="86400">Expires in 24 hours</option>
                  <option value="0">No expiration</option>
                </select>
              </div>
              {domainWasUrlNormalized && (
                <span style={{ fontSize: '12px', color: '#8a5a00' }}>
                  Will bind to bare hostname <code>{normalizedProverDomain}</code> (stripped protocol/path).
                </span>
              )}

              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                <input
                  type="text"
                  disabled={proving}
                  className="lv-input mono"
                  style={{ flex: '1 1 260px' }}
                  value={challengeHex}
                  onChange={(e) => setChallengeHex(e.target.value)}
                  placeholder="Verifier challenge (64 hex chars)"
                  aria-label="Verifier challenge hex"
                />
                <button
                  type="button"
                  disabled={proving}
                  className="lv-mini-btn"
                  onClick={() => setChallengeHex(toHex(generateBalanceProofChallenge()))}
                >
                  <RefreshCw size={12} /> New challenge
                </button>
              </div>

              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                  fontSize: '13px',
                  color: 'var(--ink-secondary)',
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  disabled={proving}
                  checked={hideArity}
                  onChange={(e) => setHideArity(e.target.checked)}
                />
                <span>Hide whether 1 or 2 notes are used (recommended for extra privacy)</span>
              </label>

              {plannedThresholdUnits && livePlan ? (
                <div style={{ fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                  Ready: uses {livePlan.chunks.reduce((a, c) => a + c.notes.length, 0)} private{' '}
                  {livePlan.chunks.reduce((a, c) => a + c.notes.length, 0) === 1 ? 'note' : 'notes'}{' '}
                  ({livePlan.chunks.length} {livePlan.chunks.length === 1 ? 'proof' : 'sub-proofs'}) ·
                  your exact balance stays hidden.
                </div>
              ) : proverDisabledReason ? (
                <div style={{ fontSize: '12.5px', color: '#8a5a00' }}>{proverDisabledReason}</div>
              ) : null}

              <div className="lv-receipt-actions">
                <button
                  type="button"
                  className="lv-mini-btn is-active"
                  disabled={proving || Boolean(proverDisabledReason)}
                  onClick={() => void handleGenerateProof()}
                >
                  {proving ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
                  {proving ? (proveProgress ?? 'Proving…') : 'Create holdings proof'}
                </button>
                {proving && (
                  <button type="button" className="lv-mini-btn" onClick={handleCancelProve}>
                    <X size={12} /> Cancel
                  </button>
                )}
                {generatedHeader && !proving && (
                  <>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => handleLoadGeneratedIntoVerifier(true)}
                    >
                      <ShieldCheck size={12} /> Verify live now ({activeCluster})
                    </button>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => copyText(generatedHeader, 'header')}
                    >
                      {copiedKey === 'header' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'header'
                        ? 'Copied proof token'
                        : `Copy proof token (${generatedHeader.length} B)`}
                    </button>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => copyText(generatedProofJson, 'json')}
                    >
                      {copiedKey === 'json' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'json' ? 'Copied JSON' : 'Copy JSON'}
                    </button>
                  </>
                )}
              </div>

              {proveError && <span className="lv-receipt-verdict is-forged">{proveError}</span>}

              {generatedHeader && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <span style={{ fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                    Created locally in {generatedElapsedMs ?? 0} ms · ready to share or send as{' '}
                    <code>{BALANCE_PROOF_HTTP_HEADER}</code>.
                  </span>
                  <textarea
                    className="lv-input mono"
                    rows={3}
                    readOnly
                    value={generatedHeader}
                    aria-label="Generated Mode 3 proof token"
                  />
                </div>
              )}

              <p className="lv-receipt-copy" style={{ marginBottom: 0 }}>
                Privacy tip: to confirm your balance has not already been spent, the verifier checks
                your note&apos;s spend mark on Solana. Make a quick private transfer to yourself
                afterward if you don&apos;t want them noticing when you spend that note later.
              </p>
            </div>
          )}
        </div>
      )}

      <div className="lv-receipt-drawer">
        <div className="lv-receipt-head">
          <span className="lv-box-title">Verify a holdings proof (instant · no wallet needed)</span>
          {allowClusterSwitch && (
            <div className="lv-priority-btns">
              <button
                type="button"
                className={`lv-mini-btn ${verifyCluster === 'mainnet' ? 'is-active' : ''}`}
                onClick={() => {
                  setVerifyCluster('mainnet')
                  if (!isOfflineSynthetic) {
                    verifySeqRef.current += 1
                    setVerifying(false)
                    setVerifyVerdict(null)
                    setVerifyErrorCode(null)
                    setVerifyDetail(null)
                    setVerifiedClaim(null)
                  }
                }}
              >
                Mainnet
              </button>
              <button
                type="button"
                className={`lv-mini-btn ${verifyCluster === 'devnet' ? 'is-active' : ''}`}
                onClick={() => {
                  setVerifyCluster('devnet')
                  if (!isOfflineSynthetic) {
                    verifySeqRef.current += 1
                    setVerifying(false)
                    setVerifyVerdict(null)
                    setVerifyErrorCode(null)
                    setVerifyDetail(null)
                    setVerifiedClaim(null)
                  }
                }}
              >
                Devnet
              </button>
            </div>
          )}
        </div>
        <p className="lv-receipt-copy">
          Paste any holdings proof token or JSON below to check its zero-knowledge math right in
          your browser and confirm on Solana that the funds are still unspent, with zero wallet
          required.
        </p>

        {/* Interactive real Groth16 sample proofs */}
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '8px',
            padding: '12px 14px',
            borderRadius: '10px',
            background: 'rgba(22, 22, 20, 0.035)',
            border: '1px solid rgba(22, 22, 20, 0.1)',
            marginBottom: '10px',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span style={{ fontSize: '12.5px', fontWeight: 500, color: 'var(--ink)' }}>
              Don&apos;t have a proof handy? Click a real zero-knowledge sample:
            </span>
            {onOpenSandbox && (
              <button type="button" className="lv-mini-btn" onClick={onOpenSandbox}>
                Or create a live Devnet proof →
              </button>
            )}
          </div>
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            {MODE3_OFFLINE_SAMPLES.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className={`lv-mini-btn ${activeSample?.id === sample.id ? 'is-active' : ''}`}
                onClick={() => handleLoadOfflineSample(sample)}
              >
                {sample.label}
              </button>
            ))}
          </div>
          {activeSample && (
            <div style={{ fontSize: '12.5px', color: 'var(--ink-secondary)', lineHeight: 1.5 }}>
              <span className="lv-strong">Scenario:</span> {activeSample.story}{' '}
              <span style={{ color: 'var(--ink)' }}>
                ({activeSample.hiddenBalanceLabel} · offline demo root
                {activeSample.id === 'expired'
                  ? '; timestamp intentionally expired so you can watch expiry enforcement reject it'
                  : (
                    <>
                      ; try <span className="lv-strong">Test 1-bit tamper</span> below to watch forged math fail
                    </>
                  )}
                )
              </span>
            </div>
          )}
        </div>

        {isOfflineSynthetic && !activeSample && (
          <div className="lv-notice-bar" role="status" style={{ marginBottom: '10px' }}>
            <span style={{ flex: 1, fontSize: '13px' }}>
              This proof was generated in Offline Sandbox mode (synthetic Merkle root), so live
              Solana RPC verification does not apply. Use <span className="lv-strong">Verify crypto (offline)</span>{' '}
              or <span className="lv-strong">Test 1-bit tamper</span>.
            </span>
          </div>
        )}

        <textarea
          className="lv-input mono"
          rows={4}
          value={verifyInput}
          onChange={(e) => {
            verifySeqRef.current += 1
            setVerifying(false)
            setVerifyInput(e.target.value)
            setActiveSample(null)
            setIsOfflineSynthetic(false)
            setUntamperedBackup(null)
            setVerifyVerdict(null)
            setVerifyErrorCode(null)
            setVerifyDetail(null)
            setVerifiedClaim(null)
          }}
          placeholder="Paste a holdings proof token (X-Audren-Holdings-Proof) or JSON payload…"
          aria-label="Mode 3 holdings proof input"
        />

        {/* Collapsible optional verifier rules so normal users aren't hit by 4 hex fields */}
        <div style={{ marginTop: '8px' }}>
          <button
            type="button"
            className="lv-mini-btn"
            aria-expanded={showPolicyFields}
            onClick={() => setShowPolicyFields((v) => !v)}
          >
            <ChevronDown
              size={13}
              style={{
                transform: showPolicyFields ? 'rotate(180deg)' : 'none',
                transition: 'transform 140ms ease',
              }}
            />
            {showPolicyFields
              ? 'Hide custom verifier rules'
              : 'Optional: Enforce custom rules (domain, challenge, token, minimum)'}
          </button>

          {showPolicyFields && (
            <div
              style={{
                marginTop: '8px',
                padding: '10px 12px',
                borderRadius: '8px',
                border: '1px solid rgba(22, 22, 20, 0.1)',
                display: 'flex',
                flexDirection: 'column',
                gap: '8px',
              }}
            >
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                  gap: '8px',
                }}
              >
                <input
                  type="text"
                  className="lv-input mono"
                  value={expectedDomain}
                  onChange={(e) => setExpectedDomain(e.target.value)}
                  placeholder="Expected domain (e.g. vip.audren.xyz)"
                  aria-label="Expected verifier domain"
                />
                <input
                  type="text"
                  className="lv-input mono"
                  value={expectedChallenge}
                  onChange={(e) => setExpectedChallenge(e.target.value)}
                  placeholder="Expected 64-hex challenge (optional)"
                  aria-label="Expected challenge hex"
                />
                <select
                  className="lv-select mono"
                  value={
                    expectedMint === ''
                      ? ''
                      : expectedMint === WSOL_MINT
                        ? WSOL_MINT
                        : expectedMint === USDC_MAINNET_MINT
                          ? USDC_MAINNET_MINT
                          : expectedMint === USDC_DEVNET_MINT
                            ? USDC_DEVNET_MINT
                            : '__custom__'
                  }
                  onChange={(e) => {
                    const v = e.target.value
                    if (v === '__custom__') return
                    setExpectedMint(v)
                  }}
                  aria-label="Expected token preset"
                >
                  <option value="">Any token in proof</option>
                  <option value={WSOL_MINT}>Require SOL (WSOL)</option>
                  <option value={USDC_MAINNET_MINT}>Require USDC (Mainnet)</option>
                  <option value={USDC_DEVNET_MINT}>Require USDC (Devnet)</option>
                  {expectedMint &&
                    expectedMint !== WSOL_MINT &&
                    expectedMint !== USDC_MAINNET_MINT &&
                    expectedMint !== USDC_DEVNET_MINT && (
                      <option value="__custom__">Custom mint ({shortHash(expectedMint, 4, 4)})</option>
                    )}
                </select>
                <input
                  type="text"
                  className="lv-input mono"
                  value={expectedThresholdInput}
                  onChange={(e) => setExpectedThresholdInput(e.target.value)}
                  placeholder={
                    effectiveThresholdInputMode === 'base'
                      ? 'Min base units (optional)'
                      : `Min ${verifierPreviewMeta.symbol} (e.g. 20)`
                  }
                  aria-label={
                    effectiveThresholdInputMode === 'base'
                      ? 'Expected minimum threshold in base units'
                      : `Expected minimum threshold in ${verifierPreviewMeta.symbol}`
                  }
                />
              </div>

              <input
                type="text"
                className="lv-input mono"
                value={expectedMint}
                onChange={(e) => setExpectedMint(e.target.value)}
                placeholder="Or paste any custom SPL / Token-2022 mint address (optional)"
                aria-label="Expected mint Base58"
              />

              <div
                style={{
                  display: 'flex',
                  gap: '12px',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                }}
              >
                <div className="lv-priority-btns">
                  <button
                    type="button"
                    className={`lv-mini-btn ${effectiveThresholdInputMode === 'token' ? 'is-active' : ''}`}
                    disabled={verifierPreviewMeta.decimalsKnown === false}
                    onClick={() => {
                      if (effectiveThresholdInputMode === 'token') return
                      const clean = expectedThresholdInput.trim().replace(/,/g, '')
                      if (/^\d+$/.test(clean)) {
                        setExpectedThresholdInput(
                          formatExactBaseUnits(BigInt(clean), verifierPreviewMeta.decimals),
                        )
                      }
                      setThresholdInputMode('token')
                    }}
                  >
                    {verifierPreviewMeta.symbol} units
                  </button>
                  <button
                    type="button"
                    className={`lv-mini-btn ${effectiveThresholdInputMode === 'base' ? 'is-active' : ''}`}
                    onClick={() => {
                      if (effectiveThresholdInputMode === 'base') return
                      const parsed = parseHumanToBaseUnits(
                        expectedThresholdInput,
                        verifierPreviewMeta.decimals,
                      )
                      if ('value' in parsed) {
                        setExpectedThresholdInput(parsed.value.toString())
                      }
                      setThresholdInputMode('base')
                    }}
                  >
                    Base units
                  </button>
                </div>
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    fontSize: '13px',
                    color: 'var(--ink-secondary)',
                    cursor: 'pointer',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={requireExpiry}
                    onChange={(e) => setRequireExpiry(e.target.checked)}
                  />
                  <span>Proof must have an expiration time</span>
                </label>
              </div>
            </div>
          )}
        </div>

        <div className="lv-receipt-actions" style={{ marginTop: '10px' }}>
          {!isOfflineSynthetic && (
            <button
              type="button"
              className="lv-mini-btn is-active"
              disabled={verifying || !verifyInput.trim()}
              onClick={() => void runVerification('live')}
            >
              {verifying ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
              {verifying ? 'Checking Solana…' : `Verify live (${activeCluster})`}
            </button>
          )}
          <button
            type="button"
            className={`lv-mini-btn ${isOfflineSynthetic ? 'is-active' : ''}`}
            disabled={verifying || !verifyInput.trim()}
            onClick={() => void runVerification('offline')}
          >
            <ShieldCheck size={13} /> Verify crypto (offline)
          </button>
          <button
            type="button"
            className="lv-mini-btn"
            disabled={verifying || !verifyInput.trim() || untamperedBackup !== null}
            onClick={handleTamperOneBit}
          >
            <ShieldAlert size={13} /> {untamperedBackup ? 'Tampered (1 bit flipped)' : 'Test 1-bit tamper'}
          </button>
          {untamperedBackup && (
            <button
              type="button"
              className="lv-mini-btn"
              disabled={verifying}
              onClick={handleRestoreUntampered}
            >
              <RotateCcw size={13} /> Restore untampered
            </button>
          )}
        </div>

        {verifyVerdict && (
          <div style={{ marginTop: '10px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {verifyVerdict === 'error' ? (
              <div
                className="lv-notice-bar"
                role="alert"
                style={{ borderColor: 'rgba(180, 115, 0, 0.35)', background: 'rgba(245, 190, 50, 0.1)' }}
              >
                <AlertTriangle size={15} style={{ flexShrink: 0, color: '#8a5a00' }} />
                <span style={{ flex: 1, fontSize: '13px' }}>
                  <span className="lv-strong">RPC unavailable ·</span> {verifyDetail}
                </span>
              </div>
            ) : (
              <span
                className={`lv-receipt-verdict ${verifyVerdict === 'valid' ? 'is-valid' : 'is-forged'}`}
              >
                {verifyVerdict === 'valid'
                  ? `Valid · ${verifyDetail ?? 'Proof verified'}`
                  : `Invalid · ${verifyDetail ?? 'Verification failed'}`}
              </span>
            )}

            {verifyVerdict === 'invalid' && verifyErrorCode === 'ROOT_MISMATCH' && allowClusterSwitch && (
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="lv-mini-btn"
                  onClick={() => {
                    setVerifyCluster(otherCluster)
                    void runVerification('live', { clusterOverride: otherCluster })
                  }}
                >
                  Switch to {otherCluster === 'mainnet' ? 'Mainnet' : 'Devnet'} &amp; retry
                </button>
                <button
                  type="button"
                  className="lv-mini-btn"
                  onClick={() => void runVerification('offline')}
                >
                  Check offline math only
                </button>
              </div>
            )}

            {verifyVerdict === 'valid' && verifiedClaim && (
              <div className="lv-balance-list">
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">Proven claim (exact balance hidden)</span>
                    <span className="mono">
                      Bound to: {verifiedClaim.verifierDomain} ·{' '}
                      {verifiedClaim.mode === 'live'
                        ? `Live unspent on ${verifiedClaim.cluster}`
                        : 'Offline math check (synthetic or unqueried root)'}
                    </span>
                  </div>
                  <span className="mono" style={{ fontWeight: 500 }}>
                    {formatThresholdLabel(verifiedClaim.summary.provenThreshold, verifiedClaim.meta)}
                  </span>
                </div>
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">Cryptographic details</span>
                    <span className="mono">
                      Token: {shortHash(verifiedClaim.summary.mint, 8, 6)} · Challenge:{' '}
                      {shortHash(verifiedClaim.challengeHex, 8, 6)} ·{' '}
                      {verifiedClaim.summary.subProofCount}{' '}
                      {verifiedClaim.summary.subProofCount === 1 ? 'proof' : 'sub-proofs'} ·{' '}
                      {verifiedClaim.summary.uniqueNullifiers.length}{' '}
                      {verifiedClaim.summary.uniqueNullifiers.length === 1 ? 'spend mark' : 'spend marks'}
                    </span>
                  </div>
                  <span className="mono">
                    {verifiedClaim.summary.expiresAtUnix > 0n
                      ? (() => {
                          const d = new Date(Number(verifiedClaim.summary.expiresAtUnix) * 1000)
                          return Number.isFinite(d.getTime())
                            ? `Exp ${d.toISOString().replace('.000Z', 'Z')}`
                            : `Exp unix ${verifiedClaim.summary.expiresAtUnix.toString()}`
                        })()
                      : 'No expiry set'}
                  </span>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
