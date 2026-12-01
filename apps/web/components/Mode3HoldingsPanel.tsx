'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Check,
  Copy,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import {
  AUDREN_PROGRAM_ID,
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
import { WELL_KNOWN_TOKENS, shortHash } from '@/lib/protocol'

// Real vk_id = 0 BN254 Groth16 Mode 3 proof from spec/test-vectors.json (1,000,000 lamports = 0.001 SOL).
// Used solely by the "Load offline sample" crypto demo so visitors without a wallet can test
// pure-JS @noble/curves/bn254 pairing verification and 1-bit tamper rejection directly in the browser.
const SAMPLE_CANONICAL_PROOF_HEADER =
  'eyJzY2hlbWEiOiJhdWRyZW4tYmFsYW5jZS1wcm9vZi92MSIsInByb2dyYW1JZCI6IkFVRFJCSzZrVmtRb0VHbTNFQjdzd2QzNFNVUHFySFplTkVrQjV2WldWU3YzIiwicG9vbElkIjowLCJ2a0lkIjowLCJtaW50IjoiU28xMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMiIsIm1pblRocmVzaG9sZCI6IjEwMDAwMDAiLCJ2ZXJpZmllckRvbWFpbiI6ImF1ZHJlbi54eXoiLCJjaGFsbGVuZ2VIZXgiOiJjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzYzNjM2MzIiwiZXhwaXJlc0F0VW5peCI6MjAwMDAwMDAwMCwicHJvb2ZzIjpbeyJzdWJUaHJlc2hvbGQiOiIxMDAwMDAwIiwic3VwZXJSb290SGV4IjoiMDVlMDkzNjZiMWI5NjYxOGRjNjEwNzMzNzdmYzQ0NDUzZmZlMWRhZjRhYTA3MTJkYWZlNjAwMzhhNGQ5NTNlZCIsInJvb3RSaW5nS2luZCI6MSwicm9vdFJpbmdJZHgiOjAsIm51bGxpZmllcnNIZXgiOlsiMmVmNWYzNmZhYmViYmU3YTY3ZGVhMGEwZDhiOWZkM2Y3ZGVmM2QzZDUxNmI3MDlmMzM1ZWExMDA5ODMyZmVkOSIsIjEzZGU4ZGUwOGE2MzJiMjk3YjJjYmNkNzk5MTE5OWZkNzJiM2UyNzliNGEwYTAwZDU5ZGZlZDA0Mjc2YzhhYzIiXSwib3V0Q29tbWl0bWVudHNIZXgiOlsiMGJmYzFhMWJjMDliYmZiZDkxMzIxMjczZmE4NjMyZTMzZDRhNjlmZDFhNmZiYjM5ZTc2OWRkN2RiZDMwODliOSIsIjFhODMyMTM1OGM5MGIwY2QwNGEwNzNjODA5MWRhNGEyY2ZmZGY3ODVlN2YzNThiZTg0NDk0ZDdmMmQxNGY5NDciLCIxOTU2YTkyZmNmZmRhYzNmZmY2MmFlNmZhZGY4Y2FiZGY2Y2MyNDMxZDNkMDA5MDY4NzJlNWQwOTA4MzE0ZDMyIl0sInByb29mSGV4IjoiOWE2M2NlZjZhMDViZGJiYzgzOTc4NDc1NWJiM2RkMDZjNDAxYWI5NmU1MTYwNjM1NWE0NTQxMDA5ZTdmZGY3NzBjMTliMzliYzRmOWU3YTlhODIzYjk2NzUzMjY5Njc3YzVhZWQ1NGVhNjAzZmI3M2RmYjE1YmU3ZDQxOWE1YmYwYzZlZmFjNDY3NzBhNDgxYTY5ZmM5MTg4OTBjOGY1YjllY2M0ZGFjZGIwZjBmYmIxNDY2OTM4YmYwOWNkMTYxMDAyYjFiYWY0N2FjZjE2OTE5NzE5ODAxOGM5N2YxMjJlMGZmYzEwMGQxMzMwYWFhODUwNGQ5NjhmNTM2MTY1YzI1MDFjOTkxZmU3Mzc4NzUwNzY3ZGJmMWY1OTIzNDA0NzJhZDEzMzkyZjU2ODZlOTczNzU4N2MxYjFlZTcwZTkwNDZlZGQ4YzA0M2Q0ZjAxN2ExYzFlNjI0MjM4NWRmZmQ5YWEyNTY3YmM3YWZhMTE0MDYwNzU2YWZhMmY1YjMyIn1dfQ'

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
  getTokenMeta?: (mintB58: string) => Mode3TokenMeta
  buildWitnesses?: (notes: readonly OwnedNote[]) => Promise<Mode3WitnessBatch>
  /** Optional proof JSON or compact header preloaded into the verifier. */
  initialVerifyInput?: string
  /** Optional jump handler to open the Free Devnet Sandbox for generating a live Devnet proof. */
  onOpenSandbox?: () => void
}

function defaultGetTokenMeta(mintB58: string): Mode3TokenMeta {
  if (mintB58 === WSOL_MINT) return { symbol: 'SOL', decimals: 9 }
  const wk = Object.prototype.hasOwnProperty.call(WELL_KNOWN_TOKENS, mintB58)
    ? WELL_KNOWN_TOKENS[mintB58]
    : undefined
  if (wk) return { symbol: wk.symbol, decimals: wk.decimals }
  return { symbol: shortHash(mintB58, 4, 4), decimals: 6 }
}

const U64_MAX = 0xffff_ffff_ffff_ffffn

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

function parseHumanToBaseUnits(raw: string, decimals: number): bigint | null {
  const s = raw.trim().replace(/,/g, '')
  if (!/^\d+(\.\d+)?$/.test(s)) return null
  const [wholePart, fracPart = ''] = s.split('.')
  if (fracPart.length > decimals) return null
  const paddedFrac = fracPart.padEnd(decimals, '0')
  const combined = `${wholePart}${paddedFrac}`
  try {
    const val = BigInt(combined)
    return val > 0n && val <= U64_MAX ? val : null
  } catch {
    return null
  }
}

function parseProofInput(raw: string): ThresholdBalanceProof {
  const trimmed = raw.trim()
  if (!trimmed) throw new Error('Paste a Mode 3 proof JSON or X-Audren-Holdings-Proof header')
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed) as ThresholdBalanceProof
    if (!parsed || typeof parsed !== 'object' || parsed.schema !== BALANCE_PROOF_SCHEMA) {
      throw new Error(`Expected schema "${BALANCE_PROOF_SCHEMA}"`)
    }
    return parsed
  }
  return decodeBalanceProofHeader(trimmed)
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
  getTokenMeta = defaultGetTokenMeta,
  buildWitnesses,
  initialVerifyInput = '',
  onOpenSandbox,
}: Mode3HoldingsPanelProps) {
  const [verifyCluster, setVerifyCluster] = useState<'mainnet' | 'devnet'>(initialCluster)
  const activeCluster = allowClusterSwitch ? verifyCluster : initialCluster

  useEffect(() => {
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      setVerifyCluster(initialCluster)
    })
    return () => {
      active = false
    }
  }, [initialCluster])

  // Group unspent notes by mint for the prover asset picker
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

  // Prover state (challenge initialized on client mount to avoid SSR hydration mismatch)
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

  // Verifier state
  const [verifyInput, setVerifyInput] = useState<string>(initialVerifyInput)
  const [expectedDomain, setExpectedDomain] = useState<string>('')
  const [expectedChallenge, setExpectedChallenge] = useState<string>('')
  const [expectedMint, setExpectedMint] = useState<string>('')
  const [expectedThresholdInput, setExpectedThresholdInput] = useState<string>('')
  const [thresholdInputMode, setThresholdInputMode] = useState<'token' | 'base'>('token')
  const [requireExpiry, setRequireExpiry] = useState<boolean>(true)
  const [isOfflineSampleLoaded, setIsOfflineSampleLoaded] = useState<boolean>(false)
  const [untamperedBackup, setUntamperedBackup] = useState<string | null>(null)
  const [verifying, setVerifying] = useState<boolean>(false)
  const [verifyVerdict, setVerifyVerdict] = useState<'valid' | 'invalid' | null>(null)
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null)
  const [verifiedClaim, setVerifiedClaim] = useState<{
    summary: VerifiedBalanceProofSummary
    verifierDomain: string
    challengeHex: string
  } | null>(null)
  const verifySeqRef = useRef(0)

  useEffect(() => {
    if (!initialVerifyInput) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyInput(initialVerifyInput)
      setIsOfflineSampleLoaded(false)
      setUntamperedBackup(null)
      setVerifyVerdict(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
    })
    return () => {
      active = false
    }
  }, [initialVerifyInput])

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

  const plannedThresholdUnits =
    !activeGroup || !activeMeta
      ? null
      : proofKind === 'ownership'
        ? 1n
        : thresholdText.trim()
          ? parseHumanToBaseUnits(thresholdText, activeMeta.decimals)
          : null

  const livePlan =
    activeGroup && plannedThresholdUnits
      ? planThresholdBalanceProof(
          filterNotesByMint(activeGroup.notes, activeGroup.mint),
          plannedThresholdUnits,
        )
      : null

  const proverDisabledReason = useMemo(() => {
    if (!activeGroup || !activeMeta) return null
    if (proofKind === 'threshold' && activeMeta.decimalsKnown === false) {
      return `Token decimals for ${activeMeta.symbol} are not resolved yet. Resolve metadata on the balance card or switch to Hidden asset (>= 1).`
    }
    if (proofKind === 'threshold' && !thresholdText.trim()) {
      return `Enter a minimum ${activeMeta.symbol} threshold or pick a preset above.`
    }
    if (proofKind === 'threshold' && !plannedThresholdUnits) {
      return `Enter a positive amount within ${activeMeta.decimals} decimal places.`
    }
    if (!livePlan) {
      return `Threshold exceeds max provable ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} (top 16 unspent notes).`
    }
    if (!verifierDomain.trim()) {
      return 'Enter a verifier domain (for example: audren.xyz).'
    }
    const cleanChal = challengeHex.trim().replace(/^0x/i, '')
    if (!/^[0-9a-fA-F]{64}$/.test(cleanChal)) {
      return 'Challenge must be 64 hex characters (32 bytes).'
    }
    return null
  }, [
    activeGroup,
    activeMeta,
    proofKind,
    thresholdText,
    plannedThresholdUnits,
    livePlan,
    maxProvableUnits,
    verifierDomain,
    challengeHex,
  ])

  const verifierPreviewMint = useMemo(() => {
    if (expectedMint.trim()) return expectedMint.trim()
    try {
      const parsedMint = verifyInput.trim() ? parseProofInput(verifyInput).mint : ''
      return typeof parsedMint === 'string' && parsedMint.trim() ? parsedMint.trim() : WSOL_MINT
    } catch {
      return WSOL_MINT
    }
  }, [expectedMint, verifyInput])

  const verifierPreviewMeta = getTokenMeta(verifierPreviewMint)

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
    const cleanDomain = verifierDomain.trim()
    if (!cleanDomain) {
      setProveError('Verifier domain is required (for example: audren.xyz).')
      return
    }
    const cleanChallenge = challengeHex.trim().replace(/^0x/i, '')
    if (!/^[0-9a-fA-F]{64}$/.test(cleanChallenge)) {
      setProveError('Challenge must be a 64-character hex string (32 bytes).')
      return
    }
    if (!plannedThresholdUnits || plannedThresholdUnits < 1n) {
      setProveError('Enter a positive threshold amount within token decimals.')
      return
    }
    if (!livePlan) {
      setProveError(
        `Insufficient unspent ${activeMeta.symbol} notes (max ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} across top 16 notes).`,
      )
      return
    }

    setProving(true)
    setProveProgress('Reconstructing Merkle witnesses…')
    const t0 = nowMs()
    try {
      const flatNotes = livePlan.chunks.flatMap((c) => c.notes)
      const witnessBatch = await buildWitnesses(flatNotes)
      const subInputs = []
      let offset = 0
      for (const chunk of livePlan.chunks) {
        const merklePaths = witnessBatch.paths.slice(offset, offset + chunk.notes.length)
        offset += chunk.notes.length
        subInputs.push({
          notes: chunk.notes,
          merklePaths,
          subThreshold: chunk.subThreshold,
          superRoot: witnessBatch.superRoot,
          rootRingKind: witnessBatch.rootRingKind,
          rootRingIdx: witnessBatch.rootRingIdx,
        })
      }

      const expiresAtUnix = expirySec > 0 ? nowUnixSec() + expirySec : 0

      const prepared = buildThresholdBalanceWitnesses({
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

      const proved = []
      for (let i = 0; i < prepared.subWitnesses.length; i++) {
        setProveProgress(
          `Proving BN254 Groth16 sub-proof ${i + 1}/${prepared.subWitnesses.length} in Web Worker…`,
        )
        const { result } = await proveJoinsplitInBrowser(prepared.subWitnesses[i]!.witness)
        proved.push(result)
      }

      const proof = assembleThresholdBalanceProof(prepared, proved)
      const jsonStr = JSON.stringify(proof, null, 2)
      const headerStr = encodeBalanceProofHeader(proof)
      setGeneratedProofJson(jsonStr)
      setGeneratedHeader(headerStr)
      setGeneratedElapsedMs(Math.round(nowMs() - t0))
      setProveProgress(null)
    } catch (err) {
      setProveError(err instanceof Error ? err.message : 'Failed to generate Mode 3 holdings proof')
      setProveProgress(null)
    } finally {
      setProving(false)
    }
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
      },
    ) => {
      const mySeq = ++verifySeqRef.current
      setVerifying(true)
      setVerifyVerdict(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
      const t0 = nowMs()
      try {
        const raw = overrides?.rawInput ?? verifyInput
        const proof = parseProofInput(raw)
        const rawDom = overrides?.domain ?? expectedDomain
        const rawChal = overrides?.challenge ?? expectedChallenge
        const rawMint = overrides?.mint ?? expectedMint
        const rawThr = overrides?.thresholdStr ?? expectedThresholdInput
        const thrMode = overrides?.thresholdMode ?? thresholdInputMode
        const reqExp = overrides?.requireExp ?? requireExpiry

        const expDomain = rawDom.trim() || proof.verifierDomain
        const expChallenge = (rawChal.trim() || proof.challengeHex).replace(/^0x/i, '')
        const expMint = rawMint.trim() || proof.mint
        const meta = getTokenMeta(expMint)

        let expThresholdBase: string
        if (!rawThr.trim()) {
          expThresholdBase = proof.minThreshold
        } else if (thrMode === 'base') {
          if (!/^\d+$/.test(rawThr.trim())) {
            throw new Error('Expected minimum threshold must be a positive decimal integer in base units')
          }
          expThresholdBase = rawThr.trim()
        } else {
          const parsedUnits = parseHumanToBaseUnits(rawThr, meta.decimals)
          if (!parsedUnits) {
            throw new Error(
              `Expected minimum ${meta.symbol} must be a positive number within ${meta.decimals} decimals`,
            )
          }
          expThresholdBase = parsedUnits.toString()
        }

        const inspectedDirectly =
          !rawDom.trim() || !rawChal.trim() || !rawMint.trim() || !rawThr.trim()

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
          const thresholdDisp =
            summary.provenThreshold === 1n
              ? `hidden ${meta.symbol} ownership (>= 1 base unit)`
              : `>= ${formatBaseUnits(summary.provenThreshold, meta.decimals)} ${meta.symbol}`
          const noExpiryNote =
            summary.expiresAtUnix === 0n ? ' · no expiry set (expiresAtUnix = 0)' : ''
          setVerifyVerdict('valid')
          setVerifiedClaim({ summary, verifierDomain: expDomain, challengeHex: expChallenge })
          setVerifyDetail(
            `Groth16 pairing valid (${elapsed} ms, offline crypto only · live Solana root and unspentness not queried) · ${thresholdDisp} · ${summary.subProofCount} sub-proof${summary.subProofCount === 1 ? '' : 's'} · ${summary.uniqueNullifiers.length} nullifiers${noExpiryNote}${inspectedDirectly ? ' · confirm domain, challenge, mint, and threshold match your own expectation' : ''}`,
          )
          return
        }

        const summary = await verifyHoldings(proof, expectation, {
          commitment: 'confirmed',
          fetchMultipleAccountsWithOwner: async (addresses, commitment) => {
            const res = await fetch('/api/rpc/accounts', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                cluster: activeCluster,
                addresses,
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
              json.owners.length !== json.accounts.length
            ) {
              throw new Error(json.error ?? `RPC accounts proxy failed (HTTP ${res.status})`)
            }
            return json.accounts.map((rawB64, idx) => {
              const owner = json.owners![idx]
              const hasData = rawB64 !== null && rawB64 !== undefined
              const hasOwner = typeof owner === 'string' && owner.length > 0
              if (!hasData && (owner === null || owner === undefined)) {
                return null
              }
              if (!hasData || !hasOwner || typeof rawB64 !== 'string') {
                throw new Error('RPC accounts proxy returned malformed account entry')
              }
              return {
                owner,
                data: rawB64 === '' ? new Uint8Array(0) : fromBase64(rawB64),
              }
            })
          },
        })

        if (verifySeqRef.current !== mySeq) return
        const elapsed = Math.round(nowMs() - t0)
        const thresholdDisp =
          summary.provenThreshold === 1n
            ? `hidden ${meta.symbol} ownership (>= 1 base unit)`
            : `>= ${formatBaseUnits(summary.provenThreshold, meta.decimals)} ${meta.symbol}`
        const noExpiryNote =
          summary.expiresAtUnix === 0n ? ' · no expiry set (expiresAtUnix = 0)' : ''
        setVerifyVerdict('valid')
        setVerifiedClaim({ summary, verifierDomain: expDomain, challengeHex: expChallenge })
        setVerifyDetail(
          `Live unspent on ${activeCluster} (${elapsed} ms, pure-JS BN254 pairing + 1 RPC batch) · ${thresholdDisp} · ${summary.subProofCount} sub-proof${summary.subProofCount === 1 ? '' : 's'} · ${summary.uniqueNullifiers.length} unspent nullifiers · GlobalRootHistory verified${noExpiryNote}${inspectedDirectly ? ' · confirm domain, challenge, mint, and threshold match your own expectation' : ''}`,
        )
      } catch (err) {
        if (verifySeqRef.current !== mySeq) return
        setVerifyVerdict('invalid')
        setVerifiedClaim(null)
        setVerifyDetail(err instanceof Error ? err.message : 'Mode 3 proof verification failed')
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
      thresholdInputMode,
      requireExpiry,
      getTokenMeta,
      activeCluster,
    ],
  )

  const handleLoadGeneratedIntoVerifier = (autoVerifyLive: boolean) => {
    if (!generatedProofJson) return
    try {
      const parsed = parseProofInput(generatedProofJson)
      const meta = getTokenMeta(parsed.mint)
      const thresholdFormatted =
        thresholdInputMode === 'base'
          ? parsed.minThreshold
          : formatExactBaseUnits(BigInt(parsed.minThreshold), meta.decimals)
      const reqExp = Number(parsed.expiresAtUnix) > 0
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyInput(generatedProofJson)
      setExpectedDomain(parsed.verifierDomain)
      setExpectedChallenge(parsed.challengeHex)
      setExpectedMint(parsed.mint)
      setExpectedThresholdInput(thresholdFormatted)
      setRequireExpiry(reqExp)
      setIsOfflineSampleLoaded(false)
      setUntamperedBackup(null)
      setVerifyVerdict(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
      if (autoVerifyLive) {
        void runVerification('live', {
          rawInput: generatedProofJson,
          domain: parsed.verifierDomain,
          challenge: parsed.challengeHex,
          mint: parsed.mint,
          thresholdStr: thresholdFormatted,
          thresholdMode: thresholdInputMode,
          requireExp: reqExp,
        })
      }
    } catch {
      // ignore if generated JSON somehow unparseable
    }
  }

  const handleLoadSampleProof = () => {
    verifySeqRef.current += 1
    setVerifying(false)
    const sample = decodeBalanceProofHeader(SAMPLE_CANONICAL_PROOF_HEADER)
    const meta = getTokenMeta(sample.mint)
    const formatted =
      thresholdInputMode === 'base'
        ? sample.minThreshold
        : formatExactBaseUnits(BigInt(sample.minThreshold), meta.decimals)
    setVerifyInput(JSON.stringify(sample, null, 2))
    setExpectedDomain(sample.verifierDomain)
    setExpectedChallenge(sample.challengeHex)
    setExpectedMint(sample.mint)
    setExpectedThresholdInput(formatted)
    setRequireExpiry(true)
    setIsOfflineSampleLoaded(true)
    setUntamperedBackup(null)
    setVerifyVerdict(null)
    setVerifyDetail(null)
    setVerifiedClaim(null)
  }

  const handleTamperOneBit = () => {
    if (!verifyInput.trim()) return
    try {
      const parsed = parseProofInput(verifyInput)
      if (!parsed.proofs?.[0]?.proofHex) return
      const backup = untamperedBackup ?? verifyInput
      const hex = parsed.proofs[0].proofHex
      const flippedChar = hex[0] === '0' ? '1' : '0'
      const mutated: ThresholdBalanceProof = {
        ...parsed,
        proofs: parsed.proofs.map((p, idx) =>
          idx === 0 ? { ...p, proofHex: flippedChar + hex.slice(1) } : p,
        ),
      }
      const mutatedStr = JSON.stringify(mutated, null, 2)
      setUntamperedBackup(backup)
      setVerifyInput(mutatedStr)
      void runVerification('offline', { rawInput: mutatedStr })
    } catch {
      // ignore malformed paste
    }
  }

  const handleRestoreUntampered = () => {
    if (!untamperedBackup) return
    verifySeqRef.current += 1
    setVerifying(false)
    setVerifyInput(untamperedBackup)
    setUntamperedBackup(null)
    setVerifyVerdict(null)
    setVerifyDetail(null)
    setVerifiedClaim(null)
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {showProver && (
        <div className="lv-receipt-drawer">
          <div className="lv-receipt-head">
            <span className="lv-box-title">Mode 3 · Live ZK proof of holdings (&gt;= X or hidden asset)</span>
            <span className="lv-wallet-pill mono">audren-balance-proof/v1 · 0 on-chain tx</span>
          </div>
          <p className="lv-receipt-copy">
            Prove you currently hold a shielded asset (exact balance hidden) or at least a chosen threshold across 1 to 8 disjoint Groth16 sub-proofs (up to 16 fragmented notes, no consolidation needed). Uses domain separator <code>audren/v1/balance_proof</code> so the proof is cryptographically unspendable on Solana.
          </p>

          {!activeGroup || !activeMeta ? (
            <p className="lv-receipt-copy">
              Shield an asset first to generate a live Mode 3 holdings proof from your unspent notes.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                <select
                  className="lv-select mono"
                  style={{ flex: '1 1 200px' }}
                  value={activeGroup.mint}
                  onChange={(e) => {
                    setSelectedMint(e.target.value)
                    setThresholdText('')
                    setProveError(null)
                  }}
                >
                  {mintGroups.map((g) => {
                    const meta = getTokenMeta(g.mint)
                    return (
                      <option key={g.mint} value={g.mint}>
                        {meta.symbol} · {formatBaseUnits(g.total, meta.decimals)} ({g.notes.length}{' '}
                        {g.notes.length === 1 ? 'note' : 'notes'})
                      </option>
                    )
                  })}
                </select>
                <div className="lv-priority-btns">
                  <button
                    type="button"
                    className={`lv-mini-btn ${proofKind === 'ownership' ? 'is-active' : ''}`}
                    onClick={() => {
                      setProofKind('ownership')
                      setProveError(null)
                    }}
                  >
                    Hidden asset (&gt;= 1)
                  </button>
                  <button
                    type="button"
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

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
                <input
                  type="text"
                  className="lv-input mono"
                  value={verifierDomain}
                  onChange={(e) => setVerifierDomain(e.target.value)}
                  placeholder="Verifier domain (e.g. audren.xyz)"
                  aria-label="Verifier domain"
                />
                <select
                  className="lv-select mono"
                  value={String(expirySec)}
                  onChange={(e) => setExpirySec(Number(e.target.value))}
                  aria-label="Proof expiry"
                >
                  <option value="900">Expires in 15 min</option>
                  <option value="3600">Expires in 1 hour</option>
                  <option value="86400">Expires in 24 hours</option>
                  <option value="0">No expiry (0)</option>
                </select>
              </div>

              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                <input
                  type="text"
                  className="lv-input mono"
                  style={{ flex: '1 1 260px' }}
                  value={challengeHex}
                  onChange={(e) => setChallengeHex(e.target.value)}
                  placeholder="32-byte verifier challenge (64 hex chars)"
                  aria-label="Verifier challenge hex"
                />
                <button
                  type="button"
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
                  color: 'var(--ink-2)',
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  checked={hideArity}
                  onChange={(e) => setHideArity(e.target.checked)}
                />
                <span>Hide 1-note vs 2-note count (padded 2-nullifier mode)</span>
              </label>

              {plannedThresholdUnits && livePlan ? (
                <div className="mono" style={{ fontSize: '12px', color: 'var(--ink-2)' }}>
                  Plan ready: {livePlan.chunks.reduce((a, c) => a + c.notes.length, 0)} note
                  {livePlan.chunks.reduce((a, c) => a + c.notes.length, 0) === 1 ? '' : 's'} across{' '}
                  {livePlan.chunks.length} disjoint sub-proof{livePlan.chunks.length === 1 ? '' : 's'} · exact balance stays hidden
                </div>
              ) : proverDisabledReason ? (
                <div className="mono" style={{ fontSize: '12px', color: 'var(--ink-2)' }}>
                  {proverDisabledReason}
                </div>
              ) : null}

              <div className="lv-receipt-actions">
                <button
                  type="button"
                  className="lv-mini-btn"
                  disabled={proving || Boolean(proverDisabledReason)}
                  onClick={() => void handleGenerateProof()}
                >
                  {proving ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
                  {proving ? (proveProgress ?? 'Proving…') : 'Generate ZK holdings proof'}
                </button>
                {generatedProofJson && (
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
                      onClick={() => copyText(generatedProofJson, 'json')}
                    >
                      {copiedKey === 'json' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'json' ? 'Copied JSON' : 'Copy JSON'}
                    </button>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => copyText(generatedHeader, 'header')}
                    >
                      {copiedKey === 'header' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'header'
                        ? 'Copied header'
                        : `Copy ${BALANCE_PROOF_HTTP_HEADER} (${generatedHeader.length} B)`}
                    </button>
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => handleLoadGeneratedIntoVerifier(false)}
                    >
                      Load into verifier
                    </button>
                  </>
                )}
              </div>

              {proveError && (
                <span className="lv-receipt-verdict is-forged">{proveError}</span>
              )}

              {generatedProofJson && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <span className="mono" style={{ fontSize: '12px', color: 'var(--ink-2)' }}>
                    Generated in {generatedElapsedMs ?? 0} ms · local WASM Groth16 · zero keys shared
                  </span>
                  <textarea
                    className="lv-input mono"
                    rows={4}
                    readOnly
                    value={generatedProofJson}
                    aria-label="Generated Mode 3 proof JSON"
                  />
                </div>
              )}

              <p className="lv-receipt-copy" style={{ marginBottom: 0 }}>
                Privacy boundary: live unspentness checks each backing note&apos;s nullifier PDA on Solana, so the verifier learns those nullifier(s) and can observe when that specific note is later spent on-chain (or correlate proofs from the same unspent note across colluding verifiers). Rotate the note via a private self-transfer to isolate future spends.
              </p>
            </div>
          )}
        </div>
      )}

      <div className="lv-receipt-drawer">
        <div className="lv-receipt-head">
          <span className="lv-box-title">
            Mode 3 · Verify ZK holdings proof (pure JS · zero WASM · no wallet needed)
          </span>
          <div className="lv-priority-btns">
            {allowClusterSwitch && (
              <>
                <button
                  type="button"
                  className={`lv-mini-btn ${verifyCluster === 'mainnet' ? 'is-active' : ''}`}
                  onClick={() => {
                    verifySeqRef.current += 1
                    setVerifying(false)
                    setVerifyCluster('mainnet')
                    setVerifyVerdict(null)
                    setVerifyDetail(null)
                  }}
                >
                  Mainnet
                </button>
                <button
                  type="button"
                  className={`lv-mini-btn ${verifyCluster === 'devnet' ? 'is-active' : ''}`}
                  onClick={() => {
                    verifySeqRef.current += 1
                    setVerifying(false)
                    setVerifyCluster('devnet')
                    setVerifyVerdict(null)
                    setVerifyDetail(null)
                  }}
                >
                  Devnet
                </button>
              </>
            )}
            <button type="button" className="lv-mini-btn" onClick={handleLoadSampleProof}>
              Load offline sample
            </button>
          </div>
        </div>
        <p className="lv-receipt-copy">
          Paste either an <code>audren-balance-proof/v1</code> JSON payload or a compact{' '}
          <code>{BALANCE_PROOF_HTTP_HEADER}</code> base64url header. Verifies BN254 Groth16 pairings in pure JavaScript (<code>@noble/curves/bn254</code>, ~30 ms, no 3.93 MB proving key) and queries <code>GlobalRootHistory</code> plus all <code>NullifierPDA</code>s in one batched Solana RPC call.
        </p>

        {isOfflineSampleLoaded && (
          <div className="lv-notice-bar" role="status" style={{ marginBottom: '10px' }}>
            <span style={{ flex: 1, fontSize: '13px' }}>
              Offline canonical test vector loaded (0.001 SOL, synthetic Merkle root from{' '}
              <code>spec/test-vectors.json</code>). Click Verify crypto (offline) or Test 1-bit tamper to inspect pairing checks
              {onOpenSandbox ? ', or generate a live on-chain Devnet proof in Free Devnet Sandbox.' : '.'}
            </span>
            {onOpenSandbox && (
              <button type="button" className="lv-mini-btn" onClick={onOpenSandbox}>
                Try live Devnet sandbox
              </button>
            )}
          </div>
        )}

        <textarea
          className="lv-input mono"
          rows={5}
          value={verifyInput}
          onChange={(e) => {
            verifySeqRef.current += 1
            setVerifying(false)
            setVerifyInput(e.target.value)
            if (isOfflineSampleLoaded) {
              setExpectedDomain('')
              setExpectedChallenge('')
              setExpectedMint('')
              setExpectedThresholdInput('')
            }
            setIsOfflineSampleLoaded(false)
            setUntamperedBackup(null)
            setVerifyVerdict(null)
            setVerifyDetail(null)
            setVerifiedClaim(null)
          }}
          placeholder="Paste audren-balance-proof/v1 JSON or X-Audren-Holdings-Proof base64url header…"
          aria-label="Mode 3 holdings proof input"
        />

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: '8px',
            marginTop: '8px',
          }}
        >
          <input
            type="text"
            className="lv-input mono"
            value={expectedDomain}
            onChange={(e) => setExpectedDomain(e.target.value)}
            placeholder="Expected domain (optional)"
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
          <input
            type="text"
            className="lv-input mono"
            value={expectedMint}
            onChange={(e) => setExpectedMint(e.target.value)}
            placeholder="Expected mint Base58 (optional)"
            aria-label="Expected mint Base58"
          />
          <input
            type="text"
            className="lv-input mono"
            value={expectedThresholdInput}
            onChange={(e) => setExpectedThresholdInput(e.target.value)}
            placeholder={
              thresholdInputMode === 'base'
                ? 'Expected min base units (optional)'
                : `Expected min ${verifierPreviewMeta.symbol} (e.g. 0.001)`
            }
            aria-label={
              thresholdInputMode === 'base'
                ? 'Expected minimum threshold in base units'
                : `Expected minimum threshold in ${verifierPreviewMeta.symbol}`
            }
          />
        </div>

        <div
          style={{
            display: 'flex',
            gap: '12px',
            flexWrap: 'wrap',
            alignItems: 'center',
            marginTop: '8px',
          }}
        >
          <div className="lv-priority-btns">
            <button
              type="button"
              className={`lv-mini-btn ${thresholdInputMode === 'token' ? 'is-active' : ''}`}
              onClick={() => {
                if (thresholdInputMode === 'token') return
                if (/^\d+$/.test(expectedThresholdInput.trim())) {
                  setExpectedThresholdInput(
                    formatExactBaseUnits(BigInt(expectedThresholdInput.trim()), verifierPreviewMeta.decimals),
                  )
                }
                setThresholdInputMode('token')
              }}
            >
              {verifierPreviewMeta.symbol} units
            </button>
            <button
              type="button"
              className={`lv-mini-btn ${thresholdInputMode === 'base' ? 'is-active' : ''}`}
              onClick={() => {
                if (thresholdInputMode === 'base') return
                const parsedUnits = parseHumanToBaseUnits(
                  expectedThresholdInput,
                  verifierPreviewMeta.decimals,
                )
                if (parsedUnits) {
                  setExpectedThresholdInput(parsedUnits.toString())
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
              color: 'var(--ink-2)',
              cursor: 'pointer',
            }}
          >
            <input
              type="checkbox"
              checked={requireExpiry}
              onChange={(e) => setRequireExpiry(e.target.checked)}
            />
            <span>Require non-zero expiry</span>
          </label>
        </div>

        <div className="lv-receipt-actions" style={{ marginTop: '10px' }}>
          <button
            type="button"
            className="lv-mini-btn"
            disabled={verifying || !verifyInput.trim()}
            onClick={() => void runVerification('live')}
          >
            {verifying ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
            {verifying ? 'Verifying…' : `Verify live (${activeCluster})`}
          </button>
          <button
            type="button"
            className="lv-mini-btn"
            disabled={verifying || !verifyInput.trim()}
            onClick={() => void runVerification('offline')}
          >
            <ShieldCheck size={13} /> Verify crypto (offline)
          </button>
          <button
            type="button"
            className="lv-mini-btn"
            disabled={verifying || !verifyInput.trim()}
            onClick={handleTamperOneBit}
          >
            <ShieldAlert size={13} /> Test 1-bit tamper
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
          <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <span className={`lv-receipt-verdict ${verifyVerdict === 'valid' ? 'is-valid' : 'is-forged'}`}>
              {verifyVerdict === 'valid'
                ? `Valid · ${verifyDetail ?? 'Proof verified'}`
                : `Invalid · ${verifyDetail ?? 'Verification failed'}`}
            </span>
            {verifyVerdict === 'valid' && verifiedClaim && (
              <div className="lv-balance-list">
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">Verified claims</span>
                    <span className="mono">
                      Domain: {verifiedClaim.verifierDomain} · Challenge:{' '}
                      {shortHash(verifiedClaim.challengeHex, 10, 8)}
                    </span>
                  </div>
                  <span className="mono">
                    {verifiedClaim.summary.provenThreshold === 1n
                      ? `>= 1 unit (${getTokenMeta(verifiedClaim.summary.mint).symbol})`
                      : `>= ${formatBaseUnits(verifiedClaim.summary.provenThreshold, getTokenMeta(verifiedClaim.summary.mint).decimals)} ${getTokenMeta(verifiedClaim.summary.mint).symbol}`}
                  </span>
                </div>
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">Binding &amp; expiry</span>
                    <span className="mono">
                      Mint: {shortHash(verifiedClaim.summary.mint, 8, 6)} ·{' '}
                      {verifiedClaim.summary.subProofCount} sub-proof
                      {verifiedClaim.summary.subProofCount === 1 ? '' : 's'} ·{' '}
                      {verifiedClaim.summary.uniqueNullifiers.length} nullifiers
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
                      : 'No expiry (0)'}
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        <p className="lv-receipt-copy" style={{ marginTop: '10px', marginBottom: 0 }}>
          Privacy boundary: live unspentness checks each backing note&apos;s 0-byte <code>NullifierPDA</code> on Solana, so a verifier learns those nullifier(s) and can observe when that specific note is later spent on-chain (or correlate proofs from the same unspent note across colluding verifiers). Provers can rotate a note via a private self-transfer to isolate future spends.
        </p>
      </div>
    </div>
  )
}
