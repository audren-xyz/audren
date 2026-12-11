'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import {
  extractRpcProxyError,
  validateCheckedRpcAccountsAndOwners,
} from '@/lib/max-fee-solver'
import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  BALANCE_PROOF_SCHEMA,
  BUNDLES_PER_PAGE,
  MEMO_NOTES_PER_PAGE,
  SIBLINGS_PER_PAGE,
  VK_ID_DEFAULT,
  WSOL_MINT,
  assembleThresholdBalanceProof,
  base58Decode,
  base58Encode,
  buildThresholdBalanceWitnesses,
  decodeBalanceProofHeader,
  decodeBundlePage,
  decodeMemoPage,
  decodeSiblingPage,
  decodeTreeStateWithOptionalStable,
  deriveBalanceProofRpcAccounts,
  deriveBundlePdaSync,
  deriveGatewayHoldingsChallenge,
  deriveMemoPdaSync,
  deriveSiblingPdaSync,
  deriveTreePdaSync,
  encodeBalanceProofHeader,
  filterNotesByMint,
  fromBase64,
  fromHex,
  parseSelectiveDisclosureProofJson,
  parseStrictBalanceProofJson,
  planThresholdBalanceProof,
  sanitizeBalanceProofInputString,
  toHex,
  verifyBalanceProofOnChainState,
  verifySelectiveDisclosureAgainstOnchainBundle,
  verifyThresholdBalanceProofCrypto,
  type AudrenKeys,
  type CompactWalletStore,
  type GlobalRootHistory,
  type HoldingsGatePolicyInfo,
  type OwnedNote,
  type SiblingRecord,
  type ThresholdBalanceProof,
  type VerifiedBalanceProofSummary,
} from '@/lib/audren-crypto'
import { proveJoinsplitInBrowser } from '@/lib/audren-prover'
import { MODE3_OFFLINE_SAMPLES, type Mode3OfflineSample } from '@/lib/mode3-samples'
import { WELL_KNOWN_TOKENS, shortHash } from '@/lib/protocol'

interface Mode3TokenMeta {
  symbol: string
  decimals: number
  decimalsKnown?: boolean
}

export interface Mode3ProverState {
  store: CompactWalletStore
  treeRaw: Uint8Array
  rootHistory: GlobalRootHistory
}

interface Mode3HoldingsPanelProps {
  /** Active Solana cluster for live RPC verification. */
  cluster: 'mainnet' | 'devnet'
  /** Allow switching clusters directly inside the panel (used on standalone no-wallet Verify tab). */
  allowClusterSwitch?: boolean
  /** Show the client-side WASM Prover panel (requires keys, unspentNotes, and getHoldingsProverState). */
  showProver?: boolean
  keys?: AudrenKeys | null
  unspentNotes?: readonly OwnedNote[]
  /** Optional epoch-settled bundle index so the prover prioritizes durable epoch-ring roots. */
  stableBundleIndex?: bigint | null
  getTokenMeta?: (mintB58: string) => Mode3TokenMeta
  getHoldingsProverState?: () => Promise<Mode3ProverState>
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
  /** Optional Mode 3 VIP holdings gate policy advertised by the active Gateway's `/v1/info`. */
  gatewayHoldingsPolicy?: HoldingsGatePolicyInfo | null
  /** Optional 1-click callback to attach a generated single-asset proof header to the active Gateway. */
  onAttachGatewayProof?: (header: string) => void
}

function generateRandomChallenge32(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32))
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
  return `>= ${formatExactBaseUnits(amount, meta.decimals)} ${meta.symbol}`
}

function parseHumanToBaseUnits(
  raw: string,
  decimals: number,
): { value: bigint } | { error: string } {
  const s = raw.trim()
  if (!s) return { error: 'Enter a minimum amount.' }
  if (s.includes(',')) {
    return { error: 'Omit commas and use a period (.) for decimals (e.g. 0.5).' }
  }
  if (s.startsWith('-')) return { error: 'Amount must be greater than 0.' }
  if (s === '0' || /^0+\.?0*$/.test(s)) {
    return {
      error: 'Minimum must be greater than 0 (switch to "Token ownership" mode to prove you hold any non-zero amount).',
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

type ParsedProofInput =
  | { kind: 'single'; proof: ThresholdBalanceProof }
  | { kind: 'portfolio'; proofs: ThresholdBalanceProof[] }

function safeParsePositiveBigInt(raw: string | undefined | null, fallback = 1n): bigint {
  if (typeof raw !== 'string') return fallback
  const trimmed = raw.trim()
  if (!/^\d{1,20}$/.test(trimmed)) return fallback
  try {
    const v = BigInt(trimmed)
    return v > 0n && v <= 0xffff_ffff_ffff_ffffn ? v : fallback
  } catch {
    return fallback
  }
}

function parseSingleProofObjOrHeader(item: unknown, showProver = false): ThresholdBalanceProof {
  if (typeof item === 'string') {
    const cleaned = sanitizeBalanceProofInputString(item)
    if (!cleaned) throw new Error('Portfolio bundle contains an empty proof entry.')
    if (cleaned.startsWith('{')) {
      return parseSingleProofObjOrHeader(parseStrictBalanceProofJson(cleaned), showProver)
    }
    return decodeBalanceProofHeader(cleaned)
  }
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    throw new Error('Each portfolio proof entry must be a compact proof token or JSON object.')
  }
  const obj = item as Record<string, unknown>
  if (
    (typeof obj.commitment === 'string' || typeof obj.commitmentHex === 'string') &&
    (typeof obj.stealthOwner === 'string' || typeof obj.stealthOwnerHex === 'string') &&
    obj.schema !== BALANCE_PROOF_SCHEMA
  ) {
    throw new Error(
      showProver
        ? 'That looks like a Mode 1 single-payment receipt. Paste it in the Single-Payment Receipt (Mode 1) verifier card below.'
        : 'That looks like a Mode 1 single-payment receipt. Switch to the "Single-Payment Receipt (Mode 1)" tab above to verify it.',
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
  return item as ThresholdBalanceProof
}

function parseProofBundleFriendly(raw: string, showProver = false): ParsedProofInput {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new Error('Paste a holdings proof token (or click one of the sample proofs above to try it out).')
  }
  if (/^https?:\/\//i.test(trimmed)) {
    throw new Error(
      'That looks like a URL, not a holdings proof. Paste the X-Audren-Holdings-Proof token, JSON payload, or portfolio bundle array instead.',
    )
  }
  if (/^aud(?:pq)?1[a-z0-9]{20,}$/i.test(trimmed)) {
    throw new Error(
      'That is an Audren private receiving address (audpq1… / aud1…), not a holdings proof. Paste a Mode 3 proof token or try a sample above.',
    )
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(trimmed)) {
    throw new Error(
      'That looks like a Solana address, not a holdings proof. Mode 3 proofs are ~1,900-character tokens or JSON payloads (try a sample above to see one).',
    )
  }

  const cleaned = sanitizeBalanceProofInputString(trimmed)
  if (!cleaned) {
    throw new Error('Paste a holdings proof token or JSON payload.')
  }

  if (cleaned.startsWith('[')) {
    let parsed: unknown
    try {
      parsed = parseStrictBalanceProofJson(cleaned)
    } catch (err) {
      if (err instanceof AudrenBalanceProofError && /Duplicate JSON key|unsigned|safe integer/i.test(err.message)) {
        throw new Error(`Invalid portfolio JSON: ${err.message}`)
      }
      throw new Error(
        'Incomplete or malformed portfolio JSON array: make sure you copied the entire bundle from "[" to "]".',
      )
    }
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error('Portfolio bundle JSON array must contain at least one holdings proof.')
    }
    if (parsed.length > 8) {
      throw new Error('Portfolio bundle exceeds the maximum of 8 asset claims.')
    }
    const proofs = parsed.map((entry) => parseSingleProofObjOrHeader(entry, showProver))
    if (proofs.length === 1) {
      return { kind: 'single', proof: proofs[0]! }
    }
    return { kind: 'portfolio', proofs }
  }

  if (cleaned.startsWith('{')) {
    let parsed: unknown
    try {
      parsed = parseStrictBalanceProofJson(cleaned)
    } catch (err) {
      if (err instanceof AudrenBalanceProofError && /Duplicate JSON key|unsigned|safe integer/i.test(err.message)) {
        throw new Error(`Invalid holdings proof JSON: ${err.message}`)
      }
      throw new Error(
        'Incomplete or malformed JSON: make sure you copied the entire proof from the opening "{" to the closing "}".',
      )
    }
    return { kind: 'single', proof: parseSingleProofObjOrHeader(parsed, showProver) }
  }

  if (cleaned.length < 100) {
    throw new Error(
      'Could not decode that text as a Mode 3 proof token. Make sure you copied the full X-Audren-Holdings-Proof token (or click a sample proof above).',
    )
  }

  try {
    return { kind: 'single', proof: decodeBalanceProofHeader(cleaned) }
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

function formatHumanRelativeAge(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return 'just now'
  if (sec < 60) return `${Math.round(sec)}s ago`
  if (sec < 3600) {
    const m = Math.floor(sec / 60)
    const s = Math.round(sec % 60)
    return s > 0 ? `${m}m ${s}s ago` : `${m}m ago`
  }
  if (sec < 86_400) {
    const h = Math.floor(sec / 3600)
    const m = Math.floor((sec % 3600) / 60)
    return m > 0 ? `${h}h ${m}m ago` : `${h}h ago`
  }
  const days = Math.floor(sec / 86_400)
  if (days < 365) return `${days} ${days === 1 ? 'day' : 'days'} ago`
  const years = Math.floor(days / 365)
  return `${years} ${years === 1 ? 'year' : 'years'} ago`
}

function formatFriendlyVerificationError(err: unknown, meta?: Mode3TokenMeta | null): string {
  if (err instanceof AudrenBalanceProofError) {
    const msg = err.message
    switch (err.code) {
      case 'EXPIRED': {
        if (/no expiry|expiresAtUnix\s*=\s*0/i.test(msg)) {
          return 'This proof has no expiration time, and "Require non-expired proof" is enabled.'
        }
        const unixMatch = /at Unix (\d+)/i.exec(msg)
        const agoMatch = /\((\d+)s ago/i.exec(msg)
        if (unixMatch) {
          const expSec = Number(unixMatch[1])
          const dateStr =
            Number.isFinite(expSec) && expSec > 0
              ? new Date(expSec * 1000).toLocaleString('en-US', {
                  year: 'numeric',
                  month: 'short',
                  day: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                  timeZone: 'UTC',
                  hour12: false,
                }) + ' UTC'
              : null
          const ageStr = agoMatch ? formatHumanRelativeAge(Number(agoMatch[1])) : null
          if (dateStr && ageStr) {
            return `Proof expired on ${dateStr} (${ageStr}). Wall-clock replay protection rejected it; generate a fresh proof.`
          }
          if (dateStr) {
            return `Proof expired on ${dateStr}. Generate a fresh proof.`
          }
        }
        return 'This balance proof has expired. Generate a fresh proof.'
      }
      case 'NOTE_SPENT':
        return 'One or more notes backing this proof have already been spent on Solana, so the live balance claim is no longer active.'
      case 'ROOT_NOT_FOUND':
        return 'This proof references an older or unrecognized Solana pool state. Ask the prover to sync and generate a fresh proof.'
      case 'VK_MISMATCH':
        return 'This proof uses a retired verifying key (vk_id) that is no longer active on Solana. Ask the prover to regenerate with the current verifying key.'
      case 'DUPLICATE_NULLIFIER':
        return 'Duplicate backing note detected across sub-proofs; proof rejected.'
      case 'INSUFFICIENT_THRESHOLD':
        return 'The proven balance is lower than your required minimum threshold.'
      case 'INVALID_PARAMETERS':
      case 'INVALID_FORMAT':
        if (/expiresAtUnix|requireExpiry|expiry required/i.test(msg)) {
          return 'This proof has no expiration time, and "Proof must have an expiration time" is enabled.'
        }
        if (/parameters do not match expectation/i.test(msg)) {
          return 'Proof does not satisfy your custom verifier rules (token, minimum threshold, domain, or challenge mismatch).'
        }
        if (/challenge/i.test(msg)) {
          return 'Invalid challenge format. Enter a 64-character hex string or leave blank.'
        }
        if (/mint/i.test(msg)) {
          return 'Invalid token mint address. Paste a valid Solana mint address or leave blank.'
        }
        return 'Could not read this proof. Make sure you pasted the complete proof token or JSON.'
      case 'INVALID_PROOF': {
        if (/verifierDomain|domain mismatch/i.test(msg)) {
          return 'Verifier domain mismatch: this proof was generated for a different website or app.'
        }
        if (/challenge mismatch/i.test(msg)) {
          return 'Challenge mismatch: this proof was generated for a different verification challenge.'
        }
        if (/mint mismatch|expected\.mint/i.test(msg)) {
          return 'Token mismatch: this proof is for a different token than the one you required.'
        }
        const thrMatch =
          /proof proves >=\s*(\d+),\s*verifier requires >=\s*(\d+)/i.exec(msg) ??
          /proves (\d+) < required (\d+)/i.exec(msg)
        if (thrMatch) {
          if (meta && meta.decimalsKnown !== false) {
            return `Proof only proves at least ${formatBaseUnits(BigInt(thrMatch[1]!), meta.decimals)} ${meta.symbol}, which is below your required ${formatBaseUnits(BigInt(thrMatch[2]!), meta.decimals)} ${meta.symbol}.`
          }
          return 'The proven balance is lower than your required minimum threshold.'
        }
        if (/minThreshold|threshold/i.test(msg)) {
          return 'The proven balance does not meet your required minimum threshold.'
        }
        return 'Cryptographic verification failed: the zero-knowledge proof is invalid or was tampered with.'
      }
      case 'RPC_ERROR':
        return 'Could not reach Solana RPC to check live unspentness. Retry or use "Verify crypto (offline)".'
    }
  }
  return err instanceof Error ? err.message : 'Holdings proof verification failed.'
}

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
  stableBundleIndex = null,
  getTokenMeta = defaultGetTokenMeta,
  getHoldingsProverState,
  initialVerifyInput = '',
  initialVerifyNonce = 0,
  initialVerifyIsOffline = false,
  initialSampleId = null,
  onOpenSandbox,
  gatewayHoldingsPolicy = null,
  onAttachGatewayProof,
}: Mode3HoldingsPanelProps) {
  const [verifyCluster, setVerifyCluster] = useState<'mainnet' | 'devnet'>(initialCluster)
  const [verifyModeTab, setVerifyModeTab] = useState<'mode3' | 'mode1'>('mode3')
  const [extraClaims, setExtraClaims] = useState<
    Array<{ mint: string; kind: 'ownership' | 'threshold'; thresholdText: string }>
  >([])
  const [attachedToGateway, setAttachedToGateway] = useState<boolean>(false)
  const [mode1Input, setMode1Input] = useState<string>('')
  const [mode1UntamperedBackup, setMode1UntamperedBackup] = useState<string | null>(null)
  const [mode1Verifying, setMode1Verifying] = useState<boolean>(false)
  const [mode1Verdict, setMode1Verdict] = useState<'valid' | 'invalid' | 'unavailable' | null>(null)
  const [mode1Detail, setMode1Detail] = useState<string | null>(null)
  const mode1SeqRef = useRef(0)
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
  const [presetMaxSubProofs, setPresetMaxSubProofs] = useState<number | null>(null)
  const [proving, setProving] = useState<boolean>(false)
  const [proveProgress, setProveProgress] = useState<string | null>(null)
  const [proveError, setProveError] = useState<string | null>(null)
  const [generatedProofJson, setGeneratedProofJson] = useState<string>('')
  const [generatedHeader, setGeneratedHeader] = useState<string>('')
  const [generatedHasExpiry, setGeneratedHasExpiry] = useState<boolean>(false)
  const [generatedElapsedMs, setGeneratedElapsedMs] = useState<number | null>(null)
  const [copiedKey, setCopiedKey] = useState<'json' | 'header' | null>(null)
  const proveSeqRef = useRef(0)
  const proveAbortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    if (!showProver) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      setChallengeHex((cur) => cur || toHex(generateRandomChallenge32()))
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
    claims: Array<{ summary: VerifiedBalanceProofSummary; meta: Mode3TokenMeta }>
    verifierDomain: string
    challengeHex: string
    mode: 'live' | 'offline'
    cluster: 'mainnet' | 'devnet'
  } | null>(null)
  const verifySeqRef = useRef(0)

  useEffect(() => {
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      mode1SeqRef.current += 1
      setVerifying(false)
      setMode1Verifying(false)
      setVerifyCluster(initialCluster)
      setVerifyVerdict(null)
      setVerifyErrorCode(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
      setMode1Verdict(null)
      setMode1Detail(null)
    })
    return () => {
      active = false
    }
  }, [initialCluster])

  const suppressNextRuleInvalidationRef = useRef(false)
  useEffect(() => {
    if (suppressNextRuleInvalidationRef.current) {
      suppressNextRuleInvalidationRef.current = false
      return
    }
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyVerdict(null)
      setVerifyErrorCode(null)
      setVerifyDetail(null)
      setVerifiedClaim(null)
    })
    return () => {
      active = false
    }
  }, [
    expectedDomain,
    expectedChallenge,
    expectedMint,
    expectedThresholdInput,
    thresholdInputMode,
    requireExpiry,
  ])

  const activeGroup = useMemo(() => {
    return mintGroups.find((g) => g.mint === selectedMint) ?? mintGroups[0] ?? null
  }, [mintGroups, selectedMint])

  const activeMeta = activeGroup ? getTokenMeta(activeGroup.mint) : null

  const effectiveMaxSubProofs =
    presetMaxSubProofs !== null &&
    gatewayHoldingsPolicy &&
    activeGroup?.mint === gatewayHoldingsPolicy.mint &&
    normalizeHostnameInput(verifierDomain) === normalizeHostnameInput(gatewayHoldingsPolicy.verifierDomain)
      ? presetMaxSubProofs
      : null
  const maxNotesForPlan = (effectiveMaxSubProofs ?? 8) * 2
  const maxProvableUnits = activeGroup
    ? [...activeGroup.notes]
        .sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0))
        .slice(0, maxNotesForPlan)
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
          {
            ...(stableBundleIndex !== null ? { stableBundleIndex } : {}),
            ...(effectiveMaxSubProofs !== null ? { maxSubProofs: effectiveMaxSubProofs } : {}),
          },
        )
      : null

  const normalizedProverDomain = normalizeHostnameInput(verifierDomain)
  const domainWasUrlNormalized =
    verifierDomain.trim().length > 0 && normalizedProverDomain !== verifierDomain.trim()

  const proverDisabledReason = useMemo(() => {
    if (!activeGroup || !activeMeta) return null
    if (proofKind === 'threshold' && activeMeta.decimalsKnown === false) {
      return `Token decimals for ${activeMeta.symbol} are unknown. Click "Resolve token decimals" on the balance card or switch to "Token ownership (amount secret)" mode.`
    }
    if (proofKind === 'threshold' && !thresholdText.trim()) {
      return `Enter a minimum ${activeMeta.symbol} amount (or tap 25% / 50% / 100%).`
    }
    if (proofKind === 'threshold' && parsedThreshold && 'error' in parsedThreshold) {
      return parsedThreshold.error
    }
    if (!livePlan) {
      return `Threshold exceeds your max provable ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} (top ${maxNotesForPlan} unspent notes${effectiveMaxSubProofs !== null ? `, max ${effectiveMaxSubProofs} sub-proof${effectiveMaxSubProofs === 1 ? '' : 's'}` : ''}).`
    }
    const seenPortfolioMints = new Set<string>([activeGroup.mint])
    for (const extra of extraClaims) {
      if (seenPortfolioMints.has(extra.mint)) {
        return `Portfolio bundle contains duplicate ${getTokenMeta(extra.mint).symbol} entries. Pick distinct tokens.`
      }
      seenPortfolioMints.add(extra.mint)
      const g = mintGroups.find((mg) => mg.mint === extra.mint)
      const em = getTokenMeta(extra.mint)
      if (!g) {
        return `No unspent ${em.symbol} notes available for this portfolio claim.`
      }
      if (extra.kind === 'threshold') {
        if (em.decimalsKnown === false) {
          return `Token decimals for ${em.symbol} are unknown. Switch that claim to "Token ownership (amount secret)" mode.`
        }
        if (!extra.thresholdText.trim()) {
          return `Enter a minimum ${em.symbol} amount for your extra portfolio claim.`
        }
        const ep = parseHumanToBaseUnits(extra.thresholdText, em.decimals)
        if ('error' in ep) return `${em.symbol}: ${ep.error}`
        const epPlan = planThresholdBalanceProof(
          filterNotesByMint(g.notes, g.mint),
          ep.value,
          stableBundleIndex !== null ? { stableBundleIndex } : undefined,
        )
        if (!epPlan) {
          return `${em.symbol} threshold exceeds your provable unspent balance (top 16 notes).`
        }
      }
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
    effectiveMaxSubProofs,
    maxNotesForPlan,
    extraClaims,
    mintGroups,
    getTokenMeta,
    stableBundleIndex,
    verifierDomain,
    challengeHex,
  ])

  const verifierPreviewMint = useMemo(() => {
    if (expectedMint.trim()) return expectedMint.trim()
    try {
      if (!verifyInput.trim()) return WSOL_MINT
      const parsed = parseProofBundleFriendly(verifyInput, showProver)
      const firstMint = parsed.kind === 'single' ? parsed.proof.mint : parsed.proofs[0]?.mint
      return typeof firstMint === 'string' && firstMint.trim() ? firstMint.trim() : WSOL_MINT
    } catch {
      return WSOL_MINT
    }
  }, [expectedMint, verifyInput, showProver])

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
    if (!keys || !activeGroup || !activeMeta || !getHoldingsProverState || proving) return
    setProveError(null)
    setAttachedToGateway(false)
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
        `Insufficient unspent ${activeMeta.symbol} notes (max ${formatBaseUnits(maxProvableUnits, activeMeta.decimals)} ${activeMeta.symbol} across top ${maxNotesForPlan} notes).`,
      )
      return
    }

    // Build ordered claim plans (1 claim = single proof; 2..=8 claims = multi-asset portfolio bundle).
    if (1 + extraClaims.length > 8) {
      setProveError('Portfolio bundles support at most 8 distinct assets (matching verifier limit).')
      return
    }
    const allClaimSpecs: Array<{
      mint: string
      minThreshold: bigint
      plan: NonNullable<ReturnType<typeof planThresholdBalanceProof>>
    }> = [{ mint: activeGroup.mint, minThreshold: plannedThresholdUnits, plan: livePlan }]

    const seenMints = new Set<string>([activeGroup.mint])
    for (const extra of extraClaims) {
      if (seenMints.has(extra.mint)) {
        setProveError('Portfolio bundle cannot contain duplicate tokens.')
        return
      }
      seenMints.add(extra.mint)
      const grp = mintGroups.find((g) => g.mint === extra.mint)
      const meta = getTokenMeta(extra.mint)
      if (!grp) {
        setProveError(`No unspent ${meta.symbol} notes available for portfolio claim.`)
        return
      }
      let units: bigint
      if (extra.kind === 'ownership') {
        units = 1n
      } else {
        if (meta.decimalsKnown === false) {
          setProveError(`Resolve decimals for ${meta.symbol} first or switch it to Token ownership mode.`)
          return
        }
        const parsed = parseHumanToBaseUnits(extra.thresholdText, meta.decimals)
        if ('error' in parsed) {
          setProveError(`${meta.symbol}: ${parsed.error}`)
          return
        }
        units = parsed.value
      }
      const plan = planThresholdBalanceProof(
        filterNotesByMint(grp.notes, grp.mint),
        units,
        stableBundleIndex !== null ? { stableBundleIndex } : undefined,
      )
      if (!plan) {
        setProveError(`${meta.symbol} threshold exceeds your top 16 unspent ${meta.symbol} notes.`)
        return
      }
      allClaimSpecs.push({ mint: extra.mint, minThreshold: units, plan })
    }

    const mySeq = ++proveSeqRef.current
    proveAbortRef.current?.abort()
    const controller = new AbortController()
    proveAbortRef.current = controller

    setProving(true)
    setProveProgress('Syncing forest witness…')
    const t0 = nowMs()
    try {
      const proverState = await getHoldingsProverState()
      if (proveSeqRef.current !== mySeq || controller.signal.aborted) return

      const expiresAtUnix = expirySec > 0 ? nowUnixSec() + expirySec : 0
      const challengeBytes = fromHex(cleanChallenge)
      const bundles = allClaimSpecs.map((spec) =>
        buildThresholdBalanceWitnesses({
          spendSk: keys.spendSk,
          store: proverState.store,
          treeRaw: proverState.treeRaw,
          rootHistory: proverState.rootHistory,
          programId: AUDREN_PROGRAM_ID,
          mint: spec.mint,
          minThreshold: spec.minThreshold,
          verifierDomain: cleanDomain,
          challenge: challengeBytes,
          expiresAtUnix,
          ...(effectiveMaxSubProofs !== null && spec.mint === activeGroup.mint
            ? { maxSubProofs: effectiveMaxSubProofs }
            : {}),
        }),
      )

      const totalSub = bundles.reduce((acc, b) => acc + b.chunks.length, 0)
      let doneSub = 0
      const proofsOut: ThresholdBalanceProof[] = []
      const headersOut: string[] = []
      for (const bundle of bundles) {
        const provedOutputs = []
        for (let i = 0; i < bundle.chunks.length; i++) {
          if (proveSeqRef.current !== mySeq || controller.signal.aborted) return
          setProveProgress(`Generating BLS12-381 proof ${doneSub + 1} of ${totalSub} on your device…`)
          const chunk = bundle.chunks[i]!
          const { result } = await proveJoinsplitInBrowser(chunk.witness, undefined, controller.signal)
          if (proveSeqRef.current !== mySeq || controller.signal.aborted) return
          provedOutputs.push(result)
          doneSub += 1
        }
        const proof = assembleThresholdBalanceProof(bundle, provedOutputs)
        proofsOut.push(proof)
        headersOut.push(encodeBalanceProofHeader(proof))
      }
      if (proveSeqRef.current !== mySeq || controller.signal.aborted) return

      if (proofsOut.length === 1) {
        setGeneratedProofJson(JSON.stringify(proofsOut[0], null, 2))
        setGeneratedHeader(headersOut[0]!)
      } else {
        setGeneratedProofJson(JSON.stringify(proofsOut, null, 2))
        setGeneratedHeader(JSON.stringify(headersOut))
      }
      setGeneratedHasExpiry(expiresAtUnix > 0)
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
      let activeVerifyMeta: Mode3TokenMeta | null = verifierPreviewMeta
      try {
        const raw = overrides?.rawInput ?? verifyInput
        const parsedBundle = parseProofBundleFriendly(raw, showProver)
        const rawDom = overrides?.domain ?? expectedDomain
        const rawChal = overrides?.challenge ?? expectedChallenge
        const rawMint = overrides?.mint ?? expectedMint
        const rawThr = overrides?.thresholdStr ?? expectedThresholdInput
        const thrMode = overrides?.thresholdMode ?? effectiveThresholdInputMode
        const reqExp = overrides?.requireExp ?? requireExpiry

        const makeOwnedFetcher = (extraMintsToResolve: readonly string[]) => {
          const resolvedDecimalsMap = new Map<string, number>()
          const fetcher = async (addresses: readonly string[], commitment: 'confirmed' | 'finalized') => {
            const queryAddrs = [...addresses, ...extraMintsToResolve]
            const allAccounts: Array<string | null> = []
            const allOwners: Array<string | null> = []
            // Chunk to <= 100 addresses per request (Worker /api/rpc/accounts limit; 1 request for <= 100)
            for (let off = 0; off < queryAddrs.length; off += 100) {
              const slice = queryAddrs.slice(off, off + 100)
              const res = await fetch('/api/rpc/accounts', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  cluster: targetCluster,
                  addresses: slice,
                  commitment,
                }),
              })
              const json = (await res.json().catch(() => ({}))) as {
                accounts?: Array<string | null>
                owners?: Array<string | null>
                error?: string
              }
              const checkedSlice = validateCheckedRpcAccountsAndOwners(res.ok, json, slice.length)
              if (!checkedSlice) {
                throw new AudrenBalanceProofError(
                  'RPC_ERROR',
                  extractRpcProxyError(json) ?? `Solana RPC proxy returned HTTP ${res.status}`,
                )
              }
              allAccounts.push(...checkedSlice.accounts)
              allOwners.push(...checkedSlice.owners)
            }
            for (let mIdx = 0; mIdx < extraMintsToResolve.length; mIdx++) {
              const slotIdx = addresses.length + mIdx
              const mintB64 = allAccounts[slotIdx]
              const mintOwner = allOwners[slotIdx]
              if (
                typeof mintB64 === 'string' &&
                mintB64.length > 0 &&
                (mintOwner === CLASSIC_TOKEN_PROGRAM_ID || mintOwner === TOKEN_2022_PROGRAM_ID)
              ) {
                const mintBytes = fromBase64(mintB64)
                if (mintBytes.byteLength >= 82 && mintBytes[45] === 1) {
                  resolvedDecimalsMap.set(extraMintsToResolve[mIdx]!, mintBytes[44]!)
                }
              }
            }
            return allAccounts.slice(0, addresses.length).map((rawB64, idx) => {
              const owner = allOwners[idx]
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
          }
          return { fetcher, resolvedDecimalsMap }
        }

        if (parsedBundle.kind === 'portfolio') {
          const proofs = parsedBundle.proofs
          const first = proofs[0]!
          const expDomain = rawDom.trim() ? normalizeHostnameInput(rawDom) : first.verifierDomain
          const expChallenge = (rawChal.trim() || first.challengeHex).replace(/^0x/i, '')
          if (!/^[0-9a-fA-F]{64}$/.test(expChallenge)) {
            throw new Error('Expected challenge must be a 64-character hex string (32 bytes).')
          }
          const challengeBytes = fromHex(expChallenge)
          for (const p of proofs) {
            if (typeof p.minThreshold !== 'string' || !/^\d{1,20}$/.test(p.minThreshold.trim())) {
              throw new Error('Portfolio proof contains an invalid minThreshold value.')
            }
          }
          const seenMints = new Set<string>()
          for (const p of proofs) {
            if (seenMints.has(p.mint)) {
              throw new Error(`Duplicate token mint in portfolio bundle: ${shortHash(p.mint, 6, 4)}`)
            }
            seenMints.add(p.mint)
          }

          const enforcePortfolioCustomRules = (
            claimsList: ReadonlyArray<{ summary: VerifiedBalanceProofSummary; meta: Mode3TokenMeta }>,
          ) => {
            if (rawThr.trim() && !rawMint.trim()) {
              throw new Error(
                'Select a token mint alongside your custom minimum threshold when verifying a multi-asset portfolio bundle.',
              )
            }
            if (!rawMint.trim()) return
            const targetMint = rawMint.trim()
            const matched = claimsList.find((c) => c.summary.mint === targetMint)
            if (!matched) {
              throw new Error(
                `Portfolio bundle does not include required token ${getTokenMeta(targetMint).symbol} (${shortHash(targetMint, 6, 4)}).`,
              )
            }
            if (rawThr.trim()) {
              let reqBase: bigint
              if (thrMode === 'base') {
                const cleanInt = rawThr.trim()
                if (cleanInt.includes(',')) {
                  throw new Error('Omit commas in base units (enter plain digits, e.g. 1000000).')
                }
                if (!/^\d{1,20}$/.test(cleanInt)) {
                  throw new Error('Expected minimum base units must be a positive integer.')
                }
                reqBase = BigInt(cleanInt)
                if (reqBase <= 0n || reqBase > 0xffff_ffff_ffff_ffffn) {
                  throw new Error('Expected minimum base units must be between 1 and 2^64 - 1.')
                }
              } else {
                const parsedThr = parseHumanToBaseUnits(rawThr, matched.meta.decimals)
                if ('error' in parsedThr) throw new Error(parsedThr.error)
                reqBase = parsedThr.value
              }
              if (matched.summary.provenThreshold < reqBase) {
                throw new Error(
                  `Portfolio ${matched.meta.symbol} proof proves ${formatThresholdLabel(matched.summary.provenThreshold, matched.meta)}, below your required ${formatThresholdLabel(reqBase, matched.meta)}.`,
                )
              }
            }
          }

          if (mode === 'offline') {
            const claimsOut: Array<{ summary: VerifiedBalanceProofSummary; meta: Mode3TokenMeta }> = []
            for (const p of proofs) {
              const summary = verifyThresholdBalanceProofCrypto(p, {
                programId: AUDREN_PROGRAM_ID,
                poolId: 0,
                expectedVkId: VK_ID_DEFAULT,
                mint: p.mint,
                minThreshold: BigInt(p.minThreshold.trim()),
                verifierDomain: expDomain,
                challenge: challengeBytes,
                nowUnix: nowUnixSec(),
                requireExpiry: reqExp,
              })
              claimsOut.push({ summary, meta: getTokenMeta(p.mint) })
            }
            enforcePortfolioCustomRules(claimsOut)
            if (verifySeqRef.current !== mySeq) return
            const elapsed = Math.round(nowMs() - t0)
            const summaryLabel = claimsOut
              .map((c) => formatThresholdLabel(c.summary.provenThreshold, c.meta))
              .join(' + ')
            setVerifyVerdict('valid')
            setVerifiedClaim({
              claims: claimsOut,
              verifierDomain: expDomain,
              challengeHex: expChallenge,
              mode: 'offline',
              cluster: targetCluster,
            })
            setVerifyDetail(
              `Portfolio bundle cryptographically valid (${elapsed} ms · ${claimsOut.length} assets, offline check only) · ${summaryLabel}`,
            )
            return
          }

          const cryptoSummaries = proofs.map((p) =>
            verifyThresholdBalanceProofCrypto(p, {
              programId: AUDREN_PROGRAM_ID,
              poolId: 0,
              expectedVkId: VK_ID_DEFAULT,
              mint: p.mint,
              minThreshold: BigInt(p.minThreshold.trim()),
              verifierDomain: expDomain,
              challenge: challengeBytes,
              nowUnix: nowUnixSec(),
              requireExpiry: reqExp,
            }),
          )
          const allRpcSpecs = cryptoSummaries.map((s) => deriveBalanceProofRpcAccounts(s))
          const uniqueAddrs: string[] = []
          const addrToIndex = new Map<string, number>()
          const addAddr = (addr: string) => {
            if (!addrToIndex.has(addr)) {
              addrToIndex.set(addr, uniqueAddrs.length)
              uniqueAddrs.push(addr)
            }
          }
          for (const spec of allRpcSpecs) {
            addAddr(spec.rootsPda)
            for (const cp of spec.checkpointPdas) addAddr(cp.pda)
            for (const nf of spec.nullifierPdas) addAddr(nf.pda)
          }
          const unknownMints = proofs
            .map((p) => p.mint)
            .filter((m) => getTokenMeta(m).decimalsKnown === false)
          const { fetcher, resolvedDecimalsMap } = makeOwnedFetcher(unknownMints)
          const fetchedAccounts = await fetcher(uniqueAddrs, 'confirmed')
          if (verifySeqRef.current !== mySeq) return
          for (let idx = 0; idx < cryptoSummaries.length; idx++) {
            const summary = cryptoSummaries[idx]!
            const spec = allRpcSpecs[idx]!
            const rootsAcc = fetchedAccounts[addrToIndex.get(spec.rootsPda)!]
            if (!rootsAcc || rootsAcc.owner !== summary.programId) {
              throw new AudrenBalanceProofError(
                'RPC_ERROR',
                'GlobalRootHistory account missing on-chain for this pool.',
              )
            }
            const checkpointsRaw = spec.checkpointPdas.map((cp) => {
              const acc = fetchedAccounts[addrToIndex.get(cp.pda)!]
              return acc && acc.owner === summary.programId ? acc.data : null
            })
            const nullifiersOwnedByProgram = spec.nullifierPdas.map((nf) => {
              const acc = fetchedAccounts[addrToIndex.get(nf.pda)!]
              return Boolean(acc && acc.owner === summary.programId)
            })
            verifyBalanceProofOnChainState({
              summary,
              rootsRaw: rootsAcc.data,
              checkpointsRaw,
              nullifiersOwnedByProgram,
            })
          }
          const claimsOut = cryptoSummaries.map((summary) => {
            const baseMeta = getTokenMeta(summary.mint)
            const resolvedDec = resolvedDecimalsMap.get(summary.mint)
            const meta =
              resolvedDec !== undefined
                ? { ...baseMeta, decimals: resolvedDec, decimalsKnown: true }
                : baseMeta
            return { summary, meta }
          })
          enforcePortfolioCustomRules(claimsOut)
          const elapsed = Math.round(nowMs() - t0)
          const summaryLabel = claimsOut
            .map((c) => formatThresholdLabel(c.summary.provenThreshold, c.meta))
            .join(' + ')
          setVerifyVerdict('valid')
          setVerifiedClaim({
            claims: claimsOut,
            verifierDomain: expDomain,
            challengeHex: expChallenge,
            mode: 'live',
            cluster: targetCluster,
          })
          setVerifyDetail(
            `Confirmed live & unspent on Solana ${targetCluster === 'mainnet' ? 'Mainnet' : 'Devnet'} (${elapsed} ms · ${claimsOut.length} assets) · ${summaryLabel}`,
          )
          return
        }

        const proof = parsedBundle.proof
        const expDomain = rawDom.trim() ? normalizeHostnameInput(rawDom) : proof.verifierDomain
        const expChallenge = (rawChal.trim() || proof.challengeHex).replace(/^0x/i, '')
        if (rawChal.trim() && !/^[0-9a-fA-F]{64}$/.test(expChallenge)) {
          throw new Error('Expected challenge must be a 64-character hex string (or leave blank to check the proof’s own challenge).')
        }
        const expMint = rawMint.trim() || proof.mint
        if (rawMint.trim()) {
          let mintValid = false
          try {
            mintValid = base58Decode(expMint).byteLength === 32
          } catch {
            mintValid = false
          }
          if (!mintValid) {
            throw new Error('Expected token mint is not a valid Solana address (or leave blank to accept any token).')
          }
        }
        let meta: Mode3TokenMeta = getTokenMeta(expMint)
        activeVerifyMeta = meta

        let expThresholdBase: string
        if (!rawThr.trim()) {
          expThresholdBase = proof.minThreshold
        } else if (thrMode === 'base' || meta.decimalsKnown === false) {
          const cleanInt = rawThr.trim()
          if (cleanInt.includes(',')) {
            throw new Error('Omit commas in base units (enter plain digits, e.g. 1000000).')
          }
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

        const cleanExpChallenge = expChallenge.replace(/^0x/i, '')
        if (!/^[0-9a-fA-F]{64}$/.test(cleanExpChallenge)) {
          throw new Error('Expected challenge must be a 64-character hex string (32 bytes).')
        }
        if (typeof expThresholdBase !== 'string' || !/^\d{1,20}$/.test(expThresholdBase.trim())) {
          throw new Error('Expected minimum threshold must be a positive integer.')
        }
        const expectation = {
          programId: AUDREN_PROGRAM_ID,
          poolId: 0,
          expectedVkId: VK_ID_DEFAULT,
          mint: expMint,
          minThreshold: BigInt(expThresholdBase.trim()),
          verifierDomain: expDomain,
          challenge: fromHex(cleanExpChallenge),
          nowUnix: nowUnixSec(),
          requireExpiry: reqExp,
        }

        // Surface specific custom-rule mismatches clearly before generic SDK parameter validation
        if (rawDom.trim() && proof.verifierDomain !== expDomain) {
          throw new Error(
            `Verifier domain mismatch: this proof is bound to "${proof.verifierDomain}", not "${expDomain}".`,
          )
        }
        if (rawChal.trim() && proof.challengeHex.toLowerCase() !== cleanExpChallenge.toLowerCase()) {
          throw new Error(
            'Challenge mismatch: this proof was generated for a different verification challenge.',
          )
        }
        if (rawMint.trim() && proof.mint !== expMint) {
          const proofMintMeta = getTokenMeta(proof.mint)
          throw new Error(
            `Token mismatch: this proof is for ${proofMintMeta.symbol}, not your required ${meta.symbol}.`,
          )
        }
        if (rawThr.trim() && /^\d{1,20}$/.test(proof.minThreshold.trim())) {
          const proofThr = BigInt(proof.minThreshold.trim())
          const reqThr = BigInt(expThresholdBase.trim())
          if (proofThr < reqThr) {
            if (meta.decimalsKnown !== false) {
              throw new Error(
                `Proof only proves ${formatThresholdLabel(proofThr, meta)}, which is below your required ${formatExactBaseUnits(reqThr, meta.decimals)} ${meta.symbol}.`,
              )
            }
            throw new Error(
              `Proof only proves >= ${proofThr.toString()} base units, which is below your required ${reqThr.toString()} base units.`,
            )
          }
        }

        const summary = verifyThresholdBalanceProofCrypto(proof, expectation)
        if (mode === 'offline') {
          if (verifySeqRef.current !== mySeq) return
          const elapsed = Math.round(nowMs() - t0)
          const thresholdDisp = formatThresholdLabel(summary.provenThreshold, meta)
          setVerifyVerdict('valid')
          setVerifiedClaim({
            claims: [{ summary, meta }],
            verifierDomain: expDomain,
            challengeHex: expChallenge,
            mode: 'offline',
            cluster: targetCluster,
          })
          setVerifyDetail(
            `Cryptographic proof valid (${elapsed} ms, offline check only; live Solana unspentness not queried) · ${thresholdDisp}`,
          )
          return
        }

        const rpcSpec = deriveBalanceProofRpcAccounts(summary)
        const queryAddrs = [
          rpcSpec.rootsPda,
          ...rpcSpec.checkpointPdas.map((c) => c.pda),
          ...rpcSpec.nullifierPdas.map((n) => n.pda),
        ]
        const unknownMints = meta.decimalsKnown === false ? [expMint] : []
        const { fetcher, resolvedDecimalsMap } = makeOwnedFetcher(unknownMints)
        const fetchedAccounts = await fetcher(queryAddrs, 'confirmed')
        if (verifySeqRef.current !== mySeq) return
        const rootsAcc = fetchedAccounts[0]
        if (!rootsAcc || rootsAcc.owner !== summary.programId) {
          throw new AudrenBalanceProofError(
            'RPC_ERROR',
            'GlobalRootHistory account missing on-chain for this pool.',
          )
        }
        const cpLen = rpcSpec.checkpointPdas.length
        const checkpointsRaw = fetchedAccounts
          .slice(1, 1 + cpLen)
          .map((acc) => (acc && acc.owner === summary.programId ? acc.data : null))
        const nullifiersOwnedByProgram = fetchedAccounts
          .slice(1 + cpLen)
          .map((acc) => Boolean(acc && acc.owner === summary.programId))
        verifyBalanceProofOnChainState({
          summary,
          rootsRaw: rootsAcc.data,
          checkpointsRaw,
          nullifiersOwnedByProgram,
        })

        if (verifySeqRef.current !== mySeq) return
        const resolvedDec = resolvedDecimalsMap.get(expMint)
        if (resolvedDec !== undefined) {
          meta = { ...meta, decimals: resolvedDec, decimalsKnown: true }
        }
        const elapsed = Math.round(nowMs() - t0)
        const thresholdDisp = formatThresholdLabel(summary.provenThreshold, meta)
        setVerifyVerdict('valid')
        setVerifiedClaim({
          claims: [{ summary, meta }],
          verifierDomain: expDomain,
          challengeHex: expChallenge,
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
        setVerifyDetail(formatFriendlyVerificationError(err, activeVerifyMeta))
      } finally {
        if (verifySeqRef.current === mySeq) {
          setVerifying(false)
        }
      }
    },
    [
      showProver,
      verifyInput,
      expectedDomain,
      expectedChallenge,
      expectedMint,
      expectedThresholdInput,
      effectiveThresholdInputMode,
      requireExpiry,
      getTokenMeta,
      activeCluster,
      verifierPreviewMeta,
    ],
  )

  const handleLoadOfflineSample = useCallback(
    (sample: Mode3OfflineSample) => {
      // Codex R7 #15: If any custom verifier rule was edited prior to clicking a built-in sample,
      // suppress the single rule-reset invalidation effect so it does not wipe the sample's own run.
      if (
        expectedDomain !== '' ||
        expectedChallenge !== '' ||
        expectedMint !== '' ||
        expectedThresholdInput !== '' ||
        requireExpiry !== false
      ) {
        suppressNextRuleInvalidationRef.current = true
      }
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
    [
      expectedDomain,
      expectedChallenge,
      expectedMint,
      expectedThresholdInput,
      requireExpiry,
      runVerification,
    ],
  )

  // Keep latest runVerification callback in a ref so the Sandbox -> Verifier handoff effect
  // fires strictly when initialVerifyInput / initialVerifyNonce changes (never resetting user edits).
  const runVerificationRef = useRef(runVerification)
  useEffect(() => {
    runVerificationRef.current = runVerification
  }, [runVerification])

  // Handle Sandbox -> Verifier handoff (including repeat clicks via nonce) and auto-verify immediately
  useEffect(() => {
    if (!initialVerifyInput) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      verifySeqRef.current += 1
      setVerifying(false)
      setVerifyCluster(initialCluster)
      setVerifyModeTab('mode3')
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
      void runVerificationRef.current(initialVerifyIsOffline ? 'offline' : 'live', {
        rawInput: initialVerifyInput,
        domain: '',
        challenge: '',
        mint: '',
        thresholdStr: '',
        requireExp: false,
        clusterOverride: initialCluster,
      })
    })
    return () => {
      active = false
    }
  }, [initialVerifyInput, initialVerifyNonce, initialVerifyIsOffline, initialCluster])

  // Auto-load requested preset sample from landing page deep-link (?mode=verify&sample=vip-sol)
  const loadedInitialSampleRef = useRef<string | null>(null)
  const handleLoadOfflineSampleRef = useRef(handleLoadOfflineSample)
  useEffect(() => {
    handleLoadOfflineSampleRef.current = handleLoadOfflineSample
  }, [handleLoadOfflineSample])
  useEffect(() => {
    if (!initialSampleId || initialVerifyInput || loadedInitialSampleRef.current === initialSampleId) {
      return
    }
    const found = MODE3_OFFLINE_SAMPLES.find((s) => s.id === initialSampleId)
    if (!found) return
    let active = true
    void Promise.resolve().then(() => {
      if (!active) return
      loadedInitialSampleRef.current = initialSampleId
      handleLoadOfflineSampleRef.current(found)
    })
    return () => {
      active = false
    }
  }, [initialSampleId, initialVerifyInput])

  const handleLoadGeneratedIntoVerifier = (autoVerifyLive: boolean) => {
    if (!generatedHeader) return
    const nextRequireExpiry = generatedHasExpiry
    // Codex R8 #8: Suppress the rule-change invalidation effect triggered by updating
    // `requireExpiry` or clearing prior custom rules so the immediate live verification
    // launched below is never discarded by its own programmatic state reset.
    if (
      autoVerifyLive &&
      (expectedDomain !== '' ||
        expectedChallenge !== '' ||
        expectedMint !== '' ||
        expectedThresholdInput !== '' ||
        requireExpiry !== nextRequireExpiry)
    ) {
      suppressNextRuleInvalidationRef.current = true
    }
    verifySeqRef.current += 1
    setVerifying(false)
    setVerifyInput(generatedHeader)
    setActiveSample(null)
    setIsOfflineSynthetic(false)
    setExpectedDomain('')
    setExpectedChallenge('')
    setExpectedMint('')
    setExpectedThresholdInput('')
    setRequireExpiry(nextRequireExpiry)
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
        requireExp: nextRequireExpiry,
      })
    }
  }

  const handleTamperOneBit = () => {
    if (!verifyInput.trim() || untamperedBackup !== null) return
    try {
      const parsed = parseProofBundleFriendly(verifyInput, showProver)
      const firstProof = parsed.kind === 'single' ? parsed.proof : parsed.proofs[0]!
      if (!firstProof.proofs?.[0]?.proofHex) {
        setVerifyVerdict('invalid')
        setVerifyDetail('This proof does not contain a Groth16 proof hex payload to tamper with.')
        return
      }
      const backup = verifyInput
      const hex = firstProof.proofs[0].proofHex
      const flippedChar = hex[0] === '0' ? '1' : '0'
      const mutatedFirst: ThresholdBalanceProof = {
        ...firstProof,
        proofs: firstProof.proofs.map((p, idx) =>
          idx === 0 ? { ...p, proofHex: flippedChar + hex.slice(1) } : p,
        ),
      }
      const mutatedStr =
        parsed.kind === 'single'
          ? encodeBalanceProofHeader(mutatedFirst)
          : JSON.stringify([
              encodeBalanceProofHeader(mutatedFirst),
              ...parsed.proofs.slice(1).map((p) => encodeBalanceProofHeader(p)),
            ])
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

  const handleVerifyMode1Receipt = async (rawOverride?: string) => {
    const raw = (rawOverride ?? mode1Input).trim()
    if (!raw) return
    const mySeq = ++mode1SeqRef.current
    setMode1Verifying(true)
    setMode1Verdict(null)
    setMode1Detail(null)
    let inRpcPhase = false
    try {
      if (/^https?:\/\//i.test(raw)) {
        throw new Error(
          'That looks like a URL, not a Mode 1 payment receipt. Paste the SelectiveDisclosureProof JSON exported from an Audren wallet.',
        )
      }
      if (/^aud(?:pq)?1[a-z0-9]{20,}$/i.test(raw)) {
        throw new Error(
          'That is an Audren private receiving address (audpq1… / aud1…), not a Mode 1 payment receipt JSON.',
        )
      }
      if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(raw)) {
        throw new Error(
          'That looks like a Solana address, not a Mode 1 payment receipt JSON.',
        )
      }
      if (/^(?:x-audren-holdings-proof\s*:\s*)?(?:bearer\s+)?eyJ[A-Za-z0-9_-]{80,}$/i.test(raw)) {
        throw new Error(
          'That looks like a Mode 3 holdings proof token. Switch to the "Holdings & Portfolio Proofs (Mode 3)" tab above to verify it.',
        )
      }
      let parsedRaw: unknown
      try {
        parsedRaw = JSON.parse(raw)
      } catch {
        throw new Error(
          'Could not read that text as JSON. Paste a Mode 1 SelectiveDisclosureProof JSON exported from an Audren wallet (starting with "{").',
        )
      }
      const parsed = parsedRaw as Record<string, unknown>
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(
          'Paste a valid Mode 1 SelectiveDisclosureProof JSON object exported from an Audren wallet.',
        )
      }
      if (parsed.schema === BALANCE_PROOF_SCHEMA) {
        throw new Error(
          'That is a Mode 3 holdings proof JSON. Switch to the "Holdings & Portfolio Proofs (Mode 3)" tab above to verify it.',
        )
      }
      const siblingIndexRaw = parsed.siblingIndex
      let parsedMode1: ReturnType<typeof parseSelectiveDisclosureProofJson>
      try {
        parsedMode1 = parseSelectiveDisclosureProofJson(raw)
      } catch (parseErr) {
        throw new Error(
          parseErr instanceof Error
            ? parseErr.message
            : 'Paste a valid canonical Audren v2 Mode 1 receipt JSON.',
        )
      }
      const poolId = parsedMode1.poolId
      const proofObj = parsedMode1.proof
      const { bundleIndex, slotInBundle, amount, mint: mintBytes } = proofObj
      if (amount === 0n) {
        throw new Error('Mode 1 receipt amount must be greater than zero.')
      }
      const parseStrictU64 = (v: unknown, label: string): bigint => {
        if (typeof v === 'number') {
          if (!Number.isSafeInteger(v) || v < 0) throw new Error(`${label} must be a non-negative integer.`)
          return BigInt(v)
        }
        if (typeof v === 'string') {
          const t = v.trim()
          if (!/^(?:0|[1-9]\d*)$/.test(t)) throw new Error(`${label} must be a canonical non-negative integer string.`)
          const b = BigInt(t)
          if (b > 0xffff_ffff_ffff_ffffn) throw new Error(`${label} exceeds u64 range.`)
          return b
        }
        throw new Error(`${label} is required.`)
      }
      const siblingIndex =
        siblingIndexRaw !== undefined && siblingIndexRaw !== null
          ? parseStrictU64(siblingIndexRaw, 'siblingIndex')
          : null

      const bundlePageSeq = bundleIndex / BigInt(BUNDLES_PER_PAGE)
      const bundleSlot = Number(bundleIndex % BigInt(BUNDLES_PER_PAGE))
      const bundlePda = deriveBundlePdaSync(poolId, bundlePageSeq, AUDREN_PROGRAM_ID).address
      const treePda = deriveTreePdaSync(poolId, AUDREN_PROGRAM_ID).address
      const queryAddrs = [bundlePda, treePda]
      let sibPageSeq: bigint | null = null
      let sibSlot = 0
      if (siblingIndex !== null) {
        sibPageSeq = siblingIndex / BigInt(SIBLINGS_PER_PAGE)
        sibSlot = Number(siblingIndex % BigInt(SIBLINGS_PER_PAGE))
        queryAddrs.push(deriveSiblingPdaSync(poolId, sibPageSeq, AUDREN_PROGRAM_ID).address)
      }
      inRpcPhase = true
      let res: Response
      try {
        res = await fetch('/api/rpc/accounts', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            cluster: activeCluster,
            addresses: queryAddrs,
            commitment: 'confirmed',
          }),
        })
      } catch {
        if (mode1SeqRef.current !== mySeq) return
        setMode1Verdict('unavailable')
        setMode1Detail('RPC network request failed; retry shortly.')
        return
      }
      const json = (await res.json().catch(() => ({}))) as {
        accounts?: Array<string | null>
        owners?: Array<string | null>
        error?: string
      }
      if (mode1SeqRef.current !== mySeq) return
      const checkedInit = validateCheckedRpcAccountsAndOwners(res.ok, json, queryAddrs.length)
      if (!checkedInit) {
        setMode1Verdict('unavailable')
        setMode1Detail(extractRpcProxyError(json) ?? `RPC lookup failed (HTTP ${res.status}); retry shortly.`)
        return
      }
      const rawB64 = checkedInit.accounts[0]
      if (rawB64 === null) {
        setMode1Verdict('invalid')
        setMode1Detail(
          `BundlePage not found on Solana ${activeCluster === 'mainnet' ? 'Mainnet' : 'Devnet'} (check cluster selection).`,
        )
        return
      }
      if (checkedInit.owners[0] !== AUDREN_PROGRAM_ID) {
        setMode1Verdict('invalid')
        setMode1Detail('BundlePage account is not owned by the canonical Audren program.')
        return
      }
      if (rawB64.length === 0) {
        setMode1Verdict('unavailable')
        setMode1Detail('RPC returned empty data for Audren BundlePage; retry shortly.')
        return
      }
      const page = decodeBundlePage(fromBase64(rawB64))
      if (page.poolId !== poolId || page.pageSeq !== bundlePageSeq) {
        setMode1Verdict('invalid')
        setMode1Detail('BundlePage header does not match receipt poolId / pageSeq.')
        return
      }
      if (bundleSlot >= page.count || !page.bundles[bundleSlot]) {
        setMode1Verdict('invalid')
        setMode1Detail(`Bundle #${bundleIndex.toString()} not present in on-chain BundlePage.`)
        return
      }
      let siblingRecord: SiblingRecord | null = null
      if (siblingIndex !== null && sibPageSeq !== null) {
        const sibRawB64 = checkedInit.accounts[2]
        if (sibRawB64 === null || checkedInit.owners[2] !== AUDREN_PROGRAM_ID) {
          setMode1Verdict('invalid')
          setMode1Detail('SiblingPage referenced by this receipt was not found on-chain.')
          return
        }
        if (sibRawB64.length === 0) {
          setMode1Verdict('unavailable')
          setMode1Detail('RPC returned empty data for Audren SiblingPage; retry shortly.')
          return
        }
        const sibPage = decodeSiblingPage(fromBase64(sibRawB64))
        if (sibPage.poolId !== poolId || sibPage.pageSeq !== sibPageSeq || sibSlot >= sibPage.count) {
          setMode1Verdict('invalid')
          setMode1Detail('SiblingRecord not present in on-chain SiblingPage.')
          return
        }
        siblingRecord = sibPage.records[sibSlot] ?? null
      }
      let ok = verifySelectiveDisclosureAgainstOnchainBundle(
        proofObj,
        page.bundles[bundleSlot]!,
        siblingRecord,
      )
      if (!ok && siblingIndex === null) {
        // Non-deposit (Transact / ExecViaEscrow) bundle without an explicit siblingIndex:
        // resolve exact siblingIndex via O(log N) binary search over monotonically ordered MemoPage metadata.
        const treeRawB64 = checkedInit.accounts[1]
        if (treeRawB64 === '' && checkedInit.owners[1] === AUDREN_PROGRAM_ID) {
          setMode1Verdict('unavailable')
          setMode1Detail('RPC returned empty TreeState data; retry shortly.')
          return
        }
        if (treeRawB64 && checkedInit.owners[1] === AUDREN_PROGRAM_ID) {
          const liveTree = decodeTreeStateWithOptionalStable(fromBase64(treeRawB64))
          if (liveTree.nextMemoIndex > 0n) {
            let lo = 0n
            let hi = (liveTree.nextMemoIndex - 1n) / BigInt(MEMO_NOTES_PER_PAGE)
            let resolvedSiblingIdx: bigint | null = null
            for (let step = 0; step < 32 && lo <= hi && resolvedSiblingIdx === null; step++) {
              const mid = (lo + hi) >> 1n
              const memoPda = deriveMemoPdaSync(poolId, mid, AUDREN_PROGRAM_ID).address
              let mRes: Response
              try {
                mRes = await fetch('/api/rpc/accounts', {
                  method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    cluster: activeCluster,
                    addresses: [memoPda],
                    commitment: 'confirmed',
                  }),
                })
              } catch {
                if (mode1SeqRef.current !== mySeq) return
                setMode1Verdict('unavailable')
                setMode1Detail('RPC MemoPage lookup failed; retry shortly.')
                return
              }
              if (mode1SeqRef.current !== mySeq) return
              const mJson = (await mRes.json().catch(() => ({}))) as {
                accounts?: Array<string | null>
                owners?: Array<string | null>
              }
              if (mode1SeqRef.current !== mySeq) return
              const checkedMemo = validateCheckedRpcAccountsAndOwners(mRes.ok, mJson, 1)
              if (!checkedMemo) {
                setMode1Verdict('unavailable')
                setMode1Detail(`RPC MemoPage fetch failed (HTTP ${mRes.status}); retry shortly.`)
                return
              }
              const mRaw = checkedMemo.accounts[0]
              if (mRaw === '' && checkedMemo.owners[0] === AUDREN_PROGRAM_ID) {
                setMode1Verdict('unavailable')
                setMode1Detail('RPC returned empty MemoPage data; retry shortly.')
                return
              }
              if (!mRaw || checkedMemo.owners[0] !== AUDREN_PROGRAM_ID) break
              const mp = decodeMemoPage(fromBase64(mRaw))
              if (mp.entries.length === 0) break
              const firstBi = BigInt(mp.entries[0]!.meta.bundleIndex)
              const lastBi = BigInt(mp.entries[mp.entries.length - 1]!.meta.bundleIndex)
              if (bundleIndex < firstBi) {
                if (mid === 0n) break
                hi = mid - 1n
              } else if (bundleIndex > lastBi) {
                lo = mid + 1n
              } else {
                const matched = mp.entries.find(
                  (e) =>
                    BigInt(e.meta.bundleIndex) === bundleIndex &&
                    e.meta.slotInBundle === slotInBundle,
                )
                if (matched && matched.meta.siblingIndex !== 0xffff_ffff) {
                  resolvedSiblingIdx = BigInt(matched.meta.siblingIndex)
                } else {
                  const adjAddrs: string[] = []
                  if (mid > 0n) adjAddrs.push(deriveMemoPdaSync(poolId, mid - 1n, AUDREN_PROGRAM_ID).address)
                  if (mid < hi) adjAddrs.push(deriveMemoPdaSync(poolId, mid + 1n, AUDREN_PROGRAM_ID).address)
                  if (adjAddrs.length > 0) {
                    let adjRes: Response
                    try {
                      adjRes = await fetch('/api/rpc/accounts', {
                        method: 'POST',
                        headers: { 'content-type': 'application/json' },
                        body: JSON.stringify({
                          cluster: activeCluster,
                          addresses: adjAddrs,
                          commitment: 'confirmed',
                        }),
                      })
                    } catch {
                      if (mode1SeqRef.current !== mySeq) return
                      setMode1Verdict('unavailable')
                      setMode1Detail('RPC adjacent MemoPage lookup failed; retry shortly.')
                      return
                    }
                    if (mode1SeqRef.current !== mySeq) return
                    const adjJson = (await adjRes.json().catch(() => ({}))) as {
                      accounts?: Array<string | null>
                      owners?: Array<string | null>
                    }
                    if (mode1SeqRef.current !== mySeq) return
                    const checkedAdj = validateCheckedRpcAccountsAndOwners(
                      adjRes.ok,
                      adjJson,
                      adjAddrs.length,
                    )
                    if (!checkedAdj) {
                      setMode1Verdict('unavailable')
                      setMode1Detail(`RPC adjacent MemoPage fetch failed (HTTP ${adjRes.status}); retry shortly.`)
                      return
                    }
                    for (let a = 0; a < checkedAdj.accounts.length && resolvedSiblingIdx === null; a++) {
                      const aRaw = checkedAdj.accounts[a]
                      if (aRaw === '' && checkedAdj.owners[a] === AUDREN_PROGRAM_ID) {
                        setMode1Verdict('unavailable')
                        setMode1Detail('RPC returned empty adjacent MemoPage data; retry shortly.')
                        return
                      }
                      if (!aRaw || checkedAdj.owners[a] !== AUDREN_PROGRAM_ID) continue
                      const amp = decodeMemoPage(fromBase64(aRaw))
                      const mAdj = amp.entries.find(
                        (e) =>
                          BigInt(e.meta.bundleIndex) === bundleIndex &&
                          e.meta.slotInBundle === slotInBundle,
                      )
                      if (mAdj && mAdj.meta.siblingIndex !== 0xffff_ffff) {
                        resolvedSiblingIdx = BigInt(mAdj.meta.siblingIndex)
                      }
                    }
                  }
                }
                break
              }
            }
            if (resolvedSiblingIdx !== null) {
              const rSibPageSeq = resolvedSiblingIdx / BigInt(SIBLINGS_PER_PAGE)
              const rSibSlot = Number(resolvedSiblingIdx % BigInt(SIBLINGS_PER_PAGE))
              const rSibPda = deriveSiblingPdaSync(poolId, rSibPageSeq, AUDREN_PROGRAM_ID).address
              let sibRes: Response
              try {
                sibRes = await fetch('/api/rpc/accounts', {
                  method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    cluster: activeCluster,
                    addresses: [rSibPda],
                    commitment: 'confirmed',
                  }),
                })
              } catch {
                if (mode1SeqRef.current !== mySeq) return
                setMode1Verdict('unavailable')
                setMode1Detail('RPC SiblingPage lookup failed; retry shortly.')
                return
              }
              if (mode1SeqRef.current !== mySeq) return
              const sibJson = (await sibRes.json().catch(() => ({}))) as {
                accounts?: Array<string | null>
                owners?: Array<string | null>
              }
              if (mode1SeqRef.current !== mySeq) return
              const checkedSib = validateCheckedRpcAccountsAndOwners(sibRes.ok, sibJson, 1)
              if (!checkedSib) {
                setMode1Verdict('unavailable')
                setMode1Detail(`RPC SiblingPage fetch failed (HTTP ${sibRes.status}); retry shortly.`)
                return
              }
              const sRaw = checkedSib.accounts[0]
              if (sRaw === '' && checkedSib.owners[0] === AUDREN_PROGRAM_ID) {
                setMode1Verdict('unavailable')
                setMode1Detail('RPC returned empty SiblingPage data; retry shortly.')
                return
              }
              if (sRaw && checkedSib.owners[0] === AUDREN_PROGRAM_ID) {
                const sp = decodeSiblingPage(fromBase64(sRaw))
                const rec = rSibSlot < sp.records.length ? sp.records[rSibSlot] : undefined
                if (rec) {
                  ok = verifySelectiveDisclosureAgainstOnchainBundle(
                    proofObj,
                    page.bundles[bundleSlot]!,
                    rec,
                  )
                }
              }
            }
          }
        }
      }
      const mintB58 = base58Encode(mintBytes)
      const meta = getTokenMeta(mintB58)
      const amtDisp =
        meta.decimalsKnown === false
          ? `${amount.toString()} base units of ${meta.symbol}`
          : `${formatExactBaseUnits(amount, meta.decimals)} ${meta.symbol}`
      if (ok) {
        setMode1Verdict('valid')
        setMode1Detail(
          `On-chain BundlePage entry #${bundleIndex.toString()} (slot ${slotInBundle}) verified · ${amtDisp} · private memo & other notes stay hidden.`,
        )
      } else {
        setMode1Verdict('invalid')
        setMode1Detail('Poseidon2 commitment does not match the on-chain BundlePage entry.')
      }
    } catch (err) {
      if (mode1SeqRef.current !== mySeq) return
      setMode1Verdict(inRpcPhase ? 'unavailable' : 'invalid')
      setMode1Detail(err instanceof Error ? err.message : 'Mode 1 receipt verification failed.')
    } finally {
      if (mode1SeqRef.current === mySeq) {
        setMode1Verifying(false)
      }
    }
  }

  const handleTamperMode1Receipt = () => {
    try {
      const parsed = JSON.parse(mode1Input) as Record<string, unknown>
      const amtRaw = parsed.amount
      const amtStr =
        typeof amtRaw === 'number' && Number.isSafeInteger(amtRaw) && amtRaw >= 0
          ? String(amtRaw)
          : typeof amtRaw === 'string' && /^\d{1,20}$/.test(amtRaw.trim())
            ? amtRaw.trim()
            : null
      if (!amtStr) {
        setMode1Verdict('invalid')
        setMode1Detail('Receipt amount must be a valid integer before testing +1 unit tamper.')
        return
      }
      if (!mode1UntamperedBackup) {
        setMode1UntamperedBackup(mode1Input)
      }
      const bumped = (BigInt(amtStr) + 1n).toString()
      const mutated = JSON.stringify({ ...parsed, amount: bumped }, null, 2)
      setMode1Input(mutated)
      void handleVerifyMode1Receipt(mutated)
    } catch {
      setMode1Verdict('invalid')
      setMode1Detail('Paste a valid Mode 1 receipt JSON before testing +1 unit tamper.')
    }
  }

  const handleRestoreMode1Untampered = () => {
    if (!mode1UntamperedBackup) return
    const restored = mode1UntamperedBackup
    setMode1UntamperedBackup(null)
    setMode1Input(restored)
    void handleVerifyMode1Receipt(restored)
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
            Prove you hold a shielded token, meet a minimum threshold (like ≥ 20 SOL or ≥ 300
            USDC), or prove a multi-asset portfolio bundle without revealing exact balances, wallet
            addresses, or other tokens. Proofs cannot spend your funds.
          </p>

          {gatewayHoldingsPolicy && typeof gatewayHoldingsPolicy.mint === 'string' && (
            <div
              className="lv-notice-bar"
              style={{
                marginBottom: '10px',
                borderColor: 'rgba(26, 77, 46, 0.28)',
                background: 'rgba(26, 77, 46, 0.06)',
              }}
            >
              <ShieldCheck size={15} style={{ flexShrink: 0, color: 'var(--vault)' }} />
              <span style={{ flex: 1, fontSize: '13px' }}>
                <span className="lv-strong">
                  {gatewayHoldingsPolicy.tierLabel || 'Active Gateway VIP gate'}:
                </span>{' '}
                {gatewayHoldingsPolicy.mode === 'require_proof'
                  ? gatewayHoldingsPolicy.grantFeeExempt
                    ? 'Required for relay access (fee-exempt) when you prove '
                    : 'Required for relay access (standard fees still apply) when you prove '
                  : gatewayHoldingsPolicy.grantFeeExempt
                    ? 'Free relayed fees when you prove '
                    : 'Optional VIP tier when you prove '}
                {formatThresholdLabel(
                  safeParsePositiveBigInt(gatewayHoldingsPolicy.minThreshold, 1n),
                  getTokenMeta(gatewayHoldingsPolicy.mint),
                )}{' '}
                for <code>{gatewayHoldingsPolicy.verifierDomain}</code>.
              </span>
              <button
                type="button"
                className="lv-mini-btn is-active"
                disabled={proving}
                onClick={() => {
                  const g = gatewayHoldingsPolicy
                  const meta = getTokenMeta(g.mint)
                  if (!mintGroups.some((mg) => mg.mint === g.mint)) {
                    setProveError(
                      `Your shielded vault currently holds no ${meta.symbol} to satisfy this Gateway’s VIP gate. Shield ${meta.symbol} first.`,
                    )
                    return
                  }
                  const minU = safeParsePositiveBigInt(g.minThreshold, 1n)
                  if (minU > 1n && meta.decimalsKnown === false) {
                    setProveError(
                      `Token decimals for ${meta.symbol} (${g.mint}) are not synced yet. Sync the vault to resolve mint decimals before filling the threshold.`,
                    )
                    return
                  }
                  setSelectedMint(g.mint)
                  setExtraClaims([])
                  if (minU <= 1n) {
                    setProofKind('ownership')
                    setThresholdText('')
                  } else {
                    setProofKind('threshold')
                    setThresholdText(formatExactBaseUnits(minU, meta.decimals))
                  }
                  setVerifierDomain(g.verifierDomain)
                  const maxSub =
                    typeof g.maxSubProofs === 'number' &&
                    Number.isSafeInteger(g.maxSubProofs) &&
                    g.maxSubProofs >= 1 &&
                    g.maxSubProofs <= 8
                      ? g.maxSubProofs
                      : null
                  setPresetMaxSubProofs(maxSub)
                  const maxAge =
                    typeof g.maxProofAgeSec === 'number' &&
                    Number.isSafeInteger(g.maxProofAgeSec) &&
                    g.maxProofAgeSec >= 1
                      ? g.maxProofAgeSec
                      : null
                  if (
                    typeof g.challengeBucketSec === 'number' &&
                    Number.isSafeInteger(g.challengeBucketSec) &&
                    g.challengeBucketSec > 0
                  ) {
                    const bucket = BigInt(Math.floor(nowUnixSec() / g.challengeBucketSec))
                    setChallengeHex(
                      toHex(deriveGatewayHoldingsChallenge(g.verifierDomain, g.mint, bucket)),
                    )
                    const defaultBucketExp = Math.min(600, Math.max(60, g.challengeBucketSec))
                    setExpirySec(maxAge !== null ? Math.min(defaultBucketExp, maxAge) : defaultBucketExp)
                    setProveError(null)
                  } else {
                    setChallengeHex('')
                    const defaultNoBucketExp = g.requireExpiry ? 600 : 0
                    // Claude R7 L1 / Codex R7 #14: Gateway enforces expiry whenever `maxProofAgeSec`
                    // is configured (even with `requireExpiry: false`), so bound by `maxAge`.
                    setExpirySec(
                      maxAge !== null
                        ? Math.min(defaultNoBucketExp || maxAge, maxAge)
                        : defaultNoBucketExp,
                    )
                    setProveError(
                      'This Gateway uses a custom per-request challenge instead of time buckets. Paste the 64-hex X-Audren-Holdings-Challenge header returned by the Gateway before generating your proof.',
                    )
                  }
                }}
              >
                Fill VIP claim
              </button>
            </div>
          )}

          {!activeGroup || !activeMeta ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <p className="lv-receipt-copy" style={{ marginBottom: 0 }}>
                Shield SOL or a token first to create a live zero-knowledge holdings proof from your
                private balance.
              </p>
              {proveError && <span className="lv-receipt-verdict is-forged">{proveError}</span>}
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                <select
                  className="lv-select mono"
                  style={{ flex: '1 1 200px' }}
                  disabled={proving}
                  value={activeGroup.mint}
                  onChange={(e) => {
                    const nextMint = e.target.value
                    setSelectedMint(nextMint)
                    setExtraClaims((prev) => prev.filter((c) => c.mint !== nextMint))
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
                    Token ownership (amount secret)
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

              {extraClaims.map((extra, idx) => {
                const extraMeta = getTokenMeta(extra.mint)
                const usedByOthers = new Set([
                  activeGroup.mint,
                  ...extraClaims.filter((_, i) => i !== idx).map((c) => c.mint),
                ])
                const options = mintGroups.filter((g) => !usedByOthers.has(g.mint))
                return (
                  <div
                    key={`${extra.mint}-${idx}`}
                    style={{
                      padding: '10px 12px',
                      borderRadius: '8px',
                      border: '1px solid rgba(22, 22, 20, 0.1)',
                      background: 'rgba(22, 22, 20, 0.025)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '8px',
                    }}
                  >
                    <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                      <select
                        className="lv-select mono"
                        style={{ flex: '1 1 180px' }}
                        disabled={proving}
                        value={extra.mint}
                        onChange={(e) => {
                          const nextMint = e.target.value
                          setExtraClaims((prev) =>
                            prev.map((c, i) =>
                              i === idx ? { ...c, mint: nextMint, thresholdText: '' } : c,
                            ),
                          )
                          setProveError(null)
                        }}
                      >
                        {options.map((g) => {
                          const m = getTokenMeta(g.mint)
                          const amt =
                            m.decimalsKnown === false
                              ? `${g.total.toString()} base units`
                              : formatBaseUnits(g.total, m.decimals)
                          return (
                            <option key={g.mint} value={g.mint}>
                              + {m.symbol} · {amt}
                            </option>
                          )
                        })}
                      </select>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={proving}
                        onClick={() =>
                          setExtraClaims((prev) =>
                            prev.map((c, i) =>
                              i === idx
                                ? {
                                    ...c,
                                    kind: c.kind === 'ownership' ? 'threshold' : 'ownership',
                                  }
                                : c,
                            ),
                          )
                        }
                      >
                        {extra.kind === 'ownership' ? 'Token ownership' : `≥ X ${extraMeta.symbol}`}
                      </button>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={proving}
                        aria-label={`Remove ${extraMeta.symbol} from portfolio`}
                        onClick={() =>
                          setExtraClaims((prev) => prev.filter((_, i) => i !== idx))
                        }
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                    {extra.kind === 'threshold' && (
                      <input
                        type="text"
                        inputMode="decimal"
                        disabled={proving}
                        className="lv-input mono"
                        value={extra.thresholdText}
                        onChange={(e) => {
                          const val = e.target.value
                          setExtraClaims((prev) =>
                            prev.map((c, i) => (i === idx ? { ...c, thresholdText: val } : c)),
                          )
                          setProveError(null)
                        }}
                        placeholder={`Minimum ${extraMeta.symbol} to include in portfolio`}
                      />
                    )}
                  </div>
                )
              })}

              {mintGroups.length > 1 + extraClaims.length && (
                <div>
                  {1 + extraClaims.length < 8 ? (
                    <button
                      type="button"
                      className="lv-mini-btn"
                      disabled={proving}
                      onClick={() => {
                        if (1 + extraClaims.length >= 8) return
                        const used = new Set([activeGroup.mint, ...extraClaims.map((c) => c.mint)])
                        const next = mintGroups.find((g) => !used.has(g.mint))
                        if (!next) return
                        setExtraClaims((prev) =>
                          prev.length >= 7
                            ? prev
                            : [...prev, { mint: next.mint, kind: 'threshold', thresholdText: '' }],
                        )
                      }}
                    >
                      <Plus size={12} /> Add another token (portfolio bundle)
                    </button>
                  ) : (
                    <span style={{ fontSize: '12px', color: 'var(--ink-secondary)' }}>
                      Portfolio bundles support up to 8 tokens.
                    </span>
                  )}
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
                  {![0, 900, 3600, 86400].includes(expirySec) && (
                    <option value={String(expirySec)}>
                      {expirySec % 60 === 0
                        ? `Expires in ${expirySec / 60} min (Gateway bucket)`
                        : `Expires in ${expirySec}s (Gateway bucket)`}
                    </option>
                  )}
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
                  onClick={() => setChallengeHex(toHex(generateRandomChallenge32()))}
                >
                  <RefreshCw size={12} /> New challenge
                </button>
              </div>

              {!proverDisabledReason && plannedThresholdUnits && livePlan ? (
                <div style={{ fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                  {extraClaims.length > 0
                    ? `Ready: proving ${1 + extraClaims.length} shielded tokens under one shared challenge · your exact balances stay hidden.`
                    : `Ready: uses ${livePlan.chunks.reduce((a, c) => a + c.notes.length, 0)} private ${
                        livePlan.chunks.reduce((a, c) => a + c.notes.length, 0) === 1 ? 'note' : 'notes'
                      } (${livePlan.chunks.length} ${livePlan.chunks.length === 1 ? 'proof' : 'sub-proofs'}) · your exact balance stays hidden.`}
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
                  {proving
                    ? (proveProgress ?? 'Proving…')
                    : extraClaims.length > 0
                      ? `Create ${1 + extraClaims.length}-asset portfolio proof`
                      : 'Create holdings proof'}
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
                    {onAttachGatewayProof && !generatedHeader.trim().startsWith('[') && (
                      <button
                        type="button"
                        className={`lv-mini-btn ${attachedToGateway ? 'is-active' : ''}`}
                        onClick={() => {
                          onAttachGatewayProof(generatedHeader)
                          setAttachedToGateway(true)
                        }}
                      >
                        {attachedToGateway ? <Check size={12} /> : <ShieldCheck size={12} />}
                        {attachedToGateway ? 'Attached to Gateway' : 'Use for active Gateway'}
                      </button>
                    )}
                    <button
                      type="button"
                      className="lv-mini-btn"
                      onClick={() => copyText(generatedHeader, 'header')}
                    >
                      {copiedKey === 'header' ? <Check size={12} /> : <Copy size={12} />}
                      {copiedKey === 'header'
                        ? 'Copied proof'
                        : generatedHeader.trim().startsWith('[')
                          ? `Copy portfolio bundle (${generatedHeader.length} B)`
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
          <span className="lv-box-title">
            {!showProver && verifyModeTab === 'mode1'
              ? 'Verify a single-payment receipt (Mode 1 · no wallet needed)'
              : 'Verify a holdings or portfolio proof (instant · no wallet needed)'}
          </span>
          {allowClusterSwitch && (
            <div className="lv-priority-btns">
              <button
                type="button"
                className={`lv-mini-btn ${verifyCluster === 'mainnet' ? 'is-active' : ''}`}
                onClick={() => {
                  mode1SeqRef.current += 1
                  setMode1Verifying(false)
                  setVerifyCluster('mainnet')
                  setMode1Verdict(null)
                  setMode1Detail(null)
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
                  mode1SeqRef.current += 1
                  setMode1Verifying(false)
                  setVerifyCluster('devnet')
                  setMode1Verdict(null)
                  setMode1Detail(null)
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

        {!showProver && (
          <div className="lv-priority-btns" style={{ marginBottom: '10px' }} role="tablist" aria-label="Verifier proof type">
            <button
              type="button"
              role="tab"
              aria-selected={verifyModeTab === 'mode3'}
              className={`lv-mini-btn ${verifyModeTab === 'mode3' ? 'is-active' : ''}`}
              onClick={() => setVerifyModeTab('mode3')}
            >
              Holdings &amp; Portfolio Proofs (Mode 3)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={verifyModeTab === 'mode1'}
              className={`lv-mini-btn ${verifyModeTab === 'mode1' ? 'is-active' : ''}`}
              onClick={() => setVerifyModeTab('mode1')}
            >
              Single-Payment Receipt (Mode 1)
            </button>
          </div>
        )}

        {!showProver && verifyModeTab === 'mode1' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <p className="lv-receipt-copy" style={{ marginBottom: 0 }}>
              Verify a Mode 1 single-payment receipt directly against its live Solana{' '}
              <code>BundlePage</code> commitment with no wallet required. Mode 1 confirms exact
              token and amount while keeping the sender&apos;s private memo text (
              <code>payment_id</code>) and all other vault balances hidden.
            </p>
            <textarea
              className="lv-input mono"
              rows={6}
              value={mode1Input}
              onChange={(e) => {
                mode1SeqRef.current += 1
                setMode1Verifying(false)
                setMode1Input(e.target.value)
                setMode1UntamperedBackup(null)
                setMode1Verdict(null)
                setMode1Detail(null)
              }}
              placeholder="Paste a Mode 1 SelectiveDisclosureProof JSON exported from an Audren wallet…"
              aria-label="Mode 1 payment receipt JSON"
            />
            <div className="lv-receipt-actions">
              <button
                type="button"
                className="lv-mini-btn is-active"
                disabled={mode1Verifying || !mode1Input.trim()}
                onClick={() => void handleVerifyMode1Receipt()}
              >
                {mode1Verifying ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
                {mode1Verifying ? 'Checking BundlePage…' : `Verify on Solana (${activeCluster})`}
              </button>
              <button
                type="button"
                className="lv-mini-btn"
                disabled={mode1Verifying || !mode1Input.trim()}
                onClick={handleTamperMode1Receipt}
              >
                <ShieldAlert size={13} /> Test +1 unit tamper
              </button>
              {mode1UntamperedBackup && (
                <button
                  type="button"
                  className="lv-mini-btn"
                  disabled={mode1Verifying}
                  onClick={handleRestoreMode1Untampered}
                >
                  <RotateCcw size={13} /> Restore untampered
                </button>
              )}
            </div>
            {mode1Verdict && (
              <span
                className={`lv-receipt-verdict ${
                  mode1Verdict === 'valid'
                    ? 'is-valid'
                    : mode1Verdict === 'unavailable'
                      ? 'is-unavailable'
                      : 'is-forged'
                }`}
              >
                {mode1Verdict === 'valid'
                  ? `Valid · ${mode1Detail}`
                  : mode1Verdict === 'unavailable'
                    ? `Unavailable · ${mode1Detail}`
                    : `Invalid · ${mode1Detail}`}
              </span>
            )}
          </div>
        ) : (
        <>
        <p className="lv-receipt-copy">
          Paste any single-asset holdings proof token, JSON payload, or multi-asset portfolio
          bundle below to check its zero-knowledge math right in your browser and confirm on Solana
          that the funds are still unspent, with zero wallet required.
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
          placeholder="Paste a holdings proof token (X-Audren-Holdings-Proof), JSON payload, or multi-asset portfolio JSON array…"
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
                      const clean = expectedThresholdInput.trim()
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
            disabled={
              verifying ||
              !verifyInput.trim() ||
              untamperedBackup !== null ||
              activeSample?.id === 'expired' ||
              (verifyErrorCode === 'EXPIRED' && untamperedBackup === null)
            }
            onClick={handleTamperOneBit}
          >
            <ShieldAlert size={13} />{' '}
            {untamperedBackup
              ? 'Tampered (1 bit flipped)'
              : activeSample?.id === 'expired' || verifyErrorCode === 'EXPIRED'
                ? 'Expired (caught before math)'
                : 'Test 1-bit tamper'}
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
            ) : activeSample?.id === 'expired' && verifyErrorCode === 'EXPIRED' ? (
              <div
                className="lv-notice-bar"
                role="status"
                style={{ borderColor: 'rgba(180, 115, 0, 0.35)', background: 'rgba(245, 190, 50, 0.1)' }}
              >
                <ShieldCheck size={15} style={{ flexShrink: 0, color: '#8a5a00' }} />
                <span style={{ flex: 1, fontSize: '13px' }}>
                  <span className="lv-strong">Expected rejection caught ·</span> {verifyDetail}
                </span>
                {onOpenSandbox && (
                  <button type="button" className="lv-mini-btn" onClick={onOpenSandbox}>
                    Create a fresh 15-min proof →
                  </button>
                )}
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

            {verifyVerdict === 'invalid' && verifyErrorCode === 'ROOT_NOT_FOUND' && allowClusterSwitch && (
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
                {verifiedClaim.claims.map(({ summary, meta }) => (
                  <div key={summary.mint} className="lv-balance-row">
                    <div>
                      <span className="lv-row-title">
                        {verifiedClaim.claims.length > 1
                          ? `Proven ${meta.symbol} portfolio claim (exact balance hidden)`
                          : 'Proven claim (exact balance hidden)'}
                      </span>
                      <span className="mono">
                        Bound to: {verifiedClaim.verifierDomain} ·{' '}
                        {verifiedClaim.mode === 'live'
                          ? `Live unspent on ${verifiedClaim.cluster}`
                          : 'Offline math check (synthetic or unqueried root)'}
                      </span>
                    </div>
                    <span className="mono" style={{ fontWeight: 500 }}>
                      {formatThresholdLabel(summary.provenThreshold, meta)}
                    </span>
                  </div>
                ))}
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">Cryptographic details</span>
                    <span className="mono">
                      {verifiedClaim.claims.length > 1
                        ? `${verifiedClaim.claims.length} distinct tokens · `
                        : `Token: ${shortHash(verifiedClaim.claims[0]!.summary.mint, 8, 6)} · `}
                      Challenge: {shortHash(verifiedClaim.challengeHex, 8, 6)} ·{' '}
                      {verifiedClaim.claims.reduce((a, c) => a + c.summary.subProofCount, 0)}{' '}
                      {verifiedClaim.claims.reduce((a, c) => a + c.summary.subProofCount, 0) === 1
                        ? 'proof'
                        : 'sub-proofs'}{' '}
                      ·{' '}
                      {verifiedClaim.claims.reduce(
                        (a, c) => a + c.summary.uniqueNullifiers.length,
                        0,
                      )}{' '}
                      spend marks
                    </span>
                  </div>
                  <span className="mono">
                    {(() => {
                      const expiries = verifiedClaim.claims
                        .map((c) => c.summary.expiresAtUnix)
                        .filter((e) => e > 0n)
                      if (expiries.length === 0) return 'No expiry set'
                      const earliest = expiries.reduce((min, e) => (e < min ? e : min), expiries[0]!)
                      const d = new Date(Number(earliest) * 1000)
                      return Number.isFinite(d.getTime())
                        ? `Exp ${d.toISOString().replace('.000Z', 'Z')}`
                        : `Exp unix ${earliest.toString()}`
                    })()}
                  </span>
                </div>
              </div>
            )}
          </div>
        )}
        </>
        )}
      </div>
    </div>
  )
}
