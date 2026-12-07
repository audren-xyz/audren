'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import {
  AlertCircle,
  ArrowDownToLine,
  ArrowLeftRight,
  ArrowUpFromLine,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  KeyRound,
  Landmark,
  Layers,
  Loader2,
  Lock,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  Wallet,
} from 'lucide-react'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_AUDITED_SWAP_ROUTERS,
  AUDREN_DEFAULT_DEVNET_GATEWAY_URL,
  AUDREN_DEFAULT_GATEWAY_URL,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_PRIVATE,
  CompactWalletStore,
  MEMO_NOTES_PER_PAGE,
  NUM_ESCROW_SHARDS,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  PAUSE_HARD_FREEZE,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  TOKEN_2022_PROGRAM_ID,
  VK_ID_DEFAULT,
  WSOL_MINT,
  AudrenGatewayClient,
  AudrenGatewayError,
  audrenInstructionToSolana,
  base58Decode,
  base58Encode,
  buildAudrenPaymentUri,
  buildCreateAtaIdempotentInstruction,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildOpenPageInstruction,
  buildTransactInstruction,
  bytes32ToFrMasked,
  bytesEqual,
  computeExecCtxHash,
  computeNoteCommitment,
  computePageRollovers,
  computeToken2022NetAmount,
  computeTransactCtxHash,
  concatBytes,
  decodeAudrenProgramError,
  decodeBalanceProofHeader,
  decodePoolState,
  decodeSubtreePage,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveStealthOwner,
  deriveSubaccountKeys,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveVaultAuthPdaSync,
  encodeBalanceProofHeader,
  encodePaymentId,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  fetchGlobalRootHistory,
  formatAudrenAddress,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  fromBase64,
  fromHex,
  isGatewayVerifierDomainAllowed,
  isZeroPaymentId,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  parseToken2022TransferFeeConfig,
  parseToken2022TransferHook,
  pickRandomEscrowShard,
  pickRandomLaneId,
  planAutoOpenPages,
  prepareDynamicNoteMemo,
  prepareDynamicSelfNoteMemo,
  prepareEscrowAccountsForAudren,
  recommendedDepositCuLimit,
  recommendedTransactCuLimit,
  reconstructWitnessesForNotes,
  sanitizeBalanceProofInputString,
  selectInputNotes,
  syncCompactStoreWithRpc,
  toBase64,
  toHex,
  validateNk,
  verifySelectiveDisclosureProof,
  type AccountBatchFetcher,
  type AudrenInstruction,
  type AudrenKeys,
  type DecodedGlobalRootHistory,
  type HoldingsGatePolicyInfo,
  type MerklePath4Ary,
  type OwnedNote,
  type RelayInfoResponse,
  type RelayInstructionPayload,
  type RelaySetupAta,
  type RootSnapshotChoice,
  type SelectiveDisclosureProof,
  type SwapAggregatorId,
  type Token2022TransferFee,
} from '@/lib/audren-crypto'
import {
  clearEncryptedCompactStore,
  dummyInputWitness,
  dummyOutputWitness,
  exportEncryptedVaultBackup,
  importEncryptedVaultBackup,
  loadEncryptedCompactStore,
  loadEncryptedMintMeta,
  proveJoinsplitInBrowser,
  saveEncryptedCompactStore,
  saveEncryptedMintMeta,
  warmBrowserWasmProver,
  type AudrenEncryptedBackupFile,
  type JoinSplitInputWitness,
  type JoinSplitOutputWitness,
  type PersistedMintMeta,
} from '@/lib/audren-prover'
import {
  compileKitV0Transaction,
  connectSolanaWallet,
  disconnectSolanaWallet,
  extractWalletErrorMessage,
  sendAndConfirmSignedTransactions,
  signCompiledTransactionsWithWallet,
  signUtf8MessageWithWallet,
  subscribeSolanaWallets,
  subscribeWalletStandardAccounts,
  type ConnectedSolanaWallet,
  type DiscoveredSolanaWallet,
  type SolanaCluster,
} from '@/lib/solana-wallet'
import {
  AUDREN,
  WELL_KNOWN_TOKENS,
  getPool0LookupTable,
  shortHash,
  solscanAddress,
} from '@/lib/protocol'
import {
  DemoPrivacyLens,
  LiveReceiptStoryboard,
  type PerspectiveLens,
  type StoryboardReceipt,
} from '@/components/DemoPrivacyLens'
import { Mode3HoldingsPanel } from '@/components/Mode3HoldingsPanel'
import lensStyles from '@/components/DemoPrivacyLens.module.css'
import {
  JITOSOL_MAINNET_MINT,
  JLP_MAINNET_MINT,
  KLEND_CUSDC_MINT,
  KLEND_PROGRAM_ID,
  KVAULT_PRIME_USDC_SHARES_MINT,
  KVAULT_PROGRAM_ID,
  USDC_MAINNET_MINT,
  buildKaminoExecPlan,
  type KaminoActionId,
  type KaminoQuoteResponse,
} from '@/lib/kamino-defi'

type VaultTab = 'deposit' | 'send' | 'swap' | 'defi' | 'withdraw' | 'compliance'
type UnlockSource = 'wallet' | 'local' | 'backup' | 'watch' | null

const SUBACCOUNT_PRESETS = [
  { index: 0, label: 'Main (#0)' },
  { index: 1, label: 'Treasury (#1)' },
  { index: 2, label: 'Merchant (#2)' },
  { index: 3, label: 'Payroll (#3)' },
] as const

interface PublicTokenBalance {
  ata: string
  mint: string
  amount: string
  decimals: number
  uiAmountString: string
  tokenProgram: string
}

interface TokenMetaEntry {
  symbol: string
  decimals: number
  decimalsKnown: boolean
  tokenProgram?: string
}

interface PoolApiSnapshot {
  error?: string
  initialized?: boolean
  activeLanes?: number
  paused?: number | boolean
  rootsPda?: string
  rootEpochInterval?: string
  noteRentFee?: string
  deterministicNoteRentFee?: string
  currentSlot?: string
  currentEpoch?: string
  totalNotes?: string
  totalNullifiers?: string
  wsolVaultLamports?: string
  lanes?: Array<{ laneId: number; nextLeaf: string; nfCount: string } | null>
  rootHistory?: {
    slotCursor: number
    epochCursor: number
    slotCount: number
    epochCount: number
    latestSlot: string
    stableSlot: string
    stableEpochId?: string
    epochInterval: string
    latestSuperRoot: string
    stableSuperRoot: string
    latestLaneCounts: string[]
    stableLaneCounts: string[]
  } | null
}

interface PoolSummary {
  initialized: boolean
  hasRootHistory: boolean
  activeLanes: number
  paused: number
  rootsPda: string
  rootEpochInterval: bigint
  currentSlot: bigint
  currentEpoch: bigint
  totalNotes: string
  totalNullifiers: string
  wsolVaultLamports: bigint
  latestRootSlot: bigint | null
  stableRootSlot: bigint | null
  stableLaneCounts: bigint[] | null
}

type ActionReceipt = StoryboardReceipt

const DEPOSIT_NATIVE_SOL = 'native_sol'
const USDC_DEVNET_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU'
const KNOWN_ROUTER_BY_PROVIDER: Partial<Record<SwapAggregatorId, string>> = {
  jupiter: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  dflow: 'DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH',
  okx: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
  titan: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT',
  bedrock: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc',
  bloxroute: 'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD',
}
const getRelayStorageKey = (targetCluster: SolanaCluster) => `audren_custom_relay_url:${targetCluster}`
const GATEWAY_AUTH_MODE_SESSION_KEY = 'audren_gateway_auth_mode'

function normalizePauseLevel(raw: unknown): number {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 0) {
    return raw >= PAUSE_HARD_FREEZE ? PAUSE_HARD_FREEZE : raw
  }
  if (typeof raw === 'boolean') {
    return raw ? PAUSE_SOFT : 0
  }
  return raw ? PAUSE_HARD_FREEZE : 0
}

async function hashedLocalFlagKey(prefix: string, cluster: SolanaCluster, material: string): Promise<string> {
  const bytes = new TextEncoder().encode(`audren/v1/${prefix}:${cluster}:${material}`)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  let hex = ''
  for (let i = 0; i < digest.byteLength; i++) hex += digest[i]!.toString(16).padStart(2, '0')
  return `audren_${prefix}_v1:${cluster}:${hex.slice(0, 32)}`
}
const GATEWAY_AUTH_TOKEN_SESSION_KEY = 'audren_gateway_auth_token'
const GATEWAY_AUTH_ORIGIN_SESSION_KEY = 'audren_gateway_auth_origin'
const GATEWAY_HOLDINGS_PROOF_SESSION_KEY = 'audren_gateway_holdings_proof'
const MAX_PARALLEL_MERGE_IXS = 4

function normalizeRelayUrlForCompare(raw: string): string {
  return raw.trim().replace(/\/+$/, '')
}

function stripGatewayQueryParam(): void {
  if (typeof window === 'undefined') return
  try {
    const url = new URL(window.location.href)
    if (!url.searchParams.has('gateway')) return
    url.searchParams.delete('gateway')
    const next = `${url.pathname}${url.search}${url.hash}`
    window.history.replaceState(window.history.state, '', next)
  } catch {
    // ignore history errors
  }
}

function getUrlOriginSafe(raw: string | null | undefined): string {
  if (!raw) return ''
  try {
    return new URL(raw.trim()).origin
  } catch {
    return ''
  }
}

function normalizeGatewayHoldingsProof(raw: string | null | undefined): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : ''
  if (!trimmed) return ''
  const cleaned = sanitizeBalanceProofInputString(trimmed)
  if (!cleaned) {
    throw new Error('Holdings proof header is empty after stripping prefix.')
  }
  const candidate = cleaned.startsWith('{')
    ? encodeBalanceProofHeader(JSON.parse(cleaned))
    : cleaned
  const decoded = decodeBalanceProofHeader(candidate)
  return encodeBalanceProofHeader(decoded)
}

const U32_MAX = 0xffff_ffff
const U64_MAX = 0xffff_ffff_ffff_ffffn
const STRICT_HEX_64_RE = /^(?:0x)?[0-9a-fA-F]{64}$/

function getSwapQuickOutputs(cluster: SolanaCluster): ReadonlyArray<{ label: string; mint: string }> {
  if (cluster !== 'mainnet') {
    return [
      { label: 'SOL', mint: WSOL_MINT },
      { label: 'USDC', mint: USDC_DEVNET_MINT },
    ]
  }
  return [
    { label: 'SOL', mint: WSOL_MINT },
    { label: 'USDC', mint: USDC_MAINNET_MINT },
    { label: 'USDT', mint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB' },
    { label: 'JUP', mint: 'JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN' },
    { label: 'JitoSOL', mint: JITOSOL_MAINNET_MINT },
    { label: 'JLP', mint: JLP_MAINNET_MINT },
  ]
}

function parseValidDecimals(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 && raw <= 18 ? raw : undefined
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

function formatUserActionError(err: unknown): string {
  if (err instanceof AudrenGatewayError) {
    if (err.code === 'AUTH_REQUIRED' || err.status === 401) {
      return 'This gateway requires authentication. Open "Use your own gateway" to configure an x-api-key or Bearer JWT, or switch to Direct Self-Pay.'
    }
    if (err.code === 'HOLDINGS_PROOF_REQUIRED' || err.code === 'INVALID_HOLDINGS_PROOF') {
      const challenge = err.holdingsChallenge || err.headers?.['x-audren-holdings-challenge']
      const challengeSuffix = challenge
        ? ` Gateway challenge: ${challenge}.`
        : ''
      return `${err.message || 'This gateway requires a valid Mode 3 ZK holdings proof (X-Audren-Holdings-Proof).'} Generate one in the Proofs / Holdings tab and attach it to this gateway, or switch to Direct Self-Pay.${challengeSuffix}`
    }
    if (err.code === 'HOLDINGS_VERIFICATION_UNAVAILABLE') {
      return 'Gateway Mode 3 holdings verification is temporarily unavailable (upstream RPC error). Retry shortly, choose another gateway, or switch to Direct Self-Pay.'
    }
    if (err.code === 'POLICY_DENIED' || err.status === 403) {
      return 'Request denied by gateway operator policy. You can choose another gateway or switch to Direct Self-Pay.'
    }
    if (err.code === 'REVERT_BURN_CIRCUIT_BREAKER') {
      return 'Gateway temporary safety breaker is active after recent on-chain reverts. Retry shortly or switch to Direct Self-Pay.'
    }
    if (
      err.code === 'DAILY_SPONSOR_BUDGET_REACHED' ||
      (err.status === 429 && /daily.*budget|budget.*exhausted|exempt.*budget/i.test(err.message))
    ) {
      const base =
        err.message || 'Sponsored gateway daily budget is currently exhausted.'
      return /direct self-pay/i.test(base)
        ? base
        : `${base} Uncheck Use Audren Gateway to submit via Direct Self-Pay, or switch to another gateway.`
    }
    if (err.code === 'OUTFLOW_CAP_EXCEEDED') {
      const waitHint = err.retryAfterSec ? ` Retry in ~${err.retryAfterSec}s` : ' Retry shortly'
      return `${err.message || 'Per-mint VaultGuard rolling outflow cap temporarily reached.'}${waitHint} or withdraw a smaller amount.`
    }
    if (err.code === 'POOL_HARD_FROZEN') {
      return err.message || 'Pool #0 is cryptographically paused (hard freeze). All outflows are frozen.'
    }
    if (err.code === 'POOL_PAUSED') {
      return err.message || 'Pool #0 is temporarily paused (soft pause). Only full-exit withdrawals are permitted.'
    }
    if (err.code === 'SIMULATION_FAILED' || err.code === 'TRANSACTION_REVERTED') {
      const relayLogs = Array.isArray(err.details?.logs)
        ? err.details.logs.filter((l): l is string => typeof l === 'string')
        : undefined
      const decodedRelay = decodeAudrenProgramError(err, {
        logs: relayLogs,
        requireProgramAttribution: true,
      })
      if (decodedRelay) {
        return `${decodedRelay.message} ${decodedRelay.hint}`
      }
    }
    if (err.status === 429 && err.retryAfterSec) {
      return `Gateway rate limit reached. Retry in ${err.retryAfterSec}s or switch to Direct Self-Pay.`
    }
    if (err.code === 'TIMEOUT' || err.code === 'NETWORK_ERROR') {
      return `${err.message} You can retry or switch to Direct Self-Pay.`
    }
    return err.message
  }
  const decoded = decodeAudrenProgramError(err, { requireProgramAttribution: true })
  if (decoded) {
    return `${decoded.message} ${decoded.hint}`
  }
  const raw = extractWalletErrorMessage(err)
  if (/failed to fetch|networkerror|load failed/i.test(raw)) {
    return 'Network error while reaching Solana RPC or gateway. Check your internet connection and retry.'
  }
  if (/http 429|rate.?limit|too many requests/i.test(raw)) {
    return 'Rate limit reached on RPC or gateway. Wait a few seconds and retry.'
  }
  return raw || 'Transaction failed. Please try again.'
}

function shuffleWithCsprng<T>(items: T[]): T[] {
  const arr = [...items]
  for (let i = arr.length - 1; i > 0; i--) {
    const rand = new Uint32Array(1)
    crypto.getRandomValues(rand)
    const j = rand[0]! % (i + 1)
    const tmp = arr[i]!
    arr[i] = arr[j]!
    arr[j] = tmp
  }
  return arr
}

const MAX_DIRECT_OPEN_PAGE_DEFICIT = 80_000_000n

/**
 * Decimal-scaled submit-time relayer fee tolerance (1.25x preview + 0.0001 whole-token dust cushion).
 * Prevents unscaled lamport cushions from permitting multi-dollar or fractional-BTC silent jumps on
 * 6-decimal stablecoins or 8-decimal wrapped assets.
 */
function computeMaxAllowedRelayerFee(previewFee: bigint, decimals: number): bigint {
  // Never allow a silent Sponsored (0) -> Self-Paying (> 0) transition without explicit confirmation
  // (also closes 1-whole-token dust-cushion bypass on 0-decimal mints).
  if (previewFee <= 0n) return 0n
  const safeDec = Number.isInteger(decimals) ? Math.max(0, Math.min(18, decimals)) : 9
  const dustExp = Math.max(0, safeDec - 4)
  const rawDust = 10n ** BigInt(dustExp)
  // Bound dust cushion by previewFee so a 1-base-unit preview on an unhydrated 18-decimal mint
  // can never silently permit a 10^14x fee jump while preserving full 0.0001-token headroom on normal fees.
  const dustCushion = rawDust < previewFee ? rawDust : previewFee
  return (previewFee * 125n) / 100n + dustCushion
}

function buildMaxWithdrawKey(params: {
  cluster: SolanaCluster
  relayUrl: string
  authEpoch: number
  mint: string
  amountStr: string
  maxSpendableNotePairStr: string
  economyMode: boolean
  unwrapWsol: boolean
  poolPaused: boolean
  missingAtaCount: number
}): string {
  return [
    params.cluster,
    params.relayUrl,
    String(params.authEpoch),
    params.mint,
    params.amountStr,
    params.maxSpendableNotePairStr,
    String(params.economyMode),
    String(params.unwrapWsol),
    String(params.poolPaused),
    String(params.missingAtaCount),
  ].join('|')
}

function resolveGatewayPrivateTransferMode(info: RelayInfoResponse):
  | { kind: 'zero_fee'; reason: string }
  | { kind: 'fvk_quote' }
  | { kind: 'unsupported'; reason: string } {
  if (info.feeModel === 'free') {
    return {
      kind: 'zero_fee',
      reason: 'Gateway sponsors private transfer transaction fees and rent under rate limits.',
    }
  }
  if (info.feeModel === 'offchain') {
    return {
      kind: 'zero_fee',
      reason: 'Private transfer transaction fees and rent covered via off-chain gateway billing.',
    }
  }
  if (info.relayerShieldedAddress) {
    return { kind: 'fvk_quote' }
  }
  if (info.feeModel === 'hybrid' && info.policy?.allowPublicOnboardingSubsidy !== false) {
    return {
      kind: 'zero_fee',
      reason: 'Gateway sponsors private transfers under rate limits.',
    }
  }
  return {
    kind: 'unsupported',
    reason:
      'This gateway requires on-chain fees for private transfers but has no shielded fee viewing key (FVK) configured. Choose another gateway or switch to Direct Self-Pay.',
  }
}

function clampSlippageBps(raw: number): number {
  if (!Number.isFinite(raw)) return 100
  return Math.min(1500, Math.max(10, Math.trunc(raw)))
}

function computeWithdrawOutputCount(params: {
  amount: bigint
  relayerFee: bigint
  totalIn: bigint
  economyMode: boolean
  poolPaused: boolean
}): number {
  if (params.poolPaused) return 0
  if (!params.economyMode) return 1
  return params.amount + params.relayerFee >= params.totalIn ? 0 : 1
}

const INITIAL_TOKEN_META: Record<string, TokenMetaEntry> = Object.fromEntries(
  Object.entries(WELL_KNOWN_TOKENS).map(([mint, info]) => [
    mint,
    {
      symbol: info.symbol,
      decimals: info.decimals,
      decimalsKnown: true,
      tokenProgram: info.tokenProgram,
    },
  ]),
)

function randomFr(): bigint {
  return bytes32ToFrMasked(crypto.getRandomValues(new Uint8Array(32)))
}

function pickDistinctRandomLanes(activeLanes: number, count: number): number[] {
  const pool = Array.from({ length: activeLanes }, (_, i) => i)
  for (let i = pool.length - 1; i > 0; i--) {
    const j = pickRandomLaneId(i + 1)
    const tmp = pool[i]!
    pool[i] = pool[j]!
    pool[j] = tmp
  }
  return pool.slice(0, Math.min(count, activeLanes))
}

function formatUnits(raw: bigint, decimals: number): string {
  const neg = raw < 0n
  const v = neg ? -raw : raw
  const base = 10n ** BigInt(decimals)
  const whole = v / base
  const frac = (v % base).toString().padStart(decimals, '0').replace(/0+$/, '')
  const body = frac ? `${whole}.${frac.slice(0, 6)}` : whole.toString()
  return neg ? `-${body}` : body
}

function formatUnitsExact(raw: bigint, decimals: number): string {
  const v = raw < 0n ? 0n : raw
  if (decimals <= 0) return v.toString()
  const base = 10n ** BigInt(decimals)
  const whole = v / base
  const frac = (v % base).toString().padStart(decimals, '0').replace(/0+$/, '')
  return frac ? `${whole}.${frac}` : whole.toString()
}

const MAX_U64_UNITS = 0xffff_ffff_ffff_ffffn

function parseUnits(input: string, decimals: number): bigint | null {
  const raw = input.trim().replace(/,/g, '')
  if (!raw || raw === '.') return null
  const clean = raw.startsWith('.') ? `0${raw}` : raw.endsWith('.') ? raw.slice(0, -1) : raw
  if (!/^\d+(\.\d+)?$/.test(clean)) return null
  const [w, f = ''] = clean.split('.')
  if (f.length > decimals) return null
  try {
    const val = BigInt(w) * 10n ** BigInt(decimals) + BigInt(f.padEnd(decimals, '0') || '0')
    return val <= MAX_U64_UNITS ? val : null
  } catch {
    return null
  }
}

function safeStorageGet(storage: 'local' | 'session', key: string): string | null {
  if (typeof window === 'undefined') return null
  try {
    return (storage === 'local' ? window.localStorage : window.sessionStorage).getItem(key)
  } catch {
    return null
  }
}

function safeStorageSet(storage: 'local' | 'session', key: string, value: string): void {
  if (typeof window === 'undefined') return
  try {
    ;(storage === 'local' ? window.localStorage : window.sessionStorage).setItem(key, value)
  } catch {
    // ignore storage quota / private-mode restrictions
  }
}

function safeStorageRemove(storage: 'local' | 'session', key: string): void {
  if (typeof window === 'undefined') return
  try {
    ;(storage === 'local' ? window.localStorage : window.sessionStorage).removeItem(key)
  } catch {
    // ignore storage access errors
  }
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1'
}

function isAllowedRelayUrl(raw: string): boolean {
  try {
    const u = new URL(raw)
    if (u.username || u.password || u.search || u.hash) return false
    if (u.protocol === 'https:') return true
    if (u.protocol === 'http:' && isLoopbackHost(u.hostname)) {
      return true
    }
    return false
  } catch {
    return false
  }
}

const KNOWN_GATEWAY_ENDPOINT_RE =
  /\/(?:v1(?:\/(?:info|fee-quote|relay\/submit|stats|admin\/refill))?|health)\/?$/i

/**
 * Normalize a user-pasted custom Gateway URL:
 *  - Auto-prepends `https://` for bare hostnames (or `http://` for localhost/127.0.0.1/[::1])
 *  - Strips accidentally copied `/v1/info`, `/v1/fee-quote`, `/v1/relay/submit`, `/health` suffixes
 *  - Strips trailing slashes and validates scheme/host strictly
 */
function normalizeCustomGatewayUrl(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed || /\s/.test(trimmed)) return null
  let candidate = trimmed
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    if (/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/.*)?$/i.test(candidate)) {
      candidate = `http://${candidate}`
    } else if (/^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d+)?(?:\/.*)?$/.test(candidate)) {
      candidate = `https://${candidate}`
    } else {
      return null
    }
  }
  try {
    const u = new URL(candidate)
    if (u.username || u.password) return null
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopbackHost(u.hostname))) {
      return null
    }
    const hadKnownEndpointPath = KNOWN_GATEWAY_ENDPOINT_RE.test(u.pathname)
    if ((u.search || u.hash) && !hadKnownEndpointPath) {
      return null
    }
    let cleanPath = u.pathname.replace(KNOWN_GATEWAY_ENDPOINT_RE, '').replace(/\/+$/, '')
    if (cleanPath === '/') cleanPath = ''
    return `${u.origin}${cleanPath}`
  } catch {
    return null
  }
}

function describeGatewayInfoHealth(
  targetRelayUrl: string,
  targetCluster: SolanaCluster,
  info: RelayInfoResponse,
): string | null {
  let host = targetRelayUrl
  try {
    host = new URL(targetRelayUrl).host
  } catch {
    // keep raw
  }
  const ext = info as RelayInfoResponse & { configured?: boolean; lowBalance?: boolean }
  if (ext.configured === false || !info.relayerPubkey) {
    return `Gateway ${host} is reachable on ${targetCluster}, but RELAYER_SECRETS_JSON is not configured yet (no fee-payer keypair). Add the secret in Cloudflare Settings -> Variables & Secrets.`
  }
  if (ext.lowBalance === true) {
    return `Gateway ${host} fee payer (${shortHash(info.relayerPubkey, 6, 4)}) is low on SOL. Fund it with ~0.05–0.25 SOL on ${targetCluster} so it can pay Solana fees.`
  }
  return null
}

function formatGatewayInfoError(
  targetRelayUrl: string,
  targetCluster: SolanaCluster,
  err: unknown,
): string {
  let host = targetRelayUrl
  try {
    host = new URL(targetRelayUrl).host
  } catch {
    // keep raw URL
  }
  const pageOrigin = typeof window !== 'undefined' ? window.location.origin : 'https://audren.xyz'
  if (err instanceof AudrenGatewayError) {
    if (err.code === 'CLUSTER_MISMATCH') {
      return `Gateway ${host} does not serve ${targetCluster}. Switch cluster, pick a ${targetCluster} gateway, or reset to default.`
    }
    if (err.code === 'AUTH_REQUIRED' || err.status === 401) {
      return `Gateway ${host} requires authentication (x-api-key or Bearer JWT). Open gateway settings to add credentials.`
    }
    if (err.status === 403) {
      return `Gateway ${host} rejected /v1/info (${err.code || 'HTTP 403'}). Check geo or auth policy, or reset to default.`
    }
    if (err.status === 404) {
      return `Gateway ${host} returned 404 on /v1/info. Enter the Worker base URL (not a sub-path) and confirm audren-gateway/v1 is deployed.`
    }
    if (err.code === 'TIMEOUT') {
      return `Gateway ${host} timed out on /v1/info. Confirm the Worker is reachable, or reset to default.`
    }
    if (err.code === 'NETWORK_ERROR') {
      return `Could not reach ${host} (network error or CORS blocked). Confirm the Worker URL is live and CORS_ORIGINS allows ${pageOrigin}.`
    }
    if (err.status >= 500) {
      return `Gateway ${host} returned HTTP ${err.status}${err.code ? ` (${err.code})` : ''}. Check Worker RPC_URL or configuration, or reset to default.`
    }
    return `Gateway ${host} rejected /v1/info (${err.code || `HTTP ${err.status}`}). Check gateway URL or reset to default.`
  }
  const detail = err instanceof Error ? err.message : ''
  return detail
    ? `Could not connect to ${host}: ${detail}`
    : `Could not connect to ${host}. Confirm the Worker URL is live and CORS_ORIGINS allows ${pageOrigin}.`
}

function isAllowedQueryGatewayUrl(raw: string): boolean {
  try {
    const u = new URL(raw)
    if (u.username || u.password || u.search || u.hash) return false
    // URL query ?gateway= only accepts https:// (enter http://localhost manually inside "Use your own gateway")
    return u.protocol === 'https:'
  } catch {
    return false
  }
}

function loadSavedRelayForCluster(targetCluster: SolanaCluster): string | null {
  if (typeof window === 'undefined') return null
  const scoped = safeStorageGet('local', getRelayStorageKey(targetCluster))
  if (scoped && isAllowedRelayUrl(scoped)) {
    return scoped
  }
  return null
}

function isValidSolanaPubkey(raw: string): boolean {
  try {
    return base58Decode(raw.trim()).byteLength === 32
  } catch {
    return false
  }
}

async function resolveMintOnChain(
  cluster: SolanaCluster,
  mintStr: string,
  currentEpoch: bigint,
): Promise<{
  tokenProgram: string
  isToken2022: boolean
  decimals: number | null
  transferFee: Token2022TransferFee | null
  hasTransferFeeConfig: boolean
  transferFeeChangesNextEpoch: boolean
  transferHookProgram: string | null
  hasTransferHook: boolean
}> {
  const wellKnown = WELL_KNOWN_TOKENS[mintStr]
  if (wellKnown && wellKnown.tokenProgram === CLASSIC_TOKEN_PROGRAM_ID) {
    return {
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
      isToken2022: false,
      decimals: wellKnown.decimals,
      transferFee: null,
      hasTransferFeeConfig: false,
      transferFeeChangesNextEpoch: false,
      transferHookProgram: null,
      hasTransferHook: false,
    }
  }
  const res = await fetch('/api/rpc/accounts', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ cluster, addresses: [mintStr] }),
  })
  const json = (await res.json().catch(() => ({}))) as {
    accounts?: Array<string | null>
    owners?: Array<string | null>
    error?: string
  }
  if (!res.ok || !json.accounts) {
    throw new Error(json.error ?? `Failed to inspect mint ${mintStr}`)
  }
  const owner = json.owners?.[0] ?? null
  const isToken2022 = owner === TOKEN_2022_PROGRAM_ID
  const isValidMintOwner = isToken2022 || owner === CLASSIC_TOKEN_PROGRAM_ID
  const data = isValidMintOwner && json.accounts[0] ? fromBase64(json.accounts[0]) : null
  const decimals = data && data.byteLength >= 45 ? (parseValidDecimals(data[44]) ?? null) : null
  const transferFee = isToken2022 ? parseToken2022TransferFeeConfig(data, currentEpoch) : null
  const nextEpochTransferFee = isToken2022
    ? parseToken2022TransferFeeConfig(data, currentEpoch + 1n)
    : null
  const hasTransferFeeConfig = Boolean(transferFee || nextEpochTransferFee)
  const transferFeeChangesNextEpoch = Boolean(
    (transferFee?.bps ?? 0n) !== (nextEpochTransferFee?.bps ?? 0n) ||
      (transferFee?.maxFee ?? 0n) !== (nextEpochTransferFee?.maxFee ?? 0n),
  )
  const transferHookProgram = isToken2022 ? parseToken2022TransferHook(data) : null
  return {
    tokenProgram: isToken2022 ? TOKEN_2022_PROGRAM_ID : CLASSIC_TOKEN_PROGRAM_ID,
    isToken2022,
    decimals,
    transferFee,
    hasTransferFeeConfig,
    transferFeeChangesNextEpoch,
    transferHookProgram,
    hasTransferHook: Boolean(transferHookProgram),
  }
}

function createWorkerBatchFetcher(
  cluster: SolanaCluster,
  commitment: 'confirmed' | 'finalized' = 'confirmed',
): AccountBatchFetcher {
  return async (addresses: readonly string[], options) => {
    const out: (Uint8Array | null)[] = new Array(addresses.length).fill(null)
    const dataSlice = options?.dataSlice
    for (let off = 0; off < addresses.length; off += 100) {
      const chunk = addresses.slice(off, off + 100)
      const res = await fetch('/api/rpc/accounts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster,
          addresses: chunk,
          commitment,
          ...(dataSlice ? { dataSlice } : {}),
        }),
      })
      const json = (await res.json().catch(() => ({}))) as { accounts?: Array<string | null>; error?: string }
      if (!res.ok || !json.accounts) {
        throw new Error(json.error ?? `RPC batch fetch HTTP ${res.status}`)
      }
      for (let i = 0; i < chunk.length; i++) {
        const b64 = json.accounts[i]
        out[off + i] = b64 ? fromBase64(b64) : null
      }
    }
    return out
  }
}

function popcount3(mask: number): number {
  return ((mask & 1) !== 0 ? 1 : 0) + ((mask & 2) !== 0 ? 1 : 0) + ((mask & 4) !== 0 ? 1 : 0)
}

function noteKey(n: OwnedNote): string {
  return `${n.laneId}:${n.leafIndex.toString()}`
}

function formatMintBalance(amount: bigint, meta: TokenMetaEntry): string {
  if (!meta.decimalsKnown) return `${amount.toString()} raw units`
  return `${formatUnits(amount, meta.decimals)} ${meta.symbol}`
}

function isNoteEpochSettled(note: OwnedNote, stableLaneCounts?: readonly bigint[] | null): boolean {
  if (!stableLaneCounts || note.laneId < 0 || note.laneId >= stableLaneCounts.length) return true
  const stableCount = stableLaneCounts[note.laneId]
  return stableCount !== undefined && note.leafIndex < stableCount
}

/**
 * Select 1 or 2 unspent notes of the active mint to satisfy `requiredAmount`.
 *
 * Privacy & anti-fragmentation policy:
 * - In default privacy mode (`!economyMode`), whenever `sameMintNotes.length >= 2`,
 *   opportunistically pair the smallest remaining epoch-settled same-mint note into input slot 1
 *   (even if slot 0 alone already covers `requiredAmount`) for free automatic 2 -> 1 consolidation
 *   without dragging a brand-new deposit into the slot ring and downgrading `ROOT_RING_EPOCH`.
 * - Tie-breaks prefer older notes (lower `leafIndex`) so aged notes are consolidated first.
 * - In explicit `economyMode`, prefer a single note when it alone covers `requiredAmount`.
 */
function selectInputNotesForMint(
  sameMintNotes: readonly OwnedNote[],
  requiredAmount: bigint,
  options: {
    economyMode: boolean
    preferredNote?: OwnedNote | null
    stableLaneCounts?: readonly bigint[] | null
  },
): OwnedNote[] | null {
  return selectInputNotes(sameMintNotes, requiredAmount, {
    strategy: options.economyMode ? 'economy' : 'privacy_consolidate',
    preferredNote: options.preferredNote ?? null,
    stableLaneCounts: options.stableLaneCounts ?? null,
  })
}

function createZeroDummyOutput(
  assetId: bigint,
  mintBytes: Uint8Array,
): { witness: JoinSplitOutputWitness; memo: Uint8Array } {
  const dummyKeys = deriveKeysFromSeed(crypto.getRandomValues(new Uint8Array(32)))
  const m = encryptNoteMemo(
    dummyKeys.viewPk,
    crypto.getRandomValues(new Uint8Array(32)),
    0n,
    mintBytes,
  )
  const stealthOwner = deriveStealthOwner(dummyKeys.spendPk, m.tweak)
  return {
    witness: { stealthOwner, assetId, amount: 0n, blinding: m.blinding },
    memo: m.memo,
  }
}

function countUniqueTransactionAccounts(
  feePayer: string,
  ixs: readonly AudrenInstruction[],
  hasComputeBudget = true,
): number {
  const unique = new Set<string>([feePayer])
  if (hasComputeBudget) {
    unique.add('ComputeBudget111111111111111111111111111111')
  }
  for (const ix of ixs) {
    unique.add(ix.programId)
    for (const acc of ix.accounts) {
      unique.add(acc.pubkey)
    }
  }
  return unique.size
}

const LANE_RENT_VAULT_RESERVE_FLOOR = 731_520n
const PAGE_RENT_FALLBACK_BY_KIND: Record<number, bigint> = {
  [OPEN_PAGE_KIND_SUBTREE]: 42_590_720n,
  [OPEN_PAGE_KIND_SUBROOT]: 49_743_360n,
  [OPEN_PAGE_KIND_MEMO]: 52_669_440n,
  [OPEN_PAGE_KIND_NULLIFIER]: 49_743_360n,
}

async function ensureLanePagesPreIxs(params: {
  cluster: SolanaCluster
  fetcher: AccountBatchFetcher
  payer: string
  laneId: number
  nextLeaf: bigint
  nfCount: bigint
  numOutputs: number
  numNfs: number
  subSeq: bigint
  rootSeq: bigint
  memoSeq: bigint
  nfSeq: bigint
  nextSubSeq?: bigint | null
  nextRootSeq?: bigint | null
  nextMemoSeq?: bigint | null
  nextNfSeq?: bigint | null
  includeOutputs: boolean
  maxMandatoryPayerDeficit?: bigint
}): Promise<AudrenInstruction[]> {
  const {
    cluster,
    fetcher,
    payer,
    laneId,
    nextLeaf,
    nfCount,
    numOutputs,
    numNfs,
    subSeq,
    rootSeq,
    memoSeq,
    nfSeq,
    nextSubSeq,
    nextRootSeq,
    nextMemoSeq,
    nextNfSeq,
    includeOutputs,
    maxMandatoryPayerDeficit = MAX_DIRECT_OPEN_PAGE_DEFICIT,
  } = params
  const effectiveOutputs = includeOutputs ? Math.max(1, numOutputs) : 0
  const candidates: Array<{ pageKind: number; pageSeq: bigint; pda: string; mandatory: boolean }> = []
  const seen = new Set<string>()
  const addCandidate = (pageKind: number, pageSeq: bigint, pda: string, mandatory: boolean) => {
    if (seen.has(pda)) return
    seen.add(pda)
    candidates.push({ pageKind, pageSeq, pda, mandatory })
  }

  if (includeOutputs) {
    addCandidate(
      OPEN_PAGE_KIND_SUBTREE,
      subSeq,
      deriveSubtreePdaSync(0, laneId, subSeq, AUDREN_PROGRAM_ID).address,
      true,
    )
    addCandidate(
      OPEN_PAGE_KIND_SUBROOT,
      rootSeq,
      deriveSubrootPdaSync(0, laneId, rootSeq, AUDREN_PROGRAM_ID).address,
      true,
    )
    addCandidate(
      OPEN_PAGE_KIND_MEMO,
      memoSeq,
      deriveMemoPdaSync(0, laneId, memoSeq, AUDREN_PROGRAM_ID).address,
      true,
    )
    if (nextSubSeq != null) {
      addCandidate(
        OPEN_PAGE_KIND_SUBTREE,
        nextSubSeq,
        deriveSubtreePdaSync(0, laneId, nextSubSeq, AUDREN_PROGRAM_ID).address,
        true,
      )
    }
    if (nextRootSeq != null) {
      addCandidate(
        OPEN_PAGE_KIND_SUBROOT,
        nextRootSeq,
        deriveSubrootPdaSync(0, laneId, nextRootSeq, AUDREN_PROGRAM_ID).address,
        true,
      )
    }
    if (nextMemoSeq != null) {
      addCandidate(
        OPEN_PAGE_KIND_MEMO,
        nextMemoSeq,
        deriveMemoPdaSync(0, laneId, nextMemoSeq, AUDREN_PROGRAM_ID).address,
        true,
      )
    }
  }
  if (numNfs > 0) {
    addCandidate(
      OPEN_PAGE_KIND_NULLIFIER,
      nfSeq,
      deriveNfPagePdaSync(0, laneId, nfSeq, AUDREN_PROGRAM_ID).address,
      true,
    )
    if (nextNfSeq != null) {
      addCandidate(
        OPEN_PAGE_KIND_NULLIFIER,
        nextNfSeq,
        deriveNfPagePdaSync(0, laneId, nextNfSeq, AUDREN_PROGRAM_ID).address,
        true,
      )
    }
  }

  // Zero-crank Auto-OpenPage: merge >=90% lookahead targets from @audren-xyz/sdk with `mandatory` preserved.
  const autoTargets = planAutoOpenPages({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    laneId,
    nextLeaf,
    nfCount,
    numOutputs: effectiveOutputs,
    numNfs,
  })
  for (const t of autoTargets) {
    addCandidate(t.pageKind, t.pageSeq, t.pda, t.mandatory)
  }

  if (candidates.length === 0) return []
  const laneRentVaultPda = deriveLaneRentVaultPdaSync(0, laneId, AUDREN_PROGRAM_ID).address
  const needsVaultBalanceCheck =
    candidates.some((c) => !c.mandatory) || maxMandatoryPayerDeficit < MAX_DIRECT_OPEN_PAGE_DEFICIT
  const existingPages = new Set<string>()
  let vaultAvail = 0n
  let vaultBalanceKnown = false

  if (needsVaultBalanceCheck) {
    try {
      const resp = await fetch('/api/rpc/accounts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster,
          addresses: [...candidates.map((c) => c.pda), laneRentVaultPda],
          commitment: 'confirmed',
          dataSlice: { offset: 0, length: 8 },
        }),
      })
      const body = (await resp.json().catch(() => ({}))) as {
        accounts?: Array<string | null>
        lamports?: Array<number | null>
      }
      if (resp.ok && Array.isArray(body.accounts) && body.accounts.length === candidates.length + 1) {
        for (let i = 0; i < candidates.length; i++) {
          if (body.accounts[i]) existingPages.add(candidates[i]!.pda)
        }
        const rawVaultLamports = BigInt(body.lamports?.[candidates.length] ?? 0)
        vaultAvail =
          rawVaultLamports > LANE_RENT_VAULT_RESERVE_FLOOR
            ? rawVaultLamports - LANE_RENT_VAULT_RESERVE_FLOOR
            : 0n
        vaultBalanceKnown = true
      } else {
        const res = await fetcher(candidates.map((c) => c.pda))
        for (let i = 0; i < candidates.length; i++) {
          if (res[i]) existingPages.add(candidates[i]!.pda)
        }
      }
    } catch {
      const res = await fetcher(candidates.map((c) => c.pda))
      for (let i = 0; i < candidates.length; i++) {
        if (res[i]) existingPages.add(candidates[i]!.pda)
      }
    }
  } else {
    const res = await fetcher(candidates.map((c) => c.pda))
    for (let i = 0; i < candidates.length; i++) {
      if (res[i]) existingPages.add(candidates[i]!.pda)
    }
  }

  const emittedPdas = new Set<string>()
  const ixs: AudrenInstruction[] = []
  for (const c of candidates) {
    if (existingPages.has(c.pda) || emittedPdas.has(c.pda)) continue
    const pageRent = PAGE_RENT_FALLBACK_BY_KIND[c.pageKind] ?? 52_669_440n
    if (!c.mandatory) {
      // Optional >= 90% lookahead: prepend ONLY when LaneRentVault covers full rent (0 payer deficit).
      if (vaultAvail < pageRent) continue
      vaultAvail -= pageRent
    } else {
      if (vaultBalanceKnown && vaultAvail + maxMandatoryPayerDeficit < pageRent) {
        throw new Error(
          `Lane ${laneId} requires opening a mandatory rollover page (${formatUnits(pageRent, 9)} SOL), which exceeds the lane rent vault balance. Retry to select another active lane.`,
        )
      }
      vaultAvail = vaultAvail > pageRent ? vaultAvail - pageRent : 0n
    }
    emittedPdas.add(c.pda)
    ixs.push(
      buildOpenPageInstruction({
        poolId: 0,
        laneId,
        pageKind: c.pageKind,
        pageSeq: c.pageSeq,
        payer,
        maxPayerDeficit: c.mandatory ? maxMandatoryPayerDeficit : 0n,
      }),
    )
  }
  return ixs
}

function formatAudrenAddressError(rawInput: string, err?: unknown): string {
  const trimmed = rawInput.trim()
  if (!trimmed) return 'Enter a valid Audren private address starting with aud1…'
  if (/^https?:\/\//i.test(trimmed)) {
    return 'That looks like a URL. Paste an Audren private address starting with aud1…'
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(trimmed)) {
    try {
      if (base58Decode(trimmed).byteLength === 32) {
        return 'That looks like a public Solana wallet address, not an Audren private address (aud1…). To send to a public Solana wallet, use the Withdraw tab instead.'
      }
    } catch {
      // fall through
    }
  }
  if (!trimmed.toLowerCase().startsWith('aud1')) {
    return 'Audren private addresses start with aud1… (for public Solana wallets, use the Withdraw tab).'
  }
  const detail = err instanceof Error ? err.message : ''
  if (/checksum/i.test(detail)) {
    return 'That aud1… address has a typo (checksum mismatch). Double-check or copy it again.'
  }
  return 'Invalid Audren private address. Make sure you copied the complete aud1… address.'
}

interface LiveWalletVaultProps {
  onUnsavedEphemeralChange?: (unsaved: boolean) => void
  onOpenSandbox?: () => void
}

export function LiveWalletVault({
  onUnsavedEphemeralChange,
  onOpenSandbox,
}: LiveWalletVaultProps = {}) {
  const [cluster, setCluster] = useState<SolanaCluster>('mainnet')
  const [dismissedDevnetTip, setDismissedDevnetTip] = useState(false)
  const [showReconnectPicker, setShowReconnectPicker] = useState(false)
  const clusterRef = useRef<SolanaCluster>(cluster)
  const [discovered, setDiscovered] = useState<DiscoveredSolanaWallet[]>([])
  const [connected, setConnected] = useState<ConnectedSolanaWallet | null>(null)
  const connectedAddrRef = useRef<string | null>(null)
  const silentReconnectWalletRef = useRef<string | null>(null)
  const mountedRef = useRef<boolean>(true)
  const connectingRef = useRef<boolean>(false)
  const walletReconnectEpochRef = useRef<number>(0)
  const [connecting, setConnecting] = useState(false)
  const [showLockedRestore, setShowLockedRestore] = useState(false)
  const [showSwitchWallets, setShowSwitchWallets] = useState(false)

  const [unlockSource, setUnlockSource] = useState<UnlockSource>(null)
  const unlockSourceRef = useRef<UnlockSource>(null)
  const isWatchOnly = unlockSource === 'watch'
  const [subaccountIndex, setSubaccountIndex] = useState<number>(0)
  const subaccountIndexRef = useRef<number>(0)
  const [watchFvkInput, setWatchFvkInput] = useState<string>('')
  const [seedBytes, setSeedBytes] = useState<Uint8Array | null>(null)
  const seedBytesRef = useRef<Uint8Array | null>(null)
  const [keys, setKeys] = useState<AudrenKeys | null>(null)
  const [store, setStore] = useState<CompactWalletStore | null>(null)
  const [birthdayByCluster, setBirthdayByCluster] = useState<Record<SolanaCluster, bigint>>({
    devnet: 0n,
    mainnet: 0n,
  })
  const vaultBirthdaySlot = birthdayByCluster[cluster]
  const [unspentNotes, setUnspentNotes] = useState<OwnedNote[]>([])
  const [allNotes, setAllNotes] = useState<OwnedNote[]>([])
  const [showNotesDrawer, setShowNotesDrawer] = useState<boolean>(false)
  const [showInvoiceComposer, setShowInvoiceComposer] = useState<boolean>(false)
  const [invoiceMemoText, setInvoiceMemoText] = useState<string>('')
  const [invoiceAmountText, setInvoiceAmountText] = useState<string>('')
  const [invoiceTokenKind, setInvoiceTokenKind] = useState<'SOL' | 'USDC' | 'custom'>('SOL')
  const [invoiceCustomMint, setInvoiceCustomMint] = useState<string>('')
  const [paymentRequestBanner, setPaymentRequestBanner] = useState<{
    address: string
    mint?: string
    amountBase?: bigint
    memo?: string
    warning?: string | null
  } | null>(null)
  const paymentRequestRef = useRef<{
    address: string
    mint?: string
    amountBase?: bigint
    memo?: string
    paymentIdBytes?: Uint8Array
  } | null>(null)
  const [gatewayHoldingsPolicy, setGatewayHoldingsPolicy] = useState<HoldingsGatePolicyInfo | null>(null)
  const [sessionBalance, setSessionBalance] = useState<{ scope: string; lamports: bigint } | null>(null)
  const [loadingSessionBal, setLoadingSessionBal] = useState<boolean>(false)
  const [showSessionSecret, setShowSessionSecret] = useState<boolean>(false)
  const [revealedSessionKeyBase58, setRevealedSessionKeyBase58] = useState<string | null>(null)
  const [sweepingSession, setSweepingSession] = useState<boolean>(false)
  const [syncing, setSyncing] = useState(false)
  const [syncIncomplete, setSyncIncomplete] = useState(false)
  const [perspectiveLens, setPerspectiveLens] = useState<PerspectiveLens>('owner')
  const strangerView = perspectiveLens === 'chain'
  const [kaminoAction, setKaminoAction] = useState<KaminoActionId>('klend_supply')
  const [kaminoAmount, setKaminoAmount] = useState<string>('')
  const [kaminoQuote, setKaminoQuote] = useState<KaminoQuoteResponse | null>(null)
  const [kaminoQuoteLoading, setKaminoQuoteLoading] = useState(false)
  const [kaminoQuoteError, setKaminoQuoteError] = useState<string | null>(null)
  const [kaminoFeePreview, setKaminoFeePreview] = useState<{
    key: string
    relayerFee: bigint
    feeMint: string
    feeDecimals: number
    feeOnOutput: boolean
    feeRecipient: string | null
    billingMode: 'self_paying' | 'sponsored'
    reason: string
  } | null>(null)
  const [kaminoEscrowShard, setKaminoEscrowShard] = useState<number>(() =>
    pickRandomEscrowShard(NUM_ESCROW_SHARDS),
  )
  const [quotingMaxKamino, setQuotingMaxKamino] = useState(false)
  const maxKaminoSeqRef = useRef(0)
  const kaminoAtaProbeCacheRef = useRef<Record<string, { missingCount: number; extraAtaMints: string[] }>>({})

  // Mandatory Mainnet seed backup gate for browser-generated ephemeral vaults
  const [ephemeralBackedUp, setEphemeralBackedUp] = useState(false)
  const [ephemeralSeedRevealed, setEphemeralSeedRevealed] = useState(false)
  const [ephemeralBackupCheckbox, setEphemeralBackupCheckbox] = useState(false)
  const [ephemeralSeedConfirmInput, setEphemeralSeedConfirmInput] = useState('')
  const [ephemeralBackupDownloaded, setEphemeralBackupDownloaded] = useState(false)
  const [resolvingMintDecimals, setResolvingMintDecimals] = useState(false)

  const [poolInfo, setPoolInfo] = useState<PoolSummary | null>(null)
  const [pubSolLamports, setPubSolLamports] = useState<bigint>(0n)
  const [pubTokens, setPubTokens] = useState<PublicTokenBalance[]>([])
  const pubSolLamportsRef = useRef<bigint>(0n)
  const pubTokensRef = useRef<PublicTokenBalance[]>([])
  const pubBalancesLoadedRef = useRef<boolean>(false)
  const pubTokensPartialRef = useRef<boolean>(false)
  const [tokenMeta, setTokenMeta] = useState<Record<string, TokenMetaEntry>>(INITIAL_TOKEN_META)
  const [mintMetaHydratedScope, setMintMetaHydratedScope] = useState<string | null>(null)
  const tokenMetaRef = useRef<Record<string, TokenMetaEntry>>(INITIAL_TOKEN_META)

  const [tab, setTab] = useState<VaultTab>('deposit')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [busy, setBusy] = useState(false)
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [syncError, setSyncError] = useState<string | null>(null)
  const [lastReceipt, setLastReceipt] = useState<ActionReceipt | null>(null)
  const [copiedField, setCopiedField] = useState<string | null>(null)

  const defaultMainnetRelay =
    process.env.NEXT_PUBLIC_AUDREN_GATEWAY_URL?.trim() || AUDREN_DEFAULT_GATEWAY_URL
  const defaultDevnetRelay =
    process.env.NEXT_PUBLIC_AUDREN_DEVNET_GATEWAY_URL?.trim() || AUDREN_DEFAULT_DEVNET_GATEWAY_URL
  const activeDefaultRelay = cluster === 'devnet' ? defaultDevnetRelay : defaultMainnetRelay
  const [customRelayByCluster, setCustomRelayByCluster] = useState<Record<SolanaCluster, string | null>>({
    devnet: null,
    mainnet: null,
  })
  const customRelayUrl = customRelayByCluster[cluster]
  const relayUrl = customRelayUrl ?? activeDefaultRelay
  const [pendingGatewayPrompt, setPendingGatewayPrompt] = useState<string | null>(null)
  const [relayDraft, setRelayDraft] = useState<string>(defaultMainnetRelay)
  const [gatewayAuthMode, setGatewayAuthMode] = useState<'none' | 'apikey' | 'bearer'>('none')
  const [gatewayAuthToken, setGatewayAuthToken] = useState<string>('')
  const [gatewayHoldingsProof, setGatewayHoldingsProof] = useState<string>('')
  const [gatewayAuthModeDraft, setGatewayAuthModeDraft] = useState<'none' | 'apikey' | 'bearer'>('none')
  const [gatewayAuthTokenDraft, setGatewayAuthTokenDraft] = useState<string>('')
  const [gatewayHoldingsProofDraft, setGatewayHoldingsProofDraft] = useState<string>('')
  const [gatewayAuthDraftDirty, setGatewayAuthDraftDirty] = useState<boolean>(false)
  const [gatewayAuthEpoch, setGatewayAuthEpoch] = useState<number>(0)
  const gatewayAuthRef = useRef<{
    mode: 'none' | 'apikey' | 'bearer'
    token: string
    holdingsProof: string
    origin: string
  }>({
    mode: 'none',
    token: '',
    holdingsProof: '',
    origin: '',
  })
  const [showRelayConfig, setShowRelayConfig] = useState(false)
  const [gatewayConfigError, setGatewayConfigError] = useState<string | null>(null)
  const [gatewayInfoError, setGatewayInfoError] = useState<string | null>(null)
  const [gatewayTestPending, setGatewayTestPending] = useState(false)
  const [gatewayTestResult, setGatewayTestResult] = useState<{
    ok: boolean
    warn?: boolean
    text: string
  } | null>(null)
  const [useRelayer, setUseRelayer] = useState(true)
  const [economyMode, setEconomyMode] = useState(false)

  const createRelayClient = useCallback((targetRelayUrl: string) => {
    const auth = gatewayAuthRef.current
    const tok = auth.token.trim()
    const proofHdr = auth.holdingsProof.trim()
    const targetOrigin = getUrlOriginSafe(targetRelayUrl)
    if (auth.origin && targetOrigin === auth.origin) {
      const opts: { apiKey?: string; bearerToken?: string; holdingsProof?: string } = {}
      if (tok && auth.mode === 'apikey') opts.apiKey = tok
      if (tok && auth.mode === 'bearer') opts.bearerToken = tok
      if (proofHdr) {
        try {
          opts.holdingsProof = normalizeGatewayHoldingsProof(proofHdr)
        } catch {
          // Drop malformed cached proof rather than throwing synchronously in background effects
        }
      }
      if (opts.apiKey || opts.bearerToken || opts.holdingsProof) {
        return new AudrenGatewayClient(targetRelayUrl, opts)
      }
    }
    return new AudrenGatewayClient(targetRelayUrl)
  }, [])

  const resolvePrivateTransferAccess = useCallback(
    async (
      targetCluster: SolanaCluster,
      targetRelayUrl: string,
      info: RelayInfoResponse,
    ): Promise<
      | { kind: 'zero_fee'; reason: string }
      | { kind: 'fvk_quote' }
      | { kind: 'unsupported'; reason: string }
    > => {
      const base = resolveGatewayPrivateTransferMode(info)
      if (base.kind !== 'unsupported') return base
      // Authenticated or Mode 3 holdings-proven callers (e.g. partner API key with `feeExempt: true`
      // or Mode 3 `sponsor_if_proven` VIP gate) may be fee-exempt even when the gateway has no FVK
      // configured. Probe `/v1/fee-quote?op=transfer` WITHOUT `mint` so hidden mints stay private.
      const auth = gatewayAuthRef.current
      if (
        (auth.token.trim() || auth.holdingsProof.trim()) &&
        auth.origin &&
        auth.origin === getUrlOriginSafe(targetRelayUrl)
      ) {
        try {
          const probeClient = createRelayClient(targetRelayUrl)
          const probe = await probeClient.getFeeQuote({
            cluster: targetCluster,
            op: 'transfer',
            outputCount: 3,
            omitNf1: false,
          })
          if (probe.billingMode === 'sponsored' && BigInt(probe.relayerFee || '0') === 0n) {
            return {
              kind: 'zero_fee',
              reason: probe.reason || 'Authenticated caller is fee-exempt on this gateway.',
            }
          }
        } catch (err) {
          if (
            err instanceof AudrenGatewayError &&
            (err.code === 'HOLDINGS_PROOF_REQUIRED' ||
              err.code === 'INVALID_HOLDINGS_PROOF' ||
              err.code === 'HOLDINGS_VERIFICATION_UNAVAILABLE')
          ) {
            return { kind: 'unsupported', reason: formatUserActionError(err) }
          }
          // Fall through to unsupported
        }
      }
      return base
    },
    [createRelayClient],
  )

  // Outcome-first asset selection (token-level by default; raw UTXO override tucked in Advanced)
  const [depositSource, setDepositSource] = useState<string>(DEPOSIT_NATIVE_SOL)
  const [depositAmount, setDepositAmount] = useState<string>('')
  const [depositMemoText, setDepositMemoText] = useState<string>('')
  const [showDepositCustomRecipient, setShowDepositCustomRecipient] = useState<boolean>(false)
  const [depositCustomRecipient, setDepositCustomRecipient] = useState<string>('')
  const [feeFromAmount, setFeeFromAmount] = useState<boolean>(false)

  const [selectedMintStr, setSelectedMintStr] = useState<string>(WSOL_MINT)
  const [manualNoteKey, setManualNoteKey] = useState<string>('')
  const [complianceNoteKey, setComplianceNoteKey] = useState<string>('')

  const [sendRecipient, setSendRecipient] = useState<string>('')
  const [sendAmount, setSendAmount] = useState<string>('')
  const [sendMemoText, setSendMemoText] = useState<string>('')
  const [sendFeePreview, setSendFeePreview] = useState<{
    scope: string
    relayerFee: bigint
    billingMode: 'self_paying' | 'sponsored'
    reason: string
    feeShieldedAddress?: string | null
  } | null>(null)

  const [swapOutMint, setSwapOutMint] = useState<string>(USDC_MAINNET_MINT)
  const [swapAmount, setSwapAmount] = useState<string>('')
  const [swapSlippageBps, setSwapSlippageBps] = useState<number>(100)
  const [swapSlippageInput, setSwapSlippageInput] = useState<string>('100')
  const [swapFeeOnOutput, setSwapFeeOnOutput] = useState<boolean>(true)
  const [swapEscrowShard, setSwapEscrowShard] = useState<number | null>(null)
  const [swapQuoteShard, setSwapQuoteShard] = useState<number | null>(null)
  const [swapQuoteNetIn, setSwapQuoteNetIn] = useState<string | null>(null)
  const [swapInputFeeBps, setSwapInputFeeBps] = useState<number>(0)
  const [swapQuoteOut, setSwapQuoteOut] = useState<string | null>(null)
  const [swapProviderChoice, setSwapProviderChoice] = useState<'auto' | SwapAggregatorId>('auto')
  const [swapAggregators, setSwapAggregators] = useState<
    Array<{ id: string; name: string; enabled: boolean; configured: boolean }>
  >([])
  const [swapQuoteProvider, setSwapQuoteProvider] = useState<SwapAggregatorId | null>(null)
  const [swapQuoteVenue, setSwapQuoteVenue] = useState<string | null>(null)
  const [swapQuoteRelayerPubkey, setSwapQuoteRelayerPubkey] = useState<string | null>(null)
  const [swapQuoteLoading, setSwapQuoteLoading] = useState(false)
  const [swapQuoteError, setSwapQuoteError] = useState<string | null>(null)
  const [swapQuoteRaw, setSwapQuoteRaw] = useState<unknown>(null)
  const [swapQuoteKey, setSwapQuoteKey] = useState<string | null>(null)
  const [swapQuoteMintMeta, setSwapQuoteMintMeta] = useState<{
    inputTokenProgram?: string
    inputDecimals?: number
    outputTokenProgram?: string
    outputDecimals?: number
    outputTransferFee?: Token2022TransferFee | null
  } | null>(null)
  const [swapFeePreview, setSwapFeePreview] = useState<{
    quoteKey: string
    relayerFee: bigint
    feeMint: string
    feeDecimals: number
    feeOnOutput: boolean
    feeRecipient: string | null
    billingMode: 'self_paying' | 'sponsored'
    reason: string
  } | null>(null)
  const [quotingMaxSwap, setQuotingMaxSwap] = useState(false)
  const [mergeFeeApproval, setMergeFeeApproval] = useState<{
    scope: string
    feePerIx: bigint
    feeShieldedAddress: string
    pairCount: number
    mint: string
  } | null>(null)
  const [showBackupRawSeed, setShowBackupRawSeed] = useState(false)
  const keysRef = useRef<AudrenKeys | null>(null)
  const maxSwapSeqRef = useRef<number>(0)
  const swapQuoteSeqRef = useRef<number>(0)
  const swapQuoteAbortRef = useRef<AbortController | null>(null)
  const sessionEpochRef = useRef<number>(0)
  const vaultEpochRef = useRef<number>(0)
  const syncSeqRef = useRef<number>(0)
  const poolSeqRef = useRef<number>(0)
  const maxSendSeqRef = useRef<number>(0)
  const maxWithdrawSeqRef = useRef<number>(0)
  const verifyReceiptSeqRef = useRef<number>(0)
  const activeMintRef = useRef<string>(WSOL_MINT)
  const pinnedRelayerRef = useRef<{ scope: string; pubkey: string } | null>(null)
  const relayInfoCacheRef = useRef<{ scope: string; fetchedAt: number; info: RelayInfoResponse } | null>(null)
  const relayInfoErrorCacheRef = useRef<{ scope: string; fetchedAt: number; message: string } | null>(null)
  const relayInfoSeqRef = useRef<number>(0)
  const relayUrlRef = useRef<string>(relayUrl)
  const useRelayerRef = useRef<boolean>(useRelayer)
  useEffect(() => {
    relayUrlRef.current = relayUrl
    useRelayerRef.current = useRelayer
  }, [relayUrl, useRelayer])

  const validateGatewayHoldingsPolicy = useCallback(
    (rawGate: unknown, targetRelayUrl: string): HoldingsGatePolicyInfo | null => {
      if (!rawGate || typeof rawGate !== 'object' || Array.isArray(rawGate)) return null
      const g = rawGate as Record<string, unknown>
      if (typeof g.mint !== 'string' || typeof g.verifierDomain !== 'string') return null
      try {
        if (base58Decode(g.mint.trim()).byteLength !== 32) return null
      } catch {
        return null
      }
      if (typeof g.minThreshold !== 'string' || !/^\d{1,20}$/.test(g.minThreshold.trim())) return null
      const thr = BigInt(g.minThreshold.trim())
      if (thr <= 0n || thr > 0xffff_ffff_ffff_ffffn) return null
      const dom = g.verifierDomain.trim()
      // Block cross-domain VIP proof harvesting from untrusted custom Gateways
      if (!isGatewayVerifierDomainAllowed(targetRelayUrl, dom)) return null
      const bucket = g.challengeBucketSec
      if (
        bucket !== null &&
        bucket !== undefined &&
        (typeof bucket !== 'number' || !Number.isSafeInteger(bucket) || bucket <= 0)
      ) {
        return null
      }
      const modeVal = g.mode === 'require_proof' ? 'require_proof' : 'sponsor_if_proven'
      return {
        mode: modeVal,
        mint: g.mint.trim(),
        minThreshold: g.minThreshold.trim(),
        verifierDomain: dom,
        poolId: typeof g.poolId === 'number' && Number.isInteger(g.poolId) && g.poolId >= 0 ? g.poolId : 0,
        requireExpiry: Boolean(g.requireExpiry),
        challengeBucketSec: typeof bucket === 'number' ? bucket : null,
        grantFeeExempt: Boolean(g.grantFeeExempt),
        ...(typeof g.tierLabel === 'string' && g.tierLabel.trim()
          ? { tierLabel: g.tierLabel.trim().slice(0, 64) }
          : {}),
      }
    },
    [],
  )

  const getCachedRelayInfo = useCallback(
    async (targetCluster: SolanaCluster, targetRelayUrl: string): Promise<RelayInfoResponse | null> => {
      const seq = ++relayInfoSeqRef.current
      const isCurrentTarget = () =>
        relayInfoSeqRef.current === seq &&
        clusterRef.current === targetCluster &&
        relayUrlRef.current === targetRelayUrl &&
        useRelayerRef.current
      const scope = `${targetCluster}|${targetRelayUrl}|${gatewayAuthRef.current.mode}|${gatewayAuthRef.current.holdingsProof ? 'p1' : 'p0'}|${gatewayAuthEpoch}`
      const cached = relayInfoCacheRef.current
      if (cached && cached.scope === scope && Date.now() - cached.fetchedAt < 60_000) {
        if (isCurrentTarget()) {
          setGatewayInfoError(describeGatewayInfoHealth(targetRelayUrl, targetCluster, cached.info))
          setGatewayHoldingsPolicy(validateGatewayHoldingsPolicy(cached.info.policy?.holdingsGate, targetRelayUrl))
        }
        return cached.info
      }
      const cachedErr = relayInfoErrorCacheRef.current
      if (cachedErr && cachedErr.scope === scope && Date.now() - cachedErr.fetchedAt < 15_000) {
        if (isCurrentTarget()) {
          setGatewayHoldingsPolicy(null)
          setGatewayInfoError(cachedErr.message)
        }
        return null
      }
      try {
        const client = createRelayClient(targetRelayUrl)
        const info = await client.getInfo(targetCluster)
        if (!isCurrentTarget()) return null
        relayInfoCacheRef.current = { scope, fetchedAt: Date.now(), info }
        relayInfoErrorCacheRef.current = null
        setGatewayInfoError(describeGatewayInfoHealth(targetRelayUrl, targetCluster, info))
        setGatewayHoldingsPolicy(validateGatewayHoldingsPolicy(info.policy?.holdingsGate, targetRelayUrl))
        return info
      } catch (err) {
        if (isCurrentTarget()) {
          setGatewayHoldingsPolicy(null)
          const errMsg = formatGatewayInfoError(targetRelayUrl, targetCluster, err)
          relayInfoErrorCacheRef.current = { scope, fetchedAt: Date.now(), message: errMsg }
          setGatewayInfoError(errMsg)
        }
        return null
      }
    },
    [createRelayClient, gatewayAuthEpoch, validateGatewayHoldingsPolicy],
  )

  // Eagerly discover active Gateway metadata & Mode 3 VIP policy whenever the gateway or cluster changes.
  useEffect(() => {
    if (!useRelayer || !keys) return
    void getCachedRelayInfo(cluster, relayUrl)
  }, [useRelayer, keys, cluster, relayUrl, gatewayAuthEpoch, getCachedRelayInfo])

  const [withdrawRecipient, setWithdrawRecipient] = useState<string>('')
  const [withdrawAmount, setWithdrawAmount] = useState<string>('')
  const [unwrapWsol, setUnwrapWsol] = useState<boolean>(true)
  const [recipientNeedsAta, setRecipientNeedsAta] = useState<boolean>(true)
  const [withdrawFeePreview, setWithdrawFeePreview] = useState<{
    scope: string
    relayerFee: bigint
    billingMode: 'self_paying' | 'sponsored'
    reason: string
    feeRecipient?: string | null
  } | null>(null)
  const [quotingMaxWithdraw, setQuotingMaxWithdraw] = useState(false)
  const [quotingMaxSend, setQuotingMaxSend] = useState(false)
  const lastQuotedMaxWithdrawRef = useRef<{
    key: string
    quotedFee: bigint
    billingMode: 'self_paying' | 'sponsored'
  } | null>(null)

  const [sessionIndexByCluster, setSessionIndexByCluster] = useState<Record<SolanaCluster, number>>({
    devnet: 0,
    mainnet: 0,
  })
  const sessionIndex = sessionIndexByCluster[cluster]
  const updateSessionIndex = useCallback(
    (updater: (prev: number) => number) => {
      const target = clusterRef.current
      setShowSessionSecret(false)
      setRevealedSessionKeyBase58(null)
      setSessionIndexByCluster((prev) => {
        const next = Math.max(0, Math.min(10_000, updater(prev[target])))
        if (typeof window !== 'undefined') {
          try {
            window.localStorage.setItem(`audren_defi_session_idx:${target}`, String(next))
          } catch {
            // ignore storage quota errors
          }
        }
        return { ...prev, [target]: next }
      })
    },
    [],
  )
  const [receiptJson, setReceiptJson] = useState<string>('')
  const [receiptVerdict, setReceiptVerdict] = useState<'valid' | 'invalid' | null>(null)
  const [receiptVerdictDetail, setReceiptVerdictDetail] = useState<string | null>(null)
  const [verifyingReceipt, setVerifyingReceipt] = useState(false)
  const [showFvk, setShowFvk] = useState(false)
  const [backupPassphrase, setBackupPassphrase] = useState('')
  const [backupPassphraseConfirm, setBackupPassphraseConfirm] = useState('')
  const [exportingBackup, setExportingBackup] = useState(false)
  const [showTopBackupPanel, setShowTopBackupPanel] = useState(false)
  const [walletBackedUp, setWalletBackedUp] = useState(false)
  const [walletBackupNudgeDismissed, setWalletBackupNudgeDismissed] = useState(false)
  const [walletDetVerifiedFor, setWalletDetVerifiedFor] = useState<string | null>(null)
  const verifiedDetKeysRef = useRef<Set<string>>(new Set())

  const detConnectedName = connected?.name ?? null
  const detConnectedAddr = connected?.address ?? null
  const detScopeKey =
    detConnectedName && detConnectedAddr ? `${cluster}:${detConnectedName}:${detConnectedAddr}` : null
  const walletDetVerified = Boolean(detScopeKey && walletDetVerifiedFor === detScopeKey)

  useEffect(() => {
    let active = true
    if (!detConnectedName || !detConnectedAddr || !detScopeKey || typeof window === 'undefined') {
      return () => {
        active = false
      }
    }
    void hashedLocalFlagKey('sig_det', cluster, `${detConnectedName}:${detConnectedAddr}`)
      .then((detKey) => {
        if (!active) return
        if (verifiedDetKeysRef.current.has(detKey)) {
          setWalletDetVerifiedFor(detScopeKey)
          return
        }
        try {
          setWalletDetVerifiedFor(window.localStorage.getItem(detKey) === '1' ? detScopeKey : null)
        } catch {
          setWalletDetVerifiedFor(null)
        }
      })
      .catch(() => {
        if (active) setWalletDetVerifiedFor(null)
      })
    return () => {
      active = false
    }
  }, [detConnectedName, detConnectedAddr, detScopeKey, cluster])
  const [restoreSeedInput, setRestoreSeedInput] = useState('')
  const [restoreBirthdayInput, setRestoreBirthdayInput] = useState('')
  const [backupStatus, setBackupStatus] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const lockedFileInputRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    let active = true
    if (!keys || !seedBytes || unlockSource !== 'wallet' || typeof window === 'undefined') {
      void Promise.resolve().then(() => {
        if (active) setWalletBackedUp(false)
      })
      return () => {
        active = false
      }
    }
    const masterForFlag = subaccountIndex === 0 ? keys : deriveKeysFromSeed(seedBytes)
    const masterAddressForFlag = masterForFlag.address
    if (masterForFlag !== keys) {
      masterForFlag.spendSkBytes.fill(0)
      masterForFlag.nkBytes.fill(0)
      masterForFlag.viewSk.fill(0)
    }
    void hashedLocalFlagKey('backup_done', cluster, masterAddressForFlag)
      .then((flagKey) => {
        if (!active) return
        try {
          setWalletBackedUp(window.localStorage.getItem(flagKey) === '1')
        } catch {
          setWalletBackedUp(false)
        }
      })
      .catch(() => {
        if (active) setWalletBackedUp(false)
      })
    return () => {
      active = false
    }
  }, [keys, seedBytes, subaccountIndex, cluster, unlockSource])

  const connectedAddress = connected?.address ?? null
  const walletScope =
    unlockSource === 'wallet' && connectedAddress
      ? connectedAddress
      : unlockSource === 'watch'
        ? 'watch'
        : 'local'
  const mainnetEphemeralGateActive =
    cluster === 'mainnet' && unlockSource === 'local' && !ephemeralBackedUp
  const unsavedEphemeralVault = Boolean(keys && unlockSource === 'local' && !ephemeralBackedUp)
  const rootHistoryMigrationInProgress = Boolean(poolInfo?.initialized && !poolInfo.hasRootHistory)

  useEffect(() => {
    onUnsavedEphemeralChange?.(unsavedEphemeralVault)
    return () => {
      onUnsavedEphemeralChange?.(false)
    }
  }, [unsavedEphemeralVault, onUnsavedEphemeralChange])

  useEffect(() => {
    if ((!unsavedEphemeralVault && !busy) || typeof window === 'undefined') return
    const handleBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', handleBeforeUnload)
    return () => {
      window.removeEventListener('beforeunload', handleBeforeUnload)
    }
  }, [unsavedEphemeralVault, busy])

  useEffect(() => {
    clusterRef.current = cluster
  }, [cluster])

  useEffect(() => {
    tokenMetaRef.current = tokenMeta
  }, [tokenMeta])

  useEffect(() => {
    let active = true
    if (typeof window === 'undefined') return
    const readSavedIdx = (c: SolanaCluster): number => {
      try {
        const saved = window.localStorage.getItem(`audren_defi_session_idx:${c}`)
        const n = saved && /^\d+$/.test(saved) ? Number(saved) : 0
        return Number.isSafeInteger(n) && n >= 0 ? Math.min(10_000, n) : 0
      } catch {
        return 0
      }
    }
    const nextDevnet = readSavedIdx('devnet')
    const nextMainnet = readSavedIdx('mainnet')
    if (nextDevnet > 0 || nextMainnet > 0) {
      void Promise.resolve().then(() => {
        if (!active) return
        setSessionIndexByCluster({ devnet: nextDevnet, mainnet: nextMainnet })
      })
    }
    return () => {
      active = false
    }
  }, [])

  // Scrub raw master seed and derived key bytes from memory if the Vault component unmounts.
  useEffect(() => {
    keysRef.current = keys
  }, [keys])

  useEffect(() => {
    return () => {
      if (seedBytesRef.current) {
        seedBytesRef.current.fill(0)
        seedBytesRef.current = null
      }
      if (keysRef.current) {
        keysRef.current.spendSkBytes.fill(0)
        keysRef.current.nkBytes.fill(0)
        keysRef.current.viewSk.fill(0)
        keysRef.current = null
      }
    }
  }, [])

  useEffect(() => {
    connectedAddrRef.current = connectedAddress
  }, [connectedAddress])

  useEffect(() => {
    unlockSourceRef.current = unlockSource
  }, [unlockSource])

  const getTokenMeta = useCallback(
    (mintStr: string): TokenMetaEntry => {
      const cached = Object.prototype.hasOwnProperty.call(tokenMeta, mintStr)
        ? tokenMeta[mintStr]
        : undefined
      if (cached) return cached
      const pub = pubTokens.find((t) => t.mint === mintStr)
      if (pub) {
        return {
          symbol: shortHash(mintStr, 4, 4),
          decimals: pub.decimals,
          decimalsKnown: true,
          tokenProgram: pub.tokenProgram,
        }
      }
      return { symbol: shortHash(mintStr, 4, 4), decimals: 6, decimalsKnown: false }
    },
    [tokenMeta, pubTokens],
  )

  const hydrateMintMeta = useCallback(
    (
      mintStr: string,
      decimals?: number | null,
      tokenProgram?: string | null,
      opts?: { trusted?: boolean },
    ) => {
      const validDec = parseValidDecimals(decimals)
      const validTp =
        tokenProgram === TOKEN_2022_PROGRAM_ID || tokenProgram === CLASSIC_TOKEN_PROGRAM_ID
          ? tokenProgram
          : undefined
      if (validDec === undefined && validTp === undefined) return
      const wellKnown = WELL_KNOWN_TOKENS[mintStr]
      setTokenMeta((prev) => {
        const cur = prev[mintStr]
        // Only trusted on-chain mint reads may populate or overwrite decimals (`decimalsKnown`).
        // Untrusted third-party Gateway responses must never scale human-entered amounts for unknown mints.
        const allowDec = Boolean(opts?.trusted)
        const allowTp = Boolean(opts?.trusted) || (!wellKnown && !cur?.tokenProgram)
        const nextKnown =
          validDec !== undefined && allowDec ? true : Boolean(cur?.decimalsKnown || wellKnown)
        const nextDec =
          validDec !== undefined && allowDec
            ? validDec
            : (cur?.decimals ?? wellKnown?.decimals ?? 6)
        const nextTp =
          validTp !== undefined && allowTp
            ? validTp
            : (cur?.tokenProgram ?? wellKnown?.tokenProgram)
        if (
          cur &&
          cur.decimals === nextDec &&
          cur.decimalsKnown === nextKnown &&
          cur.tokenProgram === nextTp
        ) {
          return prev
        }
        return {
          ...prev,
          [mintStr]: {
            symbol: cur?.symbol ?? wellKnown?.symbol ?? shortHash(mintStr, 4, 4),
            decimals: nextDec,
            decimalsKnown: nextKnown,
            tokenProgram: nextTp,
          },
        }
      })
    },
    [],
  )

  // Persist learned non-well-known mint metadata encrypted in IndexedDB under this vault's key.
  // Gated on `mintMetaHydratedScope` so stale `tokenMeta` from a previous cluster/vault can never
  // overwrite the target vault/cluster's IndexedDB cache before `loadEncryptedMintMeta` completes.
  useEffect(() => {
    if (!keys) return
    const currentScope = `${keys.address}:${cluster}:${walletScope}`
    if (mintMetaHydratedScope !== currentScope) return
    const toPersist: Record<string, PersistedMintMeta> = {}
    for (const [mint, entry] of Object.entries(tokenMeta)) {
      if (WELL_KNOWN_TOKENS[mint] || !entry.decimalsKnown) continue
      toPersist[mint] = {
        symbol: entry.symbol,
        name: entry.symbol,
        decimals: entry.decimals,
        tokenProgram: entry.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID,
      }
    }
    if (Object.keys(toPersist).length === 0) return
    void saveEncryptedMintMeta(keys, cluster, 0, toPersist, walletScope).catch(() => {})
  }, [keys, cluster, walletScope, tokenMeta, mintMetaHydratedScope])

  const handleResolveMintDecimals = async (mintStr: string) => {
    if (resolvingMintDecimals) return
    const targetCluster = clusterRef.current
    const startVaultEpoch = vaultEpochRef.current
    setResolvingMintDecimals(true)
    setErrorMsg(null)
    try {
      const info = await resolveMintOnChain(targetCluster, mintStr, poolInfo?.currentEpoch ?? 0n)
      if (clusterRef.current !== targetCluster || vaultEpochRef.current !== startVaultEpoch) return
      if (info.decimals === null) {
        throw new Error(`Mint account ${shortHash(mintStr, 6, 4)} could not be decoded on ${targetCluster}`)
      }
      hydrateMintMeta(mintStr, info.decimals, info.tokenProgram, { trusted: true })
      setStatusMsg(
        `Resolved on-chain decimals (${info.decimals}) for ${shortHash(mintStr, 6, 4)} on ${targetCluster}.`,
      )
    } catch (err) {
      if (clusterRef.current === targetCluster && vaultEpochRef.current === startVaultEpoch) {
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setResolvingMintDecimals(false)
    }
  }

  const clearSwapQuoteState = useCallback(() => {
    setSwapQuoteOut(null)
    setSwapQuoteRaw(null)
    setSwapQuoteProvider(null)
    setSwapQuoteVenue(null)
    setSwapQuoteRelayerPubkey(null)
    setSwapQuoteShard(null)
    setSwapQuoteNetIn(null)
    setSwapInputFeeBps(0)
    setSwapQuoteKey(null)
    setSwapQuoteMintMeta(null)
    setSwapFeePreview(null)
    setSwapQuoteLoading(false)
  }, [])

  const resetTransientActionState = useCallback(() => {
    swapQuoteAbortRef.current?.abort()
    swapQuoteSeqRef.current += 1
    clearSwapQuoteState()
    maxSendSeqRef.current += 1
    maxWithdrawSeqRef.current += 1
    maxSwapSeqRef.current += 1
    maxKaminoSeqRef.current += 1
    verifyReceiptSeqRef.current += 1
    setQuotingMaxSend(false)
    setQuotingMaxWithdraw(false)
    setQuotingMaxSwap(false)
    setQuotingMaxKamino(false)
    setVerifyingReceipt(false)
    setSendFeePreview(null)
    setWithdrawFeePreview(null)
    setMergeFeeApproval(null)
    setShowBackupRawSeed(false)
    lastQuotedMaxWithdrawRef.current = null
    setLastReceipt(null)
    setReceiptJson('')
    setReceiptVerdict(null)
    setReceiptVerdictDetail(null)
    setShowFvk(false)
    setKaminoAmount('')
    setKaminoQuote(null)
    setKaminoQuoteError(null)
    setKaminoFeePreview(null)
  }, [clearSwapQuoteState])

  const clearGatewayAuthState = useCallback((opts?: { holdingsOnly?: boolean }) => {
    const holdingsOnly = opts?.holdingsOnly === true
    setGatewayHoldingsProof('')
    setGatewayHoldingsProofDraft('')
    setGatewayAuthDraftDirty(false)
    if (holdingsOnly) {
      const prev = gatewayAuthRef.current
      const hasToken = prev.mode !== 'none' && Boolean(prev.token.trim())
      gatewayAuthRef.current = {
        mode: prev.mode,
        token: prev.token,
        holdingsProof: '',
        origin: hasToken ? prev.origin : '',
      }
      if (typeof window !== 'undefined') {
        safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
        if (!hasToken) {
          safeStorageRemove('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY)
        }
      }
    } else {
      setGatewayAuthMode('none')
      setGatewayAuthToken('')
      setGatewayAuthModeDraft('none')
      setGatewayAuthTokenDraft('')
      gatewayAuthRef.current = { mode: 'none', token: '', holdingsProof: '', origin: '' }
      if (typeof window !== 'undefined') {
        safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
        safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
        safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
        safeStorageRemove('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY)
      }
    }
    relayInfoCacheRef.current = null
    relayInfoErrorCacheRef.current = null
    pinnedRelayerRef.current = null
    lastQuotedMaxWithdrawRef.current = null
    if (!holdingsOnly) {
      setGatewayHoldingsPolicy(null)
    }
    setGatewayAuthEpoch((v) => v + 1)
  }, [])

  const lockWalletVaultState = useCallback((nextStatusMsg: string | null) => {
    sessionEpochRef.current += 1
    vaultEpochRef.current += 1
    unlockSourceRef.current = null
    clearGatewayAuthState()
    if (seedBytesRef.current) {
      seedBytesRef.current.fill(0)
      seedBytesRef.current = null
    }
    if (keysRef.current) {
      keysRef.current.spendSkBytes.fill(0)
      keysRef.current.nkBytes.fill(0)
      keysRef.current.viewSk.fill(0)
      keysRef.current = null
    }
    setKeys(null)
    setSeedBytes(null)
    setUnlockSource(null)
    subaccountIndexRef.current = 0
    setSubaccountIndex(0)
    setWatchFvkInput('')
    setSendMemoText('')
    setDepositMemoText('')
    setDepositCustomRecipient('')
    setShowDepositCustomRecipient(false)
    setInvoiceMemoText('')
    setInvoiceAmountText('')
    setInvoiceCustomMint('')
    setPaymentRequestBanner(null)
    paymentRequestRef.current = null
    setGatewayHoldingsPolicy(null)
    setStore(null)
    setAllNotes([])
    setShowNotesDrawer(false)
    setShowInvoiceComposer(false)
    setSessionBalance(null)
    setShowSessionSecret(false)
    setRevealedSessionKeyBase58(null)
    setMintMetaHydratedScope(null)
    setTokenMeta(INITIAL_TOKEN_META)
    tokenMetaRef.current = INITIAL_TOKEN_META
    setBirthdayByCluster({ devnet: 0n, mainnet: 0n })
    setEphemeralBackedUp(false)
    setEphemeralSeedRevealed(false)
    setEphemeralBackupCheckbox(false)
    setEphemeralSeedConfirmInput('')
    setEphemeralBackupDownloaded(false)
    setRestoreBirthdayInput('')
    setRestoreSeedInput('')
    setBackupPassphrase('')
    setBackupPassphraseConfirm('')
    setShowTopBackupPanel(false)
    setWalletBackedUp(false)
    setWalletBackupNudgeDismissed(false)
    setShowBackupRawSeed(false)
    setMergeFeeApproval(null)
    setSwapFeePreview(null)
    setSyncIncomplete(false)
    setUnspentNotes([])
    setSelectedMintStr(WSOL_MINT)
    setManualNoteKey('')
    setComplianceNoteKey('')
    setBackupStatus(null)
    setErrorMsg(null)
    setSyncError(null)
    setStatusMsg(nextStatusMsg)
  }, [clearGatewayAuthState])

  useEffect(() => {
    let active = true
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search)
      const gwParam = params.get('gateway')?.trim() ?? ''
      const clusterParam = params.get('cluster')?.trim().toLowerCase() ?? ''
      const initialCluster: SolanaCluster = clusterParam === 'devnet' ? 'devnet' : 'mainnet'
      const savedDevnet = loadSavedRelayForCluster('devnet')
      const savedMainnet = loadSavedRelayForCluster('mainnet')
      const savedForInitial = initialCluster === 'mainnet' ? savedMainnet : savedDevnet
      const defaultForInitial = initialCluster === 'mainnet' ? defaultMainnetRelay : defaultDevnetRelay
      const sessModeRaw = window.sessionStorage.getItem(GATEWAY_AUTH_MODE_SESSION_KEY)
      const sessTok = window.sessionStorage.getItem(GATEWAY_AUTH_TOKEN_SESSION_KEY) ?? ''
      const sessProof = window.sessionStorage.getItem(GATEWAY_HOLDINGS_PROOF_SESSION_KEY) ?? ''
      const sessOrigin = window.sessionStorage.getItem(GATEWAY_AUTH_ORIGIN_SESSION_KEY) ?? ''
      const sessMode: 'none' | 'apikey' | 'bearer' =
        sessModeRaw === 'apikey' || sessModeRaw === 'bearer' ? sessModeRaw : 'none'
      const effectiveInitialUrl = savedForInitial ?? defaultForInitial
      const hasValidQueryGw = Boolean(gwParam && isAllowedQueryGatewayUrl(gwParam))
      const needsConfirmGw =
        hasValidQueryGw &&
        normalizeRelayUrlForCompare(gwParam) !== normalizeRelayUrlForCompare(effectiveInitialUrl)
      if (gwParam && !needsConfirmGw) {
        // Strip invalid/loopback or redundant ?gateway= query params immediately
        stripGatewayQueryParam()
      }
      void Promise.resolve().then(() => {
        if (!active) return
        if (clusterParam === 'mainnet' || clusterParam === 'devnet') {
          clusterRef.current = initialCluster
          setCluster(initialCluster)
          setSwapOutMint(initialCluster === 'mainnet' ? USDC_MAINNET_MINT : USDC_DEVNET_MINT)
        }
        setCustomRelayByCluster({
          devnet: savedDevnet,
          mainnet: savedMainnet,
        })
        setRelayDraft(effectiveInitialUrl)
        // Restore sessionStorage credentials strictly when origin matches the active (confirmed) gateway
        let validatedSessProof = ''
        if (sessProof) {
          try {
            validatedSessProof = normalizeGatewayHoldingsProof(sessProof)
          } catch {
            try {
              window.sessionStorage.removeItem(GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
            } catch {
              // Ignore storage unavailability
            }
          }
        }
        if (
          ((sessMode !== 'none' && sessTok) || validatedSessProof) &&
          sessOrigin &&
          sessOrigin === getUrlOriginSafe(effectiveInitialUrl)
        ) {
          const restoredMode = sessTok ? sessMode : 'none'
          const restoredTok = restoredMode === 'none' ? '' : sessTok
          gatewayAuthRef.current = {
            mode: restoredMode,
            token: restoredTok,
            holdingsProof: validatedSessProof,
            origin: sessOrigin,
          }
          setGatewayAuthMode(restoredMode)
          setGatewayAuthToken(restoredTok)
          setGatewayHoldingsProof(validatedSessProof)
          setGatewayAuthModeDraft(restoredMode)
          setGatewayAuthTokenDraft(restoredTok)
          setGatewayHoldingsProofDraft(validatedSessProof)
          setGatewayAuthDraftDirty(false)
          setGatewayAuthEpoch((e) => e + 1)
        }
        // Never silently switch gateways from ?gateway= URL query params; require explicit user confirmation
        if (needsConfirmGw) {
          setPendingGatewayPrompt(gwParam)
        }
        // Pre-fill Send tab from shielded invoice / payment deep-links (?to=aud1...&memo=...&amount=...&mint=...)
        // Never silently coerce unknown decimals or apply a foreign-token amount onto SOL.
        try {
          const parsedLink = parseAudrenPaymentUri(window.location.href)
          setSendRecipient(parsedLink.address)
          setSendMemoText(parsedLink.paymentIdDisplay ?? '')
          const reqMint = parsedLink.mint ?? WSOL_MINT
          const knownMeta = WELL_KNOWN_TOKENS[reqMint]
          let warning: string | null = null
          if (parsedLink.mint) {
            setSelectedMintStr(parsedLink.mint)
          }
          if (parsedLink.amount !== undefined) {
            if (knownMeta) {
              setSendAmount(formatUnitsExact(parsedLink.amount, knownMeta.decimals))
            } else {
              setSendAmount('')
              warning = `Payment link requested ${parsedLink.amount.toString()} raw units of ${shortHash(reqMint, 6, 4)}. Resolve token decimals after unlocking before entering the amount.`
            }
          }
          const effectiveReqMint =
            parsedLink.mint ?? (parsedLink.amount !== undefined ? WSOL_MINT : undefined)
          paymentRequestRef.current = {
            address: parsedLink.address,
            mint: effectiveReqMint,
            amountBase: parsedLink.amount,
            memo: parsedLink.paymentIdDisplay,
            paymentIdBytes: parsedLink.paymentIdBytes,
          }
          setPaymentRequestBanner({
            address: parsedLink.address,
            mint: effectiveReqMint,
            amountBase: parsedLink.amount,
            memo: parsedLink.paymentIdDisplay,
            warning,
          })
          setTab('send')
        } catch {
          // No payment request params in URL
        }
      })
    }
    const unsub = subscribeSolanaWallets(setDiscovered)
    return () => {
      active = false
      unsub()
    }
  }, [defaultDevnetRelay, defaultMainnetRelay])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    connectingRef.current = connecting
  }, [connecting])

  // Silently reconnect the user's last-connected trusted browser wallet (e.g. Phantom onlyIfTrusted)
  // on page reload so returning users land straight on "Unlock vault with Phantom" without extra clicks.
  // Uses mountedRef + walletReconnectEpochRef instead of effect-local cancellation so additional
  // Wallet Standard extensions registering mid-flight (or React StrictMode) cannot abort the reconnect.
  useEffect(() => {
    if (connected || connecting || discovered.length === 0 || typeof window === 'undefined') return
    let savedName: string | null = null
    try {
      savedName = window.localStorage.getItem('audren_last_wallet_name_v1')
    } catch {
      return
    }
    if (!savedName || silentReconnectWalletRef.current === savedName) return
    const match = discovered.find((d) => d.name === savedName)
    if (!match) return
    silentReconnectWalletRef.current = savedName
    const attemptEpoch = walletReconnectEpochRef.current
    void connectSolanaWallet(match, { silent: true })
      .then((conn) => {
        if (
          !mountedRef.current ||
          walletReconnectEpochRef.current !== attemptEpoch ||
          connectedAddrRef.current !== null ||
          connectingRef.current
        ) {
          return
        }
        connectedAddrRef.current = conn.address
        setConnected(conn)
      })
      .catch(() => {
        // Silent auto-connect not permitted yet; user can click Connect explicitly.
      })
  }, [connected, connecting, discovered])

  // Proactively warm the dedicated Web Worker Groth16 prover in the background once unlocked
  // (skipped for read-only Mode 2 watch vaults to save 6.4 MB bandwidth).
  useEffect(() => {
    if (!keys || isWatchOnly) return
    void warmBrowserWasmProver().catch(() => {})
  }, [keys, isWatchOnly])

  // Reset wallet-derived vault session cleanly if the user switches accounts or disconnects
  // inside their browser wallet extension. Keep all side effects outside React state updaters.
  // NEVER wipe ephemeral ('local') or backup-restored ('backup') vaults on external browser wallet changes.
  const connectedWalletName = connected?.name ?? null
  useEffect(() => {
    if (!connectedWalletName) return
    const match = discovered.find((d) => d.name === connectedWalletName)
    if (!match) return
    return subscribeWalletStandardAccounts(match, (next) => {
      const prevAddr = connectedAddrRef.current
      if (!next) {
        if (prevAddr === null) return
        sessionEpochRef.current += 1
        poolSeqRef.current += 1
        if (unlockSourceRef.current === 'wallet') {
          syncSeqRef.current += 1
          setSyncing(false)
        }
        resetTransientActionState()
        walletReconnectEpochRef.current += 1
        connectedAddrRef.current = null
        setConnected(null)
        setShowSwitchWallets(false)
        try {
          window.localStorage.removeItem('audren_last_wallet_name_v1')
        } catch {
          // Ignore storage unavailability
        }
        setPubSolLamports(0n)
        setPubTokens([])
        setDepositSource(DEPOSIT_NATIVE_SOL)
        setWithdrawRecipient((r) => (prevAddr && r === prevAddr ? '' : r))
        if (unlockSourceRef.current === 'wallet') {
          lockWalletVaultState('Solana wallet disconnected. Reconnect the same wallet anytime to restore your vault.')
        } else if (unlockSourceRef.current === 'backup') {
          setErrorMsg(null)
          setStatusMsg('Solana wallet disconnected. Your restored shielded vault remains unlocked.')
        } else if (unlockSourceRef.current === 'local') {
          setErrorMsg(null)
          setStatusMsg('Solana wallet disconnected. Your standalone local vault remains unlocked.')
        } else if (unlockSourceRef.current === 'watch') {
          setErrorMsg(null)
          setStatusMsg('Solana wallet disconnected. Your watch-only session remains open.')
        } else {
          clearGatewayAuthState()
          setErrorMsg(null)
          setStatusMsg(null)
        }
        return
      }

      if (prevAddr === next.address) {
        setConnected(next)
        return
      }

      connectedAddrRef.current = next.address
      sessionEpochRef.current += 1
      poolSeqRef.current += 1
      resetTransientActionState()
      setPubSolLamports(0n)
      setPubTokens([])
      setDepositSource(DEPOSIT_NATIVE_SOL)
      if (prevAddr) {
        if (unlockSourceRef.current === 'wallet') {
          syncSeqRef.current += 1
          setSyncing(false)
          lockWalletVaultState('Wallet account changed. Unlock vault for the active account.')
          setWithdrawRecipient((r) => (r === prevAddr ? '' : r))
        } else {
          setWithdrawRecipient((r) => (r === prevAddr ? '' : r))
          if (unlockSourceRef.current === 'backup') {
            setStatusMsg('Connected wallet account changed. Your restored shielded vault remains unlocked.')
          } else if (unlockSourceRef.current === 'local') {
            setStatusMsg('Connected wallet account changed. Your standalone local vault remains unlocked.')
          } else if (unlockSourceRef.current === 'watch') {
            setStatusMsg('Connected wallet account changed. Your watch-only session remains open.')
          } else {
            clearGatewayAuthState()
          }
        }
      }
      setConnected(next)
    })
  }, [connectedWalletName, discovered, lockWalletVaultState, resetTransientActionState, clearGatewayAuthState])

  const copyText = useCallback(async (label: string, text: string): Promise<boolean> => {
    if (typeof navigator === 'undefined' || !navigator.clipboard) {
      setErrorMsg('Clipboard access is unavailable in this browser; select and copy manually.')
      return false
    }
    try {
      await navigator.clipboard.writeText(text)
      setCopiedField(label)
      setTimeout(() => setCopiedField((prev) => (prev === label ? null : prev)), 1800)
      return true
    } catch {
      setErrorMsg('Clipboard copy was blocked by the browser; select and copy the value manually.')
      return false
    }
  }, [])

  const refreshPoolAndBalances = useCallback(
    async (targetCluster: SolanaCluster, ownerAddr: string | null) => {
      if (clusterRef.current !== targetCluster) return
      const seq = ++poolSeqRef.current
      const poolTask = (async () => {
        try {
          const poolRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
          if (poolSeqRef.current !== seq || clusterRef.current !== targetCluster) return
          if (poolRes.ok) {
            const pj = (await poolRes.json().catch(() => ({}))) as PoolApiSnapshot
            if (poolSeqRef.current !== seq || clusterRef.current !== targetCluster) return
            setPoolInfo({
              initialized: Boolean(pj.initialized),
              hasRootHistory: Boolean(pj.rootHistory),
              activeLanes: pj.activeLanes ?? 4,
              paused: normalizePauseLevel(pj.paused),
              rootsPda: pj.rootsPda ?? AUDREN.rootsPda,
              rootEpochInterval: BigInt(pj.rootEpochInterval ?? '32'),
              currentSlot: BigInt(pj.currentSlot ?? '0'),
              currentEpoch: BigInt(pj.currentEpoch ?? '0'),
              totalNotes: pj.totalNotes ?? '0',
              totalNullifiers: pj.totalNullifiers ?? '0',
              wsolVaultLamports: BigInt(pj.wsolVaultLamports ?? '0'),
              latestRootSlot: pj.rootHistory ? BigInt(pj.rootHistory.latestSlot) : null,
              stableRootSlot: pj.rootHistory ? BigInt(pj.rootHistory.stableSlot) : null,
              stableLaneCounts:
                pj.rootHistory && Array.isArray(pj.rootHistory.stableLaneCounts)
                  ? pj.rootHistory.stableLaneCounts.map((c) => parseBigIntSafe(c) ?? 0n)
                  : null,
            })
          }
        } catch {
          if (poolSeqRef.current !== seq || clusterRef.current !== targetCluster) return
          setPoolInfo(null)
        }
      })()

      const balTask = (async () => {
        if (!ownerAddr) {
          pubSolLamportsRef.current = 0n
          pubTokensRef.current = []
          pubBalancesLoadedRef.current = false
          pubTokensPartialRef.current = false
          setPubSolLamports(0n)
          setPubTokens([])
          return
        }
        try {
          const balRes = await fetch(
            `/api/wallet/balances?cluster=${targetCluster}&owner=${encodeURIComponent(ownerAddr)}`,
          )
          if (poolSeqRef.current !== seq || clusterRef.current !== targetCluster) return
          if (balRes.ok) {
            const bj = (await balRes.json().catch(() => ({}))) as {
              solLamports?: string
              tokens?: PublicTokenBalance[]
              partialTokens?: boolean
            }
            if (poolSeqRef.current !== seq || clusterRef.current !== targetCluster) return
            const sol = BigInt(bj.solLamports ?? '0')
            const toks = Array.isArray(bj.tokens) ? bj.tokens : []
            pubSolLamportsRef.current = sol
            pubTokensRef.current = toks
            pubBalancesLoadedRef.current = true
            pubTokensPartialRef.current = Boolean(bj.partialTokens)
            setPubSolLamports(sol)
            setPubTokens(toks)
          }
        } catch {
          // Worker RPC secret may not be configured in local static preview
        }
      })()

      await Promise.all([poolTask, balTask])
    },
    [],
  )

  useEffect(() => {
    let active = true
    void Promise.resolve().then(() => {
      if (active) {
        return refreshPoolAndBalances(cluster, connectedAddress)
      }
      return undefined
    })
    return () => {
      active = false
    }
  }, [cluster, connectedAddress, refreshPoolAndBalances])

  // Privacy invariant: ONLY resolve unknown public wallet mints (already seen by /api/wallet/balances).
  // NEVER send shielded note mints to /api/tokens/resolve or batch them with public wallet balances!
  // Common shielded mints render directly from bundled WELL_KNOWN_TOKENS with zero network request.
  const publicMintsToResolveKey = useMemo(() => {
    const needed = new Set<string>()
    for (const t of pubTokens) {
      if (!tokenMeta[t.mint]) needed.add(t.mint)
    }
    return Array.from(needed).sort().join(',')
  }, [pubTokens, tokenMeta])

  useEffect(() => {
    if (!publicMintsToResolveKey) return
    let active = true
    const mints = publicMintsToResolveKey.split(',').filter(Boolean)
    fetch('/api/tokens/resolve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ mints, cluster }),
    })
      .then((r) => (r.ok ? r.json() : null))
      .then(
        (
          data: {
            tokens?: Record<
              string,
              { symbol?: string; decimals?: number | null; tokenProgram?: string }
            >
          } | null,
        ) => {
          if (!active || !data?.tokens) return
          setTokenMeta((prev) => {
            let changed = false
            const next = { ...prev }
            for (const [m, info] of Object.entries(data.tokens ?? {})) {
              const dec = typeof info.decimals === 'number' ? info.decimals : prev[m]?.decimals ?? null
              if (dec === null) continue
              const sym = info.symbol?.trim() || shortHash(m, 4, 4)
              if (
                !prev[m] ||
                !prev[m]!.decimalsKnown ||
                prev[m]!.symbol !== sym ||
                prev[m]!.decimals !== dec ||
                prev[m]!.tokenProgram !== info.tokenProgram
              ) {
                next[m] = {
                  symbol: sym,
                  decimals: dec,
                  decimalsKnown: true,
                  tokenProgram: info.tokenProgram,
                }
                changed = true
              }
            }
            return changed ? next : prev
          })
        },
      )
      .catch(() => {})
    return () => {
      active = false
    }
  }, [publicMintsToResolveKey, cluster])

  const syncVault = useCallback(
    async (
      activeKeys: AudrenKeys,
      targetCluster: SolanaCluster,
      existingStore: CompactWalletStore | null,
      scope: string,
      options?: { birthdaySlot?: bigint; resetStore?: boolean; source?: UnlockSource },
    ) => {
      if (clusterRef.current !== targetCluster) return
      const activeSource = options?.source ?? unlockSourceRef.current
      if (activeSource === 'wallet' && connectedAddrRef.current !== scope) return
      const seq = ++syncSeqRef.current
      const startVaultEpoch = vaultEpochRef.current
      const isCurrent = () =>
        syncSeqRef.current === seq &&
        clusterRef.current === targetCluster &&
        vaultEpochRef.current === startVaultEpoch &&
        (activeSource !== 'wallet' || connectedAddrRef.current === scope)
      setSyncing(true)
      setErrorMsg(null)
      setSyncError(null)
      try {
        let curStore = options?.resetStore ? null : existingStore
        if (!curStore && !options?.resetStore) {
          curStore = await loadEncryptedCompactStore(activeKeys, targetCluster, 0, scope)
          if (!isCurrent()) return
        }
        if (!curStore) {
          curStore = new CompactWalletStore(0, options?.birthdaySlot ?? 0n)
        } else if (options?.birthdaySlot !== undefined && curStore.birthdaySlot === 0n) {
          curStore.birthdaySlot = options.birthdaySlot
        }

        const isMasterSubaccount = subaccountIndexRef.current === 0
        // Clamp birthdaySlot against target cluster's live slot captured BEFORE scanning so future
        // or cross-cluster slots (e.g. Devnet vs Mainnet) never skip valid memo pages.
        let preScanSlot = 0n
        try {
          const snapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
          if (!isCurrent()) return
          if (snapRes.ok) {
            const snapJson = (await snapRes.json()) as PoolApiSnapshot
            if (!isCurrent()) return
            if (snapJson.currentSlot && /^\d+$/.test(snapJson.currentSlot)) {
              preScanSlot = BigInt(snapJson.currentSlot)
            }
          }
        } catch {
          // Offline preview fallback: skip clamping when pool API is unreachable
        }
        if (!isCurrent()) return
        let effectiveBirthdaySlot =
          preScanSlot > 0n && curStore.birthdaySlot > preScanSlot ? 0n : curStore.birthdaySlot
        if (effectiveBirthdaySlot !== curStore.birthdaySlot) {
          curStore.birthdaySlot = effectiveBirthdaySlot
        }
        if (isMasterSubaccount) {
          setBirthdayByCluster((prev) => ({ ...prev, [targetCluster]: effectiveBirthdaySlot }))
        }

        const savedMintMeta = await loadEncryptedMintMeta(activeKeys, targetCluster, 0, scope)
        if (!isCurrent()) return
        if (Object.keys(savedMintMeta).length > 0) {
          setTokenMeta((prev) => {
            let changed = false
            const next = { ...prev }
            for (const [m, info] of Object.entries(savedMintMeta)) {
              if (WELL_KNOWN_TOKENS[m]) continue
              if (
                !prev[m] ||
                !prev[m]!.decimalsKnown ||
                prev[m]!.decimals !== info.decimals ||
                prev[m]!.tokenProgram !== info.tokenProgram
              ) {
                next[m] = {
                  symbol: prev[m]?.symbol ?? info.symbol,
                  decimals: info.decimals,
                  decimalsKnown: true,
                  tokenProgram: info.tokenProgram,
                }
                changed = true
              }
            }
            return changed ? next : prev
          })
        }
        setMintMetaHydratedScope(`${activeKeys.address}:${targetCluster}:${scope}`)

        const fvk = exportFullViewingKey(activeKeys)
        const fetcher = createWorkerBatchFetcher(targetCluster)
        let syncWarning: string | null = null
        let incompleteSync = false
        try {
          const syncRes = await syncCompactStoreWithRpc({
            store: curStore,
            fvk,
            fetchBatch: fetcher,
            birthdaySlot: effectiveBirthdaySlot,
          })
          if (!isCurrent()) return
          incompleteSync = Boolean(syncRes.incomplete)
          // For brand-new Master #0 wallets whose full initial scan confirms zero historical notes,
          // pin and persist the pre-scan on-chain slot as birthdaySlot so future rescans and
          // exported backups carry an accurate non-zero birthday slot without ever hiding
          // deposits confirmed during the scan or existing notes on a fresh browser.
          if (
            isMasterSubaccount &&
            !incompleteSync &&
            curStore.birthdaySlot === 0n &&
            curStore.notes.length === 0 &&
            preScanSlot > 0n
          ) {
            curStore.birthdaySlot = preScanSlot
            effectiveBirthdaySlot = preScanSlot
            setBirthdayByCluster((prev) => ({ ...prev, [targetCluster]: preScanSlot }))
          }
          await saveEncryptedCompactStore(activeKeys, targetCluster, 0, curStore, scope)
        } catch (syncErr) {
          if (!isCurrent()) return
          syncWarning = formatUserActionError(syncErr)
        }
        if (!isCurrent()) return

        const unspent = curStore.unspentNotes()
        const everyNote = [...curStore.notes]
        setStore(curStore)
        setUnspentNotes(unspent)
        setAllNotes(everyNote)
        setSyncIncomplete(incompleteSync)
        if (unspent.length > 0) {
          const mints = Array.from(new Set(unspent.map((n) => base58Encode(n.mint))))
          const pendingReq = paymentRequestRef.current
          if (pendingReq?.mint && !mints.includes(pendingReq.mint)) {
            // Safety guard: never leave a foreign-token requested amount filled when falling back to SOL / another token
            const reqMeta = WELL_KNOWN_TOKENS[pendingReq.mint]
            const reqSym = reqMeta?.symbol ?? shortHash(pendingReq.mint, 6, 4)
            const amtDesc =
              pendingReq.amountBase !== undefined
                ? reqMeta
                  ? `${formatUnitsExact(pendingReq.amountBase, reqMeta.decimals)} ${reqSym}`
                  : `${pendingReq.amountBase.toString()} raw units of ${reqSym}`
                : reqSym
            const fallbackSym = WELL_KNOWN_TOKENS[mints[0]!]?.symbol ?? shortHash(mints[0]!, 6, 4)
            setSendAmount('')
            setPaymentRequestBanner({
              ...pendingReq,
              warning: `This payment request asks for ${amtDesc}, which is not in your shielded vault yet. Amount was cleared so you do not send ${fallbackSym} by mistake. Shield ${reqSym} first or dismiss this request.`,
            })
          }
          setSelectedMintStr((prev) => (mints.includes(prev) ? prev : mints[0]!))
          setManualNoteKey((prev) => (prev && unspent.some((n) => noteKey(n) === prev) ? prev : ''))
        } else {
          setManualNoteKey('')
        }
        if (everyNote.length > 0) {
          setComplianceNoteKey((prev) =>
            prev && everyNote.some((n) => noteKey(n) === prev) ? prev : noteKey(everyNote[0]!),
          )
        } else {
          setComplianceNoteKey('')
        }
        if (syncWarning) {
          setSyncError(syncWarning)
          setStatusMsg(null)
        } else if (incompleteSync) {
          setSyncError(null)
          setStatusMsg(
            `Partial sync (${unspent.length} unspent shielded ${unspent.length === 1 ? 'note' : 'notes'} loaded on ${targetCluster}). Click Sync RPC to finish scanning remaining pages.`,
          )
        } else {
          setSyncError(null)
          const slotNote =
            effectiveBirthdaySlot > 0n ? ` · birthday slot #${effectiveBirthdaySlot.toString()}` : ''
          setStatusMsg(
            `Synced ${unspent.length} unspent shielded ${unspent.length === 1 ? 'note' : 'notes'} on ${targetCluster}${slotNote}`,
          )
        }
      } finally {
        if (syncSeqRef.current === seq) {
          setSyncing(false)
        }
      }
    },
    [],
  )

  const handleClusterSwitch = (nextCluster: SolanaCluster) => {
    if (busy || connecting) return
    if (nextCluster === cluster) return
    clusterRef.current = nextCluster
    sessionEpochRef.current += 1
    vaultEpochRef.current += 1
    syncSeqRef.current += 1
    poolSeqRef.current += 1
    setSyncing(false)
    setPoolInfo(null)
    setPendingGatewayPrompt(null)
    stripGatewayQueryParam()
    setCluster(nextCluster)
    setStore(null)
    setMintMetaHydratedScope(null)
    setTokenMeta(INITIAL_TOKEN_META)
    tokenMetaRef.current = INITIAL_TOKEN_META
    setUnspentNotes([])
    setAllNotes([])
    setShowSessionSecret(false)
    setRevealedSessionKeyBase58(null)
    setGatewayHoldingsPolicy(null)
    setGatewayConfigError(null)
    setGatewayInfoError(null)
    relayInfoErrorCacheRef.current = null
    setShowInvoiceComposer(false)
    setInvoiceTokenKind('SOL')
    setInvoiceCustomMint('')
    setInvoiceAmountText('')
    setInvoiceMemoText('')
    setManualNoteKey('')
    setComplianceNoteKey('')
    setBackupStatus(null)
    setErrorMsg(null)
    setSyncError(null)
    setStatusMsg(null)
    resetTransientActionState()
    const nextDefaultRelay = nextCluster === 'devnet' ? defaultDevnetRelay : defaultMainnetRelay
    const nextEffectiveRelay = customRelayByCluster[nextCluster] ?? nextDefaultRelay
    const prevOrigin = getUrlOriginSafe(relayUrl)
    const nextOrigin = getUrlOriginSafe(nextEffectiveRelay)
    setRelayDraft(nextEffectiveRelay)
    if (prevOrigin !== nextOrigin) {
      clearGatewayAuthState()
    } else {
      // Discard any unsaved cross-origin draft credentials and clear cluster-bound Mode 3 holdings proof
      setGatewayAuthModeDraft(gatewayAuthMode)
      setGatewayAuthTokenDraft(gatewayAuthToken)
      clearGatewayAuthState({ holdingsOnly: true })
    }
    setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
    setSwapOutMint(nextCluster === 'devnet' ? USDC_DEVNET_MINT : USDC_MAINNET_MINT)
    pubSolLamportsRef.current = 0n
    pubTokensRef.current = []
    pubBalancesLoadedRef.current = false
    pubTokensPartialRef.current = false
    setPubSolLamports(0n)
    setPubTokens([])
    setDepositSource(DEPOSIT_NATIVE_SOL)
    if (unlockSourceRef.current === 'wallet') {
      lockWalletVaultState(
        `Switched to ${nextCluster === 'mainnet' ? 'Mainnet' : 'Devnet'}. Unlock your vault again: Mainnet and Devnet derive separate private addresses for safety.`,
      )
    } else if (keys) {
      // Never carry the previous cluster's birthdaySlot across clusters (e.g. Devnet -> Mainnet),
      // and never apply subaccount #0's birthdaySlot when viewing a derived subaccount (#1+).
      const nextClusterBirthday = subaccountIndexRef.current === 0 ? birthdayByCluster[nextCluster] : 0n
      const nextScope = unlockSourceRef.current === 'watch' ? 'watch' : 'local'
      void syncVault(keys, nextCluster, null, nextScope, {
        birthdaySlot: nextClusterBirthday,
        source: unlockSourceRef.current,
      })
    }
  }

  const handleConnectWallet = async (wallet: DiscoveredSolanaWallet) => {
    if (busy || connecting) return
    walletReconnectEpochRef.current += 1
    connectingRef.current = true
    setConnecting(true)
    setErrorMsg(null)
    try {
      const conn = await connectSolanaWallet(wallet)
      const prevAddr = connectedAddrRef.current
      const addrChanged = prevAddr !== conn.address
      sessionEpochRef.current += 1
      if (addrChanged) {
        poolSeqRef.current += 1
        resetTransientActionState()
        pubSolLamportsRef.current = 0n
        pubTokensRef.current = []
        pubBalancesLoadedRef.current = false
        pubTokensPartialRef.current = false
        setPubSolLamports(0n)
        setPubTokens([])
        setDepositSource(DEPOSIT_NATIVE_SOL)
        if (unlockSourceRef.current === 'wallet') {
          syncSeqRef.current += 1
          setSyncing(false)
          lockWalletVaultState('Wallet account changed. Unlock vault for the active account.')
          setWithdrawRecipient((prev) => (prev === prevAddr ? '' : prev))
        } else {
          setWithdrawRecipient((prev) => (prev === prevAddr ? '' : prev))
          if (prevAddr !== null) {
            if (unlockSourceRef.current === 'backup') {
              setStatusMsg('Connected Solana wallet changed. Your restored shielded vault remains unlocked.')
            } else if (unlockSourceRef.current === 'local') {
              setStatusMsg('Connected Solana wallet changed. Your standalone local vault remains unlocked.')
            } else if (unlockSourceRef.current === 'watch') {
              setStatusMsg('Connected Solana wallet changed. Your watch-only session remains active.')
            } else if (unlockSourceRef.current === null) {
              clearGatewayAuthState()
            }
          }
        }
      }
      connectedAddrRef.current = conn.address
      setConnected(conn)
      setShowReconnectPicker(false)
      try {
        window.localStorage.setItem('audren_last_wallet_name_v1', conn.name)
        silentReconnectWalletRef.current = conn.name
      } catch {
        // Ignore storage unavailability
      }
    } catch (err) {
      setErrorMsg(formatUserActionError(err))
    } finally {
      setConnecting(false)
    }
  }

  const handleDisconnect = async () => {
    if (busy || connecting) return
    const activeConnected = connected
    setBusy(true)
    sessionEpochRef.current += 1
    if (unlockSourceRef.current === 'wallet') {
      syncSeqRef.current += 1
      setSyncing(false)
    }
    if (connectedAddrRef.current !== null) {
      poolSeqRef.current += 1
    }
    try {
      if (activeConnected) {
        await disconnectSolanaWallet(activeConnected)
      }
      sessionEpochRef.current += 1
      if (unlockSourceRef.current === 'wallet') {
        syncSeqRef.current += 1
        setSyncing(false)
      }
      if (connectedAddrRef.current !== null) {
        poolSeqRef.current += 1
      }
      resetTransientActionState()
      walletReconnectEpochRef.current += 1
      const prevAddr = connectedAddrRef.current ?? activeConnected?.address ?? null
      connectedAddrRef.current = null
      setConnected(null)
      try {
        window.localStorage.removeItem('audren_last_wallet_name_v1')
      } catch {
        // Ignore storage unavailability
      }
      pubSolLamportsRef.current = 0n
      pubTokensRef.current = []
      pubBalancesLoadedRef.current = false
      pubTokensPartialRef.current = false
      setPubSolLamports(0n)
      setPubTokens([])
      setDepositSource(DEPOSIT_NATIVE_SOL)
      setWithdrawRecipient((r) => (prevAddr && r === prevAddr ? '' : r))
      if (unlockSourceRef.current === 'wallet') {
        lockWalletVaultState(null)
      } else if (unlockSourceRef.current === 'backup') {
        setErrorMsg(null)
        setStatusMsg('Solana wallet disconnected. Your restored shielded vault remains unlocked.')
      } else if (unlockSourceRef.current === 'local') {
        setErrorMsg(null)
        setStatusMsg('Solana wallet disconnected. Your standalone local vault remains unlocked.')
      } else if (unlockSourceRef.current === 'watch') {
        setErrorMsg(null)
        setStatusMsg('Solana wallet disconnected. Your watch-only session remains open.')
      } else {
        clearGatewayAuthState()
        setErrorMsg(null)
        setStatusMsg(null)
      }
    } finally {
      setBusy(false)
    }
  }

  const unlockFromSeed = useCallback(
    async (
      seed: Uint8Array,
      targetCluster: SolanaCluster,
      source: UnlockSource,
      scope: string,
      options?: { birthdaySlot?: bigint; resetStore?: boolean },
    ): Promise<number | null> => {
      if (clusterRef.current !== targetCluster) return null
      if (source === 'wallet' && connectedAddrRef.current !== scope) return null
      sessionEpochRef.current += 1
      const unlockedVaultEpoch = ++vaultEpochRef.current
      maxSendSeqRef.current += 1
      maxWithdrawSeqRef.current += 1
      maxSwapSeqRef.current += 1
      maxKaminoSeqRef.current += 1
      verifyReceiptSeqRef.current += 1
      setQuotingMaxSend(false)
      setQuotingMaxWithdraw(false)
      setQuotingMaxSwap(false)
      setQuotingMaxKamino(false)
      setVerifyingReceipt(false)
      setBackupStatus(null)
      setMintMetaHydratedScope(null)
      setTokenMeta(INITIAL_TOKEN_META)
      tokenMetaRef.current = INITIAL_TOKEN_META
      const derived = deriveKeysFromSeed(seed)
      if (keysRef.current && keysRef.current.address !== derived.address) {
        // Switching to a different shielded vault identity: scrub previous gateway credentials & Mode 3 proof
        clearGatewayAuthState()
      }
      if (seedBytesRef.current && seedBytesRef.current !== seed) {
        seedBytesRef.current.fill(0)
      }
      if (keysRef.current && keysRef.current !== derived) {
        keysRef.current.spendSkBytes.fill(0)
        keysRef.current.nkBytes.fill(0)
        keysRef.current.viewSk.fill(0)
      }
      seedBytesRef.current = seed
      keysRef.current = derived
      unlockSourceRef.current = source
      setSeedBytes(seed)
      subaccountIndexRef.current = 0
      setSubaccountIndex(0)
      setKeys(derived)
      setUnlockSource(source)
      setErrorMsg(null)
      setStatusMsg(null)
      setLastReceipt(null)
      setEphemeralBackedUp(source !== 'local')
      setEphemeralSeedRevealed(false)
      setEphemeralBackupCheckbox(false)
      setEphemeralSeedConfirmInput('')
      setEphemeralBackupDownloaded(false)
      setSyncIncomplete(false)
      await syncVault(derived, targetCluster, null, scope, { ...options, source })
      return vaultEpochRef.current === unlockedVaultEpoch &&
        clusterRef.current === targetCluster &&
        (source !== 'wallet' || connectedAddrRef.current === scope)
        ? unlockedVaultEpoch
        : null
    },
    [syncVault, clearGatewayAuthState],
  )

  const handleSwitchSubaccount = async (nextIndex: number) => {
    if (!seedBytes || busy || syncing || connecting || isWatchOnly || nextIndex === subaccountIndex) return
    const targetCluster = cluster
    const scope = unlockSource === 'wallet' && connected ? connected.address : 'local'
    sessionEpochRef.current += 1
    vaultEpochRef.current += 1
    resetTransientActionState()
    const derived = deriveSubaccountKeys(seedBytes, nextIndex)
    if (keysRef.current && keysRef.current !== derived) {
      keysRef.current.spendSkBytes.fill(0)
      keysRef.current.nkBytes.fill(0)
      keysRef.current.viewSk.fill(0)
    }
    keysRef.current = derived
    subaccountIndexRef.current = nextIndex
    setSubaccountIndex(nextIndex)
    setKeys(derived)
    setStore(null)
    setUnspentNotes([])
    setAllNotes([])
    setSyncIncomplete(false)
    setLastReceipt(null)
    clearGatewayAuthState()
    await syncVault(derived, targetCluster, null, scope, { source: unlockSource })
  }

  const handleUnlockWatchOnlyFvk = async () => {
    if (busy || connecting) return
    setErrorMsg(null)
    const raw = watchFvkInput.trim()
    if (!raw) {
      setErrorMsg('Paste a Mode 2 FullViewingKey JSON (spendPk, nk, viewSk, viewPk).')
      return
    }
    let parsed: Record<string, unknown>
    try {
      const json = JSON.parse(raw) as unknown
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        throw new Error('FullViewingKey must be a JSON object.')
      }
      parsed = json as Record<string, unknown>
    } catch {
      setErrorMsg('Invalid JSON. Paste a Mode 2 FullViewingKey JSON exported from an Audren vault.')
      return
    }
    try {
      const spendPkHex = String(parsed.spendPk ?? '').trim()
      const nkHex = String(parsed.nk ?? '').trim()
      const viewSkHex = String(parsed.viewSk ?? '').trim()
      const viewPkHex = String(parsed.viewPk ?? '').trim()
      if (
        !STRICT_HEX_64_RE.test(spendPkHex) ||
        !STRICT_HEX_64_RE.test(nkHex) ||
        !STRICT_HEX_64_RE.test(viewSkHex) ||
        !STRICT_HEX_64_RE.test(viewPkHex)
      ) {
        throw new Error('FullViewingKey must include 64-char hex spendPk, nk, viewSk, and viewPk.')
      }
      const spendPkBytes = fromHex(spendPkHex)
      const nkBytes = fromHex(nkHex)
      const viewSk = fromHex(viewSkHex)
      const viewPk = fromHex(viewPkHex)
      const derivedViewPk = x25519.getPublicKey(viewSk)
      if (!bytesEqual(derivedViewPk, viewPk)) {
        throw new Error('Invalid FullViewingKey: viewSk does not derive the provided viewPk.')
      }
      const spendPk = frFromBeBytesStrict(spendPkBytes)
      validateNk(nkBytes)
      const nk = frFromBeBytesStrict(nkBytes)
      const address = formatAudrenAddress(spendPkBytes, viewPk)
      const watchKeys: AudrenKeys = {
        spendSk: 0n,
        spendSkBytes: new Uint8Array(32),
        spendPk,
        spendPkBytes,
        nk,
        nkBytes,
        viewSk,
        viewPk,
        address,
      }
      const birthdayRaw = restoreBirthdayInput.trim()
      const birthdaySlot = /^\d+$/.test(birthdayRaw) ? BigInt(birthdayRaw) : 0n
      setBusy(true)
      sessionEpochRef.current += 1
      vaultEpochRef.current += 1
      resetTransientActionState()
      if (seedBytesRef.current) {
        seedBytesRef.current.fill(0)
        seedBytesRef.current = null
      }
      if (keysRef.current) {
        keysRef.current.spendSkBytes.fill(0)
        keysRef.current.nkBytes.fill(0)
        keysRef.current.viewSk.fill(0)
      }
      keysRef.current = watchKeys
      unlockSourceRef.current = 'watch'
      setSeedBytes(null)
      subaccountIndexRef.current = 0
      setSubaccountIndex(0)
      setKeys(watchKeys)
      setUnlockSource('watch')
      setErrorMsg(null)
      setStatusMsg(null)
      setEphemeralBackedUp(true)
      setWatchFvkInput('')
      setTab('compliance')
      await syncVault(watchKeys, cluster, null, 'watch', {
        birthdaySlot,
        source: 'watch',
      })
    } catch (err) {
      setErrorMsg(formatUserActionError(err))
    } finally {
      setBusy(false)
    }
  }

  const handleAttachGatewayHoldingsProof = useCallback(
    (rawHeader: string) => {
      try {
        const normalized = normalizeGatewayHoldingsProof(rawHeader)
        const origin = getUrlOriginSafe(relayUrl)
        if (!origin) return
        const nextMode = gatewayAuthRef.current.origin === origin ? gatewayAuthRef.current.mode : 'none'
        const nextTok = gatewayAuthRef.current.origin === origin ? gatewayAuthRef.current.token : ''
        const hasValidAuth = nextMode !== 'none' && Boolean(nextTok.trim())
        const commitMode = hasValidAuth ? nextMode : 'none'
        const commitTok = hasValidAuth ? nextTok : ''
        gatewayAuthRef.current = {
          mode: commitMode,
          token: commitTok,
          holdingsProof: normalized,
          origin,
        }
        setGatewayAuthMode(commitMode)
        setGatewayAuthToken(commitTok)
        setGatewayHoldingsProof(normalized)
        setGatewayAuthModeDraft(commitMode)
        setGatewayAuthTokenDraft(commitTok)
        setGatewayHoldingsProofDraft(normalized)
        setGatewayAuthDraftDirty(false)
        if (hasValidAuth) {
          safeStorageSet('session', GATEWAY_AUTH_MODE_SESSION_KEY, commitMode)
          safeStorageSet('session', GATEWAY_AUTH_TOKEN_SESSION_KEY, commitTok)
        } else {
          safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
          safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
        }
        safeStorageSet('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY, origin)
        safeStorageSet('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY, normalized)
        relayInfoCacheRef.current = null
        setGatewayAuthEpoch((v) => v + 1)
        setStatusMsg('Attached Mode 3 VIP holdings proof to active Gateway for this session.')
      } catch (err) {
        setErrorMsg(formatUserActionError(err))
      }
    },
    [relayUrl],
  )

  const handleUnlockWithWalletSignature = async () => {
    if (!connected || busy || connecting) return
    const targetCluster = cluster
    const targetWallet = connected.address
    const startSession = sessionEpochRef.current
    setBusy(true)
    setErrorMsg(null)
    let sig: Uint8Array | null = null
    let sigVerify: Uint8Array | null = null
    let bufView: Uint8Array | null = null
    let digest: Uint8Array | null = null
    let transferredToVault = false
    try {
      const msg = `Audren Vault Key Derivation\nCluster: ${targetCluster}\nWallet: ${targetWallet}`
      sig = await signUtf8MessageWithWallet(connected, msg)
      if (
        clusterRef.current !== targetCluster ||
        connectedAddrRef.current !== targetWallet ||
        sessionEpochRef.current !== startSession
      ) {
        return
      }
      // First-unlock determinism check: verify the connected wallet returns identical Ed25519
      // signatures for the exact same message before deriving a vault seed from it.
      const detFlagKey = await hashedLocalFlagKey(
        'sig_det',
        targetCluster,
        `${connected.name}:${targetWallet}`,
      )
      let alreadyVerifiedDet = verifiedDetKeysRef.current.has(detFlagKey)
      if (!alreadyVerifiedDet && typeof window !== 'undefined') {
        try {
          alreadyVerifiedDet = window.localStorage.getItem(detFlagKey) === '1'
        } catch {
          alreadyVerifiedDet = false
        }
      }
      if (!alreadyVerifiedDet) {
        setStatusMsg(
          `First-time check: approve the identical signature prompt in ${connected.name} once more to confirm deterministic key derivation.`,
        )
        try {
          sigVerify = await signUtf8MessageWithWallet(connected, msg)
          if (
            clusterRef.current !== targetCluster ||
            connectedAddrRef.current !== targetWallet ||
            sessionEpochRef.current !== startSession
          ) {
            return
          }
          if (!bytesEqual(sig, sigVerify)) {
            throw new Error(
              `${connected.name} produced two different signatures for the exact same message (non-deterministic signing). Do not use wallet-signature derivation with this wallet; use "Create local vault (no wallet)" and download an encrypted backup file instead so your funds stay recoverable.`,
            )
          }
          verifiedDetKeysRef.current.add(detFlagKey)
          if (typeof window !== 'undefined') {
            try {
              window.localStorage.setItem(detFlagKey, '1')
            } catch {
              // Non-fatal if storage is unavailable; in-session verification remains active
            }
          }
          setWalletDetVerifiedFor(`${targetCluster}:${connected.name}:${targetWallet}`)
        } finally {
          if (
            clusterRef.current === targetCluster &&
            connectedAddrRef.current === targetWallet &&
            sessionEpochRef.current === startSession
          ) {
            setStatusMsg(null)
          }
        }
      }
      const buf = new ArrayBuffer(sig.byteLength)
      bufView = new Uint8Array(buf)
      bufView.set(sig)
      digest = new Uint8Array(await crypto.subtle.digest('SHA-256', buf))
      if (
        clusterRef.current !== targetCluster ||
        connectedAddrRef.current !== targetWallet ||
        sessionEpochRef.current !== startSession
      ) {
        return
      }
      setBirthdayByCluster({ devnet: 0n, mainnet: 0n })
      setWalletBackupNudgeDismissed(false)
      const unlockedEpoch = await unlockFromSeed(digest, targetCluster, 'wallet', targetWallet)
      transferredToVault = unlockedEpoch !== null
    } catch (err) {
      if (
        clusterRef.current === targetCluster &&
        connectedAddrRef.current === targetWallet &&
        sessionEpochRef.current === startSession
      ) {
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      sig?.fill(0)
      sigVerify?.fill(0)
      bufView?.fill(0)
      if (!transferredToVault) {
        digest?.fill(0)
      }
      setBusy(false)
    }
  }

  const handleCreateLocalVault = async () => {
    if (busy || connecting) return
    const targetCluster = cluster
    setBusy(true)
    setErrorMsg(null)
    let freshSeed: Uint8Array | null = null
    let transferredToVault = false
    try {
      // Capture current cluster slot as birthdaySlot so brand-new ephemeral vaults skip old closed pages
      let capturedBirthday = poolInfo?.currentSlot ?? 0n
      if (capturedBirthday === 0n) {
        try {
          const snap = (await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`).then((r) =>
            r.json(),
          )) as PoolApiSnapshot
          if (snap.currentSlot && /^\d+$/.test(snap.currentSlot)) {
            capturedBirthday = BigInt(snap.currentSlot)
          }
        } catch {
          // Offline preview fallback: birthdaySlot stays 0n
        }
      }
      if (clusterRef.current !== targetCluster) return
      freshSeed = crypto.getRandomValues(new Uint8Array(32))
      setBirthdayByCluster({
        devnet: targetCluster === 'devnet' ? capturedBirthday : 0n,
        mainnet: targetCluster === 'mainnet' ? capturedBirthday : 0n,
      })
      const unlockedEpoch = await unlockFromSeed(freshSeed, targetCluster, 'local', 'local', {
        birthdaySlot: capturedBirthday,
        resetStore: true,
      })
      transferredToVault = unlockedEpoch !== null
      if (unlockedEpoch === null) return
      setStatusMsg(
        capturedBirthday > 0n
          ? `Standalone local vault (no wallet) created at birthday slot #${capturedBirthday.toString()}. Download an encrypted backup file before depositing or closing this tab.`
          : 'Standalone local vault (no wallet) created. Download an encrypted backup file before depositing or closing this tab.',
      )
    } catch (err) {
      if (clusterRef.current === targetCluster) {
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      if (!transferredToVault) {
        freshSeed?.fill(0)
      }
      setBusy(false)
    }
  }

  const handleRestoreFromHexSeed = async () => {
    if (busy || connecting) return
    const trimmedHex = restoreSeedInput.trim()
    if (!STRICT_HEX_64_RE.test(trimmedHex)) {
      setErrorMsg('Recovery seed must be exactly 64 hexadecimal characters (32 bytes)')
      return
    }
    const overrideTrimmed = restoreBirthdayInput.trim()
    let effectiveBirthday = 0n
    if (overrideTrimmed.length > 0) {
      if (!/^\d+$/.test(overrideTrimmed)) {
        setErrorMsg('Birthday slot override must be a non-negative integer')
        return
      }
      effectiveBirthday = BigInt(overrideTrimmed)
    }
    const targetCluster = cluster
    setBusy(true)
    setErrorMsg(null)
    setBackupStatus(null)
    let restoredSeed: Uint8Array | null = null
    let transferredToVault = false
    try {
      restoredSeed = fromHex(trimmedHex)
      setRestoreSeedInput('')
      setRestoreBirthdayInput('')
      setBirthdayByCluster((prev) => ({
        ...prev,
        [targetCluster]: effectiveBirthday,
      }))
      const unlockedEpoch = await unlockFromSeed(restoredSeed, targetCluster, 'backup', 'local', {
        birthdaySlot: effectiveBirthday,
        resetStore: true,
      })
      if (unlockedEpoch === null) return
      transferredToVault = true
      setStatusMsg(
        effectiveBirthday > 0n
          ? `Restored Audren vault from 64-hex seed on ${targetCluster} (birthday slot #${effectiveBirthday.toString()}).`
          : `Restored Audren vault from 64-hex seed on ${targetCluster}.`,
      )
    } catch (err) {
      if (clusterRef.current === targetCluster) {
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      if (!transferredToVault) {
        restoredSeed?.fill(0)
      }
      setBusy(false)
    }
  }

  // Aggregated shielded token balances (primary outcome-first view)
  const totalShieldedByMint = useMemo(() => {
    const map = new Map<string, { total: bigint; count: number }>()
    for (const n of unspentNotes) {
      const m = base58Encode(n.mint)
      const prev = map.get(m)
      map.set(m, { total: (prev?.total ?? 0n) + n.amount, count: (prev?.count ?? 0) + 1 })
    }
    return Array.from(map.entries())
  }, [unspentNotes])

  const activeMintStr = useMemo(() => {
    if (totalShieldedByMint.some(([m]) => m === selectedMintStr)) return selectedMintStr
    return totalShieldedByMint[0]?.[0] ?? WSOL_MINT
  }, [totalShieldedByMint, selectedMintStr])

  useEffect(() => {
    activeMintRef.current = activeMintStr
  }, [activeMintStr])

  const activeMintNotes = useMemo(
    () => unspentNotes.filter((n) => base58Encode(n.mint) === activeMintStr),
    [unspentNotes, activeMintStr],
  )

  const activeMintNotesDesc = useMemo(
    () => [...activeMintNotes].sort((a, b) => (a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : 0)),
    [activeMintNotes],
  )

  const activeMintTotal = useMemo(
    () => activeMintNotes.reduce((s, n) => s + n.amount, 0n),
    [activeMintNotes],
  )

  const manualPreferredNote = useMemo(() => {
    if (!manualNoteKey) return null
    return activeMintNotes.find((n) => noteKey(n) === manualNoteKey) ?? null
  }, [manualNoteKey, activeMintNotes])

  const activeMintMeta = useMemo(() => getTokenMeta(activeMintStr), [getTokenMeta, activeMintStr])
  const activeMintDecimals = activeMintMeta.decimals

  const swapOutMeta = useMemo(() => getTokenMeta(swapOutMint), [getTokenMeta, swapOutMint])

  const complianceNote = useMemo(() => {
    return allNotes.find((n) => noteKey(n) === complianceNoteKey) ?? allNotes[0] ?? null
  }, [complianceNoteKey, allNotes])

  const maxSpendableNotePair = useMemo(() => {
    if (activeMintNotesDesc.length === 0) return 0n
    if (activeMintNotesDesc.length >= 2) {
      return activeMintNotesDesc[0]!.amount + activeMintNotesDesc[1]!.amount
    }
    return activeMintNotesDesc[0]!.amount
  }, [activeMintNotesDesc])

  // Inline BIP-350 Bech32m checksum validation for Send recipient
  const sendRecipientCheck = useMemo(() => {
    const trimmed = sendRecipient.trim()
    if (!trimmed) return { valid: false, error: null as string | null }
    try {
      parseAudrenAddress(trimmed)
      return { valid: true, error: null as string | null }
    } catch (err) {
      return { valid: false, error: formatAudrenAddressError(trimmed, err) }
    }
  }, [sendRecipient])

  // Fee-independent input note selection used for live fee quotes (prevents feePreview feedback loops!)
  const stableLaneCounts = poolInfo?.stableLaneCounts ?? null
  const sendInputNotesBase = useMemo(() => {
    if (activeMintNotes.length === 0) return null
    const amt = parseUnits(sendAmount, activeMintDecimals) ?? 0n
    return selectInputNotesForMint(activeMintNotes, amt, {
      economyMode,
      preferredNote: manualPreferredNote,
      stableLaneCounts,
    })
  }, [activeMintNotes, sendAmount, activeMintDecimals, economyMode, manualPreferredNote, stableLaneCounts])

  const withdrawInputNotesBase = useMemo(() => {
    if (activeMintNotes.length === 0) return null
    const amt = parseUnits(withdrawAmount, activeMintDecimals) ?? 0n
    return selectInputNotesForMint(activeMintNotes, amt, {
      economyMode,
      preferredNote: manualPreferredNote,
      stableLaneCounts,
    })
  }, [activeMintNotes, withdrawAmount, activeMintDecimals, economyMode, manualPreferredNote, stableLaneCounts])

  const knownSelfRecipientHasAta =
    Boolean(connectedAddress) &&
    withdrawRecipient.trim() === connectedAddress &&
    pubTokens.some((t) => t.mint === activeMintStr)
  const effectiveRelayedMissingAta =
    useRelayer &&
    !(activeMintStr === WSOL_MINT && unwrapWsol) &&
    !knownSelfRecipientHasAta &&
    recipientNeedsAta
      ? 1
      : 0
  const currentSendFeeScope = `${cluster}|${relayUrl}|${gatewayAuthEpoch}|${activeMintStr}`
  const currentWithdrawFeeScope = `${cluster}|${relayUrl}|${gatewayAuthEpoch}|${activeMintStr}|${withdrawAmount.trim()}|${unwrapWsol}|${effectiveRelayedMissingAta}|${economyMode}`
  const activeSendFeePreview =
    useRelayer && sendFeePreview && sendFeePreview.scope === currentSendFeeScope
      ? sendFeePreview
      : null
  const activeWithdrawFeePreview =
    useRelayer && withdrawFeePreview && withdrawFeePreview.scope === currentWithdrawFeeScope
      ? withdrawFeePreview
      : null

  const plannedSendNotes = useMemo(() => {
    if (activeMintNotes.length === 0) return null
    const amt = parseUnits(sendAmount, activeMintDecimals) ?? 0n
    const fee = activeSendFeePreview ? activeSendFeePreview.relayerFee : 0n
    return (
      selectInputNotesForMint(activeMintNotes, amt + fee, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      }) ?? sendInputNotesBase
    )
  }, [
    activeMintNotes,
    sendAmount,
    activeMintDecimals,
    activeSendFeePreview,
    economyMode,
    manualPreferredNote,
    stableLaneCounts,
    sendInputNotesBase,
  ])

  const plannedWithdrawNotes = useMemo(() => {
    if (activeMintNotes.length === 0) return null
    const amt = parseUnits(withdrawAmount, activeMintDecimals) ?? 0n
    const fee = activeWithdrawFeePreview ? activeWithdrawFeePreview.relayerFee : 0n
    return (
      selectInputNotesForMint(activeMintNotes, amt + fee, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      }) ?? withdrawInputNotesBase
    )
  }, [
    activeMintNotes,
    withdrawAmount,
    activeMintDecimals,
    activeWithdrawFeePreview,
    economyMode,
    manualPreferredNote,
    stableLaneCounts,
    withdrawInputNotesBase,
  ])

  const plannedSwapNotes = useMemo(() => {
    if (activeMintNotes.length === 0) return null
    const amt = parseUnits(swapAmount, activeMintDecimals) ?? 0n
    return selectInputNotesForMint(activeMintNotes, amt, {
      economyMode,
      preferredNote: manualPreferredNote,
      stableLaneCounts,
    })
  }, [activeMintNotes, swapAmount, activeMintDecimals, economyMode, manualPreferredNote, stableLaneCounts])

  const currentSwapQuoteKey = `${cluster}|${swapProviderChoice}|${swapEscrowShard ?? ''}|${useRelayer}|${useRelayer ? relayUrl : ''}|${useRelayer ? gatewayAuthEpoch : 0}|${activeMintStr}|${activeMintDecimals}|${swapOutMint}|${swapAmount}|${swapSlippageBps}|${swapFeeOnOutput}`

  // Detect when user entered an amount covered by total shielded balance but requiring >2 notes
  const needsBatchConsolidation = useMemo(() => {
    if (activeMintNotes.length < 3) return false
    const rawStr = tab === 'send' ? sendAmount : tab === 'withdraw' ? withdrawAmount : tab === 'swap' ? swapAmount : ''
    const req = parseUnits(rawStr, activeMintDecimals)
    if (!req || req <= 0n) return false
    const fee =
      tab === 'send' && activeSendFeePreview
        ? activeSendFeePreview.relayerFee
        : tab === 'withdraw' && activeWithdrawFeePreview
          ? activeWithdrawFeePreview.relayerFee
          : tab === 'swap' &&
              useRelayer &&
              !swapFeeOnOutput &&
              swapFeePreview &&
              swapFeePreview.quoteKey === currentSwapQuoteKey &&
              !swapFeePreview.feeOnOutput
            ? swapFeePreview.relayerFee
            : 0n
    const totalReq = req + fee
    return totalReq > maxSpendableNotePair && totalReq <= activeMintTotal
  }, [
    activeMintNotes.length,
    tab,
    sendAmount,
    withdrawAmount,
    swapAmount,
    activeMintDecimals,
    activeSendFeePreview,
    activeWithdrawFeePreview,
    useRelayer,
    swapFeeOnOutput,
    swapFeePreview,
    currentSwapQuoteKey,
    maxSpendableNotePair,
    activeMintTotal,
  ])

  useEffect(() => {
    if (tab !== 'swap' || cluster !== 'mainnet' || swapAggregators.length > 0) return
    let active = true
    void fetch('/api/swap/aggregators')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { aggregators?: Array<{ id: string; name: string; enabled: boolean; configured: boolean }> } | null) => {
        if (active && Array.isArray(data?.aggregators)) {
          setSwapAggregators(data.aggregators)
        }
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [tab, cluster, swapAggregators.length])

  const slippageDraftSynced = swapSlippageInput.trim() === String(swapSlippageBps)
  const swapQuoteMatches = Boolean(
    slippageDraftSynced &&
      swapQuoteRaw &&
      swapQuoteOut &&
      swapQuoteKey === currentSwapQuoteKey &&
      !swapQuoteLoading,
  )

  const fetchSwapQuote = useCallback(
    async (
      inMint: string,
      inDecimals: number,
      outMint: string,
      amountStr: string,
      slippage: number,
      targetCluster: SolanaCluster,
      activeRelay: string,
      relayed: boolean,
      shardId: number,
      feeOnOutput: boolean,
      providerChoice: 'auto' | SwapAggregatorId,
      quoteKey: string,
    ) => {
      swapQuoteAbortRef.current?.abort()
      const seq = ++swapQuoteSeqRef.current
      if (targetCluster !== 'mainnet') {
        clearSwapQuoteState()
        return
      }
      if (!isValidSolanaPubkey(outMint)) {
        clearSwapQuoteState()
        return
      }
      const rawAmt = parseUnits(amountStr, inDecimals)
      if (!rawAmt || rawAmt <= 0n || inMint === outMint) {
        clearSwapQuoteState()
        return
      }
      const safeSlippage = clampSlippageBps(slippage)
      const controller = new AbortController()
      swapQuoteAbortRef.current = controller
      setSwapQuoteLoading(true)
      try {
        // Audren Gateway v1 decouples DEX routing from the fee-payer gateway: both relayed and
        // direct swaps fetch the route via `/api/swap/quote` (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute,
        // or 'auto' best-price racing via AudrenSwapRouter), then relayed swaps price fees
        // natively against the selected Gateway (`GET /v1/fee-quote?op=exec_escrow`).
        const res = await fetch('/api/swap/quote', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            cluster: targetCluster,
            provider: providerChoice,
            poolId: 0,
            shardId,
            inputMint: inMint,
            outputMint: outMint,
            amount: rawAmt.toString(),
            slippageBps: safeSlippage,
          }),
        })
        const netInHeader = res.headers.get('x-audren-net-input-amount')
        const feeBpsHeader = res.headers.get('x-audren-input-transfer-fee-bps')
        const inDecHeader = res.headers.get('x-audren-input-decimals')
        const inTpHeader = res.headers.get('x-audren-input-token-program')
        const outDecHeader = res.headers.get('x-audren-output-decimals')
        const outTpHeader = res.headers.get('x-audren-output-token-program')
        const outFeeBpsHeader = res.headers.get('x-audren-output-transfer-fee-bps')
        const outFeeMaxHeader = res.headers.get('x-audren-output-transfer-fee-max')
        const quote = (await res.json()) as Record<string, unknown>
        if (seq !== swapQuoteSeqRef.current || controller.signal.aborted) return
        const hydratedInDec =
          inDecHeader !== null && /^\d+$/.test(inDecHeader)
            ? parseValidDecimals(Number(inDecHeader))
            : undefined
        const hydratedInTp =
          inTpHeader === TOKEN_2022_PROGRAM_ID || inTpHeader === CLASSIC_TOKEN_PROGRAM_ID
            ? inTpHeader
            : undefined
        const hydratedOutDec =
          outDecHeader !== null && /^\d+$/.test(outDecHeader)
            ? parseValidDecimals(Number(outDecHeader))
            : undefined
        const hydratedOutTp =
          outTpHeader === TOKEN_2022_PROGRAM_ID || outTpHeader === CLASSIC_TOKEN_PROGRAM_ID
            ? outTpHeader
            : undefined
        const effectiveOutTp =
          WELL_KNOWN_TOKENS[outMint]?.tokenProgram ??
          tokenMetaRef.current[outMint]?.tokenProgram ??
          hydratedOutTp
        const parsedOutFeeBps =
          outFeeBpsHeader !== null && /^\d+$/.test(outFeeBpsHeader)
            ? Number(outFeeBpsHeader)
            : 0
        const hydratedOutTransferFee: Token2022TransferFee | null =
          effectiveOutTp === TOKEN_2022_PROGRAM_ID &&
          Number.isInteger(parsedOutFeeBps) &&
          parsedOutFeeBps > 0 &&
          parsedOutFeeBps <= 10_000 &&
          outFeeMaxHeader !== null &&
          /^\d+$/.test(outFeeMaxHeader)
            ? {
                bps: BigInt(parsedOutFeeBps),
                maxFee: BigInt(outFeeMaxHeader),
                epoch: 0n,
              }
            : null
        // `/api/swap/quote` reads input/output mint accounts directly from Solana RPC on our Worker.
        hydrateMintMeta(inMint, hydratedInDec, hydratedInTp, { trusted: true })
        hydrateMintMeta(outMint, hydratedOutDec, hydratedOutTp, { trusted: true })
        if (
          !WELL_KNOWN_TOKENS[inMint] &&
          !tokenMetaRef.current[inMint]?.decimalsKnown &&
          hydratedInDec !== undefined &&
          hydratedInDec !== inDecimals
        ) {
          setSwapAmount('')
          clearSwapQuoteState()
          setStatusMsg(
            `Synced on-chain decimals (${hydratedInDec}) for ${shortHash(inMint, 4, 4)} (previously ${inDecimals}). Re-enter the swap amount or click Max.`,
          )
          return
        }
        if (!res.ok) throw new Error(String(quote.error ?? `Quote HTTP ${res.status}`))
        const outAmt = typeof quote.outAmount === 'string' ? quote.outAmount : null
        const resolvedProvider = (
          typeof quote.provider === 'string' &&
          (quote.provider === 'jupiter' ||
            quote.provider === 'dflow' ||
            quote.provider === 'okx' ||
            quote.provider === 'titan' ||
            quote.provider === 'bedrock' ||
            quote.provider === 'bloxroute')
            ? quote.provider
            : 'jupiter'
        ) as SwapAggregatorId
        const rawPlan = Array.isArray(quote.routePlan) ? quote.routePlan : []
        const firstVenue =
          rawPlan.length > 0 &&
          rawPlan[0] &&
          typeof rawPlan[0] === 'object' &&
          typeof (rawPlan[0] as { swapInfo?: { label?: unknown } }).swapInfo?.label === 'string'
            ? (rawPlan[0] as { swapInfo: { label: string } }).swapInfo.label
            : null
        const payloadQuote =
          quote.rawQuote && typeof quote.rawQuote === 'object' && !Array.isArray(quote.rawQuote)
            ? (quote.rawQuote as Record<string, unknown>)
            : quote
        const prebuiltRouterProg =
          typeof payloadQuote.routerProgramId === 'string' && payloadQuote.routerProgramId.length > 0
            ? payloadQuote.routerProgramId
            : undefined
        const quoteTargetProgramId = prebuiltRouterProg ?? KNOWN_ROUTER_BY_PROVIDER[resolvedProvider]
        setSwapQuoteOut(outAmt)
        setSwapQuoteProvider(resolvedProvider)
        setSwapQuoteVenue(firstVenue)
        setSwapQuoteRelayerPubkey(null)
        setSwapQuoteRaw(payloadQuote)
        setSwapQuoteShard(shardId)
        setSwapQuoteNetIn(
          netInHeader ?? (typeof quote.inAmount === 'string' ? quote.inAmount : rawAmt.toString()),
        )
        setSwapInputFeeBps(feeBpsHeader ? Number(feeBpsHeader) || 0 : 0)
        setSwapQuoteMintMeta({
          inputTokenProgram: hydratedInTp,
          inputDecimals: hydratedInDec,
          outputTokenProgram: hydratedOutTp,
          outputDecimals: hydratedOutDec,
          outputTransferFee: hydratedOutTransferFee,
        })
        setSwapQuoteKey(quoteKey)
        if (relayed && outAmt && parseBigIntSafe(outAmt) !== null) {
          const relayScope = `${targetCluster}|${activeRelay}`
          const pinnedRelayer =
            pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
          const feeMint = feeOnOutput ? outMint : inMint
          try {
            const client = createRelayClient(activeRelay)
            const fq = await client.getFeeQuote({
              cluster: targetCluster,
              op: 'exec_escrow',
              mint: feeMint,
              amount: feeOnOutput ? outAmt : rawAmt.toString(),
              feeOnOutput,
              outputCount: 2,
              omitNf1: false,
              ...(quoteTargetProgramId ? { targetProgramId: quoteTargetProgramId } : {}),
              ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
            })
            if (seq !== swapQuoteSeqRef.current || controller.signal.aborted) return
            if (typeof fq.relayerPubkey === 'string' && fq.relayerPubkey) {
              setSwapQuoteRelayerPubkey(fq.relayerPubkey)
              pinnedRelayerRef.current = { scope: relayScope, pubkey: fq.relayerPubkey }
            }
            if (fq.feeMint && fq.feeMint !== feeMint) {
              setSwapFeePreview(null)
            } else {
              const knownMeta = tokenMetaRef.current[feeMint]
              const canonicalFeeDec =
                WELL_KNOWN_TOKENS[feeMint]?.decimals ??
                (knownMeta?.decimalsKnown ? knownMeta.decimals : undefined)
              const feeDec =
                canonicalFeeDec ??
                (feeOnOutput
                  ? (hydratedOutDec ?? parseValidDecimals(fq.feeDecimals) ?? 6)
                  : inDecimals)
              setSwapFeePreview({
                quoteKey,
                relayerFee: BigInt(fq.relayerFee || '0'),
                feeMint,
                feeDecimals: feeDec,
                feeOnOutput,
                feeRecipient: fq.feeRecipient ?? null,
                billingMode: fq.billingMode,
                reason: fq.reason,
              })
            }
          } catch (err) {
            if (seq === swapQuoteSeqRef.current && !controller.signal.aborted) {
              setSwapFeePreview(null)
              if (
                err instanceof AudrenGatewayError &&
                (err.code === 'HOLDINGS_PROOF_REQUIRED' ||
                  err.code === 'INVALID_HOLDINGS_PROOF' ||
                  err.code === 'HOLDINGS_VERIFICATION_UNAVAILABLE' ||
                  err.code === 'AUTH_REQUIRED')
              ) {
                setSwapQuoteError(formatUserActionError(err))
              }
            }
          }
        }
      } catch (err) {
        if (seq !== swapQuoteSeqRef.current || controller.signal.aborted) return
        clearSwapQuoteState()
        setSwapQuoteError(formatUserActionError(err))
      } finally {
        if (seq === swapQuoteSeqRef.current) {
          setSwapQuoteLoading(false)
        }
      }
    },
    [clearSwapQuoteState, createRelayClient, hydrateMintMeta],
  )

  useEffect(() => {
    let active = true
    swapQuoteAbortRef.current?.abort()
    swapQuoteSeqRef.current += 1
    // Immediately clear any stale quote whenever swap inputs change so the UI/submit
    // cannot act on a mismatched quote during the debounce or fetch window.
    void Promise.resolve().then(() => {
      if (active) {
        clearSwapQuoteState()
        setSwapQuoteError(null)
      }
    })
    if (
      tab !== 'swap' ||
      cluster !== 'mainnet' ||
      !swapAmount.trim() ||
      swapEscrowShard === null
    ) {
      return () => {
        active = false
      }
    }
    const timer = setTimeout(() => {
      void fetchSwapQuote(
        activeMintStr,
        activeMintDecimals,
        swapOutMint,
        swapAmount,
        swapSlippageBps,
        cluster,
        relayUrl,
        useRelayer,
        swapEscrowShard,
        swapFeeOnOutput,
        swapProviderChoice,
        currentSwapQuoteKey,
      )
    }, 350)
    return () => {
      active = false
      clearTimeout(timer)
      swapQuoteAbortRef.current?.abort()
      swapQuoteSeqRef.current += 1
    }
  }, [
    tab,
    activeMintStr,
    activeMintDecimals,
    swapOutMint,
    swapAmount,
    swapSlippageBps,
    swapFeeOnOutput,
    swapProviderChoice,
    cluster,
    relayUrl,
    gatewayAuthEpoch,
    useRelayer,
    swapEscrowShard,
    currentSwapQuoteKey,
    fetchSwapQuote,
    clearSwapQuoteState,
  ])

  // Live relayer fee preview: strictly primitive, fee-independent dependencies only.
  // Privacy invariants:
  // - Send quote NEVER fires eagerly on tab switch, NEVER falls through when `/v1/info` fails,
  //   NEVER transmits private amounts, and NEVER flips `omitNf1` while typing in Economy Mode.
  // - Withdraw quote NEVER fires when `withdrawAmount` is empty and NEVER fires speculative
  //   `outputCount: 0` balance-boundary probes while typing.
  // - Never feeds `feePreview` back into note-selection inputs (zero oscillation loops).
  const activeMintNoteCount = activeMintNotes.length
  const hasSendAmount = Boolean(sendAmount.trim())
  const quoteWithdrawInputCount = withdrawInputNotesBase
    ? withdrawInputNotesBase.length
    : Math.min(2, activeMintNoteCount)
  const maxSpendableNotePairStr = maxSpendableNotePair.toString()
  const quoteWithdrawTotalStr = withdrawInputNotesBase
    ? withdrawInputNotesBase.reduce((s, n) => s + n.amount, 0n).toString()
    : maxSpendableNotePairStr
  const poolPauseLevel = poolInfo?.paused ?? 0
  const poolPausedFlag = poolPauseLevel > 0
  const poolSoftOrHardPaused = poolPauseLevel >= PAUSE_SOFT
  const poolHardFrozen = poolPauseLevel >= PAUSE_HARD_FREEZE

  // Send tab relayer fee preview (separated cleanly from Withdraw tab state)
  useEffect(() => {
    if (tab !== 'send' || !useRelayer || activeMintNoteCount === 0) {
      return
    }
    let active = true
    if (!hasSendAmount) {
      void Promise.resolve().then(() => {
        if (active) setSendFeePreview(null)
      })
      return () => {
        active = false
      }
    }
    const targetSendScope = currentSendFeeScope
    void Promise.resolve().then(() => {
      if (active) {
        setSendFeePreview((prev) => (prev && prev.scope !== targetSendScope ? null : prev))
      }
    })
    const timer = setTimeout(() => {
      void (async () => {
        const info = await getCachedRelayInfo(cluster, relayUrl)
        if (!active) return
        // Fail closed on `/v1/info` unavailability: never probe `/v1/fee-quote` with the hidden
        // mint when we do not know whether this relay charges shielded `cm2` fees.
        if (!info) {
          setSendFeePreview(null)
          return
        }
        const transferMode = await resolvePrivateTransferAccess(cluster, relayUrl, info)
        if (!active) return
        if (transferMode.kind === 'zero_fee') {
          setSendFeePreview({
            scope: targetSendScope,
            relayerFee: 0n,
            billingMode: 'sponsored',
            reason: transferMode.reason,
          })
          return
        }
        if (transferMode.kind === 'unsupported') {
          setSendFeePreview(null)
          setErrorMsg(transferMode.reason)
          return
        }
        const relayScope = `${cluster}|${relayUrl}`
        const pinnedRelayer =
          pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
        try {
          const client = createRelayClient(relayUrl)
          const fq = await client.getFeeQuote({
            cluster,
            op: 'transfer',
            mint: activeMintStr,
            outputCount: 3,
            omitNf1: false,
            ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
          })
          if (!active) return
          if (typeof fq.relayerPubkey === 'string' && fq.relayerPubkey) {
            pinnedRelayerRef.current = { scope: relayScope, pubkey: fq.relayerPubkey }
          }
          if (fq.feeMint && fq.feeMint !== activeMintStr) {
            setSendFeePreview(null)
            return
          }
          if (fq.feeMint) {
            hydrateMintMeta(fq.feeMint, undefined, fq.feeTokenProgram)
          }
          setSendFeePreview({
            scope: targetSendScope,
            relayerFee: BigInt(fq.relayerFee || '0'),
            billingMode: fq.billingMode,
            reason: fq.reason,
            feeShieldedAddress: fq.feeShieldedAddress ?? null,
          })
        } catch (err) {
          if (!active) return
          setSendFeePreview(null)
          if (
            err instanceof AudrenGatewayError &&
            (err.code === 'HOLDINGS_PROOF_REQUIRED' || err.code === 'INVALID_HOLDINGS_PROOF')
          ) {
            setErrorMsg(formatUserActionError(err))
          }
        }
      })()
    }, 350)
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [
    tab,
    useRelayer,
    activeMintNoteCount,
    hasSendAmount,
    activeMintStr,
    activeMintDecimals,
    cluster,
    relayUrl,
    gatewayAuthEpoch,
    currentSendFeeScope,
    createRelayClient,
    resolvePrivateTransferAccess,
    hydrateMintMeta,
    getCachedRelayInfo,
  ])

  // Withdraw tab relayer fee preview (separated cleanly from Send tab state)
  useEffect(() => {
    if (tab !== 'withdraw' || !useRelayer || activeMintNoteCount === 0) {
      return
    }
    let active = true
    if (poolHardFrozen || !withdrawAmount.trim()) {
      void Promise.resolve().then(() => {
        if (active) setWithdrawFeePreview(null)
      })
      return () => {
        active = false
      }
    }
    const rawAmt = parseUnits(withdrawAmount, activeMintDecimals)
    if (!rawAmt || rawAmt <= 0n) {
      void Promise.resolve().then(() => {
        if (active) setWithdrawFeePreview(null)
      })
      return () => {
        active = false
      }
    }
    const targetWithdrawScope = currentWithdrawFeeScope
    const maxQuoteKey = buildMaxWithdrawKey({
      cluster,
      relayUrl,
      authEpoch: gatewayAuthEpoch,
      mint: activeMintStr,
      amountStr: withdrawAmount.trim(),
      maxSpendableNotePairStr,
      economyMode,
      unwrapWsol,
      poolPaused: poolPausedFlag,
      missingAtaCount: effectiveRelayedMissingAta,
    })
    if (lastQuotedMaxWithdrawRef.current?.key === maxQuoteKey) {
      return () => {
        active = false
      }
    }
    void Promise.resolve().then(() => {
      if (active) {
        setWithdrawFeePreview((prev) => (prev && prev.scope !== targetWithdrawScope ? null : prev))
      }
    })
    const totalAvail = BigInt(quoteWithdrawTotalStr || '0')
    const initialOutputCount = computeWithdrawOutputCount({
      amount: rawAmt,
      relayerFee: 0n,
      totalIn: totalAvail,
      economyMode,
      poolPaused: poolPausedFlag,
    })
    const timer = setTimeout(() => {
      let client: AudrenGatewayClient
      try {
        client = createRelayClient(relayUrl)
      } catch {
        if (active) setWithdrawFeePreview(null)
        return
      }
      const omitNf1 = economyMode && quoteWithdrawInputCount <= 1
      const unwrapFlag = unwrapWsol && activeMintStr === WSOL_MINT
      const relayScope = `${cluster}|${relayUrl}`
      const pinnedRelayer =
        pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
      client
        .getFeeQuote({
          cluster,
          op: 'withdraw',
          mint: activeMintStr,
          amount: rawAmt.toString(),
          unwrapWsol: unwrapFlag,
          outputCount: initialOutputCount,
          missingAtaCount: effectiveRelayedMissingAta,
          omitNf1,
          ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
        })
        .then((fq) => {
          if (!active) return
          const activeRelayer =
            typeof fq.relayerPubkey === 'string' && fq.relayerPubkey ? fq.relayerPubkey : pinnedRelayer
          if (activeRelayer) {
            pinnedRelayerRef.current = { scope: relayScope, pubkey: activeRelayer }
          }
          if (fq.feeMint && fq.feeMint !== activeMintStr) {
            setWithdrawFeePreview(null)
            return
          }
          hydrateMintMeta(fq.feeMint || activeMintStr, undefined, fq.feeTokenProgram)
          const fee = BigInt(fq.relayerFee || '0')
          setWithdrawFeePreview({
            scope: targetWithdrawScope,
            relayerFee: fee,
            billingMode: fq.billingMode,
            reason: fq.reason,
            feeRecipient: fq.feeRecipient ?? null,
          })
        })
        .catch((err) => {
          if (!active) return
          setWithdrawFeePreview(null)
          if (
            err instanceof AudrenGatewayError &&
            (err.code === 'HOLDINGS_PROOF_REQUIRED' || err.code === 'INVALID_HOLDINGS_PROOF')
          ) {
            setErrorMsg(formatUserActionError(err))
          }
        })
    }, 450)
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [
    tab,
    useRelayer,
    activeMintNoteCount,
    activeMintStr,
    activeMintDecimals,
    withdrawAmount,
    unwrapWsol,
    economyMode,
    poolPausedFlag,
    poolHardFrozen,
    effectiveRelayedMissingAta,
    quoteWithdrawInputCount,
    quoteWithdrawTotalStr,
    maxSpendableNotePairStr,
    cluster,
    relayUrl,
    gatewayAuthEpoch,
    currentWithdrawFeeScope,
    createRelayClient,
    hydrateMintMeta,
  ])

  const handleClickMaxSend = async () => {
    if (activeMintNotes.length === 0 || maxSpendableNotePair <= 0n) return
    const mySeq = ++maxSendSeqRef.current
    if (!useRelayer) {
      setQuotingMaxSend(false)
      setSendAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
      return
    }
    const targetCluster = cluster
    const targetMint = activeMintStr
    const startSession = sessionEpochRef.current
    const isCurrent = () =>
      clusterRef.current === targetCluster &&
      sessionEpochRef.current === startSession &&
      maxSendSeqRef.current === mySeq &&
      activeMintRef.current === targetMint
    setQuotingMaxSend(true)
    try {
      const info = await getCachedRelayInfo(targetCluster, relayUrl)
      if (!isCurrent()) return
      // Fail closed when `/v1/info` is unavailable (matching Send useEffect): never call
      // `/v1/fee-quote` with an omitted mint (which would return `feeDecimals: 0` on sponsored
      // relays or WSOL lamport fees on FVK relays and poison `sendAmount`/`sendFeePreview`).
      if (!info) {
        setSendAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
        return
      }
      const transferMode = await resolvePrivateTransferAccess(targetCluster, relayUrl, info)
      if (!isCurrent()) return
      if (transferMode.kind === 'zero_fee') {
        setSendFeePreview({
          scope: `${targetCluster}|${relayUrl}|${gatewayAuthEpoch}|${targetMint}`,
          relayerFee: 0n,
          billingMode: 'sponsored',
          reason: transferMode.reason,
        })
        setSendAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
        return
      }
      if (transferMode.kind === 'unsupported') {
        setSendFeePreview(null)
        setErrorMsg(transferMode.reason)
        return
      }
      const client = createRelayClient(relayUrl)
      const maxPairNotes = selectInputNotesForMint(activeMintNotes, maxSpendableNotePair, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      })
      const omitNf1 = economyMode && (maxPairNotes?.length ?? Math.min(2, activeMintNotes.length)) <= 1
      const relayScope = `${targetCluster}|${relayUrl}`
      const pinnedRelayer =
        pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
      const fq = await client.getFeeQuote({
        cluster: targetCluster,
        op: 'transfer',
        mint: targetMint,
        outputCount: 3,
        omitNf1,
        ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
      })
      if (!isCurrent()) return
      if (typeof fq.relayerPubkey === 'string' && fq.relayerPubkey) {
        pinnedRelayerRef.current = { scope: relayScope, pubkey: fq.relayerPubkey }
      }
      if (fq.feeMint !== targetMint) {
        setSendAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
        return
      }
      const resolvedDecimals = WELL_KNOWN_TOKENS[targetMint]?.decimals ?? activeMintDecimals
      hydrateMintMeta(fq.feeMint, undefined, fq.feeTokenProgram)
      const fee = BigInt(fq.relayerFee || '0')
      setSendFeePreview({
        scope: `${targetCluster}|${relayUrl}|${gatewayAuthEpoch}|${targetMint}`,
        relayerFee: fee,
        billingMode: fq.billingMode,
        reason: fq.reason,
        feeShieldedAddress: fq.feeShieldedAddress ?? null,
      })
      const netMax = maxSpendableNotePair > fee ? maxSpendableNotePair - fee : 0n
      setSendAmount(formatUnitsExact(netMax, resolvedDecimals))
    } catch {
      if (!isCurrent()) return
      setSendAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
    } finally {
      if (maxSendSeqRef.current === mySeq) {
        setQuotingMaxSend(false)
      }
    }
  }

  const handleClickMaxSwap = async () => {
    if (activeMintNotes.length === 0 || maxSpendableNotePair <= 0n) return
    const mySeq = ++maxSwapSeqRef.current
    if (!useRelayer || swapFeeOnOutput) {
      setQuotingMaxSwap(false)
      setSwapAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
      return
    }
    const targetCluster = cluster
    const targetMint = activeMintStr
    const startSession = sessionEpochRef.current
    const isCurrent = () =>
      clusterRef.current === targetCluster &&
      sessionEpochRef.current === startSession &&
      maxSwapSeqRef.current === mySeq &&
      activeMintRef.current === targetMint
    setQuotingMaxSwap(true)
    try {
      const client = createRelayClient(relayUrl)
      const relayScope = `${targetCluster}|${relayUrl}`
      const pinnedRelayer =
        pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
      const maxTargetProgramId =
        swapProviderChoice === 'auto'
          ? KNOWN_ROUTER_BY_PROVIDER[swapQuoteProvider ?? 'jupiter']
          : KNOWN_ROUTER_BY_PROVIDER[swapProviderChoice]
      const fq = await client.getFeeQuote({
        cluster: targetCluster,
        op: 'exec_escrow',
        mint: targetMint,
        amount: maxSpendableNotePair.toString(),
        feeOnOutput: false,
        outputCount: economyMode ? 1 : 2,
        omitNf1: false,
        ...(maxTargetProgramId ? { targetProgramId: maxTargetProgramId } : {}),
        ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
      })
      if (!isCurrent()) return
      if (fq.feeMint && fq.feeMint !== targetMint) {
        setSwapAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
        return
      }
      const resolvedDecimals = WELL_KNOWN_TOKENS[targetMint]?.decimals ?? activeMintDecimals
      hydrateMintMeta(fq.feeMint || targetMint, undefined, fq.feeTokenProgram)
      const fee = BigInt(fq.relayerFee || '0')
      const netMax = maxSpendableNotePair > fee ? maxSpendableNotePair - fee : 0n
      setSwapAmount(formatUnitsExact(netMax, resolvedDecimals))
    } catch {
      if (!isCurrent()) return
      setSwapAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
    } finally {
      if (maxSwapSeqRef.current === mySeq) {
        setQuotingMaxSwap(false)
      }
    }
  }

  const handleClickMaxWithdraw = async () => {
    if (activeMintNotes.length === 0 || maxSpendableNotePair <= 0n) return
    const mySeq = ++maxWithdrawSeqRef.current
    if (!useRelayer) {
      setQuotingMaxWithdraw(false)
      lastQuotedMaxWithdrawRef.current = null
      setWithdrawAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
      return
    }
    const targetCluster = cluster
    const targetMint = activeMintStr
    const startSession = sessionEpochRef.current
    const isCurrent = () =>
      clusterRef.current === targetCluster &&
      sessionEpochRef.current === startSession &&
      maxWithdrawSeqRef.current === mySeq &&
      activeMintRef.current === targetMint
    setQuotingMaxWithdraw(true)
    try {
      const info = await getCachedRelayInfo(targetCluster, relayUrl)
      if (!isCurrent()) return
      const client = createRelayClient(relayUrl)
      const maxPairNotes = selectInputNotesForMint(activeMintNotes, maxSpendableNotePair, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      })
      const omitNf1 = economyMode && (maxPairNotes?.length ?? Math.min(2, activeMintNotes.length)) <= 1
      const outputCount = computeWithdrawOutputCount({
        amount: maxSpendableNotePair,
        relayerFee: 0n,
        totalIn: maxSpendableNotePair,
        economyMode,
        poolPaused: poolPausedFlag,
      })
      const relayScope = `${targetCluster}|${relayUrl}`
      const pinnedRelayer =
        pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : undefined
      const unwrapFlag = unwrapWsol && targetMint === WSOL_MINT
      const baseSwapFeeBps = BigInt(Math.max(0, Math.trunc(info?.policy?.baseSwapFeeBps ?? 25)))
      const maxSelfPayBps = BigInt(Math.max(1, Math.trunc(info?.policy?.maxSelfPayBps ?? 450)))
      const selfPayMarginBps = BigInt(Math.max(10_000, Math.trunc(info?.policy?.selfPayMarginBps ?? 11_000)))
      // Gateway v1 `onchain` and `hybrid` with `allowMicroSubsidy: false` NEVER fall back to
      // `sponsored` when a small withdrawal's fee ratio exceeds `maxSelfPayBps`.
      const allowSponsoredMicroFallback =
        info?.feeModel === 'free' ||
        info?.feeModel === 'offchain' ||
        (info?.feeModel === 'hybrid' && info.policy?.allowMicroSubsidy !== false)

      // Solve Max Withdraw fixed-point locally WITHOUT transmitting exact pre-fee
      // `maxSpendableNotePair` to `/v1/fee-quote`: query `/v1/fee-quote` with a fixed public
      // reference probe (1e15 base units) to read exact `minFlatFeeUnits`, `feeBps`, inferred
      // `flatToll`, and decimals, then solve `netMax + fee(netMax) <= maxSpendableNotePair`
      // strictly locally using ceiling bps division matching Gateway v1 `pricing.ts`.
      let resolvedDecimals = activeMintDecimals
      let finalFee = 0n
      let finalBillingMode: 'self_paying' | 'sponsored' = 'sponsored'
      let finalReason = 'Small or unpriced withdrawal sponsored under gateway rate limits.'
      let finalFeeRecipient: string | null = null
      let netMax = maxSpendableNotePair

      const solveLocalFixedPoint = (
        flatFloorUnits: bigint,
        effectiveBps: bigint = baseSwapFeeBps,
        flatTollUnits: bigint = 0n,
        effectiveMaxFeeBps: bigint | null = maxSelfPayBps,
      ): {
        net: bigint
        fee: bigint
        selfPaying: boolean
        belowMinFloor?: boolean
        exceedsMaxFeeBps?: boolean
      } => {
        if (flatFloorUnits <= 0n && effectiveBps <= 0n) {
          return { net: maxSpendableNotePair, fee: 0n, selfPaying: false }
        }
        const safeToll = flatTollUnits > flatFloorUnits ? flatFloorUnits : flatTollUnits
        const baseFloor = flatFloorUnits - safeToll
        const ceilBps = (cand: bigint) =>
          effectiveBps > 0n ? (cand * effectiveBps + 9_999n) / 10_000n : 0n
        // Exact parity with Gateway v1 `pricing.ts` (`required <= floor(basis * maxFeeBps / 10_000)`, or unlimited when `null`)
        const withinMaxFeeBps = (fee: bigint, basis: bigint) => {
          if (effectiveMaxFeeBps === null) return true
          if (basis <= 0n) return false
          return fee <= (basis * effectiveMaxFeeBps) / 10_000n
        }

        // Gateway v1 `pricing.ts` only triggers micro-subsidy when `maxFeeBps !== null`.
        // When `effectiveMaxFeeBps === null` on a `hybrid` gateway, micro-subsidy never fires.
        const canMicroSubsidize = allowSponsoredMicroFallback && effectiveMaxFeeBps !== null

        // 1. O(1) percentage-fee regime (`ceilBps(net) >= baseFloor`):
        //    `net + ceilBps(net) + safeToll <= total` -> `net <= (total - safeToll) * 10000 / (10000 + bps)`
        if (
          effectiveBps > 0n &&
          maxSpendableNotePair > safeToll &&
          (effectiveMaxFeeBps === null || effectiveBps <= effectiveMaxFeeBps)
        ) {
          const rem = maxSpendableNotePair - safeToll
          const n0 = (rem * 10_000n) / (10_000n + effectiveBps)
          for (const cand of [n0 + 1n, n0, n0 - 1n]) {
            if (cand <= 0n) continue
            const pctFee = ceilBps(cand)
            const totalFee = (pctFee > baseFloor ? pctFee : baseFloor) + safeToll
            const ratioOk = withinMaxFeeBps(totalFee, cand)
            const feeLtBasisOk = !canMicroSubsidize || totalFee < cand
            if (
              pctFee >= baseFloor &&
              feeLtBasisOk &&
              cand + totalFee <= maxSpendableNotePair &&
              ratioOk
            ) {
              return { net: cand, fee: totalFee, selfPaying: true }
            }
          }
        }
        // 2. O(1) flat-floor regime (`ceilBps(net) <= baseFloor`): `net = total - flatFloorUnits`
        if (maxSpendableNotePair > flatFloorUnits) {
          const candFlatNet = maxSpendableNotePair - flatFloorUnits
          const pctAtFlat = ceilBps(candFlatNet)
          if (
            pctAtFlat <= baseFloor &&
            (!canMicroSubsidize || flatFloorUnits < candFlatNet) &&
            withinMaxFeeBps(flatFloorUnits, candFlatNet)
          ) {
            return { net: candFlatNet, fee: flatFloorUnits, selfPaying: true }
          }
          // 3. O(1) `maxSelfPayBps` cliff band (strictly guarded by `pctAtFlat <= baseFloor`)
          if (pctAtFlat <= baseFloor) {
            if (!canMicroSubsidize) {
              if (candFlatNet > 0n && effectiveMaxFeeBps === null) {
                return { net: candFlatNet, fee: flatFloorUnits, selfPaying: true }
              }
              return {
                net: 0n,
                fee: flatFloorUnits,
                selfPaying: true,
                exceedsMaxFeeBps: candFlatNet > 0n && effectiveMaxFeeBps !== null,
                belowMinFloor: candFlatNet <= 0n,
              }
            } else if (withinMaxFeeBps(flatFloorUnits, maxSpendableNotePair)) {
              return { net: candFlatNet, fee: flatFloorUnits, selfPaying: true }
            }
          }
        }
        if (!canMicroSubsidize) {
          return { net: 0n, fee: flatFloorUnits, selfPaying: true, belowMinFloor: true }
        }
        return { net: maxSpendableNotePair, fee: 0n, selfPaying: false }
      }

      if (info?.feeModel === 'free' || info?.feeModel === 'offchain') {
        netMax = maxSpendableNotePair
        finalFee = 0n
        finalBillingMode = 'sponsored'
        finalReason =
          info.feeModel === 'offchain'
            ? 'Transaction fees and rent covered via off-chain gateway billing.'
            : 'Gateway sponsors transaction fees, priority fees, and rent under rate limits.'
        finalFeeRecipient = null
      } else {
        // Fixed public probe amount (10^15 base units, independent of user balance) to read
        // exact `minFlatFeeUnits`, decimals, and allowlist eligibility without leaking note size.
        const probeAmount = 1_000_000_000_000_000n
        const fq = await client.getFeeQuote({
          cluster: targetCluster,
          op: 'withdraw',
          mint: targetMint,
          amount: probeAmount.toString(),
          unwrapWsol: unwrapFlag,
          outputCount,
          missingAtaCount: effectiveRelayedMissingAta,
          omitNf1,
          ...(pinnedRelayer ? { relayerPubkey: pinnedRelayer } : {}),
        })
        if (!isCurrent()) return
        const activeRelayer =
          typeof fq.relayerPubkey === 'string' && fq.relayerPubkey ? fq.relayerPubkey : pinnedRelayer
        if (activeRelayer) {
          pinnedRelayerRef.current = { scope: relayScope, pubkey: activeRelayer }
        }
        if (fq.feeMint && fq.feeMint !== targetMint) {
          setWithdrawAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
          return
        }
        resolvedDecimals = WELL_KNOWN_TOKENS[targetMint]?.decimals ?? activeMintDecimals
        hydrateMintMeta(fq.feeMint || targetMint, undefined, fq.feeTokenProgram)
        finalFeeRecipient = fq.feeRecipient ?? null

        let flatFloorUnits = 0n
        if (fq.billingMode === 'self_paying') {
          if (typeof fq.minFlatFeeUnits === 'string' && /^\d+$/.test(fq.minFlatFeeUnits)) {
            flatFloorUnits = BigInt(fq.minFlatFeeUnits)
          } else if (targetMint === WSOL_MINT && fq.estimatedRelayCostLamports) {
            flatFloorUnits =
              (BigInt(fq.estimatedRelayCostLamports) * selfPayMarginBps + 9_999n) / 10_000n
          }
        }

        const effectiveFeeBps =
          typeof fq.feeBps === 'number' && Number.isFinite(fq.feeBps)
            ? BigInt(Math.max(0, Math.min(2_000, Math.trunc(fq.feeBps))))
            : baseSwapFeeBps
        const probeFeeTotal = BigInt(fq.relayerFee || '0')
        const probeBpsCeil =
          effectiveFeeBps > 0n ? (probeAmount * effectiveFeeBps + 9_999n) / 10_000n : 0n
        const inferredFlatToll =
          fq.billingMode === 'self_paying' &&
          effectiveFeeBps > 0n &&
          probeFeeTotal > probeBpsCeil &&
          probeFeeTotal - probeBpsCeil <= flatFloorUnits
            ? probeFeeTotal - probeBpsCeil
            : 0n

        const effectiveMaxFeeBps: bigint | null =
          fq.maxFeeBps === null
            ? null
            : typeof fq.maxFeeBps === 'number' && Number.isFinite(fq.maxFeeBps) && fq.maxFeeBps > 0
              ? BigInt(Math.trunc(fq.maxFeeBps))
              : maxSelfPayBps

        if (fq.billingMode === 'self_paying' && (flatFloorUnits > 0n || effectiveFeeBps > 0n)) {
          const solved = solveLocalFixedPoint(
            flatFloorUnits,
            effectiveFeeBps,
            inferredFlatToll,
            effectiveMaxFeeBps,
          )
          if (solved.exceedsMaxFeeBps) {
            setWithdrawFeePreview(null)
            setErrorMsg(
              `Note balance fee ratio exceeds this gateway's maximum fee cap (${(Number(effectiveMaxFeeBps ?? maxSelfPayBps) / 100).toFixed(2)}%). Uncheck "Use Audren Gateway" for Direct Self-Pay or choose another gateway.`,
            )
            return
          }
          if (solved.belowMinFloor) {
            setWithdrawFeePreview(null)
            setErrorMsg(
              `Note balance is below this gateway's minimum withdrawal fee floor (${formatUnits(flatFloorUnits, resolvedDecimals)} ${activeMintMeta.symbol}). Switch to Direct Self-Pay or choose another gateway.`,
            )
            return
          }
          netMax = solved.net
          finalFee = solved.fee
          finalBillingMode = solved.selfPaying ? 'self_paying' : 'sponsored'
          finalReason = solved.selfPaying
            ? fq.reason
            : 'Small action sponsored under relay rate limits.'
        } else {
          finalBillingMode = 'sponsored'
          finalFee = 0n
          finalReason = fq.reason
          netMax = maxSpendableNotePair
        }
      }

      if (!isCurrent()) return
      const netMaxStr = formatUnitsExact(netMax, resolvedDecimals)
      lastQuotedMaxWithdrawRef.current = {
        key: buildMaxWithdrawKey({
          cluster: targetCluster,
          relayUrl,
          authEpoch: gatewayAuthEpoch,
          mint: targetMint,
          amountStr: netMaxStr,
          maxSpendableNotePairStr: maxSpendableNotePair.toString(),
          economyMode,
          unwrapWsol,
          poolPaused: poolPausedFlag,
          missingAtaCount: effectiveRelayedMissingAta,
        }),
        quotedFee: finalFee,
        billingMode: finalBillingMode,
      }
      setWithdrawFeePreview({
        scope: `${targetCluster}|${relayUrl}|${gatewayAuthEpoch}|${targetMint}|${netMaxStr}|${unwrapWsol}|${effectiveRelayedMissingAta}|${economyMode}`,
        relayerFee: finalFee,
        billingMode: finalBillingMode,
        reason: finalReason,
        feeRecipient: finalBillingMode === 'self_paying' ? finalFeeRecipient : null,
      })
      setWithdrawAmount(netMaxStr)
    } catch {
      if (!isCurrent()) return
      setWithdrawAmount(formatUnitsExact(maxSpendableNotePair, activeMintDecimals))
    } finally {
      if (maxWithdrawSeqRef.current === mySeq) {
        setQuotingMaxWithdraw(false)
      }
    }
  }

  const signAndBroadcastDirect = async (params: {
    mainIxs: AudrenInstruction[]
    openPagePreIxs?: AudrenInstruction[]
    otherPreIxs?: AudrenInstruction[]
    otherPreCuLimit?: number
    mainOnlyCuLimit?: number
    baseCuLimit: number
    combinedCuLimit: number
    heapSize?: number
    lookupTables?: Record<string, string[]>
    expectedSession: number
    targetCluster: SolanaCluster
    onBroadcastStart?: () => void
  }): Promise<{ signature: string; slot: number; pending?: boolean } | null> => {
    const isSessionStillValid = () =>
      sessionEpochRef.current === params.expectedSession &&
      clusterRef.current === params.targetCluster
    if (!connected || !isSessionStillValid()) return null
    const bhRes = await fetch(`/api/rpc/blockhash?cluster=${params.targetCluster}`)
    if (!isSessionStillValid()) return null
    const bh = (await bhRes.json().catch(() => ({}))) as {
      blockhash?: string
      lastValidBlockHeight?: string
      error?: string
    }
    if (!isSessionStillValid()) return null
    if (!bhRes.ok || !bh.blockhash) throw new Error(bh.error ?? 'Failed to fetch recent blockhash')

    const mergedLookupTables: Record<string, string[]> = {
      ...(params.lookupTables ?? {}),
      ...getPool0LookupTable(params.targetCluster),
    }
    const openPages = params.openPagePreIxs ?? []
    const otherPre = params.otherPreIxs ?? []
    const allPre = [...openPages, ...otherPre]
    const combinedIxs = [...allPre, ...params.mainIxs]
    const lastValidBlockHeight = BigInt(bh.lastValidBlockHeight ?? '0')

    // Reserve ~180 B headroom below Solana's 1,232 B UDP packet limit when setup instructions can
    // be split into a separate Step 1 tx; when there are no setup pre-instructions, allow up to
    // 1,200 B so valid single-tx Direct sends/swaps/Kamino calls are never falsely rejected.
    const combinedWireCap = allPre.length > 0 ? 1_050 : 1_200

    let combinedTxWire: Uint8Array | null = null
    if (countUniqueTransactionAccounts(connected.address, combinedIxs) <= 64) {
      try {
        const combinedWire = compileKitV0Transaction({
          feePayer: connected.address,
          recentBlockhash: bh.blockhash,
          lastValidBlockHeight,
          instructions: combinedIxs.map(audrenInstructionToSolana),
          computeUnitLimit: params.combinedCuLimit,
          ...(params.heapSize !== undefined ? { heapSize: params.heapSize } : {}),
          lookupTables: mergedLookupTables,
        })
        if (combinedWire.byteLength <= combinedWireCap) {
          combinedTxWire = combinedWire
        }
      } catch {
        // Fall through to sequential split when idempotent setup instructions are present
      }
    }

    if (combinedTxWire) {
      if (!isSessionStillValid()) return null
      const signed = await signCompiledTransactionsWithWallet(
        connected,
        params.targetCluster,
        [combinedTxWire],
        mergedLookupTables,
      )
      if (!isSessionStillValid()) return null
      if (signed.length !== 1) throw new Error('Wallet did not sign the transaction')
      params.onBroadcastStart?.()
      const sent = await sendAndConfirmSignedTransactions(params.targetCluster, signed)
      const last = sent[sent.length - 1]
      if (!last) throw new Error('Broadcast returned no signature')
      return { signature: last.signature, slot: last.slot, pending: last.pending }
    }

    if (allPre.length > 0) {
      // Sign & confirm setup transaction (OpenPage / CreateATA) FIRST, then fetch a fresh
      // blockhash and sign the main transaction so Phantom simulates against real created
      // accounts instead of showing a false "Transaction reverted during simulation" warning.
      const otherPreCuLimit = params.otherPreCuLimit ?? otherPre.length * 45_000
      const preCuLimit = Math.min(
        1_400_000,
        openPages.length * CU_LIMIT_OPEN_PAGE + otherPreCuLimit,
      )
      const mainOnlyCuLimit = Math.min(1_400_000, params.mainOnlyCuLimit ?? params.baseCuLimit)
      if (
        countUniqueTransactionAccounts(connected.address, allPre) > 64 ||
        countUniqueTransactionAccounts(connected.address, params.mainIxs) > 64
      ) {
        throw new Error(
          'Direct wallet transaction exceeds Solana’s 64-account limit even after splitting setup instructions. Switch on Gateway Relay (4,096 B Transaction v1) or Economy mode.',
        )
      }
      const preWire = compileKitV0Transaction({
        feePayer: connected.address,
        recentBlockhash: bh.blockhash,
        lastValidBlockHeight,
        instructions: allPre.map(audrenInstructionToSolana),
        computeUnitLimit: preCuLimit,
        lookupTables: mergedLookupTables,
      })
      const probeMainWire = compileKitV0Transaction({
        feePayer: connected.address,
        recentBlockhash: bh.blockhash,
        lastValidBlockHeight,
        instructions: params.mainIxs.map(audrenInstructionToSolana),
        computeUnitLimit: mainOnlyCuLimit,
        ...(params.heapSize !== undefined ? { heapSize: params.heapSize } : {}),
        lookupTables: mergedLookupTables,
      })
      if (preWire.byteLength > 1200 || probeMainWire.byteLength > 1200) {
        const offending = Math.max(preWire.byteLength, probeMainWire.byteLength)
        throw new Error(
          `Direct wallet transaction is ${offending} B (too large for Solana's 1,232 B v0 packet limit after wallet safety guards). Switch on Gateway Relay (supports 4,096 B Transaction v1) or try a simpler swap route.`,
        )
      }

      if (!isSessionStillValid()) return null
      setStatusMsg('Step 1 of 2: Approve pool/token account setup in your wallet…')
      const signedPre = await signCompiledTransactionsWithWallet(
        connected,
        params.targetCluster,
        [preWire],
        mergedLookupTables,
      )
      if (!isSessionStillValid()) return null
      params.onBroadcastStart?.()
      setStatusMsg('Step 1 of 2: Confirming setup transaction on Solana…')
      const sentPre = await sendAndConfirmSignedTransactions(params.targetCluster, signedPre)
      const preSig = sentPre[0]?.signature
      if (sentPre[0]?.pending) {
        kaminoAtaProbeCacheRef.current = {}
        void refreshPoolAndBalances(params.targetCluster, connected.address)
        throw new Error(
          `Setup step 1 (${preSig ? shortHash(preSig, 8, 6) : 'broadcast'}) is still confirming on Solana. Wait a few seconds and retry; setup will not be charged again.`,
        )
      }

      if (!isSessionStillValid()) return null
      setStatusMsg('Step 2 of 2: Fetching fresh blockhash & awaiting main transaction approval…')
      const bh2Res = await fetch(`/api/rpc/blockhash?cluster=${params.targetCluster}`)
      const bh2 = (await bh2Res.json().catch(() => ({}))) as {
        blockhash?: string
        lastValidBlockHeight?: string
        error?: string
      }
      if (!isSessionStillValid()) return null
      if (!bh2Res.ok || !bh2.blockhash) {
        kaminoAtaProbeCacheRef.current = {}
        void refreshPoolAndBalances(params.targetCluster, connected.address)
        throw new Error(
          `Setup tx (${preSig ? shortHash(preSig, 8, 6) : 'confirmed'}) succeeded, but fetching a fresh blockhash for Step 2 failed: ${bh2.error ?? `HTTP ${bh2Res.status}`}. Click Retry; setup will not be charged again.`,
        )
      }
      const mainWire = compileKitV0Transaction({
        feePayer: connected.address,
        recentBlockhash: bh2.blockhash,
        lastValidBlockHeight: BigInt(bh2.lastValidBlockHeight ?? '0'),
        instructions: params.mainIxs.map(audrenInstructionToSolana),
        computeUnitLimit: mainOnlyCuLimit,
        ...(params.heapSize !== undefined ? { heapSize: params.heapSize } : {}),
        lookupTables: mergedLookupTables,
      })
      try {
        const signedMain = await signCompiledTransactionsWithWallet(
          connected,
          params.targetCluster,
          [mainWire],
          mergedLookupTables,
        )
        if (!isSessionStillValid()) return null
        setStatusMsg('Step 2 of 2: Broadcasting main transaction to Solana…')
        const sentMain = await sendAndConfirmSignedTransactions(params.targetCluster, signedMain)
        const last = sentMain[sentMain.length - 1]
        if (!last) throw new Error('Broadcast returned no signature')
        return { signature: last.signature, slot: last.slot, pending: last.pending }
      } catch (step2Err) {
        kaminoAtaProbeCacheRef.current = {}
        void refreshPoolAndBalances(params.targetCluster, connected.address)
        const msg = formatUserActionError(step2Err)
        throw new Error(
          `Setup step 1 already succeeded${preSig ? ` (${shortHash(preSig, 8, 6)})` : ''}, but step 2 did not complete: ${msg}`,
        )
      }
    }

    let detail = 'exceeds 64 accounts'
    if (countUniqueTransactionAccounts(connected.address, combinedIxs) <= 64) {
      const wire = compileKitV0Transaction({
        feePayer: connected.address,
        recentBlockhash: bh.blockhash,
        lastValidBlockHeight,
        instructions: combinedIxs.map(audrenInstructionToSolana),
        computeUnitLimit: params.combinedCuLimit,
        lookupTables: mergedLookupTables,
      })
      detail = `is ${wire.byteLength} B (too large for Solana's 1,232 B v0 limit after wallet safety guards)`
    }
    throw new Error(
      `Direct wallet transaction ${detail}. Enable Gateway Relay (uses 4,096 B Solana Transaction v1) or switch to Economy mode.`,
    )
  }

  const fetchRootSnapshotForNotes = async (
    targetCluster: SolanaCluster,
    notesToSpend: readonly OwnedNote[],
  ): Promise<{
    history: DecodedGlobalRootHistory
    snapshot: RootSnapshotChoice
    commitment: 'finalized' | 'confirmed'
    witnessFetcher: AccountBatchFetcher
  }> => {
    const fetchFinalized = createWorkerBatchFetcher(targetCluster, 'finalized')
    const fetchConfirmed = createWorkerBatchFetcher(targetCluster, 'confirmed')
    const { history, snapshot, commitment } = await fetchGlobalRootHistory({
      poolId: 0,
      programId: AUDREN_PROGRAM_ID,
      fetchFinalized,
      fetchConfirmed,
      requiredNotes: notesToSpend.map((n) => ({ laneId: n.laneId, leafIndex: n.leafIndex })),
    })
    return {
      history,
      snapshot,
      commitment,
      witnessFetcher: commitment === 'finalized' ? fetchFinalized : fetchConfirmed,
    }
  }

  const buildLocalOrRpcWitnesses = async (params: {
    activeStore: CompactWalletStore
    fetcher: AccountBatchFetcher
    history: DecodedGlobalRootHistory
    snapshot: RootSnapshotChoice
    inputNotes: readonly OwnedNote[]
  }): Promise<{
    rootRingKind: number
    rootRingIdx: number
    superRoot: bigint
    paths: MerklePath4Ary[]
  }> => {
    const { activeStore, fetcher, history, snapshot, inputNotes } = params
    try {
      // Pass full `DecodedGlobalRootHistory` so offline `CompactWalletStore` can fall back
      // from `ROOT_RING_EPOCH` to `ROOT_RING_SLOT` locally without hitting RPC.
      const localBatch = activeStore.buildWitnessesForNotes(inputNotes, history)
      if (localBatch.paths.length === inputNotes.length) {
        return {
          rootRingKind: localBatch.rootRingKind,
          rootRingIdx: localBatch.rootRingIdx,
          superRoot: localBatch.superRoot,
          paths: localBatch.paths,
        }
      }
    } catch {
      // Fall back cleanly to ONE batched decoy-padded RPC reconstruction across all input notes
    }
    const res = await reconstructWitnessesForNotes({
      fetchBatch: fetcher,
      poolId: 0,
      notes: inputNotes.map((n) => ({ laneId: n.laneId, leafIndex: n.leafIndex })),
      rootHistory: history,
      rootSnapshot: snapshot,
      nk: keys?.nkBytes,
    })
    return {
      rootRingKind: res.rootRingKind,
      rootRingIdx: res.rootRingIdx,
      superRoot: res.superRoot,
      paths: res.paths,
    }
  }

  const handleDeposit = async () => {
    if (busy || connecting || !connected || !keys) return
    if (mainnetEphemeralGateActive) {
      setErrorMsg('Confirm your standalone local vault backup before depositing on Mainnet.')
      return
    }
    const targetCluster = cluster
    const startSession = sessionEpochRef.current
    const startVaultEpoch = vaultEpochRef.current
    const isSessionActive = () =>
      sessionEpochRef.current === startSession && clusterRef.current === targetCluster
    const isVaultActive = () =>
      vaultEpochRef.current === startVaultEpoch && clusterRef.current === targetCluster
    let broadcastStarted = false
    setBusy(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const isNativeSol = depositSource === DEPOSIT_NATIVE_SOL
      const targetMint = isNativeSol ? WSOL_MINT : depositSource
      const preDecimals = isNativeSol
        ? 9
        : (pubTokens.find((t) => t.mint === targetMint)?.decimals ?? getTokenMeta(targetMint).decimals)
      const preParsed = parseUnits(depositAmount, preDecimals)
      if (!preParsed || preParsed <= 0n) {
        throw new Error(
          `Enter a valid positive ${isNativeSol ? 'SOL' : getTokenMeta(targetMint).symbol} amount to shield.`,
        )
      }
      let liveSol = pubSolLamportsRef.current
      let liveTokens = pubTokensRef.current
      let liveLoaded = pubBalancesLoadedRef.current
      let livePartial = pubTokensPartialRef.current
      const minFeeReserve = feeFromAmount ? 100_000n : 2_000_000n
      const cachedTokBal = !isNativeSol ? liveTokens.find((t) => t.mint === targetMint) : undefined
      const cachedTokRaw = cachedTokBal ? BigInt(cachedTokBal.amount) : 0n
      const needsFreshBalanceCheck =
        !liveLoaded ||
        (isNativeSol
          ? liveSol === 0n || preParsed > liveSol || liveSol - preParsed < minFeeReserve
          : livePartial || preParsed > cachedTokRaw || liveSol < 2_000_000n)

      if (needsFreshBalanceCheck) {
        liveLoaded = false
        try {
          const freshBalRes = await fetch(
            `/api/wallet/balances?cluster=${targetCluster}&owner=${encodeURIComponent(connected.address)}`,
          )
          if (!isSessionActive()) return
          if (freshBalRes.ok) {
            const bj = (await freshBalRes.json().catch(() => ({}))) as {
              solLamports?: string
              tokens?: PublicTokenBalance[]
              partialTokens?: boolean
            }
            if (!isSessionActive()) return
            if (typeof bj.solLamports === 'string' && /^\d+$/.test(bj.solLamports)) {
              liveSol = BigInt(bj.solLamports)
              liveTokens = Array.isArray(bj.tokens) ? bj.tokens : []
              liveLoaded = true
              livePartial = Boolean(bj.partialTokens)
              pubSolLamportsRef.current = liveSol
              pubTokensRef.current = liveTokens
              pubBalancesLoadedRef.current = true
              pubTokensPartialRef.current = livePartial
              setPubSolLamports(liveSol)
              setPubTokens(liveTokens)
            }
          }
        } catch {
          // Never false-block if balance RPC is temporarily unreachable; Solana preflight validates live.
        }
      }

      if (liveLoaded) {
        if (isNativeSol) {
          if (liveSol === 0n) {
            throw new Error(
              targetCluster === 'devnet'
                ? 'Your connected wallet has 0 Devnet SOL. Get free Devnet SOL at faucet.solana.com (or try the Free Devnet Sandbox tab with no wallet).'
                : 'Your connected wallet has 0 SOL. Fund your wallet with SOL before shielding.',
            )
          }
          if (preParsed > liveSol) {
            throw new Error(
              `Requested ${depositAmount} SOL exceeds your wallet balance (${formatUnits(liveSol, 9)} SOL). Click Max to leave room for Solana fees.`,
            )
          }
          if (liveSol - preParsed < minFeeReserve) {
            throw new Error(
              `Leave at least ${feeFromAmount ? '~0.0001 SOL' : '~0.002 SOL'} in your wallet for Solana network & note rent fees (or click Max).`,
            )
          }
        } else {
          const tokBal = liveTokens.find((t) => t.mint === targetMint)
          if (tokBal || !livePartial) {
            const availRaw = tokBal ? BigInt(tokBal.amount) : 0n
            if (preParsed > availRaw) {
              throw new Error(
                `Requested amount exceeds your wallet balance (${tokBal?.uiAmountString ?? '0'} ${getTokenMeta(targetMint).symbol}).`,
              )
            }
          }
          if (liveSol < 2_000_000n) {
            throw new Error(
              'Your wallet needs at least ~0.002 SOL to pay Solana transaction & note rent fees when shielding tokens.',
            )
          }
        }
      }

      const fetcher = createWorkerBatchFetcher(targetCluster)
      const [poolRaw] = await fetcher([AUDREN.pool0Pda])
      if (!poolRaw) throw new Error(`Pool #0 is not initialized on ${targetCluster} yet`)
      const pool = decodePoolState(poolRaw)
      if (pool.paused) {
        throw new Error(
          pool.paused === PAUSE_HARD_FREEZE
            ? 'Pool #0 is cryptographically hard-frozen; deposits are disabled'
            : 'Pool #0 is currently paused; deposits are disabled',
        )
      }
      if (pool.activeLanes === 0) {
        throw new Error(`Pool #0 has no active lanes on ${targetCluster} yet`)
      }
      const poolSnapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
      const poolSnap = (await poolSnapRes.json().catch(() => ({}))) as PoolApiSnapshot
      if (!poolSnapRes.ok || !poolSnap.initialized) {
        throw new Error(
          poolSnap.error ??
            (poolSnapRes.ok
              ? `Pool #0 is not initialized on ${targetCluster} yet`
              : `Failed to fetch Pool #0 snapshot (HTTP ${poolSnapRes.status})`),
        )
      }
      if (!poolSnap.rootHistory) {
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      const poolSnapPause = normalizePauseLevel(poolSnap.paused)
      if (poolSnapPause !== 0) {
        throw new Error(
          poolSnapPause === PAUSE_HARD_FREEZE
            ? 'Pool #0 is hard-frozen; deposits are disabled'
            : 'Pool #0 is currently paused; deposits are disabled',
        )
      }
      if (
        isNativeSol &&
        feeFromAmount &&
        (poolSnap.deterministicNoteRentFee == null || !/^\d+$/.test(poolSnap.deterministicNoteRentFee))
      ) {
        throw new Error('Pool #0 snapshot is missing live deterministic note rent fee; retry before depositing')
      }
      if (!isNativeSol && (poolSnap.currentEpoch == null || !/^\d+$/.test(poolSnap.currentEpoch))) {
        throw new Error('Pool #0 snapshot is missing currentEpoch; retry to read live Token-2022 fees')
      }
      const currentEpoch =
        poolSnap.currentEpoch != null && /^\d+$/.test(poolSnap.currentEpoch)
          ? BigInt(poolSnap.currentEpoch)
          : 0n

      const tok = isNativeSol ? undefined : pubTokens.find((t) => t.mint === targetMint)
      const mintInfo = await resolveMintOnChain(targetCluster, targetMint, currentEpoch)
      if (!isSessionActive()) return
      if (!isNativeSol && mintInfo.transferHookProgram) {
        throw new Error(
          `This Token-2022 mint enforces an active TransferHook program (${shortHash(mintInfo.transferHookProgram, 6, 4)}). Automatic ExtraAccountMetaList resolution is not built into the Web Vault yet; deposit this mint via @audren-xyz/sdk or audren-client with explicit hookAccounts.`,
        )
      }
      const decimals = mintInfo.decimals ?? tok?.decimals ?? getTokenMeta(targetMint).decimals
      const amount = parseUnits(depositAmount, decimals)
      if (!amount || amount <= 0n) throw new Error('Enter a valid positive amount')

      const laneId = Number(BigInt(poolSnap.totalNotes ?? '0') % BigInt(pool.activeLanes))
      const targetLane = poolSnap.lanes?.[laneId]
      if (!targetLane) {
        throw new Error(`Pool #0 lane #${laneId} state is unavailable; retry in a moment`)
      }
      const nextLeaf = BigInt(targetLane.nextLeaf)
      const nfCount = BigInt(targetLane.nfCount)
      const subPageSeq = nextLeaf / BigInt(SUBTREE_LEAVES)
      const rootPageSeq = subPageSeq / BigInt(SUBROOTS_PER_PAGE)
      const memoPageSeq = nextLeaf / BigInt(MEMO_NOTES_PER_PAGE)

      const tokenProgram = isNativeSol
        ? CLASSIC_TOKEN_PROGRAM_ID
        : mintInfo.tokenProgram ?? tok?.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID
      const vaultAuth = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
      const vaultAta = deriveAssociatedTokenAddressSync(vaultAuth, targetMint, tokenProgram).address

      const openPagePreIxs = await ensureLanePagesPreIxs({
        cluster: targetCluster,
        fetcher,
        payer: connected.address,
        laneId,
        nextLeaf,
        nfCount,
        numOutputs: 1,
        numNfs: 0,
        subSeq: subPageSeq,
        rootSeq: rootPageSeq,
        memoSeq: memoPageSeq,
        nfSeq: 0n,
        includeOutputs: true,
      })
      const [vaultAtaRaw] = await fetcher([vaultAta])
      const ataPreIxs: AudrenInstruction[] = []
      if (!vaultAtaRaw) {
        ataPreIxs.push(
          buildCreateAtaIdempotentInstruction({
            payer: connected.address,
            ata: vaultAta,
            owner: vaultAuth,
            mint: targetMint,
            tokenProgram,
          }),
        )
      }

      const mintBytes = base58Decode(targetMint)
      const detNoteFee =
        isNativeSol && feeFromAmount ? BigInt(poolSnap.deterministicNoteRentFee!) : 0n
      const committedAmount = isNativeSol
        ? feeFromAmount
          ? amount - detNoteFee
          : amount
        : computeToken2022NetAmount(amount, mintInfo.transferFee)
      if (committedAmount <= 0n) {
        throw new Error(
          isNativeSol
            ? `Deposit amount must exceed deterministic note rent fee (${formatUnits(detNoteFee, 9)} SOL)`
            : 'Net deposit amount after Token-2022 TransferFee must be > 0',
        )
      }

      let depositPid: Uint8Array | undefined
      if (depositMemoText.trim()) {
        depositPid = encodePaymentId(depositMemoText.trim())
      }
      if (!isNativeSol && mintInfo.hasTransferFeeConfig && depositPid && mintInfo.transferFeeChangesNextEpoch) {
        throw new Error(
          'This Token-2022 mint has a scheduled transfer fee change at the next epoch boundary, so static invoice memos could become unrecoverable if confirmation crosses the epoch. Clear the private memo to use an on-chain dynamic memo (DEPOSIT_FLAG_DYNAMIC_MEMO) or wait for the next epoch.',
        )
      }
      const isCustomRecipient = Boolean(showDepositCustomRecipient && depositCustomRecipient.trim())
      let targetViewPk = keys.viewPk
      let targetSpendPkFr = keys.spendPk
      if (isCustomRecipient) {
        let parsedRec
        try {
          parsedRec = parseAudrenAddress(depositCustomRecipient.trim())
        } catch (err) {
          throw new Error(formatAudrenAddressError(depositCustomRecipient.trim(), err))
        }
        targetViewPk = parsedRec.viewPk
        targetSpendPkFr = frFromBeBytesStrict(parsedRec.spendPk)
      }

      // Token-2022 TransferFeeConfig deposits without a private invoice memo use DEPOSIT_FLAG_DYNAMIC_MEMO
      // so the on-chain program stamps the exact measured post-fee vault delta (immune to epoch fee transitions).
      const useDynamicMemo = !isNativeSol && mintInfo.hasTransferFeeConfig && !depositPid
      let tweak: bigint
      let blinding: bigint
      let memo: Uint8Array
      if (useDynamicMemo) {
        const dyn = isCustomRecipient
          ? prepareDynamicNoteMemo(targetViewPk, crypto.getRandomValues(new Uint8Array(32)))
          : prepareDynamicSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)))
        tweak = dyn.tweak
        blinding = dyn.blinding
        memo = concatBytes(dyn.dynHead34, dyn.dynMask72)
      } else {
        const enc = isCustomRecipient
          ? encryptNoteMemo(
              targetViewPk,
              crypto.getRandomValues(new Uint8Array(32)),
              committedAmount,
              mintBytes,
              depositPid,
            )
          : encryptSelfNoteMemo(
              keys.nkBytes,
              crypto.getRandomValues(new Uint8Array(32)),
              committedAmount,
              mintBytes,
              depositPid,
            )
        tweak = enc.tweak
        blinding = enc.blinding
        memo = enc.memo
      }
      const stealthOwner = deriveStealthOwner(targetSpendPkFr, tweak)

      const depositIx = isNativeSol
        ? buildDepositInstruction({
            poolId: 0,
            laneId,
            subPageSeq,
            rootPageSeq,
            memoPageSeq,
            depositor: connected.address,
            nativeSol: true,
            feeFromAmount,
            mint: WSOL_MINT,
            vaultAta,
            tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
            amount,
            stealthOwner,
            blinding,
            memo,
          })
        : buildDepositInstruction({
            poolId: 0,
            laneId,
            subPageSeq,
            rootPageSeq,
            memoPageSeq,
            depositor: connected.address,
            nativeSol: false,
            mint: targetMint,
            sourceAccount:
              tok?.ata ?? deriveAssociatedTokenAddressSync(connected.address, targetMint, tokenProgram).address,
            vaultAta,
            tokenProgram,
            amount,
            stealthOwner,
            blinding,
            memo,
            dynamicMemo: useDynamicMemo,
          })

      const depositAtaCu = ataPreIxs.length * (tokenProgram === TOKEN_2022_PROGRAM_ID ? 45_000 : 30_000)
      const depositMainCu = Math.min(
        1_400_000,
        recommendedDepositCuLimit({
          hasTransferHook: mintInfo.hasTransferHook,
          openPageCount: 0,
          createAtaCount: 0,
        }),
      )
      const baseCuLimit = Math.min(1_400_000, depositMainCu + depositAtaCu)
      const combinedCuLimit = Math.min(
        1_400_000,
        recommendedDepositCuLimit({
          hasTransferHook: mintInfo.hasTransferHook,
          openPageCount: openPagePreIxs.length,
          createAtaCount: 0,
        }) + depositAtaCu,
      )

      if (!isSessionActive()) return
      setStatusMsg('Waiting for wallet approval…')
      const res = await signAndBroadcastDirect({
        mainIxs: [depositIx],
        openPagePreIxs,
        otherPreIxs: ataPreIxs,
        otherPreCuLimit: depositAtaCu,
        mainOnlyCuLimit: depositMainCu,
        baseCuLimit,
        combinedCuLimit,
        expectedSession: startSession,
        targetCluster,
        onBroadcastStart: () => {
          broadcastStarted = true
        },
      })

      if (!res || !isVaultActive()) return
      const customRecTrimmed = showDepositCustomRecipient ? depositCustomRecipient.trim() : ''
      const sym = getTokenMeta(targetMint).symbol
      setLastReceipt({
        kind: isNativeSol
          ? 'Deposit · SOL (Tag 3)'
          : mintInfo.isToken2022
            ? 'Deposit · Token-2022 (Tag 3)'
            : 'Deposit · SPL (Tag 3)',
        category: 'deposit',
        signature: res.signature,
        cluster: targetCluster,
        relayed: false,
        pending: res.pending,
        isSelfDeposit: !customRecTrimmed,
        walletAddress: connectedAddrRef.current,
        walletLabel: connected?.name ?? 'connected wallet',
        summary: res.pending
          ? `Submitted ${depositAmount} ${sym} deposit to Solana; confirmation timed out at the proxy. Check Solscan and click Sync RPC before retrying.`
          : `Shielded ${depositAmount} ${sym}${mintInfo.isToken2022 ? ' (Token-2022)' : ''}${
              customRecTrimmed ? ` to ${shortHash(customRecTrimmed, 10, 6)}` : ' into Pool #0 (instant spend ready)'
            }`,
      })
      setDepositAmount('')
      setDepositMemoText('')
      setDepositCustomRecipient('')
      setShowDepositCustomRecipient(false)
      setStatusMsg(
        res.pending
          ? 'Deposit broadcast submitted (confirmation pending). Syncing private balance…'
          : 'Deposit confirmed. Syncing private balance…',
      )
      await syncVault(keys, targetCluster, store, walletScope)
      if (!isVaultActive()) return
      await refreshPoolAndBalances(targetCluster, connectedAddrRef.current)
    } catch (err) {
      if (broadcastStarted ? isVaultActive() : isSessionActive()) {
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setBusy(false)
    }
  }

  const handleTransactAction = async (
    mode: 'send' | 'withdraw',
    opts?: { overrideNotes?: readonly OwnedNote[]; allowWhileBusy?: boolean },
  ) => {
    if (isWatchOnly) {
      setStatusMsg(null)
      setErrorMsg('Watch-only Mode 2 vault has zero spend authority and cannot sign transfers or withdrawals.')
      return
    }
    const workingNotes = opts?.overrideNotes ?? activeMintNotes
    if ((!opts?.allowWhileBusy && busy) || connecting || !keys || !store || workingNotes.length === 0) return
    const workingTotal = workingNotes.reduce((s, n) => s + n.amount, 0n)
    const workingMaxPair = (() => {
      const desc = [...workingNotes].sort((a, b) => (a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : 0))
      return (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n)
    })()
    const targetCluster = cluster
    const startSession = sessionEpochRef.current
    const startVaultEpoch = vaultEpochRef.current
    const isSessionActive = () =>
      sessionEpochRef.current === startSession && clusterRef.current === targetCluster
    const isVaultActive = () =>
      vaultEpochRef.current === startVaultEpoch && clusterRef.current === targetCluster
    const isPreSubmitActive = () => (useRelayer ? isVaultActive() : isSessionActive())
    const initialMaxWithdraw = lastQuotedMaxWithdrawRef.current
    let broadcastStarted = false
    setBusy(true)
    setErrorMsg(null)
    setStatusMsg('Loading GlobalRootHistory and building local 4-ary Depth-20 Merkle witness…')
    let sponsoredSkippedRecipientAta = false
    try {
      const mintStr = activeMintStr
      const mintBytes = base58Decode(mintStr)
      const fetcher = createWorkerBatchFetcher(targetCluster)
      const snapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
      const snap = (await snapRes.json().catch(() => ({}))) as PoolApiSnapshot
      if (!snapRes.ok || !snap.initialized) {
        throw new Error(
          snap.error ??
            (snapRes.ok
              ? `Pool #0 is not initialized on ${targetCluster} yet`
              : `Failed to fetch Pool #0 snapshot (HTTP ${snapRes.status})`),
        )
      }
      if (!snap.rootHistory) {
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      const pauseLevel = normalizePauseLevel(snap.paused)
      const poolPaused = pauseLevel > 0
      if (pauseLevel === PAUSE_HARD_FREEZE) {
        throw new Error(
          'Pool #0 is cryptographically hard-frozen; all spends and withdrawals are disabled.',
        )
      }
      if (mode === 'send' && poolPaused) {
        throw new Error('Pool #0 is currently paused; private sends are disabled. Full exits remain open.')
      }
      const activeLanes = snap.activeLanes ?? 0
      if (!Number.isInteger(activeLanes) || activeLanes <= 0) {
        throw new Error(`Pool #0 has no active lanes on ${targetCluster} yet`)
      }
      if (
        mode === 'withdraw' &&
        !useRelayer &&
        (snap.currentEpoch == null || !/^\d+$/.test(snap.currentEpoch))
      ) {
        throw new Error('Pool #0 snapshot is missing currentEpoch; retry to read live Token-2022 fees')
      }
      const currentEpoch =
        snap.currentEpoch != null && /^\d+$/.test(snap.currentEpoch) ? BigInt(snap.currentEpoch) : 0n
      const localMeta = getTokenMeta(mintStr)
      if (!localMeta.decimalsKnown && !(mode === 'withdraw' && !useRelayer)) {
        throw new Error(
          `On-chain decimals for ${localMeta.symbol} are not resolved yet. Click "Resolve token decimals" before entering human token amounts.`,
        )
      }
      const wellKnownMint = WELL_KNOWN_TOKENS[mintStr]
      // Privacy invariant: NEVER issue pinpoint `/api/rpc/accounts` mint lookups for Private Send
      // OR for Relayed Withdraw (`useRelayer === true`). In relayed mode, derive `tokenProgram`
      // from bundled `WELL_KNOWN_TOKENS` + the external Privacy Relayer's `/v1/fee-quote` response.
      const mintInfo =
        mode === 'withdraw' && !useRelayer
          ? await resolveMintOnChain(targetCluster, mintStr, currentEpoch)
          : {
              tokenProgram:
                wellKnownMint?.tokenProgram ?? localMeta.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID,
              isToken2022:
                (wellKnownMint?.tokenProgram ?? localMeta.tokenProgram) === TOKEN_2022_PROGRAM_ID,
              decimals: wellKnownMint?.decimals ?? localMeta.decimals,
              transferFee: null,
              transferHookProgram: null as string | null,
              hasTransferHook: false,
            }
      if (!isPreSubmitActive()) return
      if (mode === 'withdraw' && mintInfo.transferHookProgram) {
        throw new Error(
          `This Token-2022 mint enforces an active TransferHook program (${shortHash(mintInfo.transferHookProgram, 6, 4)}). Automatic ExtraAccountMetaList resolution is not built into the Web Vault yet; withdraw this mint via @audren-xyz/sdk or audren-client with explicit hookAccounts.`,
        )
      }
      if (mode === 'withdraw' && !useRelayer && mintInfo.decimals !== null) {
        hydrateMintMeta(mintStr, mintInfo.decimals, mintInfo.tokenProgram, { trusted: true })
        if (!localMeta.decimalsKnown || mintInfo.decimals !== localMeta.decimals) {
          setWithdrawAmount('')
          lastQuotedMaxWithdrawRef.current = null
          throw new Error(
            `Synced on-chain decimals (${mintInfo.decimals}) for ${localMeta.symbol}. Re-enter the amount or click Max to continue.`,
          )
        }
      }
      const decimals = mintInfo.decimals ?? localMeta.decimals
      const symbol = localMeta.symbol
      const parsedAmount = parseUnits(mode === 'send' ? sendAmount : withdrawAmount, decimals)
      if (!parsedAmount || parsedAmount <= 0n) {
        throw new Error(`Enter a valid positive ${symbol} amount`)
      }
      let amount = parsedAmount

      if (mode === 'send') {
        try {
          parseAudrenAddress(sendRecipient.trim())
        } catch (err) {
          throw new Error(formatAudrenAddressError(sendRecipient.trim(), err))
        }
      }

      const currentWithdrawMaxKey = buildMaxWithdrawKey({
        cluster: targetCluster,
        relayUrl,
        authEpoch: gatewayAuthEpoch,
        mint: mintStr,
        amountStr: withdrawAmount.trim(),
        maxSpendableNotePairStr: maxSpendableNotePair.toString(),
        economyMode,
        unwrapWsol,
        poolPaused: poolPausedFlag,
        missingAtaCount: effectiveRelayedMissingAta,
      })
      const currentWithdrawMaxKeyLive = buildMaxWithdrawKey({
        cluster: targetCluster,
        relayUrl,
        authEpoch: gatewayAuthEpoch,
        mint: mintStr,
        amountStr: withdrawAmount.trim(),
        maxSpendableNotePairStr: maxSpendableNotePair.toString(),
        economyMode,
        unwrapWsol,
        poolPaused,
        missingAtaCount: effectiveRelayedMissingAta,
      })
      const wasMaxWithdrawClick =
        mode === 'withdraw' &&
        (initialMaxWithdraw?.key === currentWithdrawMaxKey ||
          initialMaxWithdraw?.key === currentWithdrawMaxKeyLive)
      const quotedMaxFee = wasMaxWithdrawClick ? (initialMaxWithdraw?.quotedFee ?? 0n) : 0n
      const quotedMaxBillingMode = wasMaxWithdrawClick
        ? (initialMaxWithdraw?.billingMode ?? null)
        : null
      const allowCliffMaxSelfPayFold =
        wasMaxWithdrawClick && quotedMaxBillingMode === 'self_paying' && quotedMaxFee > 0n

      // When submitting a Max Withdraw that quoted a self-paying fee (including
      // Regime-3 cliff-band balances on 3+ note wallets), select notes covering `amount + quotedMaxFee`
      // upfront so note selection picks the full `maxSpendableNotePair` rather than a smaller pair.
      const initialSelectTarget =
        useRelayer && allowCliffMaxSelfPayFold ? amount + quotedMaxFee : amount
      let inputNotes = selectInputNotesForMint(workingNotes, initialSelectTarget, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      })
      if (!inputNotes) {
        throw new Error(
          workingNotes.length >= 3 && amount <= workingTotal
            ? `Amount spans more than 2 notes (largest pair is ${formatUnits(workingMaxPair, decimals)} ${symbol}). Click "Consolidate" to merge your notes first (batches up to 4 parallel 2-to-1 merges when supported by your gateway, or 1 merge per tx otherwise).`
            : `Amount must be between 0 and ${formatUnits(workingMaxPair, decimals)} ${symbol}`,
        )
      }
      let totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
      let omitNf1 = inputNotes.length === 1 && economyMode

      let payerPubkey = connected?.address ?? ''
      let feeOwnerPubkey = payerPubkey
      let allowedWithdrawFeeOwners: string[] = [payerPubkey]
      let relayerFeeAmount = 0n
      let relayerFeeRecipient: string | null = null
      let feeShieldedAddr: string | null = null
      let needsFeeAtaSetup = false
      let relayerFeeBps = 0
      let relayerFeeRecipientExists = false
      const relayClient = createRelayClient(relayUrl)

      const isWsolUnwrap = mode === 'withdraw' && mintStr === WSOL_MINT && unwrapWsol
      const assetMode = mode === 'send' ? ASSET_MODE_PRIVATE : ASSET_MODE_PUBLIC
      let tokenProgram = mintInfo.tokenProgram

      const rawRecipient = mode === 'withdraw' ? withdrawRecipient.trim() : null
      if (mode === 'withdraw' && (!rawRecipient || !isValidSolanaPubkey(rawRecipient))) {
        throw new Error('Enter a valid public Solana recipient address')
      }

      const computeBpsRoundingCap = (curTotalIn: bigint, feeBps: number): bigint =>
        feeBps > 0
          ? (((curTotalIn * BigInt(feeBps) + 9_999n) / 10_000n) * BigInt(feeBps + 1)) / 10_000n +
            64n
          : 64n

      const canFoldRoundingResidual = (
        curTotalIn: bigint,
        fee: bigint,
        feeBps: number,
        feeRecipient: string | null,
        feeRecExists: boolean,
      ): boolean => {
        const residual = curTotalIn - amount - fee
        if (residual <= 0n || !feeRecipient) return false
        if (fee === 0n && !feeRecExists && !(allowCliffMaxSelfPayFold && residual >= quotedMaxFee)) {
          return false
        }
        const cap = computeBpsRoundingCap(curTotalIn, feeBps)
        const maxRefFee = fee > quotedMaxFee ? fee : quotedMaxFee
        return residual <= cap || (wasMaxWithdrawClick && residual <= maxRefFee + cap)
      }

      // Privacy invariant: NEVER probe `[recipientPubkey]` against same-origin `/api/rpc/accounts`
      // when using a Privacy Relayer. In relayed mode, rely on `effectiveRelayedMissingAta` +
      // relayer idempotent `setupAtas` so the web host never correlates vault sync with public recipients.
      let missingRecipientAta =
        Boolean(rawRecipient) &&
        assetMode === ASSET_MODE_PUBLIC &&
        !isWsolUnwrap &&
        useRelayer &&
        effectiveRelayedMissingAta === 1

      interface QuotedRelayerFee {
        relayerFee: bigint
        billingMode: 'self_paying' | 'sponsored'
        feeRecipient: string | null
        feeShieldedAddress: string | null
        needsFeeAtaSetup: boolean
        feeBps: number
        feeRecipientExists: boolean
        outputCount: number
      }

      const applyRelayerFeeQuote = (q: QuotedRelayerFee) => {
        relayerFeeAmount = q.relayerFee
        relayerFeeRecipient = q.feeRecipient
        feeShieldedAddr = q.feeShieldedAddress
        needsFeeAtaSetup = q.needsFeeAtaSetup
        relayerFeeBps = q.feeBps
        relayerFeeRecipientExists = q.feeRecipientExists
      }

      let relayerSupportsShieldedSendFee = false
      const quoteRelayerFee = async (
        curOmitNf1: boolean,
        curTotalIn: bigint,
        forcedWithdrawOutputs?: number,
      ): Promise<QuotedRelayerFee> => {
        // When the gateway has no shielded FVK configured, all private transfers are
        // sponsored at 0 fee regardless of mint or amount. Skip `/v1/fee-quote` so the hidden
        // shielded `mint` is never transmitted to the relayer on submit.
        if (mode === 'send' && !relayerSupportsShieldedSendFee) {
          return {
            relayerFee: 0n,
            billingMode: 'sponsored',
            feeRecipient: null,
            feeShieldedAddress: null,
            needsFeeAtaSetup: false,
            feeBps: 0,
            feeRecipientExists: false,
            outputCount: 3,
          }
        }
        const withdrawOutCount =
          forcedWithdrawOutputs ??
          computeWithdrawOutputCount({
            amount,
            relayerFee: relayerFeeAmount > 0n ? relayerFeeAmount : withdrawFeePreview?.relayerFee ?? 0n,
            totalIn: curTotalIn,
            economyMode,
            poolPaused,
          })
        const fq =
          mode === 'send'
            ? await relayClient.getFeeQuote({
                cluster: targetCluster,
                op: 'transfer',
                mint: mintStr,
                outputCount: 3,
                omitNf1: curOmitNf1,
                relayerPubkey: payerPubkey,
              })
            : await relayClient.getFeeQuote({
                cluster: targetCluster,
                op: 'withdraw',
                mint: mintStr,
                amount: amount.toString(),
                unwrapWsol: isWsolUnwrap,
                outputCount: withdrawOutCount,
                missingAtaCount: missingRecipientAta ? 1 : 0,
                omitNf1: curOmitNf1,
                relayerPubkey: payerPubkey,
              })
        if (fq.feeMint && fq.feeMint !== mintStr) {
          throw new Error('Gateway returned a fee quote for an unexpected mint.')
        }
        if (
          mode === 'withdraw' &&
          !isWsolUnwrap &&
          !wellKnownMint &&
          !localMeta.tokenProgram &&
          (fq.feeTokenProgram === TOKEN_2022_PROGRAM_ID ||
            fq.feeTokenProgram === CLASSIC_TOKEN_PROGRAM_ID)
        ) {
          tokenProgram = fq.feeTokenProgram
        }
        if ((!fq.feeMint || fq.feeMint === mintStr) && isVaultActive()) {
          hydrateMintMeta(mintStr, undefined, fq.feeTokenProgram)
        }
        return {
          relayerFee: BigInt(fq.relayerFee || '0'),
          billingMode: fq.billingMode,
          feeRecipient: fq.feeRecipient,
          feeShieldedAddress: fq.feeShieldedAddress,
          needsFeeAtaSetup: Boolean(fq.needsFeeAtaSetup),
          feeBps:
            typeof fq.feeBps === 'number' && Number.isInteger(fq.feeBps)
              ? Math.max(0, Math.min(2_000, fq.feeBps))
              : 0,
          feeRecipientExists: Boolean(fq.feeRecipientExists),
          outputCount: mode === 'withdraw' ? withdrawOutCount : 3,
        }
      }

      const reconcileWithdrawEconomyFee = async (
        curOmitNf1: boolean,
        curTotalIn: bigint,
        curQuote: QuotedRelayerFee,
      ): Promise<QuotedRelayerFee> => {
        if (mode !== 'withdraw' || !economyMode || poolPaused) return curQuote
        if (curQuote.outputCount === 0 && amount + curQuote.relayerFee < curTotalIn) {
          if (
            canFoldRoundingResidual(
              curTotalIn,
              curQuote.relayerFee,
              curQuote.feeBps,
              curQuote.feeRecipient,
              curQuote.feeRecipientExists,
            )
          ) {
            const folded: QuotedRelayerFee = { ...curQuote, relayerFee: curTotalIn - amount }
            applyRelayerFeeQuote(folded)
            return folded
          }
          const q1 = await quoteRelayerFee(curOmitNf1, curTotalIn, 1)
          applyRelayerFeeQuote(q1)
          return q1
        }
        if (curQuote.outputCount === 1 && amount + curQuote.relayerFee >= curTotalIn) {
          const q0 = await quoteRelayerFee(curOmitNf1, curTotalIn, 0)
          if (amount + q0.relayerFee >= curTotalIn) {
            applyRelayerFeeQuote(q0)
            return q0
          }
          if (
            canFoldRoundingResidual(
              curTotalIn,
              q0.relayerFee,
              q0.feeBps,
              q0.feeRecipient,
              q0.feeRecipientExists,
            )
          ) {
            const folded: QuotedRelayerFee = { ...q0, relayerFee: curTotalIn - amount }
            applyRelayerFeeQuote(folded)
            return folded
          }
          // Dead-zone `amount + fee0 < curTotalIn <= amount + fee1`: retain `fee1`
          // so we never emit `outputMask = 1` with an underpaid 0-output fee.
          return curQuote
        }
        return curQuote
      }

      let activeQuote: QuotedRelayerFee | null = null
      if (useRelayer) {
        if (!isVaultActive()) return
        setStatusMsg('Querying Gateway fee quote…')
        const info = await relayClient.getInfo(targetCluster)
        if (!isVaultActive()) return
        if (!info.relayerPubkey) throw new Error(`Gateway at ${relayUrl} has no fee payer configured for ${targetCluster}`)
        if (mode === 'send') {
          const privateTransferMode = await resolvePrivateTransferAccess(targetCluster, relayUrl, info)
          if (!isVaultActive()) return
          if (privateTransferMode.kind === 'unsupported') {
            throw new Error(privateTransferMode.reason)
          }
          relayerSupportsShieldedSendFee = privateTransferMode.kind === 'fvk_quote'
        }
        const activePool =
          Array.isArray(info.relayerPubkeys) && info.relayerPubkeys.length > 0
            ? info.relayerPubkeys
            : [info.relayerPubkey]
        const relayScope = `${targetCluster}|${relayUrl}`
        const pinnedPubkey =
          pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : null
        payerPubkey =
          pinnedPubkey && activePool.includes(pinnedPubkey)
            ? pinnedPubkey
            : info.relayerPubkey
        const infoFeeOwnerIsCold =
          typeof info.feeOwner === 'string' &&
          isValidSolanaPubkey(info.feeOwner) &&
          info.feeOwner !== info.relayerPubkey
        feeOwnerPubkey = infoFeeOwnerIsCold ? info.feeOwner! : payerPubkey
        allowedWithdrawFeeOwners = infoFeeOwnerIsCold
          ? [info.feeOwner!]
          : Array.from(
              new Set([
                payerPubkey,
                ...(typeof info.feeOwner === 'string' && isValidSolanaPubkey(info.feeOwner)
                  ? [info.feeOwner]
                  : []),
              ]),
            )
        pinnedRelayerRef.current = { scope: relayScope, pubkey: payerPubkey }
        let quotedOmitNf1 = omitNf1
        activeQuote = await quoteRelayerFee(omitNf1, totalIn)
        applyRelayerFeeQuote(activeQuote)
        activeQuote = await reconcileWithdrawEconomyFee(omitNf1, totalIn, activeQuote)

        const getRequiredWithFee = () =>
          amount + (mode === 'send' ? (feeShieldedAddr ? relayerFeeAmount : 0n) : relayerFeeAmount)
        const getNeededOutputCount = () =>
          mode === 'withdraw'
            ? computeWithdrawOutputCount({
                amount,
                relayerFee: relayerFeeAmount,
                totalIn,
                economyMode,
                poolPaused,
              })
            : 3

        for (let pass = 0; pass < 4; pass++) {
          const requiredWithFee = getRequiredWithFee()
          if (totalIn < requiredWithFee) {
            const expanded = selectInputNotesForMint(workingNotes, requiredWithFee, {
              economyMode,
              preferredNote: manualPreferredNote,
              stableLaneCounts,
            })
            if (!expanded) {
              throw new Error(
                mode === 'withdraw'
                  ? `Insufficient note balance to cover withdrawal + gateway fee (${formatUnits(relayerFeeAmount, decimals)} ${symbol}). Click "Max" to auto-fit.`
                  : `Insufficient note balance to cover send + gateway fee (${formatUnits(feeShieldedAddr ? relayerFeeAmount : 0n, decimals)} ${symbol}). Use "Max" to auto-fit.`,
              )
            }
            inputNotes = expanded
            totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
          }

          const nextOmitNf1 = inputNotes.length === 1 && economyMode
          omitNf1 = nextOmitNf1
          const neededOutputCount = getNeededOutputCount()
          const needsRequote =
            nextOmitNf1 !== quotedOmitNf1 || neededOutputCount > activeQuote.outputCount

          if (!needsRequote) {
            if (
              mode === 'withdraw' &&
              economyMode &&
              !poolPaused &&
              neededOutputCount < activeQuote.outputCount
            ) {
              activeQuote = await reconcileWithdrawEconomyFee(omitNf1, totalIn, activeQuote)
            }
            if (totalIn >= getRequiredWithFee()) {
              break
            }
            continue
          }

          quotedOmitNf1 = nextOmitNf1
          activeQuote = await quoteRelayerFee(
            omitNf1,
            totalIn,
            mode === 'withdraw' ? neededOutputCount : undefined,
          )
          applyRelayerFeeQuote(activeQuote)
          activeQuote = await reconcileWithdrawEconomyFee(omitNf1, totalIn, activeQuote)

          if (
            totalIn >= getRequiredWithFee() &&
            getNeededOutputCount() <= activeQuote.outputCount &&
            (inputNotes.length === 1 && economyMode) === quotedOmitNf1
          ) {
            break
          }
        }

        if (totalIn < getRequiredWithFee()) {
          throw new Error(
            mode === 'withdraw'
              ? `Insufficient note balance to cover withdrawal + gateway fee (${formatUnits(relayerFeeAmount, decimals)} ${symbol}). Click "Max" to auto-fit.`
              : `Insufficient note balance to cover send + gateway fee (${formatUnits(feeShieldedAddr ? relayerFeeAmount : 0n, decimals)} ${symbol}). Use "Max" to auto-fit.`,
          )
        }

        // Bind submit-time Send fee against scoped preview (Withdraw fee & recipient are verified
        // immediately after residual folding below so post-fold fees can never bypass validation).
        if (mode === 'send' && feeShieldedAddr && relayerFeeAmount > 0n) {
          const expectedSendScope = `${targetCluster}|${relayUrl}|${gatewayAuthEpoch}|${mintStr}`
          const matchingSendPreview =
            sendFeePreview && sendFeePreview.scope === expectedSendScope ? sendFeePreview : null
          if (!matchingSendPreview) {
            setSendFeePreview({
              scope: expectedSendScope,
              relayerFee: relayerFeeAmount,
              billingMode: activeQuote.billingMode,
              reason: 'Fee quote loaded; review and re-submit.',
              feeShieldedAddress: feeShieldedAddr,
            })
            throw new Error(
              `Gateway fee preview was unavailable before submit (${formatUnits(relayerFeeAmount, decimals)} ${symbol}). Review the updated fee and click Send again to confirm.`,
            )
          }
          if (
            matchingSendPreview.feeShieldedAddress &&
            matchingSendPreview.feeShieldedAddress !== feeShieldedAddr
          ) {
            setSendFeePreview({
              scope: expectedSendScope,
              relayerFee: relayerFeeAmount,
              billingMode: activeQuote.billingMode,
              reason: 'Shielded fee address changed; review and re-submit.',
              feeShieldedAddress: feeShieldedAddr,
            })
            throw new Error(
              'Gateway shielded fee address changed since the preview. Review the updated quote and submit again.',
            )
          }
          const maxAllowedSendFee = computeMaxAllowedRelayerFee(matchingSendPreview.relayerFee, decimals)
          if (relayerFeeAmount > maxAllowedSendFee) {
            setSendFeePreview({
              scope: expectedSendScope,
              relayerFee: relayerFeeAmount,
              billingMode: activeQuote.billingMode,
              reason: 'Gateway fee increased; review and re-submit.',
              feeShieldedAddress: feeShieldedAddr,
            })
            throw new Error(
              `Gateway fee increased from ${formatUnits(matchingSendPreview.relayerFee, decimals)} to ${formatUnits(relayerFeeAmount, decimals)} ${symbol}. Review the updated quote and submit again.`,
            )
          }
        }
      } else if (!connected) {
        throw new Error('Enable Gateway or connect a Solana wallet for Direct Self-Pay')
      }

      const recipientPubkey =
        rawRecipient && assetMode === ASSET_MODE_PUBLIC && !isWsolUnwrap
          ? deriveAssociatedTokenAddressSync(rawRecipient, mintStr, tokenProgram).address
          : rawRecipient

      if (!useRelayer && rawRecipient && recipientPubkey && assetMode === ASSET_MODE_PUBLIC && !isWsolUnwrap) {
        const [recAcc] = await fetcher([recipientPubkey])
        missingRecipientAta = !recAcc
      }

      if (mode === 'withdraw') {
        const residual = totalIn - amount - relayerFeeAmount
        if (poolPaused && residual > 0n) {
          const cap = computeBpsRoundingCap(totalIn, relayerFeeBps)
          const maxRefFee = relayerFeeAmount > quotedMaxFee ? relayerFeeAmount : quotedMaxFee
          const isRoundingOrMaxResidual =
            residual <= cap || (wasMaxWithdrawClick && residual <= maxRefFee + cap)
          if (isRoundingOrMaxResidual) {
            const isSponsoredWithoutMaxSelfPay =
              useRelayer &&
              activeQuote?.billingMode === 'sponsored' &&
              !(wasMaxWithdrawClick && quotedMaxBillingMode === 'self_paying')
            if (isSponsoredWithoutMaxSelfPay) {
              amount += residual
            } else if (
              useRelayer &&
              relayerFeeRecipient &&
              (relayerFeeAmount > 0n ||
                relayerFeeRecipientExists ||
                (allowCliffMaxSelfPayFold && residual >= quotedMaxFee))
            ) {
              relayerFeeAmount += residual
            } else if (!useRelayer || relayerFeeAmount === 0n) {
              amount += residual
            }
          }
        } else if (
          !poolPaused &&
          useRelayer &&
          residual > 0n &&
          (economyMode || (wasMaxWithdrawClick && relayerFeeAmount === 0n)) &&
          canFoldRoundingResidual(
            totalIn,
            relayerFeeAmount,
            relayerFeeBps,
            relayerFeeRecipient,
            relayerFeeRecipientExists,
          )
        ) {
          relayerFeeAmount += residual
        }
      }

      // Bind final post-fold Withdraw relayer fee & fee recipient against scoped preview and
      // active relayer identity (runs AFTER residual folding so no folded residual can ever bypass
      // recipient verification or silently drain shielded change).
      if (useRelayer && mode === 'withdraw' && relayerFeeAmount > 0n) {
        const matchedOwner = allowedWithdrawFeeOwners.find((owner) => {
          const expected = isWsolUnwrap
            ? owner
            : deriveAssociatedTokenAddressSync(owner, mintStr, tokenProgram).address
          return relayerFeeRecipient === expected
        })
        if (!relayerFeeRecipient || !matchedOwner) {
          throw new Error(
            'Gateway returned an unexpected fee recipient that does not match the active gateway fee owner.',
          )
        }
        feeOwnerPubkey = matchedOwner
        const expectedWithdrawScope = `${targetCluster}|${relayUrl}|${gatewayAuthEpoch}|${mintStr}|${withdrawAmount.trim()}|${unwrapWsol}|${effectiveRelayedMissingAta}|${economyMode}`
        const matchingWithdrawPreview =
          withdrawFeePreview && withdrawFeePreview.scope === expectedWithdrawScope
            ? withdrawFeePreview
            : null
        const billingModeForPreview = activeQuote?.billingMode ?? 'self_paying'
        if (!matchingWithdrawPreview) {
          setWithdrawFeePreview({
            scope: expectedWithdrawScope,
            relayerFee: relayerFeeAmount,
            billingMode: billingModeForPreview,
            reason: 'Fee quote loaded; review and re-submit.',
            feeRecipient: relayerFeeRecipient,
          })
          throw new Error(
            `Gateway fee preview was unavailable before submit (${formatUnits(relayerFeeAmount, decimals)} ${symbol}). Review the updated fee and click Withdraw again to confirm.`,
          )
        }
        if (
          matchingWithdrawPreview.feeRecipient &&
          matchingWithdrawPreview.feeRecipient !== relayerFeeRecipient
        ) {
          setWithdrawFeePreview({
            scope: expectedWithdrawScope,
            relayerFee: relayerFeeAmount,
            billingMode: billingModeForPreview,
            reason: 'Fee recipient changed; review and re-submit.',
            feeRecipient: relayerFeeRecipient,
          })
          throw new Error(
            'Gateway fee recipient changed since the fee preview. Review the updated quote and submit again.',
          )
        }
        const maxAllowedFee = computeMaxAllowedRelayerFee(matchingWithdrawPreview.relayerFee, decimals)
        if (relayerFeeAmount > maxAllowedFee) {
          setWithdrawFeePreview({
            scope: expectedWithdrawScope,
            relayerFee: relayerFeeAmount,
            billingMode: billingModeForPreview,
            reason: 'Gateway fee increased; review and re-submit.',
            feeRecipient: relayerFeeRecipient,
          })
          throw new Error(
            `Gateway fee increased from ${formatUnits(matchingWithdrawPreview.relayerFee, decimals)} to ${formatUnits(relayerFeeAmount, decimals)} ${symbol}. Review the updated quote and submit again.`,
          )
        }
      }

      if (mode === 'withdraw' && poolPaused && totalIn - amount - relayerFeeAmount > 0n) {
        throw new Error(
          'Pool #0 is currently paused: only full withdrawals are allowed. Click "Max" to withdraw the full note balance.',
        )
      }

      if (inputNotes.length > 1) omitNf1 = false

      const {
        history: rootHistory,
        snapshot: rootSnapshot,
        witnessFetcher,
      } = await fetchRootSnapshotForNotes(targetCluster, inputNotes)
      const witnessBatch = await buildLocalOrRpcWitnesses({
        activeStore: store,
        fetcher: witnessFetcher,
        history: rootHistory,
        snapshot: rootSnapshot,
        inputNotes,
      })
      const superRoot = witnessBatch.superRoot

      const outLaneId = pickRandomLaneId(activeLanes)
      const outLane = snap.lanes?.[outLaneId]
      if (!outLane) {
        throw new Error(`Pool #0 lane #${outLaneId} state is unavailable; retry in a moment`)
      }
      const outNextLeaf = BigInt(outLane.nextLeaf)
      const outNfCount = BigInt(outLane.nfCount)

      const assetId = deriveAssetId(mintBytes)
      const buildRealInput = (note: OwnedNote, path: MerklePath4Ary): JoinSplitInputWitness => ({
        isDummy: false,
        spendSk: keys.spendSk,
        tweak: frFromBeBytesStrict(note.tweak),
        assetId,
        amount: note.amount,
        blinding: frFromBeBytesStrict(note.blinding),
        merklePath: path,
      })
      const inputs: [JoinSplitInputWitness, JoinSplitInputWitness] = [
        buildRealInput(inputNotes[0]!, witnessBatch.paths[0]!),
        inputNotes[1]
          ? buildRealInput(inputNotes[1]!, witnessBatch.paths[1]!)
          : dummyInputWitness(keys.spendSk, assetId, randomFr()),
      ]

      const outputs: [JoinSplitOutputWitness, JoinSplitOutputWitness, JoinSplitOutputWitness] = [
        dummyOutputWitness(assetId, randomFr()),
        dummyOutputWitness(assetId, randomFr()),
        dummyOutputWitness(assetId, randomFr()),
      ]
      const memos: Uint8Array[] = []
      let outputMask = 0

      if (mode === 'send') {
        const effectiveShieldedFee = feeShieldedAddr ? relayerFeeAmount : 0n
        const rec = parseAudrenAddress(sendRecipient.trim())
        const changeAmt = totalIn - amount - effectiveShieldedFee
        if (changeAmt < 0n) {
          throw new Error(
            `Insufficient note balance to cover send + gateway fee (${formatUnits(effectiveShieldedFee, decimals)} ${symbol}). Use "Max" to auto-fit.`,
          )
        }

        // Uniform outputMask = 0b111: always emit 3 indistinguishable versioned 106 B memos
        // and CSPRNG-shuffle output positions so recipient/change/pad slots are not fixed.
        // Shielded cm2 relayer fee notes remain in slot 2 (`cm2`) for FVK verification.
        let sendPid: Uint8Array | undefined
        if (
          paymentRequestRef.current?.paymentIdBytes &&
          paymentRequestRef.current.memo === sendMemoText &&
          paymentRequestRef.current.address === sendRecipient.trim()
        ) {
          sendPid = paymentRequestRef.current.paymentIdBytes
        } else if (sendMemoText.trim()) {
          sendPid = encodePaymentId(sendMemoText.trim())
        }
        const mRec = encryptNoteMemo(
          rec.viewPk,
          crypto.getRandomValues(new Uint8Array(32)),
          amount,
          mintBytes,
          sendPid,
        )
        const recOwner = deriveStealthOwner(frFromBeBytesStrict(rec.spendPk), mRec.tweak)
        const recSlot = {
          witness: { stealthOwner: recOwner, assetId, amount, blinding: mRec.blinding },
          memo: mRec.memo,
        }

        let changeSlot: { witness: JoinSplitOutputWitness; memo: Uint8Array }
        if (changeAmt > 0n) {
          const mCh = encryptSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)), changeAmt, mintBytes)
          const chOwner = deriveStealthOwner(keys.spendPk, mCh.tweak)
          changeSlot = {
            witness: { stealthOwner: chOwner, assetId, amount: changeAmt, blinding: mCh.blinding },
            memo: mCh.memo,
          }
        } else {
          changeSlot = createZeroDummyOutput(assetId, mintBytes)
        }

        const hasShieldedCm2Fee = effectiveShieldedFee > 0n && Boolean(feeShieldedAddr)
        let thirdSlot: { witness: JoinSplitOutputWitness; memo: Uint8Array }
        if (hasShieldedCm2Fee && feeShieldedAddr) {
          const feeRec = parseAudrenAddress(feeShieldedAddr)
          const mFee = encryptNoteMemo(
            feeRec.viewPk,
            crypto.getRandomValues(new Uint8Array(32)),
            effectiveShieldedFee,
            mintBytes,
          )
          const feeOwner = deriveStealthOwner(frFromBeBytesStrict(feeRec.spendPk), mFee.tweak)
          thirdSlot = {
            witness: { stealthOwner: feeOwner, assetId, amount: effectiveShieldedFee, blinding: mFee.blinding },
            memo: mFee.memo,
          }
        } else {
          thirdSlot = createZeroDummyOutput(assetId, mintBytes)
        }

        const orderedSlots = hasShieldedCm2Fee
          ? [...shuffleWithCsprng([recSlot, changeSlot]), thirdSlot]
          : shuffleWithCsprng([recSlot, changeSlot, thirdSlot])
        outputs[0] = orderedSlots[0]!.witness
        outputs[1] = orderedSlots[1]!.witness
        outputs[2] = orderedSlots[2]!.witness
        memos.push(orderedSlots[0]!.memo, orderedSlots[1]!.memo, orderedSlots[2]!.memo)
        outputMask = 0b111
      } else {
        const changeAmt = totalIn - amount - relayerFeeAmount
        if (changeAmt < 0n) {
          throw new Error(
            `Insufficient note balance to cover withdrawal + gateway fee (${formatUnits(relayerFeeAmount, decimals)} ${symbol}). Click "Max" to auto-fit.`,
          )
        }
        if (changeAmt > 0n) {
          const mCh = encryptSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)), changeAmt, mintBytes)
          const chOwner = deriveStealthOwner(keys.spendPk, mCh.tweak)
          outputs[0] = { stealthOwner: chOwner, assetId, amount: changeAmt, blinding: mCh.blinding }
          outputMask = 1
          memos.push(mCh.memo)
        } else if (!economyMode && !poolPaused) {
          // Default privacy mode on unpaused pools: pad full withdrawals to outputMask = 1
          // so full exits are indistinguishable on-chain from partial withdrawals with change.
          const padCh = createZeroDummyOutput(assetId, mintBytes)
          outputs[0] = padCh.witness
          outputMask = 1
          memos.push(padCh.memo)
        }
      }

      const roll = computePageRollovers({
        leafCount: outNextLeaf,
        outputCount: popcount3(outputMask),
        nfCount: outNfCount,
        spentNullifiers: omitNf1 ? 1 : 2,
      })
      const outSubSeq = BigInt(roll.outSubSeq)
      const outRootSeq = BigInt(roll.outRootSeq)
      const outMemoSeq = BigInt(roll.outMemoSeq)
      const outNfSeq = BigInt(roll.nfPageSeq)
      const nextSubSeq = roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null
      const nextRootSeq = roll.nextRootSeq !== undefined ? BigInt(roll.nextRootSeq) : null
      const nextMemoSeq = roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null
      const nextNfSeq = roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null

      const memosConcat = concatBytes(...memos)

      const pubOutAmt = mode === 'withdraw' ? amount : 0n
      const pubFeeAmt = mode === 'withdraw' ? relayerFeeAmount : 0n
      const pubAssetIdBytes = mode === 'withdraw' ? frToBeBytes(assetId) : new Uint8Array(32)

      const ctxHash = computeTransactCtxHash({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        outLaneId,
        outputMask,
        assetMode,
        unwrapWsol: isWsolUnwrap,
        recipient: recipientPubkey,
        relayerFeeRecipient: pubFeeAmt > 0n ? relayerFeeRecipient : null,
        publicAssetId: pubAssetIdBytes,
        publicAmountOut: pubOutAmt,
        relayerFeeAmount: pubFeeAmt,
        memosBytes: memosConcat,
      })

      if (!isPreSubmitActive()) return
      setStatusMsg('Generating 192-byte BN254 Groth16 proof in Web Worker…')
      const { result, elapsedMs } = await proveJoinsplitInBrowser({
        superRoot,
        txAssetId: assetId,
        publicAssetId: mode === 'withdraw' ? assetId : 0n,
        publicAmountOut: pubOutAmt,
        relayerFeeAmount: pubFeeAmt,
        ctxHash,
        omitNf1,
        inputs,
        outputs,
      })
      if (!isPreSubmitActive()) return

      const vaultAuth = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
      const ix = buildTransactInstruction({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        rootRingKind: witnessBatch.rootRingKind,
        rootRingIdx: witnessBatch.rootRingIdx,
        outLaneId,
        outSubSeq,
        outRootSeq,
        outMemoSeq,
        outNfSeq,
        rollover: { nextSubSeq, nextMemoSeq, nextNfSeq },
        payer: payerPubkey,
        proof192: result.proof192,
        nf0: result.nf0,
        nf1: result.nf1,
        cm0: result.cm0,
        cm1: result.cm1,
        cm2: result.cm2,
        outputMask,
        assetMode,
        unwrapWsol: isWsolUnwrap,
        publicAmountOut: pubOutAmt,
        relayerFeeAmount: pubFeeAmt,
        memosBytes: memosConcat,
        recipient: recipientPubkey ?? undefined,
        relayerFeeRecipient: pubFeeAmt > 0n ? relayerFeeRecipient ?? undefined : undefined,
        publicOutflow:
          assetMode === ASSET_MODE_PUBLIC
            ? {
                mint: mintStr,
                vaultAta: deriveAssociatedTokenAddressSync(vaultAuth, mintStr, tokenProgram).address,
                tokenProgram,
              }
            : null,
      })

      const hasWithdrawHook =
        assetMode === ASSET_MODE_PUBLIC &&
        !isWsolUnwrap &&
        (mintInfo.hasTransferHook || (useRelayer && tokenProgram === TOKEN_2022_PROGRAM_ID))

      let signature: string
      let receiptPending = false
      if (useRelayer) {
        const setupAtas: RelaySetupAta[] = []
        const hasSelfPayCoverage =
          activeQuote?.billingMode === 'self_paying' ||
          (wasMaxWithdrawClick &&
            quotedMaxBillingMode === 'self_paying' &&
            quotedMaxFee > 0n &&
            pubFeeAmt >= quotedMaxFee)
        if (assetMode === ASSET_MODE_PUBLIC && !isWsolUnwrap) {
          if (missingRecipientAta && pubFeeAmt > 0n && hasSelfPayCoverage && rawRecipient) {
            setupAtas.push({ owner: rawRecipient, mint: mintStr, tokenProgram })
          } else if (missingRecipientAta) {
            sponsoredSkippedRecipientAta = true
          }
          if (pubFeeAmt > 0n && (needsFeeAtaSetup || !relayerFeeRecipientExists)) {
            setupAtas.push({ owner: feeOwnerPubkey, mint: mintStr, tokenProgram })
          }
        }
        const relayAtaCu = setupAtas.reduce(
          (sum, ata) => sum + (ata.tokenProgram === TOKEN_2022_PROGRAM_ID ? 45_000 : 30_000),
          0,
        )
        if (!isVaultActive()) return
        setStatusMsg('Submitting zero-signer proof to Audren Gateway…')
        const sub = await relayClient.submitRelayedInstruction({
          cluster: targetCluster,
          instructionDataB64: toBase64(ix.data),
          accounts: ix.accounts,
          ...(setupAtas.length > 0 ? { setupAtas } : {}),
          computeUnitLimit: Math.min(
            1_400_000,
            recommendedTransactCuLimit({
              assetMode,
              outputMask,
              hasTransferHook: hasWithdrawHook,
              createAtaCount: 0,
            }) + relayAtaCu,
          ),
        })
        signature = sub.signature
        if (sub.status === 'sent_unconfirmed') {
          receiptPending = true
        }
      } else {
        const openPagePreIxs = await ensureLanePagesPreIxs({
          cluster: targetCluster,
          fetcher,
          payer: payerPubkey,
          laneId: outLaneId,
          nextLeaf: outNextLeaf,
          nfCount: outNfCount,
          numOutputs: popcount3(outputMask),
          numNfs: omitNf1 ? 1 : 2,
          subSeq: outSubSeq,
          rootSeq: outRootSeq,
          memoSeq: outMemoSeq,
          nfSeq: outNfSeq,
          nextSubSeq,
          nextRootSeq,
          nextMemoSeq,
          nextNfSeq,
          includeOutputs: outputMask !== 0,
        })
        if (!isSessionActive()) return
        const otherPreIxs: AudrenInstruction[] = []
        if (missingRecipientAta && rawRecipient && recipientPubkey) {
          otherPreIxs.push(
            buildCreateAtaIdempotentInstruction({
              payer: payerPubkey,
              ata: recipientPubkey,
              owner: rawRecipient,
              mint: mintStr,
              tokenProgram,
            }),
          )
        }
        const directAtaCu =
          otherPreIxs.length * (tokenProgram === TOKEN_2022_PROGRAM_ID ? 45_000 : 30_000)
        const transactMainCu = Math.min(
          1_400_000,
          recommendedTransactCuLimit({
            assetMode,
            outputMask,
            hasTransferHook: hasWithdrawHook,
            openPageCount: 0,
            createAtaCount: 0,
          }),
        )
        const baseCuLimit = Math.min(1_400_000, transactMainCu + directAtaCu)
        const combinedCuLimit = Math.min(
          1_400_000,
          recommendedTransactCuLimit({
            assetMode,
            outputMask,
            hasTransferHook: hasWithdrawHook,
            openPageCount: openPagePreIxs.length,
            createAtaCount: 0,
          }) + directAtaCu,
        )
        if (!isSessionActive()) return
        setStatusMsg('Waiting for wallet approval…')
        const sent = await signAndBroadcastDirect({
          mainIxs: [ix],
          openPagePreIxs,
          otherPreIxs,
          otherPreCuLimit: directAtaCu,
          mainOnlyCuLimit: transactMainCu,
          baseCuLimit,
          combinedCuLimit,
          expectedSession: startSession,
          targetCluster,
          onBroadcastStart: () => {
            broadcastStarted = true
          },
        })
        if (!sent) return
        signature = sent.signature
        receiptPending = Boolean(sent.pending)
      }

      if (!isVaultActive()) return
      if (mode === 'withdraw') {
        lastQuotedMaxWithdrawRef.current = null
      }
      const receiptGatewayHost = (() => {
        try {
          return new URL(relayUrl).host
        } catch {
          return relayUrl
        }
      })()
      setLastReceipt({
        kind: mode === 'send' ? 'Transact Private Transfer (Tag 5)' : 'Transact Withdraw (Tag 5)',
        category: mode === 'send' ? 'send' : 'withdraw',
        signature,
        cluster: targetCluster,
        proverMs: elapsedMs,
        relayed: useRelayer,
        pending: receiptPending,
        gatewayHost: useRelayer ? receiptGatewayHost : undefined,
        walletAddress: connectedAddrRef.current,
        walletLabel: connected?.name ?? 'connected wallet',
        summary: receiptPending
          ? 'Transaction submitted to Solana; confirmation timed out at the proxy. Check Solscan and click Sync RPC before retrying.'
          : mode === 'send'
            ? `Sent ${sendAmount} ${symbol} privately (${inputNotes.length} ${inputNotes.length === 1 ? 'note' : 'notes'} · 192 B Groth16 · ${witnessBatch.rootRingKind === ROOT_RING_EPOCH ? 'epoch' : 'slot'} ring #${witnessBatch.rootRingIdx})`
            : `Withdrew ${withdrawAmount} ${symbol}${isWsolUnwrap ? ' as native SOL' : ''}${inputNotes.length === 2 ? ' (2-note consolidation)' : ''}`,
      })
      if (mode === 'withdraw') {
        setWithdrawAmount('')
        setWithdrawFeePreview(null)
        lastQuotedMaxWithdrawRef.current = null
      } else {
        setSendAmount('')
        setSendMemoText('')
        setSendFeePreview(null)
        setPaymentRequestBanner(null)
        paymentRequestRef.current = null
      }
      setStatusMsg(
        receiptPending
          ? 'Broadcast submitted (confirmation pending). Syncing private balance…'
          : 'Confirmed. Syncing private balance…',
      )
      await syncVault(keys, targetCluster, store, walletScope)
      if (!isVaultActive()) return
      await refreshPoolAndBalances(targetCluster, connectedAddrRef.current)
    } catch (err) {
      if (useRelayer || broadcastStarted ? isVaultActive() : isSessionActive()) {
        if (err instanceof AudrenGatewayError && err.code === 'BROADCAST_AMBIGUOUS' && err.signature) {
          setLastReceipt({
            kind: mode === 'send' ? 'Transact Private Transfer (Tag 5)' : 'Transact Withdraw (Tag 5)',
            category: mode === 'send' ? 'send' : 'withdraw',
            signature: err.signature,
            cluster: targetCluster,
            relayed: true,
            pending: true,
            walletAddress: connectedAddrRef.current,
            walletLabel: connected?.name ?? 'connected wallet',
            summary:
              'Gateway broadcast outcome is pending confirmation on Solana. Check Solscan and click Sync RPC before retrying so you do not resubmit the same spend.',
          })
          setStatusMsg('Relayed broadcast is pending confirmation. Syncing private balance…')
          void syncVault(keys, targetCluster, store, walletScope).catch(() => {})
          return
        }
        const rawMsg = formatUserActionError(err)
        setStatusMsg(null)
        if (
          sponsoredSkippedRecipientAta &&
          /AccountNotInitialized|InvalidAccountData|UninitializedAccount|InvalidAccountOwner|InvalidTokenAccount|6020|0x1784/i.test(
            rawMsg,
          )
        ) {
          setErrorMsg(
            `Recipient token account does not exist yet. Sponsored relays cannot create new recipient token accounts; switch to Direct Self-Pay or withdraw a self-paying amount instead. (${rawMsg})`,
          )
        } else {
          setErrorMsg(rawMsg)
        }
      }
    } finally {
      setBusy(false)
    }
  }

  /**
   * Batch up to 4 parallel 2 -> 1 private `Transact` merges into a single Solana Transaction v1
   * via `submitRelayedInstruction({ instructions })` (or single-prompt multi-tx signing in Direct mode).
   */
  const handleBatchMergeNotes = async (
    mintStr: string,
    opts?: { allowWhileBusy?: boolean; keepBusyOnSuccess?: boolean; overrideNotes?: readonly OwnedNote[] },
  ): Promise<OwnedNote[] | null> => {
    if (isWatchOnly) {
      setErrorMsg('Watch-only Mode 2 vault has zero spend authority and cannot consolidate notes.')
      return null
    }
    if ((!opts?.allowWhileBusy && busy) || connecting || !keys || !store) return null
    const sourceNotes = opts?.overrideNotes ?? unspentNotes
    const candidates = sourceNotes
      .filter((n) => base58Encode(n.mint) === mintStr)
      .sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : 0))
    if (candidates.length < 2) return null

    const info = getTokenMeta(mintStr)
    const mintBytes = base58Decode(mintStr)
    const targetCluster = cluster
    const startSession = sessionEpochRef.current
    const startVaultEpoch = vaultEpochRef.current
    const isSessionActive = () =>
      sessionEpochRef.current === startSession && clusterRef.current === targetCluster
    const isVaultActive = () =>
      vaultEpochRef.current === startVaultEpoch && clusterRef.current === targetCluster
    const isPreSubmitActive = () => (useRelayer ? isVaultActive() : isSessionActive())
    let broadcastStarted = false
    let confirmedDirectTxs = 0

    setBusy(true)
    setErrorMsg(null)
    try {
      const fetcher = createWorkerBatchFetcher(targetCluster)
      const snapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
      const snap = (await snapRes.json().catch(() => ({}))) as PoolApiSnapshot
      if (!snapRes.ok || !snap.initialized) {
        throw new Error(
          snap.error ??
            (snapRes.ok
              ? `Pool #0 is not initialized on ${targetCluster} yet`
              : `Failed to fetch Pool #0 snapshot (HTTP ${snapRes.status})`),
        )
      }
      if (!snap.rootHistory) {
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      const mergePause = normalizePauseLevel(snap.paused)
      if (mergePause !== 0) {
        throw new Error(
          mergePause === PAUSE_HARD_FREEZE
            ? 'Pool #0 is hard-frozen; note consolidation is disabled'
            : 'Pool #0 is currently paused; note consolidation is disabled',
        )
      }
      const activeLanes = snap.activeLanes ?? 0
      if (!Number.isInteger(activeLanes) || activeLanes <= 0) {
        throw new Error(`Pool #0 has no active lanes on ${targetCluster} yet`)
      }
      let decimals = info.decimals

      const relayClient = createRelayClient(relayUrl)
      let payerPubkey = connected?.address ?? ''
      let relayerFeePerIx = 0n
      let feeShieldedAddr: string | null = null
      let candidateMaxBatch = Math.min(
        MAX_PARALLEL_MERGE_IXS,
        activeLanes,
        Math.floor(candidates.length / 2),
      )
      let initialQuotedOutputs = candidateMaxBatch > 1 ? 2 : 3
      let singleMergeFallbackNote: string | null = null
      let gatewayAllowsZeroFeeBatch = false

      if (useRelayer) {
        if (!isVaultActive()) return null
        setStatusMsg('Querying Gateway fee quote…')
        const relayInfo = await relayClient.getInfo(targetCluster)
        if (!isVaultActive()) return null
        if (!relayInfo.relayerPubkey) {
          throw new Error(`Gateway at ${relayUrl} has no fee payer configured for ${targetCluster}`)
        }
        // Respect `supportedOperations.transfer.maxBatchSize` & `capabilities` advertised by `/v1/info`
        // (up to 4 when shielded cm2 fees are enabled OR standalone `free`/`offchain` gateway advertises `batch-private`).
        const supportsBatchPrivate =
          (typeof relayInfo.supportedOperations?.transfer?.maxBatchSize === 'number' &&
            relayInfo.supportedOperations.transfer.maxBatchSize > 1) ||
          (Array.isArray(relayInfo.capabilities) && relayInfo.capabilities.includes('batch-private'))
        gatewayAllowsZeroFeeBatch =
          supportsBatchPrivate && (relayInfo.feeModel === 'free' || relayInfo.feeModel === 'offchain')
        const relayMaxBatch =
          typeof relayInfo.supportedOperations?.transfer?.maxBatchSize === 'number' &&
          relayInfo.supportedOperations.transfer.maxBatchSize >= 1
            ? Math.trunc(relayInfo.supportedOperations.transfer.maxBatchSize)
            : relayInfo.relayerShieldedAddress || gatewayAllowsZeroFeeBatch
              ? MAX_PARALLEL_MERGE_IXS
              : 1
        if (candidateMaxBatch > relayMaxBatch) {
          candidateMaxBatch = relayMaxBatch
          initialQuotedOutputs = candidateMaxBatch > 1 ? 2 : 3
          if (relayMaxBatch === 1) {
            singleMergeFallbackNote =
              'Gateway advertises single-merge mode (maxBatchSize = 1); running one 2-to-1 merge.'
          }
        }
        const activePool =
          Array.isArray(relayInfo.relayerPubkeys) && relayInfo.relayerPubkeys.length > 0
            ? relayInfo.relayerPubkeys
            : [relayInfo.relayerPubkey]
        const relayScope = `${targetCluster}|${relayUrl}`
        const pinnedPubkey =
          pinnedRelayerRef.current?.scope === relayScope ? pinnedRelayerRef.current.pubkey : null
        payerPubkey =
          pinnedPubkey && activePool.includes(pinnedPubkey)
            ? pinnedPubkey
            : relayInfo.relayerPubkey
        pinnedRelayerRef.current = { scope: relayScope, pubkey: payerPubkey }
        const batchTransferMode = await resolvePrivateTransferAccess(targetCluster, relayUrl, relayInfo)
        if (!isVaultActive()) return null
        if (batchTransferMode.kind === 'unsupported') {
          throw new Error(batchTransferMode.reason)
        }
        if (batchTransferMode.kind === 'fvk_quote') {
          const fq = await relayClient.getFeeQuote({
            cluster: targetCluster,
            op: 'transfer',
            mint: mintStr,
            outputCount: initialQuotedOutputs,
            omitNf1: false,
            relayerPubkey: payerPubkey,
          })
          if (!isVaultActive()) return null
          if (fq.feeMint && fq.feeMint !== mintStr) {
            throw new Error('Gateway returned a consolidation fee quote for an unexpected mint.')
          }
          hydrateMintMeta(fq.feeMint || mintStr, undefined, fq.feeTokenProgram)
          decimals = WELL_KNOWN_TOKENS[mintStr]?.decimals ?? decimals
          relayerFeePerIx = BigInt(fq.relayerFee || '0')
          feeShieldedAddr = fq.feeShieldedAddress
        } else {
          relayerFeePerIx = 0n
          feeShieldedAddr = null
        }
      } else if (!connected) {
        throw new Error('Enable Gateway or connect a Solana wallet to consolidate notes')
      }

      // Dust-safe greedy pairing: if the two smallest notes cannot cover `feePerIx`,
      // pair the smallest dust note with the largest remaining note so dust never dead-ends.
      const buildValidPairs = (feePerIx: bigint, maxPairs: number): Array<[OwnedNote, OwnedNote]> => {
        const remaining = [...candidates]
        const pairs: Array<[OwnedNote, OwnedNote]> = []
        while (pairs.length < maxPairs && remaining.length >= 2) {
          const smallest = remaining[0]!
          const nextSmallest = remaining[1]!
          if (smallest.amount + nextSmallest.amount > feePerIx) {
            pairs.push([smallest, nextSmallest])
            remaining.splice(0, 2)
          } else {
            const largest = remaining[remaining.length - 1]!
            if (smallest.amount + largest.amount > feePerIx) {
              pairs.push([smallest, largest])
              remaining.pop()
              remaining.shift()
            } else {
              remaining.shift()
            }
          }
        }
        return pairs
      }

      let effectiveShieldedFee = useRelayer && feeShieldedAddr ? relayerFeePerIx : 0n
      // Legacy relays and hybrid/onchain gateways require self-paying fees for multi-ix batches;
      // standalone `free`/`offchain` Gateways advertising `batch-private` accept multi-ix zero-fee batches.
      const maxBatch =
        useRelayer && effectiveShieldedFee === 0n && !gatewayAllowsZeroFeeBatch
          ? 1
          : candidateMaxBatch
      let validPairs = buildValidPairs(effectiveShieldedFee, maxBatch)
      if (validPairs.length === 0) {
        throw new Error(
          `No ${info.symbol} note pair exceeds the gateway fee (${formatUnits(effectiveShieldedFee, decimals)} ${info.symbol}).`,
        )
      }

      // Single-instruction merges keep uniform 3-output `0b111` padding; re-quote for 3 outputs
      // if we initially quoted `outputCount: 2` for a multi-ix batch that collapsed to 1 pair
      // (skipping when the relayer has no shielded FVK so the hidden mint is never leaked).
      if (useRelayer && feeShieldedAddr && validPairs.length === 1 && initialQuotedOutputs !== 3) {
        const fq3 = await relayClient.getFeeQuote({
          cluster: targetCluster,
          op: 'transfer',
          mint: mintStr,
          outputCount: 3,
          omitNf1: false,
          relayerPubkey: payerPubkey,
        })
        if (!isVaultActive()) return null
        if (fq3.feeMint && fq3.feeMint !== mintStr) {
          throw new Error('Gateway returned a consolidation fee quote for an unexpected mint.')
        }
        relayerFeePerIx = BigInt(fq3.relayerFee || '0')
        feeShieldedAddr = fq3.feeShieldedAddress
        effectiveShieldedFee = feeShieldedAddr ? relayerFeePerIx : 0n
        validPairs = buildValidPairs(effectiveShieldedFee, 1)
        if (validPairs.length === 0) {
          throw new Error(
            `No ${info.symbol} note pair exceeds the gateway fee (${formatUnits(effectiveShieldedFee, decimals)} ${info.symbol}).`,
          )
        }
      }

      // Web-H1: Require explicit user preview + confirmation (plus hard 50% ceiling) whenever
      // a custom fee-charging relayer quotes a non-zero shielded consolidation fee.
      if (useRelayer && feeShieldedAddr && effectiveShieldedFee > 0n) {
        const totalMergedInput = validPairs.reduce((acc, [a, b]) => acc + a.amount + b.amount, 0n)
        const totalMergeFee = effectiveShieldedFee * BigInt(validPairs.length)
        if (totalMergeFee * 2n >= totalMergedInput) {
          throw new Error(
            `Gateway consolidation fee (${formatUnits(totalMergeFee, decimals)} ${info.symbol}) reaches or exceeds 50% of merged notes; switch to Direct Self-Pay or another gateway.`,
          )
        }
        const approvalScope = `${targetCluster}|${relayUrl}|${mintStr}|${validPairs.length}|${feeShieldedAddr}`
        const isApproved =
          mergeFeeApproval !== null &&
          mergeFeeApproval.scope === approvalScope &&
          effectiveShieldedFee <= computeMaxAllowedRelayerFee(mergeFeeApproval.feePerIx, decimals)
        if (!isApproved) {
          const feePct =
            totalMergedInput > 0n
              ? (Number((totalMergeFee * 10_000n) / totalMergedInput) / 100).toFixed(2)
              : '0.00'
          setMergeFeeApproval({
            scope: approvalScope,
            feePerIx: effectiveShieldedFee,
            feeShieldedAddress: feeShieldedAddr,
            pairCount: validPairs.length,
            mint: mintStr,
          })
          setStatusMsg(
            `Gateway quotes ${formatUnits(effectiveShieldedFee, decimals)} ${info.symbol} per merge (${formatUnits(totalMergeFee, decimals)} ${info.symbol} total across ${validPairs.length} pair${validPairs.length === 1 ? '' : 's'}, ${feePct}% of merged value). Click Consolidate again to confirm and sign.`,
          )
          return null
        }
        setMergeFeeApproval(null)
      }

      // Multi-instruction relayed batches (`2..4` parallel merges) omit dummy `pad1` (`outputMask = 0b101`:
      // `cm0` merged note + `cm2` shielded relayer fee = 2 outputs, matching relayer `MAX_BATCH_OUTPUTS_PER_IX = 2`).
      // Single merges (`validPairs.length === 1`) keep uniform 3-output `0b111` padding.
      const isMultiIxBatch = validPairs.length > 1
      const mergeOutputCount = isMultiIxBatch ? 2 : 3
      const mergeOutputMask = isMultiIxBatch ? 0b101 : 0b111

      const activeInputs = validPairs.flat()
      if (!isPreSubmitActive()) return null
      setStatusMsg(
        singleMergeFallbackNote ??
          `Consolidating ${activeInputs.length} ${info.symbol} notes via ${validPairs.length} parallel 2-to-1 ${validPairs.length === 1 ? 'merge' : 'merges'}…`,
      )
      const {
        history: rootHistory,
        snapshot: rootSnapshot,
        witnessFetcher,
      } = await fetchRootSnapshotForNotes(targetCluster, activeInputs)
      if (!isPreSubmitActive()) return null

      const witnessBatch = await buildLocalOrRpcWitnesses({
        activeStore: store,
        fetcher: witnessFetcher,
        history: rootHistory,
        snapshot: rootSnapshot,
        inputNotes: activeInputs,
      })

      // Assign distinct random output lanes so every merge in the batch updates disjoint lane pages
      const outLaneIds = pickDistinctRandomLanes(activeLanes, validPairs.length)
      const assetId = deriveAssetId(mintBytes)

      const builtMerges: Array<{
        ix: AudrenInstruction
        outLaneId: number
        outNextLeaf: bigint
        outNfCount: bigint
        outSubSeq: bigint
        outRootSeq: bigint
        outMemoSeq: bigint
        outNfSeq: bigint
        nextSubSeq: bigint | null
        nextRootSeq: bigint | null
        nextMemoSeq: bigint | null
        nextNfSeq: bigint | null
      }> = []

      let totalProverMs = 0
      let totalMergedOut = 0n

      for (let k = 0; k < validPairs.length; k++) {
        const [noteA, noteB] = validPairs[k]!
        const pathA = witnessBatch.paths[2 * k]!
        const pathB = witnessBatch.paths[2 * k + 1]!
        const outLaneId = outLaneIds[k]!
        const outLane = snap.lanes?.[outLaneId]
        if (!outLane) {
          throw new Error(`Pool #0 lane #${outLaneId} state is unavailable; retry in a moment`)
        }
        const outNextLeaf = BigInt(outLane.nextLeaf)
        const outNfCount = BigInt(outLane.nfCount)

        const roll = computePageRollovers({
          leafCount: outNextLeaf,
          outputCount: mergeOutputCount,
          nfCount: outNfCount,
          spentNullifiers: 2,
        })
        const outSubSeq = BigInt(roll.outSubSeq)
        const outRootSeq = BigInt(roll.outRootSeq)
        const outMemoSeq = BigInt(roll.outMemoSeq)
        const outNfSeq = BigInt(roll.nfPageSeq)
        const nextSubSeq = roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null
        const nextRootSeq = roll.nextRootSeq !== undefined ? BigInt(roll.nextRootSeq) : null
        const nextMemoSeq = roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null
        const nextNfSeq = roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null

        const mergedAmount = noteA.amount + noteB.amount - effectiveShieldedFee
        totalMergedOut += mergedAmount

        const mSelf = encryptSelfNoteMemo(
          keys.nkBytes,
          crypto.getRandomValues(new Uint8Array(32)),
          mergedAmount,
          mintBytes,
        )
        const selfOwner = deriveStealthOwner(keys.spendPk, mSelf.tweak)
        const pad1 = isMultiIxBatch ? null : createZeroDummyOutput(assetId, mintBytes)
        const out1Witness = pad1 ? pad1.witness : dummyOutputWitness(assetId, randomFr())

        let out2Witness: JoinSplitOutputWitness
        let out2Memo: Uint8Array
        if (effectiveShieldedFee > 0n && feeShieldedAddr) {
          const feeRec = parseAudrenAddress(feeShieldedAddr)
          const mFee = encryptNoteMemo(
            feeRec.viewPk,
            crypto.getRandomValues(new Uint8Array(32)),
            effectiveShieldedFee,
            mintBytes,
          )
          out2Witness = {
            stealthOwner: deriveStealthOwner(frFromBeBytesStrict(feeRec.spendPk), mFee.tweak),
            assetId,
            amount: effectiveShieldedFee,
            blinding: mFee.blinding,
          }
          out2Memo = mFee.memo
        } else {
          const pad2 = createZeroDummyOutput(assetId, mintBytes)
          out2Witness = pad2.witness
          out2Memo = pad2.memo
        }

        const memosConcat = pad1
          ? concatBytes(mSelf.memo, pad1.memo, out2Memo)
          : concatBytes(mSelf.memo, out2Memo)
        const ctxHash = computeTransactCtxHash({
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          outLaneId,
          outputMask: mergeOutputMask,
          assetMode: ASSET_MODE_PRIVATE,
          unwrapWsol: false,
          recipient: null,
          relayerFeeRecipient: null,
          publicAssetId: new Uint8Array(32),
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: memosConcat,
        })

        if (!isPreSubmitActive()) return null
        setStatusMsg(
          `Proving merge ${k + 1} of ${validPairs.length} in Web Worker…`,
        )
        const { result, elapsedMs } = await proveJoinsplitInBrowser({
          superRoot: witnessBatch.superRoot,
          txAssetId: assetId,
          publicAssetId: 0n,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          ctxHash,
          omitNf1: false,
          inputs: [
            {
              isDummy: false,
              spendSk: keys.spendSk,
              tweak: frFromBeBytesStrict(noteA.tweak),
              assetId,
              amount: noteA.amount,
              blinding: frFromBeBytesStrict(noteA.blinding),
              merklePath: pathA,
            },
            {
              isDummy: false,
              spendSk: keys.spendSk,
              tweak: frFromBeBytesStrict(noteB.tweak),
              assetId,
              amount: noteB.amount,
              blinding: frFromBeBytesStrict(noteB.blinding),
              merklePath: pathB,
            },
          ],
          outputs: [
            { stealthOwner: selfOwner, assetId, amount: mergedAmount, blinding: mSelf.blinding },
            out1Witness,
            out2Witness,
          ],
        })
        totalProverMs += elapsedMs

        const ix = buildTransactInstruction({
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          rootRingKind: witnessBatch.rootRingKind,
          rootRingIdx: witnessBatch.rootRingIdx,
          outLaneId,
          outSubSeq,
          outRootSeq,
          outMemoSeq,
          outNfSeq,
          rollover: { nextSubSeq, nextMemoSeq, nextNfSeq },
          payer: payerPubkey,
          proof192: result.proof192,
          nf0: result.nf0,
          nf1: result.nf1,
          cm0: result.cm0,
          cm1: result.cm1,
          cm2: result.cm2,
          outputMask: mergeOutputMask,
          assetMode: ASSET_MODE_PRIVATE,
          unwrapWsol: false,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: memosConcat,
        })

        builtMerges.push({
          ix,
          outLaneId,
          outNextLeaf,
          outNfCount,
          outSubSeq,
          outRootSeq,
          outMemoSeq,
          outNfSeq,
          nextSubSeq,
          nextRootSeq,
          nextMemoSeq,
          nextNfSeq,
        })
      }

      let signature: string
      let mergePending = false
      if (useRelayer) {
        if (!isVaultActive()) return null
        const payloads: RelayInstructionPayload[] = builtMerges.map((m) => ({
          instructionDataB64: toBase64(m.ix.data),
          accounts: m.ix.accounts,
        }))
        setStatusMsg(
          `Submitting ${payloads.length} parallel ${payloads.length === 1 ? 'merge' : 'merges'} in 1 Solana Transaction v1 to Gateway…`,
        )
        const singleMergeCu = recommendedTransactCuLimit({
          assetMode: ASSET_MODE_PRIVATE,
          outputMask: mergeOutputMask,
        })
        const batchCuLimit = Math.min(1_400_000, payloads.length * CU_LIMIT_TRANSACT_PRIVATE)
        const sub =
          payloads.length === 1
            ? await relayClient.submitRelayedInstruction({
                cluster: targetCluster,
                instructionDataB64: payloads[0]!.instructionDataB64,
                accounts: payloads[0]!.accounts,
                computeUnitLimit: singleMergeCu,
              })
            : await relayClient.submitRelayedInstruction({
                cluster: targetCluster,
                instructions: payloads,
                computeUnitLimit: batchCuLimit,
              })
        signature = sub.signature
        if (sub.status === 'sent_unconfirmed') {
          mergePending = true
        }
      } else {
        if (!isSessionActive()) return null
        if (!connected) throw new Error('Connect a Solana wallet to sign direct merge transactions')
        const bhRes = await fetch(`/api/rpc/blockhash?cluster=${targetCluster}`)
        if (!isSessionActive()) return null
        const bh = (await bhRes.json().catch(() => ({}))) as {
          blockhash?: string
          lastValidBlockHeight?: string
          error?: string
        }
        if (!isSessionActive()) return null
        if (!bhRes.ok || !bh.blockhash) throw new Error(bh.error ?? 'Failed to fetch recent blockhash')
        const pool0LookupTables = getPool0LookupTable(targetCluster)
        const lastValidBlockHeight = BigInt(bh.lastValidBlockHeight ?? '0')
        const combinedSpecs: Array<{ ixs: AudrenInstruction[]; cuLimit: number; wire: Uint8Array }> = []
        const splitPreTxs: Uint8Array[] = []
        const splitMainSpecs: Array<{ ix: AudrenInstruction; cuLimit: number }> = []
        for (const m of builtMerges) {
          const openPagePreIxs = await ensureLanePagesPreIxs({
            cluster: targetCluster,
            fetcher,
            payer: payerPubkey,
            laneId: m.outLaneId,
            nextLeaf: m.outNextLeaf,
            nfCount: m.outNfCount,
            numOutputs: mergeOutputCount,
            numNfs: 2,
            subSeq: m.outSubSeq,
            rootSeq: m.outRootSeq,
            memoSeq: m.outMemoSeq,
            nfSeq: m.outNfSeq,
            nextSubSeq: m.nextSubSeq,
            nextRootSeq: m.nextRootSeq,
            nextMemoSeq: m.nextMemoSeq,
            nextNfSeq: m.nextNfSeq,
            includeOutputs: true,
          })
          if (!isSessionActive()) return null
          const baseCu = recommendedTransactCuLimit({
            assetMode: ASSET_MODE_PRIVATE,
            outputMask: mergeOutputMask,
            openPageCount: 0,
          })
          const combinedCu = recommendedTransactCuLimit({
            assetMode: ASSET_MODE_PRIVATE,
            outputMask: mergeOutputMask,
            openPageCount: openPagePreIxs.length,
          })
          const combinedIxs = [...openPagePreIxs, m.ix]
          const mergeWireCap = openPagePreIxs.length > 0 ? 1_050 : 1_200
          let combinedWire: Uint8Array | null = null
          if (countUniqueTransactionAccounts(connected.address, combinedIxs) <= 64) {
            try {
              const w = compileKitV0Transaction({
                feePayer: connected.address,
                recentBlockhash: bh.blockhash,
                lastValidBlockHeight,
                instructions: combinedIxs.map(audrenInstructionToSolana),
                computeUnitLimit: combinedCu,
                lookupTables: pool0LookupTables,
              })
              if (w.byteLength <= mergeWireCap) combinedWire = w
            } catch {
              // Fall back to separate preceding OpenPage tx
            }
          }
          if (combinedWire) {
            combinedSpecs.push({ ixs: combinedIxs, cuLimit: combinedCu, wire: combinedWire })
          } else if (openPagePreIxs.length > 0) {
            const openWire = compileKitV0Transaction({
              feePayer: connected.address,
              recentBlockhash: bh.blockhash,
              lastValidBlockHeight,
              instructions: openPagePreIxs.map(audrenInstructionToSolana),
              computeUnitLimit: Math.min(1_400_000, openPagePreIxs.length * CU_LIMIT_OPEN_PAGE),
              lookupTables: pool0LookupTables,
            })
            const probeMainWire = compileKitV0Transaction({
              feePayer: connected.address,
              recentBlockhash: bh.blockhash,
              lastValidBlockHeight,
              instructions: [m.ix].map(audrenInstructionToSolana),
              computeUnitLimit: baseCu,
              lookupTables: pool0LookupTables,
            })
            if (openWire.byteLength > 1_200 || probeMainWire.byteLength > 1_200) {
              throw new Error(
                `Direct v0 merge transaction is ${Math.max(openWire.byteLength, probeMainWire.byteLength)} B (too large for Solana's 1,232 B v0 limit after wallet safety guards). Enable Gateway Relay (uses 4,096 B Transaction v1) to execute this consolidation.`,
              )
            }
            splitPreTxs.push(openWire)
            splitMainSpecs.push({ ix: m.ix, cuLimit: baseCu })
          } else {
            const w = compileKitV0Transaction({
              feePayer: connected.address,
              recentBlockhash: bh.blockhash,
              lastValidBlockHeight,
              instructions: [m.ix].map(audrenInstructionToSolana),
              computeUnitLimit: baseCu,
              lookupTables: pool0LookupTables,
            })
            throw new Error(
              `Direct v0 merge transaction #${combinedSpecs.length + splitMainSpecs.length + 1} is ${w.byteLength} B (too large for Solana's 1,232 B v0 limit). Enable Gateway Relay (uses 4,096 B Transaction v1) to execute this consolidation.`,
            )
          }
        }
        if (!isSessionActive()) return null
        if (splitPreTxs.length > 0) {
          setStatusMsg(
            `Step 1 of 2: Approve pool page setup (${splitPreTxs.length} ${splitPreTxs.length === 1 ? 'tx' : 'txs'}) in your wallet…`,
          )
          const signedPre = await signCompiledTransactionsWithWallet(
            connected,
            targetCluster,
            splitPreTxs,
            pool0LookupTables,
          )
          if (!isSessionActive()) return null
          broadcastStarted = true
          setStatusMsg('Step 1 of 2: Confirming pool page setup on Solana…')
          const sentPre = await sendAndConfirmSignedTransactions(targetCluster, signedPre)
          if (sentPre.some((r) => r.pending)) {
            throw new Error(
              'Pool page setup was broadcast but is still confirming on Solana. Wait a few seconds and retry; setup will not be charged again.',
            )
          }
          if (!isSessionActive()) return null
          setStatusMsg('Step 2 of 2: Fetching fresh blockhash for merge transactions…')
          const bh2Res = await fetch(`/api/rpc/blockhash?cluster=${targetCluster}`)
          const bh2 = (await bh2Res.json().catch(() => ({}))) as {
            blockhash?: string
            lastValidBlockHeight?: string
            error?: string
          }
          if (!isSessionActive()) return null
          if (!bh2Res.ok || !bh2.blockhash) {
            throw new Error(
              `Pool page setup succeeded, but fetching a fresh blockhash for Step 2 failed: ${bh2.error ?? `HTTP ${bh2Res.status}`}. Click Retry; setup will not be charged again.`,
            )
          }
          const bh2Height = BigInt(bh2.lastValidBlockHeight ?? '0')
          const step2Txs = [
            ...combinedSpecs.map((spec) =>
              compileKitV0Transaction({
                feePayer: connected.address,
                recentBlockhash: bh2.blockhash!,
                lastValidBlockHeight: bh2Height,
                instructions: spec.ixs.map(audrenInstructionToSolana),
                computeUnitLimit: spec.cuLimit,
                lookupTables: pool0LookupTables,
              }),
            ),
            ...splitMainSpecs.map((spec) =>
              compileKitV0Transaction({
                feePayer: connected.address,
                recentBlockhash: bh2.blockhash!,
                lastValidBlockHeight: bh2Height,
                instructions: [spec.ix].map(audrenInstructionToSolana),
                computeUnitLimit: spec.cuLimit,
                lookupTables: pool0LookupTables,
              }),
            ),
          ]
          setStatusMsg(
            `Step 2 of 2: Waiting for wallet approval (${step2Txs.length} merge ${step2Txs.length === 1 ? 'tx' : 'txs'})…`,
          )
          const signedMain = await signCompiledTransactionsWithWallet(
            connected,
            targetCluster,
            step2Txs,
            pool0LookupTables,
          )
          if (!isSessionActive()) return null
          const sent = await sendAndConfirmSignedTransactions(targetCluster, signedMain, {
            onProgress: () => {
              confirmedDirectTxs += 1
            },
          })
          const last = sent[sent.length - 1]
          if (!last) throw new Error('Broadcast returned no signature')
          signature = last.signature
          mergePending = sent.some((r) => Boolean(r.pending))
        } else {
          const combinedTxs = combinedSpecs.map((s) => s.wire)
          setStatusMsg(`Waiting for wallet approval (${combinedTxs.length} merge ${combinedTxs.length === 1 ? 'tx' : 'txs'})…`)
          const signed = await signCompiledTransactionsWithWallet(
            connected,
            targetCluster,
            combinedTxs,
            pool0LookupTables,
          )
          if (!isSessionActive()) return null
          if (signed.length !== combinedTxs.length) {
            throw new Error('Wallet did not sign all merge transactions')
          }
          broadcastStarted = true
          const sent = await sendAndConfirmSignedTransactions(targetCluster, signed, {
            onProgress: () => {
              confirmedDirectTxs += 1
            },
          })
          const last = sent[sent.length - 1]
          if (!last) throw new Error('Broadcast returned no signature')
          signature = last.signature
          mergePending = sent.some((r) => Boolean(r.pending))
        }
      }

      if (!isVaultActive()) return null
      const mergeGatewayHost = (() => {
        try {
          return new URL(relayUrl).host
        } catch {
          return relayUrl
        }
      })()
      setLastReceipt({
        kind:
          builtMerges.length > 1
            ? `Transact Batched Merge (${builtMerges.length}x 2->1 · Tag 5)`
            : 'Transact Note Merge 2->1 (Tag 5)',
        category: 'merge',
        signature,
        cluster: targetCluster,
        proverMs: totalProverMs,
        relayed: useRelayer,
        pending: mergePending,
        gatewayHost: useRelayer ? mergeGatewayHost : undefined,
        walletAddress: connectedAddrRef.current,
        walletLabel: connected?.name ?? 'connected wallet',
        summary: mergePending
          ? 'Consolidation submitted to Solana; confirmation timed out at the proxy. Check Solscan and click Sync RPC before retrying.'
          : `Consolidated ${activeInputs.length} ${info.symbol} notes into ${builtMerges.length} (${formatMintBalance(totalMergedOut, info)})${useRelayer && builtMerges.length > 1 ? ' in 1 Transaction v1' : ''}`,
      })
      setStatusMsg(
        mergePending
          ? 'Consolidation broadcast submitted (confirmation pending). Syncing private balance…'
          : 'Consolidation confirmed. Syncing private balance…',
      )
      await syncVault(keys, targetCluster, store, walletScope)
      if (!isVaultActive()) return null
      await refreshPoolAndBalances(targetCluster, connectedAddrRef.current)
      const freshMintNotes = store
        .unspentNotes()
        .filter((n) => base58Encode(n.mint) === mintStr)
      return mergePending ? null : freshMintNotes
    } catch (err) {
      if (confirmedDirectTxs > 0 && isVaultActive()) {
        await syncVault(keys, targetCluster, store, walletScope).catch(() => {})
        if (isVaultActive()) {
          await refreshPoolAndBalances(targetCluster, connectedAddrRef.current).catch(() => {})
        }
      }
      if (useRelayer || broadcastStarted ? isVaultActive() : isSessionActive()) {
        if (err instanceof AudrenGatewayError && err.code === 'BROADCAST_AMBIGUOUS' && err.signature) {
          setLastReceipt({
            kind: 'Transact Note Merge (Tag 5)',
            category: 'merge',
            signature: err.signature,
            cluster: targetCluster,
            relayed: true,
            pending: true,
            walletAddress: connectedAddrRef.current,
            walletLabel: connected?.name ?? 'connected wallet',
            summary:
              'Gateway merge broadcast outcome is pending confirmation on Solana. Check Solscan and click Sync RPC before retrying.',
          })
          setStatusMsg('Relayed consolidation is pending confirmation. Syncing private balance…')
          void syncVault(keys, targetCluster, store, walletScope).catch(() => {})
          return null
        }
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
      return null
    } finally {
      if (!opts?.keepBusyOnSuccess) {
        setBusy(false)
      }
    }
  }

  const handleShieldedSwap = async (opts?: {
    overrideNotes?: readonly OwnedNote[]
    allowWhileBusy?: boolean
  }) => {
    if (isWatchOnly) {
      setStatusMsg(null)
      setErrorMsg('Watch-only Mode 2 vault has zero spend authority and cannot execute swaps.')
      return
    }
    const workingNotes = opts?.overrideNotes ?? activeMintNotes
    if (
      (!opts?.allowWhileBusy && busy) ||
      connecting ||
      !keys ||
      !store ||
      cluster !== 'mainnet' ||
      workingNotes.length === 0 ||
      !swapQuoteMatches ||
      !swapQuoteRaw ||
      !swapQuoteOut
    ) {
      return
    }
    const workingTotal = workingNotes.reduce((s, n) => s + n.amount, 0n)
    const workingMaxPair = (() => {
      const desc = [...workingNotes].sort((a, b) => (a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : 0))
      return (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n)
    })()
    const targetCluster = cluster
    const startSession = sessionEpochRef.current
    const startVaultEpoch = vaultEpochRef.current
    const isSessionActive = () =>
      sessionEpochRef.current === startSession && clusterRef.current === targetCluster
    const isVaultActive = () =>
      vaultEpochRef.current === startVaultEpoch && clusterRef.current === targetCluster
    const isPreSubmitActive = () => (useRelayer ? isVaultActive() : isSessionActive())
    let broadcastStarted = false
    setBusy(true)
    setErrorMsg(null)
    setStatusMsg('Building isolated Escrow swap route…')
    try {
      if (swapSlippageInput.trim() !== String(swapSlippageBps)) {
        const clamped = clampSlippageBps(Number(swapSlippageInput || swapSlippageBps))
        setSwapSlippageBps(clamped)
        setSwapSlippageInput(String(clamped))
        clearSwapQuoteState()
        throw new Error(
          `Slippage tolerance updated to ${clamped} bps (${(clamped / 100).toFixed(2)}%). Wait for the refreshed quote and click Swap again.`,
        )
      }
      const inMintStr = activeMintStr
      const inMintBytes = base58Decode(inMintStr)
      if (!isValidSolanaPubkey(swapOutMint)) {
        throw new Error('Enter a valid output Solana token mint')
      }

      const fetcher = createWorkerBatchFetcher(targetCluster)
      const snapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
      const snap = (await snapRes.json().catch(() => ({}))) as PoolApiSnapshot
      if (!snapRes.ok || !snap.initialized) {
        throw new Error(
          snap.error ??
            (snapRes.ok
              ? `Pool #0 is not initialized on ${targetCluster} yet`
              : `Failed to fetch Pool #0 snapshot (HTTP ${snapRes.status})`),
        )
      }
      if (!snap.rootHistory) {
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      const swapPause = normalizePauseLevel(snap.paused)
      if (swapPause !== 0) {
        throw new Error(
          swapPause === PAUSE_HARD_FREEZE
            ? 'Pool #0 is hard-frozen; shielded swaps are disabled'
            : 'Pool #0 is currently paused; shielded swaps are disabled',
        )
      }
      const activeLanes = snap.activeLanes ?? 0
      if (!Number.isInteger(activeLanes) || activeLanes <= 0) {
        throw new Error(`Pool #0 has no active lanes on ${targetCluster} yet`)
      }
      if (!useRelayer && (snap.currentEpoch == null || !/^\d+$/.test(snap.currentEpoch))) {
        throw new Error('Pool #0 snapshot is missing currentEpoch; retry to read live Token-2022 fees')
      }
      const currentEpoch =
        snap.currentEpoch != null && /^\d+$/.test(snap.currentEpoch) ? BigInt(snap.currentEpoch) : 0n
      const wellKnownIn = WELL_KNOWN_TOKENS[inMintStr]
      const wellKnownOut = WELL_KNOWN_TOKENS[swapOutMint]
      const localInMeta = getTokenMeta(inMintStr)
      const localOutMeta = getTokenMeta(swapOutMint)
      if (!localInMeta.decimalsKnown && !swapQuoteMintMeta?.inputDecimals) {
        throw new Error(
          `On-chain decimals for ${localInMeta.symbol} are not resolved yet. Click "Resolve token decimals" before swapping.`,
        )
      }

      // Privacy invariant: in Relayed mode (`useRelayer === true`), NEVER issue pinpoint
      // `/api/rpc/accounts` single-mint lookups against the same-origin web host.
      // Anchor canonical `WELL_KNOWN_TOKENS` and already-verified `local*Meta` ahead of untrusted
      // relayer quote metadata so spoofed `mints.*.decimals` can never override known decimals.
      const [inMintInfo, outMintInfo] = useRelayer
        ? [
            {
              tokenProgram:
                wellKnownIn?.tokenProgram ??
                localInMeta.tokenProgram ??
                swapQuoteMintMeta?.inputTokenProgram ??
                CLASSIC_TOKEN_PROGRAM_ID,
              isToken2022:
                (wellKnownIn?.tokenProgram ??
                  localInMeta.tokenProgram ??
                  swapQuoteMintMeta?.inputTokenProgram) === TOKEN_2022_PROGRAM_ID,
              decimals:
                wellKnownIn?.decimals ??
                (localInMeta.decimalsKnown
                  ? localInMeta.decimals
                  : (swapQuoteMintMeta?.inputDecimals ?? localInMeta.decimals)),
              transferFee: null as Token2022TransferFee | null,
              transferHookProgram: null as string | null,
              hasTransferHook: false,
            },
            {
              tokenProgram:
                wellKnownOut?.tokenProgram ??
                localOutMeta.tokenProgram ??
                swapQuoteMintMeta?.outputTokenProgram ??
                CLASSIC_TOKEN_PROGRAM_ID,
              isToken2022:
                (wellKnownOut?.tokenProgram ??
                  localOutMeta.tokenProgram ??
                  swapQuoteMintMeta?.outputTokenProgram) === TOKEN_2022_PROGRAM_ID,
              decimals:
                wellKnownOut?.decimals ??
                (localOutMeta.decimalsKnown
                  ? localOutMeta.decimals
                  : (swapQuoteMintMeta?.outputDecimals ?? localOutMeta.decimals)),
              transferFee:
                (wellKnownOut?.tokenProgram ??
                  localOutMeta.tokenProgram ??
                  swapQuoteMintMeta?.outputTokenProgram) === TOKEN_2022_PROGRAM_ID
                  ? (swapQuoteMintMeta?.outputTransferFee ?? null)
                  : null,
              transferHookProgram: null as string | null,
              hasTransferHook: false,
            },
          ]
        : await Promise.all([
            resolveMintOnChain(targetCluster, inMintStr, currentEpoch),
            resolveMintOnChain(targetCluster, swapOutMint, currentEpoch),
          ])
      if (!isPreSubmitActive()) return
      const activeSwapHook = inMintInfo.transferHookProgram ?? outMintInfo.transferHookProgram
      if (activeSwapHook) {
        throw new Error(
          `This Token-2022 swap mint enforces an active TransferHook program (${shortHash(activeSwapHook, 6, 4)}). Automatic ExtraAccountMetaList resolution is not built into the Web Vault yet; execute this swap via @audren-xyz/sdk or audren-client with explicit hookAccounts.`,
        )
      }
      let inTokenProgram = inMintInfo.tokenProgram
      let outTokenProgram = outMintInfo.tokenProgram
      const resolvedInDec = parseValidDecimals(inMintInfo.decimals)
      const resolvedOutDec = parseValidDecimals(outMintInfo.decimals)
      if (resolvedInDec !== undefined) {
        hydrateMintMeta(inMintStr, resolvedInDec, inTokenProgram, { trusted: !useRelayer })
      }
      if (resolvedOutDec !== undefined) {
        hydrateMintMeta(swapOutMint, resolvedOutDec, outTokenProgram, { trusted: !useRelayer })
      }
      if (!useRelayer && resolvedInDec !== undefined && resolvedInDec !== localInMeta.decimals) {
        setSwapAmount('')
        clearSwapQuoteState()
        throw new Error(
          `Synced on-chain decimals (${resolvedInDec}) for ${localInMeta.symbol} (previously ${localInMeta.decimals}). Re-enter the swap amount or click Max to continue.`,
        )
      }
      const inDec = resolvedInDec ?? localInMeta.decimals
      const inSym = localInMeta.symbol
      const outDec = resolvedOutDec ?? localOutMeta.decimals
      const outSym = localOutMeta.symbol
      const safeSlippageBps = clampSlippageBps(swapSlippageBps)

      const amountIn = parseUnits(swapAmount, inDec)
      if (!amountIn || amountIn <= 0n) {
        throw new Error(`Invalid swap input amount (max ${formatUnits(workingMaxPair, inDec)} ${inSym})`)
      }

      let inputNotes = selectInputNotesForMint(workingNotes, amountIn, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      })
      if (!inputNotes) {
        throw new Error(
          workingNotes.length >= 3 && amountIn <= workingTotal
            ? `Swap input spans more than 2 notes (largest pair is ${formatUnits(workingMaxPair, inDec)} ${inSym}). Click "Consolidate" first.`
            : `Invalid swap input amount (max ${formatUnits(workingMaxPair, inDec)} ${inSym})`,
        )
      }
      let totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
      let omitNf1 = inputNotes.length === 1 && economyMode

      const escrowShard = swapQuoteShard ?? swapEscrowShard ?? pickRandomEscrowShard(NUM_ESCROW_SHARDS)
      const vaultAuth = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
      const escrowPda = deriveEscrowPdaSync(0, escrowShard, AUDREN_PROGRAM_ID).address

      let activeQuoteRaw: unknown = swapQuoteRaw
      let activeQuoteOut: string = swapQuoteOut
      let winningProvider: SwapAggregatorId = swapQuoteProvider ?? 'jupiter'

      if (!useRelayer) {
        const expectedNetIn = inMintInfo.transferFee
          ? computeToken2022NetAmount(amountIn, inMintInfo.transferFee)
          : amountIn
        if (expectedNetIn <= 0n) {
          throw new Error('Net swap input after Token-2022 TransferFeeConfig must be > 0')
        }
        const quotedIn = swapQuoteNetIn ?? (
          activeQuoteRaw && typeof activeQuoteRaw === 'object' && 'inAmount' in activeQuoteRaw
            ? String((activeQuoteRaw as { inAmount?: unknown }).inAmount ?? '')
            : ''
        )
        if (quotedIn !== expectedNetIn.toString()) {
          const requoteRes = await fetch('/api/swap/quote', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              cluster: targetCluster,
              provider: swapProviderChoice,
              poolId: 0,
              shardId: escrowShard,
              inputMint: inMintStr,
              outputMint: swapOutMint,
              amount: expectedNetIn.toString(),
              amountIsNet: true,
              slippageBps: safeSlippageBps,
            }),
          })
          const requoted = (await requoteRes.json()) as Record<string, unknown>
          if (!isPreSubmitActive()) return
          if (!requoteRes.ok || typeof requoted.outAmount !== 'string') {
            throw new Error(String(requoted.error ?? 'Failed to refresh swap quote for resolved input amount'))
          }
          const prevOut = parseBigIntSafe(activeQuoteOut)
          const nextOut = parseBigIntSafe(requoted.outAmount)
          if (prevOut !== null && nextOut !== null) {
            const minAcceptable = (prevOut * BigInt(10_000 - safeSlippageBps)) / 10_000n
            if (nextOut < minAcceptable) {
              throw new Error('Refreshed swap quote moved beyond your slippage tolerance; review the updated quote and retry')
            }
          }
          activeQuoteRaw =
            requoted.rawQuote && typeof requoted.rawQuote === 'object' && !Array.isArray(requoted.rawQuote)
              ? requoted.rawQuote
              : requoted
          activeQuoteOut = requoted.outAmount
          if (
            requoted.provider === 'jupiter' ||
            requoted.provider === 'dflow' ||
            requoted.provider === 'okx' ||
            requoted.provider === 'titan' ||
            requoted.provider === 'bedrock' ||
            requoted.provider === 'bloxroute'
          ) {
            winningProvider = requoted.provider
          }
        }
      }

      const relayClient = createRelayClient(relayUrl)
      let payerPubkey = connected?.address ?? ''
      let feeOwnerPubkey = payerPubkey
      let allowedSwapFeeOwners: string[] = [payerPubkey]
      let relayerFeeAmount = 0n
      let relayerFeeRecipient: string | null = null
      let relaySetupAtas: RelaySetupAta[] = []
      let directLookupTables: Record<string, string[]> | undefined
      const routeHops = (() => {
        if (activeQuoteRaw && typeof activeQuoteRaw === 'object') {
          const rec = activeQuoteRaw as {
            routePlan?: unknown
            routeSteps?: unknown
            route?: { steps?: unknown }
          }
          if (Array.isArray(rec.routePlan) && rec.routePlan.length > 0) return rec.routePlan.length
          if (Array.isArray(rec.routeSteps) && rec.routeSteps.length > 0) return rec.routeSteps.length
          if (Array.isArray(rec.route?.steps) && rec.route.steps.length > 0) return rec.route.steps.length
        }
        return winningProvider === 'okx' ? 2 : 0
      })()
      const swapRouterCuLimit = routeHops > 1 ? 600_000 : 350_000
      const computeExecBaseCu = (inTp: string, outTp: string) =>
        Math.max(CU_LIMIT_EXEC_VIA_ESCROW_BASE, 285_000) +
        (inTp === TOKEN_2022_PROGRAM_ID || outTp === TOKEN_2022_PROGRAM_ID ? 25_000 : 0)
      let swapCuLimit = Math.min(
        1_400_000,
        computeExecBaseCu(inTokenProgram, outTokenProgram) + swapRouterCuLimit,
      )

      // Both Direct Self-Pay and Gateway v1 relayed swaps build the router CPI instruction via
      // `/api/swap/instructions` (zero DEX proxy dependency inside the Gateway).
      if (!useRelayer && !connected) {
        throw new Error('Connect a wallet or enable Audren Gateway')
      }
      const routeRes = await fetch('/api/swap/instructions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster: targetCluster,
          provider: winningProvider,
          quoteResponse: activeQuoteRaw,
          poolId: 0,
          shardId: escrowShard,
          inputMint: inMintStr,
          outputMint: swapOutMint,
          tokenProgramIn: inTokenProgram,
          tokenProgramOut: outTokenProgram,
        }),
      })
      let builtRoute = (await routeRes.json()) as {
        provider?: SwapAggregatorId
        swapInstruction?: {
          programId: string
          accounts: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
          data: string
        }
        missingAtas?: Array<{
          label?: string
          ata?: string
          owner: string
          mint: string
          tokenProgram: string
        }>
        tokenProgramIn?: string
        tokenProgramOut?: string
        lookupTables?: Record<string, string[]>
        computeUnitLimit?: number
        heapSize?: number
        updatedQuote?: { outAmount?: string; otherAmountThreshold?: string; [k: string]: unknown }
        error?: string
      }
      if (!isPreSubmitActive()) return
      if (!routeRes.ok || !builtRoute.swapInstruction) {
        throw new Error(builtRoute.error ?? 'Failed to build swap route')
      }
      if (
        builtRoute.updatedQuote &&
        typeof builtRoute.updatedQuote.outAmount === 'string' &&
        /^\d+$/.test(builtRoute.updatedQuote.outAmount) &&
        BigInt(builtRoute.updatedQuote.outAmount) > 0n
      ) {
        activeQuoteOut = builtRoute.updatedQuote.outAmount
        activeQuoteRaw = builtRoute.updatedQuote
      }
      let routerProg = builtRoute.swapInstruction.programId
      if (!AUDREN_AUDITED_SWAP_ROUTERS.includes(routerProg)) {
        throw new Error(
          `Blocked unapproved swap router program (${shortHash(routerProg, 6, 4)}) because it is not on Audren’s allowlist of audited swap routers.`,
        )
      }
      winningProvider = builtRoute.provider ?? winningProvider
      if (
        !wellKnownIn &&
        !localInMeta.tokenProgram &&
        (builtRoute.tokenProgramIn === TOKEN_2022_PROGRAM_ID ||
          builtRoute.tokenProgramIn === CLASSIC_TOKEN_PROGRAM_ID)
      ) {
        inTokenProgram = builtRoute.tokenProgramIn
      }
      if (
        !wellKnownOut &&
        !localOutMeta.tokenProgram &&
        (builtRoute.tokenProgramOut === TOKEN_2022_PROGRAM_ID ||
          builtRoute.tokenProgramOut === CLASSIC_TOKEN_PROGRAM_ID)
      ) {
        outTokenProgram = builtRoute.tokenProgramOut
      }
      hydrateMintMeta(inMintStr, undefined, inTokenProgram)
      hydrateMintMeta(swapOutMint, undefined, outTokenProgram)
      let rawRouterAccounts = builtRoute.swapInstruction.accounts
      let routerIxData = fromBase64(builtRoute.swapInstruction.data)
      const t22CuBonus =
        inTokenProgram === TOKEN_2022_PROGRAM_ID || outTokenProgram === TOKEN_2022_PROGRAM_ID
          ? 25_000
          : 0
      const builtTotalCu =
        typeof builtRoute.computeUnitLimit === 'number' &&
        Number.isInteger(builtRoute.computeUnitLimit) &&
        builtRoute.computeUnitLimit > 0
          ? builtRoute.computeUnitLimit + t22CuBonus
          : 0
      swapCuLimit = Math.min(
        1_400_000,
        Math.max(computeExecBaseCu(inTokenProgram, outTokenProgram) + swapRouterCuLimit, builtTotalCu),
      )

      if (useRelayer) {
        const info = await relayClient.getInfo(targetCluster)
        if (!isVaultActive()) return
        if (!info.relayerPubkey) throw new Error(`Gateway missing fee payer for ${targetCluster}`)
        const activePool = Array.isArray(info.relayerPubkeys) && info.relayerPubkeys.length > 0
          ? info.relayerPubkeys
          : [info.relayerPubkey]
        payerPubkey =
          swapQuoteRelayerPubkey && activePool.includes(swapQuoteRelayerPubkey)
            ? swapQuoteRelayerPubkey
            : info.relayerPubkey
        const infoFeeOwnerIsCold =
          typeof info.feeOwner === 'string' &&
          isValidSolanaPubkey(info.feeOwner) &&
          info.feeOwner !== info.relayerPubkey
        feeOwnerPubkey = infoFeeOwnerIsCold ? info.feeOwner! : payerPubkey
        allowedSwapFeeOwners = infoFeeOwnerIsCold
          ? [info.feeOwner!]
          : Array.from(
              new Set([
                payerPubkey,
                ...(typeof info.feeOwner === 'string' && isValidSolanaPubkey(info.feeOwner)
                  ? [info.feeOwner]
                  : []),
              ]),
            )
        const swapRelayScope = `${targetCluster}|${relayUrl}`
        setSwapQuoteRelayerPubkey(payerPubkey)
        pinnedRelayerRef.current = { scope: swapRelayScope, pubkey: payerPubkey }

        relaySetupAtas = (builtRoute.missingAtas ?? []).map((m) => ({
          owner: m.owner,
          mint: m.mint,
          tokenProgram: m.tokenProgram,
        }))

        let baseMissingAtaCount = relaySetupAtas.length
        let baseExtraAtaMints = relaySetupAtas.map((a) => a.mint)
        const hasIntermediateSetupAta = (atas: readonly RelaySetupAta[]) =>
          atas.some((a) => a.mint !== inMintStr && a.mint !== swapOutMint)
        let needsSwapFeeAtaSetup = false
        const computeSwapOutputCount = (curTotalIn: bigint, curInFee: bigint) => {
          const inputFee = swapFeeOnOutput ? 0n : curInFee
          return 1 + (curTotalIn > amountIn + inputFee || !economyMode ? 1 : 0)
        }

        const quoteExecFee = async (curOmitNf1: boolean, curOutputCount: number) => {
          const feeMint = swapFeeOnOutput ? swapOutMint : inMintStr
          const fq = await relayClient.getFeeQuote({
            cluster: targetCluster,
            op: 'exec_escrow',
            mint: feeMint,
            amount: swapFeeOnOutput ? activeQuoteOut : amountIn.toString(),
            feeOnOutput: swapFeeOnOutput,
            outputCount: curOutputCount,
            missingAtaCount: baseMissingAtaCount,
            ...(baseExtraAtaMints.length > 0 ? { extraAtaMints: baseExtraAtaMints } : {}),
            omitNf1: curOmitNf1,
            targetProgramId: routerProg,
            relayerPubkey: payerPubkey,
          })
          if (fq.feeMint && fq.feeMint !== feeMint) {
            throw new Error('Gateway returned a swap fee quote for an unexpected mint.')
          }
          if (isVaultActive()) {
            hydrateMintMeta(fq.feeMint || feeMint, undefined, fq.feeTokenProgram)
          }
          const fee = BigInt(fq.relayerFee || '0')
          return {
            fee,
            feeRecipient: fq.feeRecipient,
            needsFeeAtaSetup: Boolean(fee > 0n && fq.needsFeeAtaSetup),
            outputCount: curOutputCount,
          }
        }
        const applyExecFee = (q: {
          fee: bigint
          feeRecipient: string | null
          needsFeeAtaSetup: boolean
        }) => {
          relayerFeeAmount = q.fee
          relayerFeeRecipient = q.feeRecipient
          needsSwapFeeAtaSetup = q.needsFeeAtaSetup
        }

        let quotedOutputCount = computeSwapOutputCount(totalIn, 0n)
        applyExecFee(await quoteExecFee(omitNf1, quotedOutputCount))

        // Gateways enforce a hard anti-griefing rule forbidding 0-fee sponsored micro-swaps from
        // paying rent for uninitialized intermediate-hop escrow ATAs. If a multi-hop route won
        // while the relay quoted a 0-fee micro-swap, seamlessly fall back to a direct 1-hop route
        // (verified within the user's slippage floor) before spending time generating a Groth16 proof.
        if (relayerFeeAmount === 0n && hasIntermediateSetupAta(relaySetupAtas)) {
          setStatusMsg('Re-routing via direct 1-hop pool for sponsored micro-swap…')
          const directQuoteRes = await fetch('/api/swap/quote', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              cluster: targetCluster,
              provider: swapProviderChoice,
              poolId: 0,
              shardId: escrowShard,
              inputMint: inMintStr,
              outputMint: swapOutMint,
              amount: amountIn.toString(),
              slippageBps: safeSlippageBps,
              onlyDirectRoutes: true,
            }),
          })
          const directQuote = (await directQuoteRes.json().catch(() => ({}))) as Record<string, unknown>
          if (!isPreSubmitActive()) return
          if (directQuoteRes.ok && typeof directQuote.outAmount === 'string') {
            const prevOut = parseBigIntSafe(activeQuoteOut)
            const nextOut = parseBigIntSafe(directQuote.outAmount)
            const minAcceptable =
              prevOut !== null ? (prevOut * BigInt(10_000 - safeSlippageBps)) / 10_000n : 0n
            if (nextOut !== null && nextOut >= minAcceptable) {
              const directProvider: SwapAggregatorId =
                directQuote.provider === 'jupiter' ||
                directQuote.provider === 'dflow' ||
                directQuote.provider === 'okx' ||
                directQuote.provider === 'titan' ||
                directQuote.provider === 'bedrock' ||
                directQuote.provider === 'bloxroute'
                  ? directQuote.provider
                  : winningProvider
              const directRaw =
                directQuote.rawQuote &&
                typeof directQuote.rawQuote === 'object' &&
                !Array.isArray(directQuote.rawQuote)
                  ? directQuote.rawQuote
                  : directQuote
              const directIxRes = await fetch('/api/swap/instructions', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  cluster: targetCluster,
                  provider: directProvider,
                  quoteResponse: directRaw,
                  poolId: 0,
                  shardId: escrowShard,
                  inputMint: inMintStr,
                  outputMint: swapOutMint,
                  tokenProgramIn: inTokenProgram,
                  tokenProgramOut: outTokenProgram,
                }),
              })
              const directBuilt = (await directIxRes.json().catch(() => ({}))) as typeof builtRoute
              if (!isPreSubmitActive()) return
              if (
                directIxRes.ok &&
                directBuilt.swapInstruction &&
                AUDREN_AUDITED_SWAP_ROUTERS.includes(directBuilt.swapInstruction.programId)
              ) {
                const directSetupAtas: RelaySetupAta[] = (directBuilt.missingAtas ?? []).map((m) => ({
                  owner: m.owner,
                  mint: m.mint,
                  tokenProgram: m.tokenProgram,
                }))
                if (!hasIntermediateSetupAta(directSetupAtas)) {
                  const directUpdatedOut =
                    directBuilt.updatedQuote &&
                    typeof directBuilt.updatedQuote.outAmount === 'string' &&
                    /^\d+$/.test(directBuilt.updatedQuote.outAmount) &&
                    BigInt(directBuilt.updatedQuote.outAmount) > 0n
                      ? directBuilt.updatedQuote.outAmount
                      : null
                  activeQuoteRaw = directUpdatedOut ? directBuilt.updatedQuote! : directRaw
                  activeQuoteOut = directUpdatedOut ?? directQuote.outAmount
                  winningProvider = directBuilt.provider ?? directProvider
                  builtRoute = directBuilt
                  routerProg = directBuilt.swapInstruction.programId
                  rawRouterAccounts = directBuilt.swapInstruction.accounts
                  routerIxData = fromBase64(directBuilt.swapInstruction.data)
                  const directBuiltCu =
                    typeof directBuilt.computeUnitLimit === 'number' &&
                    Number.isInteger(directBuilt.computeUnitLimit) &&
                    directBuilt.computeUnitLimit > 0
                      ? directBuilt.computeUnitLimit + t22CuBonus
                      : 0
                  swapCuLimit = Math.min(
                    1_400_000,
                    Math.max(computeExecBaseCu(inTokenProgram, outTokenProgram) + 350_000, directBuiltCu),
                  )
                  relaySetupAtas = directSetupAtas
                  baseMissingAtaCount = relaySetupAtas.length
                  baseExtraAtaMints = relaySetupAtas.map((a) => a.mint)
                  applyExecFee(await quoteExecFee(omitNf1, quotedOutputCount))
                }
              }
            }
          }
        }

        // Economy-mode reconciliation for input-side fee: if quoting 2 outputs (before knowing fee)
        // leaves zero change once fee is deducted, speculatively check 1 output without entering a dead-zone.
        if (
          !swapFeeOnOutput &&
          economyMode &&
          quotedOutputCount === 2 &&
          totalIn <= amountIn + relayerFeeAmount
        ) {
          const q1 = await quoteExecFee(omitNf1, 1)
          if (totalIn <= amountIn + q1.fee) {
            applyExecFee(q1)
            quotedOutputCount = 1
          }
        }

        if (!swapFeeOnOutput) {
          let quotedOmitNf1 = omitNf1
          for (let pass = 0; pass < 4; pass++) {
            const requiredWithFee = amountIn + relayerFeeAmount
            if (totalIn < requiredWithFee) {
              const expanded = selectInputNotesForMint(workingNotes, requiredWithFee, {
                economyMode,
                preferredNote: manualPreferredNote,
                stableLaneCounts,
              })
              if (!expanded) {
                throw new Error(
                  `Insufficient note balance for swap + input fee (${formatUnits(relayerFeeAmount, inDec)} ${inSym})`,
                )
              }
              inputNotes = expanded
              totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
            }

            const nextOmitNf1 = inputNotes.length === 1 && economyMode
            omitNf1 = nextOmitNf1
            const neededOutputCount = computeSwapOutputCount(totalIn, relayerFeeAmount)
            const needsRequote =
              nextOmitNf1 !== quotedOmitNf1 || neededOutputCount > quotedOutputCount

            if (!needsRequote) {
              if (
                economyMode &&
                neededOutputCount < quotedOutputCount &&
                totalIn <= amountIn + relayerFeeAmount
              ) {
                const q1 = await quoteExecFee(omitNf1, neededOutputCount)
                if (totalIn <= amountIn + q1.fee) {
                  applyExecFee(q1)
                  quotedOutputCount = neededOutputCount
                }
              }
              if (totalIn >= amountIn + relayerFeeAmount) {
                break
              }
              continue
            }

            quotedOmitNf1 = nextOmitNf1
            const nextQ = await quoteExecFee(omitNf1, neededOutputCount)
            applyExecFee(nextQ)
            quotedOutputCount = neededOutputCount

            if (
              economyMode &&
              quotedOutputCount === 2 &&
              totalIn <= amountIn + relayerFeeAmount
            ) {
              const q1 = await quoteExecFee(omitNf1, 1)
              if (totalIn <= amountIn + q1.fee) {
                applyExecFee(q1)
                quotedOutputCount = 1
              }
            }

            if (
              totalIn >= amountIn + relayerFeeAmount &&
              computeSwapOutputCount(totalIn, relayerFeeAmount) <= quotedOutputCount &&
              (inputNotes.length === 1 && economyMode) === quotedOmitNf1
            ) {
              break
            }
          }

          if (totalIn < amountIn + relayerFeeAmount) {
            throw new Error(
              `Insufficient note balance for swap + input fee (${formatUnits(relayerFeeAmount, inDec)} ${inSym})`,
            )
          }
        }

        if (relayerFeeAmount === 0n && hasIntermediateSetupAta(relaySetupAtas)) {
          throw new Error(
            'This multi-hop swap requires creating an intermediate escrow token account (~0.00149 SOL rent), which gateways cannot sponsor on 0-fee micro-swaps. Increase the swap amount so the gateway fee covers setup, pick an aggregator with a direct pool, or switch to Direct Self-Pay.',
          )
        }

        if (relayerFeeAmount > 0n) {
          const feeMint = swapFeeOnOutput ? swapOutMint : inMintStr
          const feeTp = swapFeeOnOutput ? outTokenProgram : inTokenProgram
          const matchedSwapOwner = allowedSwapFeeOwners.find(
            (owner) =>
              deriveAssociatedTokenAddressSync(owner, feeMint, feeTp).address === relayerFeeRecipient,
          )
          if (!relayerFeeRecipient || !matchedSwapOwner) {
            throw new Error(
              'Gateway returned an unexpected swap fee recipient that does not match the active gateway fee owner ATA.',
            )
          }
          feeOwnerPubkey = matchedSwapOwner
          if (needsSwapFeeAtaSetup) {
            if (!relaySetupAtas.some((a) => a.owner === feeOwnerPubkey && a.mint === feeMint)) {
              relaySetupAtas.push({ owner: feeOwnerPubkey, mint: feeMint, tokenProgram: feeTp })
            }
          }
        }
      } else {
        directLookupTables = builtRoute.lookupTables
      }

      if (inputNotes.length > 1) omitNf1 = false

      const inVaultAta = deriveAssociatedTokenAddressSync(vaultAuth, inMintStr, inTokenProgram).address
      const inEscrowAta = deriveAssociatedTokenAddressSync(escrowPda, inMintStr, inTokenProgram).address
      const outVaultAta = deriveAssociatedTokenAddressSync(vaultAuth, swapOutMint, outTokenProgram).address
      const outEscrowAta = deriveAssociatedTokenAddressSync(escrowPda, swapOutMint, outTokenProgram).address

      // On-chain ExecViaEscrow forbids EXEC_FLAG_FEE_ON_OUTPUT when relayer_fee_amount == 0
      const effectiveFeeOnOutput = swapFeeOnOutput && relayerFeeAmount > 0n
      if (useRelayer && relayerFeeAmount > 0n) {
        const feeMint = effectiveFeeOnOutput ? swapOutMint : inMintStr
        const feeTp = effectiveFeeOnOutput ? outTokenProgram : inTokenProgram
        const expectedSwapFeeAta = deriveAssociatedTokenAddressSync(feeOwnerPubkey, feeMint, feeTp).address
        if (!relayerFeeRecipient || relayerFeeRecipient !== expectedSwapFeeAta) {
          throw new Error(
            'Gateway returned an unexpected swap fee recipient that does not match the active gateway fee owner ATA.',
          )
        }
      }

      const extraWritablePubkeys = [
        escrowPda,
        payerPubkey,
        inVaultAta,
        inEscrowAta,
        outVaultAta,
        outEscrowAta,
        ...(relayerFeeAmount > 0n && relayerFeeRecipient ? [relayerFeeRecipient] : []),
      ]
      const routerAccounts = prepareEscrowAccountsForAudren(
        rawRouterAccounts,
        escrowPda,
        extraWritablePubkeys,
      )

      const parsedQuoteOut = parseBigIntSafe(activeQuoteOut)
      if (!parsedQuoteOut || parsedQuoteOut <= 0n) {
        throw new Error('Swap quote returned an invalid output amount; refresh quote and retry')
      }
      const grossMinOut = (parsedQuoteOut * BigInt(10_000 - safeSlippageBps)) / 10_000n
      if (grossMinOut <= 0n) {
        throw new Error('Swap output after slippage is too small to settle')
      }
      if (effectiveFeeOnOutput && grossMinOut <= relayerFeeAmount) {
        throw new Error('Swap output after slippage is too small to cover the gateway fee')
      }
      if (useRelayer && relayerFeeAmount > 0n) {
        const feeDenom = effectiveFeeOnOutput ? grossMinOut : amountIn
        const feeDec = effectiveFeeOnOutput ? outDec : inDec
        const feeSym = effectiveFeeOnOutput ? outSym : inSym
        // Hard absolute ceiling (15%) blocks extreme custom-relayer swap drains even after confirmation.
        if (relayerFeeAmount * 100n > feeDenom * 15n) {
          throw new Error(
            `Gateway swap fee (${formatUnits(relayerFeeAmount, feeDec)} ${feeSym}) exceeds 15% of this swap; try a larger amount or switch to Direct Self-Pay.`,
          )
        }
        // Fail-closed preview verification (Web-H2): never silently pay an unpreviewed or jumped swap fee.
        const matchingPreview =
          swapFeePreview &&
          swapFeePreview.quoteKey === currentSwapQuoteKey &&
          swapFeePreview.feeOnOutput === effectiveFeeOnOutput
            ? swapFeePreview
            : null
        const previewMismatch =
          !matchingPreview ||
          matchingPreview.feeDecimals !== feeDec ||
          (matchingPreview.feeRecipient &&
            relayerFeeRecipient &&
            matchingPreview.feeRecipient !== relayerFeeRecipient) ||
          relayerFeeAmount > computeMaxAllowedRelayerFee(matchingPreview.relayerFee, feeDec)
        if (previewMismatch) {
          setSwapFeePreview({
            quoteKey: currentSwapQuoteKey,
            relayerFee: relayerFeeAmount,
            feeMint: effectiveFeeOnOutput ? swapOutMint : inMintStr,
            feeDecimals: feeDec,
            feeOnOutput: effectiveFeeOnOutput,
            feeRecipient: relayerFeeRecipient,
            billingMode: 'self_paying',
            reason: 'Updated submit-time gateway fee; review and re-submit.',
          })
          throw new Error(
            matchingPreview
              ? `Gateway swap fee changed from ${formatUnits(matchingPreview.relayerFee, feeDec)} to ${formatUnits(relayerFeeAmount, feeDec)} ${feeSym}. Review the updated minimum output and click Swap again to confirm.`
              : `Gateway swap fee preview was unavailable (${formatUnits(relayerFeeAmount, feeDec)} ${feeSym}). Review the updated fee and minimum output, then click Swap again to confirm.`,
          )
        }
      }
      const afterRelayerFee = effectiveFeeOnOutput ? grossMinOut - relayerFeeAmount : grossMinOut
      const netMinOut = computeToken2022NetAmount(afterRelayerFee, outMintInfo.transferFee)
      if (netMinOut <= 0n) {
        throw new Error('Swap output after slippage is too small to cover the gateway fee')
      }
      const minOut = netMinOut

      const {
        history: rootHistory,
        snapshot: rootSnapshot,
        witnessFetcher,
      } = await fetchRootSnapshotForNotes(targetCluster, inputNotes)
      const witnessBatch = await buildLocalOrRpcWitnesses({
        activeStore: store,
        fetcher: witnessFetcher,
        history: rootHistory,
        snapshot: rootSnapshot,
        inputNotes,
      })
      const superRoot = witnessBatch.superRoot

      const outLaneId = pickRandomLaneId(activeLanes)
      const outLane = snap.lanes?.[outLaneId]
      if (!outLane) {
        throw new Error(`Pool #0 lane #${outLaneId} state is unavailable; retry in a moment`)
      }
      const outNextLeaf = BigInt(outLane.nextLeaf)
      const outNfCount = BigInt(outLane.nfCount)

      const assetIn = deriveAssetId(inMintBytes)
      const outMintBytes = base58Decode(swapOutMint)
      const assetOut = deriveAssetId(outMintBytes)

      const inFee = effectiveFeeOnOutput ? 0n : relayerFeeAmount
      const changeAmt = totalIn - amountIn - inFee
      if (changeAmt < 0n) {
        throw new Error(
          `Insufficient note balance for swap + input fee (${formatUnits(inFee, inDec)} ${inSym})`,
        )
      }

      const outputs: [JoinSplitOutputWitness, JoinSplitOutputWitness, JoinSplitOutputWitness] = [
        dummyOutputWitness(assetIn, randomFr()),
        dummyOutputWitness(assetIn, randomFr()),
        dummyOutputWitness(assetIn, randomFr()),
      ]
      let changeMemos: Uint8Array = new Uint8Array(0)
      let changeMask = 0
      if (changeAmt > 0n) {
        const mCh = encryptSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)), changeAmt, inMintBytes)
        const chOwner = deriveStealthOwner(keys.spendPk, mCh.tweak)
        outputs[0] = { stealthOwner: chOwner, assetId: assetIn, amount: changeAmt, blinding: mCh.blinding }
        changeMask = 1
        changeMemos = mCh.memo
      } else if (!economyMode) {
        const padCh = createZeroDummyOutput(assetIn, inMintBytes)
        outputs[0] = padCh.witness
        changeMask = 1
        changeMemos = padCh.memo
      }

      const roll = computePageRollovers({
        leafCount: outNextLeaf,
        outputCount: 1 + popcount3(changeMask),
        nfCount: outNfCount,
        spentNullifiers: omitNf1 ? 1 : 2,
      })
      const outSubSeq = BigInt(roll.outSubSeq)
      const outRootSeq = BigInt(roll.outRootSeq)
      const outMemoSeq = BigInt(roll.outMemoSeq)
      const outNfSeq = BigInt(roll.nfPageSeq)
      const nextSubSeq = roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null
      const nextRootSeq = roll.nextRootSeq !== undefined ? BigInt(roll.nextRootSeq) : null
      const nextMemoSeq = roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null
      const nextNfSeq = roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null

      const dyn = prepareDynamicSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)))
      const outStealthOwner = deriveStealthOwner(keys.spendPk, dyn.tweak)

      const ctxHash = computeExecCtxHash({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        outLaneId,
        escrowShard,
        changeMask,
        feeOnOutput: effectiveFeeOnOutput,
        assetIn: frToBeBytes(assetIn),
        amountIn,
        relayerFeeAmount,
        relayerFeeRecipient: relayerFeeAmount > 0n ? relayerFeeRecipient : null,
        assetOut: frToBeBytes(assetOut),
        minAmountOut: minOut,
        routerProg,
        routerAccounts,
        payer: payerPubkey,
        escrowInAta: inEscrowAta,
        escrowOutAta: outEscrowAta,
        vaultInAta: inVaultAta,
        vaultOutAta: outVaultAta,
        extraWritablePubkeys,
        outStealthOwner: frToBeBytes(outStealthOwner),
        outBlinding: frToBeBytes(dyn.blinding),
        dynMemoHead: dyn.dynHead34,
        dynMemoMask: dyn.dynMask72,
        routerIxData,
        changeMemos,
      })

      const buildSwapInput = (note: OwnedNote, path: MerklePath4Ary): JoinSplitInputWitness => ({
        isDummy: false,
        spendSk: keys.spendSk,
        tweak: frFromBeBytesStrict(note.tweak),
        assetId: assetIn,
        amount: note.amount,
        blinding: frFromBeBytesStrict(note.blinding),
        merklePath: path,
      })
      const swapInputs: [JoinSplitInputWitness, JoinSplitInputWitness] = [
        buildSwapInput(inputNotes[0]!, witnessBatch.paths[0]!),
        inputNotes[1]
          ? buildSwapInput(inputNotes[1]!, witnessBatch.paths[1]!)
          : dummyInputWitness(keys.spendSk, assetIn, randomFr()),
      ]

      if (!isPreSubmitActive()) return
      setStatusMsg('Generating 192-byte BN254 Groth16 proof in Web Worker…')
      const { result, elapsedMs } = await proveJoinsplitInBrowser({
        superRoot,
        txAssetId: assetIn,
        publicAssetId: assetIn,
        publicAmountOut: amountIn,
        relayerFeeAmount: inFee,
        ctxHash,
        omitNf1,
        inputs: swapInputs,
        outputs,
      })
      if (!isPreSubmitActive()) return

      const ix = buildExecViaEscrowInstruction({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        rootRingKind: witnessBatch.rootRingKind,
        rootRingIdx: witnessBatch.rootRingIdx,
        outLaneId,
        escrowShard,
        outSubSeq,
        outRootSeq,
        outMemoSeq,
        outNfSeq,
        rollover: { nextSubSeq, nextMemoSeq, nextNfSeq },
        payer: payerPubkey,
        proof192: result.proof192,
        nf0: result.nf0,
        nf1: result.nf1,
        cm0: result.cm0,
        cm1: result.cm1,
        cm2: result.cm2,
        changeMask,
        feeOnOutput: effectiveFeeOnOutput,
        amountIn,
        relayerFeeAmount,
        minAmountOut: minOut,
        outStealthOwner: frToBeBytes(outStealthOwner),
        outBlinding: frToBeBytes(dyn.blinding),
        dynMemoHead: dyn.dynHead34,
        dynMemoMask: dyn.dynMask72,
        changeMemos,
        routerProg,
        routerAccounts,
        extraWritablePubkeys,
        routerIxData,
        inLeg: {
          mint: inMintStr,
          vaultAta: inVaultAta,
          escrowAta: inEscrowAta,
          tokenProgram: inTokenProgram,
        },
        outLeg: {
          mint: swapOutMint,
          vaultAta: outVaultAta,
          escrowAta: outEscrowAta,
          tokenProgram: outTokenProgram,
        },
        relayerFeeRecipient: relayerFeeAmount > 0n ? relayerFeeRecipient : null,
      })

      const swapHeapSize =
        typeof builtRoute.heapSize === 'number' &&
        Number.isInteger(builtRoute.heapSize) &&
        builtRoute.heapSize > 32_768 &&
        builtRoute.heapSize <= 262_144 &&
        builtRoute.heapSize % 1_024 === 0
          ? builtRoute.heapSize
          : undefined
      let signature: string
      let swapPending = false
      if (useRelayer) {
        if (!isVaultActive()) return
        setStatusMsg('Relaying ExecViaEscrow (Tag 6) via Transaction v1 (0x81)…')
        const sub = await relayClient.submitRelayedInstruction({
          cluster: targetCluster,
          instructionDataB64: toBase64(ix.data),
          accounts: ix.accounts,
          ...(relaySetupAtas.length > 0 ? { setupAtas: relaySetupAtas } : {}),
          computeUnitLimit: swapCuLimit,
          ...(swapHeapSize !== undefined ? { heapSize: swapHeapSize } : {}),
        })
        signature = sub.signature
        if (sub.status === 'sent_unconfirmed') {
          swapPending = true
        }
      } else {
        const openPagePreIxs = await ensureLanePagesPreIxs({
          cluster: targetCluster,
          fetcher,
          payer: payerPubkey,
          laneId: outLaneId,
          nextLeaf: outNextLeaf,
          nfCount: outNfCount,
          numOutputs: 1 + popcount3(changeMask),
          numNfs: omitNf1 ? 1 : 2,
          subSeq: outSubSeq,
          rootSeq: outRootSeq,
          memoSeq: outMemoSeq,
          nfSeq: outNfSeq,
          nextSubSeq,
          nextRootSeq,
          nextMemoSeq,
          nextNfSeq,
          includeOutputs: true,
        })
        if (!isSessionActive()) return
        const directAtaCandidates: Array<{
          ata: string
          owner: string
          mint: string
          tokenProgram: string
        }> = [
          { ata: outVaultAta, owner: vaultAuth, mint: swapOutMint, tokenProgram: outTokenProgram },
          { ata: outEscrowAta, owner: escrowPda, mint: swapOutMint, tokenProgram: outTokenProgram },
          { ata: inEscrowAta, owner: escrowPda, mint: inMintStr, tokenProgram: inTokenProgram },
        ]
        for (const m of builtRoute.missingAtas ?? []) {
          const ata =
            m.ata ?? deriveAssociatedTokenAddressSync(m.owner, m.mint, m.tokenProgram).address
          if (m.owner === escrowPda && !directAtaCandidates.some((c) => c.ata === ata)) {
            directAtaCandidates.push({
              ata,
              owner: m.owner,
              mint: m.mint,
              tokenProgram: m.tokenProgram,
            })
          }
        }
        const ataPrep = await fetcher(directAtaCandidates.map((c) => c.ata))
        if (!isSessionActive()) return
        const ataPreIxs: AudrenInstruction[] = []
        let setupAtaCu = 0
        directAtaCandidates.forEach((cand, idx) => {
          if (!ataPrep[idx]) {
            ataPreIxs.push(
              buildCreateAtaIdempotentInstruction({
                payer: payerPubkey,
                ata: cand.ata,
                owner: cand.owner,
                mint: cand.mint,
                tokenProgram: cand.tokenProgram,
              }),
            )
            setupAtaCu += cand.tokenProgram === TOKEN_2022_PROGRAM_ID ? 45_000 : 30_000
          }
        })
        const execMainCu = swapCuLimit
        const baseCuLimit = Math.min(1_400_000, execMainCu + setupAtaCu)
        const combinedCuLimit = Math.min(
          1_400_000,
          baseCuLimit + openPagePreIxs.length * CU_LIMIT_OPEN_PAGE,
        )
        if (!isSessionActive()) return
        setStatusMsg('Waiting for wallet approval…')
        const sent = await signAndBroadcastDirect({
          mainIxs: [ix],
          openPagePreIxs,
          otherPreIxs: ataPreIxs,
          otherPreCuLimit: setupAtaCu,
          mainOnlyCuLimit: execMainCu,
          baseCuLimit,
          combinedCuLimit,
          ...(swapHeapSize !== undefined ? { heapSize: swapHeapSize } : {}),
          lookupTables: directLookupTables,
          expectedSession: startSession,
          targetCluster,
          onBroadcastStart: () => {
            broadcastStarted = true
          },
        })
        if (!sent) return
        signature = sent.signature
        swapPending = Boolean(sent.pending)
      }

      if (!isVaultActive()) return
      const swapGatewayHost = (() => {
        try {
          return new URL(relayUrl).host
        } catch {
          return relayUrl
        }
      })()
      setLastReceipt({
        kind: 'ExecViaEscrow Shielded Swap (Tag 6)',
        category: 'swap',
        signature,
        cluster: targetCluster,
        proverMs: elapsedMs,
        relayed: useRelayer,
        pending: swapPending,
        gatewayHost: useRelayer ? swapGatewayHost : undefined,
        walletAddress: connectedAddrRef.current,
        walletLabel: connected?.name ?? 'connected wallet',
        escrowShard,
        venueLabel: winningProvider,
        summary: swapPending
          ? 'Swap submitted to Solana; confirmation timed out at the proxy. Check Solscan and click Sync RPC before retrying.'
          : `Swapped ${swapAmount} ${inSym} -> ${getTokenMeta(swapOutMint).symbol} via Escrow #${escrowShard} (${winningProvider})${inputNotes.length === 2 ? ' · 2-note consolidation' : ''}`,
      })
      setSwapAmount('')
      clearSwapQuoteState()
      const nextShardCandidate = pickRandomEscrowShard(NUM_ESCROW_SHARDS)
      setSwapEscrowShard(
        nextShardCandidate === escrowShard
          ? (escrowShard + 1) % NUM_ESCROW_SHARDS
          : nextShardCandidate,
      )
      setStatusMsg(
        swapPending
          ? 'Swap broadcast submitted (confirmation pending). Syncing private balance…'
          : 'Swap confirmed. Syncing private balance…',
      )
      await syncVault(keys, targetCluster, store, walletScope)
      if (!isVaultActive()) return
      await refreshPoolAndBalances(targetCluster, connectedAddrRef.current)
    } catch (err) {
      if (useRelayer || broadcastStarted ? isVaultActive() : isSessionActive()) {
        if (err instanceof AudrenGatewayError && err.code === 'BROADCAST_AMBIGUOUS' && err.signature) {
          setLastReceipt({
            kind: 'ExecViaEscrow Shielded Swap (Tag 6)',
            category: 'swap',
            signature: err.signature,
            cluster: targetCluster,
            relayed: true,
            pending: true,
            walletAddress: connectedAddrRef.current,
            walletLabel: connected?.name ?? 'connected wallet',
            summary:
              'Gateway swap broadcast outcome is pending confirmation on Solana. Check Solscan and click Sync RPC before retrying.',
          })
          setStatusMsg('Relayed swap is pending confirmation. Syncing private balance…')
          void syncVault(keys, targetCluster, store, walletScope).catch(() => {})
          return
        }
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setBusy(false)
    }
  }

  const kaminoInMint =
    kaminoAction === 'klend_supply' || kaminoAction === 'kvault_deposit'
      ? USDC_MAINNET_MINT
      : kaminoAction === 'klend_redeem'
        ? KLEND_CUSDC_MINT
        : KVAULT_PRIME_USDC_SHARES_MINT

  const kaminoOutMint =
    kaminoAction === 'klend_supply'
      ? KLEND_CUSDC_MINT
      : kaminoAction === 'kvault_deposit'
        ? KVAULT_PRIME_USDC_SHARES_MINT
        : USDC_MAINNET_MINT

  const kaminoNotes = useMemo(
    () =>
      unspentNotes
        .filter((n) => base58Encode(n.mint) === kaminoInMint)
        .sort((a, b) => (a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : 0)),
    [unspentNotes, kaminoInMint],
  )
  const kaminoMaxPair = useMemo(
    () => (kaminoNotes[0]?.amount ?? 0n) + (kaminoNotes[1]?.amount ?? 0n),
    [kaminoNotes],
  )
  const kaminoTotal = useMemo(
    () => kaminoNotes.reduce((s, n) => s + n.amount, 0n),
    [kaminoNotes],
  )
  const currentKaminoUnits = parseUnits(kaminoAmount.trim(), 6)
  const currentKaminoFeeKey =
    currentKaminoUnits && currentKaminoUnits > 0n
      ? `${kaminoAction}|${currentKaminoUnits.toString()}|${kaminoEscrowShard}|${relayUrl}|${gatewayAuthEpoch}|${economyMode}`
      : ''
  const kaminoPreviewOmitNf1 = useMemo(() => {
    if (!economyMode) return false
    if (!currentKaminoUnits || currentKaminoUnits <= 0n) {
      return Math.min(2, kaminoNotes.length) <= 1
    }
    const sel = selectInputNotesForMint(kaminoNotes, currentKaminoUnits, {
      economyMode,
      stableLaneCounts,
    })
    return (sel?.length ?? Math.min(2, kaminoNotes.length)) <= 1
  }, [economyMode, currentKaminoUnits, kaminoNotes, stableLaneCounts])
  const activeKaminoFeePreview =
    useRelayer && kaminoFeePreview && currentKaminoFeeKey && kaminoFeePreview.key === currentKaminoFeeKey
      ? kaminoFeePreview
      : null
  const kaminoQuoteMatches = Boolean(
    kaminoQuote &&
      kaminoQuote.action === kaminoAction &&
      (!kaminoAmount.trim() ||
        (currentKaminoUnits !== null && kaminoQuote.amountIn === currentKaminoUnits.toString())),
  )
  const needsKaminoBatchConsolidation = useMemo(() => {
    if (kaminoNotes.length < 3) return false
    const req = parseUnits(kaminoAmount, 6)
    if (!req || req <= 0n) return false
    const fee =
      useRelayer && activeKaminoFeePreview && !activeKaminoFeePreview.feeOnOutput
        ? activeKaminoFeePreview.relayerFee
        : 0n
    const totalReq = req + fee
    return totalReq > kaminoMaxPair && totalReq <= kaminoTotal
  }, [kaminoNotes.length, kaminoAmount, useRelayer, activeKaminoFeePreview, kaminoMaxPair, kaminoTotal])

  const handleAutoConsolidateAndRun = async (params: {
    mintStr: string
    targetAmount: bigint
    initialNotes: readonly OwnedNote[]
    actionLabel: string
    preflightCheck?: () => Promise<void>
    runAction: (freshNotes: readonly OwnedNote[]) => Promise<void>
  }) => {
    if (busy || connecting || !keys || !store) return
    setBusy(true)
    setErrorMsg(null)
    let handedOff = false
    try {
      if (params.preflightCheck) {
        setStatusMsg(`Checking gateway eligibility before consolidating for ${params.actionLabel}…`)
        await params.preflightCheck()
      }
      let curNotes: readonly OwnedNote[] = params.initialNotes
      for (let round = 0; round < 3; round++) {
        const curTotal = curNotes.reduce((s, n) => s + n.amount, 0n)
        if (curTotal < params.targetAmount) {
          throw new Error(
            `Insufficient shielded balance after consolidation fees for ${params.actionLabel}. Re-enter a lower amount or click Max.`,
          )
        }
        const covered = selectInputNotesForMint(curNotes, params.targetAmount, {
          economyMode,
          preferredNote: manualPreferredNote,
          stableLaneCounts,
        })
        if (covered) break
        if (curNotes.length < 2) {
          throw new Error(`Insufficient shielded balance after consolidation for ${params.actionLabel}`)
        }
        setStatusMsg(
          `Step ${round + 1}: consolidating ${curNotes.length} fragmented notes before ${params.actionLabel}…`,
        )
        const nextNotes = await handleBatchMergeNotes(params.mintStr, {
          allowWhileBusy: true,
          keepBusyOnSuccess: true,
          overrideNotes: curNotes,
        })
        if (!nextNotes) {
          return
        }
        curNotes = nextNotes
      }
      const finalTotal = curNotes.reduce((s, n) => s + n.amount, 0n)
      if (finalTotal < params.targetAmount) {
        throw new Error(
          `Insufficient shielded balance after consolidation fees for ${params.actionLabel}. Re-enter a lower amount or click Max.`,
        )
      }
      const finalCheck = selectInputNotesForMint(curNotes, params.targetAmount, {
        economyMode,
        preferredNote: manualPreferredNote,
        stableLaneCounts,
      })
      if (!finalCheck) {
        throw new Error(
          `Shielded notes still span more than 2 notes after consolidation rounds. Click Consolidate again to finish merging.`,
        )
      }
      handedOff = true
      await params.runAction(curNotes)
    } catch (err) {
      if (!handedOff) {
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setBusy(false)
    }
  }

  // Effect 1: Live Kamino on-chain exchange rate & APY/TVL quote (decoupled from relayer/economy state
  // so vault sync updates or gateway setting toggles never abort or double-fetch `/api/defi/kamino-quote`).
  useEffect(() => {
    if (tab !== 'defi' || cluster !== 'mainnet') return
    const rawUnits = parseUnits(kaminoAmount.trim() || '1', 6)
    const queryUnits = rawUnits && rawUnits > 0n ? rawUnits : 1_000_000n
    const controller = new AbortController()
    let active = true
    const timer = window.setTimeout(async () => {
      if (!active) return
      setKaminoQuoteLoading(true)
      setKaminoQuoteError(null)
      try {
        const res = await fetch(
          `/api/defi/kamino-quote?action=${encodeURIComponent(kaminoAction)}&amount=${queryUnits.toString()}`,
          { signal: controller.signal },
        )
        const json = (await res.json().catch(() => ({}))) as KaminoQuoteResponse & { error?: string }
        if (!active) return
        const parsedExpectedOut = parseBigIntSafe(json.expectedOut)
        if (!res.ok || parsedExpectedOut === null || parsedExpectedOut <= 0n) {
          setKaminoQuote(null)
          setKaminoFeePreview(null)
          setKaminoQuoteError(json.error ?? 'Failed to fetch live Kamino quote')
          return
        }
        setKaminoQuote(json)
      } catch (err) {
        if (!active || controller.signal.aborted) return
        setKaminoQuote(null)
        setKaminoFeePreview(null)
        setKaminoQuoteError(formatUserActionError(err))
      } finally {
        if (active) setKaminoQuoteLoading(false)
      }
    }, 320)
    return () => {
      active = false
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [tab, cluster, kaminoAction, kaminoAmount])

  // Effect 2: Gateway fee preview for Kamino ExecViaEscrow (runs only once the matching Kamino quote
  // is ready and the user entered an explicit positive amount).
  useEffect(() => {
    if (tab !== 'defi' || cluster !== 'mainnet') return
    const rawUnits = parseUnits(kaminoAmount.trim(), 6)
    const parsedExpectedOut = kaminoQuoteMatches && kaminoQuote ? parseBigIntSafe(kaminoQuote.expectedOut) : null
    if (!useRelayer || !kaminoAmount.trim() || !rawUnits || rawUnits <= 0n || !parsedExpectedOut || parsedExpectedOut <= 0n) {
      let active = true
      void Promise.resolve().then(() => {
        if (active) setKaminoFeePreview(null)
      })
      return () => {
        active = false
      }
    }
    let active = true
    void (async () => {
      try {
        const info = await getCachedRelayInfo('mainnet', relayUrl)
        if (!active || !info?.relayerPubkey) {
          if (active) setKaminoFeePreview(null)
          return
        }
        const rc = createRelayClient(relayUrl)
        const relayScope = `mainnet|${relayUrl}`
        const activePool =
          Array.isArray(info.relayerPubkeys) && info.relayerPubkeys.length > 0
            ? info.relayerPubkeys
            : [info.relayerPubkey]
        const pinned =
          pinnedRelayerRef.current?.scope === relayScope &&
          activePool.includes(pinnedRelayerRef.current.pubkey)
            ? pinnedRelayerRef.current.pubkey
            : info.relayerPubkey
        const feeOnOutput = kaminoAction === 'klend_redeem' || kaminoAction === 'kvault_withdraw'
        const feeMint = feeOnOutput ? kaminoOutMint : kaminoInMint
        const feeAmt = feeOnOutput ? parsedExpectedOut : rawUnits
        const targetProgramId = kaminoAction.startsWith('klend_') ? KLEND_PROGRAM_ID : KVAULT_PROGRAM_ID
        const previewOmitNf1 = kaminoPreviewOmitNf1
        const ataProbeKey = `${kaminoAction}|${kaminoEscrowShard}`
        let probedAtas = kaminoAtaProbeCacheRef.current[ataProbeKey]
        if (!probedAtas) {
          const vaultAuth = deriveVaultAuthPdaSync(0).address
          const escrowPda = deriveEscrowPdaSync(0, kaminoEscrowShard).address
          const outVaultAta = deriveAssociatedTokenAddressSync(
            vaultAuth,
            kaminoOutMint,
            CLASSIC_TOKEN_PROGRAM_ID,
          ).address
          const outEscrowAta = deriveAssociatedTokenAddressSync(
            escrowPda,
            kaminoOutMint,
            CLASSIC_TOKEN_PROGRAM_ID,
          ).address
          const inEscrowAta = deriveAssociatedTokenAddressSync(
            escrowPda,
            kaminoInMint,
            CLASSIC_TOKEN_PROGRAM_ID,
          ).address
          const fetcher = createWorkerBatchFetcher('mainnet')
          const ataRes = await fetcher([outVaultAta, outEscrowAta, inEscrowAta]).catch(() => [
            true,
            true,
            true,
          ])
          if (!active) return
          const extraMints: string[] = []
          if (!ataRes[0]) extraMints.push(kaminoOutMint)
          if (!ataRes[1]) extraMints.push(kaminoOutMint)
          if (!ataRes[2]) extraMints.push(kaminoInMint)
          probedAtas = { missingCount: extraMints.length, extraAtaMints: extraMints }
          kaminoAtaProbeCacheRef.current[ataProbeKey] = probedAtas
        }
        const fq = await rc.getFeeQuote({
          cluster: 'mainnet',
          op: 'exec_escrow',
          mint: feeMint,
          amount: feeAmt.toString(),
          feeOnOutput,
          outputCount: 2,
          omitNf1: previewOmitNf1,
          missingAtaCount: probedAtas.missingCount,
          extraAtaMints: probedAtas.extraAtaMints,
          targetProgramId,
          relayerPubkey: pinned,
        })
        if (!active) return
        if (typeof fq.relayerPubkey === 'string' && fq.relayerPubkey) {
          pinnedRelayerRef.current = { scope: relayScope, pubkey: fq.relayerPubkey }
        }
        const parsedFee = parseBigIntSafe(fq.relayerFee || '0')
        if (parsedFee === null || parsedFee < 0n) {
          setKaminoFeePreview(null)
          return
        }
        setKaminoFeePreview({
          key: `${kaminoAction}|${rawUnits.toString()}|${kaminoEscrowShard}|${relayUrl}|${gatewayAuthEpoch}|${economyMode}`,
          relayerFee: parsedFee,
          feeMint: fq.feeMint || feeMint,
          feeDecimals: 6,
          feeOnOutput,
          feeRecipient: fq.feeRecipient ?? null,
          billingMode: fq.billingMode,
          reason: fq.reason,
        })
      } catch (err) {
        if (active) {
          setKaminoFeePreview(null)
          if (
            err instanceof AudrenGatewayError &&
            (err.code === 'HOLDINGS_PROOF_REQUIRED' ||
              err.code === 'INVALID_HOLDINGS_PROOF' ||
              err.code === 'HOLDINGS_VERIFICATION_UNAVAILABLE' ||
              err.code === 'AUTH_REQUIRED')
          ) {
            setKaminoQuoteError(formatUserActionError(err))
          }
        }
      }
    })()
    return () => {
      active = false
    }
  }, [
    tab,
    cluster,
    kaminoAction,
    kaminoAmount,
    kaminoQuote,
    kaminoQuoteMatches,
    kaminoEscrowShard,
    useRelayer,
    relayUrl,
    economyMode,
    kaminoInMint,
    kaminoOutMint,
    kaminoPreviewOmitNf1,
    getCachedRelayInfo,
    createRelayClient,
    gatewayAuthEpoch,
  ])

  useEffect(() => {
    return () => {
      maxKaminoSeqRef.current += 1
      setQuotingMaxKamino(false)
    }
  }, [kaminoAction, useRelayer, relayUrl, cluster, economyMode])

  const handleClickMaxKamino = async () => {
    const grossMax = kaminoNotes.length > 2 ? kaminoTotal : kaminoMaxPair
    if (kaminoNotes.length === 0 || grossMax <= 0n) return
    const mySeq = ++maxKaminoSeqRef.current
    const feeOnOutput = kaminoAction === 'klend_redeem' || kaminoAction === 'kvault_withdraw'
    if (!useRelayer || feeOnOutput) {
      setQuotingMaxKamino(false)
      setKaminoAmount(formatUnitsExact(grossMax, 6))
      return
    }
    const targetAction = kaminoAction
    const targetShard = kaminoEscrowShard
    const startSession = sessionEpochRef.current
    const isCurrent = () =>
      clusterRef.current === 'mainnet' &&
      sessionEpochRef.current === startSession &&
      maxKaminoSeqRef.current === mySeq
    setQuotingMaxKamino(true)
    try {
      const info = await getCachedRelayInfo('mainnet', relayUrl)
      if (!isCurrent()) return
      const rc = createRelayClient(relayUrl)
      const relayScope = `mainnet|${relayUrl}`
      const pinned =
        pinnedRelayerRef.current?.scope === relayScope
          ? pinnedRelayerRef.current.pubkey
          : info?.relayerPubkey
      const ataProbeKey = `${targetAction}|${targetShard}`
      let probedAtas = kaminoAtaProbeCacheRef.current[ataProbeKey]
      if (!probedAtas) {
        const vaultAuth = deriveVaultAuthPdaSync(0).address
        const escrowPda = deriveEscrowPdaSync(0, targetShard).address
        const outVaultAta = deriveAssociatedTokenAddressSync(
          vaultAuth,
          kaminoOutMint,
          CLASSIC_TOKEN_PROGRAM_ID,
        ).address
        const outEscrowAta = deriveAssociatedTokenAddressSync(
          escrowPda,
          kaminoOutMint,
          CLASSIC_TOKEN_PROGRAM_ID,
        ).address
        const inEscrowAta = deriveAssociatedTokenAddressSync(
          escrowPda,
          kaminoInMint,
          CLASSIC_TOKEN_PROGRAM_ID,
        ).address
        const fetcher = createWorkerBatchFetcher('mainnet')
        const ataRes = await fetcher([outVaultAta, outEscrowAta, inEscrowAta]).catch(() => [
          true,
          true,
          true,
        ])
        if (!isCurrent()) return
        const extraMints: string[] = []
        if (!ataRes[0]) extraMints.push(kaminoOutMint)
        if (!ataRes[1]) extraMints.push(kaminoOutMint)
        if (!ataRes[2]) extraMints.push(kaminoInMint)
        probedAtas = { missingCount: extraMints.length, extraAtaMints: extraMints }
        kaminoAtaProbeCacheRef.current[ataProbeKey] = probedAtas
      }
      const targetProgramId = targetAction.startsWith('klend_') ? KLEND_PROGRAM_ID : KVAULT_PROGRAM_ID
      const fq = await rc.getFeeQuote({
        cluster: 'mainnet',
        op: 'exec_escrow',
        mint: kaminoInMint,
        amount: grossMax.toString(),
        feeOnOutput: false,
        outputCount: 2,
        omitNf1: kaminoNotes.length === 1 && economyMode,
        missingAtaCount: probedAtas.missingCount,
        extraAtaMints: probedAtas.extraAtaMints,
        targetProgramId,
        ...(pinned ? { relayerPubkey: pinned } : {}),
      })
      if (!isCurrent()) return
      let totalFee = parseBigIntSafe(fq.relayerFee || '0') ?? 0n
      // Account for shielded consolidation fees when > 2 notes must be merged on a paid gateway
      if (kaminoNotes.length > 2 && info?.relayerShieldedAddress) {
        try {
          const mergeFq = await rc.getFeeQuote({
            cluster: 'mainnet',
            op: 'transfer',
            mint: kaminoInMint,
            outputCount: 3,
            omitNf1: false,
            ...(pinned ? { relayerPubkey: pinned } : {}),
          })
          if (!isCurrent()) return
          const perMergeFee =
            mergeFq.billingMode === 'self_paying' ? (parseBigIntSafe(mergeFq.relayerFee || '0') ?? 0n) : 0n
          totalFee += perMergeFee * BigInt(kaminoNotes.length - 2)
        } catch {
          // ignore optional merge fee preview failure
        }
      }
      const netMax = grossMax > totalFee ? grossMax - totalFee : 0n
      setKaminoAmount(formatUnitsExact(netMax, 6))
    } catch {
      if (!isCurrent()) return
      const fallbackFee =
        activeKaminoFeePreview && !activeKaminoFeePreview.feeOnOutput
          ? activeKaminoFeePreview.relayerFee
          : 0n
      setKaminoAmount(formatUnitsExact(grossMax > fallbackFee ? grossMax - fallbackFee : grossMax, 6))
    } finally {
      if (maxKaminoSeqRef.current === mySeq) {
        setQuotingMaxKamino(false)
      }
    }
  }

  const handleKaminoDefiExec = async (opts?: {
    overrideNotes?: readonly OwnedNote[]
    allowWhileBusy?: boolean
  }) => {
    if (isWatchOnly) {
      setStatusMsg(null)
      setErrorMsg('Watch-only Mode 2 vault has zero spend authority and cannot execute DeFi actions.')
      return
    }
    const workingKaminoNotes = opts?.overrideNotes ?? kaminoNotes
    if ((!opts?.allowWhileBusy && busy) || !keys || !store) return
    if (cluster !== 'mainnet') {
      setStatusMsg(null)
      setErrorMsg('Live Kamino Lending and Yield Vault execution is available on Mainnet only.')
      return
    }
    if (!useRelayer && !connected) {
      setStatusMsg(null)
      setErrorMsg('Connect a wallet or enable Audren Gateway')
      return
    }
    const startVaultEpoch = vaultEpochRef.current
    const startSession = sessionEpochRef.current
    const isVaultActive = () =>
      vaultEpochRef.current === startVaultEpoch && clusterRef.current === 'mainnet'
    const isSessionActive = () =>
      isVaultActive() && sessionEpochRef.current === startSession

    const amountIn = parseUnits(kaminoAmount, 6)
    if (!amountIn || amountIn <= 0n) {
      setStatusMsg(null)
      setErrorMsg('Enter a valid positive amount (6 decimals)')
      return
    }
    const workingKaminoMaxPair = (() => {
      const desc = [...workingKaminoNotes].sort((a, b) => (a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : 0))
      return (desc[0]?.amount ?? 0n) + (desc[1]?.amount ?? 0n)
    })()
    let inputNotes = selectInputNotesForMint(workingKaminoNotes, amountIn, {
      economyMode,
      stableLaneCounts,
    })
    if (!inputNotes) {
      const sym = getTokenMeta(kaminoInMint).symbol
      setStatusMsg(null)
      setErrorMsg(
        workingKaminoNotes.length === 0
          ? `No shielded ${sym} balance yet. Shield ${sym} (or swap into ${sym}) first.`
          : `Insufficient shielded ${sym} across your top 2 notes (max ${formatUnits(workingKaminoMaxPair, 6)} ${sym}).`,
      )
      return
    }

    setBusy(true)
    setErrorMsg(null)
    setStatusMsg('Fetching live Kamino rate and building ExecViaEscrow (Tag 6)…')
    let broadcastStarted = false
    try {
      const [snapRes, quoteRes] = await Promise.all([
        fetch('/api/pool?cluster=mainnet&poolId=0'),
        fetch(`/api/defi/kamino-quote?action=${encodeURIComponent(kaminoAction)}&amount=${amountIn.toString()}`),
      ])
      if (!isVaultActive()) return
      const [snap, liveQuote] = (await Promise.all([
        snapRes.json().catch(() => ({})),
        quoteRes.json().catch(() => ({})),
      ])) as [PoolApiSnapshot, KaminoQuoteResponse & { error?: string }]
      if (!isVaultActive()) return
      const expectedOutBig = parseBigIntSafe(liveQuote.expectedOut)
      if (!quoteRes.ok || expectedOutBig === null || expectedOutBig <= 0n) {
        throw new Error(liveQuote.error ?? 'Failed to fetch live Kamino exchange rate')
      }
      if (!snapRes.ok || !snap.initialized || !snap.lanes) {
        throw new Error(snap.error ?? 'Pool #0 state unavailable')
      }
      if (!snap.rootHistory) {
        throw new Error('Pool #0 GlobalRootHistory is initializing; retry shortly')
      }
      const kaminoPause = normalizePauseLevel(snap.paused)
      if (kaminoPause !== 0) {
        throw new Error(
          kaminoPause === PAUSE_HARD_FREEZE
            ? 'Pool #0 is hard-frozen; all spends, deposits, swaps, and withdrawals are disabled.'
            : 'Pool #0 is currently paused; only full exits are allowed.',
        )
      }
      const activeLanes = Math.max(1, snap.activeLanes ?? 4)

      const escrowShard = kaminoEscrowShard
      const escrowPda = deriveEscrowPdaSync(0, escrowShard).address
      const vaultAuth = deriveVaultAuthPdaSync(0).address
      const plan = buildKaminoExecPlan({
        action: kaminoAction,
        escrowPda,
        amountIn,
        useDisinvestWithdraw: liveQuote.useDisinvestWithdraw,
      })

      const inMintStr = plan.inMint
      const outMintStr = plan.outMint
      const inSym = getTokenMeta(inMintStr).symbol
      const outSym = getTokenMeta(outMintStr).symbol
      const inVaultAta = deriveAssociatedTokenAddressSync(vaultAuth, inMintStr, CLASSIC_TOKEN_PROGRAM_ID).address
      const inEscrowAta = deriveAssociatedTokenAddressSync(escrowPda, inMintStr, CLASSIC_TOKEN_PROGRAM_ID).address
      const outVaultAta = deriveAssociatedTokenAddressSync(vaultAuth, outMintStr, CLASSIC_TOKEN_PROGRAM_ID).address
      const outEscrowAta = deriveAssociatedTokenAddressSync(escrowPda, outMintStr, CLASSIC_TOKEN_PROGRAM_ID).address

      const fetcher = createWorkerBatchFetcher('mainnet')
      const ataPrep = await fetcher([outVaultAta, outEscrowAta, inEscrowAta])
      if (!isVaultActive()) return

      const relayClient = createRelayClient(relayUrl)
      let payerPubkey = connected?.address ?? ''
      let relayerFeeAmount = 0n
      let relayerFeeRecipient: string | null = null
      const relaySetupAtas: RelaySetupAta[] = []
      if (!ataPrep[0]) relaySetupAtas.push({ owner: vaultAuth, mint: outMintStr, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID })
      if (!ataPrep[1]) relaySetupAtas.push({ owner: escrowPda, mint: outMintStr, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID })
      if (!ataPrep[2]) relaySetupAtas.push({ owner: escrowPda, mint: inMintStr, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID })

      let totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
      let omitNf1 = inputNotes.length === 1 && economyMode

      if (useRelayer) {
        const info = await getCachedRelayInfo('mainnet', relayUrl)
        if (!isVaultActive()) return
        if (!info?.relayerPubkey) throw new Error('Gateway missing fee payer for mainnet')
        const activePool =
          Array.isArray(info.relayerPubkeys) && info.relayerPubkeys.length > 0
            ? info.relayerPubkeys
            : [info.relayerPubkey]
        const relayScope = `mainnet|${relayUrl}`
        payerPubkey =
          pinnedRelayerRef.current?.scope === relayScope &&
          activePool.includes(pinnedRelayerRef.current.pubkey)
            ? pinnedRelayerRef.current.pubkey
            : info.relayerPubkey
        pinnedRelayerRef.current = { scope: relayScope, pubkey: payerPubkey }
        const infoFeeOwnerIsCold =
          typeof info.feeOwner === 'string' &&
          isValidSolanaPubkey(info.feeOwner) &&
          info.feeOwner !== info.relayerPubkey
        const allowedFeeOwners = infoFeeOwnerIsCold
          ? [info.feeOwner!]
          : Array.from(
              new Set([
                payerPubkey,
                ...(typeof info.feeOwner === 'string' && isValidSolanaPubkey(info.feeOwner)
                  ? [info.feeOwner]
                  : []),
              ]),
            )
        const feeMint = plan.feeOnOutput ? outMintStr : inMintStr
        const feeAmt = plan.feeOnOutput ? expectedOutBig : amountIn
        const baseMissingAtaCount = relaySetupAtas.length
        const baseExtraAtaMints = relaySetupAtas.map((a) => a.mint)
        let needsFeeAtaSetup = false

        const quoteKaminoFee = async (curOmitNf1: boolean, curOutputCount: number) => {
          const fq = await relayClient.getFeeQuote({
            cluster: 'mainnet',
            op: 'exec_escrow',
            mint: feeMint,
            amount: feeAmt.toString(),
            feeOnOutput: plan.feeOnOutput,
            outputCount: curOutputCount,
            ...(baseMissingAtaCount > 0
              ? { missingAtaCount: baseMissingAtaCount, extraAtaMints: baseExtraAtaMints }
              : {}),
            omitNf1: curOmitNf1,
            targetProgramId: plan.routerProg,
            relayerPubkey: payerPubkey,
          })
          if (fq.feeMint && fq.feeMint !== feeMint) {
            throw new Error('Gateway returned a Kamino fee quote for an unexpected mint.')
          }
          const parsedFee = parseBigIntSafe(fq.relayerFee || '0')
          if (parsedFee === null || parsedFee < 0n) {
            throw new Error('Gateway returned an invalid fee amount.')
          }
          return {
            fee: parsedFee,
            feeRecipient: fq.feeRecipient ?? null,
            needsFeeAtaSetup: Boolean(parsedFee > 0n && fq.needsFeeAtaSetup),
            outputCount: curOutputCount,
          }
        }

        const computeKaminoOutCount = (curTotalIn: bigint, curFee: bigint) =>
          1 + (curTotalIn > amountIn + (plan.feeOnOutput ? 0n : curFee) || !economyMode ? 1 : 0)

        let quotedOutputCount = computeKaminoOutCount(totalIn, 0n)
        let quotedOmitNf1 = omitNf1
        let q = await quoteKaminoFee(omitNf1, quotedOutputCount)
        if (!isVaultActive()) return
        relayerFeeAmount = q.fee
        relayerFeeRecipient = q.feeRecipient
        needsFeeAtaSetup = q.needsFeeAtaSetup

        if (!plan.feeOnOutput) {
          for (let pass = 0; pass < 4; pass++) {
            const requiredWithFee = amountIn + relayerFeeAmount
            if (totalIn < requiredWithFee) {
              const expanded = selectInputNotesForMint(workingKaminoNotes, requiredWithFee, {
                economyMode,
                stableLaneCounts,
              })
              if (!expanded) {
                setKaminoFeePreview({
                  key: `${kaminoAction}|${amountIn.toString()}|${escrowShard}|${relayUrl}|${gatewayAuthEpoch}|${economyMode}`,
                  relayerFee: relayerFeeAmount,
                  feeMint: inMintStr,
                  feeDecimals: 6,
                  feeOnOutput: false,
                  feeRecipient: relayerFeeRecipient,
                  billingMode: 'self_paying',
                  reason: 'Updated submit-time gateway fee; reduce amount or click Max.',
                })
                throw new Error(
                  `Insufficient shielded ${inSym} for amount + gateway fee (${formatUnits(relayerFeeAmount, 6)} ${inSym})`,
                )
              }
              inputNotes = expanded
              totalIn = inputNotes.reduce((s, n) => s + n.amount, 0n)
            }
            const nextOmitNf1 = inputNotes.length === 1 && economyMode
            omitNf1 = nextOmitNf1
            const neededOutputCount = computeKaminoOutCount(totalIn, relayerFeeAmount)
            if (nextOmitNf1 === quotedOmitNf1 && neededOutputCount <= quotedOutputCount) {
              if (totalIn >= amountIn + relayerFeeAmount) break
            }
            quotedOmitNf1 = nextOmitNf1
            quotedOutputCount = neededOutputCount
            q = await quoteKaminoFee(omitNf1, quotedOutputCount)
            if (!isVaultActive()) return
            relayerFeeAmount = q.fee
            relayerFeeRecipient = q.feeRecipient
            needsFeeAtaSetup = q.needsFeeAtaSetup
          }
        }

        if (relayerFeeAmount > 0n) {
          const matchedFeeOwner = allowedFeeOwners.find(
            (owner) =>
              deriveAssociatedTokenAddressSync(owner, feeMint, CLASSIC_TOKEN_PROGRAM_ID).address ===
              relayerFeeRecipient,
          )
          if (!relayerFeeRecipient || !matchedFeeOwner) {
            throw new Error(
              'Gateway returned an unexpected fee recipient that does not match the active gateway fee owner ATA.',
            )
          }
          if (needsFeeAtaSetup) {
            if (!relaySetupAtas.some((a) => a.owner === matchedFeeOwner && a.mint === feeMint)) {
              relaySetupAtas.push({ owner: matchedFeeOwner, mint: feeMint, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID })
            }
          }
        }
      }

      if (inputNotes.length > 1) omitNf1 = false
      const effectiveFeeOnOutput = plan.feeOnOutput && relayerFeeAmount > 0n
      const inFee = effectiveFeeOnOutput ? 0n : relayerFeeAmount
      const changeAmt = totalIn - amountIn - inFee
      if (changeAmt < 0n) {
        if (useRelayer && inFee > 0n) {
          setKaminoFeePreview({
            key: `${kaminoAction}|${amountIn.toString()}|${escrowShard}|${relayUrl}|${gatewayAuthEpoch}|${economyMode}`,
            relayerFee: inFee,
            feeMint: inMintStr,
            feeDecimals: 6,
            feeOnOutput: false,
            feeRecipient: relayerFeeRecipient,
            billingMode: 'self_paying',
            reason: 'Updated submit-time gateway fee; reduce amount or click Max.',
          })
        }
        throw new Error(`Insufficient shielded ${inSym} balance for input + gateway fee`)
      }

      const grossMinOut = (expectedOutBig * 9_850n) / 10_000n
      if (grossMinOut <= 0n) {
        throw new Error('Expected Kamino output after slippage is too small to settle.')
      }
      if (useRelayer && relayerFeeAmount > 0n) {
        const feeDenom = effectiveFeeOnOutput ? grossMinOut : amountIn
        const feeSym = effectiveFeeOnOutput ? outSym : inSym
        // Hard 15% ceiling blocks extreme custom-gateway DeFi drains even after confirmation.
        if (relayerFeeAmount * 100n > feeDenom * 15n) {
          throw new Error(
            `Gateway fee (${formatUnits(relayerFeeAmount, 6)} ${feeSym}) exceeds 15% of this position; use a larger amount or switch to Direct Self-Pay.`,
          )
        }
        // Fail-closed preview verification: never silently pay an unpreviewed or jumped gateway fee.
        const feePreviewKey = `${kaminoAction}|${amountIn.toString()}|${escrowShard}|${relayUrl}|${gatewayAuthEpoch}|${economyMode}`
        const matchingPreview =
          kaminoFeePreview &&
          kaminoFeePreview.key === feePreviewKey &&
          kaminoFeePreview.feeOnOutput === effectiveFeeOnOutput
            ? kaminoFeePreview
            : null
        const previewMismatch =
          !matchingPreview ||
          (matchingPreview.feeRecipient &&
            relayerFeeRecipient &&
            matchingPreview.feeRecipient !== relayerFeeRecipient) ||
          relayerFeeAmount > computeMaxAllowedRelayerFee(matchingPreview.relayerFee, 6)
        if (previewMismatch) {
          setKaminoFeePreview({
            key: feePreviewKey,
            relayerFee: relayerFeeAmount,
            feeMint: effectiveFeeOnOutput ? outMintStr : inMintStr,
            feeDecimals: 6,
            feeOnOutput: effectiveFeeOnOutput,
            feeRecipient: relayerFeeRecipient,
            billingMode: 'self_paying',
            reason: 'Updated submit-time gateway fee; review and re-submit.',
          })
          throw new Error(
            matchingPreview
              ? `Gateway fee changed from ${formatUnits(matchingPreview.relayerFee, 6)} to ${formatUnits(relayerFeeAmount, 6)} ${feeSym}. Review the updated minimum output and click submit again to confirm.`
              : `Gateway fee preview was unavailable (${formatUnits(relayerFeeAmount, 6)} ${feeSym}). Review the updated fee and minimum output, then click submit again to confirm.`,
          )
        }
      }
      const minOut = effectiveFeeOnOutput ? grossMinOut - relayerFeeAmount : grossMinOut
      if (minOut <= 0n) {
        throw new Error('Expected Kamino output after slippage is too small to cover the gateway fee; use a larger amount.')
      }

      const extraWritablePubkeys = Array.from(
        new Set([
          escrowPda,
          payerPubkey,
          inVaultAta,
          inEscrowAta,
          outVaultAta,
          outEscrowAta,
          ...plan.extraWritablePubkeys,
          ...(relayerFeeAmount > 0n && relayerFeeRecipient ? [relayerFeeRecipient] : []),
        ]),
      )
      const routerAccounts = prepareEscrowAccountsForAudren(
        plan.routerAccounts,
        escrowPda,
        extraWritablePubkeys,
      )

      const {
        history: rootHistory,
        snapshot: rootSnapshot,
        witnessFetcher,
      } = await fetchRootSnapshotForNotes('mainnet', inputNotes)
      const witnessBatch = await buildLocalOrRpcWitnesses({
        activeStore: store,
        fetcher: witnessFetcher,
        history: rootHistory,
        snapshot: rootSnapshot,
        inputNotes,
      })

      const outLaneId = pickRandomLaneId(activeLanes)
      const outLane = snap.lanes?.[outLaneId]
      if (!outLane) throw new Error(`Pool #0 lane #${outLaneId} unavailable`)
      const outNextLeaf = BigInt(outLane.nextLeaf)
      const outNfCount = BigInt(outLane.nfCount)

      const inMintBytes = base58Decode(inMintStr)
      const outMintBytes = base58Decode(outMintStr)
      const assetIn = deriveAssetId(inMintBytes)
      const assetOut = deriveAssetId(outMintBytes)

      const outputs: [JoinSplitOutputWitness, JoinSplitOutputWitness, JoinSplitOutputWitness] = [
        dummyOutputWitness(assetIn, randomFr()),
        dummyOutputWitness(assetIn, randomFr()),
        dummyOutputWitness(assetIn, randomFr()),
      ]
      let changeMemos: Uint8Array = new Uint8Array(0)
      let changeMask = 0
      if (changeAmt > 0n) {
        const mCh = encryptSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)), changeAmt, inMintBytes)
        const chOwner = deriveStealthOwner(keys.spendPk, mCh.tweak)
        outputs[0] = { stealthOwner: chOwner, assetId: assetIn, amount: changeAmt, blinding: mCh.blinding }
        changeMask = 1
        changeMemos = mCh.memo
      } else if (!economyMode) {
        const padCh = createZeroDummyOutput(assetIn, inMintBytes)
        outputs[0] = padCh.witness
        changeMask = 1
        changeMemos = padCh.memo
      }

      const roll = computePageRollovers({
        leafCount: outNextLeaf,
        outputCount: 1 + popcount3(changeMask),
        nfCount: outNfCount,
        spentNullifiers: omitNf1 ? 1 : 2,
      })
      const dyn = prepareDynamicSelfNoteMemo(keys.nkBytes, crypto.getRandomValues(new Uint8Array(32)))
      const outStealthOwner = deriveStealthOwner(keys.spendPk, dyn.tweak)

      const ctxHash = computeExecCtxHash({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        outLaneId,
        escrowShard,
        changeMask,
        feeOnOutput: effectiveFeeOnOutput,
        assetIn: frToBeBytes(assetIn),
        amountIn,
        relayerFeeAmount,
        relayerFeeRecipient: relayerFeeAmount > 0n ? relayerFeeRecipient : null,
        assetOut: frToBeBytes(assetOut),
        minAmountOut: minOut,
        routerProg: plan.routerProg,
        routerAccounts,
        payer: payerPubkey,
        escrowInAta: inEscrowAta,
        escrowOutAta: outEscrowAta,
        vaultInAta: inVaultAta,
        vaultOutAta: outVaultAta,
        extraWritablePubkeys,
        outStealthOwner: frToBeBytes(outStealthOwner),
        outBlinding: frToBeBytes(dyn.blinding),
        dynMemoHead: dyn.dynHead34,
        dynMemoMask: dyn.dynMask72,
        routerIxData: plan.routerIxData,
        changeMemos,
      })

      const mkInput = (note: OwnedNote, path: MerklePath4Ary): JoinSplitInputWitness => ({
        isDummy: false,
        spendSk: keys.spendSk,
        tweak: frFromBeBytesStrict(note.tweak),
        assetId: assetIn,
        amount: note.amount,
        blinding: frFromBeBytesStrict(note.blinding),
        merklePath: path,
      })
      const execInputs: [JoinSplitInputWitness, JoinSplitInputWitness] = [
        mkInput(inputNotes[0]!, witnessBatch.paths[0]!),
        inputNotes[1]
          ? mkInput(inputNotes[1]!, witnessBatch.paths[1]!)
          : dummyInputWitness(keys.spendSk, assetIn, randomFr()),
      ]

      if (!isVaultActive()) return
      setStatusMsg(`Proving 192 B Groth16 for ${plan.protocolLabel} in Web Worker…`)
      const { result, elapsedMs } = await proveJoinsplitInBrowser({
        superRoot: witnessBatch.superRoot,
        txAssetId: assetIn,
        publicAssetId: assetIn,
        publicAmountOut: amountIn,
        relayerFeeAmount: inFee,
        ctxHash,
        omitNf1,
        inputs: execInputs,
        outputs,
      })
      if (!isVaultActive()) return

      const ix = buildExecViaEscrowInstruction({
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        rootRingKind: witnessBatch.rootRingKind,
        rootRingIdx: witnessBatch.rootRingIdx,
        outLaneId,
        escrowShard,
        outSubSeq: BigInt(roll.outSubSeq),
        outRootSeq: BigInt(roll.outRootSeq),
        outMemoSeq: BigInt(roll.outMemoSeq),
        outNfSeq: BigInt(roll.nfPageSeq),
        rollover: {
          nextSubSeq: roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null,
          nextMemoSeq: roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null,
          nextNfSeq: roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null,
        },
        payer: payerPubkey,
        proof192: result.proof192,
        nf0: result.nf0,
        nf1: result.nf1,
        cm0: result.cm0,
        cm1: result.cm1,
        cm2: result.cm2,
        changeMask,
        feeOnOutput: effectiveFeeOnOutput,
        amountIn,
        relayerFeeAmount,
        minAmountOut: minOut,
        outStealthOwner: frToBeBytes(outStealthOwner),
        outBlinding: frToBeBytes(dyn.blinding),
        dynMemoHead: dyn.dynHead34,
        dynMemoMask: dyn.dynMask72,
        changeMemos,
        routerProg: plan.routerProg,
        routerAccounts,
        extraWritablePubkeys,
        routerIxData: plan.routerIxData,
        inLeg: {
          mint: inMintStr,
          vaultAta: inVaultAta,
          escrowAta: inEscrowAta,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        },
        outLeg: {
          mint: outMintStr,
          vaultAta: outVaultAta,
          escrowAta: outEscrowAta,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        },
        relayerFeeRecipient: relayerFeeAmount > 0n ? relayerFeeRecipient : null,
      })

      const defiCuLimit = Math.min(1_400_000, Math.max(CU_LIMIT_EXEC_VIA_ESCROW_BASE, 285_000) + plan.routerCuLimit)
      let signature: string
      let defiPending = false

      if (useRelayer) {
        setStatusMsg(`Relaying ${plan.protocolLabel} (Tag 6) via Transaction v1 (0x81)…`)
        const sub = await relayClient.submitRelayedInstruction({
          cluster: 'mainnet',
          instructionDataB64: toBase64(ix.data),
          accounts: ix.accounts,
          ...(relaySetupAtas.length > 0 ? { setupAtas: relaySetupAtas } : {}),
          ...(plan.preInstructions.length > 0 ? { preInstructions: plan.preInstructions } : {}),
          computeUnitLimit: defiCuLimit,
        })
        signature = sub.signature
        defiPending = sub.status === 'sent_unconfirmed'
      } else {
        const openPagePreIxs = await ensureLanePagesPreIxs({
          cluster: 'mainnet',
          fetcher,
          payer: payerPubkey,
          laneId: outLaneId,
          nextLeaf: outNextLeaf,
          nfCount: outNfCount,
          numOutputs: 1 + popcount3(changeMask),
          numNfs: omitNf1 ? 1 : 2,
          subSeq: BigInt(roll.outSubSeq),
          rootSeq: BigInt(roll.outRootSeq),
          memoSeq: BigInt(roll.outMemoSeq),
          nfSeq: BigInt(roll.nfPageSeq),
          nextSubSeq: roll.nextSubSeq !== undefined ? BigInt(roll.nextSubSeq) : null,
          nextRootSeq: roll.nextRootSeq !== undefined ? BigInt(roll.nextRootSeq) : null,
          nextMemoSeq: roll.nextMemoSeq !== undefined ? BigInt(roll.nextMemoSeq) : null,
          nextNfSeq: roll.nextNfSeq !== undefined ? BigInt(roll.nextNfSeq) : null,
          includeOutputs: true,
        })
        if (!isSessionActive()) return
        const otherPreIxs: AudrenInstruction[] = []
        let setupCu = 0
        for (const reqAta of relaySetupAtas) {
          otherPreIxs.push(
            buildCreateAtaIdempotentInstruction({
              payer: payerPubkey,
              ata: deriveAssociatedTokenAddressSync(reqAta.owner, reqAta.mint, reqAta.tokenProgram).address,
              owner: reqAta.owner,
              mint: reqAta.mint,
              tokenProgram: reqAta.tokenProgram,
            }),
          )
          setupCu += 30_000
        }
        // Keep Kamino `refreshReserve` inside `mainIxs` so it ALWAYS runs atomically in the exact
        // same transaction & slot as `ExecViaEscrow` (never split into an earlier setup transaction).
        const atomicPreIxs: AudrenInstruction[] = plan.preInstructions.map((pre) => ({
          programId: pre.programId,
          accounts: pre.accounts,
          data: fromBase64(pre.data),
        }))
        const atomicPreCu = atomicPreIxs.length * 40_000
        const mainDefiCu = Math.min(1_400_000, defiCuLimit + atomicPreCu)
        setStatusMsg('Waiting for wallet approval…')
        const sent = await signAndBroadcastDirect({
          mainIxs: [...atomicPreIxs, ix],
          openPagePreIxs,
          otherPreIxs,
          otherPreCuLimit: setupCu,
          mainOnlyCuLimit: mainDefiCu,
          baseCuLimit: Math.min(1_400_000, mainDefiCu + setupCu),
          combinedCuLimit: Math.min(1_400_000, mainDefiCu + setupCu + openPagePreIxs.length * CU_LIMIT_OPEN_PAGE),
          lookupTables: getPool0LookupTable('mainnet'),
          expectedSession: startSession,
          targetCluster: 'mainnet',
          onBroadcastStart: () => {
            broadcastStarted = true
          },
        })
        if (!sent) return
        signature = sent.signature
        defiPending = Boolean(sent.pending)
      }

      if (!isVaultActive()) return
      const gwHost = (() => {
        try {
          return new URL(relayUrl).host
        } catch {
          return relayUrl
        }
      })()
      setLastReceipt({
        kind: `${plan.protocolLabel} (Tag 6)`,
        category: 'defi',
        signature,
        cluster: 'mainnet',
        proverMs: elapsedMs,
        relayed: useRelayer,
        pending: defiPending,
        gatewayHost: useRelayer ? gwHost : undefined,
        walletAddress: connectedAddrRef.current,
        walletLabel: connected?.name ?? 'connected wallet',
        escrowShard,
        venueLabel: plan.protocolLabel,
        summary: defiPending
          ? `${plan.protocolLabel} submitted; confirmation pending. Check Solscan and click Sync RPC.`
          : `${kaminoAmount} ${inSym} -> ${outSym} atomically via Escrow #${escrowShard} (${plan.protocolLabel})`,
      })
      setKaminoAmount('')
      setKaminoQuote(null)
      setKaminoFeePreview(null)
      kaminoAtaProbeCacheRef.current = {}
      setKaminoEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
      setStatusMsg(defiPending ? 'Kamino DeFi pending confirmation. Syncing…' : 'Confirmed. Syncing private balance…')
      await syncVault(keys, 'mainnet', store, walletScope)
      if (!isVaultActive()) return
      await refreshPoolAndBalances('mainnet', connectedAddrRef.current)
    } catch (err) {
      if (useRelayer || broadcastStarted ? isVaultActive() : isSessionActive()) {
        if (err instanceof AudrenGatewayError && err.code === 'BROADCAST_AMBIGUOUS' && err.signature) {
          setLastReceipt({
            kind: 'Kamino DeFi (Tag 6)',
            category: 'defi',
            signature: err.signature,
            cluster: 'mainnet',
            relayed: true,
            pending: true,
            walletAddress: connectedAddrRef.current,
            walletLabel: connected?.name ?? 'connected wallet',
            summary:
              'Gateway Kamino DeFi broadcast outcome is pending confirmation on Solana. Check Solscan and click Sync RPC before retrying.',
          })
          setStatusMsg('Relayed Kamino DeFi is pending confirmation. Syncing private balance…')
          void syncVault(keys, 'mainnet', store, walletScope).catch(() => {})
          return
        }
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setBusy(false)
    }
  }

  const handleTamperReceiptOneUnit = () => {
    if (!receiptJson.trim()) return
    try {
      const parsed = JSON.parse(receiptJson) as Record<string, unknown>
      if (typeof parsed.amount === 'string' && /^\d+$/.test(parsed.amount.trim())) {
        parsed.amount = (BigInt(parsed.amount.trim()) + 1n).toString()
        const tamperedJson = JSON.stringify(parsed, null, 2)
        setReceiptJson(tamperedJson)
        void handleVerifyReceipt(tamperedJson)
      } else if (typeof parsed.amount === 'number' && Number.isSafeInteger(parsed.amount) && parsed.amount >= 0) {
        parsed.amount = (BigInt(parsed.amount) + 1n).toString()
        const tamperedJson = JSON.stringify(parsed, null, 2)
        setReceiptJson(tamperedJson)
        void handleVerifyReceipt(tamperedJson)
      }
    } catch {
      // leave user JSON untouched if malformed
    }
  }

  const inspectMemoInput = useCallback((raw: string): { label: string; error: string | null } => {
    const trimmed = raw.trim()
    if (!trimmed) return { label: '0/14 B', error: null }
    try {
      const pid = encodePaymentId(trimmed)
      if (trimmed.startsWith('0x') || trimmed.startsWith('0X')) {
        const cleanHexLen = Math.max(0, trimmed.length - 2)
        return { label: `${cleanHexLen / 2}/14 B hex`, error: null }
      }
      const byteLen = new TextEncoder().encode(trimmed).byteLength
      return {
        label: isZeroPaymentId(pid) ? '0/14 B' : `${byteLen}/14 B`,
        error: null,
      }
    } catch {
      if (trimmed.startsWith('0x') || trimmed.startsWith('0X')) {
        const cleanHex = trimmed.slice(2)
        const byteCount = Math.ceil(cleanHex.length / 2)
        return {
          label: `${byteCount}/14 B hex`,
          error:
            cleanHex.length > 28
              ? 'Hex memo is too long (maximum 14 bytes / 28 hex characters after 0x).'
              : 'Enter valid even-length hex after 0x (0–9, a–f, up to 28 characters).',
        }
      }
      const byteLen = new TextEncoder().encode(trimmed).byteLength
      return {
        label: `${byteLen}/14 B`,
        error: `Memo is too long (${byteLen} bytes; maximum is 14 UTF-8 bytes, roughly 14 standard characters).`,
      }
    }
  }, [])

  const sendMemoCheck = useMemo(() => inspectMemoInput(sendMemoText), [inspectMemoInput, sendMemoText])
  const depositMemoCheck = useMemo(
    () => inspectMemoInput(depositMemoText),
    [inspectMemoInput, depositMemoText],
  )
  const depositCustomRecipientError = useMemo(() => {
    if (!showDepositCustomRecipient) return null
    const raw = depositCustomRecipient.trim()
    if (!raw) return null
    try {
      parseAudrenAddress(raw)
      return null
    } catch (err) {
      return formatAudrenAddressError(raw, err)
    }
  }, [showDepositCustomRecipient, depositCustomRecipient])
  const depositAmountError = useMemo(() => {
    const raw = depositAmount.trim().replace(/,/g, '')
    if (!raw) return null
    if (raw.startsWith('-')) return 'Deposit amount must be greater than 0.'
    if (raw === '0' || /^0+\.?0*$/.test(raw)) return 'Deposit amount must be greater than 0.'
    const decimals =
      depositSource === DEPOSIT_NATIVE_SOL
        ? 9
        : (pubTokens.find((t) => t.mint === depositSource)?.decimals ??
          getTokenMeta(depositSource).decimals ??
          9)
    const parsed = parseUnits(raw, decimals)
    if (parsed === null || parsed <= 0n) {
      return `Enter a valid positive number (up to ${decimals} decimal places).`
    }
    return null
  }, [depositAmount, depositSource, pubTokens, getTokenMeta])

  // StrictMode-safe: keep ONLY public Session B_i fields in memoized state and zeroize secretSeed immediately.
  const defiSession = useMemo(() => {
    if (!seedBytes) return null
    const kp = deriveDefiSessionKeypair(seedBytes, sessionIndex)
    const pub = {
      sessionIndex: kp.sessionIndex,
      pubkey: new Uint8Array(kp.pubkey),
      pubkeyBase58: kp.pubkeyBase58,
    }
    kp.secretSeed.fill(0)
    return pub
  }, [seedBytes, sessionIndex])

  const buildSessionSecretKeyBase58 = useCallback((): string | null => {
    if (!seedBytes) return null
    const kp = deriveDefiSessionKeypair(seedBytes, sessionIndex)
    const key64 = concatBytes(kp.secretSeed, kp.pubkey)
    try {
      return base58Encode(key64)
    } finally {
      kp.secretSeed.fill(0)
      key64.fill(0)
    }
  }, [seedBytes, sessionIndex])

  const sessionScope = defiSession ? `${cluster}:${defiSession.pubkeyBase58}` : ''
  const sessionBalanceLamports =
    sessionBalance && sessionBalance.scope === sessionScope ? sessionBalance.lamports : null

  useEffect(() => {
    if (!keys || !useRelayer || tab !== 'compliance') return
    let active = true
    void Promise.resolve().then(() => {
      if (active) void getCachedRelayInfo(cluster, relayUrl)
    })
    return () => {
      active = false
    }
  }, [keys, useRelayer, tab, cluster, relayUrl, getCachedRelayInfo])

  const handleRefreshSessionBalance = useCallback(async () => {
    if (!defiSession) return
    const targetScope = `${cluster}:${defiSession.pubkeyBase58}`
    setLoadingSessionBal(true)
    try {
      const res = await fetch(
        `/api/wallet/balances?cluster=${cluster}&owner=${encodeURIComponent(defiSession.pubkeyBase58)}`,
      )
      if (res.ok) {
        const j = (await res.json().catch(() => ({}))) as { solLamports?: string }
        setSessionBalance({ scope: targetScope, lamports: BigInt(j.solLamports ?? '0') })
      }
    } catch {
      // ignore transient RPC errors
    } finally {
      setLoadingSessionBal(false)
    }
  }, [defiSession, cluster])

  const handleSweepSessionToPool = async () => {
    if (!seedBytes || !defiSession || !keys || isWatchOnly || busy || sweepingSession) return
    if (mainnetEphemeralGateActive) {
      setErrorMsg(
        'Save your standalone local vault backup on the Shield Deposit tab before sweeping Mainnet funds into it.',
      )
      return
    }
    const startSession = sessionEpochRef.current
    const startVault = vaultEpochRef.current
    const targetCluster = cluster
    const targetIdx = sessionIndex
    const targetSessionPubkey = defiSession.pubkeyBase58
    const isStillActive = () =>
      sessionEpochRef.current === startSession &&
      vaultEpochRef.current === startVault &&
      clusterRef.current === targetCluster
    setBusy(true)
    setSweepingSession(true)
    setErrorMsg(null)
    setStatusMsg(`Checking Session B_${targetIdx} balance for zero-dust sweep…`)
    try {
      const balRes = await fetch(
        `/api/wallet/balances?cluster=${targetCluster}&owner=${encodeURIComponent(targetSessionPubkey)}`,
      )
      const balJson = (await balRes.json().catch(() => ({}))) as { solLamports?: string; error?: string }
      if (!isStillActive()) return
      if (!balRes.ok) throw new Error(balJson.error ?? 'Failed to fetch Session wallet balance')
      const sessionLamports = BigInt(balJson.solLamports ?? '0')
      const targetScope = `${targetCluster}:${targetSessionPubkey}`
      setSessionBalance({ scope: targetScope, lamports: sessionLamports })

      const poolSnapRes = await fetch(`/api/pool?cluster=${targetCluster}&poolId=0`)
      const poolSnap = (await poolSnapRes.json().catch(() => ({}))) as PoolApiSnapshot
      if (!isStillActive()) return
      if (!poolSnapRes.ok || !poolSnap.initialized || !poolSnap.rootHistory) {
        throw new Error(poolSnap.error ?? 'Pool #0 is unavailable right now')
      }
      const poolSnapPause = normalizePauseLevel(poolSnap.paused)
      if (poolSnapPause !== 0) {
        throw new Error(
          poolSnapPause === PAUSE_HARD_FREEZE
            ? 'Pool #0 is hard-frozen; deposits are disabled'
            : 'Pool #0 is currently paused; deposits are disabled',
        )
      }
      if (!poolSnap.deterministicNoteRentFee || !/^\d+$/.test(poolSnap.deterministicNoteRentFee)) {
        throw new Error('Pool #0 snapshot missing deterministic note rent fee; retry shortly')
      }
      const detNoteFee = BigInt(poolSnap.deterministicNoteRentFee)

      const activeLanes = Math.max(1, poolSnap.activeLanes ?? 4)
      const laneId = pickRandomLaneId(activeLanes)
      const targetLane = poolSnap.lanes?.[laneId]
      const nextLeaf = BigInt(targetLane?.nextLeaf ?? '0')
      const nfCount = BigInt(targetLane?.nfCount ?? '0')
      const roll = computePageRollovers({
        leafCount: nextLeaf,
        outputCount: 1,
        nfCount,
        spentNullifiers: 0,
      })
      const subPageSeq = BigInt(roll.outSubSeq)
      const rootPageSeq = BigInt(roll.outRootSeq)
      const memoPageSeq = BigInt(roll.outMemoSeq)
      const fetcher = createWorkerBatchFetcher(targetCluster)
      const openPagePreIxs = await ensureLanePagesPreIxs({
        cluster: targetCluster,
        fetcher,
        payer: targetSessionPubkey,
        laneId,
        nextLeaf,
        nfCount,
        numOutputs: 1,
        numNfs: 0,
        subSeq: subPageSeq,
        rootSeq: rootPageSeq,
        memoSeq: memoPageSeq,
        nfSeq: 0n,
        includeOutputs: true,
        maxMandatoryPayerDeficit: 0n,
      })
      if (!isStillActive()) return

      // Compute exact Solana base fee + priority fee matching compileKitV0Transaction to the single lamport
      const cuLimit = Math.min(
        400_000,
        recommendedDepositCuLimit({ hasTransferHook: false }) +
          openPagePreIxs.length * CU_LIMIT_OPEN_PAGE,
      )
      const sweepPriorityMicroLamports = 10_000n
      const priorityFeeLamports =
        (BigInt(cuLimit) * sweepPriorityMicroLamports + 999_999n) / 1_000_000n
      const totalTxFee = 5_000n + priorityFeeLamports
      if (sessionLamports <= totalTxFee) {
        throw new Error(
          `Session B_${targetIdx} has no SOL left to sweep (${formatUnits(sessionLamports, 9)} SOL).`,
        )
      }
      const sweepAmount = sessionLamports - totalTxFee
      if (sweepAmount <= detNoteFee) {
        throw new Error(
          `Session B_${targetIdx} balance (${formatUnits(sessionLamports, 9)} SOL) is too small to cover the ${formatUnits(totalTxFee, 9)} SOL Solana fee + ${formatUnits(detNoteFee, 9)} SOL note rent.`,
        )
      }

      const vaultAuth = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
      const vaultAta = deriveAssociatedTokenAddressSync(vaultAuth, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address
      const committedAmount = sweepAmount - detNoteFee
      const mintBytes = base58Decode(WSOL_MINT)
      const { tweak, blinding, memo } = encryptSelfNoteMemo(
        keys.nkBytes,
        crypto.getRandomValues(new Uint8Array(32)),
        committedAmount,
        mintBytes,
        encodePaymentId(`SESS-B${targetIdx}`),
      )
      const stealthOwner = deriveStealthOwner(keys.spendPk, tweak)
      const depositIx = buildDepositInstruction({
        poolId: 0,
        laneId,
        subPageSeq,
        rootPageSeq,
        memoPageSeq,
        depositor: targetSessionPubkey,
        nativeSol: true,
        feeFromAmount: true,
        mint: WSOL_MINT,
        vaultAta,
        tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        amount: sweepAmount,
        stealthOwner,
        blinding,
        memo,
      })

      const bhRes = await fetch(`/api/rpc/blockhash?cluster=${targetCluster}`)
      const bh = (await bhRes.json().catch(() => ({}))) as {
        blockhash?: string
        lastValidBlockHeight?: string
        error?: string
      }
      if (!isStillActive()) return
      if (!bhRes.ok || !bh.blockhash) {
        throw new Error(bh.error ?? 'Failed to fetch recent blockhash')
      }
      const allIxs = [...openPagePreIxs, depositIx]
      const unsignedWire = compileKitV0Transaction({
        feePayer: targetSessionPubkey,
        recentBlockhash: bh.blockhash,
        lastValidBlockHeight: BigInt(bh.lastValidBlockHeight ?? '0'),
        instructions: allIxs.map(audrenInstructionToSolana),
        computeUnitLimit: cuLimit,
        priorityMicroLamportsPerCu: sweepPriorityMicroLamports,
        lookupTables: getPool0LookupTable(targetCluster),
      })
      if (unsignedWire[0] !== 1 || unsignedWire.byteLength <= 65) {
        throw new Error('Unexpected compiled transaction layout for Session sweep')
      }
      const signedWire = new Uint8Array(unsignedWire)
      const ephemeralKp = deriveDefiSessionKeypair(seedBytes, targetIdx)
      try {
        const sigBytes = ed25519.sign(unsignedWire.subarray(65), ephemeralKp.secretSeed)
        signedWire.set(sigBytes, 1)
      } finally {
        ephemeralKp.secretSeed.fill(0)
      }
      setStatusMsg(`Sweeping ${formatUnits(committedAmount, 9)} SOL from Session B_${targetIdx} back into Pool #0…`)
      const sent = await sendAndConfirmSignedTransactions(targetCluster, [signedWire])
      if (!isStillActive()) return
      const last = sent[sent.length - 1]
      if (!last) throw new Error('Sweep broadcast returned no signature')
      if (last.pending) {
        setStatusMsg(
          `Session B_${targetIdx} sweep broadcast (${shortHash(last.signature, 8, 6)}) is still pending confirmation. Check Solscan and click Refresh or Sync RPC before assuming balance is 0.`,
        )
      } else {
        setSessionBalance({ scope: targetScope, lamports: 0n })
        setStatusMsg(
          `Swept Session B_${targetIdx} to 0 lamports (${formatUnits(committedAmount, 9)} SOL reshielded with memo SESS-B${targetIdx}).`,
        )
      }
      setLastReceipt({
        kind: 'Deposit · Zero-Dust Session Sweep (Tag 3)',
        category: 'deposit',
        cluster: targetCluster,
        signature: last.signature,
        relayed: false,
        pending: last.pending,
        walletAddress: targetSessionPubkey,
        walletLabel: `Session B_${targetIdx}`,
        isSelfDeposit: true,
        summary: last.pending
          ? `Zero-dust sweep broadcast (pending confirmation) from Session B_${targetIdx}: +${formatUnits(committedAmount, 9)} SOL`
          : `Zero-dust sweep from Session B_${targetIdx}: +${formatUnits(committedAmount, 9)} SOL reshielded`,
      })
      void syncVault(keys, targetCluster, store, walletScope)
    } catch (err) {
      if (isStillActive()) {
        setStatusMsg(null)
        setErrorMsg(formatUserActionError(err))
      }
    } finally {
      setSweepingSession(false)
      setBusy(false)
    }
  }

  const fvkExport = useMemo(() => {
    if (!keys) return null
    const fvk = exportFullViewingKey(keys)
    return JSON.stringify(
      {
        protocolVersion: PROTOCOL_VERSION,
        spendPk: toHex(fvk.spendPk),
        nk: toHex(fvk.nk),
        viewSk: toHex(fvk.viewSk),
        viewPk: toHex(fvk.viewPk),
      },
      null,
      2,
    )
  }, [keys])

  const handleGenerateReceipt = () => {
    if (!complianceNote) return
    verifyReceiptSeqRef.current += 1
    setVerifyingReceipt(false)
    const proof = exportSelectiveDisclosureProof(complianceNote)
    const json = JSON.stringify(
      {
        poolId: proof.poolId,
        laneId: proof.laneId,
        leafIndex: proof.leafIndex.toString(),
        stealthOwnerHex: toHex(proof.stealthOwner),
        mint: base58Encode(proof.mint),
        amount: proof.amount.toString(),
        blindingHex: toHex(proof.blinding),
        commitmentHex: toHex(proof.commitment),
      },
      null,
      2,
    )
    setReceiptJson(json)
    setReceiptVerdict(null)
    setReceiptVerdictDetail(null)
  }

  /**
   * Real on-chain Mode 1 Selective Disclosure verification:
   * strictly validates integer & 32-byte field bounds (`0 <= amount <= u64::MAX`),
   * fetches the live `SubtreePage` for `(poolId, laneId, leafIndex)` from Solana RPC,
   * verifies `account.owner === AUDREN_PROGRAM_ID` and header `(poolId, laneId, pageSeq)`
   * with `AUD1SB01` magic, recomputes Poseidon5, and verifies via `@audren-xyz/sdk`.
   */
  const handleVerifyReceipt = async (overrideJson?: string) => {
    const mySeq = ++verifyReceiptSeqRef.current
    const targetCluster = cluster
    const startSession = sessionEpochRef.current
    const isCurrent = () =>
      clusterRef.current === targetCluster &&
      sessionEpochRef.current === startSession &&
      verifyReceiptSeqRef.current === mySeq
    setVerifyingReceipt(true)
    setReceiptVerdict(null)
    setReceiptVerdictDetail(null)
    try {
      const trimmedReceipt = (overrideJson ?? receiptJson).trim()
      if (!trimmedReceipt) {
        throw new Error('Paste a single-payment receipt JSON payload before verifying.')
      }
      if (/^aud1[a-z0-9]{20,}$/i.test(trimmedReceipt)) {
        throw new Error('That is an Audren private address (aud1…), not a payment receipt JSON.')
      }
      let parsed: unknown
      try {
        parsed = JSON.parse(trimmedReceipt)
      } catch {
        throw new Error(
          'Could not read that receipt JSON. Make sure you copied the full JSON object from "{" to "}".',
        )
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Receipt must be a JSON object starting with "{" and ending with "}".')
      }
      const p = parsed as Record<string, unknown>
      if (p.schema === 'audren-balance-proof/v1') {
        throw new Error(
          'That looks like a Mode 3 balance proof, not a Mode 1 single-payment receipt. Paste it in the Mode 3 holdings proof verifier above.',
        )
      }

      const parseStrictInt = (raw: unknown, label: string, max: number): number => {
        if (typeof raw === 'number') {
          if (!Number.isInteger(raw) || raw < 0 || raw > max) {
            throw new Error(`Invalid receipt field "${label}" (expected an integer between 0 and ${max}).`)
          }
          return raw
        }
        if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
          const n = Number(raw.trim())
          if (!Number.isSafeInteger(n) || n < 0 || n > max) {
            throw new Error(`Invalid receipt field "${label}" (out of valid range 0–${max}).`)
          }
          return n
        }
        throw new Error(`Missing or invalid receipt field "${label}".`)
      }

      const parseStrictU64 = (raw: unknown, label: string, requirePositive = false): bigint => {
        let v: bigint | null = null
        if (typeof raw === 'number') {
          if (Number.isSafeInteger(raw) && raw >= 0) v = BigInt(raw)
        } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
          const parsedBig = BigInt(raw.trim())
          if (parsedBig >= 0n && parsedBig <= U64_MAX) v = parsedBig
        }
        if (v === null) {
          throw new Error(`Missing or invalid receipt field "${label}".`)
        }
        if (requirePositive && v <= 0n) {
          throw new Error('Receipt amount must be greater than 0.')
        }
        return v
      }

      const parseStrictHex32 = (raw: unknown, label: string): Uint8Array => {
        if (typeof raw !== 'string' || !STRICT_HEX_64_RE.test(raw.trim())) {
          throw new Error(`Receipt field "${label}" must be a complete 64-character hex value.`)
        }
        const bytes = fromHex(raw.trim())
        if (bytes.byteLength !== 32) {
          throw new Error(`Receipt field "${label}" is incomplete or malformed.`)
        }
        return bytes
      }

      const parseMint32 = (rawMint: unknown, rawMintHex: unknown): Uint8Array => {
        if (typeof rawMintHex === 'string') {
          return parseStrictHex32(rawMintHex, 'mintHex')
        }
        if (typeof rawMint !== 'string' || !rawMint.trim()) {
          throw new Error('Receipt is missing the token mint address.')
        }
        const trimmed = rawMint.trim()
        if (STRICT_HEX_64_RE.test(trimmed)) {
          return fromHex(trimmed)
        }
        let decoded: Uint8Array
        try {
          decoded = base58Decode(trimmed)
        } catch {
          throw new Error('Receipt token mint is not a valid Solana address.')
        }
        if (decoded.byteLength !== 32) {
          throw new Error('Receipt token mint is not a valid Solana address.')
        }
        return decoded
      }

      const poolId = parseStrictInt(p.poolId, 'poolId', U32_MAX)
      const laneId = parseStrictInt(p.laneId, 'laneId', 15)
      const leafIndex = parseStrictU64(p.leafIndex, 'leafIndex', false)
      const amount = parseStrictU64(p.amount, 'amount', true)
      const stealthOwner = parseStrictHex32(p.stealthOwnerHex ?? p.stealthOwner, 'stealthOwner')
      const blinding = parseStrictHex32(p.blindingHex ?? p.blinding, 'blinding')
      const commitment = parseStrictHex32(p.commitmentHex ?? p.commitment, 'commitment')
      const mint = parseMint32(p.mint, p.mintHex)

      const sdp: SelectiveDisclosureProof = {
        poolId,
        laneId,
        leafIndex,
        stealthOwner,
        mint,
        amount,
        blinding,
        commitment,
      }
      if (!verifySelectiveDisclosureProof(sdp, sdp.commitment)) {
        setReceiptVerdict('invalid')
        setReceiptVerdictDetail('Receipt commitment or field bounds failed local Poseidon5 verification.')
        return
      }

      const subPageSeq = sdp.leafIndex / BigInt(SUBTREE_LEAVES)
      const leafOffset = Number(sdp.leafIndex % BigInt(SUBTREE_LEAVES))
      const subtreePda = deriveSubtreePdaSync(
        sdp.poolId,
        sdp.laneId,
        subPageSeq,
        AUDREN_PROGRAM_ID,
      ).address

      const rpcRes = await fetch('/api/rpc/accounts', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ cluster: targetCluster, addresses: [subtreePda] }),
      })
      if (!isCurrent()) return
      const rpcJson = (await rpcRes.json().catch(() => ({}))) as {
        accounts?: Array<string | null>
        owners?: Array<string | null>
        error?: string
      }
      if (!isCurrent()) return
      if (!rpcRes.ok || !rpcJson.accounts) {
        throw new Error(rpcJson.error ?? `RPC SubtreePage fetch HTTP ${rpcRes.status}`)
      }
      const rawB64 = rpcJson.accounts[0]
      const owner = rpcJson.owners?.[0] ?? null
      if (!rawB64) {
        setReceiptVerdict('invalid')
        setReceiptVerdictDetail(
          `On-chain SubtreePage ${shortHash(subtreePda, 6, 4)} not found on ${targetCluster}.`,
        )
        return
      }
      if (owner !== AUDREN_PROGRAM_ID) {
        setReceiptVerdict('invalid')
        setReceiptVerdictDetail(
          `Account owner mismatch on ${shortHash(subtreePda, 6, 4)}: expected Audren program ${shortHash(AUDREN_PROGRAM_ID, 6, 4)}.`,
        )
        return
      }

      const page = decodeSubtreePage(fromBase64(rawB64))
      if (page.poolId !== sdp.poolId || page.laneId !== sdp.laneId || page.pageSeq !== subPageSeq) {
        setReceiptVerdict('invalid')
        setReceiptVerdictDetail(
          `SubtreePage header mismatch on ${shortHash(subtreePda, 6, 4)} (got pool=${page.poolId}, lane=${page.laneId}, seq=${page.pageSeq.toString()}).`,
        )
        return
      }
      const onChainLeafCommitment = leafOffset < page.count ? page.leaves[leafOffset] : undefined
      if (!onChainLeafCommitment) {
        setReceiptVerdict('invalid')
        setReceiptVerdictDetail(
          `Leaf #${sdp.leafIndex.toString()} does not exist yet on ${targetCluster} SubtreePage ${shortHash(subtreePda, 6, 4)}.`,
        )
        return
      }

      const computedCommitment = frToBeBytes(
        computeNoteCommitment(
          frFromBeBytesStrict(sdp.stealthOwner),
          deriveAssetId(sdp.mint),
          sdp.amount,
          frFromBeBytesStrict(sdp.blinding),
        ),
      )
      const ok =
        bytesEqual(onChainLeafCommitment, computedCommitment) &&
        verifySelectiveDisclosureProof(sdp, onChainLeafCommitment)

      if (!isCurrent()) return
      setReceiptVerdict(ok ? 'valid' : 'invalid')
      setReceiptVerdictDetail(
        ok
          ? `Matched live ${targetCluster} SubtreePage ${shortHash(subtreePda, 6, 4)} (lane #${sdp.laneId} · leaf #${sdp.leafIndex.toString()}).`
          : `Poseidon commitment does not match live ${targetCluster} SubtreePage ${shortHash(subtreePda, 6, 4)} leaf #${leafOffset}.`,
      )
    } catch (err) {
      if (!isCurrent()) return
      setReceiptVerdict('invalid')
      setReceiptVerdictDetail(formatUserActionError(err))
    } finally {
      if (verifyReceiptSeqRef.current === mySeq) {
        setVerifyingReceipt(false)
      }
    }
  }

  const handleExportBackup = async () => {
    if (!seedBytes || !keys || exportingBackup) return
    if (backupPassphrase.length < 8) {
      setBackupStatus('Backup passphrase must be at least 8 characters.')
      return
    }
    if (backupPassphrase !== backupPassphraseConfirm) {
      setBackupStatus('Passphrases do not match. Re-enter both fields identically before exporting.')
      return
    }
    if (syncing) {
      setBackupStatus('Wait for wallet sync to finish before exporting an encrypted backup.')
      return
    }
    const targetCluster = cluster
    const startVaultEpoch = vaultEpochRef.current
    setExportingBackup(true)
    setBackupStatus(null)
    const seedCopy = seedBytes.slice()
    try {
      // Always record the master #0 address and master #0 birthday slot in encrypted seed backup
      // metadata (even when viewing a sub-account); NEVER fabricate a live tip slot during export.
      const masterForMeta = subaccountIndex === 0 ? keys : deriveKeysFromSeed(seedCopy)
      const backupAudrenAddress = masterForMeta.address
      let effectiveBirthday = 0n
      try {
        if (subaccountIndex === 0) {
          effectiveBirthday = store?.birthdaySlot ?? vaultBirthdaySlot
        } else {
          const masterStore = await loadEncryptedCompactStore(
            masterForMeta,
            targetCluster,
            0,
            walletScope,
          )
          effectiveBirthday = masterStore?.birthdaySlot ?? birthdayByCluster[targetCluster] ?? 0n
        }
      } finally {
        if (masterForMeta !== keys) {
          masterForMeta.spendSkBytes.fill(0)
          masterForMeta.nkBytes.fill(0)
          masterForMeta.viewSk.fill(0)
        }
      }
      const nextSlots: Record<SolanaCluster, bigint> = {
        ...birthdayByCluster,
        [targetCluster]: effectiveBirthday,
      }
      const file = await exportEncryptedVaultBackup({
        seed: seedCopy,
        audrenAddress: backupAudrenAddress,
        cluster: targetCluster,
        passphrase: backupPassphrase,
        birthdaySlot: effectiveBirthday,
        birthdaySlots: nextSlots,
      })
      if (vaultEpochRef.current !== startVaultEpoch || clusterRef.current !== targetCluster) return
      const blob = new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      const addrTag = backupAudrenAddress.replace(/^aud1/, '').slice(0, 8)
      const day = new Date().toISOString().slice(0, 10)
      a.href = url
      a.download = `audren-backup-${targetCluster}-${addrTag}-${day}.json`
      a.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000)
      setEphemeralBackupDownloaded(true)
      setWalletBackedUp(true)
      if (typeof window !== 'undefined') {
        try {
          const flagKey = await hashedLocalFlagKey('backup_done', targetCluster, backupAudrenAddress)
          window.localStorage.setItem(flagKey, '1')
        } catch {
          // Non-fatal
        }
      }
      setBackupPassphrase('')
      setBackupPassphraseConfirm('')
      setBackupStatus(
        targetCluster === 'mainnet' && unlockSourceRef.current === 'local'
          ? `Encrypted backup downloaded as audren-backup-${targetCluster}-${addrTag}-${day}.json (birthday slot #${effectiveBirthday.toString()} · PBKDF2-SHA256 600k + AES-256-GCM). Verify the file saved on disk before confirming Mainnet deposits.`
          : `Encrypted backup downloaded as audren-backup-${targetCluster}-${addrTag}-${day}.json (birthday slot #${effectiveBirthday.toString()} · PBKDF2-SHA256 600k + AES-256-GCM). Store it somewhere safe alongside your passphrase.`,
      )
    } catch (err) {
      if (vaultEpochRef.current !== startVaultEpoch || clusterRef.current !== targetCluster) return
      setBackupStatus(formatUserActionError(err))
    } finally {
      seedCopy.fill(0)
      setExportingBackup(false)
    }
  }

  const handleImportBackup = async (file: File) => {
    if (busy || connecting) return
    setBusy(true)
    setBackupStatus(null)
    setErrorMsg(null)
    let restoredSeed: Uint8Array | null = null
    let transferredToVault = false
    try {
      const parsed = JSON.parse(await file.text()) as AudrenEncryptedBackupFile
      const restored = await importEncryptedVaultBackup(parsed, backupPassphrase)
      restoredSeed = restored.seed
      const overrideTrimmed = restoreBirthdayInput.trim()
      let effectiveBirthday = restored.birthdaySlot
      if (overrideTrimmed.length > 0) {
        if (!/^\d+$/.test(overrideTrimmed)) {
          throw new Error('Birthday slot override must be a non-negative integer')
        }
        effectiveBirthday = BigInt(overrideTrimmed)
      }
      const restoredSlots: Record<SolanaCluster, bigint> = {
        devnet: restored.birthdaySlots.devnet,
        mainnet: restored.birthdaySlots.mainnet,
        [restored.cluster]: effectiveBirthday,
      }
      const clusterChanged = restored.cluster !== clusterRef.current
      sessionEpochRef.current += 1
      vaultEpochRef.current += 1
      syncSeqRef.current += 1
      setSyncing(false)
      resetTransientActionState()
      setStore(null)
      setMintMetaHydratedScope(null)
      setTokenMeta(INITIAL_TOKEN_META)
      tokenMetaRef.current = INITIAL_TOKEN_META
      setUnspentNotes([])
      setAllNotes([])
      setSelectedMintStr(WSOL_MINT)
      setManualNoteKey('')
      setComplianceNoteKey('')
      setStatusMsg(null)
      if (clusterChanged) {
        poolSeqRef.current += 1
        setPoolInfo(null)
        setPendingGatewayPrompt(null)
        stripGatewayQueryParam()
        setPubSolLamports(0n)
        setPubTokens([])
        setDepositSource(DEPOSIT_NATIVE_SOL)
        const nextDefaultRelay = restored.cluster === 'devnet' ? defaultDevnetRelay : defaultMainnetRelay
        const nextEffectiveRelay = customRelayByCluster[restored.cluster] ?? nextDefaultRelay
        setRelayDraft(nextEffectiveRelay)
        if (getUrlOriginSafe(relayUrl) !== getUrlOriginSafe(nextEffectiveRelay)) {
          clearGatewayAuthState()
        } else {
          setGatewayAuthModeDraft(gatewayAuthMode)
          setGatewayAuthTokenDraft(gatewayAuthToken)
          clearGatewayAuthState({ holdingsOnly: true })
        }
      }
      clusterRef.current = restored.cluster
      setBirthdayByCluster(restoredSlots)
      setCluster(restored.cluster)
      setSwapOutMint(restored.cluster === 'devnet' ? USDC_DEVNET_MINT : USDC_MAINNET_MINT)
      setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
      const unlockedEpoch = await unlockFromSeed(restored.seed, restored.cluster, 'backup', 'local', {
        birthdaySlot: effectiveBirthday,
        resetStore: true,
      })
      transferredToVault = unlockedEpoch !== null
      if (unlockedEpoch === null) return
      setBackupPassphrase('')
      setBackupPassphraseConfirm('')
      setRestoreBirthdayInput('')
      setShowTopBackupPanel(false)
      setBackupStatus(
        `Restored Audren vault on ${restored.cluster} (birthday slot #${effectiveBirthday.toString()})`,
      )
    } catch (err) {
      const msg = formatUserActionError(err)
      setBackupStatus(msg)
      setErrorMsg(msg)
    } finally {
      if (!transferredToVault) {
        restoredSeed?.fill(0)
      }
      setBusy(false)
    }
  }

  const maxSendNet = useMemo(() => {
    if (activeMintNotes.length === 0) return 0n
    const fee = activeSendFeePreview ? activeSendFeePreview.relayerFee : 0n
    return maxSpendableNotePair > fee ? maxSpendableNotePair - fee : 0n
  }, [activeMintNotes.length, maxSpendableNotePair, activeSendFeePreview])

  const activePlannedNotes =
    tab === 'send' ? plannedSendNotes : tab === 'withdraw' ? plannedWithdrawNotes : tab === 'swap' ? plannedSwapNotes : null

  const resetGatewayToDefault = () => {
    maxSendSeqRef.current += 1
    maxWithdrawSeqRef.current += 1
    maxSwapSeqRef.current += 1
    setQuotingMaxSend(false)
    setQuotingMaxWithdraw(false)
    setQuotingMaxSwap(false)
    lastQuotedMaxWithdrawRef.current = null
    relayInfoSeqRef.current += 1
    relayInfoCacheRef.current = null
    relayInfoErrorCacheRef.current = null
    pinnedRelayerRef.current = null
    setGatewayHoldingsPolicy(null)
    setGatewayInfoError(null)
    setGatewayConfigError(null)
    setGatewayTestResult(null)
    setSendFeePreview(null)
    setWithdrawFeePreview(null)
    setMergeFeeApproval(null)
    setCustomRelayByCluster((prev) => ({ ...prev, [cluster]: null }))
    setRelayDraft(activeDefaultRelay)
    setGatewayAuthMode('none')
    setGatewayAuthToken('')
    setGatewayHoldingsProof('')
    setGatewayAuthModeDraft('none')
    setGatewayAuthTokenDraft('')
    setGatewayHoldingsProofDraft('')
    setGatewayAuthDraftDirty(false)
    gatewayAuthRef.current = { mode: 'none', token: '', holdingsProof: '', origin: '' }
    safeStorageRemove('local', getRelayStorageKey(cluster))
    safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
    safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
    safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
    safeStorageRemove('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY)
    setGatewayAuthEpoch((v) => v + 1)
    setPendingGatewayPrompt(null)
    stripGatewayQueryParam()
    setErrorMsg(null)
    setStatusMsg(`Reset ${cluster} Gateway back to default.`)
    setShowRelayConfig(false)
  }

  const handleTestGatewayConnection = async () => {
    const normalized = normalizeCustomGatewayUrl(relayDraft)
    if (!normalized) {
      setGatewayTestResult(null)
      setGatewayConfigError(
        'Enter a valid https:// Gateway URL (or http://localhost / http://127.0.0.1 for local dev).',
      )
      return
    }
    if (normalized !== relayDraft.trim()) {
      setRelayDraft(normalized)
    }
    const nextOrigin = getUrlOriginSafe(normalized)
    const prevOrigin = getUrlOriginSafe(relayUrl)
    const originChanged = nextOrigin !== prevOrigin
    const testAuthMode: 'none' | 'apikey' | 'bearer' =
      originChanged && !gatewayAuthDraftDirty ? 'none' : gatewayAuthModeDraft
    const testAuthToken = testAuthMode === 'none' ? '' : gatewayAuthTokenDraft.trim()
    const rawTestHoldings =
      originChanged && !gatewayAuthDraftDirty ? '' : gatewayHoldingsProofDraft.trim()
    let testHoldingsProof = ''
    if (rawTestHoldings) {
      try {
        testHoldingsProof = normalizeGatewayHoldingsProof(rawTestHoldings)
      } catch {
        setGatewayTestResult(null)
        setGatewayConfigError(
          'Holdings proof must be a valid Audren Mode 3 compact proof header or JSON proof.',
        )
        return
      }
    }
    setGatewayConfigError(null)
    setGatewayTestPending(true)
    setGatewayTestResult(null)
    try {
      const opts: { apiKey?: string; bearerToken?: string; holdingsProof?: string } = {}
      if (testAuthToken && testAuthMode === 'apikey') opts.apiKey = testAuthToken
      if (testAuthToken && testAuthMode === 'bearer') opts.bearerToken = testAuthToken
      if (testHoldingsProof) opts.holdingsProof = testHoldingsProof
      const probeClient = new AudrenGatewayClient(
        normalized,
        Object.keys(opts).length > 0 ? opts : undefined,
      )
      const info = await probeClient.getInfo(cluster)
      const healthWarn = describeGatewayInfoHealth(normalized, cluster, info)
      if (healthWarn) {
        setGatewayTestResult({ ok: true, warn: true, text: healthWarn })
      } else {
        const payerShort = info.relayerPubkey ? shortHash(info.relayerPubkey, 6, 4) : 'none'
        const feeLabel = info.feeModel ? ` · ${info.feeModel} fees` : ''
        setGatewayTestResult({
          ok: true,
          text: `Connected (${info.cluster ?? cluster}${feeLabel} · fee payer ${payerShort}). Click Save gateway to use it.`,
        })
      }
    } catch (err) {
      setGatewayTestResult({ ok: false, text: formatGatewayInfoError(normalized, cluster, err) })
    } finally {
      setGatewayTestPending(false)
    }
  }

  const handleSaveGateway = () => {
    const normalized = normalizeCustomGatewayUrl(relayDraft)
    if (!normalized) {
      setGatewayConfigError(
        'Enter a valid https:// Gateway URL (or http://localhost / http://127.0.0.1 for local dev).',
      )
      return
    }
    const nextOrigin = getUrlOriginSafe(normalized)
    const prevOrigin = getUrlOriginSafe(relayUrl)
    const originChanged = nextOrigin !== prevOrigin
    const commitAuthMode: 'none' | 'apikey' | 'bearer' =
      originChanged && !gatewayAuthDraftDirty ? 'none' : gatewayAuthModeDraft
    const commitAuthToken = commitAuthMode === 'none' ? '' : gatewayAuthTokenDraft
    const rawCommitHoldingsProof =
      originChanged && !gatewayAuthDraftDirty ? '' : gatewayHoldingsProofDraft.trim()
    let commitHoldingsProof = ''
    if (rawCommitHoldingsProof) {
      try {
        commitHoldingsProof = normalizeGatewayHoldingsProof(rawCommitHoldingsProof)
      } catch {
        setGatewayConfigError(
          'Holdings proof must be a valid Audren Mode 3 compact proof header or JSON proof.',
        )
        return
      }
    }
    const hasAnyCred =
      (commitAuthMode !== 'none' && Boolean(commitAuthToken.trim())) || Boolean(commitHoldingsProof)
    const commitAuthOrigin = hasAnyCred ? nextOrigin : ''

    maxSendSeqRef.current += 1
    maxWithdrawSeqRef.current += 1
    maxSwapSeqRef.current += 1
    setQuotingMaxSend(false)
    setQuotingMaxWithdraw(false)
    setQuotingMaxSwap(false)
    lastQuotedMaxWithdrawRef.current = null
    relayInfoSeqRef.current += 1
    relayInfoCacheRef.current = null
    relayInfoErrorCacheRef.current = null
    pinnedRelayerRef.current = null
    setGatewayHoldingsPolicy(null)
    setGatewayInfoError(null)
    setGatewayConfigError(null)
    setGatewayTestResult(null)
    setSendFeePreview(null)
    setWithdrawFeePreview(null)
    setMergeFeeApproval(null)

    setGatewayAuthMode(commitAuthMode)
    setGatewayAuthToken(commitAuthToken)
    setGatewayHoldingsProof(commitHoldingsProof)
    setGatewayAuthModeDraft(commitAuthMode)
    setGatewayAuthTokenDraft(commitAuthToken)
    setGatewayHoldingsProofDraft(commitHoldingsProof)
    setGatewayAuthDraftDirty(false)
    gatewayAuthRef.current = {
      mode: commitAuthMode,
      token: commitAuthToken,
      holdingsProof: commitHoldingsProof,
      origin: commitAuthOrigin,
    }
    if (commitAuthOrigin) {
      safeStorageSet('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY, commitAuthOrigin)
      if (commitAuthMode !== 'none' && commitAuthToken.trim()) {
        safeStorageSet('session', GATEWAY_AUTH_MODE_SESSION_KEY, commitAuthMode)
        safeStorageSet('session', GATEWAY_AUTH_TOKEN_SESSION_KEY, commitAuthToken)
      } else {
        safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
        safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
      }
      if (commitHoldingsProof) {
        safeStorageSet('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY, commitHoldingsProof)
      } else {
        safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
      }
    } else {
      safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
      safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
      safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
      safeStorageRemove('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY)
    }
    const isDefaultForCluster =
      normalizeRelayUrlForCompare(normalized) === normalizeRelayUrlForCompare(activeDefaultRelay)
    setUseRelayer(true)
    setGatewayAuthEpoch((v) => v + 1)
    setRelayDraft(isDefaultForCluster ? activeDefaultRelay : normalized)
    setCustomRelayByCluster((prev) => ({
      ...prev,
      [cluster]: isDefaultForCluster ? null : normalized,
    }))
    if (isDefaultForCluster) {
      safeStorageRemove('local', getRelayStorageKey(cluster))
    } else {
      safeStorageSet('local', getRelayStorageKey(cluster), normalized)
    }
    setPendingGatewayPrompt(null)
    stripGatewayQueryParam()
    setGatewayConfigError(null)
    setErrorMsg(null)
    let savedHost = normalized
    try {
      savedHost = new URL(normalized).host
    } catch {
      // keep raw
    }
    setStatusMsg(
      isDefaultForCluster
        ? `Using default ${cluster} Gateway (${savedHost}).`
        : `Connected custom ${cluster} Gateway: ${savedHost}`,
    )
    setShowRelayConfig(false)
  }

  return (
    <div className="lv-shell">
      <div className="lv-topbar">
        <div className="lv-cluster-switch" role="group" aria-label="Solana cluster">
          <button
            type="button"
            className={`lv-cluster-btn ${cluster === 'mainnet' ? 'is-active' : ''}`}
            disabled={busy || connecting}
            onClick={() => handleClusterSwitch('mainnet')}
          >
            <span className="lv-cluster-dot is-mainnet" />
            Mainnet
          </button>
          <button
            type="button"
            className={`lv-cluster-btn ${cluster === 'devnet' ? 'is-active' : ''}`}
            disabled={busy || connecting}
            onClick={() => handleClusterSwitch('devnet')}
          >
            <span className="lv-cluster-dot is-devnet" />
            Devnet
          </button>
        </div>

        <div className="lv-wallet-bar">
          {poolInfo && (
            <span className="lv-wallet-pill mono">
              Pool #0 · {poolInfo.activeLanes} lanes · {poolInfo.totalNotes} notes
            </span>
          )}
          {connected ? (
            <>
              <span className="lv-wallet-pill mono">
                <Wallet size={13} /> {connected.name} · {shortHash(connected.address, 5, 4)}
              </span>
              <button
                type="button"
                className="lv-mini-btn"
                disabled={busy || connecting}
                onClick={handleDisconnect}
              >
                Disconnect
              </button>
            </>
          ) : discovered.length > 0 ? (
            <button
              type="button"
              className="lv-mini-btn"
              disabled={busy || connecting}
              onClick={() => setShowReconnectPicker((v) => !v)}
            >
              <Wallet size={13} /> {showReconnectPicker ? 'Close wallet picker' : 'Connect wallet'}
            </button>
          ) : (
            <span className="lv-wallet-pill mono">No wallet extension</span>
          )}
        </div>
      </div>

      {!connected && showReconnectPicker && discovered.length > 0 && (
        <div className="lv-notice-bar" role="region" aria-label="Connect Solana wallet">
          <span style={{ fontSize: '13px', fontWeight: 500 }}>Connect a wallet without locking your vault:</span>
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            {discovered.map((w) => (
              <button
                key={w.id}
                type="button"
                className="lv-mini-btn"
                disabled={connecting || busy}
                onClick={() => void handleConnectWallet(w)}
              >
                {w.name}
              </button>
            ))}
          </div>
        </div>
      )}

      {cluster === 'devnet' && !dismissedDevnetTip && (
        <div className="lv-notice-bar" role="status">
          <AlertCircle size={15} style={{ flexShrink: 0 }} />
          <span style={{ flex: 1, fontSize: '13px' }}>
            <span className="lv-strong">Using Phantom or Solflare on Devnet?</span> Enable{' '}
            <span className="lv-strong">Settings → Developer Settings → Testnet Mode → Solana Devnet</span> in your
            wallet extension so transactions simulate cleanly, or get free test SOL at{' '}
            <a href="https://faucet.solana.com" target="_blank" rel="noreferrer" style={{ textDecoration: 'underline' }}>
              faucet.solana.com
            </a>
            .
          </span>
          <button
            type="button"
            className="lv-mini-btn"
            onClick={() => setDismissedDevnetTip(true)}
          >
            Dismiss
          </button>
        </div>
      )}

      {pendingGatewayPrompt && (
        <div className="lv-notice-bar is-warn" role="alert" data-testid="gateway-switch-banner">
          <AlertCircle size={15} />
          <span style={{ flex: 1 }}>
            <span className="lv-strong">External link requested a custom Gateway:</span>{' '}
            <code className="mono">{pendingGatewayPrompt}</code>. Switching routes future relayed quotes and transactions through this operator instead of{' '}
            <code className="mono">{(() => { try { return new URL(relayUrl).host } catch { return relayUrl } })()}</code>.
          </span>
          <button
            type="button"
            className="lv-mini-btn"
            onClick={() => {
              const target = normalizeCustomGatewayUrl(pendingGatewayPrompt)
              if (!target || !isAllowedQueryGatewayUrl(target)) {
                setPendingGatewayPrompt(null)
                stripGatewayQueryParam()
                return
              }
              const isDefaultForCluster =
                normalizeRelayUrlForCompare(target) === normalizeRelayUrlForCompare(activeDefaultRelay)
              maxSendSeqRef.current += 1
              maxWithdrawSeqRef.current += 1
              maxSwapSeqRef.current += 1
              setQuotingMaxSend(false)
              setQuotingMaxWithdraw(false)
              setQuotingMaxSwap(false)
              lastQuotedMaxWithdrawRef.current = null
              relayInfoSeqRef.current += 1
              relayInfoCacheRef.current = null
              relayInfoErrorCacheRef.current = null
              pinnedRelayerRef.current = null
              setGatewayHoldingsPolicy(null)
              setGatewayInfoError(null)
              setGatewayTestResult(null)
              setSendFeePreview(null)
              setWithdrawFeePreview(null)
              setMergeFeeApproval(null)
              setGatewayAuthMode('none')
              setGatewayAuthToken('')
              setGatewayHoldingsProof('')
              setGatewayAuthModeDraft('none')
              setGatewayAuthTokenDraft('')
              setGatewayHoldingsProofDraft('')
              setGatewayAuthDraftDirty(false)
              gatewayAuthRef.current = { mode: 'none', token: '', holdingsProof: '', origin: '' }
              safeStorageRemove('session', GATEWAY_AUTH_MODE_SESSION_KEY)
              safeStorageRemove('session', GATEWAY_AUTH_TOKEN_SESSION_KEY)
              safeStorageRemove('session', GATEWAY_HOLDINGS_PROOF_SESSION_KEY)
              safeStorageRemove('session', GATEWAY_AUTH_ORIGIN_SESSION_KEY)
              if (isDefaultForCluster) {
                safeStorageRemove('local', getRelayStorageKey(cluster))
              } else {
                safeStorageSet('local', getRelayStorageKey(cluster), target)
              }
              setUseRelayer(true)
              setCustomRelayByCluster((prev) => ({
                ...prev,
                [cluster]: isDefaultForCluster ? null : target,
              }))
              setRelayDraft(isDefaultForCluster ? activeDefaultRelay : target)
              setGatewayAuthEpoch((v) => v + 1)
              setPendingGatewayPrompt(null)
              setErrorMsg(null)
              let switchedHost = target
              try {
                switchedHost = new URL(target).host
              } catch {
                // keep raw
              }
              setStatusMsg(`Switched ${cluster} Gateway to ${switchedHost}.`)
              setShowRelayConfig(false)
              stripGatewayQueryParam()
            }}
          >
            Switch to {(() => { try { return new URL(pendingGatewayPrompt).host } catch { return 'gateway' } })()}
          </button>
          <button
            type="button"
            className="lv-mini-btn"
            onClick={() => {
              setPendingGatewayPrompt(null)
              stripGatewayQueryParam()
            }}
          >
            Dismiss
          </button>
        </div>
      )}

      {!keys && !pendingGatewayPrompt && customRelayUrl !== null && (
        <div className="lv-notice-bar" role="status">
          <ShieldCheck size={15} style={{ flexShrink: 0, color: 'var(--vault)' }} />
          <span style={{ flex: 1, fontSize: '13px' }}>
            Custom {cluster} Gateway active:{' '}
            <code className="mono">{(() => { try { return new URL(customRelayUrl).host } catch { return customRelayUrl } })()}</code>. Unlock your vault below to relay quotes and transactions through it.
          </span>
          <button type="button" className="lv-mini-btn" onClick={resetGatewayToDefault}>
            Reset default
          </button>
        </div>
      )}

      {rootHistoryMigrationInProgress && (
        <div className="lv-notice-bar is-warn">
          <AlertCircle size={15} />
          <span style={{ flex: 1 }}>
            Pool #0 GlobalRootHistory is initializing on {cluster}; deposits, sends, swaps, withdrawals, and note merges are paused until initialization completes. Retry shortly.
          </span>
        </div>
      )}

      {poolInfo && poolInfo.paused === PAUSE_HARD_FREEZE && (
        <div className="lv-notice-bar is-warn">
          <AlertCircle size={15} />
          <span style={{ flex: 1 }}>
            Pool #0 is hard-frozen (PAUSE_HARD_FREEZE = 2) on {cluster}. All deposits, private sends, swaps, and withdrawals are frozen (engaged by pool authority, PoolGuardian, or TripSoundnessCanary).
          </span>
        </div>
      )}

      {poolInfo && poolInfo.paused === PAUSE_SOFT && (
        <div className="lv-notice-bar is-warn">
          <AlertCircle size={15} />
          <span style={{ flex: 1 }}>
            Pool #0 is soft-paused on {cluster}. New deposits, private sends, and swaps are disabled, while full withdrawals remain open on the Withdraw tab.
          </span>
          {keys && !isWatchOnly && unspentNotes.length > 0 && (
            <button
              type="button"
              className="lv-mini-btn is-active"
              onClick={() => setTab('withdraw')}
            >
              Emergency full exit
            </button>
          )}
        </div>
      )}

      {syncIncomplete && keys && (
        <div className="lv-notice-bar is-warn">
          <AlertCircle size={15} />
          <span style={{ flex: 1 }}>
            Partial RPC sync: not all pages finished loading on {cluster}. Click Retry sync before spending so your private balances are complete.
          </span>
          <button
            type="button"
            className="lv-mini-btn"
            disabled={syncing || busy || connecting}
            onClick={() => void syncVault(keys, cluster, store, walletScope)}
          >
            <RefreshCw size={12} className={syncing ? 'spin' : ''} /> Retry sync
          </button>
        </div>
      )}

      {!keys ? (
        <div className="lv-connect-sheet">
          <div className="lv-connect-copy">
            <h2>{connected ? `Unlock your vault with ${connected.name}.` : 'Your private Solana vault.'}</h2>
            <p>
              {connected
                ? `${connected.name} is connected. ${
                    walletDetVerified
                      ? 'Sign a free off-chain message'
                      : 'Approve a free off-chain signature (prompted twice on first setup to verify deterministic recovery)'
                  } to derive your private Audren keys locally on your device (no Solana transaction is sent). Your ${connected.name} wallet recovers this exact vault on any device.`
                : 'Connect Phantom, Solflare, or Backpack and your Solana wallet recovers your private vault automatically on any device: closing this tab never loses your funds. Everything runs locally in your browser with zero server custody.'}
            </p>
            <ul className="lv-connect-steps">
              <li>
                <span className={`lv-step-dot ${connected ? 'is-done' : 'is-current'}`}>
                  {connected ? <Check size={13} /> : '1'}
                </span>
                <div>
                  <span className="lv-step-title">
                    {connected ? `Connected to ${connected.name}` : 'Connect Phantom, Solflare, or Backpack'}
                  </span>
                  <p>
                    {connected
                      ? `Public wallet ${shortHash(connected.address, 6, 4)} is ready. ${
                          walletDetVerified
                            ? 'Next, sign 1 free off-chain message to unlock your private vault.'
                            : `First-time setup asks you to sign the same free message twice in ${connected.name} to confirm deterministic recovery.`
                        }`
                      : 'Connect your Solana wallet (recommended; automatic recovery on any device), restore an encrypted backup file, or create a standalone no-wallet vault.'}
                  </p>
                </div>
              </li>
              <li>
                <span className={`lv-step-dot ${connected ? 'is-current' : ''}`}>2</span>
                <div>
                  <span className="lv-step-title">Sign to unlock &amp; sync with Solana</span>
                  <p>Derives your private keys locally, scans the shared pool directly from Solana RPC, and encrypts wallet cache inside your browser. Closing the tab never loses wallet-derived funds.</p>
                </div>
              </li>
              <li>
                <span className="lv-step-dot">3</span>
                <div>
                  <span className="lv-step-title">Send, swap, or prove holdings privately</span>
                  <p>Builds zero-knowledge proofs locally in ~2–3 seconds while your keys never leave your device. Want to verify or try sample proofs with no wallet? Switch to <span className="lv-strong">Verify &amp; try sample proofs</span> above.</p>
                </div>
              </li>
            </ul>
          </div>

          <div className="lv-connect-actions">
            {connected ? (
              <>
                <div className="lv-connected-step-card">
                  <div className="lv-connected-step-row">
                    <div className="lv-connected-wallet-meta">
                      {discovered.find((w) => w.name === connected.name)?.icon && (
                        <img
                          src={discovered.find((w) => w.name === connected.name)!.icon}
                          alt=""
                          className="lv-wallet-icon"
                        />
                      )}
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          <span className="lv-wallet-choice-name">{connected.name}</span>
                          <span className="lv-connected-badge">
                            <Check size={11} /> Step 1 complete
                          </span>
                        </div>
                        <span className="mono" style={{ fontSize: '12px', color: 'var(--muted)' }}>
                          {shortHash(connected.address, 6, 4)}
                        </span>
                      </div>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      {discovered.length > 1 && (
                        <button
                          type="button"
                          className="lv-inline-link"
                          disabled={connecting || busy}
                          onClick={() => setShowSwitchWallets((v) => !v)}
                        >
                          {showSwitchWallets ? 'Hide wallets' : 'Switch'}
                        </button>
                      )}
                      <button
                        type="button"
                        className="lv-inline-link"
                        disabled={connecting || busy}
                        onClick={() => {
                          setShowSwitchWallets(false)
                          void handleDisconnect()
                        }}
                      >
                        Disconnect
                      </button>
                    </div>
                  </div>

                  {showSwitchWallets && discovered.length > 1 && (
                    <div className="lv-wallet-grid">
                      {discovered
                        .filter((w) => w.name !== connected.name)
                        .map((w) => (
                          <button
                            key={w.id}
                            type="button"
                            className="lv-wallet-choice"
                            disabled={connecting || busy}
                            onClick={() => {
                              setShowSwitchWallets(false)
                              void handleConnectWallet(w)
                            }}
                          >
                            {w.icon && <img src={w.icon} alt="" className="lv-wallet-icon" />}
                            <span className="lv-wallet-choice-text">
                              <span className="lv-wallet-choice-name">Switch to {w.name}</span>
                              <span>Wallet Standard</span>
                            </span>
                          </button>
                        ))}
                    </div>
                  )}

                  <div>
                    <p className="lv-unlock-step-title">
                      {walletDetVerified
                        ? `Step 2 · Sign 1 message in ${connected.name} to unlock`
                        : `Step 2 · Sign in ${connected.name} to unlock (2 identical prompts on first setup)`}
                    </p>
                    <p className="lv-quote-loading" style={{ marginBottom: '12px' }}>
                      {walletDetVerified
                        ? `Free off-chain signature (zero Solana transaction fees). Closing this tab never loses funds: reconnecting ${connected.name} restores this vault on any device.`
                        : `Free off-chain signature (zero Solana transaction fees). On first setup, ${connected.name} asks you to sign the same message twice to confirm deterministic recovery; future unlocks take 1 signature.`}
                    </p>
                    <button
                      type="button"
                      className="btn-primary lv-submit-btn"
                      disabled={busy || connecting}
                      onClick={handleUnlockWithWalletSignature}
                    >
                      {busy ? <Loader2 size={15} className="spin" /> : <KeyRound size={15} />}
                      Unlock vault with {connected.name}
                    </button>
                    {discovered.find((w) => w.name === connected.name)?.supportsSignMessage === false && (
                      <p className="lv-quote-loading" style={{ color: '#8a5a00', marginTop: '8px' }}>
                        {connected.name} does not advertise off-chain message signing (common with Ledger
                        hardware wallets). Click &ldquo;Create local vault (no wallet)&rdquo; below and save an
                        encrypted backup file instead. You can still use {connected.name} for deposits.
                      </p>
                    )}
                  </div>
                </div>

                <div className="lv-alt-divider">Other options</div>
                <button
                  type="button"
                  className="btn-secondary lv-submit-btn"
                  disabled={busy || connecting}
                  onClick={handleCreateLocalVault}
                >
                  <Lock size={15} /> Create local vault (no wallet)
                </button>
                <p className="lv-quote-loading" style={{ marginTop: '6px' }}>
                  Standalone no-wallet mode: generates a random in-memory seed. Download an encrypted backup file before depositing.
                </p>
              </>
            ) : (
              <>
                <div className="lv-wallet-grid">
                  {discovered.length > 0 ? (
                    discovered.map((w) => (
                      <button
                        key={w.id}
                        type="button"
                        className="lv-wallet-choice"
                        disabled={connecting || busy}
                        onClick={() => handleConnectWallet(w)}
                      >
                        {w.icon && <img src={w.icon} alt="" className="lv-wallet-icon" />}
                        <span className="lv-wallet-choice-text">
                          <span className="lv-wallet-choice-name">{w.name}</span>
                          <span>Connect wallet</span>
                        </span>
                      </button>
                    ))
                  ) : (
                    <div className="lv-empty-action" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      <p style={{ margin: 0 }}>
                        No Solana browser wallet extension detected in this browser. Install a wallet,
                        open this page inside Phantom Mobile, create a standalone local vault below, or try the
                        free no-wallet Devnet Sandbox right away.
                      </p>
                      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                        <a
                          href="https://phantom.app/download"
                          target="_blank"
                          rel="noreferrer"
                          className="lv-mini-btn"
                        >
                          Get Phantom <ArrowUpRight size={12} />
                        </a>
                        <a
                          href="https://solflare.com/download"
                          target="_blank"
                          rel="noreferrer"
                          className="lv-mini-btn"
                        >
                          Get Solflare <ArrowUpRight size={12} />
                        </a>
                        <a
                          href="https://backpack.app"
                          target="_blank"
                          rel="noreferrer"
                          className="lv-mini-btn"
                        >
                          Get Backpack <ArrowUpRight size={12} />
                        </a>
                        {onOpenSandbox && (
                          <button type="button" className="lv-mini-btn is-active" onClick={onOpenSandbox}>
                            Try Free Devnet Sandbox (no wallet)
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                <div className="lv-unlock-actions">
                  <button
                    type="button"
                    className="btn-secondary lv-submit-btn"
                    disabled={busy || connecting}
                    onClick={handleCreateLocalVault}
                  >
                    <Lock size={15} /> Create local vault (no wallet)
                  </button>
                </div>
                <p className="lv-quote-loading" style={{ marginTop: '6px' }}>
                  Standalone no-wallet mode: generates a random in-memory seed. Download an encrypted backup file before depositing.
                </p>
              </>
            )}

            <div className="lv-backup-box" style={{ marginTop: '0.5rem' }}>
              <button
                type="button"
                className="lv-inline-link"
                style={{ justifyContent: 'space-between', width: '100%', textDecoration: 'none' }}
                aria-expanded={showLockedRestore}
                onClick={() => setShowLockedRestore((v) => !v)}
              >
                <span className="lv-row-title">
                  <Upload size={13} /> Restore from backup file or recovery seed
                </span>
                {showLockedRestore ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>

              {showLockedRestore && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '14px', paddingTop: '10px' }}>
                  <div>
                    <span className="lv-box-title">Restore encrypted backup file</span>
                    <p>Enter your backup passphrase and select an <code>audren-backup-*.json</code> file. Birthday slot is read automatically from the backup or can be overridden below.</p>
                    <form className="lv-backup-row" onSubmit={(e) => e.preventDefault()}>
                      <input
                        id="lv-locked-backup-passphrase"
                        name="backupPassphrase"
                        aria-label="Backup passphrase"
                        autoComplete="off"
                        type="password"
                        className="lv-input"
                        value={backupPassphrase}
                        onChange={(e) => setBackupPassphrase(e.target.value)}
                        placeholder="Backup passphrase"
                      />
                      <input
                        id="lv-locked-birthday-slot"
                        name="restoreBirthdaySlot"
                        aria-label="Birthday slot (optional)"
                        type="text"
                        inputMode="numeric"
                        className="lv-input mono"
                        value={restoreBirthdayInput}
                        onChange={(e) => setRestoreBirthdayInput(e.target.value)}
                        placeholder="Birthday slot (opt.)"
                      />
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || connecting || backupPassphrase.length < 8}
                        onClick={() => lockedFileInputRef.current?.click()}
                      >
                        <Upload size={13} /> Restore file
                      </button>
                      <input
                        ref={lockedFileInputRef}
                        type="file"
                        accept="application/json"
                        style={{ display: 'none' }}
                        onChange={(e) => {
                          const f = e.target.files?.[0]
                          e.target.value = ''
                          if (f) void handleImportBackup(f)
                        }}
                      />
                    </form>
                    {backupStatus && <p className="lv-backup-status mono">{backupStatus}</p>}
                  </div>

                  <div style={{ borderTop: '1px solid rgba(22, 22, 20, 0.08)', paddingTop: '12px' }}>
                    <span className="lv-box-title">Restore from 64-hex recovery seed</span>
                    <p>Paste a raw 32-byte recovery seed (64 hex characters) saved from a standalone local vault, backup export, or Audren SDK/CLI. Uses the optional birthday slot above if entered.</p>
                    <form className="lv-backup-row" onSubmit={(e) => e.preventDefault()}>
                      <input
                        id="lv-locked-recovery-seed"
                        name="recoverySeedHex"
                        aria-label="64-character hex recovery seed"
                        type="password"
                        autoComplete="off"
                        spellCheck={false}
                        className="lv-input mono"
                        value={restoreSeedInput}
                        onChange={(e) => setRestoreSeedInput(e.target.value)}
                        placeholder="64-character hex seed"
                      />
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || connecting || !STRICT_HEX_64_RE.test(restoreSeedInput.trim())}
                        onClick={() => void handleRestoreFromHexSeed()}
                      >
                        <KeyRound size={13} /> Restore seed
                      </button>
                    </form>
                  </div>

                  <div style={{ borderTop: '1px solid rgba(22, 22, 20, 0.08)', paddingTop: '12px' }}>
                    <span className="lv-box-title">Open watch-only vault (Mode 2 FullViewingKey)</span>
                    <p>
                      Paste a read-only Mode 2 viewing key JSON to inspect balances, encrypted
                      invoice memos (<code>payment_id</code>), and spent history with zero spend authority.
                      (Uses the optional Birthday slot field above if provided.)
                    </p>
                    <textarea
                      id="lv-locked-watch-fvk"
                      aria-label="Mode 2 FullViewingKey JSON"
                      className="lv-input mono"
                      rows={3}
                      value={watchFvkInput}
                      onChange={(e) => setWatchFvkInput(e.target.value)}
                      placeholder='{"spendPk":"…","nk":"…","viewSk":"…","viewPk":"…"}'
                    />
                    <div className="lv-receipt-actions" style={{ marginTop: '6px' }}>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || connecting || !watchFvkInput.trim()}
                        onClick={() => void handleUnlockWatchOnlyFvk()}
                      >
                        <Eye size={13} /> Open watch-only vault
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {paymentRequestBanner && (
              <div className="lv-notice-bar" style={{ marginTop: '0.5rem' }}>
                <ShieldCheck size={14} style={{ flexShrink: 0, color: 'var(--vault)' }} />
                <span style={{ flex: 1, fontSize: '13px' }}>
                  Payment request loaded for <code>{shortHash(paymentRequestBanner.address, 10, 6)}</code>
                  {paymentRequestBanner.memo ? ` · Memo: "${paymentRequestBanner.memo}"` : ''}. Unlock your vault to review and send.
                </span>
              </div>
            )}

            {errorMsg && (
              <div className="lv-error-bar" style={{ marginTop: '0.5rem' }}>
                <AlertCircle size={14} />
                <span>{errorMsg}</span>
              </div>
            )}
          </div>
        </div>
      ) : (
        <>
          <DemoPrivacyLens
            lens={perspectiveLens}
            onLensChange={setPerspectiveLens}
            cluster={cluster}
            unlockSource={unlockSource}
            walletAddress={connectedAddress}
            walletLabel={connected?.name ?? 'connected wallet'}
            audrenAddress={keys.address}
            addressLocked={mainnetEphemeralGateActive}
            gatewayHost={(() => {
              try {
                return new URL(relayUrl).host
              } catch {
                return relayUrl
              }
            })()}
            useRelayer={useRelayer}
            activeLanes={poolInfo?.activeLanes ?? 4}
            shieldedAssetCount={totalShieldedByMint.length}
            unspentNoteCount={unspentNotes.length}
            poolTotalNotes={poolInfo?.totalNotes ?? '0'}
            lastReceipt={lastReceipt}
          />
          {unlockSource === 'wallet' && !walletBackedUp && !walletBackupNudgeDismissed && !isWatchOnly && seedBytes && (
            <div className="lv-notice-bar" role="status" style={{ marginBottom: '12px' }}>
              <ShieldCheck size={15} style={{ flexShrink: 0 }} />
              <span style={{ flex: 1 }}>
                Your {connected?.name ?? 'Solana'} wallet recovers this vault automatically on any device: closing this tab never loses your funds. Optional: save an encrypted backup file (PBKDF2-SHA256 + AES-256-GCM) for faster rescans, wallet switching, or future post-quantum wallet upgrades.
              </span>
              <button
                type="button"
                className="lv-mini-btn"
                onClick={() => setShowTopBackupPanel(true)}
              >
                <Download size={12} /> Save optional backup
              </button>
              <button
                type="button"
                className="lv-mini-btn"
                onClick={() => setWalletBackupNudgeDismissed(true)}
              >
                Dismiss
              </button>
            </div>
          )}
          {showTopBackupPanel && !isWatchOnly && seedBytes && (
            <div className="lv-backup-box" style={{ marginBottom: '14px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <span className="lv-box-title">Encrypted vault backup (PBKDF2-SHA256 + AES-256-GCM)</span>
                <button
                  type="button"
                  className="lv-mini-btn"
                  onClick={() => {
                    setShowTopBackupPanel(false)
                    setBackupPassphrase('')
                    setBackupPassphraseConfirm('')
                  }}
                >
                  Close
                </button>
              </div>
              <p>
                Download a passphrase-encrypted backup of your Audren master seed with recorded birthday slot (#{vaultBirthdaySlot.toString()}). Enter your passphrase twice to prevent typos.
              </p>
              <form className="lv-backup-row" onSubmit={(e) => e.preventDefault()}>
                <input
                  id="lv-top-backup-passphrase"
                  name="backupPassphraseTop"
                  aria-label="Backup passphrase"
                  autoComplete="new-password"
                  type="password"
                  className="lv-input"
                  value={backupPassphrase}
                  onChange={(e) => setBackupPassphrase(e.target.value)}
                  placeholder="Passphrase (min 8 chars)"
                />
                <input
                  id="lv-top-backup-passphrase-confirm"
                  name="backupPassphraseTopConfirm"
                  aria-label="Confirm backup passphrase"
                  autoComplete="new-password"
                  type="password"
                  className="lv-input"
                  value={backupPassphraseConfirm}
                  onChange={(e) => setBackupPassphraseConfirm(e.target.value)}
                  placeholder="Confirm passphrase"
                />
                <button
                  type="button"
                  className="lv-mini-btn is-active"
                  disabled={
                    busy ||
                    exportingBackup ||
                    syncing ||
                    connecting ||
                    backupPassphrase.length < 8 ||
                    backupPassphrase !== backupPassphraseConfirm
                  }
                  onClick={handleExportBackup}
                >
                  <Download size={13} /> Download encrypted backup
                </button>
              </form>
              {backupPassphraseConfirm.length > 0 && backupPassphrase !== backupPassphraseConfirm && (
                <p className="lv-backup-status" style={{ color: 'var(--vermilion)' }}>
                  Passphrases do not match.
                </p>
              )}
              {backupStatus && <p className="lv-backup-status mono">{backupStatus}</p>}
            </div>
          )}
          <div className="lv-workspace">
          <section className={`lv-card lv-private-card ${strangerView ? 'is-stranger' : ''}`}>
            <div className="lv-card-head">
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <span className="lv-ledger-kicker is-ok">
                  {strangerView ? 'What Solana observers see' : 'Shielded balances'}
                </span>
                {isWatchOnly ? (
                  <span className="lv-wallet-pill mono">Watch-only · Mode 2 FVK</span>
                ) : unlockSource === 'wallet' ? (
                  <span className="lv-wallet-pill mono">
                    Wallet-recovered{connected?.name ? ` · ${connected.name}` : ''}
                  </span>
                ) : unlockSource === 'backup' ? (
                  <span className="lv-wallet-pill mono">Restored vault</span>
                ) : unlockSource === 'local' ? (
                  <span className="lv-wallet-pill mono">Standalone local vault</span>
                ) : null}
                {!isWatchOnly && seedBytes && !strangerView && (
                  <select
                    aria-label="HD sub-account"
                    className="lv-select mono"
                    style={{ width: 'auto', padding: '4px 8px', fontSize: '12px' }}
                    disabled={busy || syncing || connecting}
                    value={String(subaccountIndex)}
                    onChange={(e) => void handleSwitchSubaccount(Number(e.target.value))}
                  >
                    {SUBACCOUNT_PRESETS.map((p) => (
                      <option key={p.index} value={String(p.index)}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                )}
              </div>
              <div className="lv-card-head-right">
                {!isWatchOnly && seedBytes && (
                  <button
                    type="button"
                    className={`lv-mini-btn ${showTopBackupPanel ? 'is-active' : ''}`}
                    disabled={busy || connecting}
                    onClick={() => {
                      setShowTopBackupPanel((v) => {
                        if (v) {
                          setBackupPassphrase('')
                          setBackupPassphraseConfirm('')
                        }
                        return !v
                      })
                    }}
                  >
                    <Download size={12} /> Backup
                  </button>
                )}
                <button
                  type="button"
                  className="lv-mini-btn"
                  disabled={syncing || busy || connecting}
                  onClick={() => {
                    void syncVault(keys, cluster, store, walletScope)
                    void refreshPoolAndBalances(cluster, connectedAddress)
                  }}
                >
                  <RefreshCw size={12} className={syncing ? 'spin' : ''} />
                  {syncing ? 'Syncing…' : 'Sync RPC'}
                </button>
                <button
                  type="button"
                  className="lv-mini-btn"
                  disabled={busy || connecting}
                  onClick={() => {
                    if (
                      unsavedEphemeralVault &&
                      typeof window !== 'undefined' &&
                      !window.confirm(
                        'Your standalone local vault has not been backed up yet. Locking will clear its secret seed from memory permanently. Continue?',
                      )
                    ) {
                      return
                    }
                    resetTransientActionState()
                    lockWalletVaultState('Vault locked and secret keys scrubbed from memory.')
                  }}
                >
                  <Lock size={12} /> Lock
                </button>
              </div>
            </div>

            <div className="lv-balance-list">
              {totalShieldedByMint.length === 0 ? (
                <div className="lv-balance-row">
                  <div>
                    <span className="lv-row-title">No shielded balance yet</span>
                    <span>Shield SOL or SPL tokens on the right, or share your aud1… receive address</span>
                  </div>
                  <span className="lv-balance-amt mono">0.00</span>
                </div>
              ) : (
                totalShieldedByMint.map(([m, { total, count }]) => {
                  const info = getTokenMeta(m)
                  const isWellKnown = Boolean(WELL_KNOWN_TOKENS[m])
                  const isActive = m === activeMintStr
                  return (
                    <div key={m} className="lv-balance-row">
                      <div>
                        <span className="lv-row-title">
                          {info.symbol}
                          {isActive && totalShieldedByMint.length > 1 ? ' · Active' : ''}
                        </span>
                        <span className="mono">
                          {isWellKnown ? WELL_KNOWN_TOKENS[m]!.name : shortHash(m, 6, 4)}
                          {!strangerView && count >= 3 ? ` · ${count} fragmented notes` : ''}
                        </span>
                      </div>
                      {strangerView ? (
                        <span className="lv-redacted-bar mono">Encrypted 106 B memo</span>
                      ) : (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                          <span className="lv-balance-amt is-pine mono">
                            {formatMintBalance(total, info)}
                          </span>
                          {!info.decimalsKnown && (
                            <button
                              type="button"
                              className="lv-mini-btn"
                              disabled={resolvingMintDecimals || busy}
                              onClick={() => void handleResolveMintDecimals(m)}
                            >
                              {resolvingMintDecimals ? 'Resolving…' : 'Resolve token decimals'}
                            </button>
                          )}
                          {totalShieldedByMint.length > 1 && !isActive && (
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => {
                                maxSendSeqRef.current += 1
                                maxWithdrawSeqRef.current += 1
                                maxSwapSeqRef.current += 1
                                setQuotingMaxSend(false)
                                setQuotingMaxWithdraw(false)
                                setQuotingMaxSwap(false)
                                lastQuotedMaxWithdrawRef.current = null
                                setSendFeePreview(null)
                                setWithdrawFeePreview(null)
                                setMergeFeeApproval(null)
                                setSelectedMintStr(m)
                                setManualNoteKey('')
                                if (m === swapOutMint) {
                                  setSwapOutMint(m === WSOL_MINT ? (cluster === 'devnet' ? USDC_DEVNET_MINT : USDC_MAINNET_MINT) : WSOL_MINT)
                                }
                              }}
                            >
                              Select
                            </button>
                          )}
                          {count >= 3 && !isWatchOnly && (
                            <button
                              type="button"
                              className="lv-mini-btn"
                              disabled={busy || poolSoftOrHardPaused || isWatchOnly || rootHistoryMigrationInProgress}
                              onClick={() => handleBatchMergeNotes(m)}
                            >
                              <Layers size={12} /> Consolidate
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })
              )}
            </div>

            {!strangerView && allNotes.length > 0 && (
              <div style={{ marginTop: '10px' }}>
                <button
                  type="button"
                  className="lv-mini-btn"
                  aria-expanded={showNotesDrawer}
                  onClick={() => setShowNotesDrawer((v) => !v)}
                >
                  {showNotesDrawer ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                  Notes &amp; encrypted memos ({allNotes.length})
                </button>
                {showNotesDrawer && (
                  <div
                    className="lv-balance-list"
                    style={{ marginTop: '8px', maxHeight: '240px', overflowY: 'auto' }}
                  >
                    {allNotes.length > 25 && (
                      <div className="lv-quote-loading mono" style={{ padding: '4px 8px' }}>
                        Showing latest 25 of {allNotes.length} notes
                      </div>
                    )}
                    {[...allNotes]
                      .sort((a, b) =>
                        b.leafIndex > a.leafIndex
                          ? 1
                          : b.leafIndex < a.leafIndex
                            ? -1
                            : b.laneId - a.laneId,
                      )
                      .slice(0, 25)
                      .map((n) => {
                        const mStr = base58Encode(n.mint)
                        const info = getTokenMeta(mStr)
                        const memoStr = formatPaymentId(n.paymentId)
                        const kindLabel = n.isDynamic
                          ? 'DeFi / Refund output'
                          : 'Transfer / Deposit'
                        const k = noteKey(n)
                        return (
                          <div key={k} className="lv-balance-row">
                            <div style={{ minWidth: 0 }}>
                              <span className="lv-row-title">
                                {formatMintBalance(n.amount, info)} · {kindLabel}
                                {n.spent ? ' · Spent' : ''}
                              </span>
                              <span className="mono" style={{ fontSize: '12px' }}>
                                Lane #{n.laneId} · Leaf #{n.leafIndex.toString()}
                                {memoStr ? ` · Memo: ${memoStr}` : ''}
                              </span>
                            </div>
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => {
                                setComplianceNoteKey(k)
                                setTab('compliance')
                              }}
                            >
                              Receipt
                            </button>
                          </div>
                        )
                      })}
                  </div>
                )}
              </div>
            )}

            <div className="lv-pub-strip">
              <div className="lv-pub-strip-top">
                <div className="lv-pub-val">
                  <span>Public wallet SOL</span>
                  <span className="lv-pub-num mono">{formatUnits(pubSolLamports, 9)} SOL</span>
                </div>
                <div className="lv-pub-val">
                  <span>Shielded assets</span>
                  <span className="lv-pub-num mono">{totalShieldedByMint.length}</span>
                </div>
                <div className="lv-pub-val">
                  <span>Gateway</span>
                  <span className="lv-pub-num mono">
                    {useRelayer
                      ? (() => {
                          try {
                            return new URL(relayUrl).host
                          } catch {
                            return relayUrl
                          }
                        })()
                      : 'Direct self-pay'}
                  </span>
                </div>
              </div>
            </div>

            <div className="lv-private-foot">
              {strangerView ? (
                <div className="lv-addr-row" style={{ justifyContent: 'space-between', width: '100%' }}>
                  <span>
                    Your plaintext spending and viewing keys stay strictly in browser RAM and never appear on Solana (only encrypted vault caches and non-secret preferences use localStorage, and optional custom Gateway auth headers/proofs use sessionStorage).
                  </span>
                  <a
                    href={solscanAddress(AUDREN.pool0Pda, cluster)}
                    target="_blank"
                    rel="noreferrer"
                    className="lv-ledger-ext mono"
                  >
                    Pool #0 on Solscan <ArrowUpRight size={12} />
                  </a>
                </div>
              ) : (
                <>
                  <div className="lv-addr-row">
                    <span className="mono">
                      {cluster === 'mainnet' ? 'Mainnet' : 'Devnet'} aud1 receive address (Bech32m)
                    </span>
                    {mainnetEphemeralGateActive ? (
                      <>
                        <code className="mono">Save backup to reveal Mainnet address</code>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          onClick={() => {
                            setTab('deposit')
                            requestAnimationFrame(() => {
                              const el = document.getElementById('mainnet-backup-gate')
                              el?.scrollIntoView({ behavior: 'smooth', block: 'center' })
                              el?.focus({ preventScroll: true })
                            })
                          }}
                          title="Confirm your standalone local vault backup on the Deposit tab before receiving Mainnet funds"
                        >
                          <Lock size={12} /> Unlock on Deposit tab
                        </button>
                      </>
                    ) : (
                      <>
                        <code className="mono">{shortHash(keys.address, 14, 10)}</code>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          onClick={() => {
                            if (mainnetEphemeralGateActive) return
                            copyText('addr', keys.address)
                          }}
                        >
                          {copiedField === 'addr' ? <Check size={12} /> : <Copy size={12} />}
                          {copiedField === 'addr' ? 'Copied' : 'Copy'}
                        </button>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          aria-expanded={showInvoiceComposer}
                          onClick={() => setShowInvoiceComposer((v) => !v)}
                        >
                          {showInvoiceComposer ? 'Close invoice' : 'Request / Invoice'}
                        </button>
                      </>
                    )}
                  </div>
                  {showInvoiceComposer && !mainnetEphemeralGateActive && (
                    <div
                      style={{
                        marginTop: '8px',
                        padding: '10px 12px',
                        borderRadius: '8px',
                        border: '1px solid rgba(22, 22, 20, 0.1)',
                        background: 'rgba(22, 22, 20, 0.025)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '8px',
                      }}
                    >
                      <span className="lv-label">
                        Private invoice / payment request (encrypted ≤ 14 B memo · 1 static aud1… address)
                      </span>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px' }}>
                        <select
                          className="lv-select mono"
                          value={invoiceTokenKind}
                          onChange={(e) => {
                            const next = e.target.value as 'SOL' | 'USDC' | 'custom'
                            setInvoiceTokenKind(next)
                            setInvoiceAmountText('')
                          }}
                          aria-label="Invoice token"
                        >
                          <option value="SOL">SOL</option>
                          <option value="USDC">USDC ({cluster === 'devnet' ? 'Devnet' : 'Mainnet'})</option>
                          <option value="custom">Custom SPL mint</option>
                        </select>
                        <input
                          type="text"
                          className="lv-input mono"
                          value={invoiceMemoText}
                          onChange={(e) => setInvoiceMemoText(e.target.value)}
                          placeholder="Memo (e.g. INV-42)"
                          aria-label="Invoice payment memo"
                        />
                        <input
                          type="text"
                          inputMode="decimal"
                          className="lv-input mono"
                          value={invoiceAmountText}
                          onChange={(e) => setInvoiceAmountText(e.target.value)}
                          placeholder={
                            invoiceTokenKind === 'custom'
                              ? 'Base units (opt.)'
                              : `Amount (optional)`
                          }
                          aria-label="Invoice requested amount"
                        />
                      </div>
                      {invoiceTokenKind === 'custom' && (
                        <input
                          type="text"
                          className="lv-input mono"
                          value={invoiceCustomMint}
                          onChange={(e) => setInvoiceCustomMint(e.target.value)}
                          placeholder="Custom Solana token mint address"
                          aria-label="Invoice custom mint address"
                        />
                      )}
                      {(() => {
                        let uriOut: string | null = null
                        let webLinkOut: string | null = null
                        let invErr: string | null = null
                        try {
                          const targetMint =
                            invoiceTokenKind === 'SOL'
                              ? WSOL_MINT
                              : invoiceTokenKind === 'USDC'
                                ? cluster === 'devnet'
                                  ? USDC_DEVNET_MINT
                                  : USDC_MAINNET_MINT
                                : invoiceCustomMint.trim()
                          if (invoiceTokenKind === 'custom') {
                            let validCustomMint = false
                            if (targetMint) {
                              try {
                                validCustomMint = base58Decode(targetMint).byteLength === 32
                              } catch {
                                validCustomMint = false
                              }
                            }
                            if (!validCustomMint) {
                              invErr = 'Enter a valid Solana token mint address.'
                            }
                          }
                          const decimals =
                            invoiceTokenKind === 'SOL'
                              ? 9
                              : invoiceTokenKind === 'USDC'
                                ? 6
                                : null
                          let rawAmt: bigint | undefined
                          if (!invErr && invoiceAmountText.trim()) {
                            if (decimals !== null) {
                              const p = parseUnits(invoiceAmountText.trim(), decimals)
                              if (!p || p <= 0n) {
                                invErr = `Enter a valid positive ${invoiceTokenKind} amount or leave blank.`
                              } else {
                                rawAmt = p
                              }
                            } else if (/^\d{1,20}$/.test(invoiceAmountText.trim())) {
                              const p = BigInt(invoiceAmountText.trim())
                              if (p <= 0n || p > 0xffff_ffff_ffff_ffffn) {
                                invErr = 'Base-unit amount exceeds Solana maximum token supply.'
                              } else {
                                rawAmt = p
                              }
                            } else {
                              invErr = 'Enter whole base units for custom tokens or leave blank.'
                            }
                          }
                          if (!invErr) {
                            const memoTrimmed = invoiceMemoText.trim()
                            const memoCheck = inspectMemoInput(memoTrimmed)
                            if (memoCheck.error) {
                              invErr = memoCheck.error
                            }
                          }
                          if (!invErr) {
                            const memoTrimmed = invoiceMemoText.trim()
                            const pidBytes = memoTrimmed ? encodePaymentId(memoTrimmed) : null
                            const nonZeroPid = pidBytes && !isZeroPaymentId(pidBytes) ? pidBytes : null
                            const includeMint = Boolean(rawAmt || invoiceTokenKind !== 'SOL')
                            uriOut = buildAudrenPaymentUri({
                              address: keys.address,
                              ...(includeMint && targetMint ? { mint: targetMint } : {}),
                              ...(rawAmt ? { amount: rawAmt } : {}),
                              ...(nonZeroPid ? { paymentId: nonZeroPid } : {}),
                            })
                            const qs = new URLSearchParams({ to: keys.address })
                            if (cluster === 'devnet') qs.set('cluster', 'devnet')
                            if (nonZeroPid) {
                              const canonicalMemo = formatPaymentId(nonZeroPid)
                              if (canonicalMemo) qs.set('memo', canonicalMemo)
                            }
                            if (includeMint && targetMint) qs.set('mint', targetMint)
                            if (rawAmt) qs.set('amount', rawAmt.toString())
                            webLinkOut = `https://audren.xyz/demo/?${qs.toString()}`
                          }
                        } catch {
                          invErr = 'Could not build invoice link. Check memo length (max 14 bytes) and amount.'
                        }
                        if (invErr) {
                          return <span className="lv-receipt-verdict is-forged">{invErr}</span>
                        }
                        return (
                          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="lv-mini-btn is-active"
                              onClick={() => uriOut && copyText('invUri', uriOut)}
                            >
                              {copiedField === 'invUri' ? <Check size={12} /> : <Copy size={12} />}
                              {copiedField === 'invUri' ? 'Copied audren: URI' : 'Copy audren: URI'}
                            </button>
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => webLinkOut && copyText('invLink', webLinkOut)}
                            >
                              {copiedField === 'invLink' ? <Check size={12} /> : <Copy size={12} />}
                              {copiedField === 'invLink' ? 'Copied web link' : 'Copy shareable link'}
                            </button>
                          </div>
                        )
                      })()}
                    </div>
                  )}
                  <div className="lv-custom-relay">
                <div className="lv-custom-relay-head">
                  <label className="lv-toggle-row">
                    <input
                      type="checkbox"
                      checked={useRelayer}
                      onChange={(e) => {
                        maxSendSeqRef.current += 1
                        maxWithdrawSeqRef.current += 1
                        maxSwapSeqRef.current += 1
                        setQuotingMaxSend(false)
                        setQuotingMaxWithdraw(false)
                        setQuotingMaxSwap(false)
                        lastQuotedMaxWithdrawRef.current = null
                        setSendFeePreview(null)
                        setWithdrawFeePreview(null)
                        setMergeFeeApproval(null)
                        setUseRelayer(e.target.checked)
                        if (!e.target.checked) {
                          setGatewayHoldingsPolicy(null)
                          setGatewayInfoError(null)
                        }
                      }}
                    />
                    <span>Use Audren Gateway (uncheck for Direct Self-Pay)</span>
                  </label>
                  <button
                    type="button"
                    className="lv-inline-link"
                    onClick={() => {
                      if (!showRelayConfig) {
                        setRelayDraft(relayUrl)
                        setGatewayAuthModeDraft(gatewayAuthMode)
                        setGatewayAuthTokenDraft(gatewayAuthToken)
                        setGatewayHoldingsProofDraft(gatewayHoldingsProof)
                        setGatewayAuthDraftDirty(false)
                      }
                      setGatewayConfigError(null)
                      setGatewayTestResult(null)
                      setShowRelayConfig((v) => !v)
                    }}
                  >
                    {showRelayConfig ? 'Hide gateway settings' : 'Use your own gateway'}
                  </button>
                </div>
                {useRelayer && gatewayInfoError && (
                  <div className="lv-notice-bar is-warn" role="alert" style={{ marginTop: '8px' }}>
                    <AlertCircle size={14} style={{ flexShrink: 0 }} />
                    <span style={{ flex: 1, fontSize: '12.5px' }}>{gatewayInfoError}</span>
                    {customRelayUrl !== null && (
                      <button
                        type="button"
                        className="lv-mini-btn"
                        onClick={resetGatewayToDefault}
                      >
                        Reset default
                      </button>
                    )}
                  </div>
                )}
                {useRelayer && (gatewayHoldingsProof || gatewayAuthMode !== 'none') && (
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      gap: '8px',
                      alignItems: 'center',
                      marginTop: '6px',
                      fontSize: '12px',
                      color: 'var(--vault)',
                    }}
                  >
                    {gatewayHoldingsProof && (
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '6px',
                          padding: '2px 8px',
                          borderRadius: '4px',
                          background: 'rgba(26, 77, 46, 0.1)',
                        }}
                      >
                        <ShieldCheck size={12} /> Mode 3 proof attached
                        <button
                          type="button"
                          onClick={() => clearGatewayAuthState({ holdingsOnly: true })}
                          style={{
                            border: 'none',
                            background: 'transparent',
                            color: 'inherit',
                            cursor: 'pointer',
                            padding: '0 2px',
                            fontSize: '11px',
                            textDecoration: 'underline',
                          }}
                          aria-label="Clear attached Mode 3 holdings proof"
                        >
                          Clear
                        </button>
                      </span>
                    )}
                    {gatewayAuthMode !== 'none' && gatewayAuthToken && (
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '5px',
                          padding: '2px 8px',
                          borderRadius: '4px',
                          background: 'rgba(26, 77, 46, 0.1)',
                        }}
                      >
                        {gatewayAuthMode === 'apikey' ? 'x-api-key active' : 'Bearer JWT active'}
                      </span>
                    )}
                  </div>
                )}
                {useRelayer && gatewayHoldingsPolicy && !gatewayHoldingsProof && (
                  <div
                    className="lv-notice-bar"
                    style={{
                      marginTop: '8px',
                      borderColor: 'rgba(26, 77, 46, 0.28)',
                      background: 'rgba(26, 77, 46, 0.06)',
                    }}
                  >
                    <ShieldCheck size={14} style={{ flexShrink: 0, color: 'var(--vault)' }} />
                    <span style={{ flex: 1, fontSize: '12.5px' }}>
                      {gatewayHoldingsPolicy.mode === 'require_proof'
                        ? gatewayHoldingsPolicy.grantFeeExempt
                          ? `This gateway requires a Mode 3 ZK holdings proof (${gatewayHoldingsPolicy.tierLabel || 'holdings gate'}) for ${gatewayHoldingsPolicy.verifierDomain} (grants fee-exempt relay).`
                          : `This gateway requires a Mode 3 ZK holdings proof (${gatewayHoldingsPolicy.tierLabel || 'holdings gate'}) for ${gatewayHoldingsPolicy.verifierDomain} (standard relay fees still apply).`
                        : gatewayHoldingsPolicy.grantFeeExempt
                          ? `VIP relay available: attach a Mode 3 ZK holdings proof (${gatewayHoldingsPolicy.tierLabel || 'holdings gate'}) for ${gatewayHoldingsPolicy.verifierDomain} for fee-exempt relay.`
                          : `Optional VIP tier available: attach a Mode 3 ZK holdings proof (${gatewayHoldingsPolicy.tierLabel || 'holdings gate'}) for ${gatewayHoldingsPolicy.verifierDomain}.`}
                    </span>
                    <button
                      type="button"
                      className="lv-mini-btn is-active"
                      onClick={() => setTab('compliance')}
                    >
                      Open Proofs tab
                    </button>
                  </div>
                )}
                {showRelayConfig && (
                  <form
                    className="lv-custom-relay-form"
                    onSubmit={(e) => {
                      e.preventDefault()
                      handleSaveGateway()
                    }}
                  >
                    {!useRelayer && (
                      <span style={{ fontSize: '12px', color: 'var(--ink-secondary)' }}>
                        Direct Self-Pay is currently active. Saving a Gateway below will automatically re-enable Gateway Relay.
                      </span>
                    )}
                    <input
                      type="text"
                      inputMode="url"
                      className="lv-input mono"
                      value={relayDraft}
                      onChange={(e) => {
                        const nextUrl = e.target.value
                        const prevDraftOrigin = getUrlOriginSafe(
                          normalizeCustomGatewayUrl(relayDraft) ?? relayDraft.trim(),
                        )
                        const nextDraftOrigin = getUrlOriginSafe(
                          normalizeCustomGatewayUrl(nextUrl) ?? nextUrl.trim(),
                        )
                        setRelayDraft(nextUrl)
                        setGatewayConfigError(null)
                        setGatewayTestResult(null)
                        // Always wipe draft credentials whenever the draft URL's origin changes
                        // (even if the user previously edited the auth draft for another origin).
                        if (nextDraftOrigin !== prevDraftOrigin) {
                          setGatewayAuthModeDraft('none')
                          setGatewayAuthTokenDraft('')
                          setGatewayHoldingsProofDraft('')
                          setGatewayAuthDraftDirty(false)
                        }
                      }}
                      placeholder="https://your-gateway.workers.dev"
                      aria-label="Custom Audren Gateway URL"
                    />
                    <select
                      className="lv-input"
                      value={gatewayAuthModeDraft}
                      aria-label="Gateway authentication header mode"
                      onChange={(e) => {
                        const nextMode = e.target.value as 'none' | 'apikey' | 'bearer'
                        setGatewayAuthModeDraft(nextMode)
                        // Always wipe previous draft secret on scheme switch so an API key can
                        // never be carried over as a Bearer JWT (or re-bound across origins).
                        setGatewayAuthTokenDraft('')
                        setGatewayAuthDraftDirty(true)
                        setGatewayTestResult(null)
                      }}
                    >
                      <option value="none">No auth header</option>
                      <option value="apikey">x-api-key</option>
                      <option value="bearer">Bearer JWT</option>
                    </select>
                    {gatewayAuthModeDraft !== 'none' && (
                      <input
                        type="password"
                        className="lv-input mono"
                        value={gatewayAuthTokenDraft}
                        onChange={(e) => {
                          setGatewayAuthTokenDraft(e.target.value)
                          setGatewayAuthDraftDirty(true)
                          setGatewayTestResult(null)
                        }}
                        placeholder={
                          gatewayAuthModeDraft === 'apikey'
                            ? 'Gateway API key (session only)'
                            : 'Bearer token / JWT (session only)'
                        }
                        aria-label="Gateway authentication token"
                        autoComplete="off"
                      />
                    )}
                    <input
                      type="text"
                      className="lv-input mono"
                      value={gatewayHoldingsProofDraft}
                      onChange={(e) => {
                        setGatewayHoldingsProofDraft(e.target.value)
                        setGatewayAuthDraftDirty(true)
                        setGatewayConfigError(null)
                        setGatewayTestResult(null)
                      }}
                      placeholder="Mode 3 holdings proof (optional)"
                      aria-label="Gateway Mode 3 holdings proof header"
                      autoComplete="off"
                    />
                    {gatewayConfigError && (
                      <span className="lv-receipt-verdict is-forged" role="alert">
                        {gatewayConfigError}
                      </span>
                    )}
                    {gatewayTestResult && (
                      <span
                        className={`lv-receipt-verdict ${
                          gatewayTestResult.ok && !gatewayTestResult.warn ? 'is-valid' : 'is-forged'
                        }`}
                        role="status"
                      >
                        {gatewayTestResult.text}
                      </span>
                    )}
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
                      <button type="submit" className="lv-mini-btn is-active">
                        Save gateway
                      </button>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={gatewayTestPending}
                        onClick={() => void handleTestGatewayConnection()}
                      >
                        {gatewayTestPending ? 'Testing…' : 'Test connection'}
                      </button>
                      {customRelayUrl !== null && (
                        <button
                          type="button"
                          className="lv-mini-btn"
                          onClick={resetGatewayToDefault}
                        >
                          Reset default
                        </button>
                      )}
                    </div>
                  </form>
                )}
                  </div>
                </>
              )}
            </div>
          </section>

          <section className="lv-card lv-simple-action">
            <div className="lv-verb-tabs" role="tablist">
              {(
                [
                  ['deposit', 'Shield', 'Deposit', ArrowDownToLine],
                  ['send', 'Send', 'Private', Send],
                  ['swap', 'Swap', '6 routers', ArrowLeftRight],
                  ['defi', 'DeFi', 'Kamino', Landmark],
                  ['withdraw', 'Withdraw', 'Exit', ArrowUpFromLine],
                  ['compliance', 'Proofs', 'Holdings', FileKey2],
                ] as const
              ).map(([id, title, sub, Icon]) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={tab === id}
                  className={`lv-verb-tab ${tab === id ? 'is-active' : ''}`}
                  onClick={() => {
                    setTab(id)
                    setErrorMsg(null)
                    if (id === 'swap') {
                      setSwapEscrowShard((prev) => prev ?? pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                      if (activeMintStr === swapOutMint) {
                        setSwapOutMint(
                          activeMintStr === WSOL_MINT
                            ? cluster === 'devnet'
                              ? USDC_DEVNET_MINT
                              : USDC_MAINNET_MINT
                            : WSOL_MINT,
                        )
                      }
                    }
                  }}
                >
                  <span className="lv-verb-title">
                    <Icon size={13} /> {title}
                  </span>
                  <span className="mono">{sub}</span>
                </button>
              ))}
            </div>

            <div className="lv-simple-body">
              {tab === 'deposit' && (
                <>
                  {mainnetEphemeralGateActive && seedBytes && (
                    <div id="mainnet-backup-gate" tabIndex={-1} className="lv-backup-box">
                      <span className="lv-box-title">Back up your standalone local vault before depositing on Mainnet</span>
                      <p>
                        You created a standalone no-wallet local vault. Its random 32-byte recovery seed lives only in memory and cannot be recovered if you close this tab. Save your recovery seed or download an encrypted backup file before depositing Mainnet funds.
                      </p>
                      <div className="lv-backup-row">
                        <button
                          type="button"
                          className="lv-mini-btn"
                          onClick={() => setEphemeralSeedRevealed((v) => !v)}
                        >
                          {ephemeralSeedRevealed ? <EyeOff size={13} /> : <Eye size={13} />}
                          {ephemeralSeedRevealed ? 'Hide seed' : 'Reveal recovery seed'}
                        </button>
                        <button
                          type="button"
                          className="lv-mini-btn"
                          onClick={() => {
                            void copyText('ephemeralSeed', toHex(seedBytes))
                            setEphemeralSeedRevealed(true)
                          }}
                        >
                          {copiedField === 'ephemeralSeed' ? <Check size={13} /> : <Copy size={13} />}
                          {copiedField === 'ephemeralSeed' ? 'Seed copied' : 'Copy recovery seed'}
                        </button>
                        <button
                          type="button"
                          className="lv-mini-btn"
                          onClick={() => setShowTopBackupPanel(true)}
                        >
                          <Download size={13} /> Export encrypted backup
                        </button>
                      </div>
                      {ephemeralSeedRevealed && (
                        <code className="mono" style={{ wordBreak: 'break-all', fontSize: '13px' }}>
                          {toHex(seedBytes)}
                        </code>
                      )}
                      {!ephemeralBackupDownloaded && (
                        <div className="lv-field-block" style={{ marginTop: '6px' }}>
                          <label className="lv-label">
                            Type the last 6 hex characters of your revealed seed to confirm you saved it
                          </label>
                          <input
                            type="text"
                            autoComplete="off"
                            spellCheck={false}
                            maxLength={6}
                            className="lv-input mono"
                            value={ephemeralSeedConfirmInput}
                            onChange={(e) => setEphemeralSeedConfirmInput(e.target.value)}
                            placeholder="Last 6 hex chars (or export encrypted backup)"
                          />
                        </div>
                      )}
                      <label className="lv-toggle-row">
                        <input
                          type="checkbox"
                          checked={ephemeralBackupCheckbox}
                          onChange={(e) => setEphemeralBackupCheckbox(e.target.checked)}
                        />
                        <span>
                          I have saved my recovery seed (or verified the downloaded encrypted backup file on disk) and understand Audren cannot recover lost keys.
                        </span>
                      </label>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={
                          !ephemeralBackupCheckbox ||
                          (!ephemeralBackupDownloaded &&
                            (!ephemeralSeedRevealed ||
                              ephemeralSeedConfirmInput.trim().toLowerCase() !==
                                toHex(seedBytes).slice(-6).toLowerCase()))
                        }
                        onClick={() => setEphemeralBackedUp(true)}
                      >
                        <ShieldCheck size={13} /> Confirm backup &amp; unlock Mainnet deposits
                      </button>
                    </div>
                  )}

                  <div className="lv-field-block">
                    <label className="lv-label">Asset to shield</label>
                    <select
                      className="lv-select mono"
                      value={depositSource}
                      onChange={(e) => setDepositSource(e.target.value)}
                    >
                      <option value={DEPOSIT_NATIVE_SOL}>SOL ({formatUnits(pubSolLamports, 9)} available)</option>
                      {pubTokens.map((t) => (
                        <option key={t.mint} value={t.mint}>
                          {t.mint === WSOL_MINT ? 'WSOL (SPL)' : getTokenMeta(t.mint).symbol}
                          {t.tokenProgram === TOKEN_2022_PROGRAM_ID ? ' [Token-2022]' : ' [SPL]'} ({t.uiAmountString} available)
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="lv-field-block">
                    <div className="lv-receipt-head">
                      <label className="lv-label">Amount</label>
                      {connected && (
                        <button
                          type="button"
                          className="lv-inline-link mono"
                          onClick={() => {
                            if (depositSource === DEPOSIT_NATIVE_SOL) {
                              const reserve = feeFromAmount ? 500_000n : 5_000_000n
                              const maxLamports =
                                pubSolLamports > reserve ? pubSolLamports - reserve : 0n
                              setDepositAmount(
                                maxLamports > 0n ? formatUnitsExact(maxLamports, 9) : '',
                              )
                            } else {
                              const tok = pubTokens.find((t) => t.mint === depositSource)
                              if (tok) setDepositAmount(tok.uiAmountString)
                            }
                          }}
                        >
                          Max (leaves fee buffer)
                        </button>
                      )}
                    </div>
                    <input
                      type="text"
                      inputMode="decimal"
                      className="lv-input lv-amount-big mono"
                      value={depositAmount}
                      onChange={(e) => setDepositAmount(e.target.value)}
                      placeholder={depositSource === DEPOSIT_NATIVE_SOL ? 'e.g. 0.05 SOL' : 'Enter token amount'}
                    />
                    {depositAmountError && (
                      <span className="lv-receipt-verdict is-forged">{depositAmountError}</span>
                    )}
                    {cluster === 'devnet' && !connected && unspentNotes.length === 0 && onOpenSandbox && (
                      <div style={{ marginTop: '6px', fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                        Need free Devnet test SOL without connecting an extension wallet?{' '}
                        <button type="button" className="lv-inline-link" onClick={onOpenSandbox}>
                          Try the Free Devnet sandbox →
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="lv-field-block">
                    <div className="lv-receipt-head">
                      <label className="lv-label">Optional encrypted memo / invoice ref (≤ 14 B · private on-chain)</label>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <span
                          className="mono"
                          style={{
                            fontSize: '12px',
                            color: depositMemoCheck.error ? '#9c2d19' : 'var(--ink-secondary)',
                          }}
                        >
                          {depositMemoCheck.label}
                        </span>
                        <button
                          type="button"
                          className="lv-inline-link mono"
                          onClick={() =>
                            setShowDepositCustomRecipient((v) => {
                              if (v) setDepositCustomRecipient('')
                              return !v
                            })
                          }
                        >
                          {showDepositCustomRecipient ? 'Shield to my own vault' : 'Shield to another aud1…'}
                        </button>
                      </div>
                    </div>
                    <input
                      type="text"
                      className="lv-input mono"
                      value={depositMemoText}
                      onChange={(e) => setDepositMemoText(e.target.value)}
                      placeholder="e.g. INV-1042, Rent, or 0x… hex (optional)"
                    />
                    {depositMemoCheck.error && (
                      <span className="lv-receipt-verdict is-forged">{depositMemoCheck.error}</span>
                    )}
                    {showDepositCustomRecipient && (
                      <>
                        <input
                          type="text"
                          className="lv-input mono"
                          style={{ marginTop: '6px' }}
                          value={depositCustomRecipient}
                          onChange={(e) => {
                            const val = e.target.value
                            if (/^(?:audren:|https?:\/\/)/i.test(val.trim())) {
                              try {
                                const parsed = parseAudrenPaymentUri(val.trim())
                                setDepositCustomRecipient(parsed.address)
                                if (parsed.paymentIdDisplay) setDepositMemoText(parsed.paymentIdDisplay)
                                return
                              } catch {
                                // fall through so inline validation reports malformed URI
                              }
                            }
                            setDepositCustomRecipient(val)
                          }}
                          placeholder="Recipient aud1… address or audren: URI (leave blank for your own vault)"
                        />
                        {depositCustomRecipientError && (
                          <span className="lv-receipt-verdict is-forged">{depositCustomRecipientError}</span>
                        )}
                      </>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn-primary lv-submit-btn"
                    disabled={
                      busy ||
                      poolSoftOrHardPaused ||
                      Boolean(depositAmountError) ||
                      Boolean(depositMemoCheck.error) ||
                      Boolean(depositCustomRecipientError) ||
                      (connected ? mainnetEphemeralGateActive || rootHistoryMigrationInProgress : discovered.length === 0)
                    }
                    onClick={() => {
                      if (!connected) {
                        setShowReconnectPicker(true)
                        return
                      }
                      void handleDeposit()
                    }}
                  >
                    {busy && connected ? <Loader2 size={15} className="spin" /> : <ArrowDownToLine size={15} />}
                    {!connected
                      ? discovered.length > 0
                        ? 'Connect wallet to shield'
                        : 'Install a Solana wallet to shield'
                      : mainnetEphemeralGateActive
                        ? 'Confirm seed backup above to enable Mainnet deposit'
                        : showDepositCustomRecipient && depositCustomRecipient.trim()
                          ? `Shield ${depositSource === DEPOSIT_NATIVE_SOL ? 'SOL' : getTokenMeta(depositSource).symbol} to ${shortHash(depositCustomRecipient.trim(), 8, 5)}`
                          : depositSource === DEPOSIT_NATIVE_SOL
                            ? 'Shield SOL into private pool'
                            : `Shield ${getTokenMeta(depositSource).symbol} into private pool`}
                  </button>
                </>
              )}

              {(tab === 'send' || tab === 'swap' || tab === 'withdraw') && isWatchOnly && (
                <div className="lv-notice-bar" role="status">
                  <Eye size={15} style={{ flexShrink: 0, color: 'var(--vault)' }} />
                  <span style={{ flex: 1, fontSize: '13px' }}>
                    <span className="lv-strong">Watch-only vault (Mode 2 Full Viewing Key):</span>{' '}
                    this key can inspect incoming/outgoing notes, balances, and encrypted payment
                    memos, but holds zero spend authority. Lock the vault and unlock with your
                    Solana wallet or recovery seed to spend.
                  </span>
                  <button
                    type="button"
                    className="lv-mini-btn"
                    onClick={() => setTab('compliance')}
                  >
                    Open Proofs
                  </button>
                </div>
              )}

              {(tab === 'send' || tab === 'swap' || tab === 'withdraw') && !isWatchOnly && (
                <>
                  <div className="lv-field-block">
                    <label className="lv-label">Shielded asset</label>
                    <select
                      className="lv-select mono"
                      value={activeMintStr}
                      onChange={(e) => {
                        const nextMint = e.target.value
                        maxSendSeqRef.current += 1
                        maxWithdrawSeqRef.current += 1
                        maxSwapSeqRef.current += 1
                        setQuotingMaxSend(false)
                        setQuotingMaxWithdraw(false)
                        setQuotingMaxSwap(false)
                        lastQuotedMaxWithdrawRef.current = null
                        setSendFeePreview(null)
                        setWithdrawFeePreview(null)
                        setMergeFeeApproval(null)
                        setSelectedMintStr(nextMint)
                        setManualNoteKey('')
                        setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                        if (nextMint === swapOutMint) {
                          setSwapOutMint(
                            nextMint === WSOL_MINT
                              ? cluster === 'devnet'
                                ? USDC_DEVNET_MINT
                                : USDC_MAINNET_MINT
                              : WSOL_MINT,
                          )
                        }
                      }}
                      disabled={totalShieldedByMint.length === 0}
                    >
                      {totalShieldedByMint.length === 0 ? (
                        <option value={WSOL_MINT}>No shielded balance synced yet</option>
                      ) : (
                        totalShieldedByMint.map(([m, { total }]) => {
                          const info = getTokenMeta(m)
                          return (
                            <option key={m} value={m}>
                              {info.symbol} ({formatMintBalance(total, info)} available)
                            </option>
                          )
                        })
                      )}
                    </select>
                  </div>

                  {activeMintNotes.length > 0 && !activeMintMeta.decimalsKnown && (
                    <div className="lv-notice-bar is-warn">
                      <AlertCircle size={14} />
                      <span style={{ flex: 1 }}>
                        On-chain decimals for mint <code>{shortHash(activeMintStr, 6, 4)}</code> are not cached yet (displayed in raw units to prevent decimal-scale mistakes). Resolve decimals via RPC before entering human token amounts.
                      </span>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={resolvingMintDecimals || busy}
                        onClick={() => void handleResolveMintDecimals(activeMintStr)}
                      >
                        {resolvingMintDecimals ? 'Resolving…' : 'Resolve token decimals'}
                      </button>
                    </div>
                  )}

                  {needsBatchConsolidation && (
                    <div className="lv-notice-bar is-warn">
                      <AlertCircle size={14} />
                      <span style={{ flex: 1 }}>
                        This amount spans {activeMintNotes.length} shielded {activeMintMeta.symbol} notes (largest 2-note spend is{' '}
                        {formatUnits(maxSpendableNotePair, activeMintDecimals)} of{' '}
                        {formatUnits(activeMintTotal, activeMintDecimals)} {activeMintMeta.symbol}).{' '}
                        {poolHardFrozen
                          ? 'All outflows and note consolidation are frozen while Pool #0 is hard-frozen.'
                          : poolSoftOrHardPaused
                            ? 'Note consolidation is disabled while Pool #0 is soft-paused. Withdraw up to the largest 2-note full exit instead.'
                            : 'Submitting below automatically batch-consolidates your notes first, then executes in sequence.'}
                      </span>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || poolSoftOrHardPaused || isWatchOnly || rootHistoryMigrationInProgress}
                        onClick={() => void handleBatchMergeNotes(activeMintStr)}
                      >
                        <Layers size={12} /> Consolidate only
                      </button>
                    </div>
                  )}

                  {tab === 'send' && (
                    <>
                      {paymentRequestBanner?.warning && (
                        <div className="lv-notice-bar is-warn">
                          <AlertCircle size={14} style={{ flexShrink: 0 }} />
                          <span style={{ flex: 1, fontSize: '13px' }}>{paymentRequestBanner.warning}</span>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => {
                              setPaymentRequestBanner(null)
                              paymentRequestRef.current = null
                            }}
                          >
                            Dismiss
                          </button>
                        </div>
                      )}
                      <div className="lv-field-block">
                        <label className="lv-label">Recipient aud1… address or audren: payment link</label>
                        <input
                          type="text"
                          className="lv-input mono"
                          value={sendRecipient}
                          onChange={(e) => {
                            const val = e.target.value
                            if (/^(?:audren:|https?:\/\/)/i.test(val.trim())) {
                              try {
                                const trimmedVal = val.trim()
                                const parsed = parseAudrenPaymentUri(trimmedVal)
                                let pastedCluster: SolanaCluster | null = null
                                if (/^https?:\/\//i.test(trimmedVal)) {
                                  try {
                                    const cp = new URL(trimmedVal).searchParams.get('cluster')?.trim().toLowerCase()
                                    if (cp === 'devnet' || cp === 'mainnet') pastedCluster = cp
                                  } catch {
                                    // URL already validated by parseAudrenPaymentUri
                                  }
                                }
                                setSendRecipient(parsed.address)
                                // Always overwrite previous memo/amount so stale recipient fields never leak
                                setSendMemoText(parsed.paymentIdDisplay ?? '')
                                setSendAmount('')
                                let warning: string | null = null
                                const reqMint = parsed.mint ?? activeMintStr
                                const hasMint = totalShieldedByMint.some(([m]) => m === reqMint)
                                const meta = getTokenMeta(reqMint)
                                if (pastedCluster && pastedCluster !== cluster) {
                                  const reqLabel = pastedCluster === 'devnet' ? 'Devnet' : 'Mainnet'
                                  const activeLabel = cluster === 'devnet' ? 'Devnet' : 'Mainnet'
                                  warning = `This payment link targets ${reqLabel}, while your vault is on ${activeLabel}. Amount was cleared so you do not send funds on the wrong network. Switch cluster first or verify before entering an amount.`
                                } else if (parsed.mint && !hasMint && totalShieldedByMint.length > 0) {
                                  const amtDesc =
                                    parsed.amount !== undefined
                                      ? meta.decimalsKnown
                                        ? `${formatUnitsExact(parsed.amount, meta.decimals)} ${meta.symbol}`
                                        : `${parsed.amount.toString()} raw units of ${meta.symbol}`
                                      : meta.symbol
                                  warning = `This payment URI requests ${amtDesc}, which is not in your shielded vault yet. Amount was cleared so you do not send ${activeMintMeta.symbol} by mistake.`
                                } else {
                                  if (parsed.mint) setSelectedMintStr(parsed.mint)
                                  if (parsed.amount !== undefined) {
                                    if (meta.decimalsKnown) {
                                      setSendAmount(formatUnitsExact(parsed.amount, meta.decimals))
                                    } else {
                                      warning = `Payment URI requested ${parsed.amount.toString()} raw units of ${meta.symbol}. Resolve token decimals before entering the amount.`
                                    }
                                  }
                                }
                                paymentRequestRef.current = {
                                  address: parsed.address,
                                  mint: parsed.mint,
                                  amountBase: parsed.amount,
                                  memo: parsed.paymentIdDisplay,
                                  paymentIdBytes: parsed.paymentIdBytes,
                                }
                                setPaymentRequestBanner({
                                  address: parsed.address,
                                  mint: parsed.mint,
                                  amountBase: parsed.amount,
                                  memo: parsed.paymentIdDisplay,
                                  warning,
                                })
                                return
                              } catch {
                                // Fall through to raw input so inline error explains invalid link
                              }
                            }
                            setSendRecipient(val)
                          }}
                          placeholder="aud1… or paste audren: payment URI"
                        />
                        {sendRecipientCheck.error && (
                          <span className="lv-receipt-verdict is-forged">{sendRecipientCheck.error}</span>
                        )}
                      </div>
                      <div className="lv-field-block">
                        <div className="lv-receipt-head">
                          <label className="lv-label">
                            Optional encrypted memo / invoice ref (private on Solana)
                          </label>
                          <span
                            className="mono"
                            style={{
                              fontSize: '12px',
                              color: sendMemoCheck.error ? '#9c2d19' : 'var(--ink-secondary)',
                            }}
                          >
                            {sendMemoCheck.label}
                          </span>
                        </div>
                        <input
                          type="text"
                          className="lv-input mono"
                          value={sendMemoText}
                          onChange={(e) => setSendMemoText(e.target.value)}
                          placeholder="e.g. INV-1042, Split dinner, or 0x… hex (optional)"
                        />
                        {sendMemoCheck.error && (
                          <span className="lv-receipt-verdict is-forged">{sendMemoCheck.error}</span>
                        )}
                      </div>
                      <div className="lv-field-block">
                        <div className="lv-receipt-head">
                          <label className="lv-label">Amount ({activeMintMeta.symbol})</label>
                          {activeMintNotes.length > 0 && (
                            <button
                              type="button"
                              className="lv-inline-link mono"
                              disabled={quotingMaxSend}
                              onClick={() => void handleClickMaxSend()}
                            >
                              {quotingMaxSend
                                ? 'Quoting max…'
                                : `Max (${formatUnits(maxSendNet, activeMintDecimals)})`}
                            </button>
                          )}
                        </div>
                        <input
                          type="text"
                          inputMode="decimal"
                          className="lv-input lv-amount-big mono"
                          value={sendAmount}
                          onChange={(e) => {
                            maxSendSeqRef.current += 1
                            setQuotingMaxSend(false)
                            setSendAmount(e.target.value)
                          }}
                          placeholder="e.g. 0.01"
                        />
                      </div>
                      {activeSendFeePreview && (
                        <div className="lv-quote-card">
                          <div className="lv-quote-head">
                            <span>
                              Gateway fee ·{' '}
                              {activeSendFeePreview.billingMode === 'self_paying' ? 'Self-paying' : 'Sponsored'}
                            </span>
                          </div>
                          <p className="lv-quote-loading mono">
                            Flat fee: {formatUnits(activeSendFeePreview.relayerFee, activeMintDecimals)}{' '}
                            {activeMintMeta.symbol} · private amount never sent to gateway
                          </p>
                        </div>
                      )}
                      <button
                        type="button"
                        className="btn-primary lv-submit-btn"
                        disabled={
                          busy ||
                          poolSoftOrHardPaused ||
                          isWatchOnly ||
                          activeMintNotes.length === 0 ||
                          !activeMintMeta.decimalsKnown ||
                          !sendRecipientCheck.valid ||
                          Boolean(sendMemoCheck.error) ||
                          rootHistoryMigrationInProgress
                        }
                        onClick={() => {
                          if (needsBatchConsolidation) {
                            const reqAmt = (parseUnits(sendAmount, activeMintDecimals) ?? 0n) + (activeSendFeePreview?.relayerFee ?? 0n)
                            void handleAutoConsolidateAndRun({
                              mintStr: activeMintStr,
                              targetAmount: reqAmt,
                              initialNotes: activeMintNotes,
                              actionLabel: `sending ${activeMintMeta.symbol}`,
                              runAction: (freshNotes) =>
                                handleTransactAction('send', { overrideNotes: freshNotes, allowWhileBusy: true }),
                            })
                          } else {
                            void handleTransactAction('send')
                          }
                        }}
                      >
                        {busy ? <Loader2 size={15} className="spin" /> : needsBatchConsolidation ? <Layers size={15} /> : <Send size={15} />}
                        {needsBatchConsolidation
                          ? `Consolidate & send ${activeMintMeta.symbol} privately`
                          : `Send ${activeMintMeta.symbol} privately`}
                      </button>
                    </>
                  )}

                  {tab === 'swap' && (
                    <>
                      {cluster !== 'mainnet' && (
                        <div className="lv-notice-bar is-warn">
                          <AlertCircle size={14} />
                          <span style={{ flex: 1 }}>
                            Live DEX swap routing is available on Mainnet only. Switch to Mainnet to quote and execute shielded swaps.
                          </span>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            disabled={busy || connecting}
                            onClick={() => handleClusterSwitch('mainnet')}
                          >
                            Switch to Mainnet
                          </button>
                        </div>
                      )}
                      {!useRelayer && (
                        <div className="lv-notice-bar is-warn">
                          <AlertCircle size={14} />
                          <span style={{ flex: 1 }}>
                            Direct wallet submission uses 1,232 B Solana v0 packets: padded 2-nullifier or multi-hop swaps require a Gateway (4,096 B Transaction v1), or switch to Economy mode (1-input) in Advanced controls for compact 1-hop direct swaps.
                          </span>
                        </div>
                      )}
                      <div className="lv-field-block">
                        <label className="lv-label">Receive token ({swapOutMeta.symbol})</label>
                        <div className="lv-quick-pills">
                          {getSwapQuickOutputs(cluster)
                            .filter((p) => p.mint !== activeMintStr)
                            .map((p) => (
                              <button
                                key={p.mint}
                                type="button"
                                className={`lv-quick-pill mono ${swapOutMint === p.mint ? 'is-active' : ''}`}
                                onClick={() => {
                                  setSwapOutMint(p.mint)
                                  setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                                }}
                              >
                                {p.label}
                              </button>
                            ))}
                        </div>
                        <input
                          type="text"
                          className="lv-input mono"
                          value={swapOutMint}
                          onChange={(e) => {
                            const next = e.target.value
                            setSwapOutMint(next)
                            if (isValidSolanaPubkey(next)) {
                              setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                            }
                          }}
                          placeholder="Output Solana token mint"
                        />
                      </div>
                      <div className="lv-field-block">
                        <div className="lv-receipt-head">
                          <label htmlFor="lv-swap-amount" className="lv-label">Swap amount ({activeMintMeta.symbol})</label>
                          {activeMintNotes.length > 0 && (
                            <button
                              type="button"
                              className="lv-inline-link mono"
                              disabled={quotingMaxSwap}
                              onClick={() => void handleClickMaxSwap()}
                            >
                              {quotingMaxSwap
                                ? 'Quoting max…'
                                : `Max (${formatUnits(maxSpendableNotePair, activeMintDecimals)})`}
                            </button>
                          )}
                        </div>
                        <input
                          id="lv-swap-amount"
                          name="swapAmount"
                          type="text"
                          inputMode="decimal"
                          className="lv-input lv-amount-big mono"
                          value={swapAmount}
                          onChange={(e) => {
                            maxSwapSeqRef.current += 1
                            setQuotingMaxSwap(false)
                            const next = e.target.value
                            setSwapAmount(next)
                            if (!next.trim()) {
                              swapQuoteAbortRef.current?.abort()
                              swapQuoteSeqRef.current += 1
                              clearSwapQuoteState()
                            }
                          }}
                          placeholder="e.g. 0.05"
                        />
                      </div>
                      {cluster === 'mainnet' && (
                        <div className="lv-field-block">
                          <label className="lv-label">DEX aggregator</label>
                          <div className="lv-quick-pills">
                            <button
                              type="button"
                              className={`lv-quick-pill mono ${swapProviderChoice === 'auto' ? 'is-active' : ''}`}
                              onClick={() => setSwapProviderChoice('auto')}
                            >
                              Auto (Best)
                            </button>
                            {(
                              [
                                { id: 'jupiter', label: 'Jupiter' },
                                { id: 'dflow', label: 'DFlow' },
                                { id: 'okx', label: 'OKX' },
                                { id: 'titan', label: 'Titan' },
                                { id: 'bedrock', label: 'Bedrock' },
                                { id: 'bloxroute', label: 'bloXroute' },
                              ] as const
                            ).map((agg) => {
                              const status = swapAggregators.find((a) => a.id === agg.id)
                              const enabled = status ? status.enabled : agg.id === 'jupiter'
                              return (
                                <button
                                  key={agg.id}
                                  type="button"
                                  disabled={!enabled}
                                  title={
                                    enabled
                                      ? `Route via ${agg.label}`
                                      : `${agg.label} is supported via AudrenSwapRouter (add ${agg.id.toUpperCase()} API credentials on your Worker to enable)`
                                  }
                                  className={`lv-quick-pill mono ${swapProviderChoice === agg.id ? 'is-active' : ''}`}
                                  onClick={() => setSwapProviderChoice(agg.id)}
                                >
                                  {agg.label}
                                </button>
                              )
                            })}
                          </div>
                        </div>
                      )}
                      <div className="lv-quote-card">
                        <div className="lv-quote-head">
                          <span>
                            Live escrow quote
                            {swapQuoteProvider ? ` · ${swapQuoteProvider}` : ''}
                            {swapQuoteVenue ? ` (${swapQuoteVenue})` : ''}
                          </span>
                          {swapQuoteLoading && <Loader2 size={13} className="spin" />}
                        </div>
                        {swapQuoteMatches && swapQuoteOut && parseBigIntSafe(swapQuoteOut) !== null ? (
                          (() => {
                            const parsedOut = parseBigIntSafe(swapQuoteOut)!
                            const safeSlip = clampSlippageBps(swapSlippageBps)
                            const minGuaranteedGross = (parsedOut * BigInt(10_000 - safeSlip)) / 10_000n
                            const matchingSwapFee =
                              useRelayer && swapFeePreview && swapFeePreview.quoteKey === currentSwapQuoteKey
                                ? swapFeePreview
                                : null
                            const outputFeeDeduction =
                              matchingSwapFee && swapFeeOnOutput ? matchingSwapFee.relayerFee : 0n
                            const minAfterRelayerFee =
                              minGuaranteedGross > outputFeeDeduction
                                ? minGuaranteedGross - outputFeeDeduction
                                : 0n
                            const activeOutputTransferFee =
                              swapOutMeta.tokenProgram === TOKEN_2022_PROGRAM_ID
                                ? (swapQuoteMintMeta?.outputTransferFee ?? null)
                                : null
                            const minGuaranteedNet = computeToken2022NetAmount(
                              minAfterRelayerFee,
                              activeOutputTransferFee,
                            )
                            return (
                              <>
                                <div className="lv-quote-pair">
                                  <div>
                                    <span>Estimated shielded output</span>
                                    <span className="lv-quote-val is-pine mono">
                                      {formatUnits(parsedOut, swapOutMeta.decimals)} {swapOutMeta.symbol}
                                    </span>
                                  </div>
                                  <div>
                                    <span>
                                      Minimum guaranteed ({(safeSlip / 100).toFixed(2)}% max slippage
                                      {outputFeeDeduction > 0n ? ' · net of gateway fee' : ''}
                                      {activeOutputTransferFee && activeOutputTransferFee.bps > 0n
                                        ? ` · ${(Number(activeOutputTransferFee.bps) / 100).toFixed(2)}% T22 fee`
                                        : ''}
                                      )
                                    </span>
                                    <span className="lv-quote-val mono">
                                      {formatUnits(minGuaranteedNet, swapOutMeta.decimals)} {swapOutMeta.symbol}
                                    </span>
                                  </div>
                                </div>
                                {useRelayer && (
                                  <p className="lv-quote-loading mono">
                                    {matchingSwapFee
                                      ? matchingSwapFee.relayerFee > 0n
                                        ? `Gateway fee (${swapFeeOnOutput ? 'deducted from output' : 'deducted from input'}): ${formatUnits(matchingSwapFee.relayerFee, matchingSwapFee.feeDecimals)} ${swapFeeOnOutput ? swapOutMeta.symbol : activeMintMeta.symbol}`
                                        : 'Gateway fee: 0 (sponsored micro-swap)'
                                      : 'Gateway fee preview unavailable; submit will require explicit confirmation if non-zero.'}
                                  </p>
                                )}
                              </>
                            )
                          })()
                        ) : (
                          <p
                            className="lv-quote-loading"
                            style={swapQuoteError ? { color: '#9c2d19' } : undefined}
                          >
                            {cluster !== 'mainnet'
                              ? 'Live DEX swap quotes are available on Mainnet only.'
                              : !slippageDraftSynced
                                ? 'Enter a valid slippage tolerance (10 to 1500 bps) to quote.'
                                : swapQuoteLoading
                                  ? 'Finding the best private swap route…'
                                  : swapQuoteError
                                    ? `Quote unavailable: ${swapQuoteError}`
                                    : 'Enter an amount to fetch a live swap route.'}
                          </p>
                        )}
                        {swapQuoteMatches &&
                          swapInputFeeBps > 0 &&
                          swapQuoteNetIn &&
                          parseBigIntSafe(swapQuoteNetIn) !== null && (
                            <p className="lv-quote-loading mono">
                              Token-2022 input fee ({(swapInputFeeBps / 100).toFixed(2)}%) deducted before route · net input{' '}
                              {formatUnits(parseBigIntSafe(swapQuoteNetIn)!, activeMintDecimals)} {activeMintMeta.symbol}
                            </p>
                          )}
                      </div>
                      {activeMintNotes.length === 0 && cluster === 'mainnet' && (
                        <div className="lv-notice-bar is-warn">
                          <AlertCircle size={14} />
                          <span style={{ flex: 1 }}>
                            You have 0 shielded {activeMintMeta.symbol}. Shield {activeMintMeta.symbol} first to execute this swap privately.
                          </span>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => setTab('deposit')}
                          >
                            Shield {activeMintMeta.symbol}
                          </button>
                        </div>
                      )}
                      <button
                        type="button"
                        className="btn-primary lv-submit-btn"
                        disabled={
                          busy ||
                          poolSoftOrHardPaused ||
                          isWatchOnly ||
                          cluster !== 'mainnet' ||
                          activeMintNotes.length === 0 ||
                          !activeMintMeta.decimalsKnown ||
                          !swapQuoteMatches ||
                          rootHistoryMigrationInProgress
                        }
                        onClick={() => {
                          if (needsBatchConsolidation) {
                            const swapInputFee =
                              useRelayer &&
                              !swapFeeOnOutput &&
                              swapFeePreview &&
                              swapFeePreview.quoteKey === currentSwapQuoteKey &&
                              !swapFeePreview.feeOnOutput
                                ? swapFeePreview.relayerFee
                                : 0n
                            const reqAmt = (parseUnits(swapAmount, activeMintDecimals) ?? 0n) + swapInputFee
                            void handleAutoConsolidateAndRun({
                              mintStr: activeMintStr,
                              targetAmount: reqAmt,
                              initialNotes: activeMintNotes,
                              actionLabel: `swapping ${activeMintMeta.symbol}`,
                              runAction: (freshNotes) =>
                                handleShieldedSwap({ overrideNotes: freshNotes, allowWhileBusy: true }),
                            })
                          } else {
                            void handleShieldedSwap()
                          }
                        }}
                      >
                        {busy ? <Loader2 size={15} className="spin" /> : needsBatchConsolidation ? <Layers size={15} /> : <ArrowLeftRight size={15} />}
                        {cluster !== 'mainnet'
                          ? 'Shielded swap available on Mainnet only'
                          : needsBatchConsolidation
                            ? `Consolidate & swap ${activeMintMeta.symbol} to ${swapOutMeta.symbol}`
                            : `Swap ${activeMintMeta.symbol} to ${swapOutMeta.symbol} privately`}
                      </button>
                    </>
                  )}

                  {tab === 'withdraw' && (
                    <>
                      <div className="lv-field-block">
                        <div className="lv-receipt-head">
                          <label className="lv-label">Public Solana recipient</label>
                          {connected && (
                            <button
                              type="button"
                              className="lv-inline-link mono"
                              onClick={() => {
                                maxWithdrawSeqRef.current += 1
                                setQuotingMaxWithdraw(false)
                                lastQuotedMaxWithdrawRef.current = null
                                setWithdrawRecipient(connected.address)
                              }}
                            >
                              Use connected wallet (links to public wallet)
                            </button>
                          )}
                        </div>
                        <input
                          type="text"
                          className="lv-input mono"
                          value={withdrawRecipient}
                          onChange={(e) => {
                            maxWithdrawSeqRef.current += 1
                            setQuotingMaxWithdraw(false)
                            lastQuotedMaxWithdrawRef.current = null
                            setWithdrawRecipient(e.target.value)
                          }}
                          placeholder="Public Solana address (for example: 7xKX…)"
                        />
                        {/^aud1[a-z0-9]{10,}$/i.test(withdrawRecipient.trim()) && (
                          <p className="lv-quote-loading" style={{ color: '#9c2d19' }}>
                            That is a private <code>aud1…</code> address. Switch to the{' '}
                            <button
                              type="button"
                              className="lv-inline-link"
                              onClick={() => {
                                setSendRecipient(withdrawRecipient.trim())
                                setTab('send')
                              }}
                            >
                              Send tab
                            </button>{' '}
                            for private transfers, or paste a public Solana wallet address here.
                          </p>
                        )}
                      </div>
                      <div className="lv-field-block">
                        <div className="lv-receipt-head">
                          <label className="lv-label">
                            Withdraw amount ({activeMintMeta.symbol}
                            {activeMintStr === WSOL_MINT && unwrapWsol ? ' · native SOL' : ''})
                          </label>
                          {activeMintNotes.length > 0 && (
                            <button
                              type="button"
                              className="lv-inline-link mono"
                              disabled={quotingMaxWithdraw}
                              onClick={() => void handleClickMaxWithdraw()}
                            >
                              {quotingMaxWithdraw ? 'Quoting max…' : `Max (${formatUnits(maxSpendableNotePair, activeMintDecimals)})`}
                            </button>
                          )}
                        </div>
                        <input
                          type="text"
                          inputMode="decimal"
                          className="lv-input lv-amount-big mono"
                          value={withdrawAmount}
                          onChange={(e) => {
                            maxWithdrawSeqRef.current += 1
                            setQuotingMaxWithdraw(false)
                            lastQuotedMaxWithdrawRef.current = null
                            setWithdrawFeePreview(null)
                            setWithdrawAmount(e.target.value)
                          }}
                          placeholder="e.g. 0.01"
                        />
                        {activeMintStr === WSOL_MINT && unwrapWsol && (
                          <span className="lv-quote-loading mono" style={{ color: 'var(--vault)' }}>
                            Arrives as native SOL · works for brand-new 0-SOL wallets
                          </span>
                        )}
                      </div>
                      {useRelayer && !(activeMintStr === WSOL_MINT && unwrapWsol) && !knownSelfRecipientHasAta && (
                        <>
                          <label className="lv-toggle-row">
                            <input
                              type="checkbox"
                              checked={recipientNeedsAta}
                              onChange={(e) => {
                                maxWithdrawSeqRef.current += 1
                                setQuotingMaxWithdraw(false)
                                lastQuotedMaxWithdrawRef.current = null
                                setWithdrawFeePreview(null)
                                setRecipientNeedsAta(e.target.checked)
                              }}
                            />
                            <span>
                              Create recipient token account if missing (includes ATA rent in relayer fee; zero web-host recipient lookup)
                            </span>
                          </label>
                          {recipientNeedsAta && activeWithdrawFeePreview?.billingMode === 'sponsored' && (
                            <p className="lv-quote-loading">
                              Sponsored relays cannot create a new recipient token account; uncheck if the recipient already has an ATA (on hybrid Gateways this can unlock self-paying settlement when eligible), or switch to Direct Self-Pay.
                            </p>
                          )}
                        </>
                      )}
                      {activeWithdrawFeePreview && (
                        <div className="lv-quote-card">
                          <div className="lv-quote-head">
                            <span>
                              Gateway fee ·{' '}
                              {activeWithdrawFeePreview.billingMode === 'self_paying' ? 'Self-paying' : 'Sponsored'}
                            </span>
                          </div>
                          <p className="lv-quote-loading mono">
                            Fee: {formatUnits(activeWithdrawFeePreview.relayerFee, activeMintDecimals)}{' '}
                            {activeMintMeta.symbol} · {activeWithdrawFeePreview.reason}
                          </p>
                        </div>
                      )}
                      <button
                        type="button"
                        className="btn-primary lv-submit-btn"
                        disabled={
                          busy ||
                          poolHardFrozen ||
                          (needsBatchConsolidation && poolSoftOrHardPaused) ||
                          isWatchOnly ||
                          activeMintNotes.length === 0 ||
                          !activeMintMeta.decimalsKnown ||
                          !withdrawRecipient.trim() ||
                          !withdrawAmount.trim() ||
                          rootHistoryMigrationInProgress
                        }
                        onClick={() => {
                          if (needsBatchConsolidation) {
                            const rawWithdrawAmt = parseUnits(withdrawAmount, activeMintDecimals) ?? 0n
                            const reqAmt =
                              rawWithdrawAmt + (activeWithdrawFeePreview?.relayerFee ?? 0n)
                            void handleAutoConsolidateAndRun({
                              mintStr: activeMintStr,
                              targetAmount: reqAmt,
                              initialNotes: activeMintNotes,
                              actionLabel: `withdrawing ${activeMintMeta.symbol}`,
                              preflightCheck: useRelayer
                                ? async () => {
                                    const client = createRelayClient(relayUrl)
                                    const relayScope = `${cluster}|${relayUrl}`
                                    const pinned =
                                      pinnedRelayerRef.current?.scope === relayScope
                                        ? pinnedRelayerRef.current.pubkey
                                        : undefined
                                    await client.getFeeQuote({
                                      cluster,
                                      op: 'withdraw',
                                      mint: activeMintStr,
                                      amount: rawWithdrawAmt.toString(),
                                      outputCount: 1,
                                      omitNf1: false,
                                      unwrapWsol: activeMintStr === WSOL_MINT && unwrapWsol,
                                      missingAtaCount: effectiveRelayedMissingAta,
                                      ...(pinned ? { relayerPubkey: pinned } : {}),
                                    })
                                  }
                                : undefined,
                              runAction: (freshNotes) =>
                                handleTransactAction('withdraw', { overrideNotes: freshNotes, allowWhileBusy: true }),
                            })
                          } else {
                            void handleTransactAction('withdraw')
                          }
                        }}
                      >
                        {busy ? <Loader2 size={15} className="spin" /> : needsBatchConsolidation ? <Layers size={15} /> : <ArrowUpFromLine size={15} />}
                        {needsBatchConsolidation
                          ? `Consolidate & withdraw ${activeMintMeta.symbol}`
                          : `Withdraw ${activeMintMeta.symbol}`}
                      </button>
                    </>
                  )}
                </>
              )}

              {tab === 'defi' && isWatchOnly && (
                <div className="lv-notice-bar" role="status">
                  <Eye size={15} style={{ flexShrink: 0, color: 'var(--vault)' }} />
                  <span style={{ flex: 1, fontSize: '13px' }}>
                    <span className="lv-strong">Watch-only vault (Mode 2 Full Viewing Key):</span>{' '}
                    this key can inspect incoming/outgoing notes, balances, and encrypted payment
                    memos, but holds zero spend authority. Lock the vault and unlock with your
                    Solana wallet or recovery seed to execute private DeFi.
                  </span>
                  <button
                    type="button"
                    className="lv-mini-btn"
                    onClick={() => setTab('compliance')}
                  >
                    Open Proofs
                  </button>
                </div>
              )}

              {tab === 'defi' && !isWatchOnly && (
                <div className={lensStyles.defiStack}>
                  {cluster !== 'mainnet' && (
                    <div className="lv-notice-bar is-warn">
                      <AlertCircle size={14} />
                      <span style={{ flex: 1 }}>
                        Live Kamino Lending, Kamino Yield Vaults, JitoSOL staking, and JLP perps LP run on Mainnet. Switch to Mainnet to execute atomic shielded DeFi.
                      </span>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || connecting}
                        onClick={() => handleClusterSwitch('mainnet')}
                      >
                        Switch to Mainnet
                      </button>
                    </div>
                  )}

                  <div className={lensStyles.defiCard}>
                    <div className={lensStyles.defiCardHead}>
                      <div>
                        <span className="lv-label">1-transaction private DeFi</span>
                        <h4 className={lensStyles.defiCardTitle}>
                          {kaminoAction.startsWith('klend_')
                            ? 'Kamino Lending · Main Market USDC'
                            : 'Kamino Yield Vault · Prime USDC'}
                        </h4>
                      </div>
                      <span className={lensStyles.defiMetaPill}>
                        {kaminoQuoteMatches && kaminoQuote?.apyPct !== null && kaminoQuote?.apyPct !== undefined
                          ? `${kaminoQuote.apyPct.toFixed(2)}% live APY`
                          : 'Live Mainnet CPI'}
                        {kaminoQuoteMatches && kaminoQuote?.tvlUsd && kaminoQuote.tvlUsd >= 10_000
                          ? ` · $${kaminoQuote.tvlUsd >= 1_000_000 ? `${(kaminoQuote.tvlUsd / 1_000_000).toFixed(1)}M` : kaminoQuote.tvlUsd.toLocaleString()}`
                          : ' · Mainnet verified'}
                      </span>
                    </div>

                    <div className={lensStyles.defiActionGrid}>
                      {(
                        [
                          ['klend_supply', 'Kamino Lending · Supply', 'USDC -> cUSDC'],
                          ['klend_redeem', 'Kamino Lending · Redeem', 'cUSDC -> USDC'],
                          ['kvault_deposit', 'Kamino Vault · Deposit', 'USDC -> kPrimeUSDC'],
                          ['kvault_withdraw', 'Kamino Vault · Withdraw', 'kPrimeUSDC -> USDC'],
                        ] as const
                      ).map(([actId, title, pair]) => (
                        <button
                          key={actId}
                          type="button"
                          aria-pressed={kaminoAction === actId}
                          className={lensStyles.defiActionBtn}
                          onClick={() => {
                            maxKaminoSeqRef.current += 1
                            setQuotingMaxKamino(false)
                            setKaminoAction(actId)
                            setKaminoAmount('')
                            setKaminoQuote(null)
                            setKaminoQuoteError(null)
                            setKaminoFeePreview(null)
                            setErrorMsg(null)
                          }}
                        >
                          <span className={lensStyles.defiActionLabel}>{title}</span>
                          <span className={lensStyles.defiActionPair}>{pair}</span>
                        </button>
                      ))}
                    </div>

                    <div className="lv-field-block">
                      <div className="lv-receipt-head">
                        <label htmlFor="lv-kamino-amount" className="lv-label">
                          Amount ({getTokenMeta(kaminoInMint).symbol} shielded)
                        </label>
                        {kaminoNotes.length > 0 && (
                          <button
                            type="button"
                            className="lv-inline-link mono"
                            disabled={quotingMaxKamino}
                            onClick={() => void handleClickMaxKamino()}
                          >
                            {quotingMaxKamino
                              ? 'Quoting max…'
                              : `Max (${formatUnits(kaminoNotes.length > 2 ? kaminoTotal : kaminoMaxPair, 6)} ${getTokenMeta(kaminoInMint).symbol})`}
                          </button>
                        )}
                      </div>
                      <input
                        id="lv-kamino-amount"
                        name="kaminoAmount"
                        type="text"
                        inputMode="decimal"
                        className="lv-input lv-amount-big mono"
                        value={kaminoAmount}
                        onChange={(e) => {
                          maxKaminoSeqRef.current += 1
                          setQuotingMaxKamino(false)
                          setKaminoAmount(e.target.value)
                        }}
                        placeholder={kaminoAction.endsWith('supply') || kaminoAction.endsWith('deposit') ? 'e.g. 1.00' : 'e.g. 0.80'}
                      />
                    </div>

                    <div className="lv-quote-card">
                      <div className="lv-quote-head">
                        <span>
                          Live {kaminoQuote?.protocolName ?? 'Kamino'} rate
                          {kaminoQuote?.useDisinvestWithdraw ? ' · auto-disinvest from reserve' : ''}
                        </span>
                        {kaminoQuoteLoading && <Loader2 size={13} className="spin" />}
                      </div>
                      {kaminoQuote && kaminoQuoteMatches ? (() => {
                        const expectedBig = parseBigIntSafe(kaminoQuote.expectedOut) ?? 0n
                        const grossMin = (expectedBig * 9_850n) / 10_000n
                        const outFee =
                          useRelayer &&
                          activeKaminoFeePreview &&
                          activeKaminoFeePreview.feeOnOutput &&
                          activeKaminoFeePreview.relayerFee > 0n
                            ? activeKaminoFeePreview.relayerFee
                            : 0n
                        const netMin = grossMin > outFee ? grossMin - outFee : 0n
                        return (
                          <>
                            <div className="lv-quote-pair">
                              <div>
                                <span>Estimated shielded output</span>
                                <span className="lv-quote-val is-pine mono">
                                  {kaminoAmount.trim()
                                    ? `${formatUnits(expectedBig, 6)} ${kaminoQuote.outSymbol}`
                                    : `1 ${kaminoQuote.inSymbol} ≈ ${kaminoQuote.rate.toFixed(6)} ${kaminoQuote.outSymbol}`}
                                </span>
                              </div>
                              <div>
                                <span>
                                  {outFee > 0n
                                    ? 'Minimum net guaranteed (after 1.50% & fee)'
                                    : 'Minimum guaranteed (1.50% floor)'}
                                </span>
                                <span className="lv-quote-val mono">
                                  {kaminoAmount.trim()
                                    ? `${formatUnits(netMin, 6)} ${kaminoQuote.outSymbol}`
                                    : `${formatUnits(grossMin, 6)} ${kaminoQuote.outSymbol} / 1`}
                                </span>
                              </div>
                            </div>
                            {useRelayer && kaminoAmount.trim() && (
                              <p className="lv-quote-loading mono">
                                {activeKaminoFeePreview
                                  ? activeKaminoFeePreview.relayerFee > 0n
                                    ? `Gateway fee (${activeKaminoFeePreview.feeOnOutput ? 'from received USDC' : 'from input USDC'}): ${formatUnits(activeKaminoFeePreview.relayerFee, 6)} USDC`
                                    : 'Gateway fee: 0 (sponsored micro-tx)'
                                  : 'Gateway fee quoted automatically on submit.'}
                              </p>
                            )}
                          </>
                        )
                      })() : (
                        <p className="lv-quote-loading">
                          {kaminoQuoteError ?? (cluster !== 'mainnet' ? 'Switch to Mainnet for live Kamino rates.' : 'Loading live on-chain Kamino rate…')}
                        </p>
                      )}
                    </div>

                    {kaminoNotes.length === 0 && cluster === 'mainnet' && (
                      <div className="lv-notice-bar is-warn">
                        <AlertCircle size={14} />
                        <span style={{ flex: 1 }}>
                          You have 0 shielded {getTokenMeta(kaminoInMint).symbol}. Shield {getTokenMeta(kaminoInMint).symbol} (or swap into it) to execute this position privately.
                        </span>
                        <button
                          type="button"
                          className="lv-mini-btn"
                          onClick={() => {
                            if (kaminoInMint === USDC_MAINNET_MINT) {
                              setTab('deposit')
                            } else {
                              maxKaminoSeqRef.current += 1
                              setQuotingMaxKamino(false)
                              setKaminoAction(kaminoAction === 'klend_redeem' ? 'klend_supply' : 'kvault_deposit')
                              setKaminoAmount('')
                              setKaminoQuote(null)
                              setKaminoQuoteError(null)
                              setKaminoFeePreview(null)
                              setErrorMsg(null)
                            }
                          }}
                        >
                          {kaminoInMint === USDC_MAINNET_MINT ? 'Shield USDC' : 'Supply first'}
                        </button>
                      </div>
                    )}

                    {needsKaminoBatchConsolidation && (
                      <div className="lv-notice-bar is-warn">
                        <AlertCircle size={14} />
                        <span style={{ flex: 1 }}>
                          This amount spans {kaminoNotes.length} shielded {getTokenMeta(kaminoInMint).symbol} notes (largest 2-note spend is{' '}
                          {formatUnits(kaminoMaxPair, 6)} of {formatUnits(kaminoTotal, 6)} {getTokenMeta(kaminoInMint).symbol}). Submitting below automatically batch-consolidates your notes first, then executes Kamino DeFi.
                        </span>
                      </div>
                    )}

                    <button
                      type="button"
                      className="btn-primary lv-submit-btn"
                      disabled={
                        busy ||
                        poolSoftOrHardPaused ||
                        isWatchOnly ||
                        cluster !== 'mainnet' ||
                        kaminoNotes.length === 0 ||
                        !kaminoAmount.trim() ||
                        rootHistoryMigrationInProgress
                      }
                      onClick={() => {
                        if (needsKaminoBatchConsolidation) {
                          const reqAmt =
                            (parseUnits(kaminoAmount, 6) ?? 0n) +
                            (useRelayer && activeKaminoFeePreview && !activeKaminoFeePreview.feeOnOutput
                              ? activeKaminoFeePreview.relayerFee
                              : 0n)
                          void handleAutoConsolidateAndRun({
                            mintStr: kaminoInMint,
                            targetAmount: reqAmt,
                            initialNotes: kaminoNotes,
                            actionLabel: 'executing Kamino DeFi',
                            runAction: (freshNotes) =>
                              handleKaminoDefiExec({ overrideNotes: freshNotes, allowWhileBusy: true }),
                          })
                        } else {
                          void handleKaminoDefiExec()
                        }
                      }}
                    >
                      {busy ? <Loader2 size={15} className="spin" /> : needsKaminoBatchConsolidation ? <Layers size={15} /> : <Landmark size={15} />}
                      {needsKaminoBatchConsolidation
                        ? `Consolidate & execute ${kaminoAction.startsWith('klend_') ? 'Kamino Lending' : 'Kamino Vault'}`
                        : kaminoAction === 'klend_supply'
                          ? 'Supply USDC -> shielded cUSDC (Kamino Lending)'
                          : kaminoAction === 'klend_redeem'
                            ? 'Redeem cUSDC -> shielded USDC (Kamino Lending)'
                            : kaminoAction === 'kvault_deposit'
                              ? 'Deposit USDC -> shielded kPrimeUSDC (Kamino Vault)'
                              : 'Withdraw kPrimeUSDC -> shielded USDC (Kamino Vault)'}
                    </button>
                  </div>

                  <div className={lensStyles.defiCard}>
                    <span className="lv-label">Liquid staking &amp; perps LP (atomic Tag 6)</span>
                    <div className={lensStyles.defiQuickGrid}>
                      <button
                        type="button"
                        className={lensStyles.defiQuickBtn}
                        disabled={isWatchOnly}
                        onClick={() => {
                          setSelectedMintStr(WSOL_MINT)
                          setSwapOutMint(JITOSOL_MAINNET_MINT)
                          setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                          setTab('swap')
                        }}
                      >
                        <span>Stake SOL -&gt; JitoSOL</span>
                        <span>Hold staking yield privately in Pool #0</span>
                      </button>
                      <button
                        type="button"
                        className={lensStyles.defiQuickBtn}
                        disabled={isWatchOnly}
                        onClick={() => {
                          setSelectedMintStr(USDC_MAINNET_MINT)
                          setSwapOutMint(JLP_MAINNET_MINT)
                          setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                          setTab('swap')
                        }}
                      >
                        <span>Enter Perps LP: USDC -&gt; JLP</span>
                        <span>Acquire Jupiter Perps LP via shared escrow</span>
                      </button>
                    </div>
                  </div>

                  {defiSession && (
                    <div className={lensStyles.defiCard}>
                      <div className={lensStyles.defiCardHead}>
                        <div>
                          <span className="lv-label">Stateful borrow, perps &amp; CLMM</span>
                          <h4 className={lensStyles.defiCardTitle}>
                            Deterministic Session Wallet <span>B<sub>{sessionIndex}</sub></span>
                          </h4>
                        </div>
                        <div className="lv-priority-btns">
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => updateSessionIndex((i) => Math.max(0, i - 1))}
                          >
                            −
                          </button>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => updateSessionIndex((i) => i + 1)}
                          >
                            +
                          </button>
                        </div>
                      </div>
                      <p className="lv-quote-loading">
                        For stateful Solana protocols that require a persistent public position PDA (borrowing, perp margin, CLMM ranges), fund <span>B<sub>{sessionIndex}</sub></span> via relayed Withdraw with zero on-chain signer link to {connected?.name ? `your ${connected.name} wallet` : 'your public wallet'}, then sweep back cleanly when closed.
                      </p>
                      {mainnetEphemeralGateActive ? (
                        <div className="lv-addr-row">
                          <code className="mono">Save backup to unlock Mainnet session wallet</code>
                          <button
                            type="button"
                            className="lv-copy-chip"
                            onClick={() => {
                              setTab('deposit')
                              requestAnimationFrame(() => {
                                const el = document.getElementById('mainnet-backup-gate')
                                el?.scrollIntoView({ behavior: 'smooth', block: 'center' })
                                el?.focus({ preventScroll: true })
                              })
                            }}
                          >
                            <Lock size={12} /> Unlock on Deposit tab
                          </button>
                        </div>
                      ) : (
                        <>
                      <div className="lv-addr-row">
                        <code className="mono">{defiSession.pubkeyBase58}</code>
                        <button
                          type="button"
                          className="lv-copy-chip"
                          onClick={() => copyText('sessionDefi', defiSession.pubkeyBase58)}
                        >
                          {copiedField === 'sessionDefi' ? <Check size={12} /> : <Copy size={12} />}
                          {copiedField === 'sessionDefi' ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap', marginTop: '6px' }}>
                        <span className="mono" style={{ fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                          Session B<sub>{sessionIndex}</sub> balance:{' '}
                          {sessionBalanceLamports === null
                            ? 'Not checked yet'
                            : `${formatUnits(sessionBalanceLamports, 9)} SOL`}
                        </span>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            disabled={loadingSessionBal}
                            onClick={() => void handleRefreshSessionBalance()}
                          >
                            <RefreshCw size={12} className={loadingSessionBal ? 'spin' : ''} />
                            {loadingSessionBal ? 'Checking…' : 'Check balance'}
                          </button>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => {
                              if (showSessionSecret) {
                                setShowSessionSecret(false)
                                setRevealedSessionKeyBase58(null)
                              } else {
                                const b58 = buildSessionSecretKeyBase58()
                                if (b58) {
                                  setRevealedSessionKeyBase58(b58)
                                  setShowSessionSecret(true)
                                }
                              }
                            }}
                          >
                            {showSessionSecret ? <EyeOff size={12} /> : <Eye size={12} />}
                            {showSessionSecret ? 'Hide secret key' : 'Export keypair'}
                          </button>
                        </div>
                      </div>
                        </>
                      )}
                      {showSessionSecret && revealedSessionKeyBase58 && (
                        <div
                          style={{
                            marginTop: '8px',
                            padding: '8px 10px',
                            borderRadius: '8px',
                            border: '1px solid rgba(180, 115, 0, 0.35)',
                            background: 'rgba(245, 190, 50, 0.08)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '6px',
                          }}
                        >
                          <span style={{ fontSize: '12px', color: '#8a5a00' }}>
                            Session B<sub>{sessionIndex}</sub> 64-byte Solana secret key (import into Phantom/Backpack for Drift or Kamino Borrow; never share):
                          </span>
                          <div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexWrap: 'wrap' }}>
                            <code className="mono" style={{ fontSize: '11.5px', wordBreak: 'break-all', flex: 1 }}>
                              {revealedSessionKeyBase58}
                            </code>
                            <button
                              type="button"
                              className="lv-mini-btn"
                              onClick={() => copyText('sessionSecret', revealedSessionKeyBase58)}
                            >
                              {copiedField === 'sessionSecret' ? <Check size={12} /> : <Copy size={12} />}
                              {copiedField === 'sessionSecret' ? 'Copied' : 'Copy key'}
                            </button>
                          </div>
                        </div>
                      )}
                      {!mainnetEphemeralGateActive && (
                      <div className="lv-receipt-actions">
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => {
                            setWithdrawRecipient(defiSession.pubkeyBase58)
                            setTab('withdraw')
                          }}
                        >
                          <ArrowUpFromLine size={14} /> <span>Fund B<sub>{sessionIndex}</sub> via relayed Withdraw</span>
                        </button>
                        <button
                          type="button"
                          className="lv-mini-btn is-active"
                          disabled={busy || poolSoftOrHardPaused || sweepingSession || isWatchOnly}
                          onClick={() => void handleSweepSessionToPool()}
                        >
                          {sweepingSession ? <Loader2 size={13} className="spin" /> : <ArrowDownToLine size={13} />}
                          {sweepingSession ? (
                            'Sweeping…'
                          ) : (
                            <span>
                              Sweep B<sub>{sessionIndex}</sub> to Pool #0 (0 dust)
                            </span>
                          )}
                        </button>
                        <a
                          href={solscanAddress(defiSession.pubkeyBase58, cluster)}
                          target="_blank"
                          rel="noreferrer"
                          className="lv-ledger-ext mono"
                        >
                          <span>Inspect B<sub>{sessionIndex}</sub> on Solscan</span> <ArrowUpRight size={12} />
                        </a>
                      </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {tab !== 'compliance' && (
                <div className="lv-backup-box">
                  <button
                    type="button"
                    className="lv-inline-link"
                    style={{ justifyContent: 'space-between', width: '100%', textDecoration: 'none' }}
                    onClick={() => setShowAdvanced((v) => !v)}
                  >
                    <span className="lv-row-title">
                      <SlidersHorizontal size={13} /> Advanced protocol controls
                    </span>
                    {showAdvanced ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>

                  {showAdvanced && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', paddingTop: '6px' }}>
                      {tab === 'deposit' && depositSource === DEPOSIT_NATIVE_SOL && (
                        <label className="lv-checkbox-card">
                          <input
                            type="checkbox"
                            checked={feeFromAmount}
                            onChange={(e) => setFeeFromAmount(e.target.checked)}
                          />
                          <div>
                            <span className="lv-checkbox-title">Zero-dust sweep (DEPOSIT_FLAG_FEE_FROM_AMOUNT)</span>
                            <span>Deducts amortized page rent from the shielded SOL amount so ephemeral wallets sweep cleanly to 0 lamports.</span>
                          </div>
                        </label>
                      )}

                      {tab === 'withdraw' && activeMintStr === WSOL_MINT && (
                        <label className="lv-checkbox-card">
                          <input
                            type="checkbox"
                            checked={unwrapWsol}
                            onChange={(e) => {
                              maxWithdrawSeqRef.current += 1
                              setQuotingMaxWithdraw(false)
                              lastQuotedMaxWithdrawRef.current = null
                              setWithdrawFeePreview(null)
                              setUnwrapWsol(e.target.checked)
                            }}
                          />
                          <div>
                            <span className="lv-checkbox-title">Unwrap WSOL to native SOL atomically (WITHDRAW_FLAG_UNWRAP_WSOL)</span>
                            <span>Enabled by default via a 1-shot <code>audren_unwrap</code> PDA and works during operational soft pauses (halted only under cryptographic hard freeze). Uncheck to withdraw raw SPL WSOL.</span>
                          </div>
                        </label>
                      )}

                      {tab === 'swap' && (
                        <>
                          <div className="lv-field-block">
                            <label className="lv-label">Slippage tolerance (bps · 10..1500)</label>
                            <input
                              type="text"
                              inputMode="numeric"
                              className="lv-input mono"
                              value={swapSlippageInput}
                              onChange={(e) => {
                                const raw = e.target.value.replace(/[^\d]/g, '').slice(0, 4)
                                setSwapSlippageInput(raw)
                                if (raw.length > 0) {
                                  const n = Number(raw)
                                  if (n >= 10 && n <= 1500) {
                                    setSwapSlippageBps(n)
                                  }
                                }
                              }}
                              onBlur={() => {
                                const clamped = clampSlippageBps(Number(swapSlippageInput || swapSlippageBps))
                                setSwapSlippageBps(clamped)
                                setSwapSlippageInput(String(clamped))
                              }}
                            />
                          </div>
                          {useRelayer && (
                            <label className="lv-checkbox-card">
                              <input
                                type="checkbox"
                                checked={swapFeeOnOutput}
                                onChange={(e) => {
                                  maxSwapSeqRef.current += 1
                                  setQuotingMaxSwap(false)
                                  setSwapFeeOnOutput(e.target.checked)
                                }}
                              />
                              <div>
                                <span className="lv-checkbox-title">Pay gateway fee from swap output</span>
                                <span>Deducts the gateway fee automatically from the tokens you receive instead of your input balance.</span>
                              </div>
                            </label>
                          )}
                        </>
                      )}

                      {(tab === 'send' || tab === 'swap' || tab === 'withdraw' || tab === 'defi') && (
                        <>
                          {tab !== 'defi' && (
                            <div className="lv-field-block">
                              <label className="lv-label">UTXO note selection ({activeMintNotes.length} notes for {activeMintMeta.symbol})</label>
                              <select
                                className="lv-select mono"
                                value={manualNoteKey}
                                onChange={(e) => {
                                  maxSendSeqRef.current += 1
                                  maxWithdrawSeqRef.current += 1
                                  maxSwapSeqRef.current += 1
                                  setQuotingMaxSend(false)
                                  setQuotingMaxWithdraw(false)
                                  setQuotingMaxSwap(false)
                                  lastQuotedMaxWithdrawRef.current = null
                                  setMergeFeeApproval(null)
                                  setManualNoteKey(e.target.value)
                                  setSwapEscrowShard(pickRandomEscrowShard(NUM_ESCROW_SHARDS))
                                }}
                                disabled={activeMintNotes.length === 0}
                              >
                                <option value="">Automatic (opportunistic 2-note pairing)</option>
                                {activeMintNotes.map((n) => {
                                  const k = noteKey(n)
                                  return (
                                    <option key={k} value={k}>
                                      Lane #{n.laneId} · Leaf #{n.leafIndex.toString()} · {formatUnits(n.amount, activeMintDecimals)} {activeMintMeta.symbol}
                                    </option>
                                  )
                                })}
                              </select>
                              {activePlannedNotes && activePlannedNotes.length > 0 && (
                                <span className="lv-quote-loading mono">
                                  Planned inputs:{' '}
                                  {activePlannedNotes
                                    .map(
                                      (n) =>
                                        `Lane #${n.laneId} Leaf #${n.leafIndex.toString()} (${formatUnits(n.amount, activeMintDecimals)} ${activeMintMeta.symbol})`,
                                    )
                                    .join(' + ')}
                                  {stableLaneCounts
                                    ? activePlannedNotes.every((n) => isNoteEpochSettled(n, stableLaneCounts))
                                      ? ' · Witness root: stable epoch ring (ROOT_RING_EPOCH)'
                                      : ' · Witness root: fast slot ring (ROOT_RING_SLOT)'
                                    : ''}
                                </span>
                              )}
                            </div>
                          )}

                          {tab !== 'defi' && !isWatchOnly && activeMintNotes.length >= 2 && (
                            <div className="lv-receipt-actions">
                              <button
                                type="button"
                                className="lv-mini-btn"
                                disabled={busy || poolSoftOrHardPaused || isWatchOnly || rootHistoryMigrationInProgress}
                                onClick={() => handleBatchMergeNotes(activeMintStr)}
                              >
                                <Layers size={13} /> Consolidate up to 4 pairs ({activeMintNotes.length} {activeMintMeta.symbol} notes)
                              </button>
                            </div>
                          )}

                          <label className="lv-checkbox-card">
                            <input
                              type="checkbox"
                              checked={economyMode}
                              onChange={(e) => {
                                maxSendSeqRef.current += 1
                                maxWithdrawSeqRef.current += 1
                                maxSwapSeqRef.current += 1
                                setQuotingMaxSend(false)
                                setQuotingMaxWithdraw(false)
                                setQuotingMaxSwap(false)
                                lastQuotedMaxWithdrawRef.current = null
                                setWithdrawFeePreview(null)
                                setMergeFeeApproval(null)
                                setEconomyMode(e.target.checked)
                              }}
                            />
                            <div>
                              <span className="lv-checkbox-title">Economy mode (1 nullifier &amp; unpadded full-note exits)</span>
                              <span>
                                Saves ~0.00065 SOL in NullifierPDA rent (live SysvarRent) on 1-note spends and skips zero-value change padding on full-note exits. Tradeoff: observers can distinguish 1-note spends and full sweeps from 2-note partial spends.
                              </span>
                            </div>
                          </label>
                        </>
                      )}

                      <p className="lv-quote-loading mono">
                        Birthday slot: #{vaultBirthdaySlot.toString()} · Unspent notes: {unspentNotes.length} · Prover: Web Worker
                      </p>
                    </div>
                  )}
                </div>
              )}

              {tab === 'compliance' && (
                <>
                  <Mode3HoldingsPanel
                    key={`${cluster}-${keys.address}`}
                    cluster={cluster}
                    showProver={!isWatchOnly}
                    keys={keys}
                    unspentNotes={unspentNotes}
                    stableLaneCounts={stableLaneCounts ?? undefined}
                    getTokenMeta={getTokenMeta}
                    gatewayHoldingsPolicy={gatewayHoldingsPolicy}
                    onAttachGatewayProof={handleAttachGatewayHoldingsProof}
                    buildWitnesses={async (notesToProve) => {
                      const activeStore = store
                      if (!activeStore) {
                        throw new Error('Vault store is not initialized yet. Sync RPC and try again.')
                      }
                      const { history, snapshot, witnessFetcher } = await fetchRootSnapshotForNotes(
                        cluster,
                        notesToProve,
                      )
                      return buildLocalOrRpcWitnesses({
                        activeStore,
                        fetcher: witnessFetcher,
                        history,
                        snapshot,
                        inputNotes: notesToProve,
                      })
                    }}
                  />

                  <div className="lv-receipt-drawer">
                    <div className="lv-receipt-head">
                      <span className="lv-box-title">Single-Payment Receipt (Mode 1)</span>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={!complianceNote}
                        onClick={handleGenerateReceipt}
                      >
                        Export note proof
                      </button>
                    </div>
                    <p className="lv-receipt-copy">
                      Proves one payment&apos;s exact token and amount against its live Solana <code>SubtreePage</code> leaf (works for both unspent and spent historical notes) without revealing your private encrypted memo text (<code>payment_id</code>), viewing key, or any other note.
                    </p>
                    {allNotes.length > 0 && (
                      <select
                        className="lv-select mono"
                        value={complianceNote ? noteKey(complianceNote) : ''}
                        onChange={(e) => setComplianceNoteKey(e.target.value)}
                      >
                        {allNotes.map((n) => {
                          const mStr = base58Encode(n.mint)
                          const info = getTokenMeta(mStr)
                          const k = noteKey(n)
                          const memoStr = formatPaymentId(n.paymentId)
                          return (
                            <option key={k} value={k}>
                              Lane #{n.laneId} · Leaf #{n.leafIndex.toString()} · {formatMintBalance(n.amount, info)}
                              {memoStr ? ` · Memo: ${memoStr}` : ''}
                              {n.spent ? ' [Spent]' : ''}
                            </option>
                          )
                        })}
                      </select>
                    )}
                    <textarea
                      className="lv-input mono"
                      rows={5}
                      value={receiptJson}
                      onChange={(e) => {
                        verifyReceiptSeqRef.current += 1
                        setVerifyingReceipt(false)
                        setReceiptJson(e.target.value)
                        setReceiptVerdict(null)
                        setReceiptVerdictDetail(null)
                      }}
                      placeholder="Paste a SelectiveDisclosureProof JSON payload to verify on-chain…"
                    />
                    <div className="lv-receipt-actions">
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={verifyingReceipt || !receiptJson.trim()}
                        onClick={() => void handleVerifyReceipt()}
                      >
                        {verifyingReceipt ? <Loader2 size={13} className="spin" /> : <ShieldCheck size={13} />}
                        {verifyingReceipt ? 'Checking SubtreePage…' : `Verify on-chain (${cluster})`}
                      </button>
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={verifyingReceipt || !receiptJson.trim()}
                        onClick={handleTamperReceiptOneUnit}
                      >
                        <ShieldAlert size={13} /> Test +1 unit tamper
                      </button>
                      {receiptVerdict && (
                        <span className={`lv-receipt-verdict ${receiptVerdict === 'valid' ? 'is-valid' : 'is-forged'}`}>
                          {receiptVerdict === 'valid'
                            ? `Valid · ${receiptVerdictDetail ?? 'On-chain leaf verified'}`
                            : `Invalid · ${receiptVerdictDetail ?? 'Commitment mismatch'}`}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="lv-backup-box">
                    <div className="lv-receipt-head">
                      <span className="lv-box-title">Mode 2 · Read-only FullViewingKey</span>
                      <div style={{ display: 'flex', gap: '6px' }}>
                        {fvkExport && (
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => copyText('fvk', fvkExport)}
                          >
                            {copiedField === 'fvk' ? <Check size={12} /> : <Copy size={12} />}
                            {copiedField === 'fvk' ? 'Copied FVK' : 'Copy FVK'}
                          </button>
                        )}
                        <button type="button" className="lv-mini-btn" onClick={() => setShowFvk((v) => !v)}>
                          {showFvk ? 'Hide FVK' : 'Reveal FVK'}
                        </button>
                      </div>
                    </div>
                    <p>
                      Grants read-only visibility into incoming payments, encrypted <code>payment_id</code> invoice memos, and outgoing spends for merchant checkout, payroll, or treasury accounting with zero spend authority.
                    </p>
                    {showFvk && fvkExport && (
                      <pre className="mono" style={{ fontSize: '13px', overflowX: 'auto' }}>
                        {fvkExport}
                      </pre>
                    )}
                  </div>

                  <div className="lv-backup-box">
                    <span className="lv-box-title">Encrypted vault backup (PBKDF2-SHA256 + AES-256-GCM)</span>
                    <p>
                      Export or restore your Audren master seed with its recorded birthday slot (#{vaultBirthdaySlot.toString()}). Local IndexedDB cache can also be cleared anytime.
                    </p>
                    {seedBytes && (unlockSource === 'local' || unlockSource === 'backup') && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginBottom: '10px' }}>
                        <div className="lv-backup-row">
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => setShowBackupRawSeed((v) => !v)}
                          >
                            {showBackupRawSeed ? <EyeOff size={13} /> : <Eye size={13} />}
                            {showBackupRawSeed ? 'Hide 64-hex seed' : 'Reveal 64-hex recovery seed'}
                          </button>
                          <button
                            type="button"
                            className="lv-mini-btn"
                            onClick={() => copyText('backupRawSeed', toHex(seedBytes))}
                          >
                            {copiedField === 'backupRawSeed' ? <Check size={13} /> : <Copy size={13} />}
                            {copiedField === 'backupRawSeed' ? 'Seed copied' : 'Copy 64-hex seed'}
                          </button>
                        </div>
                        {showBackupRawSeed && (
                          <code className="mono" style={{ wordBreak: 'break-all', fontSize: '13px' }}>
                            {toHex(seedBytes)}
                          </code>
                        )}
                      </div>
                    )}
                    <form className="lv-backup-row" onSubmit={(e) => e.preventDefault()}>
                      <input
                        id="lv-unlocked-backup-passphrase"
                        name="backupPassphraseUnlocked"
                        aria-label="Backup passphrase"
                        autoComplete="off"
                        type="password"
                        className="lv-input"
                        value={backupPassphrase}
                        onChange={(e) => setBackupPassphrase(e.target.value)}
                        placeholder="Passphrase (min 8 chars)"
                      />
                      {!isWatchOnly && seedBytes && (
                        <input
                          id="lv-unlocked-backup-passphrase-confirm"
                          name="backupPassphraseUnlockedConfirm"
                          aria-label="Confirm backup passphrase"
                          autoComplete="off"
                          type="password"
                          className="lv-input"
                          value={backupPassphraseConfirm}
                          onChange={(e) => setBackupPassphraseConfirm(e.target.value)}
                          placeholder="Confirm passphrase (for export)"
                        />
                      )}
                      <input
                        id="lv-unlocked-birthday-slot"
                        name="restoreBirthdaySlotUnlocked"
                        aria-label="Restore birthday slot (optional)"
                        type="text"
                        inputMode="numeric"
                        className="lv-input mono"
                        value={restoreBirthdayInput}
                        onChange={(e) => setRestoreBirthdayInput(e.target.value)}
                        placeholder="Birthday slot (optional)"
                      />
                      {!isWatchOnly && seedBytes && (
                        <button
                          type="button"
                          className="lv-mini-btn"
                          disabled={
                            busy ||
                            exportingBackup ||
                            syncing ||
                            connecting ||
                            backupPassphrase.length < 8 ||
                            backupPassphrase !== backupPassphraseConfirm
                          }
                          onClick={handleExportBackup}
                        >
                          <Download size={13} /> Export
                        </button>
                      )}
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={busy || connecting || backupPassphrase.length < 8}
                        onClick={() => fileInputRef.current?.click()}
                      >
                        <Upload size={13} /> Restore
                      </button>
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept="application/json"
                        style={{ display: 'none' }}
                        onChange={(e) => {
                          const f = e.target.files?.[0]
                          e.target.value = ''
                          if (f) void handleImportBackup(f)
                        }}
                      />
                      <button
                        type="button"
                        className="lv-mini-btn"
                        disabled={syncing || busy || connecting}
                        onClick={async () => {
                          const targetCluster = cluster
                          const startVaultEpoch = vaultEpochRef.current
                          await clearEncryptedCompactStore(keys.spendPkBytes, targetCluster, 0, walletScope)
                          if (vaultEpochRef.current !== startVaultEpoch || clusterRef.current !== targetCluster) {
                            return
                          }
                          setStore(null)
                          setMintMetaHydratedScope(null)
                          setTokenMeta(INITIAL_TOKEN_META)
                          tokenMetaRef.current = INITIAL_TOKEN_META
                          setUnspentNotes([])
                          setAllNotes([])
                          setSyncError(null)
                          setBackupStatus('Cleared local cache; rescanning from birthday slot...')
                          void syncVault(keys, targetCluster, null, walletScope, {
                            birthdaySlot: subaccountIndex === 0 ? birthdayByCluster[targetCluster] : 0n,
                            resetStore: true,
                            source: unlockSourceRef.current,
                          })
                        }}
                      >
                        Clear cache
                      </button>
                    </form>
                    {backupPassphraseConfirm.length > 0 && backupPassphrase !== backupPassphraseConfirm && (
                      <p className="lv-backup-status" style={{ color: 'var(--vermilion)' }}>
                        Passphrases do not match.
                      </p>
                    )}
                    {backupStatus && <p className="lv-backup-status mono">{backupStatus}</p>}
                  </div>
                </>
              )}

              {syncError && (
                <div className="lv-error-bar" style={{ alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                  <AlertCircle size={14} />
                  <span style={{ flex: 1 }}>RPC sync failed: {syncError}</span>
                  <button
                    type="button"
                    className="lv-mini-btn"
                    disabled={syncing || busy || connecting}
                    onClick={async () => {
                      const targetCluster = cluster
                      const startVaultEpoch = vaultEpochRef.current
                      await clearEncryptedCompactStore(keys.spendPkBytes, targetCluster, 0, walletScope)
                      if (vaultEpochRef.current !== startVaultEpoch || clusterRef.current !== targetCluster) {
                        return
                      }
                      setStore(null)
                      setMintMetaHydratedScope(null)
                      setTokenMeta(INITIAL_TOKEN_META)
                      tokenMetaRef.current = INITIAL_TOKEN_META
                      setUnspentNotes([])
                      setAllNotes([])
                      setSyncError(null)
                      void syncVault(keys, targetCluster, null, walletScope, {
                        birthdaySlot: subaccountIndex === 0 ? birthdayByCluster[targetCluster] : 0n,
                        resetStore: true,
                        source: unlockSourceRef.current,
                      })
                    }}
                  >
                    <RefreshCw size={12} /> Reset &amp; rescan
                  </button>
                </div>
              )}

              {statusMsg && !errorMsg && (
                <div className="lv-notice-bar">
                  <ShieldCheck size={14} />
                  <span style={{ flex: 1 }}>{statusMsg}</span>
                </div>
              )}

              {errorMsg && (
                <div className="lv-error-bar">
                  <AlertCircle size={14} />
                  <span>{errorMsg}</span>
                </div>
              )}

              {lastReceipt && (
                <LiveReceiptStoryboard
                  receipt={lastReceipt}
                  onOpenReceiptsTab={() => setTab('compliance')}
                  onSwitchToChainLens={() => setPerspectiveLens('chain')}
                  onDismiss={() => setLastReceipt(null)}
                />
              )}
            </div>
          </section>
          </div>
        </>
      )}

      <div className="lv-notice-bar is-warn">
        <AlertCircle size={15} />
        <span style={{ flex: 1 }}>
          <span className="lv-strong">Audren (Program {AUDREN.deployedReleaseTag} · SDK v{AUDREN.publishedSdkVersion} on {cluster}):</span> 192 B BN254 Groth16 global 4-ary MASP (17,861 R1CS) ·
          Hermez Perpetual Powers of Tau (54 contributions + beacon) + 2-contribution release-environment Phase-2 ceremony (<code>{shortHash(AUDREN.pkCompressedSha256, 8, 6)}</code>) ·
          Pre-audit release with active program upgrade authority · Program ID:{' '}
          <a href={solscanAddress(AUDREN.programId, cluster)} target="_blank" rel="noreferrer" className="mono" style={{ textDecoration: 'underline' }}>
            {shortHash(AUDREN.programId, 8, 6)}
          </a>
        </span>
      </div>
    </div>
  )
}
