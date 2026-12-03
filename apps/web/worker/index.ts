import { ed25519 } from '@noble/curves/ed25519.js'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_PROGRAM_ID,
  AudrenSwapRouter,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  DEPOSIT_FLAG_NATIVE_SOL,
  EPOCH_RING_LEN,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_PAGE_LEN,
  SUBTREE_LEAVES,
  SUBTREE_PAGE_LEN,
  SYSTEM_PROGRAM_ID,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  OPEN_PAGE_WIRE_LEN,
  TAG_OPEN_PAGE,
  TAG_TRANSACT,
  TOKEN_2022_PROGRAM_ID,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  audrenInstructionToSolana,
  base58Decode,
  base58Encode,
  buildCreateAtaIdempotentInstruction,
  buildDepositInstruction,
  buildOpenPageInstruction,
  bytesEqual,
  compileV1Message,
  computeNoteCommitment,
  computePageRollovers,
  computeToken2022NetAmount,
  decodeAudrenProgramError,
  decodeGlobalRootHistory,
  decodeLaneHeader,
  decodePoolState,
  decodeSubtreePage,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveLanePdaSync,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  encodePaymentId,
  deriveStealthOwner,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveVaultAuthPdaSync,
  discoverIntermediateEscrowAtas,
  encryptNoteMemo,
  frFromBeBytesStrict,
  frToBeBytes,
  fromBase64,
  parseAudrenAddress,
  parseToken2022TransferFeeConfig,
  pickRandomLaneId,
  planAutoOpenPages,
  recommendedDepositCuLimit,
  recommendedTransactCuLimit,
  serializeV1Transaction,
  toBase64,
  toHex,
  type AudrenInstruction,
  type SwapAggregatorSelection,
  type V1Instruction,
} from '../lib/audren-crypto'
import {
  DISC_KLEND_REFRESH_RESERVE,
  KLEND_CUSDC_MINT,
  KLEND_MAIN_MARKET,
  KLEND_PROGRAM_ID,
  KLEND_USDC_RESERVE,
  KVAULT_PRIME_USDC_SHARES_MINT,
  KVAULT_PRIME_USDC_STATE,
  USDC_MAINNET_MINT,
} from '../lib/kamino-defi'
import { getPool0LookupTable } from '../lib/protocol'

interface ServiceBinding {
  fetch(input: Request | URL | string, init?: RequestInit): Promise<Response>
}

interface R2ObjectBodyLike {
  text(): Promise<string>
}

interface R2BucketLike {
  get(key: string): Promise<R2ObjectBodyLike | null>
}

interface Env {
  ASSETS: ServiceBinding
  GATEWAY?: ServiceBinding
  TOKEN_GATEWAY_ORIGIN?: string
  CANONICAL_HOST?: string
  DEVNET_RPC_URL?: string
  DEVNET_RPC_FALLBACK_URL?: string
  DEVNET_DEMO_SECRET_B64?: string
  MAINNET_RPC_URL?: string
  MAINNET_RPC_FALLBACK_URL?: string
  JUPITER_API_URL?: string
  JUPITER_API_KEY?: string
  DFLOW_API_URL?: string
  DFLOW_API_KEY?: string
  OKX_API_URL?: string
  OKX_API_KEY?: string
  OKX_SECRET_KEY?: string
  OKX_PASSPHRASE?: string
  TITAN_API_URL?: string
  TITAN_API_KEY?: string
  BEDROCK_API_URL?: string
  BEDROCK_API_KEY?: string
  BEDROCK_SIGNING_KEY?: string
  ORDER_OS_SIGNING_KEY?: string
  BEDROCK_JWT_KID?: string
  BEDROCK_JWT_ISS?: string
  BEDROCK_JWT_AUD?: string
  BEDROCK_JWT_SUB?: string
  BLOXROUTE_API_URL?: string
  BLOXROUTE_AUTH_HEADER?: string
  BLOXROUTE_API_KEY?: string
  ENABLED_AGGREGATORS?: string
  DEFAULT_AGGREGATOR?: string
  AUDITED_SWAP_ROUTER_PROGRAMS?: string
  SCREENING_ENABLED?: string
  SCREENING_LIST_URL?: string
  SCREENING_SIGNING_PUBKEY_HEX?: string
  SCREENING_MAX_AGE_SEC?: string
  SCREENING_BUCKET?: R2BucketLike
}

type Cluster = 'mainnet' | 'devnet'

const DEFAULT_GATEWAY_ORIGIN = 'https://gateway.internal'
const MAX_DEMO_DEPOSIT_LAMPORTS = 5_000_000n
const MIN_DEMO_DEPOSIT_LAMPORTS = 100_000n
const DEVNET_DAILY_FAUCET_MAX_LAMPORTS = 250_000_000n
const DEVNET_DAILY_FAUCET_MAX_REQUESTS = 100
const U64_MAX = 0xffff_ffff_ffff_ffffn
const LANE_RENT_VAULT_RESERVE_FLOOR = 1_002_240n
const PAGE_RENT_FALLBACK_BY_KIND: Record<number, bigint> = {
  [OPEN_PAGE_KIND_SUBTREE]: 58_352_640n,
  [OPEN_PAGE_KIND_SUBROOT]: 68_152_320n,
  [OPEN_PAGE_KIND_MEMO]: 72_161_280n,
  [OPEN_PAGE_KIND_NULLIFIER]: 68_152_320n,
}
const MAX_JSON_BODY_BYTES = 65_536
const RATE_WINDOW_SHORT_MS = 60 * 1000
const RATE_MAX_READ_PER_MIN = 120
const RATE_MAX_JUPITER_PER_MIN = 40
const RATE_MAX_RPC_SEND_PER_MIN = 30
const RATE_WINDOW_MS = 10 * 60 * 1000
const RATE_MAX_REQUESTS = 8
const RELAY_RATE_MAX = 8
const RATE_BUCKETS_SWEEP_THRESHOLD = 512
const RATE_BUCKETS_MAX_ENTRIES = 2_048

const COMPUTE_BUDGET_PROGRAM_ID = 'ComputeBudget111111111111111111111111111111'
/** Official Phantom / Blowfish Lighthouse read-only state assertion program on Solana. */
const LIGHTHOUSE_PROGRAM_ID = 'L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95'
const MAX_RPC_SEND_LIGHTHOUSE_IXS = 24
const RPC_SEND_ALLOWED_COMPANION_PROGRAMS = new Set<string>([
  AUDREN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  LIGHTHOUSE_PROGRAM_ID,
  KLEND_PROGRAM_ID,
])
const RPC_SEND_ALLOWED_AUDREN_TAGS = new Set<number>([
  TAG_OPEN_PAGE,
  TAG_DEPOSIT,
  TAG_TRANSACT,
  TAG_EXEC_VIA_ESCROW,
])

class TxConfirmationTimeoutError extends Error {
  readonly signature: string
  constructor(signature: string) {
    super('Transaction confirmation timed out')
    this.name = 'TxConfirmationTimeoutError'
    this.signature = signature
  }
}

class PayloadTooLargeError extends Error {
  readonly maxBytes: number
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes}-byte limit`)
    this.name = 'PayloadTooLargeError'
    this.maxBytes = maxBytes
  }
}

async function readJsonBodyBounded<T>(
  request: Request,
  maxBytes = MAX_JSON_BODY_BYTES,
): Promise<T | null> {
  const contentLength = request.headers.get('content-length')
  if (contentLength !== null) {
    const parsedLen = Number(contentLength)
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new PayloadTooLargeError(maxBytes)
    }
  }
  if (!request.body) return null
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined)
        throw new PayloadTooLargeError(maxBytes)
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if (total === 0) return null
  const buf = new Uint8Array(total)
  let off = 0
  for (const chunk of chunks) {
    buf.set(chunk, off)
    off += chunk.byteLength
  }
  try {
    return JSON.parse(new TextDecoder().decode(buf)) as T
  } catch {
    return null
  }
}

function decodePubkeyChecked(s: unknown): Uint8Array | null {
  if (typeof s !== 'string' || s.length < 32 || s.length > 44) return null
  try {
    const decoded = base58Decode(s)
    return decoded.byteLength === 32 ? decoded : null
  } catch {
    return null
  }
}

function isValidPubkeyStr(s: unknown): s is string {
  return decodePubkeyChecked(s) !== null
}

function readShortVec(bytes: Uint8Array, start: number): [number, number] {
  let len = 0
  let size = 0
  let off = start
  for (;;) {
    if (off >= bytes.byteLength || size >= 3) {
      throw new Error('Malformed compact-u16 in transaction')
    }
    const elem = bytes[off++]!
    if (size === 2 && (elem & 0xfc) !== 0) {
      throw new Error('Overflow in compact-u16')
    }
    len |= (elem & 0x7f) << (size * 7)
    size += 1
    if ((elem & 0x80) === 0) break
  }
  return [len, off]
}

interface ParsedWireInstruction {
  programId: string
  /** Raw account indices into the transaction's static + ALT loaded key list. */
  accountIndices: number[]
  /** Positional account keys (`null` indicates an unresolved v0 ALT-indexed account prior to lookup resolution). */
  accountKeys: Array<string | null>
  hasUnresolvedAltIndices: boolean
  data: Uint8Array
}

interface ParsedAddressTableLookup {
  tableAddress: string
  writableIndexes: number[]
  readonlyIndexes: number[]
}

interface ParsedWireTransaction {
  signers: string[]
  staticKeys: string[]
  writableAccountIndices: ReadonlySet<number>
  addressTableLookups: ParsedAddressTableLookup[]
  instructions: ParsedWireInstruction[]
}

/**
 * Decode a signed Solana legacy, v0 (`0x80`), or v1 (`0x81`) wire transaction and return
 * the static signer pubkeys plus the ordered list of top-level instructions.
 */
function extractTransactionDetails(wire: Uint8Array): ParsedWireTransaction {
  if (wire.byteLength < 42 || wire.byteLength > 4_096) {
    throw new Error(`Invalid transaction byte length (${wire.byteLength})`)
  }
  const instructions: ParsedWireInstruction[] = []

  // Solana Transaction v1 (SIMD-0385, `0x81`): messageBytes || signatures
  if (wire[0] === 0x81) {
    const numReqSigs = wire[1]!
    const numRoSigned = wire[2]!
    const numRoUnsigned = wire[3]!
    if (numReqSigs === 0 || numReqSigs > 64) {
      throw new Error('Invalid v1 transaction signature count')
    }
    const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength)
    const configMask = dv.getUint32(4, true)
    const numInstructions = wire[40]!
    const numAddresses = wire[41]!
    if (
      numInstructions === 0 ||
      numInstructions > 64 ||
      numAddresses === 0 ||
      numAddresses > 64 ||
      numRoSigned > numReqSigs ||
      numReqSigs + numRoUnsigned > numAddresses
    ) {
      throw new Error('Invalid v1 transaction header counts')
    }
    let off = 42
    if (off + numAddresses * 32 > wire.byteLength) {
      throw new Error('Truncated v1 account keys')
    }
    const keys: string[] = []
    for (let i = 0; i < numAddresses; i++) {
      keys.push(base58Encode(wire.subarray(off, off + 32)))
      off += 32
    }
    let mask = configMask >>> 0
    let configSlots = 0
    while (mask !== 0) {
      configSlots += mask & 1
      mask >>>= 1
    }
    off += configSlots * 4
    if (off + numInstructions * 4 > wire.byteLength) {
      throw new Error('Truncated v1 instruction headers')
    }
    const headers: Array<{ programId: string; numAccs: number; dataLen: number }> = []
    for (let i = 0; i < numInstructions; i++) {
      const programIdx = wire[off]!
      const numAccs = wire[off + 1]!
      const dataLen = dv.getUint16(off + 2, true)
      if (programIdx === 0 || programIdx >= numAddresses) {
        throw new Error('Invalid v1 instruction program index')
      }
      headers.push({ programId: keys[programIdx]!, numAccs, dataLen })
      off += 4
    }
    for (const h of headers) {
      if (off + h.numAccs + h.dataLen > wire.byteLength) {
        throw new Error('Truncated v1 instruction payload')
      }
      const accountIndices: number[] = []
      const accountKeys: string[] = []
      for (let a = 0; a < h.numAccs; a++) {
        const idx = wire[off + a]!
        if (idx >= numAddresses) {
          throw new Error('Invalid v1 instruction account index')
        }
        accountIndices.push(idx)
        accountKeys.push(keys[idx]!)
      }
      off += h.numAccs
      const data = wire.subarray(off, off + h.dataLen)
      off += h.dataLen
      instructions.push({
        programId: h.programId,
        accountIndices,
        accountKeys,
        hasUnresolvedAltIndices: false,
        data,
      })
    }
    if (off + numReqSigs * 64 !== wire.byteLength) {
      throw new Error('Malformed v1 transaction payload or signature length')
    }
    const writableAccountIndices = new Set<number>()
    const writableSignerEnd = numReqSigs - numRoSigned
    const writableNonSignerEnd = numAddresses - numRoUnsigned
    for (let i = 0; i < numAddresses; i++) {
      if (i < numReqSigs ? i < writableSignerEnd : i < writableNonSignerEnd) {
        writableAccountIndices.add(i)
      }
    }
    return {
      signers: keys.slice(0, numReqSigs),
      staticKeys: keys,
      writableAccountIndices,
      addressTableLookups: [],
      instructions,
    }
  }

  // Solana legacy or v0 (`0x80`) wire transaction: short_vec(sigs) || message
  if (wire.byteLength < 64 || wire.byteLength > 1_232) {
    throw new Error(`Invalid legacy/v0 transaction byte length (${wire.byteLength})`)
  }
  const [numSigs, afterSigsLen] = readShortVec(wire, 0)
  if (numSigs === 0 || numSigs > 64) {
    throw new Error('Invalid transaction signature count')
  }
  let off = afterSigsLen + numSigs * 64
  if (off >= wire.byteLength) {
    throw new Error('Truncated transaction signatures')
  }
  let isV0 = false
  if ((wire[off]! & 0x80) !== 0) {
    if (wire[off]! !== 0x80) {
      throw new Error(`Unsupported Solana transaction version (${wire[off]! & 0x7f})`)
    }
    isV0 = true
    off += 1
  }
  if (off + 3 > wire.byteLength) {
    throw new Error('Truncated message header')
  }
  const numReqSigs = wire[off]!
  const numRoSigned = wire[off + 1]!
  const numRoUnsigned = wire[off + 2]!
  if (numReqSigs !== numSigs) {
    throw new Error('Transaction signature count does not match message header')
  }
  off += 3
  const [numStaticKeys, afterKeysLen] = readShortVec(wire, off)
  off = afterKeysLen
  if (
    numStaticKeys === 0 ||
    numReqSigs > numStaticKeys ||
    numRoSigned > numReqSigs ||
    numReqSigs + numRoUnsigned > numStaticKeys ||
    off + numStaticKeys * 32 + 32 > wire.byteLength
  ) {
    throw new Error('Truncated transaction static account keys')
  }
  const staticKeys: string[] = []
  for (let i = 0; i < numStaticKeys; i++) {
    staticKeys.push(base58Encode(wire.subarray(off, off + 32)))
    off += 32
  }
  // Skip 32-byte recentBlockhash
  off += 32

  const [numIxs, afterIxLen] = readShortVec(wire, off)
  off = afterIxLen
  if (numIxs === 0 || numIxs > 64) {
    throw new Error('Invalid transaction instruction count')
  }
  for (let i = 0; i < numIxs; i++) {
    if (off >= wire.byteLength) throw new Error('Truncated transaction instruction')
    const programIdx = wire[off++]!
    if (programIdx >= numStaticKeys) {
      throw new Error('Invalid transaction instruction program index')
    }
    const programId = staticKeys[programIdx]!
    const [accLen, afterAccLen] = readShortVec(wire, off)
    if (afterAccLen + accLen > wire.byteLength) throw new Error('Truncated instruction account indices')
    const accountIndices: number[] = []
    const accountKeys: Array<string | null> = []
    let hasUnresolvedAltIndices = false
    for (let a = 0; a < accLen; a++) {
      const accIdx = wire[afterAccLen + a]!
      accountIndices.push(accIdx)
      if (accIdx < numStaticKeys) {
        accountKeys.push(staticKeys[accIdx]!)
      } else {
        accountKeys.push(null)
        hasUnresolvedAltIndices = true
      }
    }
    off = afterAccLen + accLen
    const [dataLen, afterDataLen] = readShortVec(wire, off)
    off = afterDataLen + dataLen
    if (off > wire.byteLength) throw new Error('Truncated instruction data')
    instructions.push({
      programId,
      accountIndices,
      accountKeys,
      hasUnresolvedAltIndices,
      data: wire.subarray(afterDataLen, off),
    })
  }

  const addressTableLookups: ParsedAddressTableLookup[] = []
  if (isV0) {
    const [numLookups, afterLookupsLen] = readShortVec(wire, off)
    off = afterLookupsLen
    for (let i = 0; i < numLookups; i++) {
      if (off + 32 > wire.byteLength) throw new Error('Truncated ALT lookup table address')
      const tableAddress = base58Encode(wire.subarray(off, off + 32))
      off += 32
      const [wLen, afterW] = readShortVec(wire, off)
      if (afterW + wLen > wire.byteLength) throw new Error('Truncated ALT lookup writable indices')
      const writableIndexes = Array.from(wire.subarray(afterW, afterW + wLen))
      off = afterW + wLen
      const [rLen, afterR] = readShortVec(wire, off)
      if (afterR + rLen > wire.byteLength) throw new Error('Truncated ALT lookup readonly indices')
      const readonlyIndexes = Array.from(wire.subarray(afterR, afterR + rLen))
      off = afterR + rLen
      addressTableLookups.push({ tableAddress, writableIndexes, readonlyIndexes })
    }
  }

  if (off !== wire.byteLength) {
    throw new Error('Unexpected trailing bytes in serialized transaction')
  }
  const writableAccountIndices = new Set<number>()
  const writableSignerEnd = numReqSigs - numRoSigned
  const writableNonSignerEnd = numStaticKeys - numRoUnsigned
  for (let i = 0; i < numStaticKeys; i++) {
    if (i < numReqSigs ? i < writableSignerEnd : i < writableNonSignerEnd) {
      writableAccountIndices.add(i)
    }
  }
  let altWritableIdx = numStaticKeys
  for (const lookup of addressTableLookups) {
    for (let k = 0; k < lookup.writableIndexes.length; k++) {
      writableAccountIndices.add(altWritableIdx++)
    }
  }
  return {
    signers: staticKeys.slice(0, numReqSigs),
    staticKeys,
    writableAccountIndices,
    addressTableLookups,
    instructions,
  }
}

const SCREENING_SCHEMA = 'audren-gateway-screen-v1'
const SCREENING_SIGNING_DOMAIN = `${SCREENING_SCHEMA}\n`
const SCREENING_CACHE_TTL_MS = 300_000
const SCREENING_MAX_FUTURE_SKEW_SEC = 300
const SCREENING_MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
const SCREENING_TEXT_ENCODER = new TextEncoder()

interface SignedScreeningSnapshot {
  schema: string
  version: number
  updatedAt: number
  verifiedAt: number
  sources: string[]
  addresses: string[]
  signatureHex: string
}

let screeningCache: {
  cacheKey: string
  blockedSet: ReadonlySet<string>
  verifiedAt: number
  expiresAtMs: number
} | null = null

function parseHexBytesStrict(hex: string, expectedBytes: number): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, '')
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(clean)) return null
  const out = new Uint8Array(expectedBytes)
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function canonicalScreeningSigningBytes(payload: Omit<SignedScreeningSnapshot, 'signatureHex'>): Uint8Array {
  const canonical = JSON.stringify({
    addresses: payload.addresses,
    schema: payload.schema,
    sources: payload.sources,
    updatedAt: payload.updatedAt,
    verifiedAt: payload.verifiedAt,
    version: payload.version,
  })
  return SCREENING_TEXT_ENCODER.encode(`${SCREENING_SIGNING_DOMAIN}${canonical}`)
}

export function verifySignedScreeningSnapshot(
  rawJson: string,
  signingPubkeyHex: string,
  maxAgeSec: number,
  nowSec = Math.floor(Date.now() / 1000),
): { ok: true; blockedSet: ReadonlySet<string>; verifiedAt: number } | { ok: false; reason: string } {
  if (rawJson.length > SCREENING_MAX_SNAPSHOT_BYTES) {
    return { ok: false, reason: 'Screening snapshot exceeds byte ceiling' }
  }
  const pubkey = parseHexBytesStrict(signingPubkeyHex, 32)
  if (!pubkey) return { ok: false, reason: 'Invalid SCREENING_SIGNING_PUBKEY_HEX' }
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return { ok: false, reason: 'Malformed screening JSON' }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'Screening payload must be an object' }
  }
  const snap = parsed as Partial<SignedScreeningSnapshot>
  if (snap.schema !== SCREENING_SCHEMA || snap.version !== 1) {
    return { ok: false, reason: 'Unsupported screening schema or version' }
  }
  if (
    typeof snap.updatedAt !== 'number' ||
    !Number.isSafeInteger(snap.updatedAt) ||
    typeof snap.verifiedAt !== 'number' ||
    !Number.isSafeInteger(snap.verifiedAt)
  ) {
    return { ok: false, reason: 'Invalid screening timestamps' }
  }
  if (
    snap.verifiedAt > nowSec + SCREENING_MAX_FUTURE_SKEW_SEC ||
    nowSec - snap.verifiedAt > maxAgeSec
  ) {
    return { ok: false, reason: 'Screening snapshot is stale or future-dated' }
  }
  if (
    !Array.isArray(snap.sources) ||
    !snap.sources.every((s) => typeof s === 'string') ||
    !Array.isArray(snap.addresses) ||
    !snap.addresses.every((a) => isValidPubkeyStr(a))
  ) {
    return { ok: false, reason: 'Invalid screening sources or addresses array' }
  }
  if (typeof snap.signatureHex !== 'string') {
    return { ok: false, reason: 'Missing screening signatureHex' }
  }
  const sig = parseHexBytesStrict(snap.signatureHex, 64)
  if (!sig) return { ok: false, reason: 'Invalid Ed25519 signatureHex' }
  const msg = canonicalScreeningSigningBytes({
    schema: snap.schema,
    version: snap.version,
    updatedAt: snap.updatedAt,
    verifiedAt: snap.verifiedAt,
    sources: snap.sources,
    addresses: snap.addresses,
  })
  let validSig = false
  try {
    validSig = ed25519.verify(sig, msg, pubkey)
  } catch {
    validSig = false
  }
  if (!validSig) return { ok: false, reason: 'Screening Ed25519 signature verification failed' }
  return { ok: true, blockedSet: new Set(snap.addresses), verifiedAt: snap.verifiedAt }
}

function isSafePublicHttpsUrl(raw: string): boolean {
  if (/[?#@]/.test(raw)) return false
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) return false
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')
  if (
    !host ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|198\.1[89]\.|2(?:2[4-9]|3\d|4\d|5[0-5])\.)/.test(host) ||
    host.startsWith('::ffff:') ||
    /^64:ff9b(?::1)?:/.test(host) ||
    /^100::/.test(host) ||
    /^::[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(host) ||
    /^0{1,4}(:0{1,4}){0,7}$/.test(host) ||
    /^0{1,4}(:0{1,4}){6}:0{0,3}1$/.test(host) ||
    /^f[cd][0-9a-f]{0,2}:/.test(host) ||
    /^fe[89ab][0-9a-f]?:/.test(host)
  ) {
    return false
  }
  return true
}

async function readStreamBoundedUtf8(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<string | null> {
  if (!stream) return null
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => {})
        return null
      }
      chunks.push(value)
    }
  } catch {
    return null
  }
  const merged = new Uint8Array(total)
  let off = 0
  for (const c of chunks) {
    merged.set(c, off)
    off += c.byteLength
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(merged)
}

function decodeSplAccountAuthorities(ownerProg: string, bytes: Uint8Array): string[] {
  if (
    (ownerProg !== CLASSIC_TOKEN_PROGRAM_ID && ownerProg !== TOKEN_2022_PROGRAM_ID) ||
    bytes.byteLength < 165
  ) {
    return []
  }
  const state = bytes[108]
  if (state !== 1 && state !== 2) return []
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const out = [base58Encode(bytes.subarray(32, 64))]
  if (dv.getUint32(72, true) === 1) {
    out.push(base58Encode(bytes.subarray(76, 108)))
  }
  if (dv.getUint32(129, true) === 1) {
    out.push(base58Encode(bytes.subarray(133, 165)))
  }
  return out
}

async function loadDepositScreeningBlockedSet(
  env: Env,
): Promise<{ ok: true; blockedSet: ReadonlySet<string> } | { ok: false }> {
  const listUrl = env.SCREENING_LIST_URL?.trim() ?? ''
  const pubkeyHex = env.SCREENING_SIGNING_PUBKEY_HEX?.trim() ?? ''
  const rawMaxAge = Number(env.SCREENING_MAX_AGE_SEC ?? '86400')
  const maxAgeSec =
    Number.isFinite(rawMaxAge) && rawMaxAge >= 60 && rawMaxAge <= 7 * 86_400
      ? Math.trunc(rawMaxAge)
      : 86_400
  if (!listUrl || !pubkeyHex) return { ok: false }
  const nowMs = Date.now()
  const nowSec = Math.floor(nowMs / 1000)
  const cacheKey = `${listUrl}|${pubkeyHex}`
  if (
    screeningCache &&
    screeningCache.cacheKey === cacheKey &&
    screeningCache.expiresAtMs > nowMs &&
    nowSec - screeningCache.verifiedAt <= maxAgeSec
  ) {
    return { ok: true, blockedSet: screeningCache.blockedSet }
  }
  let rawText: string | null = null
  try {
    if (listUrl.startsWith('r2://')) {
      const key = listUrl.slice('r2://'.length)
      if (!key || !env.SCREENING_BUCKET) return { ok: false }
      const obj = await env.SCREENING_BUCKET.get(key)
      if (!obj) return { ok: false }
      if ('size' in obj && typeof obj.size === 'number' && obj.size > SCREENING_MAX_SNAPSHOT_BYTES) {
        return { ok: false }
      }
      rawText =
        'body' in obj && obj.body instanceof ReadableStream
          ? await readStreamBoundedUtf8(obj.body as ReadableStream<Uint8Array>, SCREENING_MAX_SNAPSHOT_BYTES)
          : await obj.text()
    } else if (isSafePublicHttpsUrl(listUrl)) {
      const res = await fetch(listUrl, {
        headers: { accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(5_000),
      })
      if (!res.ok) return { ok: false }
      const declared = Number(res.headers.get('content-length') ?? '')
      if (Number.isFinite(declared) && declared > SCREENING_MAX_SNAPSHOT_BYTES) {
        return { ok: false }
      }
      rawText = res.body
        ? await readStreamBoundedUtf8(res.body, SCREENING_MAX_SNAPSHOT_BYTES)
        : await res.text()
    } else {
      return { ok: false }
    }
  } catch {
    return { ok: false }
  }
  if (!rawText) return { ok: false }
  const verified = verifySignedScreeningSnapshot(rawText, pubkeyHex, maxAgeSec, nowSec)
  if (!verified.ok) return { ok: false }
  screeningCache = {
    cacheKey,
    blockedSet: verified.blockedSet,
    verifiedAt: verified.verifiedAt,
    expiresAtMs: nowMs + SCREENING_CACHE_TTL_MS,
  }
  return { ok: true, blockedSet: verified.blockedSet }
}

function resolveSafeJupiterBaseUrl(env: Env): string {
  const raw = env.JUPITER_API_URL?.trim() || 'https://api.jup.ag'
  if (!isSafePublicHttpsUrl(raw)) {
    throw new Error('JUPITER_API_URL must point to a public HTTPS host without credentials')
  }
  return raw.replace(/\/+$/, '').replace(/\/swap\/v1$/, '')
}

const VALID_WEB_SWAP_PROVIDERS = new Set<string>(['jupiter', 'dflow', 'okx', 'titan', 'bedrock', 'bloxroute'])

function createWebSwapRouter(env: Env): AudrenSwapRouter {
  const urlChecks: Array<[string, string | undefined]> = [
    ['JUPITER_API_URL', env.JUPITER_API_URL],
    ['DFLOW_API_URL', env.DFLOW_API_URL],
    ['OKX_API_URL', env.OKX_API_URL],
    ['TITAN_API_URL', env.TITAN_API_URL],
    ['BEDROCK_API_URL', env.BEDROCK_API_URL],
    ['BLOXROUTE_API_URL', env.BLOXROUTE_API_URL],
  ]
  for (const [label, raw] of urlChecks) {
    if (raw?.trim() && !isSafePublicHttpsUrl(raw.trim())) {
      throw new Error(`${label} must point to a public HTTPS host without credentials`)
    }
  }
  return AudrenSwapRouter.fromEnv(env, { timeoutMs: 8_000 })
}

// Kept byte-for-byte in sync with crates/client/src/router.rs,
// packages/sdk/src/swap.ts, and apps/relay/src/aggregators/jupiter.ts.
const JUPITER_CPI_EXCLUDED_DEXES = [
  'Kipseli',
  'Quantum',
  'BisonFi',
  'BisonFi Predict',
  'BinaryFi',
  'Obsidian',
  'VaultLiquidUnstake',
  'Sanctum Prop S',
]

const RATE_BUCKETS = new Map<string, { count: number; resetAt: number }>()

interface GatewayTokenCard {
  mint: string
  symbol: string | null
  name: string | null
  decimals: number | null
  logo: string | null
  tokenProgram: 'spl-token' | 'token-2022' | null
  trust?: { tier: number | null; flags?: string[] | null }
  price?: { mid?: number } | null
  liquidityUsd?: number | null
}

interface ResolvedTokenInfo {
  mint: string
  symbol: string
  name: string
  decimals: number | null
  tokenProgram: string
  logoUrl: string | null
  priceUsd: number | null
  liquidityUsd: number | null
  verified: boolean
  flagged: boolean
}

interface JupiterTokenV2 {
  id: string
  name?: string | null
  symbol?: string | null
  icon?: string | null
  decimals?: number | null
  tokenProgram?: string | null
  usdPrice?: number | null
  liquidity?: number | null
  isVerified?: boolean | null
  audit?: { isSus?: boolean | null } | null
}

interface PoolRootHistorySummary {
  slotCursor: number
  epochCursor: number
  slotCount: number
  epochCount: number
  latestSlot: string
  stableSlot: string
  stableEpochId: string
  epochInterval: string
  latestSuperRoot: string
  stableSuperRoot: string
  latestLaneCounts: string[]
  stableLaneCounts: string[]
}

interface InitializedPoolSnapshot {
  initialized: true
  cluster: Cluster
  protocolVersion: number
  programId: string
  poolId: number
  poolPda: string
  rootsPda: string
  vaultAuthPda: string
  wsolVaultAta: string
  wsolVaultLamports: string
  paused: number
  activeLanes: number
  rootEpochInterval: string
  noteRentFee: string
  deterministicNoteRentFee: string
  nfRentFee: string
  currentSlot: string
  currentEpoch: string
  totalNotes: string
  totalNullifiers: string
  lanes: Array<{
    laneId: number
    lanePda: string
    nextLeaf: string
    nfCount: string
    currentRootHex: string
  } | null>
  rootHistory: PoolRootHistorySummary | null
}

interface UninitializedPoolSnapshot {
  initialized: false
  cluster: Cluster
  protocolVersion: number
  programId: string
  poolId: number
  poolPda: string
  rootsPda: string
  vaultAuthPda: string
  wsolVaultAta: string
  wsolVaultLamports: string
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
      'cross-origin-opener-policy': 'same-origin',
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'x-frame-options': 'DENY',
      ...extraHeaders,
    },
  })
}

let devnetFaucetDay = ''
let devnetFaucetDailyLamports = 0n
let devnetFaucetDailyRequests = 0

function reserveDevnetDailyFaucet(amountLamports: bigint): { allowed: true } | { allowed: false } {
  const today = new Date().toISOString().slice(0, 10)
  if (devnetFaucetDay !== today) {
    devnetFaucetDay = today
    devnetFaucetDailyLamports = 0n
    devnetFaucetDailyRequests = 0
  }
  if (
    devnetFaucetDailyRequests >= DEVNET_DAILY_FAUCET_MAX_REQUESTS ||
    devnetFaucetDailyLamports + amountLamports > DEVNET_DAILY_FAUCET_MAX_LAMPORTS
  ) {
    return { allowed: false }
  }
  devnetFaucetDailyRequests += 1
  devnetFaucetDailyLamports += amountLamports
  return { allowed: true }
}

function releaseDevnetDailyFaucet(amountLamports: bigint): void {
  if (devnetFaucetDailyRequests > 0) devnetFaucetDailyRequests -= 1
  devnetFaucetDailyLamports =
    devnetFaucetDailyLamports > amountLamports ? devnetFaucetDailyLamports - amountLamports : 0n
}

function enforceApiPostGuard(request: Request, url: URL): Response | null {
  const rawCt = request.headers.get('content-type') ?? ''
  const mediaType = rawCt.split(';', 1)[0]?.trim().toLowerCase() ?? ''
  if (mediaType !== 'application/json') {
    return jsonResponse({ error: 'Content-Type must be application/json' }, 415)
  }
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase() ?? ''
  if (secFetchSite && secFetchSite !== 'same-origin') {
    return jsonResponse({ error: 'Cross-site API requests are not permitted' }, 403)
  }
  const origin = request.headers.get('origin')?.trim() ?? ''
  if (origin && origin !== url.origin) {
    return jsonResponse({ error: 'Cross-origin API requests are not permitted' }, 403)
  }
  if (!origin && secFetchSite !== 'same-origin') {
    return jsonResponse({ error: 'Same-origin Origin or Sec-Fetch-Site header is required' }, 403)
  }
  return null
}

function shortMint(mint: string): string {
  return mint.length > 10 ? `${mint.slice(0, 4)}…${mint.slice(-4)}` : mint
}

function checkRateLimit(
  ip: string,
  bucket: string,
  maxRequests: number,
  windowMs = RATE_WINDOW_MS,
): { allowed: boolean; retryAfterSec: number } {
  const key = `${bucket}:${ip}`
  const now = Date.now()
  if (RATE_BUCKETS.size > RATE_BUCKETS_SWEEP_THRESHOLD) {
    for (const [k, v] of RATE_BUCKETS) {
      if (v.resetAt <= now) RATE_BUCKETS.delete(k)
    }
  }
  const cur = RATE_BUCKETS.get(key)
  if (!cur || cur.resetAt <= now) {
    if (cur) {
      RATE_BUCKETS.delete(key)
    } else if (RATE_BUCKETS.size >= RATE_BUCKETS_MAX_ENTRIES) {
      const oldestKey = RATE_BUCKETS.keys().next().value
      if (oldestKey !== undefined) RATE_BUCKETS.delete(oldestKey)
    }
    RATE_BUCKETS.set(key, { count: 1, resetAt: now + windowMs })
    return { allowed: true, retryAfterSec: Math.max(1, Math.ceil(windowMs / 1000)) }
  }
  const retryAfterSec = Math.max(1, Math.ceil((cur.resetAt - now) / 1000))
  if (cur.count >= maxRequests) return { allowed: false, retryAfterSec }
  cur.count += 1
  return { allowed: true, retryAfterSec }
}

function getClientIp(request: Request): string {
  const cf = request.headers.get('cf-connecting-ip')?.trim()
  if (cf) return cf
  const xff = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
  return xff || 'local'
}

function enforceRateLimit(
  request: Request,
  bucket: string,
  maxRequests: number,
  windowMs: number,
  errorMessage: string,
): Response | null {
  const rl = checkRateLimit(getClientIp(request), bucket, maxRequests, windowMs)
  if (!rl.allowed) {
    return jsonResponse(
      { error: errorMessage, code: 'RATE_LIMITED', retryAfterSec: rl.retryAfterSec },
      429,
      { 'retry-after': String(rl.retryAfterSec) },
    )
  }
  return null
}

function parseCluster(raw: string | null | undefined): Cluster {
  return raw === 'devnet' ? 'devnet' : 'mainnet'
}

class WorkerHttpError extends Error {
  status: number
  code?: string
  constructor(status: number, message: string, code?: string) {
    super(message)
    this.name = 'WorkerHttpError'
    this.status = status
    this.code = code
  }
}

function getRpcUrls(env: Env, cluster: Cluster): string[] {
  const primary = cluster === 'devnet' ? env.DEVNET_RPC_URL?.trim() : env.MAINNET_RPC_URL?.trim()
  const fallback =
    cluster === 'devnet' ? env.DEVNET_RPC_FALLBACK_URL?.trim() : env.MAINNET_RPC_FALLBACK_URL?.trim()
  const urls = [primary, fallback].filter((u): u is string => Boolean(u))
  if (urls.length === 0) {
    throw new WorkerHttpError(
      503,
      cluster === 'devnet'
        ? 'DEVNET_RPC_URL secret is not configured on this Worker'
        : 'MAINNET_RPC_URL secret is not configured on this Worker',
      'RPC_UNCONFIGURED',
    )
  }
  return urls
}

const IDEMPOTENT_RPC_METHODS = new Set([
  'getMultipleAccounts',
  'getAccountInfo',
  'getBalance',
  'getTokenAccountsByOwner',
  'getLatestBlockhash',
  'getEpochInfo',
  'getSlot',
  'getSignatureStatuses',
  'getTransaction',
  'getMinimumBalanceForRentExemption',
  'getTokenSupply',
  'simulateTransaction',
])

async function solanaRpc<T>(env: Env, cluster: Cluster, method: string, params: unknown[]): Promise<T> {
  const rpcUrls = getRpcUrls(env, cluster)
  const canRetry = IDEMPOTENT_RPC_METHODS.has(method)
  let lastErr: Error | null = null

  for (let uIdx = 0; uIdx < rpcUrls.length; uIdx++) {
    const rpcUrl = rpcUrls[uIdx]!
    const attempts = canRetry ? 2 : 1
    let allowFallbackForNonIdempotent = false
    for (let attempt = 0; attempt < attempts; attempt++) {
      let res: Response
      try {
        res = await fetch(rpcUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
          redirect: 'manual',
          signal: AbortSignal.timeout(15_000),
        })
      } catch {
        lastErr = new WorkerHttpError(503, `Solana RPC ${method} transport error; retry shortly`, 'RPC_UNAVAILABLE')
        if (attempt + 1 < attempts) {
          await new Promise((r) => setTimeout(r, 250))
          continue
        }
        break
      }
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {})
        if (res.status === 429) {
          allowFallbackForNonIdempotent = true
          lastErr = new WorkerHttpError(429, `Solana RPC ${method} rate-limited (HTTP 429); retry shortly`, 'RPC_RATE_LIMITED')
        } else {
          lastErr = new WorkerHttpError(
            res.status >= 500 ? 503 : 502,
            `Solana RPC ${method} HTTP ${res.status}`,
            'RPC_UNAVAILABLE',
          )
        }
        if ((res.status === 429 || res.status >= 500) && attempt + 1 < attempts) {
          await new Promise((r) => setTimeout(r, 250))
          continue
        }
        break
      }
      let json: { result?: T; error?: { code?: number; message?: string; data?: unknown } }
      try {
        json = (await res.json()) as { result?: T; error?: { code?: number; message?: string; data?: unknown } }
      } catch {
        lastErr = new WorkerHttpError(502, `Solana RPC ${method} invalid JSON response`, 'RPC_UNAVAILABLE')
        break
      }
      if (json.error) {
        const rawErr = json.error.message ?? 'unknown error'
        const rpcCode = json.error.code
        const isJsonRpcRateLimit =
          rpcCode === -32005 ||
          rpcCode === 429 ||
          /too many requests|rate limit/i.test(rawErr)
        if (isJsonRpcRateLimit) {
          allowFallbackForNonIdempotent = true
          lastErr = new WorkerHttpError(429, `Solana RPC ${method} rate-limited; retry shortly`, 'RPC_RATE_LIMITED')
          if (attempt + 1 < attempts) {
            await new Promise((r) => setTimeout(r, 250))
            continue
          }
          break
        }
        const errData =
          json.error.data && typeof json.error.data === 'object'
            ? (json.error.data as { logs?: unknown })
            : undefined
        const logs =
          Array.isArray(errData?.logs) && errData.logs.every((l) => typeof l === 'string')
            ? (errData.logs as string[])
            : undefined
        const decoded = decodeAudrenProgramError(json.error.data ?? rawErr, {
          logs,
          requireProgramAttribution: true,
        })
        if (decoded) {
          throw new WorkerHttpError(422, `${decoded.message} ${decoded.hint}`, decoded.name ?? 'SIMULATION_FAILED')
        }
        if (method === 'sendTransaction' || /simulation failed|blockhash not found|insufficient/i.test(rawErr)) {
          throw new WorkerHttpError(422, `Solana RPC ${method}: ${rawErr}`, 'SIMULATION_FAILED')
        }
        throw new Error(`Solana RPC ${method}: ${rawErr}`)
      }
      return json.result as T
    }
    // Never fail over non-idempotent broadcast calls (`sendTransaction`) after an ambiguous timeout,
    // 504, or parse error — only allow fallback when the primary RPC cleanly rejected with 429.
    if (!canRetry && !allowFallbackForNonIdempotent) {
      break
    }
  }
  throw lastErr ?? new WorkerHttpError(503, `Solana RPC ${method} unavailable`, 'RPC_UNAVAILABLE')
}

function decodeDemoKeypair(env: Env): { secretSeed: Uint8Array; pubkeyBytes: Uint8Array; pubkeyStr: string } | null {
  const raw = env.DEVNET_DEMO_SECRET_B64?.trim()
  if (!raw) return null
  const bytes = fromBase64(raw)
  const secretSeed = bytes.byteLength >= 32 ? bytes.subarray(0, 32) : null
  if (!secretSeed) return null
  const pubkeyBytes = ed25519.getPublicKey(secretSeed)
  return { secretSeed, pubkeyBytes, pubkeyStr: base58Encode(pubkeyBytes) }
}

function toV1Ix(ix: AudrenInstruction): V1Instruction {
  const sol = audrenInstructionToSolana(ix)
  return {
    programId: sol.programId,
    accounts: sol.accounts,
    data: sol.data,
  }
}

async function sendAndConfirmV1(
  env: Env,
  cluster: Cluster,
  signer: { secretSeed: Uint8Array; pubkeyBytes: Uint8Array },
  instructions: V1Instruction[],
  computeUnitLimit: number,
  options?: { preflightCommitment?: 'processed' | 'confirmed' },
): Promise<{ signature: string; slot: number; wireBytes: number }> {
  const preflightCommitment = options?.preflightCommitment ?? 'confirmed'
  const bh = await solanaRpc<{ value: { blockhash: string } }>(env, cluster, 'getLatestBlockhash', [
    { commitment: 'confirmed' },
  ])
  const compiled = compileV1Message({
    feePayer: signer.pubkeyBytes,
    recentBlockhash: base58Decode(bh.value.blockhash),
    instructions,
    config: { computeUnitLimit, priorityFeeLamports: 1_000n },
  })
  const sig = ed25519.sign(compiled.messageBytes, signer.secretSeed)
  const wire = serializeV1Transaction(compiled, [sig])
  const txSig = await solanaRpc<string>(env, cluster, 'sendTransaction', [
    toBase64(wire),
    { encoding: 'base64', preflightCommitment, maxRetries: 3 },
  ])

  let slot = 0
  let confirmed = false
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 800))
    let st: {
      value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
    }
    try {
      st = await solanaRpc<{
        value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
      }>(env, cluster, 'getSignatureStatuses', [[txSig]])
    } catch {
      continue
    }
    const cur = st.value?.[0]
    if (cur?.err) throw new Error(`Transaction failed on-chain: ${JSON.stringify(cur.err)}`)
    if (cur?.confirmationStatus === 'confirmed' || cur?.confirmationStatus === 'finalized') {
      slot = cur.slot ?? 0
      confirmed = true
      break
    }
  }
  if (!confirmed) {
    throw new TxConfirmationTimeoutError(txSig)
  }
  return { signature: txSig, slot, wireBytes: wire.byteLength }
}

function readSplTokenAmount(b64: string | undefined): bigint {
  if (!b64) return 0n
  const bytes = fromBase64(b64)
  if (bytes.byteLength < 72) return 0n
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(64, true)
}

async function fetchPoolSnapshot(
  env: Env,
  cluster: Cluster,
  poolId: number,
): Promise<InitializedPoolSnapshot | UninitializedPoolSnapshot> {
  const poolPda = derivePoolPdaSync(poolId, AUDREN_PROGRAM_ID).address
  const rootsPda = deriveRootsPdaSync(poolId, AUDREN_PROGRAM_ID).address
  const vaultAuthPda = deriveVaultAuthPdaSync(poolId, AUDREN_PROGRAM_ID).address
  const wsolVaultAta = deriveAssociatedTokenAddressSync(
    vaultAuthPda,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address
  const allLanePdas: string[] = []
  for (let l = 0; l < NUM_LANES; l++) {
    allLanePdas.push(deriveLanePdaSync(poolId, l, AUDREN_PROGRAM_ID).address)
  }

  // Fetch [poolPda, rootsPda, wsolVaultAta, lane_0..lane_15] atomically in ONE batched RPC call
  const head = await solanaRpc<{
    value: Array<{ data: [string, string]; lamports: number } | null>
  }>(env, cluster, 'getMultipleAccounts', [
    [poolPda, rootsPda, wsolVaultAta, ...allLanePdas],
    { encoding: 'base64', commitment: 'confirmed' },
  ])

  const poolAcc = head.value[0]
  const rootsAcc = head.value[1]
  const wsolVaultLamports = readSplTokenAmount(head.value[2]?.data?.[0]).toString()
  if (!poolAcc?.data?.[0]) {
    return {
      initialized: false,
      cluster,
      protocolVersion: PROTOCOL_VERSION,
      programId: AUDREN_PROGRAM_ID,
      poolId,
      poolPda,
      rootsPda,
      vaultAuthPda,
      wsolVaultAta,
      wsolVaultLamports,
    }
  }

  const pool = decodePoolState(fromBase64(poolAcc.data[0]))
  const [epochInfo, subRent, srRent, memoRent] = await Promise.all([
    solanaRpc<{ epoch: number; absoluteSlot: number }>(env, cluster, 'getEpochInfo', [
      { commitment: 'confirmed' },
    ]),
    solanaRpc<number>(env, cluster, 'getMinimumBalanceForRentExemption', [SUBTREE_PAGE_LEN]),
    solanaRpc<number>(env, cluster, 'getMinimumBalanceForRentExemption', [SUBROOT_PAGE_LEN]),
    solanaRpc<number>(env, cluster, 'getMinimumBalanceForRentExemption', [MEMO_PAGE_LEN]),
  ])
  const currentSlot = epochInfo.absoluteSlot
  const currentEpoch = epochInfo.epoch
  const divCeil = (a: bigint, b: bigint) => (a + b - 1n) / b
  const clampRent = (n: number) => {
    const v = BigInt(n)
    return v > 0n ? v : 1n
  }
  const livePerNote =
    divCeil(clampRent(subRent), BigInt(SUBTREE_LEAVES)) +
    divCeil(clampRent(srRent), BigInt(SUBTREE_LEAVES * SUBROOTS_PER_PAGE)) +
    divCeil(clampRent(memoRent), BigInt(MEMO_NOTES_PER_PAGE))
  const deterministicNoteRentFee =
    pool.noteRentFee === 0n ? 0n : pool.noteRentFee < livePerNote ? pool.noteRentFee : livePerNote

  const lanes = allLanePdas.slice(0, pool.activeLanes).map((pda, idx) => {
    const acc = head.value[3 + idx]
    if (!acc?.data?.[0]) return null
    const hdr = decodeLaneHeader(fromBase64(acc.data[0]))
    return {
      laneId: hdr.laneId,
      lanePda: pda,
      nextLeaf: hdr.nextLeaf.toString(),
      nfCount: hdr.nfCount.toString(),
      currentRootHex: toHex(hdr.currentRoot),
    }
  })

  let rootHistory: PoolRootHistorySummary | null = null
  if (rootsAcc?.data?.[0]) {
    const rh = decodeGlobalRootHistory(fromBase64(rootsAcc.data[0]))
    rootHistory = {
      slotCursor: rh.slotCursor,
      epochCursor: rh.epochCursor,
      slotCount: rh.slotCount,
      epochCount: rh.epochCount,
      latestSlot: rh.latestSlot.toString(),
      stableSlot: rh.stableSlot.toString(),
      stableEpochId: rh.stableEpochId.toString(),
      epochInterval: rh.epochInterval.toString(),
      latestSuperRoot: toHex(rh.latestSuperRoot),
      stableSuperRoot: toHex(rh.stableSuperRoot),
      latestLaneCounts: rh.latestLaneCounts.map((c) => c.toString()),
      stableLaneCounts: rh.stableLaneCounts.map((c) => c.toString()),
    }
  }

  const totalNotes = lanes.reduce((acc, l) => acc + BigInt(l?.nextLeaf ?? '0'), 0n)
  const totalNullifiers = lanes.reduce((acc, l) => acc + BigInt(l?.nfCount ?? '0'), 0n)

  return {
    initialized: true,
    cluster,
    protocolVersion: PROTOCOL_VERSION,
    programId: AUDREN_PROGRAM_ID,
    poolId,
    poolPda,
    rootsPda,
    vaultAuthPda,
    wsolVaultAta,
    wsolVaultLamports,
    paused: pool.paused,
    activeLanes: pool.activeLanes,
    rootEpochInterval: pool.rootEpochInterval.toString(),
    noteRentFee: pool.noteRentFee.toString(),
    deterministicNoteRentFee: deterministicNoteRentFee.toString(),
    nfRentFee: pool.nfRentFee.toString(),
    currentSlot: String(currentSlot),
    currentEpoch: String(currentEpoch),
    totalNotes: totalNotes.toString(),
    totalNullifiers: totalNullifiers.toString(),
    lanes,
    rootHistory,
  }
}

async function handleRpcAccounts(request: Request, env: Env): Promise<Response> {
  const body = await readJsonBodyBounded<{
    cluster?: string
    addresses?: unknown
    commitment?: 'confirmed' | 'finalized'
    dataSlice?: { offset?: unknown; length?: unknown } | null
  }>(request)
  if (!body || !Array.isArray(body.addresses) || body.addresses.length === 0 || body.addresses.length > 100) {
    return jsonResponse({ error: 'addresses must be a non-empty array of <= 100 Solana pubkeys' }, 400)
  }
  const addresses: string[] = []
  for (let i = 0; i < body.addresses.length; i++) {
    const raw = body.addresses[i]
    if (!isValidPubkeyStr(raw)) {
      return jsonResponse({ error: `Invalid Solana pubkey at addresses[${i}]` }, 400)
    }
    addresses.push(raw)
  }
  const cluster = parseCluster(body.cluster)
  const commitment = body.commitment === 'finalized' ? 'finalized' : 'confirmed'
  let dataSlice: { offset: number; length: number } | undefined
  if (body.dataSlice !== undefined && body.dataSlice !== null) {
    if (typeof body.dataSlice !== 'object' || Array.isArray(body.dataSlice)) {
      return jsonResponse({ error: 'dataSlice must be an object with integer offset >= 0 and 1 <= length <= 16384' }, 400)
    }
    const offset = Number(body.dataSlice.offset)
    const length = Number(body.dataSlice.length)
    if (
      !Number.isInteger(offset) ||
      !Number.isInteger(length) ||
      offset < 0 ||
      length <= 0 ||
      length > 16_384
    ) {
      return jsonResponse({ error: 'dataSlice offset must be >= 0 and length must be in 1..=16384' }, 400)
    }
    dataSlice = { offset, length }
  }
  const MAX_TOTAL_B64_CHARS = 3_000_000 // ~2.25 MiB decoded (covers 100 x 10,240 B MemoPages with headroom)
  // Default upper-bound dataSlice when omitted: every Audren account, SPL/Token-2022 mint/ATA,
  // and frozen Pool #0 ALT is <= 10,240 B, so clamping unsliced fetches to 10,500 B prevents
  // 100x multi-MiB BPF ProgramData responses from blowing the 128 MiB Worker isolate RAM limit.
  const effectiveDataSlice = dataSlice ?? { offset: 0, length: 10_500 }
  let totalB64Chars = 0
  const out: Array<string | null> = []
  const owners: Array<string | null> = []
  const lamports: Array<number | null> = []
  const rpcCfg: { encoding: 'base64'; commitment: 'confirmed' | 'finalized'; dataSlice: { offset: number; length: number } } = {
    encoding: 'base64',
    commitment,
    dataSlice: effectiveDataSlice,
  }
  const res = await solanaRpc<{
    value?: Array<{ data: [string, string]; owner?: string; lamports?: number } | null>
  }>(env, cluster, 'getMultipleAccounts', [addresses, rpcCfg])
  if (!Array.isArray(res?.value) || res.value.length !== addresses.length) {
    throw new WorkerHttpError(502, 'Solana RPC getMultipleAccounts returned unexpected response', 'RPC_UNAVAILABLE')
  }
  for (let i = 0; i < addresses.length; i++) {
    const b64 = res.value[i]?.data?.[0] ?? null
    if (b64) {
      totalB64Chars += b64.length
      if (totalB64Chars > MAX_TOTAL_B64_CHARS) {
        return jsonResponse(
          { error: 'Account batch response exceeds maximum payload budget; pass dataSlice or smaller batch' },
          413,
        )
      }
    }
    out.push(b64)
    owners.push(res.value[i]?.owner ?? null)
    lamports.push(typeof res.value[i]?.lamports === 'number' ? res.value[i]!.lamports! : null)
  }
  return jsonResponse({ cluster, accounts: out, owners, lamports })
}

async function handleWalletBalances(url: URL, env: Env): Promise<Response> {
  const cluster = parseCluster(url.searchParams.get('cluster'))
  const owner = url.searchParams.get('owner')?.trim()
  if (!owner) return jsonResponse({ error: 'owner query parameter is required' }, 400)
  if (!isValidPubkeyStr(owner)) {
    return jsonResponse({ error: 'Invalid owner Solana pubkey' }, 400)
  }

  type TokenAcctRow = {
    pubkey: string
    account: { data: { parsed: { info: { mint: string; tokenAmount: { amount: string; decimals: number; uiAmountString: string } } } } }
  }
  const [balRes, splSettled, t22Settled] = await Promise.all([
    solanaRpc<{ value: number }>(env, cluster, 'getBalance', [owner, { commitment: 'confirmed' }]),
    solanaRpc<{ value: TokenAcctRow[] }>(env, cluster, 'getTokenAccountsByOwner', [
      owner,
      { programId: CLASSIC_TOKEN_PROGRAM_ID },
      { encoding: 'jsonParsed', commitment: 'confirmed' },
    ]).then(
      (v) => ({ ok: true as const, rows: Array.isArray(v?.value) ? v.value : [] }),
      () => ({ ok: false as const, rows: [] as TokenAcctRow[] }),
    ),
    solanaRpc<{ value: TokenAcctRow[] }>(env, cluster, 'getTokenAccountsByOwner', [
      owner,
      { programId: TOKEN_2022_PROGRAM_ID },
      { encoding: 'jsonParsed', commitment: 'confirmed' },
    ]).then(
      (v) => ({ ok: true as const, rows: Array.isArray(v?.value) ? v.value : [] }),
      () => ({ ok: false as const, rows: [] as TokenAcctRow[] }),
    ),
  ])

  const tokens = [
    ...splSettled.rows.map((row) => ({
      ata: row.pubkey,
      mint: row.account.data.parsed.info.mint,
      amount: row.account.data.parsed.info.tokenAmount.amount,
      decimals: row.account.data.parsed.info.tokenAmount.decimals,
      uiAmountString: row.account.data.parsed.info.tokenAmount.uiAmountString,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    })),
    ...t22Settled.rows.map((row) => ({
      ata: row.pubkey,
      mint: row.account.data.parsed.info.mint,
      amount: row.account.data.parsed.info.tokenAmount.amount,
      decimals: row.account.data.parsed.info.tokenAmount.decimals,
      uiAmountString: row.account.data.parsed.info.tokenAmount.uiAmountString,
      tokenProgram: TOKEN_2022_PROGRAM_ID,
    })),
  ].filter((t) => BigInt(t.amount) > 0n)

  return jsonResponse({
    cluster,
    owner,
    solLamports: String(balRes.value ?? 0),
    tokens,
    partialTokens: !splSettled.ok || !t22Settled.ok,
  })
}

async function handleRpcBlockhash(url: URL, env: Env): Promise<Response> {
  const cluster = parseCluster(url.searchParams.get('cluster'))
  const res = await solanaRpc<{ value: { blockhash: string; lastValidBlockHeight: number } }>(
    env,
    cluster,
    'getLatestBlockhash',
    [{ commitment: 'confirmed' }],
  )
  return jsonResponse({
    cluster,
    blockhash: res.value.blockhash,
    lastValidBlockHeight: String(res.value.lastValidBlockHeight),
  })
}

function readU16Le(bytes: Uint8Array, offset: number): number {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(offset, true)
}

function readU32Le(bytes: Uint8Array, offset: number): number {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, true)
}

function readU64Le(bytes: Uint8Array, offset: number): bigint {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(offset, true)
}

function popcountMask(mask: number): number {
  let n = 0
  let v = mask >>> 0
  while (v !== 0) {
    n += v & 1
    v >>>= 1
  }
  return n
}

function validateRpcSendAudrenInstruction(data: Uint8Array): string | null {
  if (data.byteLength < 1 || !RPC_SEND_ALLOWED_AUDREN_TAGS.has(data[0]!)) {
    return 'RPC broadcast proxy only accepts Audren OpenPage, Deposit, Transact, or ExecViaEscrow instructions'
  }
  const tag = data[0]!
  if (tag === TAG_OPEN_PAGE) {
    if (data.byteLength !== OPEN_PAGE_WIRE_LEN) {
      return `Invalid OpenPage instruction length (${data.byteLength}; expected ${OPEN_PAGE_WIRE_LEN})`
    }
    if (data[1]! > OPEN_PAGE_KIND_NULLIFIER) {
      return `Invalid OpenPage kind (${data[1]!})`
    }
    const poolId = readU32Le(data, 2)
    if (poolId !== 0) {
      return `Only canonical Pool #0 is permitted in OpenPage (got pool_id=${poolId})`
    }
    if (data[6]! >= NUM_LANES) {
      return `Invalid OpenPage lane_id (${data[6]!})`
    }
    return null
  }
  if (tag === TAG_DEPOSIT) {
    if (data.byteLength !== 185) {
      return `Invalid Deposit instruction length (${data.byteLength}; expected 185)`
    }
    const poolId = readU32Le(data, 1)
    if (poolId !== 0) {
      return `Only canonical Pool #0 is permitted in Deposit (got pool_id=${poolId})`
    }
    if (data[5]! >= NUM_LANES) {
      return `Invalid Deposit lane_id (${data[5]!})`
    }
    return null
  }
  if (tag === TAG_TRANSACT) {
    if (data.byteLength < 380) {
      return `Invalid Transact instruction length (${data.byteLength}; minimum 380)`
    }
    const poolId = readU32Le(data, 1)
    if (poolId !== 0) {
      return `Only canonical Pool #0 is permitted in Transact (got pool_id=${poolId})`
    }
    if (data[5]! !== VK_ID_DEFAULT) {
      return `Unsupported Transact vk_id (${data[5]!})`
    }
    if (data[6]! >= NUM_LANES) {
      return `Invalid Transact out_lane_id (${data[6]!})`
    }
    const outputMask = data[7]!
    if (outputMask > 0b111) {
      return `Invalid Transact output_mask (${outputMask})`
    }
    const assetMode = data[8]!
    if (assetMode !== ASSET_MODE_PRIVATE && assetMode !== ASSET_MODE_PUBLIC) {
      return `Invalid Transact asset_mode (${assetMode})`
    }
    const expectedLen = 380 + popcountMask(outputMask) * MEMO_ENTRY_WIRE_LEN
    if (data.byteLength !== expectedLen) {
      return `Invalid Transact instruction length (${data.byteLength}; expected ${expectedLen})`
    }
    return null
  }
  if (tag === TAG_EXEC_VIA_ESCROW) {
    if (data.byteLength < 560) {
      return `Invalid ExecViaEscrow instruction length (${data.byteLength}; minimum 560)`
    }
    const poolId = readU32Le(data, 1)
    if (poolId !== 0) {
      return `Only canonical Pool #0 is permitted in ExecViaEscrow (got pool_id=${poolId})`
    }
    if (data[5]! !== VK_ID_DEFAULT) {
      return `Unsupported ExecViaEscrow vk_id (${data[5]!})`
    }
    if (data[6]! >= NUM_LANES) {
      return `Invalid ExecViaEscrow out_lane_id (${data[6]!})`
    }
    if (data[7]! >= NUM_ESCROW_SHARDS) {
      return `Invalid ExecViaEscrow escrow_shard (${data[7]!})`
    }
    const changeMask = data[8]!
    if (changeMask > 0b11) {
      return `Invalid ExecViaEscrow change_mask (${changeMask})`
    }
    const flags = data[9]!
    const allowedFlags =
      0x07 |
      EXEC_FLAG_FEE_ON_OUTPUT |
      EXEC_FLAG_REFUND_LEFTOVER |
      EXEC_FLAG_ZERO_OUTPUT |
      EXEC_FLAG_NATIVE_SOL_IN |
      EXEC_FLAG_EXTENDED
    if ((flags & ~allowedFlags) !== 0) {
      return `Unsupported ExecViaEscrow flags (0x${flags.toString(16)})`
    }
    let headerLen = 560
    if ((flags & EXEC_FLAG_EXTENDED) !== 0) {
      if (data.byteLength < headerLen + 1) {
        return `Truncated ExecViaEscrow ext_flags byte (${data.byteLength})`
      }
      const extFlags = data[headerLen++]!
      const allowedExt = EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS
      if (extFlags === 0 || (extFlags & ~allowedExt) !== 0) {
        return `Unsupported ExecViaEscrow ext_flags (0x${extFlags.toString(16)})`
      }
      if ((extFlags & EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS) !== 0) {
        if (data.byteLength < headerLen + 1) {
          return `Truncated ExecViaEscrow router_account_count byte (${data.byteLength})`
        }
        const explicitRouterAccCount = data[headerLen++]!
        if (explicitRouterAccCount < 1 || explicitRouterAccCount > 64) {
          return `Invalid ExecViaEscrow router_account_count (${explicitRouterAccCount})`
        }
      }
    }
    const routerIxDataLen = readU16Le(data, 558)
    const expectedLen = headerLen + routerIxDataLen + popcountMask(changeMask) * MEMO_ENTRY_WIRE_LEN
    if (data.byteLength !== expectedLen) {
      return `Invalid ExecViaEscrow instruction length (${data.byteLength}; expected ${expectedLen})`
    }
    return null
  }
  return 'RPC broadcast proxy only accepts Audren OpenPage, Deposit, Transact, or ExecViaEscrow instructions'
}

async function handleRpcSend(request: Request, env: Env): Promise<Response> {
  const rlRes = enforceRateLimit(
    request,
    'rpc_send',
    RATE_MAX_RPC_SEND_PER_MIN,
    RATE_WINDOW_SHORT_MS,
    'RPC broadcast rate limit exceeded; retry shortly',
  )
  if (rlRes) return rlRes

  const body = await readJsonBodyBounded<{
    cluster?: string
    transactionB64?: string
  }>(request)
  if (
    !body?.transactionB64 ||
    typeof body.transactionB64 !== 'string' ||
    body.transactionB64.length > 2_000
  ) {
    return jsonResponse({ error: 'Valid transactionB64 is required' }, 400)
  }
  let wire: Uint8Array
  try {
    wire = fromBase64(body.transactionB64)
  } catch (err) {
    return jsonResponse(
      { error: err instanceof Error ? err.message : 'Malformed Solana transaction wire payload' },
      400,
    )
  }
  if (wire.byteLength > 0 && wire[0] === 0x81) {
    return jsonResponse(
      { error: 'RPC broadcast proxy only accepts legacy or v0 Direct Self-Pay transactions' },
      403,
    )
  }
  let parsedTx: ParsedWireTransaction
  try {
    parsedTx = extractTransactionDetails(wire)
  } catch (err) {
    return jsonResponse(
      { error: err instanceof Error ? err.message : 'Malformed Solana transaction wire payload' },
      400,
    )
  }
  const { signers, instructions, writableAccountIndices } = parsedTx
  const coreReferencedAccountIndices = new Set<number>()
  for (const ix of instructions) {
    if (ix.programId !== LIGHTHOUSE_PROGRAM_ID) {
      for (const accIdx of ix.accountIndices) {
        coreReferencedAccountIndices.add(accIdx)
      }
    }
  }
  let audrenCount = 0
  let ataCreateIdempotentCount = 0
  let lighthouseCount = 0
  let klendRefreshCount = 0
  let hasExternalCpiTx = false
  for (const ix of instructions) {
    if (!RPC_SEND_ALLOWED_COMPANION_PROGRAMS.has(ix.programId)) {
      return jsonResponse(
        { error: `Disallowed companion program in RPC broadcast proxy: ${ix.programId}` },
        403,
      )
    }
    if (ix.programId === LIGHTHOUSE_PROGRAM_ID) {
      lighthouseCount += 1
      if (
        lighthouseCount > MAX_RPC_SEND_LIGHTHOUSE_IXS ||
        ix.data.byteLength === 0 ||
        ix.data[0]! < 2
      ) {
        return jsonResponse(
          { error: 'Invalid or stateful Lighthouse instruction in RPC broadcast proxy' },
          403,
        )
      }
      for (const accIdx of ix.accountIndices) {
        if (
          accIdx !== 0 &&
          writableAccountIndices.has(accIdx) &&
          !coreReferencedAccountIndices.has(accIdx)
        ) {
          return jsonResponse(
            { error: 'Lighthouse guard instruction may not add new writable accounts' },
            403,
          )
        }
      }
    } else if (ix.programId === KLEND_PROGRAM_ID) {
      klendRefreshCount += 1
      const discOk =
        ix.data.byteLength === 8 &&
        DISC_KLEND_REFRESH_RESERVE.every((b, idx) => ix.data[idx] === b)
      if (klendRefreshCount > 1 || !discOk) {
        return jsonResponse(
          { error: 'Only a single Kamino Lending refreshReserve pre-instruction is permitted' },
          403,
        )
      }
    } else if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
      if (ix.data.byteLength !== 1 || ix.data[0] !== 1) {
        return jsonResponse(
          { error: 'Only Associated Token Program CreateIdempotent instructions are permitted' },
          403,
        )
      }
      ataCreateIdempotentCount += 1
    } else if (ix.programId === AUDREN_PROGRAM_ID) {
      const audrenErr = validateRpcSendAudrenInstruction(ix.data)
      if (audrenErr) {
        return jsonResponse({ error: audrenErr }, 403)
      }
      const tag = ix.data[0]
      if (tag === TAG_EXEC_VIA_ESCROW) {
        hasExternalCpiTx = true
      } else if (tag === TAG_DEPOSIT) {
        const flags = ix.data[6] ?? 0
        const hookStart = 14 + popcountMask(flags & 0x03)
        if (ix.accountIndices.length > hookStart) {
          hasExternalCpiTx = true
        }
      } else if (tag === TAG_TRANSACT) {
        const assetMode = ix.data[8] ?? 0
        if (assetMode === ASSET_MODE_PUBLIC) {
          const flags = ix.data[9] ?? 0
          const unwrap = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
          const hookStart = (unwrap ? 20 : 19) + popcountMask(flags & 0x07)
          if (ix.accountIndices.length > hookStart) {
            hasExternalCpiTx = true
          }
        }
      }
      audrenCount += 1
    }
  }
  if (klendRefreshCount > 0 && audrenCount < 1) {
    return jsonResponse(
      {
        error:
          'Kamino Lending refreshReserve pre-instruction requires an Audren instruction in the same transaction',
      },
      403,
    )
  }
  if (ataCreateIdempotentCount > 5 || (audrenCount === 0 && ataCreateIdempotentCount < 1)) {
    return jsonResponse(
      {
        error:
          'RPC broadcast proxy only accepts Audren transactions or 1..5 idempotent ATA setup transactions',
      },
      403,
    )
  }

  const cluster = parseCluster(body.cluster)

  // Opt-in Layer 1 signed-snapshot screening on broadcast entrypoints (disabled by default)
  if (env.SCREENING_ENABLED?.trim().toLowerCase() === 'true') {
    const loaded = await loadDepositScreeningBlockedSet(env)
    if (!loaded.ok) {
      return jsonResponse(
        { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
        503,
      )
    }

    // Resolve all v0 Address Lookup Table entries so every instruction slot is screened with zero blind spots
    let fullAccountList: Array<string | null> = [...parsedTx.staticKeys]
    let hasUnresolvedScreenedSlot = false
    if (parsedTx.addressTableLookups.length > 0) {
      const tableEntries = new Map<string, string[]>(Object.entries(getPool0LookupTable(cluster)))
      const unknownTables = Array.from(
        new Set(
          parsedTx.addressTableLookups
            .map((l) => l.tableAddress)
            .filter((addr) => !tableEntries.has(addr)),
        ),
      )
      if (unknownTables.length > 0) {
        try {
          const altRes = await solanaRpc<{
            value: Array<{ owner?: string; data?: [string, string] } | null>
          }>(env, cluster, 'getMultipleAccounts', [
            unknownTables,
            { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 8_248 } },
          ])
          for (let i = 0; i < unknownTables.length; i++) {
            const acc = altRes.value?.[i]
            if (
              !acc ||
              acc.owner !== 'AddressLookupTab1e1111111111111111111111111' ||
              !acc.data?.[0]
            ) {
              continue
            }
            const raw = fromBase64(acc.data[0])
            if (raw.byteLength < 56 || (raw.byteLength - 56) % 32 !== 0) continue
            const entries: string[] = []
            for (let off = 56; off + 32 <= raw.byteLength; off += 32) {
              entries.push(base58Encode(raw.subarray(off, off + 32)))
            }
            tableEntries.set(unknownTables[i]!, entries)
          }
        } catch {
          return jsonResponse(
            { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
            503,
          )
        }
      }
      // Solana v0 loaded account order: staticKeys || all writable lookup keys || all readonly lookup keys
      const writableLoaded: Array<string | null> = []
      const readonlyLoaded: Array<string | null> = []
      for (const lookup of parsedTx.addressTableLookups) {
        const entries = tableEntries.get(lookup.tableAddress)
        for (const idx of lookup.writableIndexes) {
          writableLoaded.push(entries && idx < entries.length ? entries[idx]! : null)
        }
        for (const idx of lookup.readonlyIndexes) {
          readonlyLoaded.push(entries && idx < entries.length ? entries[idx]! : null)
        }
      }
      fullAccountList = [...parsedTx.staticKeys, ...writableLoaded, ...readonlyLoaded]
    }

    const directAddressesToScreen = new Set<string>(signers)
    const splAccountsToDecode = new Set<string>()
    const execPostSimProbeAddrs = new Set<string>()
    let hasExecViaEscrow = false
    let hasTrailingHookAccounts = false
    const screenSlot = (
      keys: Array<string | null>,
      idx: number,
      decodeSpl = false,
      trackPostSim = false,
    ) => {
      const addr = idx >= 0 && idx < keys.length ? keys[idx] : null
      if (addr) {
        directAddressesToScreen.add(addr)
        if (decodeSpl) splAccountsToDecode.add(addr)
        if (trackPostSim) execPostSimProbeAddrs.add(addr)
      } else {
        hasUnresolvedScreenedSlot = true
      }
    }

    for (const ix of instructions) {
      const resolvedKeys = ix.accountIndices.map((idx) =>
        idx < fullAccountList.length ? (fullAccountList[idx] ?? null) : null,
      )
      if (ix.programId === LIGHTHOUSE_PROGRAM_ID || ix.programId === KLEND_PROGRAM_ID) {
        for (let k = 0; k < resolvedKeys.length; k++) {
          screenSlot(resolvedKeys, k, false)
        }
      } else if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
        screenSlot(resolvedKeys, 1, false) // ata
        screenSlot(resolvedKeys, 2, false) // owner
        screenSlot(resolvedKeys, 3, false) // mint
      } else if (ix.programId === AUDREN_PROGRAM_ID) {
        const tag = ix.data[0]
        if (tag === TAG_DEPOSIT) {
          const flags = ix.data[6] ?? 0
          const isNativeSol = (flags & DEPOSIT_FLAG_NATIVE_SOL) !== 0
          screenSlot(resolvedKeys, 0, false) // depositor
          screenSlot(resolvedKeys, 4, false) // mint
          if (!isNativeSol) {
            screenSlot(resolvedKeys, 5, true) // sourceAccount (SPL/Token-2022)
          }
          const rollCnt = popcountMask(flags & 0x03)
          for (let k = 14 + rollCnt; k < resolvedKeys.length; k++) {
            hasTrailingHookAccounts = true
            screenSlot(resolvedKeys, k, true, true) // trailing TransferHook accounts (post-sim screened)
          }
        } else if (tag === TAG_TRANSACT) {
          const assetMode = ix.data[8] ?? 0
          if (assetMode === ASSET_MODE_PUBLIC) {
            const flags = ix.data[9] ?? 0
            const unwrap = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
            const relayerFee = readU64Le(ix.data, 372)
            screenSlot(resolvedKeys, 13, false) // mint
            // Always decode SPL/Token-2022 authorities even on unwrapWsol (SystemProgram::Transfer can pay SOL into a sanctioned owner's SPL account)
            screenSlot(resolvedKeys, 16, true) // recipient_acc
            if (relayerFee > 0n) {
              screenSlot(resolvedKeys, 17, true) // relayer_fee_acc
            }
            // accounts[18] is mandatory VaultGuard PDA; unwrap_pda is accounts[19] when unwrap is set
            const hookStart = (unwrap ? 20 : 19) + popcountMask(flags & 0x07)
            for (let k = hookStart; k < resolvedKeys.length; k++) {
              hasTrailingHookAccounts = true
              screenSlot(resolvedKeys, k, true, true) // trailing TransferHook accounts (post-sim screened)
            }
          }
        } else if (tag === TAG_EXEC_VIA_ESCROW) {
          hasExecViaEscrow = true
          const flags = ix.data[9] ?? 0
          const feeOnOutput = (flags & EXEC_FLAG_FEE_ON_OUTPUT) !== 0
          const hasExtended = (flags & EXEC_FLAG_EXTENDED) !== 0
          const extFlags = hasExtended && ix.data.byteLength > 560 ? (ix.data[560] ?? 0) : 0
          const separateHookAccounts =
            hasExtended && (extFlags & EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS) !== 0
          const explicitRouterAccCount =
            separateHookAccounts && ix.data.byteLength > 561 ? (ix.data[561] ?? 0) : 0
          const relayerFee = readU64Le(ix.data, 380)
          const hasInFee = relayerFee > 0n && !feeOnOutput
          const hasOutFee = relayerFee > 0n && feeOnOutput
          screenSlot(resolvedKeys, 12, false) // routerProg
          screenSlot(resolvedKeys, 15, false) // mint_in
          // accounts[19] is mandatory input-leg VaultGuard PDA
          if (hasInFee) {
            screenSlot(resolvedKeys, 20, true, true) // input-leg fee_ata
          }
          const outLegStart = hasInFee ? 21 : 20
          screenSlot(resolvedKeys, outLegStart + 1, false) // mint_out
          if (hasOutFee) {
            screenSlot(resolvedKeys, outLegStart + 5, true, true) // output-leg fee_ata
          }
          const routerStart = outLegStart + 5 + (hasOutFee ? 1 : 0) + popcountMask(flags & 0x07)
          if (separateHookAccounts && resolvedKeys.length > routerStart + explicitRouterAccCount) {
            hasTrailingHookAccounts = true
          }
          for (let k = routerStart; k < resolvedKeys.length; k++) {
            screenSlot(resolvedKeys, k, true, true) // all external router + trailing hook accounts
          }
        }
      }
    }

    if (hasUnresolvedScreenedSlot || splAccountsToDecode.size > 64) {
      return jsonResponse(
        { error: 'Request denied by operator policy', code: 'POLICY_DENIED' },
        403,
      )
    }
    for (const addr of directAddressesToScreen) {
      if (loaded.blockedSet.has(addr)) {
        return jsonResponse(
          { error: 'Request denied by operator policy', code: 'POLICY_DENIED' },
          403,
        )
      }
    }
    if (splAccountsToDecode.size > 0) {
      try {
        const probeAddrs = Array.from(splAccountsToDecode)
        const splRes = await solanaRpc<{
          value: Array<{ owner?: string; data?: [string, string] } | null>
        }>(env, cluster, 'getMultipleAccounts', [
          probeAddrs,
          { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 165 } },
        ])
        if (!Array.isArray(splRes?.value) || splRes.value.length !== probeAddrs.length) {
          return jsonResponse(
            { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
            503,
          )
        }
        for (const acc of splRes.value) {
          if (!acc?.owner || !acc.data?.[0]) continue
          const decodedAuths = decodeSplAccountAuthorities(acc.owner, fromBase64(acc.data[0]))
          for (const authAddr of decodedAuths) {
            if (loaded.blockedSet.has(authAddr)) {
              return jsonResponse(
                { error: 'Request denied by operator policy', code: 'POLICY_DENIED' },
                403,
              )
            }
          }
        }
      } catch {
        return jsonResponse(
          { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
          503,
        )
      }
    }
    // Parity with Gateway v1 post-simulation screening: on Tag 6 ExecViaEscrow OR Token-2022
    // TransferHook CPIs, simulate and decode post-CPI SPL/Token-2022 authorities to catch mid-CPI
    // InitializeAccount3 / SetAuthority transfers to sanctioned owners (fail closed if accounts omitted).
    if ((hasExecViaEscrow || hasTrailingHookAccounts) && execPostSimProbeAddrs.size > 0) {
      const postSimAddrs = Array.from(execPostSimProbeAddrs)
      let simRes: {
        value?: {
          err?: unknown
          logs?: string[] | null
          accounts?: Array<{ owner?: string; data?: [string, string] } | null>
        }
      }
      try {
        simRes = await solanaRpc(env, cluster, 'simulateTransaction', [
          body.transactionB64,
          {
            encoding: 'base64',
            commitment: 'confirmed',
            sigVerify: false,
            replaceRecentBlockhash: true,
            accounts: {
              encoding: 'base64',
              addresses: postSimAddrs,
            },
          },
        ])
      } catch {
        return jsonResponse(
          { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
          503,
        )
      }
      if (simRes?.value?.err) {
        const logs =
          Array.isArray(simRes.value.logs) && simRes.value.logs.every((l) => typeof l === 'string')
            ? simRes.value.logs
            : undefined
        const decoded = decodeAudrenProgramError(simRes.value.err, {
          logs,
          requireProgramAttribution: true,
        })
        if (decoded) {
          return jsonResponse(
            {
              error: `${decoded.message} ${decoded.hint}`,
              code: decoded.name ?? 'SIMULATION_FAILED',
            },
            422,
          )
        }
        return jsonResponse(
          { error: 'Transaction simulation failed', code: 'SIMULATION_FAILED' },
          422,
        )
      }
      if (
        !Array.isArray(simRes?.value?.accounts) ||
        simRes.value.accounts.length !== postSimAddrs.length
      ) {
        return jsonResponse(
          { error: 'Screening service unavailable', code: 'SCREENING_UNAVAILABLE' },
          503,
        )
      }
      for (const acc of simRes.value.accounts) {
        if (!acc?.owner || !acc.data?.[0]) continue
        const decodedAuths = decodeSplAccountAuthorities(acc.owner, fromBase64(acc.data[0]))
        for (const authAddr of decodedAuths) {
          if (loaded.blockedSet.has(authAddr)) {
            return jsonResponse(
              { error: 'Request denied by operator policy', code: 'POLICY_DENIED' },
              403,
            )
          }
        }
      }
    }
  }

  const signature = await solanaRpc<string>(env, cluster, 'sendTransaction', [
    body.transactionB64,
    { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 3 },
  ])
  let slot = 0
  let confirmed = false
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 800))
    let st: {
      value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
    }
    try {
      st = await solanaRpc<{
        value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
      }>(env, cluster, 'getSignatureStatuses', [[signature]])
    } catch {
      continue
    }
    const cur = st.value?.[0]
    const isConfirmed =
      cur?.confirmationStatus === 'confirmed' || cur?.confirmationStatus === 'finalized'
    if (isConfirmed && cur?.err) {
      let txLogs: string[] | undefined
      for (let attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
          await new Promise((r) => setTimeout(r, 400))
        }
        try {
          const txDetail = await solanaRpc<{
            meta?: { logMessages?: string[] | null } | null
          } | null>(env, cluster, 'getTransaction', [
            signature,
            { encoding: 'json', commitment: 'confirmed', maxSupportedTransactionVersion: 1 },
          ])
          const rawLogs = txDetail?.meta?.logMessages
          if (Array.isArray(rawLogs) && rawLogs.every((l) => typeof l === 'string')) {
            txLogs = rawLogs
            break
          }
        } catch {
          // Best-effort log lookup; retry once for indexing lag then fall back to CPI attribution guard.
        }
      }
      const errObj = cur.err as { InstructionError?: unknown }
      const failingIxIdx =
        Array.isArray(errObj?.InstructionError) && typeof errObj.InstructionError[0] === 'number'
          ? errObj.InstructionError[0]
          : null
      const failingIxProgramId =
        failingIxIdx !== null && failingIxIdx >= 0 && failingIxIdx < instructions.length
          ? instructions[failingIxIdx]?.programId
          : undefined
      const decoded = decodeAudrenProgramError(cur.err, {
        logs: txLogs,
        requireProgramAttribution:
          Boolean(txLogs) || failingIxProgramId !== AUDREN_PROGRAM_ID || hasExternalCpiTx,
      })
      const errMsg = decoded
        ? `${decoded.message} ${decoded.hint}`
        : `On-chain error: ${JSON.stringify(cur.err)}`
      return jsonResponse({ error: errMsg, signature }, 422)
    }
    if (isConfirmed) {
      slot = cur.slot ?? 0
      confirmed = true
      break
    }
  }
  if (!confirmed) {
    return jsonResponse(
      { error: 'Transaction confirmation timed out', signature, timedOut: true },
      504,
    )
  }
  return jsonResponse({ cluster, signature, slot })
}

function normalizeGatewayCard(mint: string, card: GatewayTokenCard): ResolvedTokenInfo {
  const flagged = Array.isArray(card.trust?.flags) && card.trust!.flags!.length > 0
  const tier = typeof card.trust?.tier === 'number' ? card.trust.tier : null
  return {
    mint,
    symbol: !flagged && card.symbol?.trim() ? card.symbol.trim() : shortMint(mint),
    name: !flagged && card.name?.trim() ? card.name.trim() : 'Solana Token',
    decimals: typeof card.decimals === 'number' ? card.decimals : null,
    tokenProgram: card.tokenProgram === 'token-2022' ? TOKEN_2022_PROGRAM_ID : CLASSIC_TOKEN_PROGRAM_ID,
    logoUrl: null,
    priceUsd: typeof card.price?.mid === 'number' && card.price.mid > 0 ? card.price.mid : null,
    liquidityUsd: typeof card.liquidityUsd === 'number' && card.liquidityUsd > 0 ? card.liquidityUsd : null,
    verified: !flagged && tier !== null && tier <= 2,
    flagged,
  }
}

function normalizeJupiterToken(tok: JupiterTokenV2): ResolvedTokenInfo {
  const flagged = tok.audit?.isSus === true
  const symbol = !flagged && tok.symbol?.trim() ? tok.symbol.trim() : shortMint(tok.id)
  return {
    mint: tok.id,
    symbol,
    name: !flagged && tok.name?.trim() ? tok.name.trim() : 'Solana Token',
    decimals: typeof tok.decimals === 'number' ? tok.decimals : null,
    tokenProgram: tok.tokenProgram === TOKEN_2022_PROGRAM_ID ? TOKEN_2022_PROGRAM_ID : CLASSIC_TOKEN_PROGRAM_ID,
    logoUrl: null,
    priceUsd: typeof tok.usdPrice === 'number' && tok.usdPrice > 0 ? tok.usdPrice : null,
    liquidityUsd: typeof tok.liquidity === 'number' && tok.liquidity > 0 ? tok.liquidity : null,
    verified: !flagged && tok.isVerified === true,
    flagged,
  }
}

async function fetchJupiterTokens(env: Env, pathAndQuery: string): Promise<JupiterTokenV2[]> {
  const apiKey = env.JUPITER_API_KEY?.trim()
  if (!apiKey) return []
  let base: string
  try {
    base = resolveSafeJupiterBaseUrl(env)
  } catch {
    return []
  }
  const headers: Record<string, string> = {
    accept: 'application/json',
    'x-api-key': apiKey,
  }
  try {
    const res = await fetch(`${base}/tokens/v2/${pathAndQuery}`, {
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(5_000),
    })
    if (!res.ok) return []
    const data = (await res.json()) as unknown
    return Array.isArray(data) ? (data as JupiterTokenV2[]) : []
  } catch {
    return []
  }
}

function isInitializedSplMint(owner: string, bytes: Uint8Array): boolean {
  if (bytes.byteLength < 82 || bytes[45] !== 1) return false
  if (owner === CLASSIC_TOKEN_PROGRAM_ID) {
    return bytes.byteLength === 82
  }
  if (owner === TOKEN_2022_PROGRAM_ID) {
    if (bytes.byteLength === 82) return true
    if (bytes.byteLength < 166 || bytes[165] !== 1) return false
    for (let i = 82; i < 165; i++) {
      if (bytes[i] !== 0) return false
    }
    return true
  }
  return false
}

async function handleTokensResolve(request: Request, env: Env): Promise<Response> {
  const body = await readJsonBodyBounded<{ mints?: unknown; cluster?: string }>(request)
  const mints = Array.isArray(body?.mints) ? body!.mints.slice(0, 40).filter(isValidPubkeyStr) : []
  const cluster = parseCluster(body?.cluster)
  if (mints.length === 0) return jsonResponse({ tokens: {} })
  const out: Record<string, ResolvedTokenInfo> = {}
  if (env.GATEWAY) {
    try {
      const origin = env.TOKEN_GATEWAY_ORIGIN?.trim() || DEFAULT_GATEWAY_ORIGIN
      const res = await env.GATEWAY.fetch(`${origin}/tokens?mints=${encodeURIComponent(mints.join(','))}`)
      if (res.ok) {
        const map = (await res.json()) as Record<string, GatewayTokenCard>
        for (const [m, card] of Object.entries(map)) out[m] = normalizeGatewayCard(m, card)
      }
    } catch {
      // fall through
    }
  }
  const missingMeta = mints.filter((m) => !out[m])
  if (missingMeta.length > 0) {
    const missingSet = new Set(missingMeta)
    const rows = await fetchJupiterTokens(env, `search?query=${encodeURIComponent(missingMeta.join(','))}`)
    for (const r of rows) {
      if (missingSet.has(r.id)) out[r.id] = normalizeJupiterToken(r)
    }
  }
  // Always hydrate on-chain decimals & tokenProgram for any mint still missing metadata or decimals
  const needsChain = mints.filter((m) => !out[m] || out[m]!.decimals === null)
  if (needsChain.length > 0) {
    try {
      const res = await solanaRpc<{
        value: Array<{ data: [string, string]; owner: string } | null>
      }>(env, cluster, 'getMultipleAccounts', [
        needsChain,
        { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 4_096 } },
      ])
      needsChain.forEach((mint, idx) => {
        const acc = res.value[idx]
        if (!acc?.data?.[0]) return
        const bytes = fromBase64(acc.data[0])
        if (!isInitializedSplMint(acc.owner, bytes)) return
        const decimals = bytes[44]!
        const tokenProgram = acc.owner === TOKEN_2022_PROGRAM_ID ? TOKEN_2022_PROGRAM_ID : CLASSIC_TOKEN_PROGRAM_ID
        const prev = out[mint]
        out[mint] = prev
          ? { ...prev, decimals: prev.decimals ?? decimals, tokenProgram }
          : {
              mint,
              symbol: shortMint(mint),
              name: 'Solana Token',
              decimals,
              tokenProgram,
              logoUrl: null,
              priceUsd: null,
              liquidityUsd: null,
              verified: false,
              flagged: false,
            }
      })
    } catch {
      // Cluster RPC may be unconfigured in local preview
    }
  }
  return jsonResponse({ tokens: out })
}

function handleSwapAggregators(env: Env): Response {
  let router: AudrenSwapRouter
  try {
    router = createWebSwapRouter(env)
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : 'Invalid aggregator configuration' }, 503)
  }
  const defaultProvider = env.DEFAULT_AGGREGATOR?.trim().toLowerCase() || 'auto'
  return jsonResponse({
    ok: true,
    defaultProvider,
    aggregators: router.listProviders(),
    auditedRouters: router.getAllowedRouterPrograms(),
    excludedDexes: JUPITER_CPI_EXCLUDED_DEXES,
  })
}

async function handleSwapQuote(
  request: Request,
  env: Env,
  forcedProvider?: 'jupiter',
): Promise<Response> {
  const body = await readJsonBodyBounded<{
    cluster?: string
    provider?: string
    inputMint?: string
    outputMint?: string
    amount?: string
    amountIsNet?: boolean
    slippageBps?: number
    maxAccounts?: number
    onlyDirectRoutes?: boolean
    poolId?: number
    shardId?: number
  }>(request)
  if (!body?.inputMint || !body.outputMint || !body.amount) {
    return jsonResponse({ error: 'inputMint, outputMint, and amount are required' }, 400)
  }
  if (!isValidPubkeyStr(body.inputMint) || !isValidPubkeyStr(body.outputMint)) {
    return jsonResponse({ error: 'inputMint and outputMint must be valid 32-byte Solana pubkeys' }, 400)
  }
  if (body.inputMint === body.outputMint) {
    return jsonResponse({ error: 'inputMint and outputMint must be distinct' }, 400)
  }
  if (
    typeof body.amount !== 'string' ||
    body.amount.length > 20 ||
    !/^\d+$/.test(body.amount) ||
    BigInt(body.amount) <= 0n ||
    BigInt(body.amount) > U64_MAX
  ) {
    return jsonResponse({ error: 'amount must be a positive u64 integer string' }, 400)
  }
  const cluster = parseCluster(body.cluster)
  if (cluster !== 'mainnet') {
    return jsonResponse({ error: 'Swap aggregator routing is available on Mainnet only' }, 400)
  }

  if (body.provider !== undefined && typeof body.provider !== 'string') {
    return jsonResponse({ error: 'provider must be a string' }, 400)
  }
  const requestedProviderRaw = (
    forcedProvider ??
    body.provider ??
    (env.DEFAULT_AGGREGATOR?.trim() || 'auto')
  )
    .trim()
    .toLowerCase()
  if (requestedProviderRaw !== 'auto' && !VALID_WEB_SWAP_PROVIDERS.has(requestedProviderRaw)) {
    return jsonResponse(
      { error: `Unknown swap aggregator "${requestedProviderRaw}". Valid: auto, jupiter, dflow, okx, titan, bedrock, bloxroute` },
      400,
    )
  }

  let quoteAmount = body.amount
  let inputTransferFeeBps = 0
  let outputTransferFeeBps: number | null = null
  let outputTransferFeeMax: string | null = null
  let inputDecimals: number | null = body.inputMint === WSOL_MINT ? 9 : null
  let inputTokenProgram: string | null = body.inputMint === WSOL_MINT ? CLASSIC_TOKEN_PROGRAM_ID : null
  let outputDecimals: number | null = body.outputMint === WSOL_MINT ? 9 : null
  let outputTokenProgram: string | null = body.outputMint === WSOL_MINT ? CLASSIC_TOKEN_PROGRAM_ID : null
  const needInputMeta = body.inputMint !== WSOL_MINT
  const needInputFeeCheck = !body.amountIsNet && body.inputMint !== WSOL_MINT
  const needOutputMeta = body.outputMint !== WSOL_MINT
  if (needInputMeta || needOutputMeta) {
    try {
      const mintsToFetch = [
        ...(needInputMeta ? [body.inputMint] : []),
        ...(needOutputMeta ? [body.outputMint] : []),
      ]
      const [accRes, epochInfo] = await Promise.all([
        solanaRpc<{ value: Array<{ data: [string, string]; owner: string } | null> }>(
          env,
          cluster,
          'getMultipleAccounts',
          [mintsToFetch, { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 4_096 } }],
        ),
        needInputFeeCheck || needOutputMeta
          ? solanaRpc<{ epoch: number }>(env, cluster, 'getEpochInfo', [{ commitment: 'confirmed' }])
          : Promise.resolve(null),
      ])
      let inputNetZero = false
      let idx = 0
      if (needInputMeta) {
        const inAcc = accRes.value[idx++]
        if (inAcc?.data?.[0]) {
          const inBytes = fromBase64(inAcc.data[0])
          if (isInitializedSplMint(inAcc.owner, inBytes)) {
            inputDecimals = inBytes[44]!
            inputTokenProgram = inAcc.owner
            if (needInputFeeCheck && inAcc.owner === TOKEN_2022_PROGRAM_ID && epochInfo) {
              const fee = parseToken2022TransferFeeConfig(inBytes, epochInfo.epoch)
              if (fee) {
                const gross = BigInt(body.amount)
                const net = computeToken2022NetAmount(gross, fee)
                if (net <= 0n) {
                  inputNetZero = true
                } else {
                  quoteAmount = net.toString()
                  inputTransferFeeBps = Number(fee.bps)
                }
              }
            }
          }
        }
      }
      if (needOutputMeta) {
        const outAcc = accRes.value[idx]
        if (outAcc?.data?.[0]) {
          const outBytes = fromBase64(outAcc.data[0])
          if (isInitializedSplMint(outAcc.owner, outBytes)) {
            outputDecimals = outBytes[44]!
            outputTokenProgram = outAcc.owner
            if (outAcc.owner === TOKEN_2022_PROGRAM_ID && epochInfo) {
              const outFee = parseToken2022TransferFeeConfig(outBytes, epochInfo.epoch)
              if (outFee && outFee.bps > 0n) {
                outputTransferFeeBps = Number(outFee.bps)
                outputTransferFeeMax = outFee.maxFee.toString()
              }
            }
          }
        }
      }
      if (inputNetZero) {
        return jsonResponse(
          { error: 'Swap amount is too small after this Token-2022 token transfer fee; increase the amount.' },
          400,
          {
            ...(inputDecimals !== null ? { 'x-audren-input-decimals': String(inputDecimals) } : {}),
            ...(inputTokenProgram ? { 'x-audren-input-token-program': inputTokenProgram } : {}),
            ...(outputDecimals !== null ? { 'x-audren-output-decimals': String(outputDecimals) } : {}),
            ...(outputTokenProgram ? { 'x-audren-output-token-program': outputTokenProgram } : {}),
            ...(outputTransferFeeBps !== null
              ? { 'x-audren-output-transfer-fee-bps': String(outputTransferFeeBps) }
              : {}),
            ...(outputTransferFeeMax !== null
              ? { 'x-audren-output-transfer-fee-max': outputTransferFeeMax }
              : {}),
          },
        )
      }
    } catch (err) {
      if (!(err instanceof WorkerHttpError && err.code === 'RPC_UNCONFIGURED')) {
        throw err
      }
      // Proceed with requested amount if RPC secret is unconfigured in local preview
    }
  }

  let router: AudrenSwapRouter
  try {
    router = createWebSwapRouter(env)
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : 'Invalid aggregator configuration' }, 503)
  }

  if (body.slippageBps !== undefined && (typeof body.slippageBps !== 'number' || !Number.isFinite(body.slippageBps))) {
    return jsonResponse({ error: 'slippageBps must be a finite number' }, 400)
  }
  const rawSlippage = body.slippageBps === undefined ? 100 : body.slippageBps
  const clampedSlippageBps = Math.min(5000, Math.max(1, Math.trunc(rawSlippage)))

  if (body.maxAccounts !== undefined && (typeof body.maxAccounts !== 'number' || !Number.isFinite(body.maxAccounts))) {
    return jsonResponse({ error: 'maxAccounts must be a finite integer' }, 400)
  }
  const rawMaxAccounts = body.maxAccounts === undefined ? 28 : body.maxAccounts
  const clampedMaxAccounts = Math.min(46, Math.max(12, Math.trunc(rawMaxAccounts)))

  const poolId =
    typeof body.poolId === 'number' && Number.isInteger(body.poolId) && body.poolId >= 0 && body.poolId <= 0xffff_ffff
      ? body.poolId
      : 0
  const shardId =
    (typeof body.shardId === 'number' && Number.isInteger(body.shardId) && body.shardId >= 0 ? body.shardId : 0) %
    NUM_ESCROW_SHARDS
  const escrowPda = deriveEscrowPdaSync(poolId, shardId, AUDREN_PROGRAM_ID).address

  const metaHeaders: Record<string, string> = {
    'x-audren-net-input-amount': quoteAmount,
    'x-audren-input-transfer-fee-bps': String(inputTransferFeeBps),
    ...(inputDecimals !== null ? { 'x-audren-input-decimals': String(inputDecimals) } : {}),
    ...(inputTokenProgram ? { 'x-audren-input-token-program': inputTokenProgram } : {}),
    ...(outputDecimals !== null ? { 'x-audren-output-decimals': String(outputDecimals) } : {}),
    ...(outputTokenProgram ? { 'x-audren-output-token-program': outputTokenProgram } : {}),
    ...(outputTransferFeeBps !== null
      ? { 'x-audren-output-transfer-fee-bps': String(outputTransferFeeBps) }
      : {}),
    ...(outputTransferFeeMax !== null
      ? { 'x-audren-output-transfer-fee-max': outputTransferFeeMax }
      : {}),
  }

  try {
    const result = await router.quote({
      provider: requestedProviderRaw as SwapAggregatorSelection,
      escrowPubkey: escrowPda,
      inputMint: body.inputMint,
      outputMint: body.outputMint,
      amount: quoteAmount,
      slippageBps: clampedSlippageBps,
      maxAccounts: clampedMaxAccounts,
      onlyDirectRoutes: typeof body.onlyDirectRoutes === 'boolean' ? body.onlyDirectRoutes : undefined,
    })
    const { winner, candidates } = result
    const sanitizedCandidates = candidates.map((c) =>
      c.error ? { ...c, error: c.error.replace(/https?:\/\/\S+/gi, '[redacted-url]') } : c,
    )
    if (forcedProvider === 'jupiter') {
      return jsonResponse({ ...winner.rawQuote, provider: 'jupiter' }, 200, metaHeaders)
    }
    return jsonResponse(
      {
        ok: true,
        provider: winner.provider,
        inputMint: winner.inputMint,
        outputMint: winner.outputMint,
        inAmount: winner.inAmount,
        outAmount: winner.outAmount,
        otherAmountThreshold: winner.otherAmountThreshold,
        slippageBps: winner.slippageBps,
        priceImpactPct: winner.priceImpactPct ?? null,
        routePlan: winner.routePlan,
        latencyMs: winner.latencyMs,
        rawQuote: winner.rawQuote,
        candidates: sanitizedCandidates,
        escrowPda,
        shardId,
      },
      200,
      metaHeaders,
    )
  } catch (err) {
    const msg = (err instanceof Error ? err.message : String(err)).replace(/https?:\/\/\S+/gi, '[redacted-url]')
    const status =
      /not configured|no swap aggregators are configured/i.test(msg)
        ? 503
        : /unknown swap aggregator|disabled by router|must be/i.test(msg)
          ? 400
          : 502
    return jsonResponse({ error: msg }, status, metaHeaders)
  }
}

async function handleJupiterQuote(request: Request, env: Env): Promise<Response> {
  return handleSwapQuote(request, env, 'jupiter')
}

async function handleSwapInstructions(
  request: Request,
  env: Env,
  forcedProvider?: 'jupiter',
): Promise<Response> {
  const body = await readJsonBodyBounded<{
    cluster?: string
    provider?: string
    quoteResponse?: unknown
    poolId?: number
    shardId?: number
    inputMint?: string
    outputMint?: string
    tokenProgramIn?: string
    tokenProgramOut?: string
  }>(request)
  if (!body?.quoteResponse || typeof body.quoteResponse !== 'object' || Array.isArray(body.quoteResponse) || !body.inputMint || !body.outputMint) {
    return jsonResponse({ error: 'quoteResponse, inputMint, and outputMint are required' }, 400)
  }
  if (!isValidPubkeyStr(body.inputMint) || !isValidPubkeyStr(body.outputMint)) {
    return jsonResponse({ error: 'inputMint and outputMint must be valid 32-byte Solana pubkeys' }, 400)
  }
  if (body.inputMint === body.outputMint) {
    return jsonResponse({ error: 'inputMint and outputMint must be distinct' }, 400)
  }
  const cluster = parseCluster(body.cluster)
  if (cluster !== 'mainnet') {
    return jsonResponse({ error: 'Swap aggregator routing is available on Mainnet only' }, 400)
  }
  if (body.provider !== undefined && typeof body.provider !== 'string') {
    return jsonResponse({ error: 'provider must be a string' }, 400)
  }
  const providerId = (forcedProvider ?? body.provider ?? 'jupiter').trim().toLowerCase()
  if (!VALID_WEB_SWAP_PROVIDERS.has(providerId)) {
    return jsonResponse(
      { error: `Unknown swap aggregator "${providerId}". Valid: jupiter, dflow, okx, titan, bedrock, bloxroute` },
      400,
    )
  }
  const tpIn = body.tokenProgramIn ?? CLASSIC_TOKEN_PROGRAM_ID
  const tpOut = body.tokenProgramOut ?? CLASSIC_TOKEN_PROGRAM_ID
  if (
    !isValidPubkeyStr(tpIn) ||
    !isValidPubkeyStr(tpOut) ||
    (tpIn !== CLASSIC_TOKEN_PROGRAM_ID && tpIn !== TOKEN_2022_PROGRAM_ID) ||
    (tpOut !== CLASSIC_TOKEN_PROGRAM_ID && tpOut !== TOKEN_2022_PROGRAM_ID)
  ) {
    return jsonResponse({ error: 'tokenProgramIn and tokenProgramOut must be SPL Token or Token-2022' }, 400)
  }

  let router: AudrenSwapRouter
  try {
    router = createWebSwapRouter(env)
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : 'Invalid aggregator configuration' }, 503)
  }

  const poolId =
    typeof body.poolId === 'number' && Number.isInteger(body.poolId) && body.poolId >= 0 && body.poolId <= 0xffff_ffff
      ? body.poolId
      : 0
  const shardId =
    (typeof body.shardId === 'number' && Number.isInteger(body.shardId) && body.shardId >= 0 ? body.shardId : 0) %
    NUM_ESCROW_SHARDS
  const escrowPda = deriveEscrowPdaSync(poolId, shardId, AUDREN_PROGRAM_ID).address
  const vaultAuth = deriveVaultAuthPdaSync(poolId, AUDREN_PROGRAM_ID).address
  const escrowInAta = deriveAssociatedTokenAddressSync(escrowPda, body.inputMint, tpIn).address
  const escrowOutAta = deriveAssociatedTokenAddressSync(escrowPda, body.outputMint, tpOut).address
  const vaultInAta = deriveAssociatedTokenAddressSync(vaultAuth, body.inputMint, tpIn).address
  const vaultOutAta = deriveAssociatedTokenAddressSync(vaultAuth, body.outputMint, tpOut).address

  let built: Awaited<ReturnType<AudrenSwapRouter['buildSwapInstructions']>>
  try {
    built = await router.buildSwapInstructions({
      provider: providerId,
      quoteResponse: body.quoteResponse as Record<string, unknown>,
      escrowPubkey: escrowPda,
      inputMint: body.inputMint,
      outputMint: body.outputMint,
    })
  } catch (err) {
    const msg = (err instanceof Error ? err.message : String(err)).replace(/https?:\/\/\S+/gi, '[redacted-url]')
    const status = /not configured/i.test(msg)
      ? 503
      : /unknown swap aggregator|disabled by router|invalid .* quoteResponse|built for/i.test(msg)
        ? 400
        : 502
    return jsonResponse({ error: msg }, status)
  }

  // Resolve Address Lookup Tables AND check initialization of the 4 canonical vault/escrow ATAs
  // in a single batched RPC call so both Direct Self-Pay and Gateway v1 relayed swaps have exact
  // missingAtas without needing a DEX swap proxy in the Gateway.
  const altAddresses = (built.addressLookupTableAddresses ?? [])
    .filter((a): a is string => isValidPubkeyStr(a))
    .slice(0, 8)
  const requiredAtaCandidates: Array<{
    label: string
    ata: string
    owner: string
    mint: string
    tokenProgram: string
  }> = [
    { label: 'vaultInAta', ata: vaultInAta, owner: vaultAuth, mint: body.inputMint, tokenProgram: tpIn },
    { label: 'vaultOutAta', ata: vaultOutAta, owner: vaultAuth, mint: body.outputMint, tokenProgram: tpOut },
    { label: 'escrowInAta', ata: escrowInAta, owner: escrowPda, mint: body.inputMint, tokenProgram: tpIn },
    { label: 'escrowOutAta', ata: escrowOutAta, owner: escrowPda, mint: body.outputMint, tokenProgram: tpOut },
  ]
  const intermediateAtas =
    Array.isArray(built.intermediateEscrowAtas) && built.intermediateEscrowAtas.length > 0
      ? built.intermediateEscrowAtas
      : discoverIntermediateEscrowAtas({
          escrowPubkey: escrowPda,
          inputMint: body.inputMint,
          outputMint: body.outputMint,
          swapInstruction: built.swapInstruction,
          quoteResponse: body.quoteResponse as Record<string, unknown>,
        })
  for (const mid of intermediateAtas.slice(0, 2)) {
    requiredAtaCandidates.push({
      label: `escrowIntermediateAta:${shortMint(mid.mint)}`,
      ata: mid.ata,
      owner: mid.owner,
      mint: mid.mint,
      tokenProgram: mid.tokenProgram,
    })
  }
  const uniqueAtaCandidates = requiredAtaCandidates.filter(
    (entry, idx, arr) => arr.findIndex((other) => other.ata === entry.ata) === idx,
  )
  const lookupTables: Record<string, string[]> = {}
  const missingAtas: Array<{
    label: string
    ata: string
    owner: string
    mint: string
    tokenProgram: string
  }> = []
  const ALT_PROGRAM_ID = 'AddressLookupTab1e1111111111111111111111111'
  try {
    const batchAddrs = [...uniqueAtaCandidates.map((c) => c.ata), ...altAddresses]
    const batchRes = await solanaRpc<{
      value?: Array<{ owner?: string; data: [string, string] } | null>
    }>(env, cluster, 'getMultipleAccounts', [
      batchAddrs,
      { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 8_248 } },
    ])
    if (!Array.isArray(batchRes?.value) || batchRes.value.length !== batchAddrs.length) {
      throw new WorkerHttpError(502, 'Solana RPC returned unexpected account batch for swap setup', 'RPC_UNAVAILABLE')
    }
    uniqueAtaCandidates.forEach((cand, idx) => {
      const acc = batchRes.value![idx]
      const isInitializedAta = Boolean(acc && acc.owner === cand.tokenProgram && acc.data?.[0])
      if (!isInitializedAta) {
        missingAtas.push(cand)
      }
    })
    altAddresses.forEach((altAddr, idx) => {
      const acc = batchRes.value![uniqueAtaCandidates.length + idx]
      if (!acc || acc.owner !== ALT_PROGRAM_ID || !acc.data?.[0]) return
      const bytes = fromBase64(acc.data[0])
      if (bytes.byteLength < 56 || (bytes.byteLength - 56) % 32 !== 0) return
      const addrs: string[] = []
      for (let off = 56; off + 32 <= bytes.byteLength; off += 32) {
        addrs.push(base58Encode(bytes.subarray(off, off + 32)))
      }
      if (addrs.length > 0) lookupTables[altAddr] = addrs
    })
  } catch (err) {
    if (!(err instanceof WorkerHttpError && err.code === 'RPC_UNCONFIGURED')) {
      throw err
    }
    // Proceed without resolved ALTs / ATA presence if RPC secret is unconfigured in local preview
  }

  return jsonResponse({
    provider: built.provider,
    escrowPda,
    vaultAuth,
    escrowInAta,
    escrowOutAta,
    vaultInAta,
    vaultOutAta,
    tokenProgramIn: tpIn,
    tokenProgramOut: tpOut,
    missingAtas,
    swapInstruction: built.swapInstruction,
    addressLookupTableAddresses: built.addressLookupTableAddresses,
    lookupTables,
    computeUnitLimit: built.computeUnitLimit,
    ...(built.heapSize !== undefined ? { heapSize: built.heapSize } : {}),
    ...(built.updatedQuote !== undefined ? { updatedQuote: built.updatedQuote } : {}),
    excludedDexes: JUPITER_CPI_EXCLUDED_DEXES,
  })
}

async function handleJupiterSwapInstructions(request: Request, env: Env): Promise<Response> {
  return handleSwapInstructions(request, env, 'jupiter')
}

async function locateConfirmedDepositLeafIndex(
  env: Env,
  poolId: number,
  laneId: number,
  minLeafIndex: bigint,
  commitmentBytes: Uint8Array,
): Promise<bigint | null> {
  const subLeaves = BigInt(SUBTREE_LEAVES)
  const startPageSeq = minLeafIndex / subLeaves
  const startOffset = Number(minLeafIndex % subLeaves)
  const targets: Array<{ pageSeq: bigint; startOffset: number; pda: string }> = [
    {
      pageSeq: startPageSeq,
      startOffset,
      pda: deriveSubtreePdaSync(poolId, laneId, startPageSeq, AUDREN_PROGRAM_ID).address,
    },
    {
      pageSeq: startPageSeq + 1n,
      startOffset: 0,
      pda: deriveSubtreePdaSync(poolId, laneId, startPageSeq + 1n, AUDREN_PROGRAM_ID).address,
    },
  ]
  const pdas = targets.map((t) => t.pda)
  for (let attempt = 0; attempt < 5; attempt++) {
    if (attempt > 0) {
      await new Promise((r) => setTimeout(r, 500))
    }
    try {
      const res = await solanaRpc<{
        value: Array<{ data?: [string, string]; owner?: string } | null>
      }>(env, 'devnet', 'getMultipleAccounts', [
        pdas,
        { encoding: 'base64', commitment: 'confirmed' },
      ])
      for (let i = 0; i < targets.length; i++) {
        const acc = res.value[i]
        if (!acc?.data?.[0] || acc.owner !== AUDREN_PROGRAM_ID) continue
        const page = decodeSubtreePage(fromBase64(acc.data[0]))
        const target = targets[i]!
        if (
          page.poolId !== poolId ||
          page.laneId !== laneId ||
          page.pageSeq !== target.pageSeq
        ) {
          continue
        }
        for (let off = target.startOffset; off < page.count; off++) {
          if (bytesEqual(page.leaves[off]!, commitmentBytes)) {
            return target.pageSeq * subLeaves + BigInt(off)
          }
        }
      }
    } catch {
      // Retry on transient RPC read error or 1-slot replica lag
    }
  }
  return null
}

async function handleDevnetDeposit(request: Request, env: Env): Promise<Response> {
  const demo = decodeDemoKeypair(env)
  if (!demo) return jsonResponse({ error: 'Devnet sandbox faucet is not configured on this Worker' }, 503)
  const rlRes = enforceRateLimit(
    request,
    'devnet_deposit',
    RATE_MAX_REQUESTS,
    RATE_WINDOW_MS,
    'Devnet sandbox rate limit exceeded; retry in a few minutes',
  )
  if (rlRes) return rlRes

  const body = await readJsonBodyBounded<{
    recipientAddress?: string
    amountLamports?: string
    poolId?: number
    paymentId?: string
  }>(request)
  if (
    !body?.recipientAddress ||
    typeof body.recipientAddress !== 'string' ||
    body.recipientAddress.length > 128
  ) {
    return jsonResponse({ error: 'recipientAddress (aud1...) is required' }, 400)
  }
  let parsedAddr: ReturnType<typeof parseAudrenAddress>
  try {
    parsedAddr = parseAudrenAddress(body.recipientAddress)
  } catch {
    return jsonResponse({ error: 'Invalid recipientAddress (aud1...)' }, 400)
  }
  const amountRaw = body.amountLamports ?? '1000000'
  if (typeof amountRaw !== 'string' || amountRaw.length > 20 || !/^\d+$/.test(amountRaw)) {
    return jsonResponse({ error: 'amountLamports must be a positive integer string' }, 400)
  }
  const amount = BigInt(amountRaw)
  if (amount < MIN_DEMO_DEPOSIT_LAMPORTS || amount > MAX_DEMO_DEPOSIT_LAMPORTS) {
    return jsonResponse({ error: 'Devnet sandbox deposit must be 0.0001..0.005 SOL' }, 400)
  }

  if (body.poolId !== undefined && body.poolId !== 0) {
    return jsonResponse({ error: 'Only Devnet Pool #0 is supported' }, 400)
  }
  let paymentIdBytes: Uint8Array | undefined
  if (body.paymentId !== undefined && body.paymentId !== null) {
    if (typeof body.paymentId !== 'string') {
      return jsonResponse({ error: 'paymentId must be a string (max 14 UTF-8 bytes or 0x hex)' }, 400)
    }
    if (body.paymentId.length > 64) {
      return jsonResponse({ error: 'paymentId exceeds maximum length (14 UTF-8 bytes or 28 hex chars)' }, 400)
    }
    const trimmedPid = body.paymentId.trim()
    if (trimmedPid) {
      try {
        paymentIdBytes = encodePaymentId(trimmedPid)
      } catch (err) {
        return jsonResponse(
          { error: err instanceof Error ? err.message : 'Invalid paymentId (max 14 UTF-8 bytes or 0x hex)' },
          400,
        )
      }
    }
  }
  const poolId = 0
  const snap = await fetchPoolSnapshot(env, 'devnet', poolId)
  if (!snap.initialized) {
    return jsonResponse({ error: 'Devnet Pool #0 is not initialized yet' }, 503)
  }
  if (!snap.rootHistory) {
    return jsonResponse(
      { error: 'Pool #0 GlobalRootHistory is initializing; retry shortly' },
      503,
    )
  }
  if (snap.paused) {
    return jsonResponse(
      {
        error:
          snap.paused === 2
            ? 'Devnet Pool #0 is cryptographically hard-frozen (PAUSE_HARD_FREEZE)'
            : 'Devnet Pool #0 is currently paused',
      },
      503,
    )
  }
  if (!Number.isInteger(snap.activeLanes) || snap.activeLanes <= 0 || snap.activeLanes > NUM_LANES) {
    return jsonResponse({ error: 'Devnet Pool #0 has no active lanes yet' }, 503)
  }
  const laneId = pickRandomLaneId(snap.activeLanes)
  const lane = snap.lanes[laneId]
  if (!lane) return jsonResponse({ error: `Lane #${laneId} missing` }, 503)

  const nextLeaf = BigInt(lane.nextLeaf)
  const nfCount = BigInt(lane.nfCount)
  const subPageSeq = nextLeaf / BigInt(SUBTREE_LEAVES)
  const rootPageSeq = subPageSeq / BigInt(SUBROOTS_PER_PAGE)
  const memoPageSeq = nextLeaf / BigInt(MEMO_NOTES_PER_PAGE)

  const vaultAuth = deriveVaultAuthPdaSync(poolId, AUDREN_PROGRAM_ID).address
  const wsolVaultAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address

  const pageCandidates: Array<{ pageKind: number; pageSeq: bigint; pda: string; mandatory: boolean }> = [
    {
      pageKind: OPEN_PAGE_KIND_SUBTREE,
      pageSeq: subPageSeq,
      pda: deriveSubtreePdaSync(poolId, laneId, subPageSeq, AUDREN_PROGRAM_ID).address,
      mandatory: true,
    },
    {
      pageKind: OPEN_PAGE_KIND_SUBROOT,
      pageSeq: rootPageSeq,
      pda: deriveSubrootPdaSync(poolId, laneId, rootPageSeq, AUDREN_PROGRAM_ID).address,
      mandatory: true,
    },
    {
      pageKind: OPEN_PAGE_KIND_MEMO,
      pageSeq: memoPageSeq,
      pda: deriveMemoPdaSync(poolId, laneId, memoPageSeq, AUDREN_PROGRAM_ID).address,
      mandatory: true,
    },
  ]
  const autoOpenTargets = planAutoOpenPages({
    programId: AUDREN_PROGRAM_ID,
    poolId,
    laneId,
    nextLeaf,
    nfCount,
    numOutputs: 1,
    numNfs: 0,
  })
  const seenCandidatePdas = new Set(pageCandidates.map((c) => c.pda))
  for (const t of autoOpenTargets) {
    if (!seenCandidatePdas.has(t.pda)) {
      seenCandidatePdas.add(t.pda)
      pageCandidates.push({
        pageKind: t.pageKind,
        pageSeq: t.pageSeq,
        pda: t.pda,
        mandatory: t.mandatory,
      })
    }
  }

  const laneRentVaultPda = deriveLaneRentVaultPdaSync(poolId, laneId, AUDREN_PROGRAM_ID).address
  const reqAccounts = [...pageCandidates.map((c) => c.pda), wsolVaultAta, laneRentVaultPda, demo.pubkeyStr]
  const pageCheck = await solanaRpc<{ value?: Array<{ lamports?: number } | null> }>(
    env,
    'devnet',
    'getMultipleAccounts',
    [reqAccounts, { encoding: 'base64', commitment: 'confirmed' }],
  )
  if (!Array.isArray(pageCheck?.value) || pageCheck.value.length !== reqAccounts.length) {
    throw new WorkerHttpError(502, 'Solana RPC returned unexpected Devnet page check response', 'RPC_UNAVAILABLE')
  }
  const demoLamports = BigInt(pageCheck.value[pageCandidates.length + 2]?.lamports ?? 0)
  if (demoLamports < amount + 5_000_000n) {
    return jsonResponse(
      {
        error:
          'The shared Devnet test SOL faucet is temporarily empty. Switch to Offline WASM Sandbox mode or deposit using your own Devnet wallet.',
        code: 'FAUCET_EMPTY',
      },
      503,
    )
  }
  const rawVaultLamports = BigInt(pageCheck.value[pageCandidates.length + 1]?.lamports ?? 0)
  let vaultAvail =
    rawVaultLamports > LANE_RENT_VAULT_RESERVE_FLOOR
      ? rawVaultLamports - LANE_RENT_VAULT_RESERVE_FLOOR
      : 0n

  const ixs: V1Instruction[] = []
  let openPageCount = 0
  let createAtaCount = 0
  for (let i = 0; i < pageCandidates.length; i++) {
    if (!pageCheck.value[i]) {
      const c = pageCandidates[i]!
      const pageRent = PAGE_RENT_FALLBACK_BY_KIND[c.pageKind] ?? 72_161_280n
      if (!c.mandatory) {
        if (vaultAvail < pageRent) continue
        vaultAvail -= pageRent
      } else {
        vaultAvail = vaultAvail > pageRent ? vaultAvail - pageRent : 0n
      }
      ixs.push(
        toV1Ix(
          buildOpenPageInstruction({
            poolId,
            laneId,
            pageKind: c.pageKind,
            pageSeq: c.pageSeq,
            payer: demo.pubkeyStr,
            maxPayerDeficit: c.mandatory ? 80_000_000n : 0n,
          }),
        ),
      )
      openPageCount += 1
    }
  }
  if (!pageCheck.value[pageCandidates.length]) {
    ixs.push(
      toV1Ix(
        buildCreateAtaIdempotentInstruction({
          payer: demo.pubkeyStr,
          ata: wsolVaultAta,
          owner: vaultAuth,
          mint: WSOL_MINT,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        }),
      ),
    )
    createAtaCount += 1
  }

  const dailyReservation = reserveDevnetDailyFaucet(amount)
  if (!dailyReservation.allowed) {
    return jsonResponse(
      { error: 'Daily Devnet sandbox faucet budget reached; retry after UTC midnight' },
      429,
      { 'retry-after': '3600' },
    )
  }

  const mintBytes = base58Decode(WSOL_MINT)
  const { tweak, blinding, memo } = encryptNoteMemo(
    parsedAddr.viewPk,
    crypto.getRandomValues(new Uint8Array(32)),
    amount,
    mintBytes,
    paymentIdBytes,
  )
  const spendPkFr = frFromBeBytesStrict(parsedAddr.spendPk)
  const stealthOwner = deriveStealthOwner(spendPkFr, tweak)
  const assetId = deriveAssetId(mintBytes)
  const commitment = computeNoteCommitment(stealthOwner, assetId, amount, blinding)

  ixs.push(
    toV1Ix(
      buildDepositInstruction({
        poolId,
        laneId,
        subPageSeq,
        rootPageSeq,
        memoPageSeq,
        depositor: demo.pubkeyStr,
        nativeSol: true,
        amount,
        stealthOwner,
        blinding,
        memo,
      }),
    ),
  )

  const cuLimit = recommendedDepositCuLimit({ openPageCount, createAtaCount })
  let tx: Awaited<ReturnType<typeof sendAndConfirmV1>>
  try {
    tx = await sendAndConfirmV1(env, 'devnet', demo, ixs, cuLimit)
  } catch (err) {
    if (!(err instanceof TxConfirmationTimeoutError)) {
      releaseDevnetDailyFaucet(amount)
    }
    throw err
  }

  const commitmentBytes = frToBeBytes(commitment)
  const verifiedLeafIndex = await locateConfirmedDepositLeafIndex(
    env,
    poolId,
    laneId,
    nextLeaf,
    commitmentBytes,
  )
  if (verifiedLeafIndex === null) {
    return jsonResponse(
      {
        error:
          'Confirmed Devnet deposit commitment was not yet visible in SubtreePage; retry shortly',
        signature: tx.signature,
      },
      503,
    )
  }

  return jsonResponse({
    cluster: 'devnet',
    poolId,
    laneId,
    leafIndex: verifiedLeafIndex.toString(),
    amountLamports: amount.toString(),
    commitmentHex: toHex(commitmentBytes),
    memoB64: toBase64(memo),
    ...tx,
  })
}

async function handleDevnetRelaySubmit(request: Request, env: Env): Promise<Response> {
  const demo = decodeDemoKeypair(env)
  if (!demo) return jsonResponse({ error: 'Devnet sandbox relayer is not configured on this Worker' }, 503)
  const rlRes = enforceRateLimit(
    request,
    'devnet_relay',
    RELAY_RATE_MAX,
    RATE_WINDOW_MS,
    'Devnet sandbox relay rate limit exceeded',
  )
  if (rlRes) return rlRes

  const body = await readJsonBodyBounded<{
    cluster?: string
    instructionDataB64?: string
    accounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
    computeUnitLimit?: number
  }>(request)
  if (body?.cluster && body.cluster !== 'devnet') {
    return jsonResponse({ error: 'apps/web only relays Devnet sandbox transactions; use gateway.audren.xyz for Mainnet' }, 403)
  }
  if (
    !body?.instructionDataB64 ||
    typeof body.instructionDataB64 !== 'string' ||
    body.instructionDataB64.length > 5_400 ||
    !Array.isArray(body.accounts) ||
    body.accounts.length < 12 ||
    body.accounts.length > 62
  ) {
    return jsonResponse({ error: 'Valid instructionDataB64 and 12..62 accounts are required' }, 400)
  }

  let ixData: Uint8Array
  try {
    ixData = fromBase64(body.instructionDataB64)
  } catch {
    return jsonResponse({ error: 'instructionDataB64 must be valid base64' }, 400)
  }
  if (ixData.byteLength < 12) {
    return jsonResponse({ error: `Instruction data too short (${ixData.byteLength} B)` }, 400)
  }
  const tag = ixData[0]
  if (tag !== TAG_TRANSACT) {
    return jsonResponse(
      { error: 'Devnet sandbox relay only accepts private Audren Transact (Tag 5) instructions' },
      403,
    )
  }
  const transactAssetMode = ixData[8]!
  if (transactAssetMode !== ASSET_MODE_PRIVATE) {
    return jsonResponse(
      { error: 'Devnet sandbox relay only accepts private Transact (ASSET_MODE_PRIVATE) instructions' },
      403,
    )
  }
  if (ixData.byteLength < 380 || ixData.byteLength > 4_000) {
    return jsonResponse(
      { error: `Instruction data length out of bounds (${ixData.byteLength}; expected 380..4000)` },
      400,
    )
  }
  const dv = new DataView(ixData.buffer, ixData.byteOffset, ixData.byteLength)
  const poolId = dv.getUint32(1, true)
  if (poolId !== 0) {
    return jsonResponse({ error: `Only canonical Pool #0 is permitted (got pool_id=${poolId})` }, 400)
  }
  if (ixData[5] !== 0) {
    return jsonResponse({ error: `Unsupported vk_id (${ixData[5]}); only vk_id=0 is permitted` }, 400)
  }
  const outLaneId = ixData[6]!
  const maskByte = ixData[7]!
  if ((maskByte & ~0b111) !== 0) {
    return jsonResponse({ error: `Invalid output mask byte (${maskByte})` }, 400)
  }
  const rootRingKind = ixData[10]!
  const rootRingIdx = ixData[11]!
  if (rootRingKind === ROOT_RING_SLOT) {
    if (rootRingIdx >= SLOT_RING_LEN) {
      return jsonResponse({ error: `rootRingIdx ${rootRingIdx} out of bounds for slot ring` }, 400)
    }
  } else if (rootRingKind === ROOT_RING_EPOCH) {
    if (rootRingIdx >= EPOCH_RING_LEN) {
      return jsonResponse({ error: `rootRingIdx ${rootRingIdx} out of bounds for epoch ring` }, 400)
    }
  } else {
    return jsonResponse({ error: `Invalid rootRingKind (${rootRingKind})` }, 400)
  }

  const maskPopcount =
    ((maskByte & 1) !== 0 ? 1 : 0) +
    ((maskByte & 2) !== 0 ? 1 : 0) +
    ((maskByte & 4) !== 0 ? 1 : 0)
  const flagsByte = ixData[9]!
  if ((flagsByte & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0) {
    return jsonResponse({ error: 'WITHDRAW_FLAG_UNWRAP_WSOL is not permitted on private Transact' }, 403)
  }
  if ((flagsByte & ~0x0f) !== 0) {
    return jsonResponse({ error: `Invalid Transact flags byte (${flagsByte})` }, 400)
  }
  const expectedLen = 380 + maskPopcount * 106
  if (ixData.byteLength !== expectedLen) {
    return jsonResponse(
      { error: `Invalid Transact instruction length (${ixData.byteLength} != ${expectedLen})` },
      400,
    )
  }
  const publicAmountOut = readU64Le(ixData, 364)
  const relayerFeeAmount = readU64Le(ixData, 372)
  if (publicAmountOut !== 0n || relayerFeeAmount !== 0n) {
    return jsonResponse(
      { error: 'Private Devnet Transact requires publicAmountOut == 0 and relayerFeeAmount == 0' },
      400,
    )
  }
  const rolloverCount =
    ((flagsByte & 1) !== 0 ? 1 : 0) +
    ((flagsByte & 2) !== 0 ? 1 : 0) +
    ((flagsByte & 4) !== 0 ? 1 : 0)
  const expectedAccounts = 12 + rolloverCount
  if (body.accounts.length !== expectedAccounts) {
    return jsonResponse(
      { error: `Private Transact requires exactly ${expectedAccounts} accounts (got ${body.accounts.length})` },
      400,
    )
  }
  if (body.accounts[11]?.pubkey !== SYSTEM_PROGRAM_ID) {
    return jsonResponse({ error: `accounts[11] must be System Program (${SYSTEM_PROGRAM_ID})` }, 400)
  }

  const payerAcc = body.accounts[0]
  if (!payerAcc || payerAcc.pubkey !== demo.pubkeyStr || !payerAcc.isSigner || !payerAcc.isWritable) {
    return jsonResponse(
      { error: `accounts[0] must be Devnet sandbox relayer ${demo.pubkeyStr} (writable signer)` },
      400,
    )
  }
  const pool0Pda = derivePoolPdaSync(0, AUDREN_PROGRAM_ID).address
  if (body.accounts[1]?.pubkey !== pool0Pda) {
    return jsonResponse({ error: `accounts[1] must be canonical Pool #0 (${pool0Pda})` }, 400)
  }
  const rootsPda = deriveRootsPdaSync(0, AUDREN_PROGRAM_ID).address
  if (body.accounts[2]?.pubkey !== rootsPda) {
    return jsonResponse({ error: `accounts[2] must be canonical GlobalRootHistory (${rootsPda})` }, 400)
  }
  const expectRootsWritable = maskByte !== 0
  if (Boolean(body.accounts[2]?.isWritable) !== expectRootsWritable) {
    return jsonResponse(
      {
        error: expectRootsWritable
          ? 'accounts[2] (GlobalRootHistory) must be writable when outputs are created'
          : 'accounts[2] (GlobalRootHistory) must be read-only when output_mask is 0',
      },
      400,
    )
  }

  const snap = await fetchPoolSnapshot(env, 'devnet', 0)
  if (!snap.initialized) {
    return jsonResponse({ error: 'Devnet Pool #0 is not initialized yet' }, 503)
  }
  if (!snap.rootHistory) {
    return jsonResponse(
      { error: 'Pool #0 GlobalRootHistory is initializing; retry shortly' },
      503,
    )
  }
  if (snap.paused) {
    return jsonResponse(
      {
        error:
          snap.paused === 2
            ? 'Devnet Pool #0 is cryptographically hard-frozen (PAUSE_HARD_FREEZE); spends are disabled'
            : 'Devnet Pool #0 is currently paused; private sends are temporarily disabled',
      },
      503,
    )
  }
  if (outLaneId >= snap.activeLanes) {
    return jsonResponse(
      { error: `out_lane_id ${outLaneId} out of bounds (active_lanes=${snap.activeLanes})` },
      400,
    )
  }
  const expectedLanePda = deriveLanePdaSync(0, outLaneId, AUDREN_PROGRAM_ID).address
  if (body.accounts[5]?.pubkey !== expectedLanePda) {
    return jsonResponse(
      { error: `accounts[5] must match lane #${outLaneId} PDA (${expectedLanePda})` },
      400,
    )
  }

  const guardian0Pda = deriveGuardianPdaSync(0, AUDREN_PROGRAM_ID).address
  const vaultAuth0Pda = deriveVaultAuthPdaSync(0, AUDREN_PROGRAM_ID).address
  const decodedAccounts: V1Instruction['accounts'] = []
  for (let i = 0; i < body.accounts.length; i++) {
    const a = body.accounts[i]
    if (!a || typeof a.pubkey !== 'string') {
      return jsonResponse({ error: `Missing pubkey at accounts[${i}]` }, 400)
    }
    if (i > 0 && a.isSigner) {
      return jsonResponse({ error: 'Only accounts[0] (relayer fee payer) may sign a relayed transaction' }, 400)
    }
    if (i !== 2 && a.pubkey === rootsPda) {
      return jsonResponse(
        { error: `GlobalRootHistory (${rootsPda}) is only permitted at accounts[2] (duplicate at accounts[${i}])` },
        400,
      )
    }
    if (
      i >= 12 &&
      (a.pubkey === pool0Pda ||
        a.pubkey === guardian0Pda ||
        a.pubkey === vaultAuth0Pda ||
        a.pubkey === AUDREN_PROGRAM_ID)
    ) {
      return jsonResponse(
        { error: `Rollover account slot accounts[${i}] cannot reference Audren pool/guardian/vault custody accounts` },
        400,
      )
    }
    const pk = decodePubkeyChecked(a.pubkey)
    if (!pk) {
      return jsonResponse({ error: `Invalid 32-byte Solana pubkey at accounts[${i}]` }, 400)
    }
    decodedAccounts.push({ pubkey: pk, isSigner: Boolean(a.isSigner), isWritable: Boolean(a.isWritable) })
  }

  // Ensure primary, atomic rollover, and >=90% lookahead pages exist on Devnet Pool #0 outLaneId
  const preIxs: V1Instruction[] = []
  const outputCount = maskPopcount
  const nf1Off = 236
  let hasNf1 = false
  for (let i = 0; i < 32; i++) {
    if (ixData[nf1Off + i] !== 0) {
      hasNf1 = true
      break
    }
  }
  const spentNullifiers = hasNf1 ? 2 : 1
  const laneRes = await solanaRpc<{ value?: Array<{ lamports?: number; data?: [string, string] } | null> }>(
    env,
    'devnet',
    'getMultipleAccounts',
    [[expectedLanePda, demo.pubkeyStr], { encoding: 'base64', commitment: 'confirmed' }],
  )
  if (!Array.isArray(laneRes?.value) || laneRes.value.length !== 2) {
    throw new WorkerHttpError(502, 'Solana RPC returned unexpected Devnet lane state response', 'RPC_UNAVAILABLE')
  }
  const demoRelayerLamports = BigInt(laneRes.value[1]?.lamports ?? 0)
  if (demoRelayerLamports < 5_000_000n) {
    return jsonResponse(
      {
        error:
          'The shared Devnet sandbox relayer is temporarily out of test SOL. Use Offline WASM Sandbox mode or submit directly with your own Devnet wallet.',
        code: 'FAUCET_EMPTY',
      },
      503,
    )
  }
  const laneRaw = laneRes.value[0]?.data?.[0]
  if (laneRaw) {
    const hdr = decodeLaneHeader(fromBase64(laneRaw))
    const roll = computePageRollovers({
      leafCount: hdr.nextLeaf,
      outputCount,
      nfCount: hdr.nfCount,
      spentNullifiers,
    })
    const neededPages: Array<{ pageKind: number; pageSeq: bigint; pda: string; mandatory: boolean }> = []
    const seenPagePdas = new Set<string>()
    const addPage = (pageKind: number, pageSeq: bigint, pda: string, mandatory = true) => {
      if (seenPagePdas.has(pda)) return
      seenPagePdas.add(pda)
      neededPages.push({ pageKind, pageSeq, pda, mandatory })
    }
    if (outputCount > 0) {
      addPage(
        OPEN_PAGE_KIND_SUBTREE,
        BigInt(roll.outSubSeq),
        deriveSubtreePdaSync(0, outLaneId, BigInt(roll.outSubSeq), AUDREN_PROGRAM_ID).address,
        true,
      )
      addPage(
        OPEN_PAGE_KIND_SUBROOT,
        BigInt(roll.outRootSeq),
        deriveSubrootPdaSync(0, outLaneId, BigInt(roll.outRootSeq), AUDREN_PROGRAM_ID).address,
        true,
      )
      addPage(
        OPEN_PAGE_KIND_MEMO,
        BigInt(roll.outMemoSeq),
        deriveMemoPdaSync(0, outLaneId, BigInt(roll.outMemoSeq), AUDREN_PROGRAM_ID).address,
        true,
      )
    }
    addPage(
      OPEN_PAGE_KIND_NULLIFIER,
      BigInt(roll.nfPageSeq),
      deriveNfPagePdaSync(0, outLaneId, BigInt(roll.nfPageSeq), AUDREN_PROGRAM_ID).address,
      true,
    )
    if (outputCount > 0 && roll.nextSubSeq !== undefined) {
      const s = BigInt(roll.nextSubSeq)
      addPage(OPEN_PAGE_KIND_SUBTREE, s, deriveSubtreePdaSync(0, outLaneId, s, AUDREN_PROGRAM_ID).address, true)
    }
    if (outputCount > 0 && roll.nextRootSeq !== undefined) {
      const s = BigInt(roll.nextRootSeq)
      addPage(OPEN_PAGE_KIND_SUBROOT, s, deriveSubrootPdaSync(0, outLaneId, s, AUDREN_PROGRAM_ID).address, true)
    }
    if (outputCount > 0 && roll.nextMemoSeq !== undefined) {
      const s = BigInt(roll.nextMemoSeq)
      addPage(OPEN_PAGE_KIND_MEMO, s, deriveMemoPdaSync(0, outLaneId, s, AUDREN_PROGRAM_ID).address, true)
    }
    if (roll.nextNfSeq !== undefined) {
      const s = BigInt(roll.nextNfSeq)
      addPage(OPEN_PAGE_KIND_NULLIFIER, s, deriveNfPagePdaSync(0, outLaneId, s, AUDREN_PROGRAM_ID).address, true)
    }
    for (const target of planAutoOpenPages({
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      laneId: outLaneId,
      nextLeaf: hdr.nextLeaf,
      nfCount: hdr.nfCount,
      numOutputs: outputCount,
      numNfs: spentNullifiers,
    })) {
      addPage(target.pageKind, target.pageSeq, target.pda, target.mandatory)
    }
    const laneRentVaultPda = deriveLaneRentVaultPdaSync(0, outLaneId, AUDREN_PROGRAM_ID).address
    const pageCheck = await solanaRpc<{ value: Array<{ lamports?: number } | null> }>(
      env,
      'devnet',
      'getMultipleAccounts',
      [[...neededPages.map((p) => p.pda), laneRentVaultPda], { encoding: 'base64', commitment: 'confirmed' }],
    )
    const rawVaultLamports = BigInt(pageCheck.value[neededPages.length]?.lamports ?? 0)
    let vaultAvail =
      rawVaultLamports > LANE_RENT_VAULT_RESERVE_FLOOR
        ? rawVaultLamports - LANE_RENT_VAULT_RESERVE_FLOOR
        : 0n
    for (let i = 0; i < neededPages.length; i++) {
      if (!pageCheck.value[i]) {
        const p = neededPages[i]!
        const pageRent = PAGE_RENT_FALLBACK_BY_KIND[p.pageKind] ?? 72_161_280n
        if (!p.mandatory) {
          if (vaultAvail < pageRent) continue
          vaultAvail -= pageRent
        } else {
          vaultAvail = vaultAvail > pageRent ? vaultAvail - pageRent : 0n
        }
        preIxs.push(
          toV1Ix(
            buildOpenPageInstruction({
              poolId: 0,
              laneId: outLaneId,
              pageKind: p.pageKind,
              pageSeq: p.pageSeq,
              payer: demo.pubkeyStr,
              maxPayerDeficit: p.mandatory ? 80_000_000n : 0n,
            }),
          ),
        )
      }
    }
  }

  // Reserve daily Devnet sandbox relay rent budget ONLY after all payload & RPC preflight
  // validation succeeds, and release on non-timeout broadcast errors (matching handleDevnetDeposit).
  const dailyRelayReserve = reserveDevnetDailyFaucet(4_000_000n)
  if (!dailyRelayReserve.allowed) {
    return jsonResponse(
      { error: 'Devnet sandbox daily budget reached; try again tomorrow or use Direct Self-Pay.' },
      429,
      { 'retry-after': '3600' },
    )
  }

  const ix: V1Instruction = {
    programId: base58Decode(AUDREN_PROGRAM_ID),
    accounts: decodedAccounts,
    data: ixData,
  }
  const defaultCu = recommendedTransactCuLimit({
    assetMode: ASSET_MODE_PRIVATE,
    outputMask: maskByte,
    hasTransferHook: false,
    openPageCount: preIxs.length,
  })
  const rawCu =
    typeof body.computeUnitLimit === 'number' && Number.isFinite(body.computeUnitLimit)
      ? Math.trunc(body.computeUnitLimit) + preIxs.length * CU_LIMIT_OPEN_PAGE
      : defaultCu
  const cuLimit = Math.min(1_400_000, Math.max(CU_LIMIT_TRANSACT_FULL_EXIT, rawCu))
  let tx: Awaited<ReturnType<typeof sendAndConfirmV1>>
  try {
    tx = await sendAndConfirmV1(env, 'devnet', demo, [...preIxs, ix], cuLimit)
  } catch (err) {
    if (!(err instanceof TxConfirmationTimeoutError)) {
      releaseDevnetDailyFaucet(4_000_000n)
    }
    throw err
  }
  return jsonResponse({ cluster: 'devnet', relayerPubkey: demo.pubkeyStr, ...tx })
}

async function handleDefiKaminoQuote(url: URL, env: Env): Promise<Response> {
  const action = (url.searchParams.get('action') ?? '').trim()
  const rawAmt = (url.searchParams.get('amount') ?? '').trim()
  if (
    action !== 'klend_supply' &&
    action !== 'klend_redeem' &&
    action !== 'kvault_deposit' &&
    action !== 'kvault_withdraw'
  ) {
    return jsonResponse({ error: 'Invalid Kamino action' }, 400)
  }
  if (rawAmt.length === 0 || rawAmt.length > 20 || !/^\d+$/.test(rawAmt)) {
    return jsonResponse({ error: 'Invalid amount (expected integer base units)' }, 400)
  }
  const amountIn = BigInt(rawAmt)
  if (amountIn <= 0n || amountIn > U64_MAX) {
    return jsonResponse({ error: 'Amount out of u64 bounds' }, 400)
  }

  const RATE_SCALE_NUM = 1_000_000_000_000
  const RATE_SCALE = BigInt(RATE_SCALE_NUM)
  const scaleAmountByRate = (amt: bigint, rate: number): bigint | null => {
    if (!Number.isFinite(rate) || rate <= 0 || rate > 1e12) return null
    const scaled = BigInt(Math.floor(rate * RATE_SCALE_NUM))
    if (scaled <= 0n) return null
    const out = (amt * scaled) / RATE_SCALE
    if (out <= 0n || out > U64_MAX) return null
    return out
  }

  if (action === 'klend_supply' || action === 'klend_redeem') {
    const [metricsRes, cUsdcSupply] = await Promise.all([
      fetch(
        `https://api.kamino.finance/kamino-market/${KLEND_MAIN_MARKET}/reserves/metrics?env=mainnet-beta`,
        { redirect: 'manual', signal: AbortSignal.timeout(10_000) },
      ),
      solanaRpc<{ value?: { amount?: string; uiAmountString?: string } }>(
        env,
        'mainnet',
        'getTokenSupply',
        [KLEND_CUSDC_MINT],
      ),
    ])
    if (
      metricsRes.type === 'opaqueredirect' ||
      (metricsRes.status >= 300 && metricsRes.status < 400)
    ) {
      return jsonResponse({ error: 'Kamino Lending metrics returned unexpected redirect' }, 502)
    }
    if (!metricsRes.ok) {
      return jsonResponse({ error: `Kamino Lending metrics HTTP ${metricsRes.status}` }, 502)
    }
    let reserves: Array<{
      reserve?: string
      totalSupply?: string
      supplyApy?: string
      totalSupplyUsd?: string
    }>
    try {
      const parsed = (await metricsRes.json()) as unknown
      if (!Array.isArray(parsed)) throw new Error('expected array')
      reserves = parsed as typeof reserves
    } catch {
      return jsonResponse({ error: 'Malformed Kamino Lending metrics payload' }, 502)
    }
    const usdcReserve = reserves.find((r) => r.reserve === KLEND_USDC_RESERVE)
    const totalSupplyUi = Number(usdcReserve?.totalSupply ?? '0')
    const cUsdcUi = Number(cUsdcSupply?.value?.uiAmountString ?? '0')
    if (!Number.isFinite(totalSupplyUi) || !Number.isFinite(cUsdcUi) || totalSupplyUi <= 0 || cUsdcUi <= 0) {
      return jsonResponse({ error: 'Unable to compute live Kamino Lending exchange rate' }, 502)
    }
    const usdcPerCUsdc = totalSupplyUi / cUsdcUi
    const supplyApyNum = Number(usdcReserve?.supplyApy ?? '0')
    const tvlUsdNum = Number(usdcReserve?.totalSupplyUsd ?? '0')
    const rate = action === 'klend_supply' ? 1 / usdcPerCUsdc : usdcPerCUsdc
    const expectedOut = scaleAmountByRate(amountIn, rate)
    if (expectedOut === null) {
      return jsonResponse(
        { error: 'Amount too small or exceeds u64 bounds at current Kamino Lending rate' },
        400,
      )
    }
    return jsonResponse({
      action,
      protocolName: 'Kamino Lending',
      marketName: 'Main Market · USDC Reserve',
      inMint: action === 'klend_supply' ? USDC_MAINNET_MINT : KLEND_CUSDC_MINT,
      outMint: action === 'klend_supply' ? KLEND_CUSDC_MINT : USDC_MAINNET_MINT,
      inSymbol: action === 'klend_supply' ? 'USDC' : 'cUSDC',
      outSymbol: action === 'klend_supply' ? 'cUSDC' : 'USDC',
      amountIn: amountIn.toString(),
      expectedOut: expectedOut.toString(),
      rate,
      apyPct: Number.isFinite(supplyApyNum) ? Number((supplyApyNum * 100).toFixed(2)) : null,
      tvlUsd: Number.isFinite(tvlUsdNum) && tvlUsdNum > 0 ? Math.round(tvlUsdNum) : null,
      tokensAvailableUnits: null,
      useDisinvestWithdraw: false,
    })
  }

  const vaultRes = await fetch(
    `https://api.kamino.finance/kvaults/vaults/${KVAULT_PRIME_USDC_STATE}/metrics`,
    {
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    },
  )
  if (
    vaultRes.type === 'opaqueredirect' ||
    (vaultRes.status >= 300 && vaultRes.status < 400)
  ) {
    return jsonResponse({ error: 'Kamino Vault metrics returned unexpected redirect' }, 502)
  }
  if (!vaultRes.ok) {
    return jsonResponse({ error: `Kamino Vault metrics HTTP ${vaultRes.status}` }, 502)
  }
  let metrics: {
    tokensPerShare?: string
    apy?: string
    apyActual?: string
    tokensAvailable?: string
    tokensInvested?: string
  }
  try {
    const parsed = (await vaultRes.json()) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('expected object')
    }
    metrics = parsed as typeof metrics
  } catch {
    return jsonResponse({ error: 'Malformed Kamino Vault metrics payload' }, 502)
  }
  const tokensPerShare = Number(metrics.tokensPerShare ?? '0')
  if (!Number.isFinite(tokensPerShare) || tokensPerShare <= 0) {
    return jsonResponse({ error: 'Unable to compute live Kamino Vault share price' }, 502)
  }
  const rate = action === 'kvault_deposit' ? 1 / tokensPerShare : tokensPerShare
  const expectedOut = scaleAmountByRate(amountIn, rate)
  if (expectedOut === null) {
    return jsonResponse(
      { error: 'Amount too small or exceeds u64 bounds at current Kamino Vault share price' },
      400,
    )
  }
  const availUi = Number(metrics.tokensAvailable ?? '0')
  const availUnits =
    Number.isFinite(availUi) && availUi >= 0 && availUi <= 1e12
      ? BigInt(Math.floor(availUi * 1e6))
      : 0n
  const apyNum = Number(metrics.apyActual ?? metrics.apy ?? '0')
  const tvlNum = (Number(metrics.tokensAvailable ?? '0') || 0) + (Number(metrics.tokensInvested ?? '0') || 0)
  return jsonResponse({
    action,
    protocolName: 'Kamino Yield Vault',
    marketName: 'Prime USDC Vault',
    inMint: action === 'kvault_deposit' ? USDC_MAINNET_MINT : KVAULT_PRIME_USDC_SHARES_MINT,
    outMint: action === 'kvault_deposit' ? KVAULT_PRIME_USDC_SHARES_MINT : USDC_MAINNET_MINT,
    inSymbol: action === 'kvault_deposit' ? 'USDC' : 'kPrimeUSDC',
    outSymbol: action === 'kvault_deposit' ? 'kPrimeUSDC' : 'USDC',
    amountIn: amountIn.toString(),
    expectedOut: expectedOut.toString(),
    rate,
    apyPct: Number.isFinite(apyNum) ? Number((apyNum * 100).toFixed(2)) : null,
    tvlUsd: Number.isFinite(tvlNum) && tvlNum > 0 ? Number(tvlNum.toFixed(2)) : null,
    tokensAvailableUnits: availUnits.toString(),
    useDisinvestWithdraw: action === 'kvault_withdraw' && expectedOut > availUnits,
  })
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)

    const canonicalHost = env.CANONICAL_HOST?.trim().toLowerCase()
    if (canonicalHost && url.hostname.toLowerCase() === `www.${canonicalHost}`) {
      url.hostname = canonicalHost
      return Response.redirect(url.toString(), 301)
    }

    try {
      if (request.method === 'POST' && url.pathname.startsWith('/api/')) {
        const postGuardRes = enforceApiPostGuard(request, url)
        if (postGuardRes) return postGuardRes
      }

      if (url.pathname === '/api/pool' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        const cluster = parseCluster(url.searchParams.get('cluster'))
        const poolId = Number(url.searchParams.get('poolId') ?? '0')
        const safePoolId = Number.isInteger(poolId) && poolId >= 0 && poolId <= 0xffff_ffff ? poolId : 0
        return jsonResponse(await fetchPoolSnapshot(env, cluster, safePoolId), 200, {
          'access-control-allow-origin': '*',
        })
      }

      if (url.pathname === '/api/devnet/pool' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        const demo = decodeDemoKeypair(env)
        const snap = await fetchPoolSnapshot(env, 'devnet', 0)
        let faucetLamports: number | null = null
        if (demo && (env.DEVNET_RPC_URL?.trim() || env.DEVNET_RPC_FALLBACK_URL?.trim())) {
          const bal = await solanaRpc<{ value: number }>(env, 'devnet', 'getBalance', [
            demo.pubkeyStr,
            { commitment: 'confirmed' },
          ]).catch(() => null)
          faucetLamports = bal?.value ?? null
        }
        return jsonResponse({
          ...snap,
          relayerAvailable: Boolean(demo),
          relayerAddress: demo?.pubkeyStr ?? null,
          faucetLamports,
        })
      }

      if (url.pathname === '/api/devnet/deposit' && request.method === 'POST') {
        return await handleDevnetDeposit(request, env)
      }

      if (url.pathname === '/api/rpc/accounts' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleRpcAccounts(request, env)
      }

      if (url.pathname === '/api/wallet/balances' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_tx_prep',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Wallet balance rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleWalletBalances(url, env)
      }

      if (url.pathname === '/api/rpc/blockhash' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_tx_prep',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Blockhash rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleRpcBlockhash(url, env)
      }

      if (url.pathname === '/api/rpc/send' && request.method === 'POST') {
        return await handleRpcSend(request, env)
      }

      if (url.pathname === '/api/tokens/resolve' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleTokensResolve(request, env)
      }

      if (url.pathname === '/api/defi/kamino-quote' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleDefiKaminoQuote(url, env)
      }

      if (url.pathname === '/api/swap/aggregators' && request.method === 'GET') {
        const rlRes = enforceRateLimit(
          request,
          'api_read',
          RATE_MAX_READ_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'API read rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return handleSwapAggregators(env)
      }

      if (url.pathname === '/api/swap/quote' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_jupiter',
          RATE_MAX_JUPITER_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Swap quote rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleSwapQuote(request, env)
      }

      if (url.pathname === '/api/swap/instructions' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_jupiter',
          RATE_MAX_JUPITER_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Swap routing rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleSwapInstructions(request, env)
      }

      if (url.pathname === '/api/jupiter/quote' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_jupiter',
          RATE_MAX_JUPITER_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Swap quote rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleJupiterQuote(request, env)
      }

      if (url.pathname === '/api/jupiter/swap-instructions' && request.method === 'POST') {
        const rlRes = enforceRateLimit(
          request,
          'api_jupiter',
          RATE_MAX_JUPITER_PER_MIN,
          RATE_WINDOW_SHORT_MS,
          'Swap routing rate limit exceeded; retry shortly',
        )
        if (rlRes) return rlRes
        return await handleJupiterSwapInstructions(request, env)
      }

      if (url.pathname === '/api/relay/submit' && request.method === 'POST') {
        return await handleDevnetRelaySubmit(request, env)
      }

      return env.ASSETS.fetch(request)
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonResponse({ error: err.message }, 413)
      }
      if (err instanceof WorkerHttpError) {
        const msg = err.message.replace(/https?:\/\/\S+/gi, '[redacted-url]')
        return jsonResponse({ error: msg, ...(err.code ? { code: err.code } : {}) }, err.status)
      }
      if (err instanceof TxConfirmationTimeoutError) {
        return jsonResponse(
          { error: err.message, signature: err.signature, timedOut: true },
          504,
        )
      }
      const rawMsg = err instanceof Error ? err.message : String(err)
      const msg = rawMsg.replace(/https?:\/\/\S+/gi, '[redacted-url]')
      return jsonResponse({ error: msg }, 500)
    }
  },
}

export default worker
