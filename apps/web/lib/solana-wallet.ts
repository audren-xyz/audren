/**
 * Browser Wallet Discovery, Signing & Transaction Compilation via `@solana/kit` (anza-xyz/kit)
 * + Wallet Standard (`@wallet-standard/app` & `@solana/wallet-standard-features`).
 *
 * Works natively with Phantom, Solflare, Backpack, Coinbase, Jupiter Wallet, and any
 * Wallet Standard compliant Solana wallet using `@solana/kit` directly.
 */

import {
  AccountRole,
  address,
  appendTransactionMessageInstructions,
  compileTransaction,
  compressTransactionMessageUsingAddressLookupTables,
  createTransactionMessage,
  getCompiledTransactionMessageDecoder,
  getTransactionEncoder,
  pipe,
  setTransactionMessageFeePayer,
  setTransactionMessageLifetimeUsingBlockhash,
  type Address,
  type AddressesByLookupTableAddress,
  type Blockhash,
  type Instruction,
} from '@solana/kit'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { getWallets } from '@wallet-standard/app'
import { SOLANA_DEVNET_CHAIN, SOLANA_MAINNET_CHAIN } from '@solana/wallet-standard-chains'
import {
  SolanaSignMessage,
  SolanaSignTransaction,
  type SolanaSignMessageFeature,
  type SolanaSignTransactionFeature,
} from '@solana/wallet-standard-features'

type Wallet = ReturnType<ReturnType<typeof getWallets>['get']>[number]
type WalletAccount = Wallet['accounts'][number]
import {
  SOLANA_TX_V1_MAX_SIGNATURES,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V1_PREFIX,
  base58Decode,
  base58Encode,
  compileV1Message,
  concatBytes,
  serializeV1Transaction,
  toBase64,
  u32le,
  u64le,
  utf8,
  type SolanaInstruction,
} from './audren-crypto'

export type SolanaCluster = 'mainnet' | 'devnet'

export interface DiscoveredSolanaWallet {
  id: string
  name: string
  icon: string
  wallet: Wallet
  supportsSignMessage: boolean
  supportsSignTransaction: boolean
}

export interface ConnectedSolanaWallet {
  name: string
  icon: string
  address: string
  pubkeyBytes: Uint8Array
  wallet: Wallet
  account: WalletAccount
}

const COMPUTE_BUDGET_PROGRAM_ID_STR = 'ComputeBudget111111111111111111111111111111'
const COMPUTE_BUDGET_PROGRAM_ID = base58Decode(COMPUTE_BUDGET_PROGRAM_ID_STR)
/** Official Phantom / Blowfish Lighthouse read-only state assertion program on Solana. */
const LIGHTHOUSE_PROGRAM_ID_STR = 'L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95'
const LIGHTHOUSE_PROGRAM_ID_BYTES = base58Decode(LIGHTHOUSE_PROGRAM_ID_STR)
const SYSTEM_PROGRAM_ID_STR = '11111111111111111111111111111111'
const LIGHTHOUSE_MEMORY_SEED = utf8('memory')
const SOLANA_PDA_MARKER = utf8('ProgramDerivedAddress')
const MAX_WALLET_PRIORITY_MICRO_LAMPORTS_PER_CU = 50_000_000n
/** Hard cap on total wallet-added priority fee (0.005 SOL) to block priority-fee drain attacks. */
const MAX_WALLET_PRIORITY_FEE_LAMPORTS = 5_000_000n
const MAX_WALLET_LIGHTHOUSE_IXS = 24
const MIN_WALLET_SOLANA_CU_LIMIT = 10_000
const MAX_SOLANA_CU_LIMIT = 1_400_000

/**
 * Derive a Lighthouse temporary memory PDA (`create_program_address(["memory", payer, [id], [bump]], LIGHTHOUSE)`).
 * Returns `null` if the hash falls on the Ed25519 curve (invalid Solana PDA).
 */
function deriveLighthouseMemoryPda(
  payerB58: string,
  memoryId: number,
  memoryBump: number,
): string | null {
  try {
    const payerBytes = base58Decode(payerB58)
    if (payerBytes.byteLength !== 32) return null
    const preimage = concatBytes(
      LIGHTHOUSE_MEMORY_SEED,
      payerBytes,
      new Uint8Array([memoryId & 0xff]),
      new Uint8Array([memoryBump & 0xff]),
      LIGHTHOUSE_PROGRAM_ID_BYTES,
      SOLANA_PDA_MARKER,
    )
    const candidate = sha256(preimage)
    try {
      ed25519.Point.fromBytes(candidate)
      return null
    } catch {
      return base58Encode(candidate)
    }
  } catch {
    return null
  }
}

interface LighthouseMemoryTracker {
  opened: Set<string>
  closed: Set<string>
}

function validateWalletLighthouseInstruction(params: {
  data: Uint8Array
  accs: ReadonlyArray<{ key: string; isSigner: boolean; isWritable: boolean }>
  expectedFeePayer: string
  expWritableKeys: ReadonlySet<string>
  expSignerKeys: ReadonlySet<string>
  tracker: LighthouseMemoryTracker
}): { ok: true } | { ok: false; reason: string } {
  const { data, accs, expectedFeePayer, expWritableKeys, expSignerKeys, tracker } = params
  if (data.byteLength === 0) {
    return { ok: false, reason: 'empty Lighthouse guard instruction added by wallet' }
  }
  const op = data[0]!
  const feePayerKey = `pubkey:${expectedFeePayer}`
  const lighthouseKey = `pubkey:${LIGHTHOUSE_PROGRAM_ID_STR}`
  const systemKey = `pubkey:${SYSTEM_PROGRAM_ID_STR}`

  // Lighthouse MemoryWrite (opcode 0): snapshots pre-swap state into a fee-payer-derived
  // temporary Lighthouse memory PDA (must be paired with a matching MemoryClose back to feePayer).
  if (op === 0) {
    if (data.byteLength < 4 || accs.length < 4 || accs.length > 5) {
      return { ok: false, reason: 'malformed Lighthouse MemoryWrite guard instruction' }
    }
    const memPda = deriveLighthouseMemoryPda(expectedFeePayer, data[1]!, data[2]!)
    if (!memPda) {
      return { ok: false, reason: 'invalid Lighthouse MemoryWrite PDA derivation' }
    }
    const memKey = `pubkey:${memPda}`
    const [lhAcc, sysAcc, payerAcc, memAcc, srcAcc] = accs
    if (
      lhAcc!.key !== lighthouseKey ||
      lhAcc!.isWritable ||
      lhAcc!.isSigner ||
      sysAcc!.key !== systemKey ||
      sysAcc!.isWritable ||
      sysAcc!.isSigner ||
      payerAcc!.key !== feePayerKey ||
      !payerAcc!.isWritable ||
      !payerAcc!.isSigner ||
      memAcc!.key !== memKey ||
      !memAcc!.isWritable ||
      memAcc!.isSigner ||
      expWritableKeys.has(memKey)
    ) {
      return { ok: false, reason: 'disallowed Lighthouse MemoryWrite account layout' }
    }
    if (srcAcc) {
      if (srcAcc.isWritable && !expWritableKeys.has(srcAcc.key)) {
        return { ok: false, reason: 'Lighthouse MemoryWrite promoted an unexpected writable source account' }
      }
      if (srcAcc.isSigner && !expSignerKeys.has(srcAcc.key)) {
        return { ok: false, reason: 'Lighthouse MemoryWrite added an unexpected signer account' }
      }
    }
    tracker.opened.add(memKey)
    return { ok: true }
  }

  // Lighthouse MemoryClose (opcode 1): closes a temporary Lighthouse memory PDA opened in
  // this transaction and refunds 100% of rent lamports back to expectedFeePayer.
  if (op === 1) {
    if (data.byteLength !== 3 || accs.length !== 3) {
      return { ok: false, reason: 'malformed Lighthouse MemoryClose guard instruction' }
    }
    const memPda = deriveLighthouseMemoryPda(expectedFeePayer, data[1]!, data[2]!)
    if (!memPda) {
      return { ok: false, reason: 'invalid Lighthouse MemoryClose PDA derivation' }
    }
    const memKey = `pubkey:${memPda}`
    const [lhAcc, payerAcc, memAcc] = accs
    if (
      lhAcc!.key !== lighthouseKey ||
      lhAcc!.isWritable ||
      lhAcc!.isSigner ||
      payerAcc!.key !== feePayerKey ||
      !payerAcc!.isWritable ||
      !payerAcc!.isSigner ||
      memAcc!.key !== memKey ||
      !memAcc!.isWritable ||
      memAcc!.isSigner ||
      !tracker.opened.has(memKey)
    ) {
      return { ok: false, reason: 'disallowed Lighthouse MemoryClose account layout' }
    }
    tracker.closed.add(memKey)
    return { ok: true }
  }

  // Standard read-only Lighthouse assertion guards (opcodes >= 2, including AssertAccountDelta)
  for (const a of accs) {
    if (a.isWritable && !expWritableKeys.has(a.key) && !tracker.opened.has(a.key)) {
      return {
        ok: false,
        reason: 'Lighthouse guard instruction promoted an unexpected account to writable',
      }
    }
    if (a.isSigner && !expSignerKeys.has(a.key)) {
      return {
        ok: false,
        reason: 'Lighthouse guard instruction added an unexpected signer account',
      }
    }
  }
  return { ok: true }
}

/**
 * Extract a clean human-readable message from any Wallet Standard / browser wallet error
 * (including plain objects `{ code: 4001, message: ... }` that would otherwise print `[object Object]`).
 */
export function extractWalletErrorMessage(err: unknown): string {
  if (typeof err === 'string') return err.trim()
  if (err instanceof Error) return err.message.trim()
  if (err && typeof err === 'object') {
    const rec = err as Record<string, unknown>
    if (typeof rec.message === 'string' && rec.message.trim()) return rec.message.trim()
    if (rec.error && typeof rec.error === 'object') {
      const nested = rec.error as Record<string, unknown>
      if (typeof nested.message === 'string' && nested.message.trim()) return nested.message.trim()
    }
    if (typeof rec.code === 'number' || typeof rec.code === 'string') {
      return `Wallet error code ${String(rec.code)}`
    }
    try {
      return JSON.stringify(err)
    } catch {
      return 'Unknown wallet error'
    }
  }
  return String(err ?? 'Unknown wallet error')
}

type WalletErrorContext = 'connect' | 'signMessage' | 'signTransaction'

export function normalizeWalletError(
  err: unknown,
  walletName?: string,
  context?: WalletErrorContext,
): Error {
  const wallet = walletName?.trim() || 'your wallet'
  const raw = extractWalletErrorMessage(err)
  const code =
    err && typeof err === 'object' && 'code' in err ? (err as { code?: unknown }).code : undefined

  if (
    code === 4001 ||
    /user rejected|rejected the request|user denied|user cancelled|user canceled|declined|aborted by user/i.test(
      raw,
    )
  ) {
    return new Error(`Approval cancelled in ${wallet}. No funds moved.`)
  }
  if (
    /does not support solana:signMessage|off-chain|signmessage.*not supported|signed a different message/i.test(
      raw,
    ) ||
    (context === 'signMessage' && /ledger/i.test(raw))
  ) {
    return new Error(
      `${wallet} could not sign the off-chain unlock message (common with Ledger or hardware wallets). Click "Create local vault (no wallet)" and save an encrypted backup file instead. You can still connect ${wallet} to deposit SOL and tokens.`,
    )
  }
  if (context === 'signTransaction' && /ledger|blind sign/i.test(raw)) {
    return new Error(
      `Ledger transaction signing failed in ${wallet}. Open the Solana app on your Ledger, enable Blind Signing in its Settings, and retry (${raw}).`,
    )
  }
  if (/wallet.*locked|unlock.*wallet|popup.*closed|window closed/i.test(raw)) {
    return new Error(`${wallet} appears locked or its popup was closed. Unlock ${wallet} and try again.`)
  }
  if (/chain.*not supported|invalid chain|solana:devnet/i.test(raw)) {
    return new Error(
      `${wallet} rejected the Solana network. For Devnet, enable Testnet Mode in ${wallet} (e.g. Phantom → Settings → Developer Settings → Testnet Mode → Solana Devnet) and retry.`,
    )
  }
  return err instanceof Error && err.message === raw ? err : new Error(raw || `${wallet} request failed`)
}

function isSolanaWallet(w: Wallet): boolean {
  const hasConnect = 'standard:connect' in w.features
  const hasSolanaChain = w.chains.some((c) => c.startsWith('solana:'))
  const hasSignTx = SolanaSignTransaction in w.features
  return hasConnect && hasSolanaChain && hasSignTx
}

function toDiscovered(w: Wallet): DiscoveredSolanaWallet {
  return {
    id: `${w.name}:${w.version}`,
    name: w.name,
    icon: w.icon,
    wallet: w,
    supportsSignMessage: SolanaSignMessage in w.features,
    supportsSignTransaction: SolanaSignTransaction in w.features,
  }
}

function listSolanaWallets(): DiscoveredSolanaWallet[] {
  if (typeof window === 'undefined') return []
  const seen = new Set<string>()
  const out: DiscoveredSolanaWallet[] = []
  for (const w of getWallets().get()) {
    if (!isSolanaWallet(w)) continue
    const key = w.name.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(toDiscovered(w))
  }
  return out
}

export function subscribeSolanaWallets(
  onChange: (wallets: DiscoveredSolanaWallet[]) => void,
): () => void {
  if (typeof window === 'undefined') return () => {}
  const api = getWallets()
  onChange(listSolanaWallets())
  const offReg = api.on('register', () => onChange(listSolanaWallets()))
  const offUnreg = api.on('unregister', () => onChange(listSolanaWallets()))
  return () => {
    offReg()
    offUnreg()
  }
}

export async function connectSolanaWallet(
  discovered: DiscoveredSolanaWallet,
  opts?: { silent?: boolean },
): Promise<ConnectedSolanaWallet> {
  const pickAccount = (accounts: readonly WalletAccount[]): WalletAccount | undefined =>
    accounts.find((a) => a.chains.some((c) => c.startsWith('solana:'))) ?? accounts[0]

  // If the extension already exposes a trusted Solana account on reload, reuse it immediately.
  if (opts?.silent && discovered.wallet.accounts.length > 0) {
    const existing = pickAccount(discovered.wallet.accounts)
    if (existing) {
      return {
        name: discovered.name,
        icon: discovered.icon,
        address: existing.address,
        pubkeyBytes: new Uint8Array(existing.publicKey),
        wallet: discovered.wallet,
        account: existing,
      }
    }
  }

  const connectFeature = discovered.wallet.features['standard:connect'] as
    | { connect: (input?: { silent?: boolean }) => Promise<{ accounts: readonly WalletAccount[] }> }
    | undefined
  if (!connectFeature) {
    throw new Error(`${discovered.name} does not expose standard:connect`)
  }

  let account: WalletAccount | undefined
  if (opts?.silent) {
    try {
      const res = await connectFeature.connect({ silent: true })
      account = pickAccount(res.accounts) ?? pickAccount(discovered.wallet.accounts)
    } catch {
      account = pickAccount(discovered.wallet.accounts)
    }

    // Phantom fallback: some Chrome versions require waking the injected provider with onlyIfTrusted
    // before Wallet Standard populates accounts on a fresh reload.
    if (!account && typeof window !== 'undefined' && discovered.name.toLowerCase().includes('phantom')) {
      const phantomProvider = (
        window as unknown as {
          phantom?: { solana?: { connect?: (args: { onlyIfTrusted: boolean }) => Promise<unknown> } }
        }
      ).phantom?.solana
      if (phantomProvider?.connect) {
        try {
          await phantomProvider.connect({ onlyIfTrusted: true })
          await new Promise((r) => setTimeout(r, 60))
          account = pickAccount(discovered.wallet.accounts)
          if (!account) {
            const retry = await connectFeature.connect({ silent: true })
            account = pickAccount(retry.accounts) ?? pickAccount(discovered.wallet.accounts)
          }
        } catch {
          // User has not granted trusted auto-connect yet
        }
      }
    }
  } else {
    try {
      const res = await connectFeature.connect()
      account = pickAccount(res.accounts) ?? pickAccount(discovered.wallet.accounts)
    } catch (err) {
      throw normalizeWalletError(err, discovered.name, 'connect')
    }
  }

  if (!account) {
    throw new Error(`No Solana account returned by ${discovered.name}`)
  }
  return {
    name: discovered.name,
    icon: discovered.icon,
    address: account.address,
    pubkeyBytes: new Uint8Array(account.publicKey),
    wallet: discovered.wallet,
    account,
  }
}

export function subscribeWalletStandardAccounts(
  discovered: DiscoveredSolanaWallet,
  onAccountChange: (conn: ConnectedSolanaWallet | null) => void,
): () => void {
  const eventsFeature = discovered.wallet.features['standard:events'] as
    | {
        on: (
          event: 'change',
          listener: (props: { accounts?: readonly WalletAccount[] }) => void,
        ) => () => void
      }
    | undefined
  if (!eventsFeature?.on) return () => {}
  return eventsFeature.on('change', ({ accounts }) => {
    const list = accounts ?? discovered.wallet.accounts
    const account = list.find((a) => a.chains.some((c) => c.startsWith('solana:'))) ?? list[0]
    if (!account) {
      onAccountChange(null)
      return
    }
    onAccountChange({
      name: discovered.name,
      icon: discovered.icon,
      address: account.address,
      pubkeyBytes: new Uint8Array(account.publicKey),
      wallet: discovered.wallet,
      account,
    })
  })
}

export async function disconnectSolanaWallet(connected: ConnectedSolanaWallet): Promise<void> {
  const disconnectFeature = connected.wallet.features['standard:disconnect'] as
    | { disconnect: () => Promise<void> }
    | undefined
  if (disconnectFeature) {
    await disconnectFeature.disconnect().catch(() => {})
  }
  if (typeof window !== 'undefined' && connected.name.toLowerCase().includes('phantom')) {
    const phantomProvider = (
      window as unknown as { phantom?: { solana?: { disconnect?: () => Promise<void> } } }
    ).phantom?.solana
    await phantomProvider?.disconnect?.().catch(() => {})
  }
}

function readCompactU16(bytes: Uint8Array, offset: number): { value: number; next: number } {
  let value = 0
  let shift = 0
  let pos = offset
  for (let i = 0; i < 3; i++) {
    if (pos >= bytes.length) throw new Error('Truncated Solana transaction wire encoding')
    const b = bytes[pos++]!
    value |= (b & 0x7f) << shift
    if ((b & 0x80) === 0) return { value, next: pos }
    shift += 7
  }
  throw new Error('Malformed compact-u16 in Solana transaction')
}

function extractTxSignaturesAndMessage(wire: Uint8Array): {
  signatures: Uint8Array[]
  messageBytes: Uint8Array
} {
  // Solana Transaction v1 (0x81): messageBytes || signatures (fixed numReqSigs * 64 B)
  if (wire.byteLength >= 42 && wire[0] === SOLANA_TX_V1_PREFIX) {
    const numSigs = wire[1]!
    const sigBytes = numSigs * 64
    if (
      numSigs < 1 ||
      numSigs > SOLANA_TX_V1_MAX_SIGNATURES ||
      wire.byteLength > SOLANA_TX_V1_MAX_SIZE ||
      wire.byteLength < 42 + sigBytes
    ) {
      throw new Error('Invalid Solana v1 transaction signature footer')
    }
    const msgLen = wire.byteLength - sigBytes
    const signatures: Uint8Array[] = []
    for (let i = 0; i < numSigs; i++) {
      signatures.push(wire.subarray(msgLen + i * 64, msgLen + (i + 1) * 64))
    }
    return { signatures, messageBytes: wire.subarray(0, msgLen) }
  }
  const { value: sigCount, next } = readCompactU16(wire, 0)
  const msgOffset = next + sigCount * 64
  if (sigCount <= 0 || msgOffset >= wire.length) {
    throw new Error('Invalid Solana transaction signature header')
  }
  const signatures: Uint8Array[] = []
  for (let i = 0; i < sigCount; i++) {
    signatures.push(wire.subarray(next + i * 64, next + (i + 1) * 64))
  }
  return { signatures, messageBytes: wire.subarray(msgOffset) }
}

interface DecodedV1Message {
  numReqSigs: number
  numRoSigned: number
  numRoUnsigned: number
  staticAccounts: string[]
  accounts: CanonicalAccountRef[]
  priorityFeeLamports?: bigint
  computeUnitLimit?: number
  loadedAccountsDataSizeLimit?: number
  heapSize?: number
  instructions: Array<{ programIdx: number; accountIndices: number[]; data: Uint8Array }>
}

function decodeV1Message(msg: Uint8Array): DecodedV1Message {
  if (msg.byteLength < 42 || msg[0] !== SOLANA_TX_V1_PREFIX) {
    throw new Error('Not a valid Solana v1 message')
  }
  const numReqSigs = msg[1]!
  const numRoSigned = msg[2]!
  const numRoUnsigned = msg[3]!
  const configMask = readU32Le(msg, 4)
  if ((configMask & ~0x1f) !== 0) {
    throw new Error(`Unsupported v1 configMask bits (0x${configMask.toString(16)})`)
  }
  const prioBits = configMask & 0b11
  if (prioBits !== 0 && prioBits !== 0b11) {
    throw new Error('Invalid v1 priority fee configMask')
  }
  const numIxs = msg[40]!
  const numAddrs = msg[41]!
  if (
    numReqSigs < 1 ||
    numReqSigs > SOLANA_TX_V1_MAX_SIGNATURES ||
    numAddrs < numReqSigs ||
    numAddrs > 64 ||
    numRoSigned > numReqSigs ||
    numReqSigs + numRoUnsigned > numAddrs ||
    numIxs < 1 ||
    numIxs > 64
  ) {
    throw new Error('Invalid Solana v1 message header counts')
  }
  let off = 42
  if (off + numAddrs * 32 > msg.byteLength) {
    throw new Error('Truncated v1 static accounts')
  }
  const staticAccounts: string[] = []
  const accounts: CanonicalAccountRef[] = []
  const writableSignerEnd = numReqSigs - numRoSigned
  const writableNonSignerEnd = numAddrs - numRoUnsigned
  for (let i = 0; i < numAddrs; i++) {
    const addr = base58Encode(msg.subarray(off, off + 32))
    staticAccounts.push(addr)
    const isSigner = i < numReqSigs
    const isWritable = isSigner ? i < writableSignerEnd : i < writableNonSignerEnd
    accounts.push({ key: `pubkey:${addr}`, isSigner, isWritable })
    off += 32
  }
  let priorityFeeLamports: bigint | undefined
  let computeUnitLimit: number | undefined
  let loadedAccountsDataSizeLimit: number | undefined
  let heapSize: number | undefined
  if (prioBits === 0b11) {
    if (off + 8 > msg.byteLength) throw new Error('Truncated v1 priorityFee')
    priorityFeeLamports = readU64Le(msg, off)
    off += 8
  }
  if ((configMask & 0b100) !== 0) {
    if (off + 4 > msg.byteLength) throw new Error('Truncated v1 computeUnitLimit')
    computeUnitLimit = readU32Le(msg, off)
    off += 4
  }
  if ((configMask & 0b1000) !== 0) {
    if (off + 4 > msg.byteLength) throw new Error('Truncated v1 loadedAccountsDataSizeLimit')
    loadedAccountsDataSizeLimit = readU32Le(msg, off)
    off += 4
  }
  if ((configMask & 0b10000) !== 0) {
    if (off + 4 > msg.byteLength) throw new Error('Truncated v1 heapSize')
    heapSize = readU32Le(msg, off)
    off += 4
  }
  if (off + numIxs * 4 > msg.byteLength) {
    throw new Error('Truncated v1 instruction headers')
  }
  const headers: Array<{ programIdx: number; accCount: number; dataLen: number }> = []
  for (let i = 0; i < numIxs; i++) {
    const programIdx = msg[off]!
    const accCount = msg[off + 1]!
    const dataLen = msg[off + 2]! | (msg[off + 3]! << 8)
    if (programIdx >= numAddrs) throw new Error('Invalid v1 instruction program index')
    headers.push({ programIdx, accCount, dataLen })
    off += 4
  }
  const instructions: Array<{ programIdx: number; accountIndices: number[]; data: Uint8Array }> = []
  for (const h of headers) {
    if (off + h.accCount + h.dataLen > msg.byteLength) {
      throw new Error('Truncated v1 instruction payload')
    }
    const accountIndices: number[] = []
    for (let a = 0; a < h.accCount; a++) {
      const idx = msg[off + a]!
      if (idx >= numAddrs) throw new Error('Invalid v1 instruction account index')
      accountIndices.push(idx)
    }
    off += h.accCount
    const data = msg.subarray(off, off + h.dataLen)
    off += h.dataLen
    instructions.push({ programIdx: h.programIdx, accountIndices, data })
  }
  if (off !== msg.byteLength) {
    throw new Error('Unexpected trailing bytes in v1 message')
  }
  return {
    numReqSigs,
    numRoSigned,
    numRoUnsigned,
    staticAccounts,
    accounts,
    priorityFeeLamports,
    computeUnitLimit,
    loadedAccountsDataSizeLimit,
    heapSize,
    instructions,
  }
}

function bytesEqualExact(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

interface CanonicalAccountRef {
  key: string
  isSigner: boolean
  isWritable: boolean
}

function readU32Le(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  )
}

function readU64Le(bytes: Uint8Array, offset: number): bigint {
  const lo = BigInt(readU32Le(bytes, offset))
  const hi = BigInt(readU32Le(bytes, offset + 4))
  return lo | (hi << 32n)
}

function buildCanonicalAccountTable(
  decoded: ReturnType<ReturnType<typeof getCompiledTransactionMessageDecoder>['decode']>,
  lookupTables?: Record<string, string[]>,
): CanonicalAccountRef[] {
  const { numSignerAccounts, numReadonlySignerAccounts, numReadonlyNonSignerAccounts } = decoded.header
  const numStatic = decoded.staticAccounts.length
  const writableSignerEnd = numSignerAccounts - numReadonlySignerAccounts
  const writableNonSignerEnd = numStatic - numReadonlyNonSignerAccounts
  const table: CanonicalAccountRef[] = []
  for (let i = 0; i < numStatic; i++) {
    const isSigner = i < numSignerAccounts
    const isWritable = isSigner ? i < writableSignerEnd : i < writableNonSignerEnd
    table.push({
      key: `pubkey:${decoded.staticAccounts[i]!}`,
      isSigner,
      isWritable,
    })
  }
  const lookups = 'addressTableLookups' in decoded && decoded.addressTableLookups ? decoded.addressTableLookups : []
  const resolveAltKey = (tableAddr: string, idx: number): string => {
    const resolved = lookupTables?.[tableAddr]?.[idx]
    return resolved ? `pubkey:${resolved}` : `alt:${tableAddr}:${idx}`
  }
  for (const alt of lookups) {
    for (const idx of alt.writableIndexes) {
      table.push({
        key: resolveAltKey(alt.lookupTableAddress, idx),
        isSigner: false,
        isWritable: true,
      })
    }
  }
  for (const alt of lookups) {
    for (const idx of alt.readonlyIndexes) {
      table.push({
        key: resolveAltKey(alt.lookupTableAddress, idx),
        isSigner: false,
        isWritable: false,
      })
    }
  }
  return table
}

function validateWalletComputeBudgetIx(
  data: Uint8Array,
  accountCount: number,
  maxAllowedCuLimit: number,
): { error: string } | { tag: number; cuLimit?: number; cuPriceMicroLamports?: bigint } {
  if (accountCount !== 0 || data.byteLength === 0) {
    return { error: 'malformed ComputeBudget instruction' }
  }
  const tag = data[0]!
  if (tag === 2) {
    if (data.byteLength !== 5) return { error: 'invalid SetComputeUnitLimit length' }
    const cu = readU32Le(data, 1)
    // Allow Phantom / Solflare auto-CU simulation tightening (e.g. 59k for Deposit) and small
    // Lighthouse assertion overhead while blocking absurdly small or inflated CU limits.
    if (cu < MIN_WALLET_SOLANA_CU_LIMIT || cu > maxAllowedCuLimit) {
      return { error: `SetComputeUnitLimit out of bounds (${cu})` }
    }
    return { tag, cuLimit: cu }
  }
  if (tag === 3) {
    if (data.byteLength !== 9) return { error: 'invalid SetComputeUnitPrice length' }
    const microLamports = readU64Le(data, 1)
    if (microLamports > MAX_WALLET_PRIORITY_MICRO_LAMPORTS_PER_CU) {
      return { error: `SetComputeUnitPrice exceeds safety cap (${microLamports.toString()})` }
    }
    return { tag, cuPriceMicroLamports: microLamports }
  }
  if (tag === 1) {
    if (data.byteLength !== 5) return { error: 'invalid RequestHeapFrame length' }
    const heapBytes = readU32Le(data, 1)
    if (heapBytes > 256 * 1024) return { error: `RequestHeapFrame exceeds cap (${heapBytes})` }
    return { tag }
  }
  if (tag === 4) {
    if (data.byteLength !== 5) return { error: 'invalid SetLoadedAccountsDataSizeLimit length' }
    const maxData = readU32Le(data, 1)
    if (maxData > 64 * 1024 * 1024) {
      return { error: `SetLoadedAccountsDataSizeLimit exceeds cap (${maxData})` }
    }
    return { tag }
  }
  return { error: `unsupported ComputeBudget opcode ${tag}` }
}

/**
 * Cryptographically verify that a wallet-signed Solana transaction message preserves every
 * expected application instruction verbatim while permitting safe wallet-injected
 * ComputeBudget priority/CU adjustments, recent blockhash refreshes, ALT-to-static account
 * promotions, and Phantom/Blowfish Lighthouse read-only guard assertions.
 */
export function verifySignedTransactionMessageIntegrity(
  expectedMsgBytes: Uint8Array,
  actualMsgBytes: Uint8Array,
  expectedFeePayer: string,
  lookupTables?: Record<string, string[]>,
): { ok: true } | { ok: false; reason: string } {
  if (bytesEqualExact(expectedMsgBytes, actualMsgBytes)) {
    return { ok: true }
  }
  if (
    expectedMsgBytes[0] === SOLANA_TX_V1_PREFIX ||
    actualMsgBytes[0] === SOLANA_TX_V1_PREFIX
  ) {
    if (
      expectedMsgBytes[0] !== SOLANA_TX_V1_PREFIX ||
      actualMsgBytes[0] !== SOLANA_TX_V1_PREFIX
    ) {
      return { ok: false, reason: 'message version changed across v1 boundary' }
    }
    let expV1: DecodedV1Message
    let actV1: DecodedV1Message
    try {
      expV1 = decodeV1Message(expectedMsgBytes)
      actV1 = decodeV1Message(actualMsgBytes)
    } catch (err) {
      return {
        ok: false,
        reason: `failed to decode v1 message (${err instanceof Error ? err.message : String(err)})`,
      }
    }
    if (
      actV1.staticAccounts[0] !== expectedFeePayer ||
      actV1.staticAccounts[0] !== expV1.staticAccounts[0]
    ) {
      return { ok: false, reason: 'fee payer was changed by wallet' }
    }
    if (
      actV1.numReqSigs !== expV1.numReqSigs ||
      actV1.numRoSigned !== expV1.numRoSigned
    ) {
      return { ok: false, reason: 'signer header was changed by wallet' }
    }
    for (let i = 0; i < expV1.numReqSigs; i++) {
      if (actV1.staticAccounts[i] !== expV1.staticAccounts[i]) {
        return { ok: false, reason: `signer #${i} was changed by wallet` }
      }
    }
    const maxAllowedCu = Math.min(
      MAX_SOLANA_CU_LIMIT,
      Math.max(
        expV1.computeUnitLimit !== undefined ? expV1.computeUnitLimit + 250_000 : 850_000,
        850_000,
      ),
    )
    if (
      actV1.computeUnitLimit !== undefined &&
      (actV1.computeUnitLimit < MIN_WALLET_SOLANA_CU_LIMIT || actV1.computeUnitLimit > maxAllowedCu)
    ) {
      return { ok: false, reason: `v1 computeUnitLimit out of bounds (${actV1.computeUnitLimit})` }
    }
    if (
      actV1.priorityFeeLamports !== undefined &&
      actV1.priorityFeeLamports > MAX_WALLET_PRIORITY_FEE_LAMPORTS
    ) {
      return {
        ok: false,
        reason: `v1 priority fee (${actV1.priorityFeeLamports.toString()} lamports) exceeds safety cap`,
      }
    }
    if (actV1.heapSize !== undefined && actV1.heapSize > 256 * 1024) {
      return { ok: false, reason: `v1 heapSize exceeds cap (${actV1.heapSize})` }
    }
    const expWritableKeys = new Set(expV1.accounts.filter((a) => a.isWritable).map((a) => a.key))
    const expSignerKeys = new Set(expV1.accounts.filter((a) => a.isSigner).map((a) => a.key))
    const expCore = expV1.instructions.map((ix) => ({
      programKey: expV1.accounts[ix.programIdx]!.key,
      accounts: ix.accountIndices.map((idx) => expV1.accounts[idx]!),
      data: ix.data,
    }))
    let matchedIdx = 0
    let lighthouseCount = 0
    const lighthouseMem: LighthouseMemoryTracker = { opened: new Set(), closed: new Set() }
    for (const ix of actV1.instructions) {
      const prog = actV1.accounts[ix.programIdx]!
      const accs = ix.accountIndices.map((idx) => actV1.accounts[idx]!)
      if (prog.key === `pubkey:${LIGHTHOUSE_PROGRAM_ID_STR}`) {
        lighthouseCount += 1
        if (lighthouseCount > MAX_WALLET_LIGHTHOUSE_IXS) {
          return { ok: false, reason: 'too many Lighthouse guard instructions in v1 transaction' }
        }
        const lhVerdict = validateWalletLighthouseInstruction({
          data: ix.data,
          accs,
          expectedFeePayer,
          expWritableKeys,
          expSignerKeys,
          tracker: lighthouseMem,
        })
        if (!lhVerdict.ok) return lhVerdict
        continue
      }
      const nextExp = expCore[matchedIdx]
      if (
        !nextExp ||
        prog.key !== nextExp.programKey ||
        accs.length !== nextExp.accounts.length ||
        !bytesEqualExact(ix.data, nextExp.data)
      ) {
        return { ok: false, reason: `v1 core instruction #${matchedIdx + 1} was altered by wallet` }
      }
      for (let j = 0; j < accs.length; j++) {
        if (
          accs[j]!.key !== nextExp.accounts[j]!.key ||
          accs[j]!.isSigner !== nextExp.accounts[j]!.isSigner ||
          accs[j]!.isWritable !== nextExp.accounts[j]!.isWritable
        ) {
          return { ok: false, reason: `v1 core instruction #${matchedIdx + 1} account #${j} altered` }
        }
      }
      matchedIdx += 1
    }
    if (matchedIdx !== expCore.length) {
      return { ok: false, reason: 'one or more v1 core instructions were removed by wallet' }
    }
    for (const openedPda of lighthouseMem.opened) {
      if (!lighthouseMem.closed.has(openedPda)) {
        return { ok: false, reason: 'Lighthouse MemoryWrite PDA in v1 transaction was not closed back to fee payer' }
      }
    }
    return { ok: true }
  }
  const decoder = getCompiledTransactionMessageDecoder()
  let expected: ReturnType<typeof decoder.decode>
  let actual: ReturnType<typeof decoder.decode>
  try {
    expected = decoder.decode(expectedMsgBytes)
    actual = decoder.decode(actualMsgBytes)
  } catch (err) {
    return {
      ok: false,
      reason: `failed to decode compiled message (${err instanceof Error ? err.message : String(err)})`,
    }
  }

  if (actual.version !== expected.version) {
    return { ok: false, reason: `message version changed (${String(expected.version)} -> ${String(actual.version)})` }
  }
  if (expected.version === 1 || actual.version === 1) {
    return { ok: false, reason: 'unexpected transaction v1 message from wallet signer' }
  }
  if (actual.staticAccounts[0] !== expectedFeePayer || actual.staticAccounts[0] !== expected.staticAccounts[0]) {
    return { ok: false, reason: 'fee payer was changed by wallet' }
  }
  if (actual.header.numSignerAccounts !== expected.header.numSignerAccounts) {
    return { ok: false, reason: 'signer account count was changed by wallet' }
  }
  if (actual.header.numReadonlySignerAccounts !== expected.header.numReadonlySignerAccounts) {
    return { ok: false, reason: 'readonly signer count was changed by wallet' }
  }
  for (let i = 0; i < expected.header.numSignerAccounts; i++) {
    if (actual.staticAccounts[i] !== expected.staticAccounts[i]) {
      return { ok: false, reason: `signer #${i} was changed by wallet` }
    }
  }
  // Reject any unknown Address Lookup Table injected by the wallet outside the expected tables.
  const expectedAltAddrs = new Set(
    'addressTableLookups' in expected && expected.addressTableLookups
      ? expected.addressTableLookups.map((l) => l.lookupTableAddress)
      : [],
  )
  const actualAltLookups =
    'addressTableLookups' in actual && actual.addressTableLookups ? actual.addressTableLookups : []
  for (const alt of actualAltLookups) {
    if (!expectedAltAddrs.has(alt.lookupTableAddress)) {
      return {
        ok: false,
        reason: `wallet injected unexpected Address Lookup Table ${alt.lookupTableAddress}`,
      }
    }
  }
  // Note: wallets may safely refresh `actual.lifetimeToken` (recent blockhash) while keeping
  // all signers, accounts, and application instructions intact.

  const expAccounts = buildCanonicalAccountTable(expected, lookupTables)
  const actAccounts = buildCanonicalAccountTable(actual, lookupTables)
  const expWritableKeys = new Set(expAccounts.filter((a) => a.isWritable).map((a) => a.key))
  const expSignerKeys = new Set(expAccounts.filter((a) => a.isSigner).map((a) => a.key))

  const expCoreIxs: Array<{
    programKey: string
    accounts: CanonicalAccountRef[]
    data: Uint8Array
  }> = []
  let expectedCuLimit = 0

  for (const ix of expected.instructions) {
    if (ix.programAddressIndex >= expected.staticAccounts.length) {
      return { ok: false, reason: 'invalid expected program index' }
    }
    const prog = expAccounts[ix.programAddressIndex]
    if (!prog) return { ok: false, reason: 'invalid expected program index' }
    const data = ix.data ? new Uint8Array(ix.data) : new Uint8Array(0)
    if (prog.key === `pubkey:${COMPUTE_BUDGET_PROGRAM_ID_STR}`) {
      if (data.byteLength === 5 && data[0] === 2) {
        expectedCuLimit = readU32Le(data, 1)
      }
      continue
    }
    const accs = (ix.accountIndices ?? []).map((idx) => expAccounts[idx]!)
    if (accs.some((a) => !a)) return { ok: false, reason: 'invalid expected account index' }
    expCoreIxs.push({ programKey: prog.key, accounts: accs, data })
  }

  const maxAllowedCuLimit = Math.min(
    MAX_SOLANA_CU_LIMIT,
    Math.max(expectedCuLimit > 0 ? expectedCuLimit + 250_000 : 450_000, 450_000),
  )

  let matchedCoreIdx = 0
  let lighthouseCount = 0
  const lighthouseMemV0: LighthouseMemoryTracker = { opened: new Set(), closed: new Set() }
  let computeBudgetCount = 0
  const seenComputeTags = new Set<number>()
  let actualCuLimit: number | null = null
  let actualCuPriceMicroLamports = 0n

  for (const ix of actual.instructions) {
    if (ix.programAddressIndex >= actual.staticAccounts.length) {
      return { ok: false, reason: 'signed instruction program index must reference a static account' }
    }
    const prog = actAccounts[ix.programAddressIndex]
    if (!prog) return { ok: false, reason: 'invalid signed program index' }
    const accIndices = ix.accountIndices ?? []
    const accs = accIndices.map((idx) => actAccounts[idx]!)
    if (accs.some((a) => !a)) return { ok: false, reason: 'invalid signed account index' }
    const data = ix.data ? new Uint8Array(ix.data) : new Uint8Array(0)

    if (prog.key === `pubkey:${COMPUTE_BUDGET_PROGRAM_ID_STR}`) {
      computeBudgetCount += 1
      if (computeBudgetCount > 4) {
        return { ok: false, reason: 'excessive ComputeBudget instructions added by wallet' }
      }
      const parsed = validateWalletComputeBudgetIx(data, accs.length, maxAllowedCuLimit)
      if ('error' in parsed) return { ok: false, reason: parsed.error }
      if (seenComputeTags.has(parsed.tag)) {
        return { ok: false, reason: `duplicate ComputeBudget opcode ${parsed.tag} added by wallet` }
      }
      seenComputeTags.add(parsed.tag)
      if (parsed.cuLimit !== undefined) actualCuLimit = parsed.cuLimit
      if (parsed.cuPriceMicroLamports !== undefined) {
        actualCuPriceMicroLamports = parsed.cuPriceMicroLamports
      }
      continue
    }

    if (prog.key === `pubkey:${LIGHTHOUSE_PROGRAM_ID_STR}`) {
      lighthouseCount += 1
      if (lighthouseCount > MAX_WALLET_LIGHTHOUSE_IXS) {
        return {
          ok: false,
          reason: `too many Lighthouse guard instructions added by wallet (${lighthouseCount} > ${MAX_WALLET_LIGHTHOUSE_IXS})`,
        }
      }
      const lhVerdict = validateWalletLighthouseInstruction({
        data,
        accs,
        expectedFeePayer,
        expWritableKeys,
        expSignerKeys,
        tracker: lighthouseMemV0,
      })
      if (!lhVerdict.ok) return lhVerdict
      continue
    }

    const nextExpected = expCoreIxs[matchedCoreIdx]
    if (!nextExpected) {
      return { ok: false, reason: `unexpected extra instruction for program ${prog.key.replace(/^pubkey:/, '')}` }
    }
    if (
      prog.key !== nextExpected.programKey ||
      accs.length !== nextExpected.accounts.length ||
      !bytesEqualExact(data, nextExpected.data)
    ) {
      return {
        ok: false,
        reason: `core instruction #${matchedCoreIdx + 1} (${nextExpected.programKey.replace(/^pubkey:/, '')}) was altered by wallet`,
      }
    }
    for (let j = 0; j < accs.length; j++) {
      const eAcc = nextExpected.accounts[j]!
      const aAcc = accs[j]!
      if (
        aAcc.key !== eAcc.key ||
        aAcc.isSigner !== eAcc.isSigner ||
        aAcc.isWritable !== eAcc.isWritable
      ) {
        return {
          ok: false,
          reason: `core instruction #${matchedCoreIdx + 1} account #${j} was altered by wallet`,
        }
      }
    }
    matchedCoreIdx += 1
  }

  if (matchedCoreIdx !== expCoreIxs.length) {
    return { ok: false, reason: 'one or more core instructions were removed by wallet' }
  }
  for (const openedPda of lighthouseMemV0.opened) {
    if (!lighthouseMemV0.closed.has(openedPda)) {
      return { ok: false, reason: 'Lighthouse MemoryWrite PDA was not closed back to fee payer' }
    }
  }
  if (actualCuPriceMicroLamports > 0n) {
    const defaultRuntimeCu = Math.min(MAX_SOLANA_CU_LIMIT, actual.instructions.length * 200_000)
    const effectiveCu = BigInt(actualCuLimit ?? defaultRuntimeCu)
    const totalPriorityFeeLamports = (effectiveCu * actualCuPriceMicroLamports + 999_999n) / 1_000_000n
    if (totalPriorityFeeLamports > MAX_WALLET_PRIORITY_FEE_LAMPORTS) {
      return {
        ok: false,
        reason: `wallet priority fee (${totalPriorityFeeLamports.toString()} lamports) exceeds safety cap`,
      }
    }
  }
  return { ok: true }
}

export async function signUtf8MessageWithWallet(
  connected: ConnectedSolanaWallet,
  message: string,
): Promise<Uint8Array> {
  const feature = connected.wallet.features[SolanaSignMessage] as
    | SolanaSignMessageFeature[typeof SolanaSignMessage]
    | undefined
  if (!feature) {
    throw normalizeWalletError(
      new Error(`${connected.name} does not support solana:signMessage`),
      connected.name,
      'signMessage',
    )
  }
  const expectedMsgBytes = utf8(message)
  const expectedPubkeyBytes = new Uint8Array(connected.account.publicKey)
  if (expectedPubkeyBytes.byteLength !== 32) {
    throw new Error('Connected wallet account has invalid Ed25519 public key length')
  }
  let results: Awaited<ReturnType<typeof feature.signMessage>>
  try {
    results = await feature.signMessage({
      account: connected.account,
      message: expectedMsgBytes.slice(),
    })
  } catch (err) {
    throw normalizeWalletError(err, connected.name, 'signMessage')
  }
  const first = results[0]
  if (!first?.signature) {
    throw new Error('Wallet returned an empty signature')
  }
  const sig = new Uint8Array(first.signature)
  if (sig.byteLength !== 64) {
    throw new Error(`Wallet returned invalid Ed25519 signature length (${sig.byteLength} B)`)
  }
  if (first.signedMessage) {
    const returnedMsg = new Uint8Array(first.signedMessage)
    if (!bytesEqualExact(returnedMsg, expectedMsgBytes)) {
      throw normalizeWalletError(
        new Error('Wallet signed a different message than requested; vault unlock aborted'),
        connected.name,
        'signMessage',
      )
    }
  }
  if (!ed25519.verify(sig, expectedMsgBytes, expectedPubkeyBytes)) {
    throw new Error('Wallet returned an invalid Ed25519 signature for the connected public key')
  }
  return sig
}

function toKitRole(isSigner: boolean, isWritable: boolean): AccountRole {
  if (isSigner && isWritable) return AccountRole.WRITABLE_SIGNER
  if (isSigner) return AccountRole.READONLY_SIGNER
  if (isWritable) return AccountRole.WRITABLE
  return AccountRole.READONLY
}

function toKitInstruction(ix: SolanaInstruction): Instruction {
  return {
    programAddress: address(base58Encode(ix.programId)),
    accounts: ix.accounts.map((meta) => ({
      address: address(base58Encode(meta.pubkey)),
      role: toKitRole(meta.isSigner, meta.isWritable),
    })),
    data: ix.data,
  }
}

function buildComputeBudgetIxs(
  computeUnitLimit: number,
  microLamportsPerCu: bigint,
  heapSize?: number,
): SolanaInstruction[] {
  const ixs: SolanaInstruction[] = [
    {
      programId: COMPUTE_BUDGET_PROGRAM_ID,
      accounts: [],
      data: concatBytes(new Uint8Array([2]), u32le(computeUnitLimit)),
    },
  ]
  if (microLamportsPerCu > 0n) {
    ixs.push({
      programId: COMPUTE_BUDGET_PROGRAM_ID,
      accounts: [],
      data: concatBytes(new Uint8Array([3]), u64le(microLamportsPerCu)),
    })
  }
  if (
    typeof heapSize === 'number' &&
    Number.isInteger(heapSize) &&
    heapSize > 32_768 &&
    heapSize <= 262_144 &&
    heapSize % 1_024 === 0
  ) {
    ixs.push({
      programId: COMPUTE_BUDGET_PROGRAM_ID,
      accounts: [],
      data: concatBytes(new Uint8Array([1]), u32le(heapSize)),
    })
  }
  return ixs
}

/**
 * Compile an unsigned Solana Transaction v1 (`0x81`, `<= 4,096 B`) wire payload with
 * zero-filled signature slots for Wallet Standard Direct Self-Pay signing.
 */
export function compileDirectV1Transaction(params: {
  feePayer: string
  recentBlockhash: string
  instructions: SolanaInstruction[]
  computeUnitLimit?: number
  priorityMicroLamportsPerCu?: bigint
  heapSize?: number
}): Uint8Array {
  const cuLimit = Math.min(MAX_SOLANA_CU_LIMIT, Math.max(10_000, params.computeUnitLimit ?? 720_000))
  const microLamports = params.priorityMicroLamportsPerCu ?? 10_000n
  const priorityFeeLamports =
    microLamports > 0n
      ? (BigInt(cuLimit) * microLamports + 999_999n) / 1_000_000n
      : 1_000n
  const compiled = compileV1Message({
    feePayer: base58Decode(params.feePayer),
    recentBlockhash: base58Decode(params.recentBlockhash),
    instructions: params.instructions.map((ix) => ({
      programId: ix.programId,
      accounts: ix.accounts,
      data: ix.data,
    })),
    config: {
      computeUnitLimit: cuLimit,
      priorityFeeLamports,
      ...(params.heapSize !== undefined ? { heapSize: params.heapSize } : {}),
    },
  })
  const zeroSigs = Array.from({ length: compiled.numRequiredSignatures }, () => new Uint8Array(64))
  return serializeV1Transaction(compiled, zeroSigs)
}

/**
 * Compile a Solana Direct Self-Pay transaction for Wallet Standard browser wallets
 * (Phantom / Solflare / Backpack). Uses v0 when the compiled wire packet fits within the
 * 1,232 B MTU and 64-account limit, and automatically upgrades to Solana Transaction v1
 * (`0x81`, 4,096 B, compute budget encoded in the header) whenever `forceV1` is true,
 * adding ComputeBudget would exceed 64 static accounts, or the compiled payload exceeds 1,232 B.
 */
export function compileKitV0Transaction(params: {
  feePayer: string
  recentBlockhash: string
  lastValidBlockHeight: bigint
  instructions: SolanaInstruction[]
  computeUnitLimit?: number
  priorityMicroLamportsPerCu?: bigint
  heapSize?: number
  lookupTables?: Record<string, string[]>
  forceV1?: boolean
}): Uint8Array {
  if (params.forceV1) {
    return compileDirectV1Transaction(params)
  }
  const feePayerAddress: Address = address(params.feePayer)
  const budgetIxs =
    params.computeUnitLimit !== undefined
      ? buildComputeBudgetIxs(
          params.computeUnitLimit,
          params.priorityMicroLamportsPerCu ?? 10_000n,
          params.heapSize,
        )
      : []

  const kitIxs = [...budgetIxs, ...params.instructions].map(toKitInstruction)

  // Solana enforces a 64-account maximum across BOTH static and ALT-loaded addresses.
  // If adding ComputeBudget instructions pushes distinct resolved accounts over 64 (while the raw
  // instructions without ComputeBudget fit in <= 64 accounts), upgrade directly to Transaction v1
  // which encodes compute budget settings in the v1 header without a ComputeBudget account.
  if (budgetIxs.length > 0) {
    const v0Accounts = new Set<string>([params.feePayer])
    for (const kitIx of kitIxs) {
      v0Accounts.add(kitIx.programAddress)
      if (kitIx.accounts) {
        for (const acc of kitIx.accounts) v0Accounts.add(acc.address)
      }
    }
    if (v0Accounts.size > 64) {
      const rawAccounts = new Set<string>([params.feePayer])
      for (const ix of params.instructions) {
        const rawKitIx = toKitInstruction(ix)
        rawAccounts.add(rawKitIx.programAddress)
        if (rawKitIx.accounts) {
          for (const acc of rawKitIx.accounts) rawAccounts.add(acc.address)
        }
      }
      if (rawAccounts.size <= 64) {
        return compileDirectV1Transaction(params)
      }
    }
  }

  const baseMessage = pipe(
    createTransactionMessage({ version: 0 }),
    (tx) => setTransactionMessageFeePayer(feePayerAddress, tx),
    (tx) =>
      setTransactionMessageLifetimeUsingBlockhash(
        {
          blockhash: params.recentBlockhash as Blockhash,
          lastValidBlockHeight: params.lastValidBlockHeight,
        },
        tx,
      ),
    (tx) => appendTransactionMessageInstructions(kitIxs, tx),
  )

  let finalMessage = baseMessage
  if (params.lookupTables && Object.keys(params.lookupTables).length > 0) {
    const byAlt: AddressesByLookupTableAddress = {}
    for (const [altAddr, entries] of Object.entries(params.lookupTables)) {
      byAlt[address(altAddr)] = entries.map((e) => address(e))
    }
    finalMessage = compressTransactionMessageUsingAddressLookupTables(baseMessage, byAlt)
  }

  const compiled = compileTransaction(finalMessage)
  const v0Wire = new Uint8Array(getTransactionEncoder().encode(compiled))
  if (v0Wire.byteLength > 1_232) {
    return compileDirectV1Transaction(params)
  }
  return v0Wire
}

/**
 * Request the connected browser wallet to sign 1 or more compiled `@solana/kit` transactions
 * in a single Wallet Standard `solana:signTransaction` approval prompt.
 */
export async function signCompiledTransactionsWithWallet(
  connected: ConnectedSolanaWallet,
  cluster: SolanaCluster,
  unsignedTransactions: Uint8Array[],
  lookupTables?: Record<string, string[]>,
): Promise<Uint8Array[]> {
  const feature = connected.wallet.features[SolanaSignTransaction] as
    | SolanaSignTransactionFeature[typeof SolanaSignTransaction]
    | undefined
  if (!feature) {
    throw normalizeWalletError(
      new Error(`${connected.name} does not support solana:signTransaction`),
      connected.name,
      'signTransaction',
    )
  }
  const chain: `${string}:${string}` =
    cluster === 'mainnet' ? SOLANA_MAINNET_CHAIN : SOLANA_DEVNET_CHAIN
  const expectedPubkeyBytes = new Uint8Array(connected.account.publicKey)
  if (expectedPubkeyBytes.byteLength !== 32) {
    throw new Error('Connected wallet account has invalid Ed25519 public key length')
  }
  // Snapshot immutable copies BEFORE passing buffers to the wallet adapter so in-place
  // mutation by an adapter cannot weaken post-sign message integrity verification.
  const expectedSnapshots = unsignedTransactions.map((tx) => {
    const snap = extractTxSignaturesAndMessage(tx.slice())
    return {
      sigCount: snap.signatures.length,
      messageBytes: snap.messageBytes.slice(),
    }
  })
  const inputs = unsignedTransactions.map((transaction) => ({
    account: connected.account,
    transaction: transaction.slice(),
    chain,
  }))
  let signedOutputs: Awaited<ReturnType<typeof feature.signTransaction>>
  try {
    signedOutputs = await feature.signTransaction(...inputs)
  } catch (err) {
    throw normalizeWalletError(err, connected.name, 'signTransaction')
  }
  if (signedOutputs.length !== unsignedTransactions.length) {
    throw new Error(
      `Wallet returned ${signedOutputs.length} signed transaction(s), expected ${unsignedTransactions.length}`,
    )
  }
  const verified: Uint8Array[] = []
  for (let i = 0; i < signedOutputs.length; i++) {
    const signedWire = new Uint8Array(signedOutputs[i]!.signedTransaction)
    const expected = expectedSnapshots[i]!
    const actual = extractTxSignaturesAndMessage(signedWire)
    if (actual.signatures.length !== expected.sigCount) {
      throw new Error(
        `Wallet modified transaction #${i + 1} signature count (${expected.sigCount} -> ${actual.signatures.length}); broadcast aborted for safety`,
      )
    }
    const integrity = verifySignedTransactionMessageIntegrity(
      expected.messageBytes,
      actual.messageBytes,
      connected.address,
      lookupTables,
    )
    if (!integrity.ok) {
      throw new Error(
        `Wallet modified transaction #${i + 1} unexpectedly (${integrity.reason}); broadcast aborted for safety`,
      )
    }
    if (
      !actual.signatures[0] ||
      !ed25519.verify(actual.signatures[0], actual.messageBytes, expectedPubkeyBytes)
    ) {
      throw new Error(
        `Wallet signature #${i + 1} failed Ed25519 verification against the connected fee payer`,
      )
    }
    verified.push(signedWire)
  }
  return verified
}

/**
 * Broadcast signed wire transactions sequentially through the Solana RPC Worker proxy
 * and wait for `confirmed` status on every transaction.
 */
function extractPrimarySignatureFromWire(wire: Uint8Array): string {
  if (wire.length < 65) return ''
  let sigBytes: Uint8Array | null = null
  if (wire[0] === SOLANA_TX_V1_PREFIX) {
    // Solana Transaction v1 (0x81): messageBytes followed by numRequiredSignatures * 64 B signatures.
    const numSigs = wire[1] ?? 0
    if (numSigs >= 1 && numSigs <= SOLANA_TX_V1_MAX_SIGNATURES && wire.length >= 42 + numSigs * 64) {
      const start = wire.length - numSigs * 64
      sigBytes = wire.subarray(start, start + 64)
    }
  } else {
    // Legacy / v0 transaction: compact-u16 signature count followed by 64 B signatures.
    const numSigs = wire[0] ?? 0
    if (numSigs >= 1 && numSigs < 128 && wire.length >= 1 + numSigs * 64) {
      sigBytes = wire.subarray(1, 65)
    }
  }
  if (!sigBytes || sigBytes.every((b) => b === 0)) return ''
  return base58Encode(sigBytes)
}

export interface DirectSendResult {
  signature: string
  slot: number
  wireBytes: number
  pending?: boolean
}

export class PartialBatchSendError extends Error {
  readonly results: DirectSendResult[]
  readonly failedIndex: number

  constructor(message: string, results: DirectSendResult[], failedIndex: number) {
    super(message)
    this.name = 'PartialBatchSendError'
    this.results = results
    this.failedIndex = failedIndex
  }
}

export async function sendAndConfirmSignedTransactions(
  cluster: SolanaCluster,
  signedTransactions: Uint8Array[],
  options?: {
    onProgress?: (idx: number, total: number, signature: string) => void
  },
): Promise<DirectSendResult[]> {
  const results: DirectSendResult[] = []
  for (let i = 0; i < signedTransactions.length; i++) {
    const wire = signedTransactions[i]
    const localSig = extractPrimarySignatureFromWire(wire)
    let sendRes: Response
    try {
      sendRes = await fetch('/api/rpc/send', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster,
          transactionB64: toBase64(wire),
        }),
      })
    } catch (networkErr) {
      // Network drop / timeout after wallet signed: broadcast outcome is ambiguous, so surface the
      // deterministic signature as pending rather than letting the user accidentally double-submit.
      if (localSig) {
        options?.onProgress?.(i, signedTransactions.length, localSig)
        results.push({
          signature: localSig,
          slot: 0,
          wireBytes: wire.length,
          pending: true,
        })
        continue
      }
      throw networkErr
    }
    const rawJson: unknown = await sendRes.json().catch(() => null)
    const sendJson = (rawJson && typeof rawJson === 'object' ? rawJson : {}) as {
      signature?: string
      slot?: number
      timedOut?: boolean
      broadcasted?: boolean
      landed?: boolean
      code?: string
      error?: string
    }
    const serverSig = typeof sendJson.signature === 'string' ? sendJson.signature.trim() : ''
    // Local signature extracted from the signed wire bytes is always the canonical tx identity.
    const canonicalSig = localSig || serverSig
    const isPreBroadcastRejection =
      sendJson.broadcasted === false ||
      sendJson.code === 'RPC_CLUSTER_MISMATCH' ||
      sendJson.code === 'SCREENING_UNAVAILABLE' ||
      sendJson.code === 'RPC_UNCONFIGURED' ||
      sendJson.code === 'RPC_AUTH_FAILED' ||
      sendJson.code === 'POLICY_DENIED'
    if (
      !isPreBroadcastRejection &&
      (sendRes.status >= 500 || (sendRes.status === 504 && sendJson.timedOut === true)) &&
      canonicalSig
    ) {
      options?.onProgress?.(i, signedTransactions.length, canonicalSig)
      results.push({
        signature: canonicalSig,
        slot: 0,
        wireBytes: wire.length,
        pending: true,
      })
      continue
    }
    if (!sendRes.ok || !canonicalSig) {
      const baseMsg =
        (typeof sendJson.error === 'string' && sendJson.error.trim()) ||
        `Transaction #${i + 1} failed to send (HTTP ${sendRes.status})`
      const msg =
        canonicalSig && !baseMsg.includes(canonicalSig) ? `${baseMsg} (tx ${canonicalSig})` : baseMsg
      if (results.length > 0) {
        throw new PartialBatchSendError(msg, [...results], i)
      }
      const err = new Error(msg) as Error & {
        definitivelyUnsent?: boolean
        signature?: string
        landed?: boolean
      }
      if (canonicalSig) {
        err.signature = canonicalSig
      }
      const confirmedOnChainRevert = sendRes.status === 422 || sendJson.landed === true
      if (confirmedOnChainRevert) {
        err.landed = true
      } else if (isPreBroadcastRejection || (sendRes.status >= 400 && sendRes.status < 500)) {
        err.definitivelyUnsent = true
      }
      throw err
    }
    const confirmedSlot =
      typeof sendJson.slot === 'number' && Number.isSafeInteger(sendJson.slot) && sendJson.slot > 0
        ? sendJson.slot
        : 0
    const sigMatches = Boolean(serverSig && (!localSig || serverSig === localSig))
    if (!sigMatches || confirmedSlot <= 0) {
      // Never mark confirmed on empty/204/mismatched/slot=0 responses: surface as pending using localSig.
      options?.onProgress?.(i, signedTransactions.length, canonicalSig)
      results.push({
        signature: canonicalSig,
        slot: 0,
        wireBytes: wire.length,
        pending: true,
      })
      continue
    }
    options?.onProgress?.(i, signedTransactions.length, canonicalSig)
    results.push({
      signature: canonicalSig,
      slot: confirmedSlot,
      wireBytes: wire.length,
    })
  }
  return results
}
