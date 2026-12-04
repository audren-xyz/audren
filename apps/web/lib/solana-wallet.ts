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
  base58Decode,
  base58Encode,
  concatBytes,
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
const MAX_WALLET_PRIORITY_MICRO_LAMPORTS_PER_CU = 50_000_000n
/** Hard cap on total wallet-added priority fee (0.005 SOL) to block priority-fee drain attacks. */
const MAX_WALLET_PRIORITY_FEE_LAMPORTS = 5_000_000n
const MAX_WALLET_LIGHTHOUSE_IXS = 24
const MIN_WALLET_SOLANA_CU_LIMIT = 10_000
const MAX_SOLANA_CU_LIMIT = 1_400_000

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
      if (data.byteLength === 0) {
        return { ok: false, reason: 'empty Lighthouse guard instruction added by wallet' }
      }
      // Lighthouse opcodes 0 (MemoryWrite) and 1 (MemoryClose) allocate/write rent-bearing PDA
      // memory; only read-only assertion opcodes (>= 2) are safe wallet-injected guards.
      if (data[0]! < 2) {
        return {
          ok: false,
          reason: `disallowed stateful Lighthouse opcode ${data[0]} added by wallet`,
        }
      }
      for (const a of accs) {
        if (a.isWritable && !expWritableKeys.has(a.key)) {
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
  const msgBytes = utf8(message)
  let results: Awaited<ReturnType<typeof feature.signMessage>>
  try {
    results = await feature.signMessage({
      account: connected.account,
      message: msgBytes,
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
    if (!bytesEqualExact(returnedMsg, msgBytes)) {
      throw normalizeWalletError(
        new Error('Wallet signed a different message than requested; vault unlock aborted'),
        connected.name,
        'signMessage',
      )
    }
  }
  const pubkeyBytes = new Uint8Array(connected.account.publicKey)
  if (pubkeyBytes.byteLength !== 32 || !ed25519.verify(sig, msgBytes, pubkeyBytes)) {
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
 * Compile a Solana v0 transaction using official `@solana/kit` message builders
 * for direct signing by Wallet Standard browser wallets (Phantom / Solflare / Backpack).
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
}): Uint8Array {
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
  return new Uint8Array(getTransactionEncoder().encode(compiled))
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
  const inputs = unsignedTransactions.map((transaction) => ({
    account: connected.account,
    transaction,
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
  const pubkeyBytes = new Uint8Array(connected.account.publicKey)
  const verified: Uint8Array[] = []
  for (let i = 0; i < signedOutputs.length; i++) {
    const signedWire = new Uint8Array(signedOutputs[i]!.signedTransaction)
    const expected = extractTxSignaturesAndMessage(unsignedTransactions[i]!)
    const actual = extractTxSignaturesAndMessage(signedWire)
    if (actual.signatures.length !== expected.signatures.length) {
      throw new Error(
        `Wallet modified transaction #${i + 1} signature count (${expected.signatures.length} -> ${actual.signatures.length}); broadcast aborted for safety`,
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
      pubkeyBytes.byteLength !== 32 ||
      !actual.signatures[0] ||
      !ed25519.verify(actual.signatures[0], actual.messageBytes, pubkeyBytes)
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
export async function sendAndConfirmSignedTransactions(
  cluster: SolanaCluster,
  signedTransactions: Uint8Array[],
  options?: {
    onProgress?: (idx: number, total: number, signature: string) => void
  },
): Promise<Array<{ signature: string; slot: number; wireBytes: number; pending?: boolean }>> {
  const results: Array<{
    signature: string
    slot: number
    wireBytes: number
    pending?: boolean
  }> = []
  for (let i = 0; i < signedTransactions.length; i++) {
    const wire = signedTransactions[i]
    const sendRes = await fetch('/api/rpc/send', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        cluster,
        transactionB64: toBase64(wire),
      }),
    })
    const rawJson: unknown = await sendRes.json().catch(() => null)
    const sendJson = (rawJson && typeof rawJson === 'object' ? rawJson : {}) as {
      signature?: string
      slot?: number
      timedOut?: boolean
      error?: string
    }
    const sig = typeof sendJson.signature === 'string' ? sendJson.signature.trim() : ''
    if (sendRes.status === 504 && sendJson.timedOut === true && sig) {
      options?.onProgress?.(i, signedTransactions.length, sig)
      results.push({
        signature: sig,
        slot: 0,
        wireBytes: wire.length,
        pending: true,
      })
      continue
    }
    if (!sendRes.ok || !sig) {
      const baseMsg =
        (typeof sendJson.error === 'string' && sendJson.error.trim()) ||
        `Transaction #${i + 1} failed to send (HTTP ${sendRes.status})`
      throw new Error(sig && !baseMsg.includes(sig) ? `${baseMsg} (tx ${sig})` : baseMsg)
    }
    options?.onProgress?.(i, signedTransactions.length, sig)
    results.push({
      signature: sig,
      slot: typeof sendJson.slot === 'number' ? sendJson.slot : 0,
      wireBytes: wire.length,
    })
  }
  return results
}
