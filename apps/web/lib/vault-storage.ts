import { CompactWalletStore, base58Encode, type AudrenKeys } from '@audren-xyz/sdk'
import { fromBase64, toBase64 } from './audren-crypto'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

function asBufferSource(u8: Uint8Array): {
  view: Uint8Array<ArrayBuffer>
  ownedCopy: Uint8Array<ArrayBuffer> | null
} {
  if (u8.buffer instanceof ArrayBuffer) {
    return { view: u8 as Uint8Array<ArrayBuffer>, ownedCopy: null }
  }
  const copy = new Uint8Array(new ArrayBuffer(u8.byteLength))
  copy.set(u8)
  return { view: copy, ownedCopy: copy }
}

// ============================================================================
// AES-256-GCM Encrypted IndexedDB Persistence for CompactWalletStore
// Discards every sealed BundlePage/SiblingPage/MemoPage immediately; persists only
// finalized 32 B subroots, frontier bundles, owned notes, & 16 B nf prefixes.
// ============================================================================

const IDB_NAME = 'audren_vault_store'
const IDB_STORE = 'compact_stores'
const IDB_VERSION = 1

async function hashedStoreKey(
  cluster: string,
  poolId: number,
  spendPkBytes: Uint8Array,
  walletScope = 'local',
): Promise<string> {
  const preimage = encoder.encode(
    `audren/pq1/store-key:${cluster}:${poolId}:${walletScope}:${base58Encode(spendPkBytes)}`,
  )
  const src = asBufferSource(preimage)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', src.view))
  let hex = ''
  for (let i = 0; i < digest.byteLength; i++) hex += digest[i]!.toString(16).padStart(2, '0')
  return `audren_pq1_store:${cluster}:${poolId}:${hex}`
}

type OpenVaultDbResult =
  | { kind: 'ok'; db: IDBDatabase }
  | { kind: 'unsupported' }
  | { kind: 'error'; error: Error }

async function openVaultDbDetailed(): Promise<OpenVaultDbResult> {
  if (typeof window === 'undefined' || !('indexedDB' in window) || !window.indexedDB) {
    return { kind: 'unsupported' }
  }
  return new Promise((resolve) => {
    try {
      const req = window.indexedDB.open(IDB_NAME, IDB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE)
        }
      }
      req.onsuccess = () => resolve({ kind: 'ok', db: req.result })
      req.onerror = () =>
        resolve({
          kind: 'error',
          error:
            req.error instanceof Error
              ? req.error
              : new Error('IndexedDB failed to open'),
        })
    } catch (err) {
      resolve({
        kind: 'error',
        error: err instanceof Error ? err : new Error('IndexedDB failed to open'),
      })
    }
  })
}

async function openVaultDb(): Promise<IDBDatabase | null> {
  const res = await openVaultDbDetailed()
  return res.kind === 'ok' ? res.db : null
}

let lastEnvelopeSavedAtMs = 0

function nextEnvelopeSavedAtMs(): number {
  const now = Date.now()
  lastEnvelopeSavedAtMs = now > lastEnvelopeSavedAtMs ? now : lastEnvelopeSavedAtMs + 1
  return lastEnvelopeSavedAtMs
}

function extractEnvelopeSavedAtMs(raw: string | null): number {
  if (!raw) return -1
  try {
    const parsed = JSON.parse(raw) as { savedAtMs?: unknown }
    if (
      parsed &&
      typeof parsed === 'object' &&
      typeof parsed.savedAtMs === 'number' &&
      Number.isFinite(parsed.savedAtMs) &&
      parsed.savedAtMs >= 0
    ) {
      return parsed.savedAtMs
    }
  } catch {
    // malformed envelope gets lowest precedence
  }
  return 0
}

export interface ClearCacheResult {
  complete: boolean
  clearedIndexedDb: boolean
  clearedLocalStorage: boolean
  unavailableBackends: Array<'indexedDB' | 'localStorage'>
}

async function idbGet(key: string): Promise<string | null> {
  let fallbackVal: string | null = null
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      fallbackVal = window.localStorage.getItem(key)
    }
  } catch {
    fallbackVal = null
  }
  const db = await openVaultDb()
  if (!db) {
    return fallbackVal
  }
  const idbVal = await new Promise<string | null>((resolve) => {
    let result: string | null = null
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      try {
        db.close()
      } catch {
        // ignore
      }
      resolve(result)
    }
    try {
      const tx = db.transaction(IDB_STORE, 'readonly')
      const req = tx.objectStore(IDB_STORE).get(key)
      req.onsuccess = () => {
        result = typeof req.result === 'string' ? req.result : null
      }
      tx.oncomplete = finish
      tx.onerror = finish
      tx.onabort = finish
    } catch {
      finish()
    }
  })
  // Codex R5 M10 / Claude R5 L5: Always compare both backends by monotonic `savedAtMs` so a
  // restored IndexedDB holding an older snapshot NEVER hides a newer localStorage fallback write!
  if (idbVal !== null && fallbackVal !== null) {
    const idbTs = extractEnvelopeSavedAtMs(idbVal)
    const fallbackTs = extractEnvelopeSavedAtMs(fallbackVal)
    if (fallbackTs > idbTs) {
      try {
        await idbSet(key, fallbackVal)
      } catch {
        // Keep returning the newer fallback ciphertext even if lazy IDB migration fails
      }
      return fallbackVal
    }
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.removeItem(key)
      }
    } catch {
      // ignore stale fallback cleanup failure
    }
    return idbVal
  }
  if (idbVal !== null) return idbVal
  if (fallbackVal !== null) {
    try {
      await idbSet(key, fallbackVal)
    } catch {
      // Keep returning the readable fallback ciphertext even if lazy migration fails
    }
  }
  return fallbackVal
}

async function idbSet(key: string, value: string): Promise<void> {
  const db = await openVaultDb()
  if (!db) {
    window.localStorage.setItem(key, value)
    return
  }
  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false
      const closeDb = () => {
        try {
          db.close()
        } catch {
          // ignore
        }
      }
      const succeed = () => {
        if (settled) return
        settled = true
        closeDb()
        resolve()
      }
      const fail = (err: unknown) => {
        if (settled) return
        settled = true
        closeDb()
        reject(err instanceof Error ? err : new Error('IndexedDB write failed'))
      }
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite')
        tx.objectStore(IDB_STORE).put(value, key)
        tx.oncomplete = succeed
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB transaction error'))
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB transaction aborted'))
      } catch (err) {
        fail(err)
      }
    })
  } catch (idbWriteErr) {
    // Fall back to localStorage with the newer `savedAtMs` so next reload reconciles forward.
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(key, value)
        return
      }
    } catch {
      // rethrow original IDB write error if fallback also fails
    }
    throw idbWriteErr
  }
  // Retire any stale fallback copy in localStorage only after IndexedDB persists the newer ciphertext.
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.removeItem(key)
    }
  } catch {
    // ignore when DOM storage is disabled
  }
}

async function idbDelete(key: string): Promise<ClearCacheResult> {
  // Codex R4 M7 + Codex R5 M11: Distinguish inaccessible backends from erased backends so Clear Cache
  // NEVER reports complete erasure when either IndexedDB or localStorage was unavailable and could
  // still retain an encrypted copy once restored.
  let localStorageRef: Storage | null = null
  let localStorageAccessErr: unknown = null
  let localStorageDeleteErr: unknown = null
  let clearedLocalStorage = false
  const unavailableBackends: Array<'indexedDB' | 'localStorage'> = []

  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      localStorageRef = window.localStorage
    } else {
      unavailableBackends.push('localStorage')
    }
  } catch (err) {
    localStorageAccessErr = err
    unavailableBackends.push('localStorage')
  }
  if (localStorageRef) {
    try {
      localStorageRef.removeItem(key)
      clearedLocalStorage = true
    } catch (err) {
      localStorageDeleteErr = err
    }
  }

  const opened = await openVaultDbDetailed()
  if (opened.kind === 'unsupported') {
    unavailableBackends.push('indexedDB')
    const lsErr = localStorageDeleteErr ?? localStorageAccessErr
    if (lsErr) {
      throw lsErr instanceof Error
        ? lsErr
        : new Error('Failed to clear localStorage vault cache copy')
    }
    return {
      complete: false,
      clearedIndexedDb: false,
      clearedLocalStorage,
      unavailableBackends,
    }
  }
  if (opened.kind === 'error') {
    throw new Error(
      `Failed to open IndexedDB to erase encrypted vault cache (${opened.error.message})`,
    )
  }
  const db = opened.db
  let idbErr: unknown = null
  let clearedIndexedDb = false
  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false
      const closeDb = () => {
        try {
          db.close()
        } catch {
          // ignore
        }
      }
      const done = () => {
        if (settled) return
        settled = true
        closeDb()
        resolve()
      }
      const fail = (err: unknown) => {
        if (settled) return
        settled = true
        closeDb()
        reject(err instanceof Error ? err : new Error('Failed to clear IndexedDB vault cache'))
      }
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite')
        tx.objectStore(IDB_STORE).delete(key)
        tx.oncomplete = done
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB delete transaction failed'))
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB delete transaction aborted'))
      } catch (err) {
        fail(err)
      }
    })
    clearedIndexedDb = true
  } catch (err) {
    idbErr = err
  }
  if (idbErr && localStorageDeleteErr) {
    throw new Error(
      `Failed to clear both IndexedDB and localStorage vault cache copies (${idbErr instanceof Error ? idbErr.message : String(idbErr)}; ${localStorageDeleteErr instanceof Error ? localStorageDeleteErr.message : String(localStorageDeleteErr)})`,
    )
  }
  if (idbErr) throw idbErr
  if (localStorageDeleteErr) {
    throw new Error(
      `Cleared IndexedDB cache, but failed to erase fallback localStorage copy (${localStorageDeleteErr instanceof Error ? localStorageDeleteErr.message : String(localStorageDeleteErr)})`,
    )
  }
  return {
    complete: clearedIndexedDb && clearedLocalStorage && unavailableBackends.length === 0,
    clearedIndexedDb,
    clearedLocalStorage,
    unavailableBackends,
  }
}

const COMPACT_STORE_KDF = 'nk-pq1' as const

type VaultStorageKeys = Pick<AudrenKeys, 'spendPkBytes' | 'nkBytes'>

function assertKeyBytes32(bytes: unknown, label: string): asserts bytes is Uint8Array {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) {
    throw new RangeError(`${label} must be a 32-byte Uint8Array`)
  }
}

async function deriveStoreAesKeyRaw(
  secret32: Uint8Array,
  infoText: string,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  assertKeyBytes32(secret32, 'Vault AES key secret')
  const info = encoder.encode(infoText)
  const preimage = new Uint8Array(new ArrayBuffer(secret32.byteLength + info.byteLength))
  preimage.set(secret32, 0)
  preimage.set(info, secret32.byteLength)
  let digest: Uint8Array<ArrayBuffer> | null = null
  try {
    digest = new Uint8Array(await crypto.subtle.digest('SHA-256', preimage))
    return await crypto.subtle.importKey('raw', digest, 'AES-GCM', false, usages)
  } finally {
    preimage.fill(0)
    digest?.fill(0)
  }
}

/**
 * v2 AES-256-GCM key derived from `nkBytes` (`Poseidon2(spendSk, 0, DOMAIN_NK)`), which has zero
 * public elliptic-curve point, with distinct `audren/pq1/*` domain separators for
 * `CompactWalletStore` vs `PersistedMintMeta`.
 */
async function deriveStoreAesKey(
  nkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  domain: 'compact-store-key' | 'mint-meta-key',
  usages: KeyUsage[],
): Promise<CryptoKey> {
  return deriveStoreAesKeyRaw(nkBytes, `audren/pq1/${domain}:${cluster}:${poolId}`, usages)
}

export async function encryptCompactStoreEnvelope(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  storeJson: string,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aesKey = await deriveStoreAesKey(keys.nkBytes, cluster, poolId, 'compact-store-key', [
    'encrypt',
  ])
  const plainBytes = encoder.encode(storeJson)
  const plainSrc = asBufferSource(plainBytes)
  const aadSrc = asBufferSource(keys.spendPkBytes)
  let ct: ArrayBuffer
  try {
    ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aadSrc.view,
      },
      aesKey,
      plainSrc.view,
    )
  } finally {
    plainBytes.fill(0)
    plainSrc.ownedCopy?.fill(0)
    aadSrc.ownedCopy?.fill(0)
  }
  return JSON.stringify({
    kdf: COMPACT_STORE_KDF,
    savedAtMs: nextEnvelopeSavedAtMs(),
    iv: toBase64(iv),
    ct: toBase64(new Uint8Array(ct)),
  })
}

export async function decryptCompactStoreEnvelope(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  raw: string,
): Promise<{ store: CompactWalletStore; plainJson: string }> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const parsed = JSON.parse(raw) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Malformed compact store envelope')
  }
  const env = parsed as { kdf?: unknown; iv?: unknown; ct?: unknown }
  if (typeof env.iv !== 'string' || typeof env.ct !== 'string' || !env.iv || !env.ct) {
    throw new Error('Compact store envelope missing iv or ciphertext')
  }
  const ivBytes = fromBase64(env.iv)
  if (ivBytes.byteLength !== 12) {
    throw new Error('Compact store envelope IV must be 12 bytes')
  }
  const ctBytes = fromBase64(env.ct)

  if (env.kdf !== COMPACT_STORE_KDF) {
    throw new Error(`Unsupported compact store KDF version: ${String(env.kdf)}`)
  }
  const aesKey = await deriveStoreAesKey(keys.nkBytes, cluster, poolId, 'compact-store-key', [
    'decrypt',
  ])

  const ivSrc = asBufferSource(ivBytes)
  const ctSrc = asBufferSource(ctBytes)
  const aadSrc = asBufferSource(keys.spendPkBytes)
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivSrc.view,
        additionalData: aadSrc.view,
      },
      aesKey,
      ctSrc.view,
    )
  } finally {
    ivSrc.ownedCopy?.fill(0)
    ctSrc.ownedCopy?.fill(0)
    aadSrc.ownedCopy?.fill(0)
  }
  const plainBytes = new Uint8Array(plain)
  try {
    const plainJson = decoder.decode(plainBytes)
    const store = CompactWalletStore.fromJSON(plainJson)
    return { store, plainJson }
  } finally {
    plainBytes.fill(0)
  }
}

export async function loadEncryptedCompactStore(
  keys: VaultStorageKeys,
  cluster: string,
  poolId = 0,
  walletScope = 'local',
): Promise<CompactWalletStore | null> {
  if (typeof window === 'undefined') return null
  try {
    const hashedKey = await hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    const raw = await idbGet(hashedKey)
    if (!raw) return null
    const { store } = await decryptCompactStoreEnvelope(keys, cluster, poolId, raw)
    return store
  } catch {
    return null
  }
}

export interface PersistedMintMeta {
  symbol: string
  name: string
  decimals: number
  tokenProgram: string
}

function sanitizePersistedMintMeta(parsed: unknown): Record<string, PersistedMintMeta> {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
  const out: Record<string, PersistedMintMeta> = {}
  for (const [mint, val] of Object.entries(parsed as Record<string, unknown>)) {
    if (mint === '__proto__' || mint === 'constructor' || mint === 'prototype') continue
    if (!val || typeof val !== 'object' || Array.isArray(val)) continue
    const m = val as Record<string, unknown>
    if (
      typeof m.decimals === 'number' &&
      Number.isInteger(m.decimals) &&
      m.decimals >= 0 &&
      m.decimals <= 255 &&
      typeof m.symbol === 'string' &&
      typeof m.name === 'string' &&
      typeof m.tokenProgram === 'string'
    ) {
      out[mint] = {
        symbol: m.symbol,
        name: m.name,
        decimals: m.decimals,
        tokenProgram: m.tokenProgram,
      }
    }
  }
  return out
}

async function mintMetaKey(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): Promise<string> {
  const base = await hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  // On-chain-verified decimals only; distinct key invalidates any older cached directory decimals.
  return `${base}:mints:onchain`
}

export async function encryptMintMetaEnvelope(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  meta: Record<string, PersistedMintMeta>,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aesKey = await deriveStoreAesKey(keys.nkBytes, cluster, poolId, 'mint-meta-key', [
    'encrypt',
  ])
  const plainBytes = encoder.encode(JSON.stringify(meta))
  const plainSrc = asBufferSource(plainBytes)
  const aadSrc = asBufferSource(keys.spendPkBytes)
  let ct: ArrayBuffer
  try {
    ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aadSrc.view,
      },
      aesKey,
      plainSrc.view,
    )
  } finally {
    plainBytes.fill(0)
    plainSrc.ownedCopy?.fill(0)
    aadSrc.ownedCopy?.fill(0)
  }
  return JSON.stringify({
    v: 2,
    kdf: COMPACT_STORE_KDF,
    savedAtMs: nextEnvelopeSavedAtMs(),
    iv: toBase64(iv),
    ct: toBase64(new Uint8Array(ct)),
  })
}

export async function decryptMintMetaEnvelope(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  raw: string,
): Promise<{ meta: Record<string, PersistedMintMeta> }> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const parsed = JSON.parse(raw) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Malformed mint meta envelope')
  }
  const env = parsed as { v?: unknown; kdf?: unknown; iv?: unknown; ct?: unknown }
  if (typeof env.iv !== 'string' || typeof env.ct !== 'string' || !env.iv || !env.ct) {
    throw new Error('Mint meta envelope missing iv or ciphertext')
  }
  const ivBytes = fromBase64(env.iv)
  if (ivBytes.byteLength !== 12) {
    throw new Error('Mint meta envelope IV must be 12 bytes')
  }
  const ctBytes = fromBase64(env.ct)

  if (env.v !== 2 || env.kdf !== COMPACT_STORE_KDF) {
    throw new Error(`Unsupported mint meta envelope version: ${String(env.v)}`)
  }
  const aesKey = await deriveStoreAesKey(keys.nkBytes, cluster, poolId, 'mint-meta-key', ['decrypt'])

  const ivSrc = asBufferSource(ivBytes)
  const ctSrc = asBufferSource(ctBytes)
  const aadSrc = asBufferSource(keys.spendPkBytes)
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivSrc.view,
        additionalData: aadSrc.view,
      },
      aesKey,
      ctSrc.view,
    )
  } finally {
    ivSrc.ownedCopy?.fill(0)
    ctSrc.ownedCopy?.fill(0)
    aadSrc.ownedCopy?.fill(0)
  }
  const plainBytes = new Uint8Array(plain)
  try {
    const decoded = JSON.parse(decoder.decode(plainBytes)) as unknown
    return { meta: sanitizePersistedMintMeta(decoded) }
  } finally {
    plainBytes.fill(0)
  }
}

export async function loadEncryptedMintMeta(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): Promise<Record<string, PersistedMintMeta>> {
  if (typeof window === 'undefined') return {}
  try {
    const key = await mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
    const raw = await idbGet(key)
    if (!raw) return {}
    const { meta } = await decryptMintMetaEnvelope(keys, cluster, poolId, raw)
    return meta
  } catch {
    return {}
  }
}

export async function saveEncryptedMintMeta(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  meta: Record<string, PersistedMintMeta>,
  walletScope = 'local',
): Promise<void> {
  if (typeof window === 'undefined') return
  try {
    const payload = await encryptMintMetaEnvelope(keys, cluster, poolId, meta)
    const key = await mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
    await idbSet(key, payload)
  } catch {
    // non-fatal
  }
}

export async function saveEncryptedCompactStore(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  store: CompactWalletStore,
  walletScope = 'local',
): Promise<void> {
  if (typeof window === 'undefined') return
  try {
    const payload = await encryptCompactStoreEnvelope(keys, cluster, poolId, JSON.stringify(store.toJSON()))
    const hashedKey = await hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    await idbSet(hashedKey, payload)
  } catch {
    // ignore storage quota errors
  }
}

export async function clearEncryptedCompactStore(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId = 0,
  walletScope = 'local',
): Promise<ClearCacheResult> {
  if (typeof window === 'undefined') {
    return {
      complete: false,
      clearedIndexedDb: false,
      clearedLocalStorage: false,
      unavailableBackends: ['indexedDB', 'localStorage'],
    }
  }
  const hashedKey = await hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  const results = await Promise.all([
    idbDelete(hashedKey),
    idbDelete(`${hashedKey}:mints`),
    idbDelete(`${hashedKey}:mints:onchain`),
  ])
  const unavailableSet = new Set<'indexedDB' | 'localStorage'>()
  for (const r of results) {
    for (const b of r.unavailableBackends) unavailableSet.add(b)
  }
  const unavailableBackends = Array.from(unavailableSet)
  return {
    complete: results.every((r) => r.complete) && unavailableBackends.length === 0,
    clearedIndexedDb: results.every((r) => r.clearedIndexedDb),
    clearedLocalStorage: results.every((r) => r.clearedLocalStorage),
    unavailableBackends,
  }
}

// ============================================================================
// PBKDF2-SHA256 + AES-256-GCM Portable Encrypted Vault Backup
// ============================================================================

export interface AudrenEncryptedBackupFile {
  format: 'audren-vault-backup-v2'
  kdf: 'PBKDF2-SHA256'
  iterations: number
  saltB64: string
  ivB64: string
  ctB64: string
  createdAtIso: string
  cluster: 'devnet' | 'mainnet'
  audrenAddress: string
  birthdaySlot?: string
  birthdaySlots?: Partial<Record<'devnet' | 'mainnet', string>>
}

const BACKUP_PBKDF2_ITERATIONS = 600_000

async function deriveBackupAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const passBytes = encoder.encode(passphrase)
  const passSrc = asBufferSource(passBytes)
  const saltSrc = asBufferSource(salt)
  try {
    const baseKey = await crypto.subtle.importKey('raw', passSrc.view, 'PBKDF2', false, [
      'deriveKey',
    ])
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: saltSrc.view, iterations },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    )
  } finally {
    passBytes.fill(0)
    passSrc.ownedCopy?.fill(0)
    saltSrc.ownedCopy?.fill(0)
  }
}

export async function exportEncryptedVaultBackup(params: {
  seed: Uint8Array
  audrenAddress: string
  cluster: 'devnet' | 'mainnet'
  passphrase: string
  birthdaySlot?: bigint
  birthdaySlots?: Partial<Record<'devnet' | 'mainnet', bigint>>
}): Promise<AudrenEncryptedBackupFile> {
  assertKeyBytes32(params.seed, 'seed')
  if (params.cluster !== 'devnet' && params.cluster !== 'mainnet') {
    throw new RangeError('Backup cluster must be "devnet" or "mainnet"')
  }
  if (params.passphrase.length < 8) {
    throw new Error('Backup passphrase must be at least 8 characters')
  }
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aesKey = await deriveBackupAesKey(params.passphrase, salt, BACKUP_PBKDF2_ITERATIONS)
  const pickSlot = (clusterKey: 'devnet' | 'mainnet'): bigint => {
    const mapSlot = params.birthdaySlots?.[clusterKey]
    const directSlot = params.cluster === clusterKey ? params.birthdaySlot : undefined
    if (mapSlot !== undefined && mapSlot > 0n) return mapSlot
    if (directSlot !== undefined && directSlot > 0n) return directSlot
    return 0n
  }
  const devnetSlot = pickSlot('devnet')
  const mainnetSlot = pickSlot('mainnet')
  const birthdaySlotStr = (params.cluster === 'devnet' ? devnetSlot : mainnetSlot).toString()
  const serializedSlots: Partial<Record<'devnet' | 'mainnet', string>> = {
    devnet: devnetSlot.toString(),
    mainnet: mainnetSlot.toString(),
  }
  const payload = {
    version: 2,
    cluster: params.cluster,
    seedB64: toBase64(params.seed),
    birthdaySlot: birthdaySlotStr,
    birthdaySlots: serializedSlots,
  }
  const aad = encoder.encode(`audren-vault-backup-v2:${params.cluster}:${params.audrenAddress}`)
  const aadSrc = asBufferSource(aad)
  const payloadBytes = encoder.encode(JSON.stringify(payload))
  const payloadSrc = asBufferSource(payloadBytes)
  let ct: ArrayBuffer
  try {
    ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aadSrc.view },
      aesKey,
      payloadSrc.view,
    )
  } finally {
    payloadBytes.fill(0)
    payloadSrc.ownedCopy?.fill(0)
    aadSrc.ownedCopy?.fill(0)
  }
  return {
    format: 'audren-vault-backup-v2',
    kdf: 'PBKDF2-SHA256',
    iterations: BACKUP_PBKDF2_ITERATIONS,
    saltB64: toBase64(salt),
    ivB64: toBase64(iv),
    ctB64: toBase64(new Uint8Array(ct)),
    createdAtIso: new Date().toISOString(),
    cluster: params.cluster,
    audrenAddress: params.audrenAddress,
    birthdaySlot: birthdaySlotStr,
    birthdaySlots: serializedSlots,
  }
}

export async function importEncryptedVaultBackup(
  backup: AudrenEncryptedBackupFile,
  passphrase: string,
): Promise<{
  seed: Uint8Array
  cluster: 'devnet' | 'mainnet'
  birthdaySlot: bigint
  birthdaySlots: Record<'devnet' | 'mainnet', bigint>
  backupAddress: string
}> {
  if (!backup || typeof backup !== 'object' || Array.isArray(backup)) {
    throw new Error('Unsupported Audren vault backup format')
  }
  if (backup.format !== 'audren-vault-backup-v2' || backup.kdf !== 'PBKDF2-SHA256') {
    throw new Error('Unsupported Audren vault backup format')
  }
  if (backup.cluster !== 'devnet' && backup.cluster !== 'mainnet') {
    throw new Error('Invalid vault backup cluster')
  }
  if (
    typeof backup.saltB64 !== 'string' ||
    typeof backup.ivB64 !== 'string' ||
    typeof backup.ctB64 !== 'string' ||
    typeof backup.audrenAddress !== 'string' ||
    !backup.saltB64 ||
    !backup.ivB64 ||
    !backup.ctB64
  ) {
    throw new Error('Malformed vault backup envelope fields')
  }
  let saltBytes: Uint8Array
  let ivBytes: Uint8Array
  let ctBytes: Uint8Array
  try {
    saltBytes = fromBase64(backup.saltB64)
    ivBytes = fromBase64(backup.ivB64)
    ctBytes = fromBase64(backup.ctB64)
  } catch {
    throw new Error('Malformed base64 encoding in vault backup file')
  }
  if (saltBytes.byteLength !== 16) {
    throw new Error('Invalid vault backup salt length (expected 16 bytes)')
  }
  if (ivBytes.byteLength !== 12) {
    throw new Error('Invalid vault backup IV length (expected 12 bytes)')
  }
  const parsedIterations = Number(backup.iterations)
  const iterations = Math.max(
    100_000,
    Math.min(2_000_000, Number.isFinite(parsedIterations) ? Math.trunc(parsedIterations) : 600_000),
  )
  const aesKey = await deriveBackupAesKey(passphrase, saltBytes, iterations)
  const aad = encoder.encode(`audren-vault-backup-v2:${backup.cluster}:${backup.audrenAddress}`)
  const aadSrc = asBufferSource(aad)
  const ivSrc = asBufferSource(ivBytes)
  const ctSrc = asBufferSource(ctBytes)
  let plainBuf: ArrayBuffer
  try {
    plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivSrc.view, additionalData: aadSrc.view },
      aesKey,
      ctSrc.view,
    )
  } catch {
    throw new Error('Wrong passphrase or tampered vault backup file')
  } finally {
    aadSrc.ownedCopy?.fill(0)
    ivSrc.ownedCopy?.fill(0)
    ctSrc.ownedCopy?.fill(0)
  }
  const plainBytes = new Uint8Array(plainBuf)
  let parsed: {
    version: number
    cluster: 'devnet' | 'mainnet'
    seedB64: string
    birthdaySlot?: string
    birthdaySlots?: Partial<Record<'devnet' | 'mainnet', string>>
  }
  try {
    parsed = JSON.parse(decoder.decode(plainBytes)) as typeof parsed
  } finally {
    plainBytes.fill(0)
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    parsed.version !== 2 ||
    typeof parsed.seedB64 !== 'string' ||
    !parsed.seedB64 ||
    (parsed.cluster !== 'devnet' && parsed.cluster !== 'mainnet') ||
    parsed.cluster !== backup.cluster
  ) {
    throw new Error('Malformed decrypted vault backup payload')
  }
  const seed = fromBase64(parsed.seedB64)
  if (seed.byteLength !== 32) throw new Error('Invalid vault seed length in backup')
  const parseSlot = (v: unknown): bigint => (typeof v === 'string' && /^\d+$/.test(v) ? BigInt(v) : 0n)
  // Trust ONLY AES-GCM-authenticated inner `parsed` birthday slots; NEVER allow unauthenticated
  // outer JSON metadata to fast-forward `birthdaySlot` past historical notes.
  const birthdaySlot = parseSlot(parsed.birthdaySlot ?? '0')
  const rawMap = parsed.birthdaySlots
  const birthdaySlots: Record<'devnet' | 'mainnet', bigint> = {
    devnet: rawMap?.devnet !== undefined ? parseSlot(rawMap.devnet) : parsed.cluster === 'devnet' ? birthdaySlot : 0n,
    mainnet: rawMap?.mainnet !== undefined ? parseSlot(rawMap.mainnet) : parsed.cluster === 'mainnet' ? birthdaySlot : 0n,
  }
  return {
    seed,
    cluster: parsed.cluster,
    birthdaySlot: birthdaySlots[parsed.cluster],
    birthdaySlots,
    backupAddress: backup.audrenAddress,
  }
}
