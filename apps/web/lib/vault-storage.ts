import { CompactWalletStore, base58Encode, type AudrenKeys } from '@audren-xyz/sdk'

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

function toBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]!)
  return btoa(bin)
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

// ============================================================================
// AES-256-GCM Encrypted IndexedDB Persistence for CompactWalletStore
// Discards every sealed SubtreePage/MemoPage immediately; persists only frozen
// intra-subtree siblings, 32 B finalized subroots, frontier leaves, & 16 B nf prefixes.
// ============================================================================

const IDB_NAME = 'audren_vault_store'
const IDB_STORE = 'compact_stores'
const IDB_VERSION = 1

function legacyStoreKey(
  cluster: string,
  poolId: number,
  spendPkBytes: Uint8Array,
  walletScope = 'local',
): string {
  return `audren_store:${cluster}:${poolId}:${walletScope}:${base58Encode(spendPkBytes)}`
}

async function hashedStoreKey(
  cluster: string,
  poolId: number,
  spendPkBytes: Uint8Array,
  walletScope = 'local',
): Promise<string> {
  const preimage = encoder.encode(
    `audren/v1/store-key:${cluster}:${poolId}:${walletScope}:${base58Encode(spendPkBytes)}`,
  )
  const src = asBufferSource(preimage)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', src.view))
  let hex = ''
  for (let i = 0; i < digest.byteLength; i++) hex += digest[i]!.toString(16).padStart(2, '0')
  return `audren_store_v2:${cluster}:${poolId}:${hex}`
}

async function openVaultDb(): Promise<IDBDatabase | null> {
  if (typeof window === 'undefined' || !('indexedDB' in window)) return null
  return new Promise((resolve) => {
    try {
      const req = window.indexedDB.open(IDB_NAME, IDB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE)
        }
      }
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
}

async function idbGet(key: string): Promise<string | null> {
  const db = await openVaultDb()
  if (!db) {
    try {
      return window.localStorage.getItem(key)
    } catch {
      return null
    }
  }
  return new Promise((resolve) => {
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
}

async function idbSet(key: string, value: string): Promise<void> {
  const db = await openVaultDb()
  if (!db) {
    window.localStorage.setItem(key, value)
    return
  }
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
}

async function idbDelete(key: string): Promise<void> {
  const db = await openVaultDb()
  if (!db) {
    try {
      window.localStorage.removeItem(key)
    } catch {
      // ignore
    }
    return
  }
  await new Promise<void>((resolve) => {
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      try {
        db.close()
      } catch {
        // ignore
      }
      resolve()
    }
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite')
      tx.objectStore(IDB_STORE).delete(key)
      tx.oncomplete = finish
      tx.onerror = finish
      tx.onabort = finish
    } catch {
      finish()
    }
  })
}

const COMPACT_STORE_KDF_V2 = 'nk-v2' as const

export type VaultStorageWriteKeys = Pick<AudrenKeys, 'spendPkBytes' | 'nkBytes'>
export type VaultStorageReadKeys = Pick<AudrenKeys, 'spendPkBytes' | 'nkBytes'> &
  Partial<Pick<AudrenKeys, 'viewSk'>>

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

/** Legacy v1 key derived from `viewSk` — used strictly for read-only migration of pre-v2 envelopes. */
async function deriveStoreAesKeyLegacyV1(
  viewSk: Uint8Array,
  cluster: string,
  poolId: number,
): Promise<CryptoKey> {
  return deriveStoreAesKeyRaw(viewSk, `audren/v1/compact-store-key:${cluster}:${poolId}`, [
    'decrypt',
  ])
}

/**
 * v2 AES-256-GCM key derived from `nkBytes` (`Poseidon2(DOMAIN_NK, spendSk)`), which has zero
 * public elliptic-curve point (unlike `viewSk -> viewPk = X25519(viewSk, G)` in `aud1...`),
 * with distinct domain separators for `CompactWalletStore` vs `PersistedMintMeta`.
 */
async function deriveStoreAesKeyV2(
  nkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  domain: 'compact-store-key' | 'mint-meta-key',
  usages: KeyUsage[],
): Promise<CryptoKey> {
  return deriveStoreAesKeyRaw(nkBytes, `audren/v2/${domain}:${cluster}:${poolId}`, usages)
}

export async function encryptCompactStoreEnvelope(
  keys: VaultStorageWriteKeys,
  cluster: string,
  poolId: number,
  storeJson: string,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aesKey = await deriveStoreAesKeyV2(keys.nkBytes, cluster, poolId, 'compact-store-key', [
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
    kdf: COMPACT_STORE_KDF_V2,
    iv: toBase64(iv),
    ct: toBase64(new Uint8Array(ct)),
  })
}

export async function decryptCompactStoreEnvelope(
  keys: VaultStorageReadKeys,
  cluster: string,
  poolId: number,
  raw: string,
): Promise<{ store: CompactWalletStore; plainJson: string; migratedFromV1: boolean }> {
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

  let aesKey: CryptoKey
  let migratedFromV1: boolean
  if (env.kdf === COMPACT_STORE_KDF_V2) {
    aesKey = await deriveStoreAesKeyV2(keys.nkBytes, cluster, poolId, 'compact-store-key', [
      'decrypt',
    ])
    migratedFromV1 = false
  } else if (env.kdf === undefined) {
    assertKeyBytes32(keys.viewSk, 'viewSk')
    aesKey = await deriveStoreAesKeyLegacyV1(keys.viewSk, cluster, poolId)
    migratedFromV1 = true
  } else {
    throw new Error(`Unsupported compact store KDF version: ${String(env.kdf)}`)
  }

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
    return { store, plainJson, migratedFromV1 }
  } finally {
    plainBytes.fill(0)
  }
}

export async function loadEncryptedCompactStore(
  keys: VaultStorageReadKeys,
  cluster: string,
  poolId = 0,
  walletScope = 'local',
): Promise<CompactWalletStore | null> {
  if (typeof window === 'undefined') return null
  try {
    const hashedKey = await hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    let raw = await idbGet(hashedKey)
    let migratedFromLegacyKey = false
    const legKey = legacyStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    if (!raw) {
      raw = await idbGet(legKey)
      migratedFromLegacyKey = Boolean(raw)
    }
    if (!raw) return null
    const { store, plainJson, migratedFromV1 } = await decryptCompactStoreEnvelope(
      keys,
      cluster,
      poolId,
      raw,
    )
    if (migratedFromV1 || migratedFromLegacyKey) {
      try {
        const upgraded = migratedFromV1
          ? await encryptCompactStoreEnvelope(keys, cluster, poolId, plainJson)
          : raw
        await idbSet(hashedKey, upgraded)
        if (migratedFromLegacyKey) {
          await idbDelete(legKey)
        }
      } catch {
        // Keep existing stored entry intact if writing the migrated envelope failed
      }
    }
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
      m.decimals <= 18 &&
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
  return `${base}:mints`
}

export async function encryptMintMetaEnvelope(
  keys: VaultStorageWriteKeys,
  cluster: string,
  poolId: number,
  meta: Record<string, PersistedMintMeta>,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const aesKey = await deriveStoreAesKeyV2(keys.nkBytes, cluster, poolId, 'mint-meta-key', [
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
    kdf: COMPACT_STORE_KDF_V2,
    iv: toBase64(iv),
    ct: toBase64(new Uint8Array(ct)),
  })
}

export async function decryptMintMetaEnvelope(
  keys: VaultStorageReadKeys,
  cluster: string,
  poolId: number,
  raw: string,
): Promise<{ meta: Record<string, PersistedMintMeta>; migratedFromV1: boolean }> {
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

  let aesKey: CryptoKey
  let migratedFromV1: boolean
  if (env.v === 2 && env.kdf === COMPACT_STORE_KDF_V2) {
    aesKey = await deriveStoreAesKeyV2(keys.nkBytes, cluster, poolId, 'mint-meta-key', ['decrypt'])
    migratedFromV1 = false
  } else if (env.v === 1 && env.kdf === undefined) {
    assertKeyBytes32(keys.viewSk, 'viewSk')
    aesKey = await deriveStoreAesKeyLegacyV1(keys.viewSk, cluster, poolId)
    migratedFromV1 = true
  } else {
    throw new Error(`Unsupported mint meta envelope version: ${String(env.v)}`)
  }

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
    return { meta: sanitizePersistedMintMeta(decoded), migratedFromV1 }
  } finally {
    plainBytes.fill(0)
  }
}

export async function loadEncryptedMintMeta(
  keys: VaultStorageReadKeys,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): Promise<Record<string, PersistedMintMeta>> {
  if (typeof window === 'undefined') return {}
  try {
    const key = await mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
    const raw = await idbGet(key)
    if (!raw) return {}
    const { meta, migratedFromV1 } = await decryptMintMetaEnvelope(keys, cluster, poolId, raw)
    if (migratedFromV1) {
      try {
        const upgraded = await encryptMintMetaEnvelope(keys, cluster, poolId, meta)
        await idbSet(key, upgraded)
      } catch {
        // Keep legacy v1 entry intact if writing the upgraded v2 envelope failed
      }
    }
    return meta
  } catch {
    return {}
  }
}

export async function saveEncryptedMintMeta(
  keys: VaultStorageWriteKeys,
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
  keys: VaultStorageWriteKeys,
  cluster: string,
  poolId: number,
  store: CompactWalletStore,
  walletScope = 'local',
): Promise<void> {
  if (typeof window === 'undefined') return
  try {
    const payload = await encryptCompactStoreEnvelope(keys, cluster, poolId, store.toJSON())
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
): Promise<void> {
  if (typeof window === 'undefined') return
  const hashedKey = await hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  const legKey = legacyStoreKey(cluster, poolId, spendPkBytes, walletScope)
  await Promise.all([
    idbDelete(hashedKey),
    idbDelete(`${hashedKey}:mints`),
    idbDelete(legKey),
  ])
}

// ============================================================================
// PBKDF2-SHA256 + AES-256-GCM Portable Encrypted Vault Backup
// ============================================================================

export interface AudrenEncryptedBackupFile {
  format: 'audren-vault-backup-v1'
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
  const birthdaySlotStr = (params.birthdaySlot ?? params.birthdaySlots?.[params.cluster] ?? 0n).toString()
  const serializedSlots: Partial<Record<'devnet' | 'mainnet', string>> = {
    devnet: (params.birthdaySlots?.devnet ?? (params.cluster === 'devnet' ? params.birthdaySlot ?? 0n : 0n)).toString(),
    mainnet: (params.birthdaySlots?.mainnet ?? (params.cluster === 'mainnet' ? params.birthdaySlot ?? 0n : 0n)).toString(),
  }
  const payload = {
    version: 1,
    cluster: params.cluster,
    seedB64: toBase64(params.seed),
    birthdaySlot: birthdaySlotStr,
    birthdaySlots: serializedSlots,
  }
  const aad = encoder.encode(`audren-vault-backup-v1:${params.cluster}:${params.audrenAddress}`)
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
    format: 'audren-vault-backup-v1',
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
}> {
  if (!backup || typeof backup !== 'object' || Array.isArray(backup)) {
    throw new Error('Unsupported Audren vault backup format')
  }
  if (backup.format !== 'audren-vault-backup-v1' || backup.kdf !== 'PBKDF2-SHA256') {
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
  const iterations = Math.max(100_000, Math.min(2_000_000, Number(backup.iterations) || 600_000))
  const aesKey = await deriveBackupAesKey(passphrase, saltBytes, iterations)
  const aad = encoder.encode(`audren-vault-backup-v1:${backup.cluster}:${backup.audrenAddress}`)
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
    parsed.version !== 1 ||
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
  const rawSlot = parsed.birthdaySlot ?? backup.birthdaySlot ?? '0'
  const birthdaySlot = parseSlot(rawSlot)
  const rawMap = parsed.birthdaySlots ?? backup.birthdaySlots
  const birthdaySlots: Record<'devnet' | 'mainnet', bigint> = {
    devnet: rawMap?.devnet !== undefined ? parseSlot(rawMap.devnet) : parsed.cluster === 'devnet' ? birthdaySlot : 0n,
    mainnet: rawMap?.mainnet !== undefined ? parseSlot(rawMap.mainnet) : parsed.cluster === 'mainnet' ? birthdaySlot : 0n,
  }
  return {
    seed,
    cluster: parsed.cluster,
    birthdaySlot: birthdaySlots[parsed.cluster],
    birthdaySlots,
  }
}
