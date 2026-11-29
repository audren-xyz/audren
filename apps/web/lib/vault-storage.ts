import { CompactWalletStore, base58Encode, type AudrenKeys } from '@audren-xyz/sdk'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(u8.byteLength)
  copy.set(u8)
  return copy.buffer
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
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(preimage)))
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

async function deriveStoreAesKey(
  viewSk: Uint8Array,
  cluster: string,
  poolId: number,
): Promise<CryptoKey> {
  const info = encoder.encode(`audren/v1/compact-store-key:${cluster}:${poolId}`)
  const preimage = new Uint8Array(viewSk.byteLength + info.byteLength)
  preimage.set(viewSk, 0)
  preimage.set(info, viewSk.byteLength)
  let digest: Uint8Array | null = null
  try {
    digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(preimage)))
    return await crypto.subtle.importKey('raw', toArrayBuffer(digest), 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ])
  } finally {
    preimage.fill(0)
    digest?.fill(0)
  }
}

export async function loadEncryptedCompactStore(
  keys: Pick<AudrenKeys, 'spendPkBytes' | 'viewSk'>,
  cluster: string,
  poolId = 0,
  walletScope = 'local',
): Promise<CompactWalletStore | null> {
  if (typeof window === 'undefined') return null
  try {
    const hashedKey = await hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    let raw = await idbGet(hashedKey)
    let migratedFromLegacy = false
    const legKey = legacyStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    if (!raw) {
      raw = await idbGet(legKey)
      migratedFromLegacy = Boolean(raw)
    }
    if (!raw) return null
    const env = JSON.parse(raw) as { iv?: string; ct?: string }
    if (!env.iv || !env.ct) return null
    const aesKey = await deriveStoreAesKey(keys.viewSk, cluster, poolId)
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(fromBase64(env.iv)),
        additionalData: toArrayBuffer(keys.spendPkBytes),
      },
      aesKey,
      toArrayBuffer(fromBase64(env.ct)),
    )
    const plainBytes = new Uint8Array(plain)
    let store: CompactWalletStore
    try {
      store = CompactWalletStore.fromJSON(decoder.decode(plainBytes))
    } finally {
      plainBytes.fill(0)
    }
    if (migratedFromLegacy) {
      try {
        await idbSet(hashedKey, raw)
        await idbDelete(legKey)
      } catch {
        // Keep legacy entry intact if writing the migrated key failed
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

async function mintMetaKey(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): Promise<string> {
  const base = await hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  return `${base}:mints`
}

export async function loadEncryptedMintMeta(
  keys: Pick<AudrenKeys, 'spendPkBytes' | 'viewSk'>,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): Promise<Record<string, PersistedMintMeta>> {
  if (typeof window === 'undefined') return {}
  try {
    const key = await mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
    const raw = await idbGet(key)
    if (!raw) return {}
    const env = JSON.parse(raw) as { v: number; iv: string; ct: string }
    if (env.v !== 1 || !env.iv || !env.ct) return {}
    const aesKey = await deriveStoreAesKey(keys.viewSk, cluster, poolId)
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(fromBase64(env.iv)),
        additionalData: toArrayBuffer(keys.spendPkBytes),
      },
      aesKey,
      toArrayBuffer(fromBase64(env.ct)),
    )
    const plainBytes = new Uint8Array(plain)
    let parsed: Record<string, unknown>
    try {
      parsed = JSON.parse(decoder.decode(plainBytes)) as Record<string, unknown>
    } finally {
      plainBytes.fill(0)
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {}
    const out: Record<string, PersistedMintMeta> = {}
    for (const [mint, val] of Object.entries(parsed)) {
      if (!val || typeof val !== 'object') continue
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
  } catch {
    return {}
  }
}

export async function saveEncryptedMintMeta(
  keys: Pick<AudrenKeys, 'spendPkBytes' | 'viewSk'>,
  cluster: string,
  poolId: number,
  meta: Record<string, PersistedMintMeta>,
  walletScope = 'local',
): Promise<void> {
  if (typeof window === 'undefined') return
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aesKey = await deriveStoreAesKey(keys.viewSk, cluster, poolId)
    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(keys.spendPkBytes),
      },
      aesKey,
      toArrayBuffer(encoder.encode(JSON.stringify(meta))),
    )
    const key = await mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
    await idbSet(
      key,
      JSON.stringify({ v: 1, iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) }),
    )
  } catch {
    // non-fatal
  }
}

export async function saveEncryptedCompactStore(
  keys: Pick<AudrenKeys, 'spendPkBytes' | 'viewSk'>,
  cluster: string,
  poolId: number,
  store: CompactWalletStore,
  walletScope = 'local',
): Promise<void> {
  if (typeof window === 'undefined') return
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aesKey = await deriveStoreAesKey(keys.viewSk, cluster, poolId)
    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(keys.spendPkBytes),
      },
      aesKey,
      toArrayBuffer(encoder.encode(store.toJSON())),
    )
    const hashedKey = await hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
    await idbSet(
      hashedKey,
      JSON.stringify({ iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) }),
    )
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
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(encoder.encode(passphrase)),
    'PBKDF2',
    false,
    ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: toArrayBuffer(salt), iterations },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function exportEncryptedVaultBackup(params: {
  seed: Uint8Array
  audrenAddress: string
  cluster: 'devnet' | 'mainnet'
  passphrase: string
  birthdaySlot?: bigint
  birthdaySlots?: Partial<Record<'devnet' | 'mainnet', bigint>>
}): Promise<AudrenEncryptedBackupFile> {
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
  const payloadBytes = encoder.encode(JSON.stringify(payload))
  let ct: ArrayBuffer
  try {
    ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(payloadBytes),
    )
  } finally {
    payloadBytes.fill(0)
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
  if (backup.format !== 'audren-vault-backup-v1' || backup.kdf !== 'PBKDF2-SHA256') {
    throw new Error('Unsupported Audren vault backup format')
  }
  const iterations = Math.max(100_000, Math.min(2_000_000, Number(backup.iterations) || 600_000))
  const aesKey = await deriveBackupAesKey(passphrase, fromBase64(backup.saltB64), iterations)
  const aad = encoder.encode(`audren-vault-backup-v1:${backup.cluster}:${backup.audrenAddress}`)
  let plainBuf: ArrayBuffer
  try {
    plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(fromBase64(backup.ivB64)), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(fromBase64(backup.ctB64)),
    )
  } catch {
    throw new Error('Wrong passphrase or tampered vault backup file')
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
  if (parsed.version !== 1 || !parsed.seedB64) {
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
