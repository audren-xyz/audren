import { sha256 } from '@noble/hashes/sha2.js'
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

// Codex R13 #2: Compute storage key synchronously via `@noble/hashes/sha2.js` so `save*`
// reads `clearSeq` and allocates `savedAtMs` BEFORE any async gap where another tab can clear.
function hashedStoreKey(
  cluster: string,
  poolId: number,
  spendPkBytes: Uint8Array,
  walletScope = 'local',
): string {
  const preimage = encoder.encode(
    `audren/pq1/store-key:${cluster}:${poolId}:${walletScope}:${base58Encode(spendPkBytes)}`,
  )
  const digest = sha256(preimage)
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
const lastRevisionByKey = new Map<string, number>()
const SAVE_CLOCK_STORAGE_KEY = 'audren:v2:save-clock'
// Codex R11 #6: Per-key monotonic cross-tab clear watermark stored in BOTH localStorage and
// IndexedDB under `${key}:cleared` (key is already a salted SHA-256 hash; zero plaintext).
// Scoped per-key so clearing Devnet or Wallet B NEVER affects Mainnet or Wallet A, while any
// in-flight save to `key` whose `savedAtMs <= clearClock(key)` is atomically rejected in both tabs.
const clearClockByKey = new Map<string, number>()
// Claude R19 #4 + Codex R18 #11: Track highest same-tab saveSeq already durably flushed so
// overlapping same-tab mint saves coalesce cleanly in 1 write instead of spinning on CAS retries.
const flushedSaveSeqBySlot = new Map<string, number>()
interface PendingMintBatch {
  batch: Record<string, PersistedMintMeta>
  lsClearClock: number
}
const pendingMintMetaBySlot = new Map<string, PendingMintBatch>()

function listLocalStorageMintDeltas(
  key: string,
): Array<{ lsKey: string; raw: string; order: EnvelopeOrder }> {
  const out: Array<{ lsKey: string; raw: string; order: EnvelopeOrder }> = []
  try {
    if (typeof window === 'undefined' || !('localStorage' in window) || !window.localStorage) return out
    const ls = window.localStorage
    const prefix = `${key}:delta:`
    const keys: string[] = []
    if (typeof ls.length === 'number' && typeof ls.key === 'function') {
      for (let i = 0; i < ls.length; i++) {
        const k = ls.key(i)
        if (typeof k === 'string' && k.startsWith(prefix)) keys.push(k)
      }
    } else {
      for (const k of Object.keys(ls)) {
        if (k.startsWith(prefix)) keys.push(k)
      }
    }
    for (const lsKey of keys) {
      const raw = ls.getItem(lsKey)
      if (typeof raw === 'string' && raw.length > 0) {
        out.push({ lsKey, raw, order: extractEnvelopeOrder(raw) })
      }
    }
  } catch {
    // ignore storage access failure
  }
  return out
}

function writeLocalStorageMintDelta(key: string, opId: string, rawEnvelope: string): boolean {
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      window.localStorage.setItem(`${key}:delta:${opId}`, rawEnvelope)
      return true
    }
  } catch {
    // ignore storage quota/access failure
  }
  return false
}

function removeLocalStorageKeysSafe(keys: readonly string[]): void {
  if (keys.length === 0) return
  try {
    if (typeof window === 'undefined' || !('localStorage' in window) || !window.localStorage) return
    for (const k of keys) {
      try {
        window.localStorage.removeItem(k)
      } catch {
        // ignore
      }
    }
  } catch {
    // ignore
  }
}

function clearClockStorageKey(key: string): string {
  return `${key}:cleared`
}

function readLocalStorageClearClock(key: string): number {
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      const raw = window.localStorage.getItem(clearClockStorageKey(key))
      const parsed = raw ? Number(raw) : 0
      if (Number.isSafeInteger(parsed) && parsed > 0) return parsed
    }
  } catch {
    // ignore storage access failure
  }
  return 0
}

function readPersistedClearClock(key: string): number {
  const mem = clearClockByKey.get(key) ?? 0
  const ls = readLocalStorageClearClock(key)
  return Math.max(mem, ls)
}

function writePersistedClearClock(key: string, clearedAtMs: number): void {
  const prevMem = clearClockByKey.get(key) ?? 0
  const next = Math.max(prevMem, clearedAtMs)
  clearClockByKey.set(key, next)
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      const cur = readLocalStorageClearClock(key)
      const finalClock = Math.max(cur, next)
      window.localStorage.setItem(clearClockStorageKey(key), String(finalClock))
      const curSaveClockRaw = window.localStorage.getItem(SAVE_CLOCK_STORAGE_KEY)
      const curSaveClock = curSaveClockRaw ? Number(curSaveClockRaw) : 0
      if (!Number.isSafeInteger(curSaveClock) || finalClock > curSaveClock) {
        window.localStorage.setItem(SAVE_CLOCK_STORAGE_KEY, String(finalClock))
      }
      if (finalClock > lastEnvelopeSavedAtMs) lastEnvelopeSavedAtMs = finalClock
    }
  } catch {
    // ignore storage access failure
  }
}

function parseClearClockValue(raw: unknown): number {
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw > 0) return raw
  if (typeof raw === 'string' && /^\d+$/.test(raw)) {
    const n = Number(raw)
    if (Number.isSafeInteger(n) && n > 0) return n
  }
  return 0
}

const VAULT_SYNC_CHANNEL_NAME = 'audren-vault-sync-v1'
let vaultSyncOpCounter = 0

function makeVaultSyncOpId(): string {
  vaultSyncOpCounter += 1
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(12)
      crypto.getRandomValues(bytes)
      let hex = ''
      for (let i = 0; i < bytes.byteLength; i++) hex += bytes[i]!.toString(16).padStart(2, '0')
      return `${hex}-${vaultSyncOpCounter.toString(36)}`
    }
  } catch {
    // fall back below
  }
  return `${Math.random().toString(36).slice(2, 12)}${Math.random().toString(36).slice(2, 12)}-${vaultSyncOpCounter.toString(36)}`
}

async function withStorageKeyLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  let locks: {
    request: <R>(name: string, opts: { mode: 'exclusive' }, cb: () => Promise<R>) => Promise<R>
  } | null = null
  try {
    if (
      typeof globalThis !== 'undefined' &&
      'navigator' in globalThis &&
      globalThis.navigator &&
      typeof (globalThis.navigator as { locks?: { request?: unknown } }).locks?.request === 'function'
    ) {
      locks = (globalThis.navigator as {
        locks: {
          request: <R>(name: string, opts: { mode: 'exclusive' }, cb: () => Promise<R>) => Promise<R>
        }
      }).locks
    }
  } catch {
    locks = null
  }
  if (locks) {
    let callbackEntered = false
    try {
      return await locks.request(`audren-vault-io:${key}`, { mode: 'exclusive' }, async () => {
        callbackEntered = true
        return await fn()
      })
    } catch (err) {
      // Claude R16 #6 / Codex R16 Storage #4: Never rerun `fn()` unlocked if the failure happened
      // inside the locked callback; only fall through when `navigator.locks.request` itself is denied.
      if (callbackEntered) throw err
    }
  }
  return await fn()
}

function postVaultSyncEvent(
  type: 'save_start' | 'saved' | 'cleared',
  key: string,
  opId: string,
): void {
  try {
    if (typeof BroadcastChannel === 'function') {
      const bc = new BroadcastChannel(VAULT_SYNC_CHANNEL_NAME)
      bc.postMessage({ type, key, opId })
      bc.close()
    }
  } catch {
    // BroadcastChannel unavailable or blocked
  }
}

// Codex R17 #10 + R18 #9 + R19 #11: Pure Lamport causal ordering across tabs via BroadcastChannel
// (zero wall-clock dependence) with deterministic acyclic tie-breaking across ANY number of
// overlapping saves (N >= 2):
// - Every `save_start_ack` includes the sender's `seen` peer set, and peers also share `save_seen`
//   visibility updates.
// - A peer `p` is provably causally superseded by `q` iff `p` received `q`'s `save_start` while
//   `q` never received `p`'s `save_start` (`send(p) < open(q) < send(q)`, a strict real-time DAG).
// - Only causally-maximal peers participate in the `opId` lexicographic tie-break, so cycles
//   like 3 overlapping tabs all yielding are impossible: exactly 1 maximal peer ALWAYS wins.
function openPeerSyncWatcher(
  key: string,
  opId: string,
  announceStart = true,
): {
  isPeerCleared: () => boolean
  isPeerSuperseded: () => boolean
  hasUnackedPeerStart: () => boolean
  getPeerSavedCount: () => number
  announceSaveStart: () => void
  close: () => void
} {
  let peerCleared = false
  let announced = announceStart
  const receivedStartFrom = new Set<string>()
  const mutualTiePeers = new Set<string>()
  const causallyNewerPeers = new Set<string>()
  const causallyDeadPeers = new Set<string>()
  const seenByPeer = new Map<string, Set<string>>()
  let peerSavedCount = 0
  let bc: BroadcastChannel | null = null
  const mergePeerSeen = (peerId: string, seenList: unknown) => {
    let set = seenByPeer.get(peerId)
    if (!set) {
      set = new Set<string>()
      seenByPeer.set(peerId, set)
    }
    if (Array.isArray(seenList)) {
      for (const s of seenList) {
        if (typeof s === 'string' && s.length > 0) set.add(s)
      }
    }
  }
  try {
    if (typeof BroadcastChannel === 'function') {
      bc = new BroadcastChannel(VAULT_SYNC_CHANNEL_NAME)
      ;(bc as unknown as { unref?: () => void }).unref?.()
      bc.onmessage = (ev: MessageEvent) => {
        const msg = ev.data as {
          type?: unknown
          key?: unknown
          opId?: unknown
          targetOpId?: unknown
          seen?: unknown
        } | null
        if (!msg || msg.key !== key || typeof msg.opId !== 'string' || msg.opId === opId) return
        if (msg.type === 'cleared') {
          peerCleared = true
          return
        }
        if (msg.type === 'save_start') {
          const isNew = !receivedStartFrom.has(msg.opId)
          receivedStartFrom.add(msg.opId)
          if (!seenByPeer.has(msg.opId)) {
            seenByPeer.set(msg.opId, new Set<string>())
          }
          if (announced && bc) {
            try {
              const mySeen = Array.from(receivedStartFrom)
              bc.postMessage({
                type: 'save_start_ack',
                key,
                opId,
                targetOpId: msg.opId,
                seen: mySeen,
              })
              if (isNew && receivedStartFrom.size > 1) {
                bc.postMessage({
                  type: 'save_seen',
                  key,
                  opId,
                  seen: mySeen,
                })
              }
            } catch {
              // ignore closed channel
            }
          }
          return
        }
        if (msg.type === 'save_start_ack') {
          mergePeerSeen(msg.opId, msg.seen)
          if (typeof msg.targetOpId === 'string' && msg.targetOpId.length > 0) {
            seenByPeer.get(msg.opId)?.add(msg.targetOpId)
          }
          if (msg.targetOpId === opId) {
            if (receivedStartFrom.has(msg.opId)) {
              mutualTiePeers.add(msg.opId)
            } else if (announced && bc) {
              // Codex R20 #1: We never received `msg.opId`'s `save_start`, meaning we opened strictly
              // after `msg.opId` broadcast its start (e.g., backwards-clock newer tab). Notify `msg.opId`
              // explicitly so it yields to us without forcing unacked symmetric peers to all yield.
              try {
                bc.postMessage({
                  type: 'save_unseen',
                  key,
                  opId,
                  targetOpId: msg.opId,
                })
              } catch {
                // ignore closed channel
              }
            }
          }
          return
        }
        if (msg.type === 'save_unseen') {
          if (msg.targetOpId === opId) {
            causallyNewerPeers.add(msg.opId)
          } else if (typeof msg.targetOpId === 'string' && msg.targetOpId.length > 0) {
            causallyDeadPeers.add(msg.targetOpId)
          }
          return
        }
        if (msg.type === 'save_seen') {
          mergePeerSeen(msg.opId, msg.seen)
          return
        }
        if (msg.type === 'saved') {
          peerSavedCount += 1
        }
      }
      if (announced) {
        bc.postMessage({ type: 'save_start', key, opId })
      }
    }
  } catch {
    bc = null
  }
  const isPeerCausallyDead = (peerId: string): boolean => {
    if (causallyDeadPeers.has(peerId)) return true
    const pSeen = seenByPeer.get(peerId)
    if (!pSeen || pSeen.size === 0) return false
    for (const q of pSeen) {
      if (q === peerId) continue
      if (q === opId) {
        // `peerId` saw us (`opId`); if we did NOT see `peerId`, `peerId` is older than us
        if (!receivedStartFrom.has(peerId)) return true
        continue
      }
      const qSeen = seenByPeer.get(q)
      if (qSeen && !qSeen.has(peerId)) {
        // `peerId` received `q`'s start while `q` never saw `peerId`'s start -> `peerId` is strictly older
        return true
      }
    }
    return false
  }
  return {
    isPeerCleared: () => peerCleared,
    isPeerSuperseded: () => {
      if (peerCleared) return true
      // Codex R20 #1: Only yield unconditionally to a peer that explicitly proved it opened
      // strictly after our `save_start` (`save_unseen`). For delayed/unacked symmetric starts,
      // fall through to the deterministic maximal-set `peerId > opId` tiebreak so concurrent
      // writers NEVER all yield with zero durable writes.
      for (const peerId of receivedStartFrom) {
        if (causallyNewerPeers.has(peerId)) {
          return true
        }
      }
      for (const peerId of receivedStartFrom) {
        if (isPeerCausallyDead(peerId)) continue
        if (peerId > opId) {
          return true
        }
      }
      return false
    },
    hasUnackedPeerStart: () => {
      for (const peerId of receivedStartFrom) {
        if (!mutualTiePeers.has(peerId) && !causallyNewerPeers.has(peerId)) return true
      }
      return false
    },
    getPeerSavedCount: () => peerSavedCount,
    announceSaveStart: () => {
      if (announced) return
      announced = true
      if (!bc) return
      try {
        bc.postMessage({ type: 'save_start', key, opId })
        if (receivedStartFrom.size > 0) {
          const mySeen = Array.from(receivedStartFrom)
          for (const peerId of receivedStartFrom) {
            bc.postMessage({
              type: 'save_start_ack',
              key,
              opId,
              targetOpId: peerId,
              seen: mySeen,
            })
          }
        }
      } catch {
        // ignore closed channel
      }
    },
    close: () => {
      try {
        bc?.close()
      } catch {
        // ignore
      }
      bc = null
    },
  }
}

// Codex R19 #7 / Claude R19 outside-scope #2: Allow open wallet tabs to subscribe to cross-tab
// cache clears (via BroadcastChannel AND localStorage `storage` events) so stale in-memory
// `store`/`tokenMeta` state is cleared immediately instead of re-persisting cleared mints.
export function subscribeVaultStorageClear(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  walletScope: string,
  onCleared: () => void,
): () => void {
  if (typeof window === 'undefined') return () => {}
  const baseKey = hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  const watchedKeys = new Set([baseKey, `${baseKey}:mints`, `${baseKey}:mints:onchain`])
  const watchedClearKeys = new Set(Array.from(watchedKeys, (k) => clearClockStorageKey(k)))
  const wClearKey = walletClearScopeKey(spendPkBytes, cluster, poolId, walletScope)
  let closed = false
  const fire = () => {
    if (closed) return
    pendingMintMetaBySlot.delete(`${wClearKey}:mints`)
    flushedSaveSeqBySlot.delete(`${wClearKey}:mints`)
    onCleared()
  }
  let bc: BroadcastChannel | null = null
  try {
    if (typeof BroadcastChannel === 'function') {
      bc = new BroadcastChannel(VAULT_SYNC_CHANNEL_NAME)
      ;(bc as unknown as { unref?: () => void }).unref?.()
      bc.onmessage = (ev: MessageEvent) => {
        const msg = ev.data as { type?: unknown; key?: unknown } | null
        if (msg && msg.type === 'cleared' && typeof msg.key === 'string' && watchedKeys.has(msg.key)) {
          fire()
        }
      }
    }
  } catch {
    bc = null
  }
  const onStorage = (ev: StorageEvent) => {
    if (ev.key && watchedClearKeys.has(ev.key)) {
      fire()
    }
  }
  try {
    window.addEventListener?.('storage', onStorage)
  } catch {
    // ignore
  }
  return () => {
    closed = true
    try {
      bc?.close()
    } catch {
      // ignore
    }
    bc = null
    try {
      window.removeEventListener?.('storage', onStorage)
    } catch {
      // ignore
    }
  }
}

function nextEnvelopeSavedAtMs(): number {
  const now = Date.now()
  let persisted = 0
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      const raw = window.localStorage.getItem(SAVE_CLOCK_STORAGE_KEY)
      const parsed = raw ? Number(raw) : 0
      if (Number.isSafeInteger(parsed) && parsed > persisted) persisted = parsed
      const candidate = Math.max(now, lastEnvelopeSavedAtMs + 1, persisted + 1)
      window.localStorage.setItem(SAVE_CLOCK_STORAGE_KEY, String(candidate))
      lastEnvelopeSavedAtMs = candidate
      return candidate
    }
  } catch {
    // ignore storage access failure
  }
  // Codex R15 #2: When `localStorage` is disabled, NEVER advance a tab-local counter past
  // `Date.now()` — otherwise Tab A saving twice at fixed clock `T` stamps `T+1` and makes Tab B's
  // subsequent sequential save at `T` look older. Cross-tab ordering in IDB uses `revision` + `clearSeq`
  // and floors `savedAtMs` against the existing envelope's `savedAtMs` to survive backwards clock steps.
  return now
}

interface EnvelopeOrder {
  revision: number
  savedAtMs: number
  clearSeq: number | null
}

function extractEnvelopeOrder(raw: string | null): EnvelopeOrder {
  if (!raw) return { revision: -1, savedAtMs: -1, clearSeq: null }
  try {
    const parsed = JSON.parse(raw) as { revision?: unknown; savedAtMs?: unknown; clearSeq?: unknown }
    if (parsed && typeof parsed === 'object') {
      const revision =
        typeof parsed.revision === 'number' && Number.isSafeInteger(parsed.revision) && parsed.revision >= 0
          ? parsed.revision
          : 0
      const savedAtMs =
        typeof parsed.savedAtMs === 'number' && Number.isFinite(parsed.savedAtMs) && parsed.savedAtMs >= 0
          ? parsed.savedAtMs
          : 0
      const clearSeq =
        typeof parsed.clearSeq === 'number' && Number.isSafeInteger(parsed.clearSeq) && parsed.clearSeq >= 0
          ? parsed.clearSeq
          : null
      return { revision, savedAtMs, clearSeq }
    }
  } catch {
    // malformed envelope gets lowest precedence
  }
  return { revision: 0, savedAtMs: 0, clearSeq: null }
}

function compareEnvelopeOrder(a: EnvelopeOrder, b: EnvelopeOrder): number {
  // Codex R11 #6: Compare cross-tab monotonic `savedAtMs` FIRST so an older localStorage fallback
  // save stamped with a higher revision while IndexedDB was unavailable can NEVER outrank a newer
  // IndexedDB snapshot; fall back to `revision` when timestamps are equal or absent (<= 0).
  if (a.savedAtMs > 0 && b.savedAtMs > 0 && a.savedAtMs !== b.savedAtMs) {
    return a.savedAtMs - b.savedAtMs
  }
  if (a.revision !== b.revision) return a.revision - b.revision
  return a.savedAtMs - b.savedAtMs
}

function stampEnvelopeRevision(raw: string, revision: number, clearSeq?: number): string {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return JSON.stringify(
        clearSeq !== undefined ? { ...parsed, revision, clearSeq } : { ...parsed, revision },
      )
    }
  } catch {
    // fall through for non-JSON values
  }
  return raw
}

function readPersistedRevision(key: string): number {
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      const raw = window.localStorage.getItem(`${key}:rev`)
      if (raw && /^(?:0|[1-9]\d*)$/.test(raw)) {
        const n = Number(raw)
        if (Number.isSafeInteger(n) && n >= 0) return n
      }
    }
  } catch {
    // ignore storage access failure
  }
  return 0
}

function writePersistedRevision(key: string, revision: number): void {
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      const cur = readPersistedRevision(key)
      if (revision > cur) {
        window.localStorage.setItem(`${key}:rev`, String(revision))
      }
    }
  } catch {
    // ignore storage access failure
  }
}

const clearEpochByKey = new Map<string, number>()
const walletClearGenByScope = new Map<string, number>()
// Codex R10 #2: Monotonic per-slot save sequence assigned synchronously at save entry so an
// older overlapping `saveEncryptedCompactStore` / `saveEncryptedMintMeta` whose async WebCrypto
// or IndexedDB work finishes late can NEVER stamp a higher revision over a newer snapshot.
const saveSeqBySlot = new Map<string, number>()
// Codex R23 #2: Monotonic entry counter for compact-store saves so an invalid/rejected
// `expectedClearToken` call can check eligibility BEFORE advancing `saveSeqBySlot` or
// `claimIdbWriteSeq`, without ever losing strict ordering against concurrent valid saves.
let compactStoreSaveEntryCounter = 0

function walletClearScopeKey(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  walletScope: string,
): string {
  let hex = ''
  for (let i = 0; i < spendPkBytes.byteLength; i++) {
    hex += spendPkBytes[i]!.toString(16).padStart(2, '0')
  }
  return `${cluster}:${poolId}:${walletScope}:${hex}`
}

function readLocalStorageRawDetailed(key: string): { ok: true; value: string | null } | { ok: false } {
  try {
    if (typeof window !== 'undefined' && 'localStorage' in window && window.localStorage) {
      return { ok: true, value: window.localStorage.getItem(key) }
    }
  } catch {
    // ignore storage access failure
  }
  return { ok: false }
}

function readLocalStorageRaw(key: string): string | null {
  const res = readLocalStorageRawDetailed(key)
  return res.ok ? res.value : null
}

function removeLocalStorageIfUnchangedOrOlder(
  key: string,
  expectedRaw: string | null,
  maxRetireOrder: EnvelopeOrder,
): void {
  try {
    if (typeof window === 'undefined' || !('localStorage' in window) || !window.localStorage) return
    const current = window.localStorage.getItem(key)
    if (current === null) return
    if (expectedRaw !== null && current === expectedRaw) {
      window.localStorage.removeItem(key)
      return
    }
    const currentOrder = extractEnvelopeOrder(current)
    if (compareEnvelopeOrder(currentOrder, maxRetireOrder) <= 0) {
      window.localStorage.removeItem(key)
    }
  } catch {
    // ignore stale fallback cleanup failure
  }
}

function clearSeqStorageKey(key: string): string {
  return `${key}:clearSeq`
}

function writeSeqStorageKey(key: string): string {
  return `${key}:writeSeq`
}

export interface VaultClearToken {
  walletClearKey: string
  hashedKey: string
  walletClearGen: number
  lsClearClock: number
  idbClearSeq: number | null
  idbAvailableAtStart: boolean
  /** True when `indexedDB` exists in the environment yet the initial `readIdbStartState` failed transiently. */
  idbOpenFailedAtStart: boolean
}

function hasIndexedDbSupport(): boolean {
  try {
    return typeof window !== 'undefined' && Boolean(window.indexedDB ?? globalThis.indexedDB)
  } catch {
    return false
  }
}

function hasWorkingLocalStorage(): boolean {
  try {
    if (typeof window === 'undefined' || !('localStorage' in window) || !window.localStorage) {
      return false
    }
    const probeKey = '__audren_ls_probe__'
    window.localStorage.setItem(probeKey, '1')
    window.localStorage.removeItem(probeKey)
    return true
  } catch {
    return false
  }
}

// Codex R14 #6 + R16 Storage #1 + R21 #3 + R23 #3: Read `clearSeq`, `clearClock`, current envelope
// `revision`, `savedAtMs`, and `raw` atomically inside one readonly IndexedDB transaction on an
// existing handle (reused across pre-decrypt read and post-decrypt clear-generation verification so
// `loadEncryptedCompactStore` / `loadEncryptedMintMeta` never perform redundant IndexedDB opens).
async function readIdbStartStateOnDb(
  db: IDBDatabase,
  key: string,
): Promise<{
  clearSeq: number
  clearClock: number
  revision: number
  savedAtMs: number
  raw: string | null
} | null> {
  return await new Promise<{
    clearSeq: number
    clearClock: number
    revision: number
    savedAtMs: number
    raw: string | null
  } | null>((resolve) => {
    let clearSeq = 0
    let clearClock = 0
    let revision = -1
    let savedAtMs = -1
    let raw: string | null = null
    let settled = false
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      resolve(ok ? { clearSeq, clearClock, revision, savedAtMs, raw } : null)
    }
    try {
      const tx = db.transaction(IDB_STORE, 'readonly')
      const store = tx.objectStore(IDB_STORE)
      const seqReq = store.get(clearSeqStorageKey(key))
      seqReq.onsuccess = () => {
        clearSeq = parseClearClockValue(seqReq.result)
      }
      const ccReq = store.get(clearClockStorageKey(key))
      ccReq.onsuccess = () => {
        clearClock = parseClearClockValue(ccReq.result)
      }
      const valReq = store.get(key)
      valReq.onsuccess = () => {
        raw = typeof valReq.result === 'string' ? valReq.result : null
        const ord = extractEnvelopeOrder(raw)
        revision = ord.revision
        savedAtMs = ord.savedAtMs
      }
      tx.oncomplete = () => finish(true)
      tx.onerror = () => finish(false)
      tx.onabort = () => finish(false)
    } catch {
      finish(false)
    }
  })
}

async function readIdbStartState(key: string): Promise<{
  clearSeq: number
  clearClock: number
  revision: number
  savedAtMs: number
  raw: string | null
} | null> {
  const db = await openVaultDb()
  if (!db) return null
  try {
    return await readIdbStartStateOnDb(db, key)
  } finally {
    try {
      db.close()
    } catch {
      // ignore
    }
  }
}

// Codex R21 #2 / Claude R21 #1: Atomically claim a clock-independent monotonic IndexedDB
// write ticket inside one `readwrite` transaction before async encryption so staggered
// backwards-clock tabs and delayed BroadcastChannel acks (even with Web Locks and localStorage
// disabled) serialize cleanly into a strict total order where the latest starter always wins
// and concurrent saves never deadlock with zero durable writes.
async function claimIdbWriteSeq(
  key: string,
  expectedClearSeq?: number | null,
): Promise<{
  clearSeq: number
  clearClock: number
  revision: number
  savedAtMs: number
  raw: string | null
  writeSeq: number
  cleared?: boolean
} | null> {
  const db = await openVaultDb()
  if (!db) return null
  try {
    return await new Promise<{
      clearSeq: number
      clearClock: number
      revision: number
      savedAtMs: number
      raw: string | null
      writeSeq: number
      cleared?: boolean
    } | null>((resolve) => {
      let clearSeq = 0
      let clearClock = 0
      let revision = -1
      let savedAtMs = -1
      let raw: string | null = null
      let nextWriteSeq = 0
      let cleared = false
      let settled = false
      const finish = (ok: boolean) => {
        if (settled) return
        settled = true
        resolve(
          ok
            ? { clearSeq, clearClock, revision, savedAtMs, raw, writeSeq: nextWriteSeq, cleared }
            : null,
        )
      }
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite')
        const store = tx.objectStore(IDB_STORE)
        const seqReq = store.get(clearSeqStorageKey(key))
        seqReq.onsuccess = () => {
          clearSeq = parseClearClockValue(seqReq.result)
        }
        const ccReq = store.get(clearClockStorageKey(key))
        ccReq.onsuccess = () => {
          clearClock = parseClearClockValue(ccReq.result)
        }
        const valReq = store.get(key)
        valReq.onsuccess = () => {
          raw = typeof valReq.result === 'string' ? valReq.result : null
          const ord = extractEnvelopeOrder(raw)
          revision = ord.revision
          savedAtMs = ord.savedAtMs
        }
        const wsReq = store.get(writeSeqStorageKey(key))
        wsReq.onsuccess = () => {
          if (
            expectedClearSeq !== undefined &&
            expectedClearSeq !== null &&
            clearSeq !== expectedClearSeq
          ) {
            cleared = true
            return
          }
          const prev = parseClearClockValue(wsReq.result)
          nextWriteSeq = prev + 1
          store.put(nextWriteSeq, writeSeqStorageKey(key))
        }
        tx.oncomplete = () => finish(true)
        tx.onerror = () => finish(false)
        tx.onabort = () => finish(false)
      } catch {
        finish(false)
      }
    })
  } finally {
    try {
      db.close()
    } catch {
      // ignore
    }
  }
}

// Codex R21 #1 + R22 #1 / Claude R22 #1: Capture durable clear generations (in-memory, localStorage,
// and IndexedDB clearSeq) at the START of an async wallet scan so a peer clear with delayed or
// suppressed BroadcastChannel notifications — including when IndexedDB transiently fails at scan
// start and later recovers — still invalidates both the UI update and `saveEncryptedCompactStore`.
export async function captureVaultClearToken(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId = 0,
  walletScope = 'local',
): Promise<VaultClearToken> {
  const walletClearKey = walletClearScopeKey(spendPkBytes, cluster, poolId, walletScope)
  const hashedKey = hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  const walletClearGen = walletClearGenByScope.get(walletClearKey) ?? 0
  const lsClearClock = readLocalStorageClearClock(hashedKey)
  const idbSupported = hasIndexedDbSupport()
  const startState = typeof window === 'undefined' ? null : await readIdbStartState(hashedKey)
  return {
    walletClearKey,
    hashedKey,
    walletClearGen,
    lsClearClock,
    idbClearSeq: startState?.clearSeq ?? null,
    idbAvailableAtStart: startState !== null,
    idbOpenFailedAtStart: startState === null && idbSupported,
  }
}

export async function isVaultClearTokenCurrent(token: VaultClearToken): Promise<boolean> {
  if ((walletClearGenByScope.get(token.walletClearKey) ?? 0) !== token.walletClearGen) {
    return false
  }
  if (readLocalStorageClearClock(token.hashedKey) > token.lsClearClock) {
    return false
  }
  if (token.idbAvailableAtStart) {
    const curState = await readIdbStartState(token.hashedKey)
    if (curState === null || curState.clearSeq !== token.idbClearSeq) {
      return false
    }
  } else if (token.idbOpenFailedAtStart) {
    // Codex R22 #1 / Claude R22 #1: Initial IDB read failed transiently; if IDB is now reachable
    // (we lack a pre-scan clearSeq baseline) OR localStorage is unavailable (no durable clear clock),
    // fail closed instead of assuming no peer clear occurred.
    const curState = await readIdbStartState(token.hashedKey)
    if (curState !== null || !hasWorkingLocalStorage()) {
      return false
    }
  }
  return true
}

async function readIdbRawWithClearClock(
  db: IDBDatabase,
  key: string,
): Promise<{ value: string | null; clearClock: number; clearSeq: number }> {
  return await new Promise<{ value: string | null; clearClock: number; clearSeq: number }>((resolve) => {
    let result: string | null = null
    let clearClock = 0
    let clearSeq = 0
    let settled = false
    const finish = () => {
      if (settled) return
      settled = true
      resolve({ value: result, clearClock, clearSeq })
    }
    try {
      const tx = db.transaction(IDB_STORE, 'readonly')
      const store = tx.objectStore(IDB_STORE)
      const req = store.get(key)
      req.onsuccess = () => {
        result = typeof req.result === 'string' ? req.result : null
      }
      const ccReq = store.get(clearClockStorageKey(key))
      ccReq.onsuccess = () => {
        clearClock = parseClearClockValue(ccReq.result)
      }
      const csReq = store.get(clearSeqStorageKey(key))
      csReq.onsuccess = () => {
        clearSeq = parseClearClockValue(csReq.result)
      }
      tx.oncomplete = finish
      tx.onerror = finish
      tx.onabort = finish
    } catch {
      finish()
    }
  })
}

export interface ClearCacheResult {
  complete: boolean
  clearedIndexedDb: boolean
  clearedLocalStorage: boolean
  unavailableBackends: Array<'indexedDB' | 'localStorage'>
}

async function idbGet(
  key: string,
  prefetchedIdb?: { value: string | null; clearClock: number; clearSeq: number },
  existingDb?: IDBDatabase | null,
): Promise<string | null> {
  const clearEpochAtStart = clearEpochByKey.get(key) ?? 0
  const initialFallbackRes = readLocalStorageRawDetailed(key)
  const initialFallbackVal = initialFallbackRes.ok ? initialFallbackRes.value : null
  let idbVal: string | null = null
  let idbClearClock = 0
  let idbClearSeq = 0
  if (prefetchedIdb) {
    // Codex R23 #3: Reuse the ciphertext, clearClock, and clearSeq already read atomically in the
    // caller's first IndexedDB transaction rather than opening IndexedDB a second time.
    idbVal = prefetchedIdb.value
    idbClearClock = prefetchedIdb.clearClock
    idbClearSeq = prefetchedIdb.clearSeq
  } else {
    const db = await openVaultDb()
    if (!db) {
      if ((clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart) return null
      // Codex R9 #17: Re-read localStorage AFTER awaiting `openVaultDb()` so a cross-tab clear
      // that landed while IndexedDB was opening is never resurrected from a stale pre-await snapshot.
      const latestFallbackRes = readLocalStorageRawDetailed(key)
      const chosen = latestFallbackRes.ok ? latestFallbackRes.value : initialFallbackVal
      const cc = readPersistedClearClock(key)
      if (chosen !== null && cc > 0) {
        const ord = extractEnvelopeOrder(chosen)
        if (ord.savedAtMs > 0 && ord.savedAtMs <= cc) return null
      }
      return chosen
    }
    try {
      const read = await readIdbRawWithClearClock(db, key)
      idbVal = read.value
      idbClearClock = read.clearClock
      idbClearSeq = read.clearSeq
    } finally {
      try {
        db.close()
      } catch {
        // ignore
      }
    }
  }
  // Codex R7 #5: If `idbDelete(key)` ran while this read was in flight, abort immediately
  // without resurrecting pre-clear fallback ciphertext.
  if ((clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart) {
    return null
  }
  const lsClearClock = readLocalStorageClearClock(key)
  const effectiveClearClock = Math.max(readPersistedClearClock(key), idbClearClock)
  // Claude R7 L2 / Codex R7 #5: Distinguish a clean `null` reread (fallback retired/cleared by
  // another tab or `idbDelete`) from a localStorage access failure; NEVER resurrect a stale
  // pre-await `initialFallbackVal` when localStorage cleanly reports `null`.
  const latestFallbackRes = readLocalStorageRawDetailed(key)
  let fallbackVal = latestFallbackRes.ok ? latestFallbackRes.value : initialFallbackVal
  let idbIsAuthoritativePostClear = false
  if (idbVal !== null) {
    const o = extractEnvelopeOrder(idbVal)
    // Claude R16 #5/#9 + Codex R16 Storage #3:
    // - When `o.clearSeq !== null && idbClearSeq > 0`: `o.clearSeq >= idbClearSeq` proves the save
    //   committed atomically AFTER clear `#idbClearSeq`, so ONLY a strictly newer LS-only clear
    //   (`lsClearClock > idbClearClock && o.savedAtMs <= lsClearClock`) can invalidate it (never a
    //   mirrored `lsClearClock === idbClearClock`).
    // - Legacy pre-R15 envelopes (`o.clearSeq === null`) fall back to timestamp comparison so valid
    //   R12–R14 post-clear caches survive upgrade without spurious eviction.
    const hasPostClearSeq = idbClearSeq > 0 && o.clearSeq !== null && o.clearSeq >= idbClearSeq
    const staleBySeq = idbClearSeq > 0 && o.clearSeq !== null && o.clearSeq < idbClearSeq
    const staleByLsClock =
      lsClearClock > 0 &&
      o.savedAtMs > 0 &&
      (hasPostClearSeq
        ? lsClearClock > idbClearClock && o.savedAtMs <= lsClearClock
        : o.savedAtMs <= lsClearClock)
    const staleByLegacyIdbClock =
      !hasPostClearSeq && idbClearClock > 0 && o.savedAtMs > 0 && o.savedAtMs <= idbClearClock
    if (staleBySeq || staleByLsClock || staleByLegacyIdbClock) {
      idbVal = null
    } else if (hasPostClearSeq) {
      idbIsAuthoritativePostClear = true
    }
  }
  if (effectiveClearClock > 0 && !idbIsAuthoritativePostClear) {
    writePersistedClearClock(key, effectiveClearClock)
  }
  if (fallbackVal !== null && effectiveClearClock > 0) {
    const o = extractEnvelopeOrder(fallbackVal)
    if (o.savedAtMs > 0 && o.savedAtMs <= effectiveClearClock) {
      removeLocalStorageIfUnchangedOrOlder(key, fallbackVal, o)
      fallbackVal = null
    }
  }

  const idbOrder = extractEnvelopeOrder(idbVal)
  const fallbackOrder = extractEnvelopeOrder(fallbackVal)
  const maxSeenRev = Math.max(
    lastRevisionByKey.get(key) ?? 0,
    readPersistedRevision(key),
    Math.max(0, idbOrder.revision),
    Math.max(0, fallbackOrder.revision),
  )
  if (maxSeenRev > 0) {
    lastRevisionByKey.set(key, maxSeenRev)
    writePersistedRevision(key, maxSeenRev)
  }

  // Codex R5 M10 / Claude R5 L5 / Codex R6 M8 / Codex R8 #6: Compare both backends by durable
  // per-key monotonic `revision` (tie-breaking on `savedAtMs`) and NEVER resurrect cleared
  // cross-tab `localStorage` ciphertext when lazy migration fails or is skipped.
  const finishLazyMigration = (
    mig: IdbSetResult,
    fallbackValue: string,
  ): string | null => {
    if ((clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart) return null
    if (mig.status === 'cleared') return null
    if (mig.status === 'newer_in_idb') return mig.value
    if (mig.status === 'written') return fallbackValue
    const postLs = readLocalStorageRawDetailed(key)
    return postLs.ok ? postLs.value : fallbackValue
  }
  if (idbVal !== null && fallbackVal !== null) {
    if (compareEnvelopeOrder(fallbackOrder, idbOrder) > 0) {
      let mig: IdbSetResult = { status: 'failed' }
      try {
        mig = await idbSet(key, fallbackVal, {
          preserveRevision: true,
          clearEpoch: clearEpochAtStart,
          expectedClearSeq: idbClearSeq,
          existingDb,
        })
      } catch {
        // Leave localStorage untouched and reread below
      }
      return finishLazyMigration(mig, fallbackVal)
    }
    removeLocalStorageIfUnchangedOrOlder(key, fallbackVal, idbOrder)
    return idbVal
  }
  if (idbVal !== null) return idbVal
  if (fallbackVal !== null) {
    let mig: IdbSetResult = { status: 'failed' }
    try {
      mig = await idbSet(key, fallbackVal, {
        preserveRevision: true,
        clearEpoch: clearEpochAtStart,
        expectedClearSeq: idbClearSeq,
        existingDb,
      })
    } catch {
      // Leave localStorage untouched and reread below
    }
    return finishLazyMigration(mig, fallbackVal)
  }
  return null
}

type IdbSetResult =
  | { status: 'written'; viaLocalStorage?: boolean; mainUpdated?: boolean }
  | { status: 'newer_in_idb'; value: string }
  | { status: 'cleared' }
  | { status: 'failed' }

async function idbSet(
  key: string,
  value: string,
  options?: {
    preserveRevision?: boolean
    clearEpoch?: number
    expectedClearSeq?: number | null
    expectedWriteSeq?: number | null
    expectedRevision?: number | null
    expectedLsRevision?: number | null
    entryLsClearClock?: number
    strictRevisionCas?: boolean
    walletClearKey?: string
    walletClearGen?: number
    saveSlot?: string
    saveSeq?: number
    opId?: string
    isPeerSuperseded?: () => boolean
    fallbackDelta?: { opId: string; payload: string }
    forbidIdbRecovery?: boolean
    deferSaveSlotClaim?: boolean
    existingDb?: IDBDatabase | null
  },
): Promise<IdbSetResult> {
  const expectedClearEpoch = options?.clearEpoch ?? (clearEpochByKey.get(key) ?? 0)
  const isStaleClear = (): boolean =>
    (clearEpochByKey.get(key) ?? 0) !== expectedClearEpoch ||
    (options?.entryLsClearClock !== undefined &&
      readLocalStorageClearClock(key) > options.entryLsClearClock) ||
    (options?.walletClearKey !== undefined &&
      options?.walletClearGen !== undefined &&
      (walletClearGenByScope.get(options.walletClearKey) ?? 0) !== options.walletClearGen) ||
    (options?.saveSlot !== undefined &&
      options?.saveSeq !== undefined &&
      (options.deferSaveSlotClaim
        ? (saveSeqBySlot.get(options.saveSlot) ?? 0) > options.saveSeq
        : (saveSeqBySlot.get(options.saveSlot) ?? 0) !== options.saveSeq)) ||
    Boolean(options?.isPeerSuperseded?.())
  if (isStaleClear()) return { status: 'cleared' }
  const preFallbackVal = readLocalStorageRaw(key)
  const preFallbackOrder = extractEnvelopeOrder(preFallbackVal)
  const ownsDb = !options?.existingDb
  const db = options?.existingDb ?? (await openVaultDb())
  if (isStaleClear() || (options?.forbidIdbRecovery && db !== null)) {
    if (ownsDb) {
      try {
        db?.close()
      } catch {
        // ignore
      }
    }
    return { status: 'cleared' }
  }
  if (!db) {
    // Codex R8 #6: Lazy migration already read from localStorage; never rewrite localStorage on
    // IndexedDB open failure (doing so can resurrect ciphertext cleared by another tab).
    if (options?.preserveRevision) {
      return { status: 'failed' }
    }
    const latestLsRaw = readLocalStorageRaw(key)
    const latestLsOrder = extractEnvelopeOrder(latestLsRaw)
    const incomingOrder = extractEnvelopeOrder(value)
    const persistedClear = readPersistedClearClock(key)
    const expectedLsRev = options?.expectedLsRevision ?? preFallbackOrder.revision
    if (incomingOrder.savedAtMs > 0 && persistedClear > 0 && incomingOrder.savedAtMs <= persistedClear) {
      return { status: 'cleared' }
    }
    if (
      latestLsRaw !== null &&
      ((options?.strictRevisionCas && latestLsOrder.revision !== expectedLsRev) ||
        (incomingOrder.savedAtMs > 0 &&
          (latestLsOrder.savedAtMs > incomingOrder.savedAtMs ||
            (latestLsOrder.savedAtMs === incomingOrder.savedAtMs && latestLsOrder.revision > expectedLsRev))))
    ) {
      return { status: 'newer_in_idb', value: latestLsRaw }
    }
    const nextRev =
      Math.max(
        lastRevisionByKey.get(key) ?? 0,
        readPersistedRevision(key),
        Math.max(0, preFallbackOrder.revision),
        Math.max(0, latestLsOrder.revision),
      ) + 1
    const finalVal = stampEnvelopeRevision(value, nextRev)
    if (isStaleClear()) return { status: 'cleared' }
    lastRevisionByKey.set(key, nextRev)
    writePersistedRevision(key, nextRev)
    let wroteDelta = false
    if (options?.fallbackDelta) {
      wroteDelta = writeLocalStorageMintDelta(
        key,
        options.fallbackDelta.opId,
        stampEnvelopeRevision(options.fallbackDelta.payload, nextRev),
      )
    }
    let mainUpdated = false
    try {
      window.localStorage.setItem(key, finalVal)
      mainUpdated = true
    } catch (lsErr) {
      if (!wroteDelta) throw lsErr
    }
    // Codex R24 #3: Claim the deferred same-tab save slot ONLY after the localStorage fallback
    // write actually succeeds (so a `forbidIdbRecovery` rejection never cancels an in-flight save).
    if (options?.deferSaveSlotClaim && options.saveSlot && options.saveSeq !== undefined) {
      if ((saveSeqBySlot.get(options.saveSlot) ?? 0) < options.saveSeq) {
        saveSeqBySlot.set(options.saveSlot, options.saveSeq)
      }
    }
    if (options?.opId) {
      postVaultSyncEvent('saved', key, options.opId)
    }
    return { status: 'written', viaLocalStorage: true, mainUpdated }
  }

  let finalVal = value
  let writtenOrder = extractEnvelopeOrder(value)
  let outcome: IdbSetResult = { status: 'written' }
  try {
    await new Promise<void>((resolve, reject) => {
      let settled = false
      const closeDb = () => {
        if (!ownsDb) return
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
        const store = tx.objectStore(IDB_STORE)
        // Claude R7 L2 / Codex R7 #5 & #6 / Codex R10 #8 / Codex R11 #6 / Codex R12 #14: Read
        // current IndexedDB state, cross-tab clear watermark, AND clock-independent atomic IndexedDB
        // clear sequence (`clearSeq`) inside the SAME readwrite transaction so a delayed save from
        // another tab can NEVER overwrite a newer snapshot or resurrect data after a completed Clear
        // — even when `localStorage` is disabled and tab clocks differ.
        const ccReq = store.get(clearClockStorageKey(key))
        let idbClearClock = 0
        ccReq.onsuccess = () => {
          idbClearClock = parseClearClockValue(ccReq.result)
        }
        const csReq = store.get(clearSeqStorageKey(key))
        let idbClearSeq = 0
        csReq.onsuccess = () => {
          idbClearSeq = parseClearClockValue(csReq.result)
        }
        const wsReq = store.get(writeSeqStorageKey(key))
        let idbWriteSeq = 0
        wsReq.onsuccess = () => {
          idbWriteSeq = parseClearClockValue(wsReq.result)
        }
        const getReq = store.get(key)
        getReq.onsuccess = () => {
          const lsClearClock = readLocalStorageClearClock(key)
          const persistedClear = readPersistedClearClock(key)
          const effectiveClear = Math.max(persistedClear, idbClearClock)
          const hasExpectedClearSeq =
            options?.expectedClearSeq !== undefined && options.expectedClearSeq !== null
          // Codex R15 #2 + R16 Storage #3: When `expectedClearSeq` was atomically read from IDB at
          // save entry, `idbClearSeq !== expectedClearSeq` is the exact clock-independent IDB clear
          // barrier; only a strictly newer LS-only clear (`lsClearClock > idbClearClock`) can reject
          // via timestamp, and we do NOT mirror `idbClearClock` into `localStorage` on a valid save.
          const clearClockRejected = hasExpectedClearSeq
            ? writtenOrder.savedAtMs > 0 &&
              lsClearClock > idbClearClock &&
              writtenOrder.savedAtMs <= lsClearClock
            : writtenOrder.savedAtMs > 0 && effectiveClear > 0 && writtenOrder.savedAtMs <= effectiveClear
          if (
            isStaleClear() ||
            (hasExpectedClearSeq && idbClearSeq !== options.expectedClearSeq) ||
            clearClockRejected
          ) {
            if (effectiveClear > 0) writePersistedClearClock(key, effectiveClear)
            outcome = { status: 'cleared' }
            return
          }
          const curRaw = typeof getReq.result === 'string' ? getReq.result : null
          const curOrder = extractEnvelopeOrder(curRaw)
          if (options?.preserveRevision) {
            const latestLs = readLocalStorageRawDetailed(key)
            if (latestLs.ok && latestLs.value === null) {
              outcome = { status: 'cleared' }
              return
            }
            if (curRaw !== null && compareEnvelopeOrder(curOrder, writtenOrder) >= 0) {
              outcome = { status: 'newer_in_idb', value: curRaw }
              return
            }
            finalVal = stampEnvelopeRevision(value, Math.max(0, writtenOrder.revision), idbClearSeq)
            writtenOrder = extractEnvelopeOrder(finalVal)
            store.put(finalVal, key)
            return
          }
          const latestLsRaw = readLocalStorageRaw(key)
          const latestLsOrder = extractEnvelopeOrder(latestLsRaw)
          const expectedLsRev = options?.expectedLsRevision ?? preFallbackOrder.revision
          // Codex R14 #6 + R17 #8: Reject strictly newer `savedAtMs` unconditionally; on an exact
          // same-ms tie reject if another tab committed a higher `revision`; and when
          // `strictRevisionCas` is enabled (additive mint metadata merge), reject ANY revision
          // change so a concurrent peer mint save is re-read and merged instead of overwritten.
          const hasExpectedWriteSeq =
            options?.expectedWriteSeq !== undefined && options.expectedWriteSeq !== null
          // Codex R21 #2 / Claude R21 #1: When an atomic IDB write ticket was claimed before async
          // encryption, strictly enforce `idbWriteSeq` as the clock-independent total order so a
          // later-starting backwards-clock tab always beats an older tab regardless of BC ack delay.
          if (hasExpectedWriteSeq && idbWriteSeq > options.expectedWriteSeq!) {
            outcome = { status: 'newer_in_idb', value: curRaw ?? '' }
            return
          }
          const idbRevChanged =
            Boolean(options?.strictRevisionCas) &&
            options?.expectedRevision !== undefined &&
            options.expectedRevision !== null &&
            curOrder.revision !== options.expectedRevision
          const idbNewerSameMs =
            idbRevChanged ||
            (!hasExpectedWriteSeq &&
              curRaw !== null &&
              writtenOrder.savedAtMs > 0 &&
              (curOrder.savedAtMs > writtenOrder.savedAtMs ||
                (curOrder.savedAtMs === writtenOrder.savedAtMs &&
                  (options?.expectedRevision === undefined ||
                    options.expectedRevision === null ||
                    curOrder.revision > options.expectedRevision))))
          if (idbNewerSameMs) {
            outcome = { status: 'newer_in_idb', value: curRaw ?? '' }
            return
          }
          if (
            latestLsRaw !== null &&
            ((options?.strictRevisionCas && latestLsOrder.revision !== expectedLsRev) ||
              (writtenOrder.savedAtMs > 0 &&
                (latestLsOrder.savedAtMs > writtenOrder.savedAtMs ||
                  (latestLsOrder.savedAtMs === writtenOrder.savedAtMs && latestLsOrder.revision > expectedLsRev))))
          ) {
            outcome = { status: 'newer_in_idb', value: latestLsRaw }
            return
          }
          const nextRev =
            Math.max(
              lastRevisionByKey.get(key) ?? 0,
              readPersistedRevision(key),
              Math.max(0, curOrder.revision),
              Math.max(0, preFallbackOrder.revision),
              Math.max(0, latestLsOrder.revision),
            ) + 1
          lastRevisionByKey.set(key, nextRev)
          writePersistedRevision(key, nextRev)
          finalVal = stampEnvelopeRevision(value, nextRev, idbClearSeq)
          writtenOrder = extractEnvelopeOrder(finalVal)
          store.put(finalVal, key)
        }
        tx.oncomplete = succeed
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB transaction error'))
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB transaction aborted'))
      } catch (err) {
        fail(err)
      }
    })
  } catch (idbWriteErr) {
    // Codex R25 #2: Never close a caller-owned `existingDb` handle on write/abort error, or the
    // loader's subsequent post-decryption clear-generation check will hit InvalidStateError and
    // falsely treat an intact cache as empty.
    if (ownsDb) {
      try {
        db.close()
      } catch {
        // ignore
      }
    }
    if (isStaleClear()) {
      return { status: 'cleared' }
    }
    // Codex R8 #6: Never write back to localStorage when a lazy migration from localStorage fails
    // (another tab may have cleared localStorage while IndexedDB was writing).
    if (options?.preserveRevision) {
      return { status: 'failed' }
    }
    // Fall back to localStorage with the allocated monotonic `revision` if not superseded by a newer save.
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const latestLsRaw = readLocalStorageRaw(key)
        const latestLsOrder = extractEnvelopeOrder(latestLsRaw)
        const incomingOrder = extractEnvelopeOrder(value)
        const persistedClear = readPersistedClearClock(key)
        const expectedLsRev = options?.expectedLsRevision ?? preFallbackOrder.revision
        if (incomingOrder.savedAtMs > 0 && persistedClear > 0 && incomingOrder.savedAtMs <= persistedClear) {
          return { status: 'cleared' }
        }
        if (
          latestLsRaw !== null &&
          ((options?.strictRevisionCas && latestLsOrder.revision !== expectedLsRev) ||
            (incomingOrder.savedAtMs > 0 &&
              (latestLsOrder.savedAtMs > incomingOrder.savedAtMs ||
                (latestLsOrder.savedAtMs === incomingOrder.savedAtMs && latestLsOrder.revision > expectedLsRev))))
        ) {
          return { status: 'newer_in_idb', value: latestLsRaw }
        }
        const nextRev =
          Math.max(
            lastRevisionByKey.get(key) ?? 0,
            readPersistedRevision(key),
            Math.max(0, preFallbackOrder.revision),
            Math.max(0, latestLsOrder.revision),
          ) + 1
        lastRevisionByKey.set(key, nextRev)
        writePersistedRevision(key, nextRev)
        finalVal = stampEnvelopeRevision(value, nextRev)
        if (isStaleClear()) return { status: 'cleared' }
        // Codex R19 #10: Preserve cross-tab CRDT delta protection even when IndexedDB is readable
        // but fails on write (falling back to localStorage).
        let wroteDelta = false
        if (options?.fallbackDelta) {
          wroteDelta = writeLocalStorageMintDelta(
            key,
            options.fallbackDelta.opId,
            stampEnvelopeRevision(options.fallbackDelta.payload, nextRev),
          )
        }
        let mainUpdated = false
        try {
          window.localStorage.setItem(key, finalVal)
          mainUpdated = true
        } catch (lsErr) {
          if (!wroteDelta) throw lsErr
        }
        if (options?.opId) {
          postVaultSyncEvent('saved', key, options.opId)
        }
        return { status: 'written', viaLocalStorage: true, mainUpdated }
      }
    } catch {
      // rethrow original IDB write error if fallback also fails
    }
    throw idbWriteErr
  }
  if (outcome.status === 'written') {
    if (options?.opId) {
      postVaultSyncEvent('saved', key, options.opId)
    }
    // Retire any stale fallback copy in localStorage ONLY if it is still unchanged or <= our written revision.
    removeLocalStorageIfUnchangedOrOlder(key, preFallbackVal, writtenOrder)
  }
  return outcome
}

async function idbDelete(key: string): Promise<ClearCacheResult> {
  // Bump per-key clear epoch AND notify peers BEFORE acquiring the exclusive storage lock so
  // any concurrently in-flight save immediately aborts before committing.
  const clearOpId = makeVaultSyncOpId()
  clearEpochByKey.set(key, (clearEpochByKey.get(key) ?? 0) + 1)
  postVaultSyncEvent('cleared', key, clearOpId)
  return await withStorageKeyLock(key, async () => {
    const clearedAtMs = nextEnvelopeSavedAtMs()
    writePersistedClearClock(key, clearedAtMs)
  // Codex R4 M7 + Codex R5 M11 + Codex R6 L13: Record per-backend outcomes so partial erasure
  // (e.g. localStorage cleared while IndexedDB open/delete failed) returns an explicit partial
  // result instead of throwing and aborting Reset & rescan.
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
      localStorageRef.removeItem(`${key}:rev`)
      // Codex R19 #12: Remove each delta key directly inside the try/catch so a removal error
      // marks localStorage clear incomplete instead of silently returning `complete: true`.
      const deltaKeys = listLocalStorageMintDeltas(key).map((d) => d.lsKey)
      for (const dk of deltaKeys) {
        localStorageRef.removeItem(dk)
      }
      // Retry persisting the clear clock AFTER freeing the cached store/delta bytes so near-exact
      // localStorage quota exhaustion cannot drop the `:cleared` marker while deleting the cache.
      writePersistedClearClock(key, clearedAtMs)
      clearedLocalStorage = true
    } catch (err) {
      localStorageDeleteErr = err
      unavailableBackends.push('localStorage')
    }
  }

  const opened = await openVaultDbDetailed()
  if (opened.kind === 'unsupported' || opened.kind === 'error') {
    unavailableBackends.push('indexedDB')
    if (!clearedLocalStorage) {
      const primaryErr =
        opened.kind === 'error'
          ? new Error(`Failed to open IndexedDB to erase encrypted vault cache (${opened.error.message})`)
          : (localStorageDeleteErr ?? localStorageAccessErr)
      if (primaryErr) {
        throw primaryErr instanceof Error
          ? primaryErr
          : new Error('Failed to clear encrypted vault cache')
      }
    }
    return {
      complete: false,
      clearedIndexedDb: false,
      clearedLocalStorage,
      unavailableBackends,
    }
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
        const store = tx.objectStore(IDB_STORE)
        store.delete(key)
        const ccReq = store.get(clearClockStorageKey(key))
        ccReq.onsuccess = () => {
          const prev = parseClearClockValue(ccReq.result)
          store.put(Math.max(prev, clearedAtMs), clearClockStorageKey(key))
        }
        const csReq = store.get(clearSeqStorageKey(key))
        csReq.onsuccess = () => {
          const prevSeq = parseClearClockValue(csReq.result)
          const nextSeq = prevSeq + 1
          store.put(nextSeq, clearSeqStorageKey(key))
        }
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
    unavailableBackends.push('indexedDB')
  }
  if (!clearedIndexedDb && !clearedLocalStorage) {
    throw new Error(
      `Failed to clear both IndexedDB and localStorage vault cache copies (${idbErr instanceof Error ? idbErr.message : String(idbErr)}; ${(localStorageDeleteErr ?? localStorageAccessErr) instanceof Error ? ((localStorageDeleteErr ?? localStorageAccessErr) as Error).message : String(localStorageDeleteErr ?? localStorageAccessErr)})`,
    )
  }
  postVaultSyncEvent('cleared', key, clearOpId)
  return {
    complete: clearedIndexedDb && clearedLocalStorage && unavailableBackends.length === 0,
    clearedIndexedDb,
    clearedLocalStorage,
    unavailableBackends,
  }
  })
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
  capturedSavedAtMs?: number,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  // Codex R10 #8 & R13 #2: Allocate cross-tab monotonic `savedAtMs` SYNCHRONOUSLY at capture entry
  // before any async IndexedDB/WebCrypto work so an earlier slow save can never outrank a clear or newer save.
  const savedAtMs =
    typeof capturedSavedAtMs === 'number' && Number.isSafeInteger(capturedSavedAtMs) && capturedSavedAtMs > 0
      ? capturedSavedAtMs
      : nextEnvelopeSavedAtMs()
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
    savedAtMs,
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
  const hashedKey = hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
  const peerWatcher = openPeerSyncWatcher(hashedKey, makeVaultSyncOpId(), false)
  let openDb: IDBDatabase | null = null
  try {
    const clearEpochAtStart = clearEpochByKey.get(hashedKey) ?? 0
    const lsClearClock = readLocalStorageClearClock(hashedKey)
    openDb = await openVaultDb()
    if (openDb) {
      openDb.onversionchange = () => {
        try {
          openDb?.close()
        } catch {
          // ignore
        }
      }
    }
    const startState = openDb ? await readIdbStartStateOnDb(openDb, hashedKey) : null
    const idbClearSeq = startState?.clearSeq ?? 0
    // Codex R22 #1 + R23 #3:
    // - When `startState !== null`, pass the already-read `{ raw, clearClock, clearSeq }` directly
    //   into `idbGet` (zero redundant second IndexedDB open).
    // - When `startState === null`, NEVER open IndexedDB a second time via `idbGet` without a
    //   pre-decryption `clearSeq` baseline; read only from the clear-clock-filtered `localStorage` fallback.
    let raw: string | null = null
    if (startState !== null) {
      raw = await idbGet(
        hashedKey,
        {
          value: startState.raw,
          clearClock: startState.clearClock,
          clearSeq: startState.clearSeq,
        },
        openDb,
      )
    } else {
      const lsCandidate = readLocalStorageRaw(hashedKey)
      if (lsCandidate !== null) {
        const effClear = Math.max(readPersistedClearClock(hashedKey), lsClearClock)
        const ord = extractEnvelopeOrder(lsCandidate)
        if (!(effClear > 0 && ord.savedAtMs > 0 && ord.savedAtMs <= effClear)) {
          raw = lsCandidate
        }
      }
    }
    if (!raw) return null
    const { store } = await decryptCompactStoreEnvelope(keys, cluster, poolId, raw)
    // Codex R20 #3: Re-check peer clears (BC, localStorage clock, AND IDB clearSeq) after async
    // decryption so an in-flight IDB-only load never returns a snapshot cleared during decryption.
    if (
      peerWatcher.isPeerCleared() ||
      (clearEpochByKey.get(hashedKey) ?? 0) !== clearEpochAtStart ||
      readLocalStorageClearClock(hashedKey) > lsClearClock
    ) {
      return null
    }
    if (startState !== null) {
      const endState = openDb ? await readIdbStartStateOnDb(openDb, hashedKey) : null
      // Codex R21 #3: Fail closed when the post-decryption IndexedDB clear-generation check fails.
      if (endState === null || endState.clearSeq > idbClearSeq) {
        return null
      }
    }
    return store
  } catch {
    return null
  } finally {
    try {
      openDb?.close()
    } catch {
      // ignore
    }
    peerWatcher.close()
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

function mintMetaKey(
  spendPkBytes: Uint8Array,
  cluster: string,
  poolId: number,
  walletScope = 'local',
): string {
  const base = hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
  // On-chain-verified decimals only; distinct key invalidates any older cached directory decimals.
  return `${base}:mints:onchain`
}

export async function encryptMintMetaEnvelope(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  meta: Record<string, PersistedMintMeta>,
  capturedSavedAtMs?: number,
): Promise<string> {
  assertKeyBytes32(keys.spendPkBytes, 'spendPkBytes')
  assertKeyBytes32(keys.nkBytes, 'nkBytes')
  // Codex R10 #8 & R13 #2: Allocate cross-tab monotonic `savedAtMs` SYNCHRONOUSLY at capture entry.
  const savedAtMs =
    typeof capturedSavedAtMs === 'number' && Number.isSafeInteger(capturedSavedAtMs) && capturedSavedAtMs > 0
      ? capturedSavedAtMs
      : nextEnvelopeSavedAtMs()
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
    savedAtMs,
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
  const key = mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
  const peerWatcher = openPeerSyncWatcher(key, makeVaultSyncOpId(), false)
  let openDb: IDBDatabase | null = null
  try {
    // Codex R18 #7 & #10 + R23 #3: Never overwrite IndexedDB with a single-backend lazy migration
    // during mint metadata load, and reuse one IndexedDB handle across the pre-decrypt read and
    // post-decrypt clear-generation verification so transient reopen failures never falsely empty
    // an already-opened mint cache.
    const clearEpochAtStart = clearEpochByKey.get(key) ?? 0
    openDb = await openVaultDb()
    if (openDb) {
      openDb.onversionchange = () => {
        try {
          openDb?.close()
        } catch {
          // ignore
        }
      }
    }
    const startState = openDb ? await readIdbStartStateOnDb(openDb, key) : null
    if ((clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart || peerWatcher.isPeerCleared()) return {}
    const lsClearClock = readLocalStorageClearClock(key)
    const idbClearClock = startState?.clearClock ?? 0
    const idbClearSeq = startState?.clearSeq ?? 0
    const effectiveClearClock = Math.max(readPersistedClearClock(key), lsClearClock, idbClearClock)
    const lsRaw = readLocalStorageRaw(key)
    const lsOrder = extractEnvelopeOrder(lsRaw)
    const deltaEntries = listLocalStorageMintDeltas(key)

    let idbRawUsable: string | null = null
    let idbOrder: EnvelopeOrder = { revision: -1, savedAtMs: -1, clearSeq: null }
    if (startState?.raw) {
      const o = extractEnvelopeOrder(startState.raw)
      const hasPostClearSeq = idbClearSeq > 0 && o.clearSeq !== null && o.clearSeq >= idbClearSeq
      const staleBySeq = idbClearSeq > 0 && o.clearSeq !== null && o.clearSeq < idbClearSeq
      const staleByLsClock =
        lsClearClock > 0 &&
        o.savedAtMs > 0 &&
        (hasPostClearSeq
          ? lsClearClock > idbClearClock && o.savedAtMs <= lsClearClock
          : o.savedAtMs <= lsClearClock)
      const staleByLegacyIdbClock =
        !hasPostClearSeq && idbClearClock > 0 && o.savedAtMs > 0 && o.savedAtMs <= idbClearClock
      if (!staleBySeq && !staleByLsClock && !staleByLegacyIdbClock) {
        idbRawUsable = startState.raw
        idbOrder = o
      }
    }

    const isLsEnvelopeUsable = (ord: EnvelopeOrder): boolean => {
      if (effectiveClearClock > 0 && ord.savedAtMs > 0 && ord.savedAtMs <= effectiveClearClock) {
        return false
      }
      if (idbClearSeq > 0 && ord.clearSeq !== null && ord.clearSeq < idbClearSeq) {
        return false
      }
      return true
    }

    const sources: Array<{ raw: string; order: EnvelopeOrder; deltaKey?: string }> = []
    if (idbRawUsable) {
      sources.push({ raw: idbRawUsable, order: idbOrder })
    }
    const lsMainUsable = lsRaw !== null && isLsEnvelopeUsable(lsOrder) ? lsRaw : null
    if (lsMainUsable && lsMainUsable !== idbRawUsable) {
      sources.push({ raw: lsMainUsable, order: lsOrder })
    }
    const mergedDeltaKeys: string[] = []
    const staleDeltaKeys: string[] = []
    for (const d of deltaEntries) {
      if (!isLsEnvelopeUsable(d.order)) {
        staleDeltaKeys.push(d.lsKey)
        continue
      }
      sources.push({ raw: d.raw, order: d.order, deltaKey: d.lsKey })
      mergedDeltaKeys.push(d.lsKey)
    }
    if (staleDeltaKeys.length > 0) removeLocalStorageKeysSafe(staleDeltaKeys)
    if (sources.length === 0) return {}

    sources.sort((a, b) => compareEnvelopeOrder(a.order, b.order))
    let mergedMeta: Record<string, PersistedMintMeta> = {}
    for (const src of sources) {
      try {
        const dec = await decryptMintMetaEnvelope(keys, cluster, poolId, src.raw)
        if (dec.meta && Object.keys(dec.meta).length > 0) {
          mergedMeta = { ...mergedMeta, ...dec.meta }
        }
      } catch {
        // ignore corrupt/undecryptable legacy source
      }
    }
    if ((clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart) return {}

    // Best-effort additive migration back to IndexedDB whenever IDB is available and localStorage
    // held additional fallback/delta entries (preserving EVERY mint across both backends).
    if (startState !== null && (lsMainUsable !== null || mergedDeltaKeys.length > 0) && Object.keys(mergedMeta).length > 0) {
      try {
        const capturedSavedAtMs = Math.max(
          nextEnvelopeSavedAtMs(),
          idbOrder.savedAtMs,
          lsOrder.savedAtMs,
          effectiveClearClock + 1,
        )
        const payload = await encryptMintMetaEnvelope(keys, cluster, poolId, mergedMeta, capturedSavedAtMs)
        const mig = await idbSet(key, payload, {
          clearEpoch: clearEpochAtStart,
          expectedClearSeq: idbClearSeq,
          expectedRevision: startState.revision,
          expectedLsRevision: lsOrder.revision,
          entryLsClearClock: lsClearClock,
          strictRevisionCas: true,
          existingDb: openDb,
        })
        // Codex R19 #6: If a peer clear completed during migration, return empty immediately
        // instead of returning the pre-clear decrypted map.
        if (mig.status === 'cleared') {
          return {}
        }
        if (mig.status === 'written') {
          removeLocalStorageKeysSafe(mergedDeltaKeys)
        }
      } catch {
        // Non-fatal: leave fallback/delta records intact for the next load/save
      }
    }
    // Codex R20 #3: Re-check peer clears (BC, localStorage clock, AND IDB clearSeq) after async
    // decryption so an IDB-only mint read never returns metadata cleared during decryption.
    if (
      peerWatcher.isPeerCleared() ||
      (clearEpochByKey.get(key) ?? 0) !== clearEpochAtStart ||
      readLocalStorageClearClock(key) > lsClearClock
    ) {
      return {}
    }
    if (startState !== null) {
      const endState = openDb ? await readIdbStartStateOnDb(openDb, key) : null
      // Codex R21 #3: Fail closed when the post-decryption IndexedDB clear-generation check fails.
      if (endState === null || endState.clearSeq > idbClearSeq) {
        return {}
      }
    }
    return mergedMeta
  } catch {
    return {}
  } finally {
    try {
      openDb?.close()
    } catch {
      // ignore
    }
    peerWatcher.close()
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
  // Codex R8 #5 & R10 #2 + R17 #7/#8/#9 + R18 #6/#8/#10/#11/#12:
  // Capture synchronous clear watermarks (LS clock + tab-observed IDB clearSeq) and accumulate
  // additive same-tab mint metadata BEFORE any async gap. Wipe stale pre-clear pending batches
  // immediately whenever a peer clear is detected so cleared mints can never resurrect.
  const wClearKey = walletClearScopeKey(keys.spendPkBytes, cluster, poolId, walletScope)
  const wClearGen = walletClearGenByScope.get(wClearKey) ?? 0
  const saveSlot = `${wClearKey}:mints`
  const key = mintMetaKey(keys.spendPkBytes, cluster, poolId, walletScope)
  const entryLsClearClock = readLocalStorageClearClock(key)
  const prevPending = pendingMintMetaBySlot.get(saveSlot)
  const prevPendingStale =
    prevPending !== undefined && entryLsClearClock > prevPending.lsClearClock
  const mySaveSeq = (saveSeqBySlot.get(saveSlot) ?? 0) + 1
  saveSeqBySlot.set(saveSlot, mySaveSeq)
  pendingMintMetaBySlot.set(saveSlot, {
    batch: { ...(prevPendingStale ? {} : (prevPending?.batch ?? {})), ...meta },
    lsClearClock: entryLsClearClock,
  })
  const opId = makeVaultSyncOpId()
  const peerWatcher = openPeerSyncWatcher(key, opId, false)
  const isCleared = (): boolean =>
    (walletClearGenByScope.get(wClearKey) ?? 0) !== wClearGen ||
    readLocalStorageClearClock(key) > entryLsClearClock ||
    peerWatcher.isPeerCleared()
  const abortCleared = (): void => {
    const curPending = pendingMintMetaBySlot.get(saveSlot)
    if (
      curPending &&
      ((saveSeqBySlot.get(saveSlot) ?? 0) === mySaveSeq ||
        readLocalStorageClearClock(key) > curPending.lsClearClock)
    ) {
      pendingMintMetaBySlot.delete(saveSlot)
    }
  }
  const MAX_CAS_ATTEMPTS = 32
  let persistErr: Error | null = null
  try {
    await withStorageKeyLock(key, async () => {
      for (let attempt = 0; attempt < MAX_CAS_ATTEMPTS; attempt++) {
        if (attempt > 0) {
          await new Promise<void>((r) => setTimeout(r, Math.min(16, attempt * 2)))
        }
        if (isCleared()) {
          abortCleared()
          return
        }
        // Claude R19 #4 + Codex R18 #11: If this saveSeq (or a newer batch superseding it) was
        // already durably flushed by an earlier overlapping call in this tab, return immediately.
        if ((flushedSaveSeqBySlot.get(saveSlot) ?? 0) >= mySaveSeq) {
          return
        }
        if ((saveSeqBySlot.get(saveSlot) ?? 0) > mySaveSeq && !pendingMintMetaBySlot.has(saveSlot)) {
          return
        }
        const lsRaw = readLocalStorageRaw(key)
        const lsOrder = extractEnvelopeOrder(lsRaw)
        const deltaEntries = listLocalStorageMintDeltas(key)
        const startState = await readIdbStartState(key)
        if (isCleared()) {
          abortCleared()
          return
        }
        const lsClearNow = readLocalStorageClearClock(key)
        const idbClearNow = startState?.clearClock ?? 0
        const idbClearSeqNow = startState?.clearSeq ?? 0
        const effectiveClearClock = Math.max(lsClearNow, idbClearNow)
        // Floor `savedAtMs` strictly above any observed clearClock & existing envelopes so skewed
        // wall clocks (e.g. tab at 1900 after clear at 2000) never fail timestamp checks.
        const capturedSavedAtMs = Math.max(
          nextEnvelopeSavedAtMs(),
          startState?.savedAtMs ?? 0,
          lsOrder.savedAtMs,
          effectiveClearClock > 0 ? effectiveClearClock + 1 : 0,
        )
        const isLsUsable = (ord: EnvelopeOrder): boolean => {
          if (effectiveClearClock > 0 && ord.savedAtMs > 0 && ord.savedAtMs <= effectiveClearClock) {
            return false
          }
          if (idbClearSeqNow > 0 && ord.clearSeq !== null && ord.clearSeq < idbClearSeqNow) {
            return false
          }
          return true
        }
        let idbRawUsable: string | null = null
        if (startState?.raw) {
          const o = extractEnvelopeOrder(startState.raw)
          const hasPostClearSeq = idbClearSeqNow > 0 && o.clearSeq !== null && o.clearSeq >= idbClearSeqNow
          const staleBySeq = idbClearSeqNow > 0 && o.clearSeq !== null && o.clearSeq < idbClearSeqNow
          const staleByLs =
            lsClearNow > 0 &&
            o.savedAtMs > 0 &&
            (hasPostClearSeq ? lsClearNow > idbClearNow && o.savedAtMs <= lsClearNow : o.savedAtMs <= lsClearNow)
          const staleByLegacyIdb =
            !hasPostClearSeq && idbClearNow > 0 && o.savedAtMs > 0 && o.savedAtMs <= idbClearNow
          if (!staleBySeq && !staleByLs && !staleByLegacyIdb) {
            idbRawUsable = startState.raw
          }
        }
        const lsRawUsable = lsRaw && isLsUsable(lsOrder) ? lsRaw : null
        const sources: Array<{ raw: string; order: EnvelopeOrder }> = []
        if (idbRawUsable) {
          sources.push({ raw: idbRawUsable, order: extractEnvelopeOrder(idbRawUsable) })
        }
        if (lsRawUsable && lsRawUsable !== idbRawUsable) {
          sources.push({ raw: lsRawUsable, order: lsOrder })
        }
        const mergedDeltaKeys: string[] = []
        for (const d of deltaEntries) {
          if (isLsUsable(d.order)) {
            sources.push({ raw: d.raw, order: d.order })
            mergedDeltaKeys.push(d.lsKey)
          }
        }
        sources.sort((a, b) => compareEnvelopeOrder(a.order, b.order))
        let existingPersistedMeta: Record<string, PersistedMintMeta> = {}
        for (const src of sources) {
          try {
            const dec = await decryptMintMetaEnvelope(keys, cluster, poolId, src.raw)
            if (dec.meta && Object.keys(dec.meta).length > 0) {
              existingPersistedMeta = { ...existingPersistedMeta, ...dec.meta }
            }
          } catch {
            // ignore undecryptable legacy/corrupt record
          }
        }
        const seqCaptured = saveSeqBySlot.get(saveSlot) ?? mySaveSeq
        const pendingNow = pendingMintMetaBySlot.get(saveSlot)
        if ((flushedSaveSeqBySlot.get(saveSlot) ?? 0) >= mySaveSeq) {
          return
        }
        if (seqCaptured > mySaveSeq && !pendingNow) {
          return
        }
        const localBatch = pendingNow?.batch ?? meta
        // Codex R19 #8 / Claude R19 #3: Diff `localBatch` against already-persisted mints so
        // localStorage CRDT deltas carry ONLY newly added/changed entries (tiny ~290 B delta)
        // rather than duplicating the caller's entire accumulated map on every save.
        const deltaOnlyBatch: Record<string, PersistedMintMeta> = {}
        for (const [m, entry] of Object.entries(localBatch)) {
          const prev = existingPersistedMeta[m]
          if (
            !prev ||
            prev.symbol !== entry.symbol ||
            prev.name !== entry.name ||
            prev.decimals !== entry.decimals ||
            prev.tokenProgram !== entry.tokenProgram
          ) {
            deltaOnlyBatch[m] = entry
          }
        }
        const mergedMeta: Record<string, PersistedMintMeta> = {
          ...existingPersistedMeta,
          ...localBatch,
        }
        if (isCleared()) {
          abortCleared()
          return
        }
        const payload = await encryptMintMetaEnvelope(keys, cluster, poolId, mergedMeta, capturedSavedAtMs)
        const deltaPayload = await encryptMintMetaEnvelope(
          keys,
          cluster,
          poolId,
          Object.keys(deltaOnlyBatch).length > 0 ? deltaOnlyBatch : localBatch,
          capturedSavedAtMs,
        )
        if (isCleared()) {
          abortCleared()
          return
        }
        const res = await idbSet(key, payload, {
          expectedClearSeq: startState?.clearSeq ?? null,
          expectedRevision: startState?.revision ?? -1,
          expectedLsRevision: lsOrder.revision,
          entryLsClearClock,
          strictRevisionCas: true,
          walletClearKey: wClearKey,
          walletClearGen: wClearGen,
          opId,
          fallbackDelta: { opId, payload: deltaPayload },
          isPeerSuperseded: () =>
            peerWatcher.isPeerCleared() ||
            (flushedSaveSeqBySlot.get(saveSlot) ?? 0) >= mySaveSeq ||
            ((saveSeqBySlot.get(saveSlot) ?? 0) > mySaveSeq && !pendingMintMetaBySlot.has(saveSlot)),
        })
        if (res.status === 'cleared') {
          removeLocalStorageKeysSafe([`${key}:delta:${opId}`])
          abortCleared()
          return
        }
        if (res.status === 'newer_in_idb') {
          if (attempt === MAX_CAS_ATTEMPTS - 1) {
            // Codex R18 #12: Never silently drop metadata after exhausting CAS retries. Persist
            // a compact CRDT delta in localStorage if available; otherwise surface an explicit error.
            const fallbackDeltaPayload = stampEnvelopeRevision(
              deltaPayload,
              Math.max(1, (startState?.revision ?? 0) + 1),
              startState?.clearSeq ?? undefined,
            )
            if (isCleared()) {
              abortCleared()
              return
            }
            const savedViaDelta = writeLocalStorageMintDelta(key, opId, fallbackDeltaPayload)
            if (!savedViaDelta) {
              persistErr = new Error('Mint metadata persistence conflicted after maximum retries')
              return
            }
            flushedSaveSeqBySlot.set(
              saveSlot,
              Math.max(flushedSaveSeqBySlot.get(saveSlot) ?? 0, seqCaptured),
            )
            if ((saveSeqBySlot.get(saveSlot) ?? 0) === seqCaptured) {
              pendingMintMetaBySlot.delete(saveSlot)
            }
            return
          }
          continue
        }
        // Codex R19 #8 / Claude R19 #3: Once our merged envelope is durably written to IDB OR main
        // localStorage (`res.mainUpdated !== false`), compact ALL previously absorbed older deltas
        // so localStorage never grows without bound during an IndexedDB outage (never delete older
        // deltas if only the current compact delta fit under quota while main localStorage failed).
        if (mergedDeltaKeys.length > 0 && res.status === 'written' && res.mainUpdated !== false) {
          removeLocalStorageKeysSafe(mergedDeltaKeys)
        }
        flushedSaveSeqBySlot.set(
          saveSlot,
          Math.max(flushedSaveSeqBySlot.get(saveSlot) ?? 0, seqCaptured),
        )
        if ((saveSeqBySlot.get(saveSlot) ?? 0) === seqCaptured) {
          pendingMintMetaBySlot.delete(saveSlot)
          return
        }
        // A strictly newer same-tab call arrived while we wrote; loop once more to flush it too.
      }
    })
  } catch (err) {
    if (persistErr) throw persistErr
    // Codex R19 #8: Propagate real storage quota / persistence failures when neither IDB nor LS could save.
    throw err instanceof Error ? err : new Error(String(err))
  } finally {
    peerWatcher.close()
  }
  if (persistErr) throw persistErr
}

export async function saveEncryptedCompactStore(
  keys: VaultStorageKeys,
  cluster: string,
  poolId: number,
  store: CompactWalletStore,
  walletScope = 'local',
  expectedClearToken?: VaultClearToken,
): Promise<void> {
  if (typeof window === 'undefined') return
  const wClearKey = walletClearScopeKey(keys.spendPkBytes, cluster, poolId, walletScope)
  const wClearGen = expectedClearToken
    ? expectedClearToken.walletClearGen
    : (walletClearGenByScope.get(wClearKey) ?? 0)
  const hashedKey = hashedStoreKey(cluster, poolId, keys.spendPkBytes, walletScope)
  const currentLsClearClock = readLocalStorageClearClock(hashedKey)
  // Codex R23 #2: Reject synchronously-invalid clear tokens BEFORE advancing `saveSeqBySlot`,
  // announcing BroadcastChannel `save_start`, or claiming an IndexedDB `writeSeq` ticket so a
  // rejected save can never cancel a concurrent valid save in the same or another tab.
  if (expectedClearToken) {
    if ((walletClearGenByScope.get(wClearKey) ?? 0) !== expectedClearToken.walletClearGen) return
    if (currentLsClearClock > expectedClearToken.lsClearClock) return
    if (expectedClearToken.idbOpenFailedAtStart && !hasWorkingLocalStorage()) return
  }
  const saveSlot = `${wClearKey}:store`
  const mySaveSeq = ++compactStoreSaveEntryCounter
  const needsAsyncTokenCheck = Boolean(
    expectedClearToken &&
      (expectedClearToken.idbAvailableAtStart || expectedClearToken.idbOpenFailedAtStart),
  )
  let claimedLocalSlot = false
  if (!needsAsyncTokenCheck) {
    saveSeqBySlot.set(saveSlot, mySaveSeq)
    claimedLocalSlot = true
  }
  const opId = makeVaultSyncOpId()
  const entryLsClearClock = expectedClearToken
    ? Math.min(currentLsClearClock, expectedClearToken.lsClearClock)
    : currentLsClearClock
  // Codex R17 #7 & #10 + R18 #9 + R19 #11 + R23 #2: Open BroadcastChannel watcher before awaiting
  // lock/IDB so clears are observed immediately, but defer `save_start` announcement until async
  // clear-token eligibility passes so rejected saves never supersede valid peer saves.
  const peerWatcher = openPeerSyncWatcher(hashedKey, opId, !needsAsyncTokenCheck)
  const isClearedOrLocalSuperseded = (): boolean =>
    (walletClearGenByScope.get(wClearKey) ?? 0) !== wClearGen ||
    (claimedLocalSlot
      ? (saveSeqBySlot.get(saveSlot) ?? 0) !== mySaveSeq
      : (saveSeqBySlot.get(saveSlot) ?? 0) > mySaveSeq) ||
    readLocalStorageClearClock(hashedKey) > entryLsClearClock ||
    peerWatcher.isPeerCleared()
  try {
    await withStorageKeyLock(hashedKey, async () => {
      if (isClearedOrLocalSuperseded()) return
      const lsOrder = extractEnvelopeOrder(readLocalStorageRaw(hashedKey))
      const tokenIdbClearSeq =
        expectedClearToken?.idbAvailableAtStart ? expectedClearToken.idbClearSeq : undefined
      if (needsAsyncTokenCheck) {
        // Codex R23 #2 + R24 #3: Verify durable IDB token eligibility with a readonly transaction
        // FIRST so an ineligible save aborts WITHOUT advancing `saveSeqBySlot`, BroadcastChannel,
        // or `writeSeq`. For `idbOpenFailedAtStart`, defer claiming `saveSeqBySlot` all the way to
        // synchronous localStorage commit in `idbSet` so a mid-encrypt IDB recovery rejection can
        // never cancel a concurrent valid in-flight save in the same tab.
        const preState = await readIdbStartState(hashedKey)
        if (isClearedOrLocalSuperseded()) return
        if (
          expectedClearToken?.idbAvailableAtStart &&
          (preState === null || preState.clearSeq !== expectedClearToken.idbClearSeq)
        ) {
          return
        }
        if (
          expectedClearToken?.idbOpenFailedAtStart &&
          (preState !== null || !hasWorkingLocalStorage())
        ) {
          return
        }
        if ((saveSeqBySlot.get(saveSlot) ?? 0) > mySaveSeq) return
      }
      // Codex R21 #2 / Claude R21 #1 / Codex R23 #2 / R24 #3: Claim a monotonic IDB write ticket
      // ONLY after token eligibility is verified (and never when `idbOpenFailedAtStart` requires
      // localStorage-only). For `idbAvailableAtStart`, claim `saveSeqBySlot` only after
      // `claimIdbWriteSeq` succeeds so a transient IDB failure here never cancels a valid save.
      const claimedState = expectedClearToken?.idbOpenFailedAtStart
        ? null
        : await claimIdbWriteSeq(hashedKey, tokenIdbClearSeq)
      if (claimedState?.cleared) return
      const startState = expectedClearToken?.idbOpenFailedAtStart
        ? null
        : (claimedState ?? (await readIdbStartState(hashedKey)))
      if (isClearedOrLocalSuperseded()) return
      // Codex R21 #1 + R22 #1 / Claude R22 #1: If a clear token captured before an async wallet
      // scan saw IDB active, fail closed if IDB is now unavailable or `clearSeq` advanced. If IDB
      // failed transiently at scan start, fail closed whenever IDB is now reachable (lacking a
      // pre-scan `clearSeq` baseline) OR localStorage is unavailable.
      if (
        expectedClearToken?.idbAvailableAtStart &&
        (startState === null || startState.clearSeq !== expectedClearToken.idbClearSeq)
      ) {
        return
      }
      if (
        expectedClearToken?.idbOpenFailedAtStart &&
        (startState !== null || !hasWorkingLocalStorage())
      ) {
        return
      }
      if (needsAsyncTokenCheck && !expectedClearToken?.idbOpenFailedAtStart) {
        if ((saveSeqBySlot.get(saveSlot) ?? 0) > mySaveSeq) return
        saveSeqBySlot.set(saveSlot, mySaveSeq)
        claimedLocalSlot = true
        peerWatcher.announceSaveStart()
      }
      const hasIdbWriteTicket = claimedState !== null
      const isSuperseded = (): boolean =>
        isClearedOrLocalSuperseded() || (!hasIdbWriteTicket && peerWatcher.isPeerSuperseded())
      const effectiveClearClock = Math.max(
        readLocalStorageClearClock(hashedKey),
        startState?.clearClock ?? 0,
      )
      const capturedSavedAtMs = Math.max(
        nextEnvelopeSavedAtMs(),
        startState?.savedAtMs ?? 0,
        lsOrder.savedAtMs,
        effectiveClearClock > 0 ? effectiveClearClock + 1 : 0,
      )
      const payload = await encryptCompactStoreEnvelope(
        keys,
        cluster,
        poolId,
        JSON.stringify(store.toJSON()),
        capturedSavedAtMs,
      )
      // Only wait for BroadcastChannel acks when IDB atomic write-sequence ordering is unavailable
      // (localStorage-only mode); when `hasIdbWriteTicket` is true, IDB `writeSeq` is authoritative.
      if (!hasIdbWriteTicket && peerWatcher.hasUnackedPeerStart()) {
        await new Promise<void>((r) => setTimeout(r, 20))
      }
      if (isSuperseded()) return
      await idbSet(hashedKey, payload, {
        expectedClearSeq:
          tokenIdbClearSeq !== undefined ? tokenIdbClearSeq : (startState?.clearSeq ?? null),
        expectedWriteSeq: claimedState?.writeSeq ?? null,
        expectedRevision: startState?.revision ?? null,
        expectedLsRevision: lsOrder.revision,
        entryLsClearClock,
        walletClearKey: wClearKey,
        walletClearGen: wClearGen,
        saveSlot,
        saveSeq: mySaveSeq,
        opId,
        forbidIdbRecovery: Boolean(expectedClearToken?.idbOpenFailedAtStart),
        deferSaveSlotClaim: Boolean(expectedClearToken?.idbOpenFailedAtStart),
        isPeerSuperseded: hasIdbWriteTicket
          ? peerWatcher.isPeerCleared
          : peerWatcher.isPeerSuperseded,
      })
    })
  } finally {
    // Codex R21 #12: Propagate genuine persistence errors (e.g., QuotaExceededError when both
    // IndexedDB and localStorage fail) rather than silently resolving as saved.
    peerWatcher.close()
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
  // Codex R8 #5 & R10 #2: Bump synchronous wallet clear generation AND save sequences BEFORE any
  // async delete work so concurrent in-flight saves immediately abort before committing.
  const wClearKey = walletClearScopeKey(spendPkBytes, cluster, poolId, walletScope)
  walletClearGenByScope.set(wClearKey, (walletClearGenByScope.get(wClearKey) ?? 0) + 1)
  saveSeqBySlot.set(`${wClearKey}:store`, ++compactStoreSaveEntryCounter)
  saveSeqBySlot.set(`${wClearKey}:mints`, (saveSeqBySlot.get(`${wClearKey}:mints`) ?? 0) + 1)
  pendingMintMetaBySlot.delete(`${wClearKey}:mints`)
  flushedSaveSeqBySlot.delete(`${wClearKey}:mints`)
  const hashedKey = hashedStoreKey(cluster, poolId, spendPkBytes, walletScope)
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
