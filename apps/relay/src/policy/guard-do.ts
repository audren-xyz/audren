import { DurableObject } from 'cloudflare:workers'
import { sha256 } from '@noble/hashes/sha2.js'
import type { Env } from '../env'
import { toHex, utf8 } from '../solana/codec'
import type { AudrenOpKind, Cluster } from '../types'

export interface GuardBeginRequest {
  /** Raw client IP hashed inside `RelayGuard` using its ephemeral per-day 32-byte secret salt. */
  clientIp?: string
  /** Optional pre-hashed identifier (used only by unit mocks; production callers pass `clientIp`). */
  ipHash?: string
  nullifiers: string[]
  /** Optional cluster for pre-simulation revert-burn short-circuiting. */
  cluster?: Cluster
  /** True when the tx invokes an untrusted CPI target (includes in-flight burn-risk reservations pre-sim). */
  hasUntrustedCpiTarget?: boolean
  /** Optional per-IP revert-burn limits enforced pre-simulation when `cluster` is also provided. */
  limits?: {
    ipCooldownSec: number
    ipMaxSponsoredPerHour: number
    ipMaxSponsoredPerDay: number
    /** Optional global daily revert-burn ceiling (`lamports`); defaults to `maxDailySponsoredLamports` when set. */
    maxDailySponsoredLamports?: number
    maxDailyRevertBurnLamports?: number
  }
}

export interface GuardAuthorizeRequest {
  ipHash: string
  cluster: Cluster
  opKind: AudrenOpKind
  nullifiers: string[]
  /** Lock ownership token returned by `begin()` preventing stale requests from deleting newer locks. */
  lockOwner?: string
  sponsoredLamports: number
  selfPaying: boolean
  /** True when the tx invokes an untrusted CPI target (unaudited router, non-allowlisted Token-2022 leg, or TransferHook). */
  hasUntrustedCpiTarget?: boolean
  /** Worst-case relayer fee burn (`5_000 + priorityFeeLamports`) if the tx reverts on-chain. */
  maxRevertBurnLamports?: number
  limits: {
    maxDailySponsoredLamports: number
    /** Optional explicit global daily revert-burn ceiling (`lamports`); defaults to `maxDailySponsoredLamports`. */
    maxDailyRevertBurnLamports?: number
    ipMaxSponsoredPerHour: number
    ipMaxSponsoredPerDay: number
    ipCooldownSec: number
    selfPayPerIpPer10m: number
  }
}

export interface GuardDecision {
  allowed: boolean
  /** Ephemeral daily-salted client IP hash computed inside `RelayGuard` (returned by `begin`). */
  ipHash?: string
  /** Unique lock ownership token returned by `begin()` for safe nullifier lock release/commit. */
  lockOwner?: string
  /** True when this IP already has >= 1 confirmed on-chain revert today (callers clamp priority fee). */
  hasRecentRevert?: boolean
  reservationId?: string
  status?: number
  code?: string
  reason?: string
  retryAfterSec?: number
}

export interface GuardCommitRequest {
  reservationId?: string
  lockOwner?: string
  ipHash: string
  cluster: Cluster
  opKind: AudrenOpKind
  nullifiers: string[]
  /** Optional WAL-backed tx signature for strictly idempotent settlement against `pending_broadcasts`. */
  signature?: string
  sponsoredLamports: number
  selfPaying: boolean
  /**
   * When true (confirmed on-chain revert), records `failed = 1` in `ip_events` and debits
   * `daily_revert_burns` (and `daily_budgets` only when `!selfPaying`) while clearing
   * `inflight_nullifiers` immediately.
   */
  /** Optional explicit UTC accounting day (`YYYY-MM-DD`) so rollover commits debit the authorization day. */
  accountingDay?: string
  recordFailure?: boolean
}

export interface GuardReleaseRequest {
  reservationId?: string
  lockOwner?: string
  ipHash: string
  cluster: Cluster
  nullifiers: string[]
  recordFailure?: boolean
  /** When true, counts toward the per-IP 1-minute policy-throttle bucket without recording a hard failure strike. */
  recordPolicyThrottle?: boolean
}

/**
 * Durable WAL record stored in `pending_broadcasts` on SQLite disk.
 * Strictly zero IP (`ipHash`) and zero `reservationId` columns on disk so no broadcast
 * signature can ever be linked to a client IP snapshot.
 */
export interface PendingBroadcastRecord {
  signature: string
  cluster: Cluster
  payerPubkey: string
  opKind: AudrenOpKind
  selfPaying: boolean
  sponsoredLamports: number
  burnedFeeLamports: number
  lastValidBlockHeight: number
  createdAt: number
}

export interface RecordPendingBroadcastRequest extends Omit<PendingBroadcastRecord, 'createdAt'> {
  /** Ephemeral RAM-only IP hash (NEVER written to `pending_broadcasts` on SQLite disk). */
  ipHash?: string
  /** Ephemeral RAM-only reservation ID (NEVER written to `pending_broadcasts` on SQLite disk). */
  reservationId?: string
  nullifiers?: string[]
  lockOwner?: string
}

export interface CancelPendingBroadcastRequest {
  signature: string
  reservationId?: string
  lockOwner?: string
  ipHash: string
  cluster: Cluster
  nullifiers: string[]
  recordFailure?: boolean
}

export interface OpenPageLockAcquireRequest {
  cluster: Cluster
  poolId: number
  laneIds: number[]
  leaseId: string
  ttlMs?: number
}

export interface OpenPageLockAcquireResult {
  allowed: boolean
  busyLaneId?: number
  retryAfterSec?: number
}

export interface OpenPageLockReleaseRequest {
  cluster: Cluster
  poolId: number
  laneIds: number[]
  leaseId: string
  /**
   * Optional post-broadcast grace TTL (ms). When > 0, keeps the lease active for this
   * short window instead of deleting immediately so concurrent callers cannot race an
   * unconfirmed `OpenPage` transaction's `LaneRentVault` spend.
   */
  graceTtlMs?: number
}

export interface GuardStatsResponse {
  day: string
  clusters: Record<
    Cluster,
    {
      totalTxs: number
      sponsoredTxs: number
      selfPayingTxs: number
      sponsoredSolSpent: number
      dailyBudgetSol: number
      remainingBudgetSol: number
    }
  >
  activeInflightNullifiers: number
}

const MINUTE_MS = 60_000
const TEN_MIN_MS = 600_000
const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000
const INFLIGHT_TTL_MS = 45_000
const AUTHORIZED_RESERVATION_TTL_MS = 60_000
const MAX_FAILED_ATTEMPTS_PER_HOUR = 30
const POLICY_THROTTLE_PER_IP_PER_MIN = 20
export const OPEN_PAGE_LOCK_TTL_MS = 60_000

const IP_HASH_DOMAIN_SEP = 'audren/relay/ip-salt'

function utcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10)
}

function utcDayBoundsMs(day: string): [number, number] {
  const start = Date.parse(`${day}T00:00:00.000Z`)
  if (!Number.isFinite(start)) return [0, 0]
  return [start, start + DAY_MS]
}

function nextUtcMidnightMs(nowMs: number): number {
  const d = new Date(nowMs)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 1)
}

function parseIpv4Octets(raw: string): [number, number, number, number] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    out.push(n)
  }
  return [out[0]!, out[1]!, out[2]!, out[3]!]
}

function parseIpv6Hextets(raw: string): number[] | null {
  const doubleColonIdx = raw.indexOf('::')
  if (doubleColonIdx !== -1 && raw.indexOf('::', doubleColonIdx + 2) !== -1) {
    return null
  }
  const parsePart = (part: string, allowIpv4Tail: boolean): number[] | null => {
    if (part === '') return []
    const tokens = part.split(':')
    const out: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const v4 = parseIpv4Octets(tok)
        if (!v4) return null
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null
        out.push(parseInt(tok, 16))
      }
    }
    return out
  }
  if (doubleColonIdx === -1) {
    const groups = parsePart(raw, true)
    return groups && groups.length === 8 ? groups : null
  }
  const left = parsePart(raw.slice(0, doubleColonIdx), false)
  const right = parsePart(raw.slice(doubleColonIdx + 2), true)
  if (!left || !right) return null
  const missing = 8 - left.length - right.length
  if (missing < 1) return null
  return [...left, ...new Array<number>(missing).fill(0), ...right]
}

/**
 * Normalize a client IP for per-IP rate limiting and cooldown accounting:
 *   - IPv6 addresses are masked to their canonical `/64` prefix (`hhhh:hhhh:hhhh:hhhh::/64`)
 *     so rotating host interface IDs inside a single residential/VPS `/64` cannot bypass limits.
 *   - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) unwrap to canonical IPv4 `a.b.c.d`.
 *   - Bracketed `[ipv6]:port`, IPv4 `:port`, and `%zone` suffixes are stripped cleanly.
 */
export function normalizeClientIpForRateLimit(rawIp: string): string {
  let s = rawIp.trim().toLowerCase()
  if (!s) return 'unknown'
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) {
      s = s.slice(1, closeIdx)
    }
  }
  const zoneIdx = s.indexOf('%')
  if (zoneIdx !== -1) {
    s = s.slice(0, zoneIdx)
  }
  if (!s.includes(':')) {
    const v4 = parseIpv4Octets(s)
    return v4 ? `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}` : s
  }
  // Handle IPv4:port (single colon + dotted quad)
  const firstColon = s.indexOf(':')
  if (firstColon === s.lastIndexOf(':') && s.includes('.')) {
    const v4 = parseIpv4Octets(s.slice(0, firstColon))
    if (v4) return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`
  }
  const hextets = parseIpv6Hextets(s)
  if (!hextets) return s
  // Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const a = (hextets[6]! >> 8) & 0xff
    const b = hextets[6]! & 0xff
    const c = (hextets[7]! >> 8) & 0xff
    const d = hextets[7]! & 0xff
    return `${a}.${b}.${c}.${d}`
  }
  const prefix = hextets
    .slice(0, 4)
    .map((h) => h.toString(16).padStart(4, '0'))
    .join(':')
  return `${prefix}::/64`
}

/**
 * Strongly consistent SQLite Durable Object protecting `apps/relay`
 * against rent-drain / ping-pong / simulation-spam abuse:
 *   - Ephemeral per-day random 32-byte secret IP-hash salt held STRICTLY in DO memory
 *     (never written to SQLite disk; auto-purged on UTC day rollover and via UTC midnight `alarm()`)
 *   - Domain-separated relay IP hashing (`audren/relay/ip-salt`)
 *   - Zero IP-hash linkage on `inflight_nullifiers` (stores only `(nullifier, expires_at)`)
 *   - Global daily sponsored SOL budget cap per cluster
 *   - Per-IP sliding-window hourly & daily sponsored tx limits
 *   - Per-IP cooldown between sponsored txs (prevents rapid back-and-forth ping-pong)
 *   - Per-IP self-paying burst cap & failed-attempt flood guard
 *   - Atomic in-flight nullifier deduplication across single & batched transactions
 *   - Per-lane `open_page_locks` mutual exclusion for concurrent auto-`OpenPage` rollovers
 */
export class RelayGuard extends DurableObject<Env> {
  private readonly sql: SqlStorage
  /** Ephemeral UTC-day-keyed 32-byte random secret salts kept strictly in memory (never on disk). */
  private readonly dailySalts = new Map<string, string>()
  /**
   * Ephemeral RAM-only association from broadcast signature to per-IP accounting metadata.
   * NEVER persisted to SQLite so `pending_broadcasts` on disk contains zero IP or reservation links.
   */
  private readonly ephemeralPendingMeta = new Map<
    string,
    { ipHash?: string; reservationId?: string; createdAt: number }
  >()
  private scheduledAlarmAt = 0

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS ip_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ip_hash TEXT NOT NULL,
          cluster TEXT NOT NULL,
          op_kind TEXT NOT NULL,
          sponsored_lamports INTEGER NOT NULL,
          self_paying INTEGER NOT NULL,
          failed INTEGER NOT NULL DEFAULT 0,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ip_events_ip_time ON ip_events (ip_hash, created_at);
        CREATE INDEX IF NOT EXISTS idx_ip_events_time ON ip_events (created_at);

        CREATE TABLE IF NOT EXISTS daily_budgets (
          day TEXT NOT NULL,
          cluster TEXT NOT NULL,
          sponsored_lamports INTEGER NOT NULL DEFAULT 0,
          sponsored_txs INTEGER NOT NULL DEFAULT 0,
          self_paying_txs INTEGER NOT NULL DEFAULT 0,
          total_txs INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (day, cluster)
        );

        CREATE TABLE IF NOT EXISTS daily_revert_burns (
          day TEXT NOT NULL,
          cluster TEXT NOT NULL,
          burned_lamports INTEGER NOT NULL DEFAULT 0,
          revert_count INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (day, cluster)
        );

        CREATE TABLE IF NOT EXISTS inflight_nullifiers (
          nullifier TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL,
          owner_token TEXT NOT NULL DEFAULT '',
          tx_signature TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS pending_reservations (
          id TEXT PRIMARY KEY,
          day TEXT NOT NULL,
          ip_hash TEXT NOT NULL,
          cluster TEXT NOT NULL,
          sponsored_lamports INTEGER NOT NULL,
          burn_risk_lamports INTEGER NOT NULL DEFAULT 0,
          untrusted_risk INTEGER NOT NULL DEFAULT 0,
          self_paying INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pending_cluster_day ON pending_reservations (day, cluster);
        CREATE INDEX IF NOT EXISTS idx_pending_ip ON pending_reservations (ip_hash, cluster);

        CREATE TABLE IF NOT EXISTS open_page_locks (
          lane_key TEXT PRIMARY KEY,
          lease_id TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_broadcasts (
          signature TEXT PRIMARY KEY,
          day TEXT NOT NULL DEFAULT '',
          cluster TEXT NOT NULL,
          payer_pubkey TEXT NOT NULL,
          op_kind TEXT NOT NULL,
          self_paying INTEGER NOT NULL,
          sponsored_lamports INTEGER NOT NULL,
          burned_fee_lamports INTEGER NOT NULL,
          last_valid_block_height INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS refill_locks (
          lock_key TEXT PRIMARY KEY,
          lease_id TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
      `)

      // Forward-compatible column migrations for existing Durable Object SQLite instances
      const migrations = [
        "ALTER TABLE inflight_nullifiers ADD COLUMN owner_token TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE inflight_nullifiers ADD COLUMN tx_signature TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE pending_broadcasts ADD COLUMN day TEXT NOT NULL DEFAULT ''",
      ]
      for (const stmt of migrations) {
        try {
          this.sql.exec(stmt)
        } catch {
          // column already exists
        }
      }
      this.sql.exec(
        'CREATE INDEX IF NOT EXISTS idx_inflight_tx_sig ON inflight_nullifiers (tx_signature)',
      )

      // Privacy migration: strip legacy `ip_hash` and `reservation_id` columns from existing
      // `pending_broadcasts` tables so zero IP/signature correlation persists on SQLite disk.
      try {
        const pbCols = this.sql
          .exec('PRAGMA table_info(pending_broadcasts)')
          .toArray()
          .map((c) => String(c.name ?? ''))
        if (pbCols.includes('ip_hash') || pbCols.includes('reservation_id')) {
          this.sql.exec(`
            CREATE TABLE IF NOT EXISTS pending_broadcasts_v2 (
              signature TEXT PRIMARY KEY,
              day TEXT NOT NULL DEFAULT '',
              cluster TEXT NOT NULL,
              payer_pubkey TEXT NOT NULL,
              op_kind TEXT NOT NULL,
              self_paying INTEGER NOT NULL,
              sponsored_lamports INTEGER NOT NULL,
              burned_fee_lamports INTEGER NOT NULL,
              last_valid_block_height INTEGER NOT NULL,
              created_at INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO pending_broadcasts_v2
              (signature, day, cluster, payer_pubkey, op_kind, self_paying, sponsored_lamports, burned_fee_lamports, last_valid_block_height, created_at)
            SELECT
              signature, day, cluster, payer_pubkey, op_kind, self_paying, sponsored_lamports, burned_fee_lamports, last_valid_block_height, created_at
            FROM pending_broadcasts;
            DROP TABLE pending_broadcasts;
            ALTER TABLE pending_broadcasts_v2 RENAME TO pending_broadcasts;
          `)
        }
      } catch {
        // ignore if table already migrated
      }

      await this.scheduleNextUtcMidnightAlarm(Date.now())
    })
  }

  private async scheduleNextUtcMidnightAlarm(now: number): Promise<void> {
    const target = nextUtcMidnightMs(now)
    if (this.scheduledAlarmAt === target) return
    const storage = this.ctx?.storage as { setAlarm?: (scheduledTime: number | Date) => Promise<void> } | undefined
    if (typeof storage?.setAlarm === 'function') {
      this.scheduledAlarmAt = target
      await storage.setAlarm(target).catch(() => {
        this.scheduledAlarmAt = 0
      })
    }
  }

  private purgeStaleSalts(day: string): void {
    for (const k of this.dailySalts.keys()) {
      if (k < day) this.dailySalts.delete(k)
    }
  }

  /**
   * UTC midnight Durable Object alarm: purges prior-day in-memory IP salts, prunes expired
   * rate-limit rows, and reschedules itself for the next UTC midnight.
   */
  async alarm(): Promise<void> {
    await this.runUtcRolloverMaintenance(Date.now())
  }

  /** Execute UTC rollover maintenance (purges prior-day in-memory IP salts & reschedules alarm). */
  async runUtcRolloverMaintenance(nowMs: number = Date.now()): Promise<void> {
    const day = utcDayKey(nowMs)
    this.purgeStaleSalts(day)
    this.prune(nowMs)
    this.scheduledAlarmAt = 0
    await this.scheduleNextUtcMidnightAlarm(nowMs)
  }

  /**
   * Load or generate the current UTC day's random 32-byte secret salt strictly in DO memory
   * (zero SQLite persistence), purging salts from prior UTC days so historical IP hashes
   * cannot be inverted even from a DO storage snapshot.
   */
  private getOrCreateDailySaltHex(now: number): string {
    const day = utcDayKey(now)
    this.purgeStaleSalts(day)
    const existing = this.dailySalts.get(day)
    if (existing && existing.length === 64) {
      return existing
    }
    const randomSalt = new Uint8Array(32)
    crypto.getRandomValues(randomSalt)
    const saltHex = toHex(randomSalt)
    this.dailySalts.set(day, saltHex)
    void this.scheduleNextUtcMidnightAlarm(now)
    return saltHex
  }

  private computeDailyIpHash(clientIp: string, now: number): string {
    const saltHex = this.getOrCreateDailySaltHex(now)
    const normalizedIp = normalizeClientIpForRateLimit(clientIp)
    return toHex(sha256(utf8(`${IP_HASH_DOMAIN_SEP}|${saltHex}|${normalizedIp}`))).slice(0, 32)
  }

  /**
   * Persistent global daily revert-burn circuit breaker (`daily_revert_burns` + in-flight
   * `pending_reservations.burn_risk_lamports`) spanning BOTH `sponsored` AND `selfPaying` requests
   * across all client IPs. Stops distributed multi-IP botnets (including concurrent first-wave bursts)
   * from draining relayer SOL via deliberate on-chain reverts even on audited routers, while leaving
   * honest audited `self_paying` users unaffected when `daily_budgets` is spent solely by honest
   * sponsored transactions (`burnedToday + pendingBurnRiskToday + txRisk <= rawCap`).
   */
  private checkGlobalRevertBurnCircuitBreaker(params: {
    day: string
    cluster: Cluster
    txBurnRiskLamports: number
    maxDailyRevertBurnLamports?: number
    maxDailySponsoredLamports?: number
  }): GuardDecision | null {
    const hasExplicitRevertCap =
      typeof params.maxDailyRevertBurnLamports === 'number' &&
      Number.isFinite(params.maxDailyRevertBurnLamports) &&
      params.maxDailyRevertBurnLamports >= 0
    const rawCap = hasExplicitRevertCap
      ? Math.trunc(params.maxDailyRevertBurnLamports!)
      : typeof params.maxDailySponsoredLamports === 'number' &&
          Number.isFinite(params.maxDailySponsoredLamports) &&
          params.maxDailySponsoredLamports > 0
        ? Math.trunc(params.maxDailySponsoredLamports)
        : null
    if (rawCap === null) return null

    const rows = this.sql
      .exec(
        'SELECT burned_lamports FROM daily_revert_burns WHERE day = ? AND cluster = ?',
        params.day,
        params.cluster,
      )
      .toArray()
    const burnedToday = Number(rows[0]?.burned_lamports ?? 0)
    const [dayStartMs, dayEndMs] = utcDayBoundsMs(params.day)
    const pendingResBurnRiskToday = Number(
      this.sql
        .exec(
          'SELECT COALESCE(SUM(burn_risk_lamports), 0) AS lamports FROM pending_reservations WHERE day = ? AND cluster = ?',
          params.day,
          params.cluster,
        )
        .one().lamports ?? 0,
    )
    const pendingBroadcastBurnRiskToday = Number(
      this.sql
        .exec(
          "SELECT COALESCE(SUM(burned_fee_lamports), 0) AS lamports FROM pending_broadcasts WHERE cluster = ? AND (day = ? OR (day = '' AND created_at >= ? AND created_at < ?))",
          params.cluster,
          params.day,
          dayStartMs,
          dayEndMs,
        )
        .one().lamports ?? 0,
    )
    const pendingBurnRiskToday = pendingResBurnRiskToday + pendingBroadcastBurnRiskToday
    if (rawCap === 0) {
      // Explicit zero revert-burn tolerance: serialize pre-revert exposure to at most 1 in-flight
      // tx (closing concurrent first-wave botnet bursts) and halt until UTC midnight on the first revert.
      if (burnedToday <= 0 && pendingBurnRiskToday <= 0) return null
      const capExhausted = burnedToday > 0
      return {
        allowed: false,
        status: 429,
        code: 'REVERT_BURN_CIRCUIT_BREAKER',
        reason: capExhausted
          ? 'Daily global on-chain revert-burn safety cap has been reached. Relay submissions are paused until UTC midnight.'
          : 'Relay revert-burn safety serialization limit is temporarily busy with an in-flight transaction. Please retry shortly.',
        retryAfterSec: capExhausted ? 3600 : 5,
      }
    }

    const txRisk =
      Number.isFinite(params.txBurnRiskLamports) && params.txBurnRiskLamports > 0
        ? Math.trunc(params.txBurnRiskLamports)
        : 0
    const totalExposure = burnedToday + pendingBurnRiskToday
    if (
      burnedToday >= rawCap ||
      (txRisk === 0 ? totalExposure >= rawCap : totalExposure + txRisk > rawCap)
    ) {
      const capExhausted = burnedToday >= rawCap
      return {
        allowed: false,
        status: 429,
        code: 'REVERT_BURN_CIRCUIT_BREAKER',
        reason: capExhausted
          ? 'Daily global on-chain revert-burn safety cap has been reached. Relay submissions are paused until UTC midnight.'
          : 'Relay revert-burn safety budget is temporarily reserved by in-flight transactions. Please retry shortly.',
        retryAfterSec: capExhausted ? 3600 : 5,
      }
    }
    return null
  }

  private prune(now: number): void {
    const day = utcDayKey(now)
    this.purgeStaleSalts(day)
    // Never delete unresolved `pending_broadcasts` purely by age before reconciliation observes a
    // terminal on-chain outcome or block-height expiry.
    const activePendingRows = this.sql
      .exec('SELECT signature FROM pending_broadcasts')
      .toArray()
    const activePending = new Set(activePendingRows.map((r) => String(r.signature)))
    this.sql.exec(
      "DELETE FROM inflight_nullifiers WHERE expires_at < ? AND (tx_signature = '' OR tx_signature NOT IN (SELECT signature FROM pending_broadcasts))",
      now,
    )
    this.sql.exec('DELETE FROM pending_reservations WHERE expires_at < ?', now)
    this.sql.exec('DELETE FROM ip_events WHERE created_at < ?', now - DAY_MS - HOUR_MS)
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at <= ?', now)
    this.sql.exec('DELETE FROM refill_locks WHERE expires_at <= ?', now)
    for (const [sig] of this.ephemeralPendingMeta) {
      if (!activePending.has(sig)) {
        this.ephemeralPendingMeta.delete(sig)
      }
    }
  }

  /**
   * Hash a client IP inside `RelayGuard` using the current UTC day's ephemeral in-memory
   * 32-byte random salt (`audren/relay/ip-salt`).
   */
  async hashClientIp(clientIp: string, nowMs: number = Date.now()): Promise<string> {
    return this.computeDailyIpHash(clientIp || 'unknown', nowMs)
  }

  /**
   * Enforce per-IP confirmed on-chain revert burn limits (`ip_events` with
   * `failed = 1 AND self_paying = 0 AND sponsored_lamports > 0`), optionally combined with
   * in-flight burn-risk reservations (`pending_reservations` with `untrusted_risk = 1`, plus
   * `sponsored_lamports > 0` when the caller has untrusted CPI targets or prior revert burns).
   *
   * Pre-simulation rejections (`sponsored_lamports = 0`), honest sponsored txs (`failed = 0`),
   * and honest audited in-flight self-pay swaps (`pending_reservations` with `sponsored_lamports = 0`
   * and `untrusted_risk = 0`) are strictly excluded.
   */
  private checkPerIpRevertBurnLimits(params: {
    ipHash: string
    cluster: Cluster
    now: number
    includePendingBurnRisk: boolean
    hasUntrustedCpiTarget?: boolean
    limits: {
      ipCooldownSec: number
      ipMaxSponsoredPerHour: number
      ipMaxSponsoredPerDay: number
    }
  }): { denied: GuardDecision | null; revertBurnsDay: number } {
    const { ipHash, cluster, now, includePendingBurnRisk, hasUntrustedCpiTarget, limits } = params

    const committedRevertBurnsDay = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND cluster = ? AND failed = 1 AND self_paying = 0 AND sponsored_lamports > 0 AND created_at >= ?',
          ipHash,
          cluster,
          now - DAY_MS,
        )
        .one().cnt ?? 0,
    )
    const isBurnRiskCaller = hasUntrustedCpiTarget === true || committedRevertBurnsDay > 0
    const checkPending = includePendingBurnRisk || isBurnRiskCaller

    if (limits.ipCooldownSec > 0) {
      const committedLastRevertTs = Number(
        this.sql
          .exec(
            'SELECT MAX(created_at) AS last_ts FROM ip_events WHERE ip_hash = ? AND cluster = ? AND failed = 1 AND self_paying = 0 AND sponsored_lamports > 0',
            ipHash,
            cluster,
          )
          .toArray()[0]?.last_ts ?? 0,
      )
      const pendingBurnRiskLastTs = checkPending
        ? Number(
            this.sql
              .exec(
                isBurnRiskCaller
                  ? 'SELECT MAX(created_at) AS last_ts FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1)'
                  : 'SELECT MAX(created_at) AS last_ts FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND untrusted_risk = 1',
                ipHash,
                cluster,
              )
              .toArray()[0]?.last_ts ?? 0,
          )
        : 0
      const lastRevertTs = Math.max(committedLastRevertTs, pendingBurnRiskLastTs)
      const elapsedMs = now - lastRevertTs
      const cooldownMs = limits.ipCooldownSec * 1000
      if (lastRevertTs > 0 && elapsedMs < cooldownMs) {
        const waitSec = Math.max(1, Math.ceil((cooldownMs - elapsedMs) / 1000))
        return {
          denied: {
            allowed: false,
            status: 429,
            code: 'SPONSOR_COOLDOWN',
            reason:
              pendingBurnRiskLastTs > committedLastRevertTs
                ? `Please wait ${waitSec}s while a high-risk transaction is in flight before retrying.`
                : `Please wait ${waitSec}s after a failed on-chain transaction before retrying.`,
            retryAfterSec: waitSec,
          },
          revertBurnsDay: 0,
        }
      }
    }

    const committedRevertBurnsHour = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND cluster = ? AND failed = 1 AND self_paying = 0 AND sponsored_lamports > 0 AND created_at >= ?',
          ipHash,
          cluster,
          now - HOUR_MS,
        )
        .one().cnt ?? 0,
    )
    const pendingBurnRiskHour = checkPending
      ? Number(
          this.sql
            .exec(
              isBurnRiskCaller
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at >= ?'
                : 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND untrusted_risk = 1 AND created_at >= ?',
              ipHash,
              cluster,
              now - HOUR_MS,
            )
            .one().cnt ?? 0,
        )
      : 0
    const revertBurnsHour = committedRevertBurnsHour + pendingBurnRiskHour
    if (revertBurnsHour >= limits.ipMaxSponsoredPerHour) {
      return {
        denied: {
          allowed: false,
          status: 429,
          code: 'IP_HOURLY_SPONSOR_LIMIT',
          reason: `Hourly failed-transaction burn limit (${limits.ipMaxSponsoredPerHour}/hr) reached for this IP.`,
          retryAfterSec: 600,
        },
        revertBurnsDay: 0,
      }
    }

    const pendingBurnRiskDay = checkPending
      ? Number(
          this.sql
            .exec(
              isBurnRiskCaller
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at >= ?'
                : 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND untrusted_risk = 1 AND created_at >= ?',
              ipHash,
              cluster,
              now - DAY_MS,
            )
            .one().cnt ?? 0,
        )
      : 0
    const revertBurnsDay = committedRevertBurnsDay + pendingBurnRiskDay
    if (revertBurnsDay >= limits.ipMaxSponsoredPerDay) {
      return {
        denied: {
          allowed: false,
          status: 429,
          code: 'IP_DAILY_SPONSOR_LIMIT',
          reason: `Daily failed-transaction burn limit (${limits.ipMaxSponsoredPerDay}/day) reached for this IP.`,
          retryAfterSec: 3600,
        },
        revertBurnsDay,
      }
    }

    return { denied: null, revertBurnsDay }
  }

  /**
   * Pre-simulation guard (before RPC simulation):
   * Atomically dedup concurrent nullifiers (without storing any IP association on nullifiers),
   * block IPs flooding invalid payloads, and short-circuit already revert-blocked IPs (plus
   * concurrent untrusted-CPI bursts) before burning RPC simulation capacity.
   */
  async begin(req: GuardBeginRequest): Promise<GuardDecision> {
    const now = Date.now()
    this.prune(now)
    const ipHash = req.ipHash ?? this.computeDailyIpHash(req.clientIp ?? 'unknown', now)

    const seenInReq = new Set<string>()
    for (const nf of req.nullifiers) {
      if (seenInReq.has(nf)) {
        return {
          allowed: false,
          ipHash,
          status: 400,
          code: 'DUPLICATE_NULLIFIER',
          reason: 'Duplicate nullifier detected within the submitted transaction batch.',
        }
      }
      seenInReq.add(nf)
      const existing = this.sql
        .exec('SELECT nullifier FROM inflight_nullifiers WHERE nullifier = ?', nf)
        .toArray()
      if (existing.length > 0) {
        return {
          allowed: false,
          ipHash,
          status: 409,
          code: 'DUPLICATE_NULLIFIER',
          reason: 'This private note nullifier is already being submitted to Solana.',
        }
      }
    }

    const failedRow = this.sql
      .exec(
        'SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND failed = 1 AND created_at >= ?',
        ipHash,
        now - HOUR_MS,
      )
      .one()
    if (Number(failedRow.cnt ?? 0) >= MAX_FAILED_ATTEMPTS_PER_HOUR) {
      return {
        allowed: false,
        ipHash,
        status: 429,
        code: 'TOO_MANY_FAILURES',
        reason: 'Too many invalid relay attempts from this IP. Please wait before retrying.',
        retryAfterSec: 300,
      }
    }

    const policyThrottleRow = this.sql
      .exec(
        "SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND op_kind = 'policy_throttle' AND created_at >= ?",
        ipHash,
        now - MINUTE_MS,
      )
      .one()
    if (Number(policyThrottleRow.cnt ?? 0) >= POLICY_THROTTLE_PER_IP_PER_MIN) {
      return {
        allowed: false,
        ipHash,
        status: 429,
        code: 'RATE_LIMITED',
        reason: 'Too many throttled relay attempts from this IP. Please retry shortly.',
        retryAfterSec: 30,
      }
    }

    let hasRecentRevert = false
    if (req.cluster && req.limits) {
      const globalCircuitBreaker = this.checkGlobalRevertBurnCircuitBreaker({
        day: utcDayKey(now),
        cluster: req.cluster,
        txBurnRiskLamports: 0,
        maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
        maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
      })
      if (globalCircuitBreaker) {
        return { ...globalCircuitBreaker, ipHash }
      }
      const revertCheck = this.checkPerIpRevertBurnLimits({
        ipHash,
        cluster: req.cluster,
        now,
        includePendingBurnRisk: req.hasUntrustedCpiTarget === true,
        hasUntrustedCpiTarget: req.hasUntrustedCpiTarget,
        limits: req.limits,
      })
      if (revertCheck.denied) {
        return { ...revertCheck.denied, ipHash }
      }
      hasRecentRevert = revertCheck.revertBurnsDay > 0
    }

    const expiresAt = now + INFLIGHT_TTL_MS
    const lockOwner = crypto.randomUUID()
    for (const nf of req.nullifiers) {
      this.sql.exec(
        "INSERT OR REPLACE INTO inflight_nullifiers (nullifier, expires_at, owner_token, tx_signature) VALUES (?, ?, ?, '')",
        nf,
        expiresAt,
        lockOwner,
      )
    }

    return { allowed: true, ipHash, lockOwner, hasRecentRevert }
  }

  /**
   * Post-simulation reservation (after `simulateTransaction` returns exact lamport cost & fee revenue):
   * Enforce daily sponsored budget, per-IP cooldown, hourly/daily limits, and self-pay burst caps.
   * Automatically releases the nullifier lock if denied.
   */
  async authorizeSpend(req: GuardAuthorizeRequest): Promise<GuardDecision> {
    const now = Date.now()
    const day = utcDayKey(now)
    this.prune(now)

    const deny = (decision: GuardDecision): GuardDecision => {
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            'DELETE FROM inflight_nullifiers WHERE nullifier = ? AND owner_token = ?',
            nf,
            req.lockOwner,
          )
        } else {
          this.sql.exec('DELETE FROM inflight_nullifiers WHERE nullifier = ?', nf)
        }
      }
      return decision
    }

    // TOCTOU protection: if our pre-sim lock expired (0 rows) or was acquired by another live
    // request under a different `owner_token`, fail closed with 409 before authorizing spend.
    if (req.lockOwner) {
      for (const nf of req.nullifiers) {
        const rows = this.sql
          .exec('SELECT owner_token FROM inflight_nullifiers WHERE nullifier = ?', nf)
          .toArray()
        if (rows.length === 0) {
          return deny({
            allowed: false,
            status: 409,
            code: 'DUPLICATE_NULLIFIER',
            reason: 'Nullifier lock expired before authorization; please retry.',
          })
        }
        const existingOwner = String(rows[0]?.owner_token ?? '')
        if (existingOwner !== '' && existingOwner !== req.lockOwner) {
          return deny({
            allowed: false,
            status: 409,
            code: 'DUPLICATE_NULLIFIER',
            reason: 'This private note nullifier is already being submitted to Solana.',
          })
        }
      }
    }

    const refreshAuthorizedNullifiers = (): void => {
      const expiresAt = now + AUTHORIZED_RESERVATION_TTL_MS
      const ownerToken = req.lockOwner ?? ''
      for (const nf of req.nullifiers) {
        this.sql.exec(
          "INSERT OR REPLACE INTO inflight_nullifiers (nullifier, expires_at, owner_token, tx_signature) VALUES (?, ?, ?, '')",
          nf,
          expiresAt,
          ownerToken,
        )
      }
    }

    const txBurnRiskLamports =
      typeof req.maxRevertBurnLamports === 'number' &&
      Number.isFinite(req.maxRevertBurnLamports) &&
      req.maxRevertBurnLamports > 0
        ? Math.trunc(req.maxRevertBurnLamports)
        : 0

    if (req.selfPaying) {
      const committedBurst = Number(
        this.sql
          .exec(
            'SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND failed = 0 AND self_paying = 1 AND created_at >= ?',
            req.ipHash,
            now - TEN_MIN_MS,
          )
          .one().cnt ?? 0,
      )
      const pendingBurst = Number(
        this.sql
          .exec(
            'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND self_paying = 1 AND created_at >= ?',
            req.ipHash,
            now - TEN_MIN_MS,
          )
          .one().cnt ?? 0,
      )
      if (committedBurst + pendingBurst >= req.limits.selfPayPerIpPer10m) {
        return deny({
          allowed: false,
          status: 429,
          code: 'SELF_PAY_BURST_LIMIT',
          reason: `Self-paying swap burst limit (${req.limits.selfPayPerIpPer10m}/10m) reached for this IP.`,
          retryAfterSec: 60,
        })
      }

      // Enforce confirmed on-chain revert burn limits (`failed = 1 AND self_paying = 0 AND sponsored_lamports > 0`)
      // PLUS in-flight burn-risk reservations (`pending_reservations` with `untrusted_risk = 1`, plus
      // `sponsored_lamports > 0` for burn-risk callers) on `selfPaying: true` requests so concurrent or
      // sequential reverting self-pay txs cannot bypass per-IP cooldown, hourly/daily limits, or the global
      // `daily_revert_burns` circuit breaker (self-paying txs never hit `daily_budgets`). Honest audited
      // self-paying swaps (`revertBurnsDay === 0 && !hasUntrustedCpiTarget`) store `sponsored_lamports = 0,
      // untrusted_risk = 0` in `pending_reservations`, and pre-sim rejections (`sponsored_lamports = 0`) &
      // honest sponsored txs (`failed = 0`) are excluded.
      const revertCheck = this.checkPerIpRevertBurnLimits({
        ipHash: req.ipHash,
        cluster: req.cluster,
        now,
        includePendingBurnRisk: true,
        hasUntrustedCpiTarget: req.hasUntrustedCpiTarget,
        limits: req.limits,
      })
      if (revertCheck.denied) {
        return deny(revertCheck.denied)
      }
      const revertBurnsDay = revertCheck.revertBurnsDay
      const isUntrustedRisk = revertBurnsDay > 0 || req.hasUntrustedCpiTarget === true

      // Self-paying transactions (including unaudited DeFi CPI targets) NEVER consume or collide
      // with `daily_budgets` (`maxDailySponsoredLamports`), so pure self-paying relays (`MAX_DAILY_SPONSORED_SOL = 0`)
      // remain protocol-neutral while revert-burn exposure is strictly bounded by `daily_revert_burns`
      // (`maxDailyRevertBurnLamports`) and per-IP `untrusted_risk` cooldown/hourly/daily caps.
      const effectiveBurnRiskLamports =
        txBurnRiskLamports > 0 ? txBurnRiskLamports : isUntrustedRisk ? 10_000 : 0
      const globalRevertCircuitBreaker = this.checkGlobalRevertBurnCircuitBreaker({
        day,
        cluster: req.cluster,
        txBurnRiskLamports: effectiveBurnRiskLamports,
        maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
        maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
      })
      if (globalRevertCircuitBreaker) {
        return deny(globalRevertCircuitBreaker)
      }

      const reservationId = crypto.randomUUID()
      this.sql.exec(
        'INSERT INTO pending_reservations (id, day, ip_hash, cluster, sponsored_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at, expires_at) VALUES (?, ?, ?, ?, 0, ?, ?, 1, ?, ?)',
        reservationId,
        day,
        req.ipHash,
        req.cluster,
        effectiveBurnRiskLamports,
        isUntrustedRisk ? 1 : 0,
        now,
        now + AUTHORIZED_RESERVATION_TTL_MS,
      )
      refreshAuthorizedNullifiers()
      return { allowed: true, reservationId }
    }

    const budgetRows = this.sql
      .exec(
        'SELECT sponsored_lamports FROM daily_budgets WHERE day = ? AND cluster = ?',
        day,
        req.cluster,
      )
      .toArray()
    const spentToday = Number(budgetRows[0]?.sponsored_lamports ?? 0)
    const [dayStartMs, dayEndMs] = utcDayBoundsMs(day)
    const pendingResToday = Number(
      this.sql
        .exec(
          'SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_reservations WHERE day = ? AND cluster = ?',
          day,
          req.cluster,
        )
        .one().lamports ?? 0,
    )
    const pendingBroadcastToday = Number(
      this.sql
        .exec(
          "SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_broadcasts WHERE cluster = ? AND self_paying = 0 AND (day = ? OR (day = '' AND created_at >= ? AND created_at < ?))",
          req.cluster,
          day,
          dayStartMs,
          dayEndMs,
        )
        .one().lamports ?? 0,
    )
    const pendingToday = pendingResToday + pendingBroadcastToday
    if (
      req.limits.maxDailySponsoredLamports <= 0 ||
      spentToday + pendingToday + req.sponsoredLamports > req.limits.maxDailySponsoredLamports
    ) {
      return deny({
        allowed: false,
        status: 429,
        code: 'DAILY_SPONSOR_BUDGET_REACHED',
        reason:
          'Daily sponsored relay budget has been reached. Self-paying swaps remain available or try again after UTC midnight.',
        retryAfterSec: 3600,
      })
    }

    if (req.limits.ipCooldownSec > 0) {
      const lastCommitted = Number(
        this.sql
          .exec(
            "SELECT MAX(created_at) AS last_ts FROM ip_events WHERE ip_hash = ? AND cluster = ? AND self_paying = 0 AND op_kind != 'policy_throttle' AND (failed = 0 OR sponsored_lamports > 0)",
            req.ipHash,
            req.cluster,
          )
          .toArray()[0]?.last_ts ?? 0,
      )
      const lastPending = Number(
        this.sql
          .exec(
            'SELECT MAX(created_at) AS last_ts FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1)',
            req.ipHash,
            req.cluster,
          )
          .toArray()[0]?.last_ts ?? 0,
      )
      const lastTs = Math.max(lastCommitted, lastPending)
      const elapsedMs = now - lastTs
      const cooldownMs = req.limits.ipCooldownSec * 1000
      if (lastTs > 0 && elapsedMs < cooldownMs) {
        const waitSec = Math.max(1, Math.ceil((cooldownMs - elapsedMs) / 1000))
        return deny({
          allowed: false,
          status: 429,
          code: 'SPONSOR_COOLDOWN',
          reason: `Please wait ${waitSec}s between sponsored private transactions.`,
          retryAfterSec: waitSec,
        })
      }
    }

    const committedHour = Number(
      this.sql
        .exec(
          "SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND cluster = ? AND self_paying = 0 AND op_kind != 'policy_throttle' AND (failed = 0 OR sponsored_lamports > 0) AND created_at >= ?",
          req.ipHash,
          req.cluster,
          now - HOUR_MS,
        )
        .one().cnt ?? 0,
    )
    const pendingHour = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at >= ?',
          req.ipHash,
          req.cluster,
          now - HOUR_MS,
        )
        .one().cnt ?? 0,
    )
    if (committedHour + pendingHour >= req.limits.ipMaxSponsoredPerHour) {
      return deny({
        allowed: false,
        status: 429,
        code: 'IP_HOURLY_SPONSOR_LIMIT',
        reason: `Hourly sponsored transaction limit (${req.limits.ipMaxSponsoredPerHour}/hr) reached for this IP. Self-paying swaps remain available.`,
        retryAfterSec: 600,
      })
    }

    const committedDay = Number(
      this.sql
        .exec(
          "SELECT COUNT(*) AS cnt FROM ip_events WHERE ip_hash = ? AND cluster = ? AND self_paying = 0 AND op_kind != 'policy_throttle' AND (failed = 0 OR sponsored_lamports > 0) AND created_at >= ?",
          req.ipHash,
          req.cluster,
          now - DAY_MS,
        )
        .one().cnt ?? 0,
    )
    const pendingDay = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND cluster = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at >= ?',
          req.ipHash,
          req.cluster,
          now - DAY_MS,
        )
        .one().cnt ?? 0,
    )
    if (committedDay + pendingDay >= req.limits.ipMaxSponsoredPerDay) {
      return deny({
        allowed: false,
        status: 429,
        code: 'IP_DAILY_SPONSOR_LIMIT',
        reason: `Daily sponsored transaction limit (${req.limits.ipMaxSponsoredPerDay}/day) reached for this IP. Self-paying swaps remain available.`,
        retryAfterSec: 3600,
      })
    }

    const globalRevertCircuitBreaker = this.checkGlobalRevertBurnCircuitBreaker({
      day,
      cluster: req.cluster,
      txBurnRiskLamports,
      maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
      maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
    })
    if (globalRevertCircuitBreaker) {
      return deny(globalRevertCircuitBreaker)
    }

    const reservationId = crypto.randomUUID()
    this.sql.exec(
      'INSERT INTO pending_reservations (id, day, ip_hash, cluster, sponsored_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)',
      reservationId,
      day,
      req.ipHash,
      req.cluster,
      req.sponsoredLamports,
      txBurnRiskLamports,
      req.hasUntrustedCpiTarget ? 1 : 0,
      now,
      now + AUTHORIZED_RESERVATION_TTL_MS,
    )
    refreshAuthorizedNullifiers()
    return { allowed: true, reservationId }
  }

  private applyCommit(req: GuardCommitRequest, now: number): void {
    let day =
      typeof req.accountingDay === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.accountingDay)
        ? req.accountingDay
        : ''
    if (req.reservationId) {
      if (!day) {
        const resRows = this.sql
          .exec('SELECT day FROM pending_reservations WHERE id = ?', req.reservationId)
          .toArray()
        const resDay = String(resRows[0]?.day ?? '')
        if (/^\d{4}-\d{2}-\d{2}$/.test(resDay)) day = resDay
      }
      this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
    }
    if (!day) day = utcDayKey(now)
    const isFailed = req.recordFailure === true ? 1 : 0
    const isSelf = !isFailed && req.selfPaying ? 1 : 0
    const burnedLamports = isFailed && req.sponsoredLamports > 0 ? req.sponsoredLamports : 0
    // Reverted self-paying transactions charge `daily_revert_burns` & `ip_events` without
    // poisoning `daily_budgets.sponsored_lamports` / `sponsored_txs`!
    const budgetSponsoredLamports =
      !req.selfPaying && req.sponsoredLamports > 0 ? req.sponsoredLamports : 0
    const budgetSponsoredTx = !req.selfPaying && (!isFailed || budgetSponsoredLamports > 0) ? 1 : 0
    const ipEventLamports = isFailed ? burnedLamports : budgetSponsoredLamports

    if (typeof req.ipHash === 'string' && req.ipHash.length > 0) {
      this.sql.exec(
        'INSERT INTO ip_events (ip_hash, cluster, op_kind, sponsored_lamports, self_paying, failed, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        req.ipHash,
        req.cluster,
        req.opKind,
        ipEventLamports,
        isSelf,
        isFailed,
        now,
      )
    }

    this.sql.exec(
      `INSERT INTO daily_budgets (day, cluster, sponsored_lamports, sponsored_txs, self_paying_txs, total_txs)
       VALUES (?, ?, ?, ?, ?, 1)
       ON CONFLICT (day, cluster) DO UPDATE SET
         sponsored_lamports = sponsored_lamports + excluded.sponsored_lamports,
         sponsored_txs = sponsored_txs + excluded.sponsored_txs,
         self_paying_txs = self_paying_txs + excluded.self_paying_txs,
         total_txs = total_txs + 1`,
      day,
      req.cluster,
      budgetSponsoredLamports,
      budgetSponsoredTx,
      isSelf,
    )

    if (isFailed) {
      if (burnedLamports > 0) {
        this.sql.exec(
          `INSERT INTO daily_revert_burns (day, cluster, burned_lamports, revert_count)
           VALUES (?, ?, ?, 1)
           ON CONFLICT (day, cluster) DO UPDATE SET
             burned_lamports = burned_lamports + excluded.burned_lamports,
             revert_count = revert_count + 1`,
          day,
          req.cluster,
          burnedLamports,
        )
      }
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            'DELETE FROM inflight_nullifiers WHERE nullifier = ? AND owner_token = ?',
            nf,
            req.lockOwner,
          )
        } else {
          this.sql.exec('DELETE FROM inflight_nullifiers WHERE nullifier = ?', nf)
        }
      }
      return
    }

    const grace = now + 10_000
    for (const nf of req.nullifiers) {
      if (req.lockOwner) {
        this.sql.exec(
          'UPDATE inflight_nullifiers SET expires_at = ? WHERE nullifier = ? AND owner_token = ?',
          grace,
          nf,
          req.lockOwner,
        )
      } else {
        this.sql.exec(
          'UPDATE inflight_nullifiers SET expires_at = ? WHERE nullifier = ?',
          grace,
          nf,
        )
      }
    }
  }

  async commit(req: GuardCommitRequest): Promise<void> {
    const now = Date.now()
    let pendingDay = req.accountingDay
    if (req.signature) {
      // Strictly idempotent WAL settlement: only debit budgets/events if the `pending_broadcasts`
      // WAL row is still present (not already settled by cron `settlePendingBroadcast` or a retry).
      const existing = this.sql
        .exec('SELECT signature, day, created_at FROM pending_broadcasts WHERE signature = ?', req.signature)
        .toArray()
      if (existing.length === 0) {
        if (req.reservationId) {
          this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
        }
        this.ephemeralPendingMeta.delete(req.signature)
        return
      }
      const rowDay = String(existing[0]?.day ?? '')
      if (!pendingDay) {
        pendingDay = /^\d{4}-\d{2}-\d{2}$/.test(rowDay)
          ? rowDay
          : utcDayKey(Number(existing[0]?.created_at ?? now))
      }
      this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
      this.ephemeralPendingMeta.delete(req.signature)
    }
    this.applyCommit(
      pendingDay ? { ...req, accountingDay: pendingDay } : req,
      now,
    )
  }

  async release(req: GuardReleaseRequest): Promise<void> {
    const now = Date.now()
    if (req.reservationId) {
      this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
    }
    for (const nf of req.nullifiers) {
      if (req.lockOwner) {
        this.sql.exec(
          'DELETE FROM inflight_nullifiers WHERE nullifier = ? AND owner_token = ?',
          nf,
          req.lockOwner,
        )
      } else {
        this.sql.exec('DELETE FROM inflight_nullifiers WHERE nullifier = ?', nf)
      }
    }
    if (req.recordFailure) {
      this.sql.exec(
        'INSERT INTO ip_events (ip_hash, cluster, op_kind, sponsored_lamports, self_paying, failed, created_at) VALUES (?, ?, ?, 0, 0, 1, ?)',
        req.ipHash,
        req.cluster,
        'rejected',
        now,
      )
    } else if (req.recordPolicyThrottle) {
      this.sql.exec(
        'INSERT INTO ip_events (ip_hash, cluster, op_kind, sponsored_lamports, self_paying, failed, created_at) VALUES (?, ?, ?, 0, 0, 0, ?)',
        req.ipHash,
        req.cluster,
        'policy_throttle',
        now,
      )
    }
  }

  /**
   * Persist a pre-broadcast or confirmation-timed-out signed broadcast WAL entry (zero IP /
   * zero reservationId on SQLite disk) so crashes, ambiguous RPC errors, or confirmation
   * timeouts reconcile to exact on-chain confirmation, revert-burn, or blockhash expiry.
   */
  async recordPendingBroadcast(req: RecordPendingBroadcastRequest): Promise<void> {
    const now = Date.now()
    const runTx = (fn: () => void) =>
      typeof this.ctx.storage.transactionSync === 'function'
        ? this.ctx.storage.transactionSync(fn)
        : fn()
    runTx(() => {
      let broadcastDay = utcDayKey(now)
      if (req.reservationId) {
        const resRows = this.sql
          .exec('SELECT day, expires_at FROM pending_reservations WHERE id = ?', req.reservationId)
          .toArray()
        if (resRows.length === 0 || Number(resRows[0]?.expires_at ?? 0) <= now) {
          throw new Error('RESERVATION_EXPIRED: reservation missing or expired before broadcast')
        }
        const resDay = String(resRows[0]?.day ?? '')
        if (resDay.length === 10) broadcastDay = resDay
      }
      if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0 && req.lockOwner) {
        for (const nf of req.nullifiers) {
          const existing = this.sql
            .exec('SELECT owner_token, expires_at FROM inflight_nullifiers WHERE nullifier = ?', nf)
            .toArray()
          if (
            existing.length > 0 &&
            Number(existing[0]?.expires_at ?? 0) > now &&
            String(existing[0]?.owner_token ?? '') !== req.lockOwner
          ) {
            throw new Error(
              'RESERVATION_EXPIRED: nullifier lock is now held by a concurrent request',
            )
          }
        }
      }
      this.sql.exec(
        `INSERT OR IGNORE INTO pending_broadcasts
           (signature, day, cluster, payer_pubkey, op_kind, self_paying, sponsored_lamports, burned_fee_lamports, last_valid_block_height, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        req.signature,
        broadcastDay,
        req.cluster,
        req.payerPubkey,
        req.opKind,
        req.selfPaying ? 1 : 0,
        Math.max(0, Math.trunc(req.sponsoredLamports)),
        Math.max(0, Math.trunc(req.burnedFeeLamports)),
        Math.max(0, Math.trunc(req.lastValidBlockHeight)),
        now,
      )
      if (req.reservationId) {
        // Transfer financial budget holds atomically to `pending_broadcasts` (zeroing reservation
        // lamports to avoid double-counting while keeping per-IP cooldown/burst tracking active).
        this.sql.exec(
          'UPDATE pending_reservations SET sponsored_lamports = 0, burn_risk_lamports = 0, expires_at = ? WHERE id = ?',
          now + 180_000,
          req.reservationId,
        )
      }
      if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
        const extendedUntil = now + 90_000
        const ownerToken = req.lockOwner ?? ''
        for (const nf of req.nullifiers) {
          this.sql.exec(
            `INSERT INTO inflight_nullifiers (nullifier, expires_at, owner_token, tx_signature)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(nullifier) DO UPDATE SET
               expires_at = MAX(inflight_nullifiers.expires_at, excluded.expires_at),
               owner_token = excluded.owner_token,
               tx_signature = excluded.tx_signature`,
            nf,
            extendedUntil,
            ownerToken,
            req.signature,
          )
        }
      }
    })
    if (req.ipHash || req.reservationId) {
      this.ephemeralPendingMeta.set(req.signature, {
        ...(req.ipHash ? { ipHash: req.ipHash } : {}),
        ...(req.reservationId ? { reservationId: req.reservationId } : {}),
        createdAt: now,
      })
    }
  }

  /**
   * Roll back a pre-broadcast WAL entry ONLY when `sendTransaction` returned a definite preflight
   * rejection (meaning the transaction never entered Solana's broadcast pipeline).
   */
  async cancelPendingBroadcast(req: CancelPendingBroadcastRequest): Promise<void> {
    this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
    this.ephemeralPendingMeta.delete(req.signature)
    await this.release({
      reservationId: req.reservationId,
      lockOwner: req.lockOwner,
      ipHash: req.ipHash,
      cluster: req.cluster,
      nullifiers: req.nullifiers,
      recordFailure: req.recordFailure,
    })
  }

  async listPendingBroadcasts(cluster?: Cluster): Promise<PendingBroadcastRecord[]> {
    const rows = cluster
      ? this.sql
          .exec('SELECT * FROM pending_broadcasts WHERE cluster = ? ORDER BY created_at ASC LIMIT 64', cluster)
          .toArray()
      : this.sql
          .exec('SELECT * FROM pending_broadcasts ORDER BY created_at ASC LIMIT 64')
          .toArray()
    return rows.map((r) => ({
      signature: String(r.signature),
      cluster: (String(r.cluster) === 'devnet' ? 'devnet' : 'mainnet') as Cluster,
      payerPubkey: String(r.payer_pubkey),
      opKind: String(r.op_kind) as AudrenOpKind,
      selfPaying: Number(r.self_paying ?? 0) === 1,
      sponsoredLamports: Number(r.sponsored_lamports ?? 0),
      burnedFeeLamports: Number(r.burned_fee_lamports ?? 0),
      lastValidBlockHeight: Number(r.last_valid_block_height ?? 0),
      createdAt: Number(r.created_at ?? 0),
    }))
  }

  async settlePendingBroadcast(req: {
    signature: string
    outcome: 'confirmed' | 'failed' | 'expired'
  }): Promise<boolean> {
    if (!req.signature) return false
    const now = Date.now()
    const rows = this.sql
      .exec('SELECT * FROM pending_broadcasts WHERE signature = ?', req.signature)
      .toArray()
    const r = rows[0]
    if (!r) return false

    const meta = this.ephemeralPendingMeta.get(req.signature)
    const reservationId = meta?.reservationId
    const ipHash = meta?.ipHash ?? ''
    const cluster = (String(r.cluster) === 'devnet' ? 'devnet' : 'mainnet') as Cluster
    const opKind = String(r.op_kind) as AudrenOpKind
    const selfPaying = Number(r.self_paying ?? 0) === 1
    const sponsoredLamports = Number(r.sponsored_lamports ?? 0)
    const burnedFeeLamports = Number(r.burned_fee_lamports ?? 0)

    if (req.outcome === 'expired') {
      if (reservationId) {
        this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', reservationId)
      }
      this.sql.exec('DELETE FROM inflight_nullifiers WHERE tx_signature = ?', req.signature)
      this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
      this.ephemeralPendingMeta.delete(req.signature)
      return true
    }

    if (req.outcome === 'failed') {
      this.sql.exec('DELETE FROM inflight_nullifiers WHERE tx_signature = ?', req.signature)
    } else {
      this.sql.exec(
        'UPDATE inflight_nullifiers SET expires_at = ? WHERE tx_signature = ?',
        now + 10_000,
        req.signature,
      )
    }

    const broadcastDayRaw = String(r.day ?? '')
    const accountingDay = /^\d{4}-\d{2}-\d{2}$/.test(broadcastDayRaw)
      ? broadcastDayRaw
      : utcDayKey(Number(r.created_at ?? now))
    this.applyCommit(
      {
        reservationId,
        ipHash,
        cluster,
        opKind,
        nullifiers: [],
        sponsoredLamports: req.outcome === 'failed' ? burnedFeeLamports : sponsoredLamports,
        selfPaying,
        accountingDay,
        recordFailure: req.outcome === 'failed',
      },
      now,
    )
    this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
    this.ephemeralPendingMeta.delete(req.signature)
    return true
  }

  async acquireRefillLock(req: {
    lockKey: string
    leaseId: string
    ttlMs?: number
  }): Promise<boolean> {
    const now = Date.now()
    this.sql.exec('DELETE FROM refill_locks WHERE expires_at <= ?', now)
    const rows = this.sql
      .exec('SELECT lease_id, expires_at FROM refill_locks WHERE lock_key = ?', req.lockKey)
      .toArray()
    const row = rows[0]
    if (row && String(row.lease_id) !== req.leaseId && Number(row.expires_at ?? 0) > now) {
      return false
    }
    const ttlMs = Math.min(Math.max(Math.trunc(req.ttlMs ?? 120_000), 5_000), 300_000)
    this.sql.exec(
      `INSERT INTO refill_locks (lock_key, lease_id, expires_at)
       VALUES (?, ?, ?)
       ON CONFLICT (lock_key) DO UPDATE SET
         lease_id = excluded.lease_id,
         expires_at = excluded.expires_at`,
      req.lockKey,
      req.leaseId,
      now + ttlMs,
    )
    return true
  }

  async releaseRefillLock(req: {
    lockKey: string
    leaseId: string
    graceTtlMs?: number
  }): Promise<void> {
    const graceMs =
      typeof req.graceTtlMs === 'number' && Number.isFinite(req.graceTtlMs) && req.graceTtlMs > 0
        ? Math.min(Math.trunc(req.graceTtlMs), 120_000)
        : 0
    if (graceMs > 0) {
      this.sql.exec(
        'UPDATE refill_locks SET expires_at = ? WHERE lock_key = ? AND lease_id = ?',
        Date.now() + graceMs,
        req.lockKey,
        req.leaseId,
      )
      return
    }
    this.sql.exec(
      'DELETE FROM refill_locks WHERE lock_key = ? AND lease_id = ?',
      req.lockKey,
      req.leaseId,
    )
  }

  /**
   * Atomically acquire a short-TTL per-`(cluster, poolId, laneId)` `OpenPage` lease across all
   * requested lanes (all-or-nothing) so concurrent rollovers cannot race the same
   * `LaneRentVault` balance.
   */
  async acquireOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult> {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return { allowed: true }

    const now = Date.now()
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at <= ?', now)

    for (const laneId of uniqueLanes) {
      const key = `${req.cluster}:${req.poolId}:${laneId}`
      const rows = this.sql
        .exec('SELECT lease_id, expires_at FROM open_page_locks WHERE lane_key = ?', key)
        .toArray()
      const row = rows[0]
      if (row && String(row.lease_id) !== req.leaseId && Number(row.expires_at ?? 0) > now) {
        const remainingMs = Math.max(1_000, Number(row.expires_at) - now)
        return {
          allowed: false,
          busyLaneId: laneId,
          retryAfterSec: Math.min(Math.max(Math.ceil(remainingMs / 1000), 1), 15),
        }
      }
    }

    const rawTtl =
      typeof req.ttlMs === 'number' && Number.isFinite(req.ttlMs)
        ? req.ttlMs
        : OPEN_PAGE_LOCK_TTL_MS
    const ttlMs = Math.min(Math.max(Math.trunc(rawTtl), 1), 60_000)
    const expiresAt = now + ttlMs
    for (const laneId of uniqueLanes) {
      const key = `${req.cluster}:${req.poolId}:${laneId}`
      this.sql.exec(
        `INSERT INTO open_page_locks (lane_key, lease_id, expires_at)
         VALUES (?, ?, ?)
         ON CONFLICT (lane_key) DO UPDATE SET
           lease_id = excluded.lease_id,
           expires_at = excluded.expires_at`,
        key,
        req.leaseId,
        expiresAt,
      )
    }
    return { allowed: true }
  }

  /**
   * Strictly renew an existing active `OpenPage` lease owned by `req.leaseId`.
   * Unlike `acquireOpenPageLock`, fails closed (`allowed: false`) if the lease expired or was
   * released/taken by another request during slow simulation, preventing stale deficit broadcasts.
   */
  async renewOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult> {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return { allowed: true }

    const now = Date.now()
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at <= ?', now)

    for (const laneId of uniqueLanes) {
      const key = `${req.cluster}:${req.poolId}:${laneId}`
      const rows = this.sql
        .exec('SELECT lease_id, expires_at FROM open_page_locks WHERE lane_key = ?', key)
        .toArray()
      const row = rows[0]
      if (!row || String(row.lease_id) !== req.leaseId || Number(row.expires_at ?? 0) <= now) {
        const remainingMs = row && Number(row.expires_at ?? 0) > now ? Number(row.expires_at) - now : 2_000
        return {
          allowed: false,
          busyLaneId: laneId,
          retryAfterSec: Math.min(Math.max(Math.ceil(remainingMs / 1000), 1), 15),
        }
      }
    }

    const rawTtl =
      typeof req.ttlMs === 'number' && Number.isFinite(req.ttlMs)
        ? req.ttlMs
        : OPEN_PAGE_LOCK_TTL_MS
    const ttlMs = Math.min(Math.max(Math.trunc(rawTtl), 1), 60_000)
    const expiresAt = now + ttlMs
    for (const laneId of uniqueLanes) {
      const key = `${req.cluster}:${req.poolId}:${laneId}`
      this.sql.exec(
        'UPDATE open_page_locks SET expires_at = ? WHERE lane_key = ? AND lease_id = ?',
        expiresAt,
        key,
        req.leaseId,
      )
    }
    return { allowed: true }
  }

  async releaseOpenPageLock(req: OpenPageLockReleaseRequest): Promise<void> {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return

    const now = Date.now()
    if (typeof req.graceTtlMs === 'number' && Number.isFinite(req.graceTtlMs) && req.graceTtlMs > 0) {
      const graceMs = Math.min(Math.max(Math.trunc(req.graceTtlMs), 1), 30_000)
      const expiresAt = now + graceMs
      for (const laneId of uniqueLanes) {
        const key = `${req.cluster}:${req.poolId}:${laneId}`
        this.sql.exec(
          'UPDATE open_page_locks SET expires_at = ? WHERE lane_key = ? AND lease_id = ?',
          expiresAt,
          key,
          req.leaseId,
        )
      }
      return
    }

    for (const laneId of uniqueLanes) {
      const key = `${req.cluster}:${req.poolId}:${laneId}`
      this.sql.exec(
        'DELETE FROM open_page_locks WHERE lane_key = ? AND lease_id = ?',
        key,
        req.leaseId,
      )
    }
  }

  async stats(dailyBudgetsSol: Record<Cluster, number>): Promise<GuardStatsResponse> {
    const now = Date.now()
    const day = utcDayKey(now)
    this.prune(now)

    const rows = this.sql
      .exec(
        'SELECT cluster, sponsored_lamports, sponsored_txs, self_paying_txs, total_txs FROM daily_budgets WHERE day = ?',
        day,
      )
      .toArray()

    const mk = (c: Cluster) => {
      const r = rows.find((x) => x.cluster === c)
      const spentSol = Number(r?.sponsored_lamports ?? 0) / 1e9
      const budget = dailyBudgetsSol[c]
      return {
        totalTxs: Number(r?.total_txs ?? 0),
        sponsoredTxs: Number(r?.sponsored_txs ?? 0),
        selfPayingTxs: Number(r?.self_paying_txs ?? 0),
        sponsoredSolSpent: Number(spentSol.toFixed(6)),
        dailyBudgetSol: budget,
        remainingBudgetSol: Number(Math.max(0, budget - spentSol).toFixed(6)),
      }
    }

    const inflightRow = this.sql
      .exec('SELECT COUNT(*) AS cnt FROM inflight_nullifiers WHERE expires_at >= ?', now)
      .one()

    return {
      day,
      clusters: {
        mainnet: mk('mainnet'),
        devnet: mk('devnet'),
      },
      activeInflightNullifiers: Number(inflightRow.cnt ?? 0),
    }
  }
}
