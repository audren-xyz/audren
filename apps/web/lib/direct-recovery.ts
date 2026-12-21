import {
  ixCloseProofBuf,
  ixCloseProofState,
  proofBufPda,
  buildSystemTransferIx,
  type Ed25519Signer,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";

export const DIRECT_BURNER_STORAGE_KEY = "audren_demo_direct_burner_v1";
export const DIRECT_BURNER_BASE_PREFIX = "audren_demo_direct_burner_v2_base:";
export const DIRECT_BURNER_FUND_PREFIX = "audren_demo_direct_burner_v2_fund:";
export const DIRECT_BURNER_CLEAR_PREFIX = "audren_demo_direct_burner_v2_clear:";
export const DIRECT_BURNER_HINT_KEY = "audren_demo_direct_burner_v2_hint";
export const DIRECT_BURNER_LOCK_NAME = "audren_demo_direct_burner_lock_v2";
export const DIRECT_BURNER_COOLDOWN_MS = 90_000;
const CLEAR_TOMBSTONE_TTL_MS = 24 * 60 * 60 * 1000;

export type DirectClusterId = "mainnet-beta" | "devnet";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  readonly length?: number;
  key?(index: number): string | null;
}

export interface PersistedDirectBurner {
  secretHex: string;
  pubkey: string;
  owner: string;
  cluster: DirectClusterId;
  bufferAddress: string;
  bufferNonce?: string;
  proofStateAddress?: string;
  ticketAddress?: string;
  fundingSubmitted: boolean;
  fundingConfirmed: boolean;
  fundingSignature?: string;
  fundingLastValidBlockHeight?: number;
  fundingSubmittedAtMs?: number;
  createdAtMs: number;
  /** Monotonic state revision incremented on every write. */
  revision: number;
}

export interface PendingDirectBurnerState extends PersistedDirectBurner {
  lamports: bigint | null;
  bufferOpen: boolean | null;
  proofStateOpen?: boolean | null;
  ticketOpen: boolean | null;
  cleanupWarning?: string;
}

export type BurnerSnapshotKey = Pick<
  PersistedDirectBurner,
  | "pubkey"
  | "revision"
  | "fundingSubmitted"
  | "fundingConfirmed"
  | "fundingSignature"
  | "fundingLastValidBlockHeight"
  | "bufferAddress"
  | "proofStateAddress"
  | "ticketAddress"
>;

function baseKey(pubkey: string): string {
  return `${DIRECT_BURNER_BASE_PREFIX}${pubkey}`;
}

function fundKey(pubkey: string): string {
  return `${DIRECT_BURNER_FUND_PREFIX}${pubkey}`;
}

function clearKey(pubkey: string): string {
  return `${DIRECT_BURNER_CLEAR_PREFIX}${pubkey}`;
}

/**
 * Exclusive browser Web Locks API serialization (`navigator.locks`) when available, layered on top of
 * per-pubkey `FUND_KEY` / `CLEAR_KEY` separation which guarantees zero recovery-key loss even without `navigator.locks`!
 */
export async function withDirectBurnerLock<T>(fn: () => Promise<T> | T): Promise<T> {
  const nav =
    typeof globalThis !== "undefined" && "navigator" in globalThis
      ? (globalThis as { navigator?: { locks?: { request?: (name: string, opts: { mode: "exclusive" }, cb: () => Promise<unknown> | unknown) => Promise<unknown> } } }).navigator
      : undefined;
  const req = nav?.locks?.request;
  if (typeof req === "function") {
    return (await req.call(nav!.locks, DIRECT_BURNER_LOCK_NAME, { mode: "exclusive" }, () => fn())) as T;
  }
  return fn();
}

function storageSetRetry(storage: StorageLike, key: string, value: string): void {
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      storage.setItem(key, value);
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      if (!/database is locked|SQLITE_BUSY/i.test(msg) || attempt === 7) throw err;
    }
  }
}

function storageRemoveRetry(storage: StorageLike, key: string): void {
  for (let attempt = 0; attempt < 8; attempt++) {
    try {
      storage.removeItem(key);
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      if (!/database is locked|SQLITE_BUSY/i.test(msg) || attempt === 7) throw err;
    }
  }
}

function trackHintPubkey(storage: StorageLike, pubkey: string): void {
  if (typeof storage.key === "function" && typeof storage.length === "number") return;
  try {
    const raw = storage.getItem(DIRECT_BURNER_HINT_KEY);
    const arr = raw ? (JSON.parse(raw) as unknown) : [];
    const list = Array.isArray(arr) ? arr.filter((x): x is string => typeof x === "string") : [];
    if (!list.includes(pubkey)) {
      list.push(pubkey);
      storageSetRetry(storage, DIRECT_BURNER_HINT_KEY, JSON.stringify(list.slice(-16)));
    }
  } catch {
    storageSetRetry(storage, DIRECT_BURNER_HINT_KEY, JSON.stringify([pubkey]));
  }
}

function enumerateKeys(storage: StorageLike): string[] {
  const keys = new Set<string>();
  if (typeof storage.key === "function" && typeof storage.length === "number") {
    // Re-scan once if concurrent key insertion/removal shifted storage.length mid-loop!
    for (let pass = 0; pass < 2; pass++) {
      const startLen: number = storage.length ?? 0;
      for (let i = 0; i < startLen; i++) {
        try {
          const k = storage.key(i);
          if (typeof k === "string") keys.add(k);
        } catch {
          // Ignore concurrent index shift
        }
      }
      if ((storage.length ?? 0) === startLen) break;
    }
    return [...keys];
  }
  // Minimal StorageLike fallback (tests without .length/.key)
  try {
    const raw = storage.getItem(DIRECT_BURNER_HINT_KEY);
    const arr = raw ? (JSON.parse(raw) as unknown) : [];
    if (Array.isArray(arr)) {
      for (const pk of arr) {
        if (typeof pk === "string" && pk.length > 0) {
          if (storage.getItem(fundKey(pk)) !== null) keys.add(fundKey(pk));
          if (storage.getItem(baseKey(pk)) !== null) keys.add(baseKey(pk));
          if (storage.getItem(clearKey(pk)) !== null) keys.add(clearKey(pk));
        }
      }
    }
  } catch {
    // ignore
  }
  if (storage.getItem(DIRECT_BURNER_STORAGE_KEY) !== null) {
    keys.add(DIRECT_BURNER_STORAGE_KEY);
  }
  return [...keys];
}

function parseNormalizedRecord(
  raw: string | null,
  programId: string,
  nowMs: number,
  defaultFundingSubmitted: boolean,
): { record: PersistedDirectBurner; neededTimestampStamp: boolean } | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PersistedDirectBurner> | null;
    if (!parsed?.secretHex || !parsed.pubkey || !parsed.owner) return null;
    const hasValidCreated =
      typeof parsed.createdAtMs === "number" && Number.isFinite(parsed.createdAtMs) && parsed.createdAtMs > 0;
    const hasValidSubmitted =
      typeof parsed.fundingSubmittedAtMs === "number" &&
      Number.isFinite(parsed.fundingSubmittedAtMs) &&
      parsed.fundingSubmittedAtMs > 0;
    const hasValidRevision =
      typeof parsed.revision === "number" && Number.isInteger(parsed.revision) && parsed.revision >= 1;
    const createdAtMs = hasValidCreated ? parsed.createdAtMs! : hasValidSubmitted ? parsed.fundingSubmittedAtMs! : nowMs;
    const revision = hasValidRevision ? parsed.revision! : 1;
    const record: PersistedDirectBurner = {
      secretHex: parsed.secretHex,
      pubkey: parsed.pubkey,
      owner: parsed.owner,
      cluster: parsed.cluster === "devnet" ? "devnet" : "mainnet-beta",
      bufferAddress: parsed.bufferAddress || proofBufPda(programId, parsed.pubkey, BigInt(parsed.bufferNonce ?? "0")).address,
      ...(parsed.bufferNonce ? { bufferNonce: parsed.bufferNonce } : {}),
      ...(parsed.proofStateAddress ? { proofStateAddress: parsed.proofStateAddress } : {}),
      ...(parsed.ticketAddress ? { ticketAddress: parsed.ticketAddress } : {}),
      fundingSubmitted: parsed.fundingSubmitted ?? defaultFundingSubmitted,
      fundingConfirmed: parsed.fundingConfirmed ?? false,
      ...(parsed.fundingSignature ? { fundingSignature: parsed.fundingSignature } : {}),
      ...(typeof parsed.fundingLastValidBlockHeight === "number" &&
      Number.isFinite(parsed.fundingLastValidBlockHeight) &&
      parsed.fundingLastValidBlockHeight > 0
        ? { fundingLastValidBlockHeight: parsed.fundingLastValidBlockHeight }
        : {}),
      ...(hasValidSubmitted ? { fundingSubmittedAtMs: parsed.fundingSubmittedAtMs } : {}),
      createdAtMs,
      revision,
    };
    return { record, neededTimestampStamp: !hasValidCreated && !hasValidSubmitted };
  } catch {
    return null;
  }
}

function loadRecordForPubkey(
  storage: StorageLike,
  pubkey: string,
  programId: string,
  nowMs: number,
): PersistedDirectBurner | null {
  // INVARIANT: FUND_KEY ALWAYS takes precedence over BASE_KEY and is 100% IMMUNE to CLEAR_KEY!
  const fundParsed = parseNormalizedRecord(storage.getItem(fundKey(pubkey)), programId, nowMs, true);
  if (fundParsed) return fundParsed.record;

  if (storage.getItem(clearKey(pubkey)) !== null) {
    return null;
  }
  const baseParsed = parseNormalizedRecord(storage.getItem(baseKey(pubkey)), programId, nowMs, false);
  if (baseParsed) return baseParsed.record;

  const legacyParsed = parseNormalizedRecord(storage.getItem(DIRECT_BURNER_STORAGE_KEY), programId, nowMs, true);
  if (legacyParsed && legacyParsed.record.pubkey === pubkey) {
    if (legacyParsed.neededTimestampStamp) {
      try {
        storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(legacyParsed.record));
      } catch {
        // Ignore quota errors on opportunistic legacy timestamp stamping so reads never throw!
      }
    }
    return legacyParsed.record;
  }
  return null;
}

/**
 * Enumerates all active Direct Self-Pay recovery sessions in storage.
 * Funded records (`FUND_KEY`) ALWAYS win over unsigned records (`BASE_KEY`) and are IMMUNE to `CLEAR_KEY`.
 */
export function listActiveDirectBurners(
  storage: StorageLike | null | undefined,
  programId: string,
  nowMs = Date.now(),
  opts?: { readOnly?: boolean },
): PersistedDirectBurner[] {
  if (!storage) return [];
  const allKeys = enumerateKeys(storage);
  const byPubkey = new Map<string, PersistedDirectBurner>();

  // 1. Funded records FIRST (highest priority, immune to CLEAR_KEY!)
  for (const k of allKeys) {
    if (!k.startsWith(DIRECT_BURNER_FUND_PREFIX)) continue;
    const parsed = parseNormalizedRecord(storage.getItem(k), programId, nowMs, true);
    if (parsed) {
      byPubkey.set(parsed.record.pubkey, parsed.record);
    }
  }

  // 2. Uncleared unsigned base records
  for (const k of allKeys) {
    if (!k.startsWith(DIRECT_BURNER_BASE_PREFIX)) continue;
    const pk = k.slice(DIRECT_BURNER_BASE_PREFIX.length);
    if (byPubkey.has(pk)) continue;
    if (storage.getItem(clearKey(pk)) !== null) continue;
    const parsed = parseNormalizedRecord(storage.getItem(k), programId, nowMs, false);
    if (parsed) {
      byPubkey.set(parsed.record.pubkey, parsed.record);
    }
  }

  // 3. Legacy single-key v1 entry (backward compatibility & immediate timestamp stamp!)
  const legacyRaw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (legacyRaw !== null) {
    const legacyParsed = parseNormalizedRecord(legacyRaw, programId, nowMs, true);
    if (legacyParsed) {
      const pk = legacyParsed.record.pubkey;
      const cleared = !legacyParsed.record.fundingSubmitted && storage.getItem(clearKey(pk)) !== null;
      if (!cleared && !byPubkey.has(pk)) {
        if (legacyParsed.neededTimestampStamp && !opts?.readOnly) {
          try {
            storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(legacyParsed.record));
          } catch {
            // Ignore quota errors on opportunistic legacy timestamp stamping so reads never throw!
          }
        }
        byPubkey.set(pk, legacyParsed.record);
      }
    }
  }

  // 4. Opportunistic GC of expired CLEAR tombstones (> 24h old) ONLY when no base/fund key exists
  if (!opts?.readOnly) {
    for (const k of allKeys) {
      if (!k.startsWith(DIRECT_BURNER_CLEAR_PREFIX)) continue;
      const pk = k.slice(DIRECT_BURNER_CLEAR_PREFIX.length);
      if (byPubkey.has(pk) || storage.getItem(fundKey(pk)) !== null || storage.getItem(baseKey(pk)) !== null) {
        continue;
      }
      try {
        const parsed = JSON.parse(storage.getItem(k) ?? "") as { clearedAtMs?: number };
        if (typeof parsed?.clearedAtMs === "number" && nowMs - parsed.clearedAtMs > CLEAR_TOMBSTONE_TTL_MS) {
          storage.removeItem(k);
        }
      } catch {
        // Leave intact
      }
    }
  }

  // Prefer funded sessions first, then most recently created
  return [...byPubkey.values()].sort((a, b) => {
    if (a.fundingSubmitted !== b.fundingSubmitted) return a.fundingSubmitted ? -1 : 1;
    if (a.createdAtMs !== b.createdAtMs) return b.createdAtMs - a.createdAtMs;
    return a.pubkey.localeCompare(b.pubkey);
  });
}

const ANCHORED_USER_REJECTION_RE =
  /^(?:wallet(?:sign|send)?transactionerror:\s*)?(?:user\s+(?:has\s+)?(?:rejected|denied|cancell?ed)(?:\s+the\s+request|\s+transaction(?:\s+signature)?)?|transaction\s+(?:was\s+)?(?:rejected|denied|cancell?ed)\s+by\s+(?:the\s+)?user)\.?$/i;

/**
 * Matches ONLY explicit, unambiguous wallet-prompt user cancellation errors.
 * NEVER call this on RPC broadcast (`sendRawTransaction`) or confirmation (`confirmTransaction`) errors —
 * ONLY call it inside the immediate `catch` around `signAndSendTransaction` BEFORE any signature is returned!
 *
 * Uses a strict allowlist (anchored whole-message match, and for `code === 4001` requires an empty message
 * OR an anchored user-rejection match) so ANY compound/ambiguous provider message ALWAYS returns `false`
 * and fails safe (retaining the recovery key for on-chain verification/reclaim).
 */
export function isWalletPromptUserRejection(err: unknown): boolean {
  if (err === null || typeof err !== "object") return false;
  let msg = "";
  if ("message" in err) {
    const raw = (err as { message?: unknown }).message;
    if (raw !== undefined) {
      // Fail safe on malformed non-string provider `message` (object/array/number/null) on BOTH Error instances and plain objects!
      if (typeof raw !== "string") return false;
      msg = raw.trim();
    }
  }
  if ("code" in err && (err as { code?: unknown }).code === 4001) {
    return msg.length === 0 || ANCHORED_USER_REJECTION_RE.test(msg);
  }
  return ANCHORED_USER_REJECTION_RE.test(msg);
}

/**
 * Exact full-state comparison across pubkey, revision, funding submission/signature/blockheight,
 * and open account addresses.
 */
export function sameBurnerSnapshot(a: BurnerSnapshotKey, b: BurnerSnapshotKey): boolean {
  return (
    a.pubkey === b.pubkey &&
    a.revision === b.revision &&
    a.fundingSubmitted === b.fundingSubmitted &&
    a.fundingConfirmed === b.fundingConfirmed &&
    (a.fundingSignature ?? "") === (b.fundingSignature ?? "") &&
    (a.fundingLastValidBlockHeight ?? 0) === (b.fundingLastValidBlockHeight ?? 0) &&
    (a.bufferAddress ?? "") === (b.bufferAddress ?? "") &&
    (a.proofStateAddress ?? "") === (b.proofStateAddress ?? "") &&
    (a.ticketAddress ?? "") === (b.ticketAddress ?? "")
  );
}

/**
 * Loads the highest-priority active Direct Self-Pay recovery session from storage.
 * If a legacy untimestamped v1 entry has neither `fundingSubmittedAtMs` nor `createdAtMs`,
 * stamps `createdAtMs = nowMs` (and `revision = 1`) and persists it immediately so it ALWAYS receives a full 90-second cooldown!
 */
export function loadNormalizedDirectBurner(
  storage: StorageLike | null | undefined,
  programId: string,
  nowMs = Date.now(),
  opts?: { readOnly?: boolean },
): PersistedDirectBurner | null {
  const active = listActiveDirectBurners(storage, programId, nowMs, opts);
  return active[0] ?? null;
}

/**
 * Creates a brand-new per-pubkey Direct Self-Pay unsigned session record (`BASE_KEY(pubkey)`).
 * Refuses to start a new session if ANY unrecovered session already exists.
 */
export function createDirectBurnerRecord(
  storage: StorageLike | null | undefined,
  record: Omit<PersistedDirectBurner, "revision">,
  programId: string,
  nowMs = Date.now(),
): { ok: true; saved: PersistedDirectBurner } | { ok: false; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, existing: null };
  const existing = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (existing) {
    return { ok: false, existing };
  }
  const saved: PersistedDirectBurner = {
    ...record,
    fundingSubmitted: false,
    fundingConfirmed: false,
    revision: 1,
  };
  storageSetRetry(storage, baseKey(saved.pubkey), JSON.stringify(saved));
  trackHintPubkey(storage, saved.pubkey);
  return { ok: true, saved };
}

/**
 * Pre-broadcast recovery transition: MUST be called STRICTLY BEFORE `sendRawTransaction`
 * or `signAndSendTransaction`!
 *
 * Zero-key-loss invariants:
 * 1. In browsers with Web Locks (`navigator.locks`), `withDirectBurnerLock` enforces exclusive cross-tab serialization.
 * 2. Even without Web Locks (e.g., concurrent Node processes or multi-process browser storage), funding writes the
 *    self-contained recovery record to `FUND_KEY(pk)` FIRST and then checks `CLEAR_KEY(pk)`, while unsigned clears
 *    write `CLEAR_KEY(pk)` FIRST and NEVER delete `FUND_KEY(pk)`. Because `listActiveDirectBurners` always prioritizes
 *    `FUND_KEY(pk)` over `CLEAR_KEY(pk)`, any broadcast transaction retains its full recovery key on disk.
 */
export function advanceDirectBurnerPreBroadcast(
  storage: StorageLike | null | undefined,
  expected: BurnerSnapshotKey,
  patch: Pick<PersistedDirectBurner, "fundingSubmitted" | "fundingSubmittedAtMs" | "fundingLastValidBlockHeight">,
  programId: string,
  nowMs = Date.now(),
):
  | { ok: true; saved: PersistedDirectBurner }
  | { ok: false; reason: "cleared_by_other_tab" | "replaced_by_other_tab" | "revision_mismatch"; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, reason: "cleared_by_other_tab", existing: null };
  const pk = expected.pubkey;

  // Fast pre-check: already cleared or replaced by another pubkey
  if (storage.getItem(clearKey(pk)) !== null) {
    return { ok: false, reason: "cleared_by_other_tab", existing: loadNormalizedDirectBurner(storage, programId, nowMs) };
  }
  const otherActive = listActiveDirectBurners(storage, programId, nowMs).find((r) => r.pubkey !== pk) ?? null;
  if (otherActive) {
    return { ok: false, reason: "replaced_by_other_tab", existing: otherActive };
  }
  const cur = loadRecordForPubkey(storage, pk, programId, nowMs);
  if (!cur) {
    return { ok: false, reason: "cleared_by_other_tab", existing: loadNormalizedDirectBurner(storage, programId, nowMs) };
  }
  if (!sameBurnerSnapshot(cur, expected)) {
    return { ok: false, reason: "revision_mismatch", existing: cur };
  }

  const saved: PersistedDirectBurner = {
    ...cur,
    fundingSubmitted: true,
    fundingSubmittedAtMs: patch.fundingSubmittedAtMs ?? cur.fundingSubmittedAtMs ?? nowMs,
    ...(typeof patch.fundingLastValidBlockHeight === "number" &&
    Number.isFinite(patch.fundingLastValidBlockHeight) &&
    patch.fundingLastValidBlockHeight > 0
      ? { fundingLastValidBlockHeight: patch.fundingLastValidBlockHeight }
      : {}),
    revision: cur.revision + 1,
  };

  // STEP 1 (WRITE): publish self-contained recovery record to FUND_KEY(pk) FIRST!
  storageSetRetry(storage, fundKey(pk), JSON.stringify(saved));
  trackHintPubkey(storage, pk);

  // STEP 2 (READ): verify CLEAR_KEY(pk) was NOT written concurrently!
  if (storage.getItem(clearKey(pk)) !== null) {
    // Concurrent clear wrote CLEAR_KEY(pk): ABORT STRICTLY BEFORE BROADCAST (0 SOL sent!).
    // Cleaning up our own unbroadcast FUND_KEY & BASE_KEY is safe because only this tab owns pk's unsigned funding tx.
    storageRemoveRetry(storage, fundKey(pk));
    storageRemoveRetry(storage, baseKey(pk));
    return {
      ok: false,
      reason: "cleared_by_other_tab",
      existing: loadNormalizedDirectBurner(storage, programId, nowMs),
    };
  }

  return { ok: true, saved };
}

/**
 * Monotonic post-broadcast state merge (`onSignature`, `fundingConfirmed`, `onBufferAllocated`, `onTicketMinted`).
 * Writes strictly to `FUND_KEY(record.pubkey)`, NEVER clobbers any other pubkey `B`, and always bumps `revision`.
 */
export function mergeDirectBurnerPostBroadcast(
  storage: StorageLike | null | undefined,
  record: PersistedDirectBurner,
  programId: string,
  nowMs = Date.now(),
): { ok: true; saved: PersistedDirectBurner } | { ok: false; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, existing: null };
  const pk = record.pubkey;
  const cur = loadRecordForPubkey(storage, pk, programId, nowMs);
  const nextRevision = Math.max(cur?.revision ?? 0, record.revision) + 1;
  const saved: PersistedDirectBurner = {
    secretHex: record.secretHex,
    pubkey: pk,
    owner: record.owner,
    cluster: record.cluster,
    bufferAddress: record.bufferAddress || cur?.bufferAddress || proofBufPda(programId, pk, BigInt(record.bufferNonce ?? cur?.bufferNonce ?? "0")).address,
    ...(record.bufferNonce || cur?.bufferNonce ? { bufferNonce: record.bufferNonce || cur?.bufferNonce } : {}),
    ...(record.proofStateAddress || cur?.proofStateAddress ? { proofStateAddress: record.proofStateAddress || cur?.proofStateAddress } : {}),
    ...(record.ticketAddress || cur?.ticketAddress ? { ticketAddress: record.ticketAddress || cur?.ticketAddress } : {}),
    fundingSubmitted: true,
    fundingConfirmed: Boolean(cur?.fundingConfirmed || record.fundingConfirmed),
    ...(record.fundingSignature || cur?.fundingSignature
      ? { fundingSignature: record.fundingSignature || cur?.fundingSignature }
      : {}),
    ...(typeof (record.fundingLastValidBlockHeight ?? cur?.fundingLastValidBlockHeight) === "number"
      ? { fundingLastValidBlockHeight: record.fundingLastValidBlockHeight ?? cur?.fundingLastValidBlockHeight }
      : {}),
    ...(typeof (record.fundingSubmittedAtMs ?? cur?.fundingSubmittedAtMs) === "number"
      ? { fundingSubmittedAtMs: record.fundingSubmittedAtMs ?? cur?.fundingSubmittedAtMs }
      : {}),
    createdAtMs: cur ? Math.min(cur.createdAtMs, record.createdAtMs) : record.createdAtMs,
    revision: nextRevision,
  };
  storageSetRetry(storage, fundKey(pk), JSON.stringify(saved));
  trackHintPubkey(storage, pk);
  return { ok: true, saved };
}

/**
 * Disjoint-key compare-and-delete:
 * - For UNSIGNED snapshots (`expected.fundingSubmitted === false`), executes disjoint-key write/read ordering:
 *   writes `CLEAR_KEY(pk)` FIRST, then checks `FUND_KEY(pk)`. NEVER touches or removes `FUND_KEY(pk)`!
 *   If `FUND_KEY(pk)` exists, returns `{ removed: false, replacement: fundRecord }`.
 * - For FUNDED snapshots (`expected.fundingSubmitted === true`), verifies full snapshot identity on `FUND_KEY(pk)`
 *   before removing `FUND_KEY(pk)`, `BASE_KEY(pk)`, `CLEAR_KEY(pk)` (and matching legacy v1 key if present).
 */
export function removeDirectBurnerIfMatches(
  storage: StorageLike | null | undefined,
  expected: BurnerSnapshotKey,
  programId: string,
  nowMs = Date.now(),
): { removed: boolean; replacement: PersistedDirectBurner | null } {
  if (!storage) return { removed: false, replacement: null };
  const pk = expected.pubkey;

  if (!expected.fundingSubmitted) {
    // STEP 1 (WRITE): tombstone unsigned session pk FIRST!
    storageSetRetry(storage, clearKey(pk), JSON.stringify({ clearedAtMs: nowMs }));
    trackHintPubkey(storage, pk);

    // STEP 2 (READ): check if funding tab ALREADY published FUND_KEY(pk)!
    const fundParsed = parseNormalizedRecord(storage.getItem(fundKey(pk)), programId, nowMs, true);
    if (fundParsed) {
      // NEVER delete FUND_KEY(pk)! Keep CLEAR_KEY(pk) so if Tab 1 has not yet checked CLEAR_KEY(pk) it aborts; if Tab 1 already broadcast,
      // loadNormalizedDirectBurner ALWAYS prioritizes FUND_KEY(pk) over CLEAR_KEY(pk)!
      return { removed: false, replacement: fundParsed.record };
    }

    // Check BASE_KEY(pk) / legacy v1 snapshot before removing unsigned base record
    const baseParsed = parseNormalizedRecord(storage.getItem(baseKey(pk)), programId, nowMs, false);
    if (baseParsed && !sameBurnerSnapshot(baseParsed.record, expected)) {
      return { removed: false, replacement: baseParsed.record };
    }
    storageRemoveRetry(storage, baseKey(pk));

    const legacyParsed = parseNormalizedRecord(storage.getItem(DIRECT_BURNER_STORAGE_KEY), programId, nowMs, true);
    if (legacyParsed && legacyParsed.record.pubkey === pk && sameBurnerSnapshot(legacyParsed.record, expected)) {
      storageRemoveRetry(storage, DIRECT_BURNER_STORAGE_KEY);
    }

    const other = loadNormalizedDirectBurner(storage, programId, nowMs);
    if (other && other.pubkey !== pk) {
      return { removed: false, replacement: other };
    }
    return { removed: true, replacement: null };
  }

  // Funded entry removal (only after confirmed sweep, explicit combined-wallet prompt rejection, or post-expiry empty verification)
  const fundParsed = parseNormalizedRecord(storage.getItem(fundKey(pk)), programId, nowMs, true);
  if (fundParsed) {
    if (!sameBurnerSnapshot(fundParsed.record, expected)) {
      return { removed: false, replacement: fundParsed.record };
    }
    storageRemoveRetry(storage, fundKey(pk));
    storageRemoveRetry(storage, baseKey(pk));
    storageRemoveRetry(storage, clearKey(pk));
    const legacyParsed = parseNormalizedRecord(storage.getItem(DIRECT_BURNER_STORAGE_KEY), programId, nowMs, true);
    if (legacyParsed && legacyParsed.record.pubkey === pk && sameBurnerSnapshot(legacyParsed.record, expected)) {
      storageRemoveRetry(storage, DIRECT_BURNER_STORAGE_KEY);
    }
  } else {
    const legacyRaw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
    if (legacyRaw !== null) {
      const legacyParsed = parseNormalizedRecord(legacyRaw, programId, nowMs, true);
      if (!legacyParsed) {
        return { removed: false, replacement: null };
      }
      if (!sameBurnerSnapshot(legacyParsed.record, expected)) {
        return { removed: false, replacement: legacyParsed.record };
      }
      storageRemoveRetry(storage, DIRECT_BURNER_STORAGE_KEY);
    }
    storageRemoveRetry(storage, baseKey(pk));
    storageRemoveRetry(storage, clearKey(pk));
  }

  const other = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (other && other.pubkey !== pk) {
    return { removed: false, replacement: other };
  }
  return { removed: true, replacement: null };
}

/** How long after a session's last recorded step a background check leaves its record alone. */
export const DIRECT_BURNER_QUIET_MS = 300_000;

/**
 * Whether a background check may delete a session's record (and with it the temporary signer's key).
 *
 * Only when funding was confirmed and a live read shows at most 5,000 lamports and no open proof
 * buffer, proof state or ticket. A single read from a node that lags behind shows exactly that for a
 * session that is being used right now, so the record is also left alone while a payment is running in
 * this tab and for `DIRECT_BURNER_QUIET_MS` after the session's last recorded step (which covers a
 * payment running in another tab).
 */
export function canAutoClearOnSync(
  entry: Pick<PersistedDirectBurner, "fundingConfirmed" | "fundingSubmittedAtMs" | "createdAtMs">,
  live: { lamports: bigint | null; bufferOpen: boolean | null; proofStateOpen?: boolean | null; ticketOpen: boolean | null },
  activity: { flowRunning: boolean; nowMs: number },
): boolean {
  if (activity.flowRunning) return false;
  const lastStepMs = Math.max(
    typeof entry.createdAtMs === "number" && Number.isFinite(entry.createdAtMs) ? entry.createdAtMs : 0,
    typeof entry.fundingSubmittedAtMs === "number" && Number.isFinite(entry.fundingSubmittedAtMs) ? entry.fundingSubmittedAtMs : 0,
  );
  if (lastStepMs <= 0 || activity.nowMs - lastStepMs < DIRECT_BURNER_QUIET_MS) return false;
  return (
    entry.fundingConfirmed === true &&
    live.lamports !== null &&
    live.lamports <= 5_000n &&
    live.bufferOpen === false &&
    (live.proofStateOpen === undefined || live.proofStateOpen === false) &&
    live.ticketOpen === false
  );
}

/**
 * Returns remaining milliseconds before an unconfirmed Direct Self-Pay recovery entry may be cleared.
 */
export function remainingUnconfirmedCooldownMs(
  entry: Pick<PersistedDirectBurner, "fundingConfirmed" | "fundingSubmittedAtMs" | "createdAtMs">,
  nowMs = Date.now(),
): number {
  if (entry.fundingConfirmed) return 0;
  const refMs =
    typeof entry.fundingSubmittedAtMs === "number" &&
    Number.isFinite(entry.fundingSubmittedAtMs) &&
    entry.fundingSubmittedAtMs > 0
      ? entry.fundingSubmittedAtMs
      : typeof entry.createdAtMs === "number" && Number.isFinite(entry.createdAtMs) && entry.createdAtMs > 0
        ? entry.createdAtMs
        : nowMs;
  const elapsed = nowMs - refMs;
  return elapsed >= DIRECT_BURNER_COOLDOWN_MS ? 0 : DIRECT_BURNER_COOLDOWN_MS - elapsed;
}

export type ClearEmptyOutcome =
  | { status: "cleared" }
  | { status: "replaced_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "updated_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "blockhash_still_valid"; blocksRemaining: number }
  | { status: "cooldown_active"; waitSeconds: number }
  | { status: "still_has_funds"; snapshot: PersistedDirectBurner; lamports: bigint; bufferOpen: boolean; ticketOpen: boolean }
  | { status: "rpc_error"; message: string };

/**
 * Safely clears an empty Direct Self-Pay entry:
 * 1. Reads the latest persisted snapshot BEFORE RPC (re-checking funding & expiry against the latest revision!).
 * 2. Enforces on-chain `fundingLastValidBlockHeight` expiry (when present) or conservative 90s wall-clock cooldown.
 * 3. Performs a fresh live RPC check of balance, buffer, and ticket.
 * 4. Executes the disjoint-key write/read delete under `withDirectBurnerLock` AFTER RPC so neither a different pubkey `B`
 *    NOR a concurrent same-pubkey funding write (`advanceDirectBurnerPreBroadcast`) can EVER lose a funded key!
 */
export async function safelyClearEmptyDirectBurner(params: {
  entry: PersistedDirectBurner;
  storage: StorageLike | null | undefined;
  programId: string;
  /** Receives the freshly-loaded persisted snapshot so RPC always checks the latest bufferAddress, proofStateAddress & ticketAddress! */
  checkLive: (snapshot: PersistedDirectBurner) => Promise<{ lamports: bigint; bufferOpen: boolean; proofStateOpen?: boolean; ticketOpen: boolean }>;
  getBlockHeight?: () => Promise<number>;
  nowMs?: number;
}): Promise<ClearEmptyOutcome> {
  const nowMs = params.nowMs ?? Date.now();
  const currentInStorage = await withDirectBurnerLock(() => {
    const enumerated = loadNormalizedDirectBurner(params.storage, params.programId, nowMs);
    if (enumerated) return enumerated;
    // Direct-key fallback prevents a transient empty return if key enumeration shifted concurrently
    return params.storage ? loadRecordForPubkey(params.storage, params.entry.pubkey, params.programId, nowMs) : null;
  });
  if (!currentInStorage) {
    return { status: "cleared" };
  }
  if (currentInStorage.pubkey !== params.entry.pubkey) {
    return { status: "replaced_by_other_tab", replacement: currentInStorage };
  }
  const snapshot = currentInStorage;
  if (!snapshot.fundingConfirmed) {
    const lvbh = snapshot.fundingLastValidBlockHeight;
    if (typeof lvbh === "number" && Number.isFinite(lvbh) && lvbh > 0 && params.getBlockHeight) {
      let curHeight: number;
      try {
        curHeight = await params.getBlockHeight();
      } catch (err) {
        return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
      }
      if (curHeight <= lvbh) {
        return { status: "blockhash_still_valid", blocksRemaining: Math.max(1, lvbh - curHeight + 1) };
      }
    } else {
      const waitMs = remainingUnconfirmedCooldownMs(snapshot, nowMs);
      if (waitMs > 0) {
        return { status: "cooldown_active", waitSeconds: Math.max(1, Math.ceil(waitMs / 1000)) };
      }
    }
  }
  let live: { lamports: bigint; bufferOpen: boolean; proofStateOpen?: boolean; ticketOpen: boolean };
  try {
    live = await params.checkLive(snapshot);
  } catch (err) {
    return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
  }
  if (live.lamports > 5_000n || live.bufferOpen || Boolean(live.proofStateOpen) || live.ticketOpen) {
    return {
      status: "still_has_funds",
      snapshot,
      lamports: live.lamports,
      bufferOpen: live.bufferOpen || Boolean(live.proofStateOpen),
      ticketOpen: live.ticketOpen,
    };
  }
  let cas: { removed: boolean; replacement: PersistedDirectBurner | null };
  try {
    cas = await withDirectBurnerLock(() =>
      removeDirectBurnerIfMatches(params.storage, snapshot, params.programId, nowMs),
    );
  } catch (err) {
    return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
  }
  if (!cas.removed && cas.replacement) {
    if (cas.replacement.pubkey !== snapshot.pubkey) {
      return { status: "replaced_by_other_tab", replacement: cas.replacement };
    }
    return { status: "updated_by_other_tab", replacement: cas.replacement };
  }
  return { status: "cleared" };
}

export async function reclaimDirectBurnerOnChain(params: {
  rpc: SolanaRpcClient;
  burnerSigner: Ed25519Signer;
  dst: string;
  bufferAddress: string;
  bufferNonce?: string | bigint;
  proofStateAddress?: string;
  ticketAddress?: string;
  programId: string;
}): Promise<{
  sweptLamports: bigint;
  closedBuffer: boolean;
  closedProofState: boolean;
  closedTicket: boolean;
  remainingLamports: bigint;
  bufferOpen: boolean;
  proofStateOpen: boolean;
  ticketOpen: boolean;
}> {
  const { rpc, burnerSigner, dst, bufferAddress, bufferNonce, proofStateAddress, ticketAddress, programId: pid } = params;
  let closedBuffer = false;
  let closedProofState = false;
  const closedTicket = false;
  let sweptLamports = 0n;

  if (proofStateAddress) {
    const pstateInfo = await rpc.getAccountInfo(proofStateAddress, "confirmed");
    if (pstateInfo !== null && pstateInfo.owner === pid) {
      const preBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
      if (preBal < 6_000n) {
        throw new Error(
          `Temporary session key ${burnerSigner.publicKey} has 0 SOL to pay the ~0.00001 SOL transaction fee needed to close its open ProofState (~0.032 SOL refundable rent). Send 0.001 SOL to ${burnerSigner.publicKey}, then click "Recover SOL & close buffer" to reclaim the full balance.`,
        );
      }
      await rpc.sendAndConfirmV1({
        feePayer: burnerSigner,
        instructions: [ixCloseProofState({ payer: burnerSigner.publicKey, proofState: proofStateAddress, programId: pid })],
        config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
      });
      closedProofState = true;
    }
  }

  const bufInfo = await rpc.getAccountInfo(bufferAddress, "confirmed");
  if (bufInfo !== null && bufInfo.owner === pid) {
    const preBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
    if (preBal < 6_000n) {
      throw new Error(
        `Temporary session key ${burnerSigner.publicKey} has 0 SOL to pay the ~0.00001 SOL transaction fee needed to close its open proof buffer (~0.04 SOL refundable rent). Send 0.001 SOL to ${burnerSigner.publicKey}, then click "Recover SOL & close buffer" to reclaim the full balance.`,
      );
    }
    const nonce = typeof bufferNonce === "bigint" ? bufferNonce : BigInt(bufferNonce ?? "0");
    await rpc.sendAndConfirmV1({
      feePayer: burnerSigner,
      instructions: [ixCloseProofBuf({ authority: burnerSigner.publicKey, nonce, programId: pid })],
      config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
    });
    closedBuffer = true;
  }

  const rem = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
  if (rem > 5_000n) {
    await rpc.sendAndConfirmLegacy({
      feePayer: burnerSigner,
      instructions: [
        buildSystemTransferIx({ from: burnerSigner.publicKey, to: dst, lamports: rem - 5_000n }),
      ],
    });
    sweptLamports = rem - 5_000n;
  }

  const [afterBuf, afterPstate, afterTkt, afterBal] = await Promise.all([
    rpc.getAccountInfo(bufferAddress, "confirmed"),
    proofStateAddress ? rpc.getAccountInfo(proofStateAddress, "confirmed") : Promise.resolve(null),
    ticketAddress ? rpc.getAccountInfo(ticketAddress, "confirmed") : Promise.resolve(null),
    rpc.getBalance(burnerSigner.publicKey, "confirmed"),
  ]);
  return {
    sweptLamports,
    closedBuffer,
    closedProofState,
    closedTicket,
    remainingLamports: afterBal,
    bufferOpen: afterBuf !== null,
    proofStateOpen: afterPstate !== null,
    ticketOpen: afterTkt !== null,
  };
}
