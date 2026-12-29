import {
  ixCloseProofBuf,
  ixCloseProofState,
  proofBufPda,
  buildSystemTransferIx,
  formatTokenAmount,
  type Ed25519Signer,
  type RichAccountInfo,
  type SolanaInstruction,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";
import { runExclusive } from "./named-lock";

const DIRECT_BURNER_BASE_PREFIX = "audren_demo_direct_burner_v2_base:";
export const DIRECT_BURNER_FUND_PREFIX = "audren_demo_direct_burner_v2_fund:";
export const DIRECT_BURNER_CLEAR_PREFIX = "audren_demo_direct_burner_v2_clear:";
/** Keys of funded sessions the wallet no longer shows. See `keepBurnerKey`. */
const DIRECT_BURNER_KEPT_PREFIX = "audren_demo_direct_burner_v2_kept:";
const DIRECT_BURNER_HINT_KEY = "audren_demo_direct_burner_v2_hint";
/** Lock that every change to a self-pay signer's records is made under. */
export const DIRECT_BURNER_LOCK_NAME = "audren_demo_direct_burner_lock_v2";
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
  fundingSubmitted: boolean;
  /** Slot in which Solana confirmed the funding transaction; unset until this wallet saw that. */
  fundedSlot?: number;
  fundingSignature?: string;
  fundingLastValidBlockHeight?: number;
  fundingSubmittedAtMs?: number;
  createdAtMs: number;
  /** Monotonic state revision incremented on every write. */
  revision: number;
}

/** What a session's key and its temporary proof accounts hold. */
export interface BurnerHoldings {
  lamports: bigint;
  buffer: RichAccountInfo | null;
  proofState: RichAccountInfo | null;
}

/** A session the wallet offers to recover; `held` is null while its balance is not known. */
export interface PendingDirectBurnerState extends PersistedDirectBurner {
  held: BurnerHoldings | null;
}

type BurnerSnapshotKey = Pick<
  PersistedDirectBurner,
  | "pubkey"
  | "revision"
  | "fundingSubmitted"
  | "fundedSlot"
  | "fundingSignature"
  | "fundingLastValidBlockHeight"
  | "bufferAddress"
  | "proofStateAddress"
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

function keptKey(pubkey: string): string {
  return `${DIRECT_BURNER_KEPT_PREFIX}${pubkey}`;
}

/**
 * Runs `fn` alone among all changes to these records. The records stay safe without it too: funding and
 * clearing a signer write separate keys, so neither can erase the other's.
 */
export function withDirectBurnerLock<T>(fn: () => T | Promise<T>): Promise<T> {
  return runExclusive(DIRECT_BURNER_LOCK_NAME, fn);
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
          if (storage.getItem(keptKey(pk)) !== null) keys.add(keptKey(pk));
        }
      }
    }
  } catch {
    // ignore
  }
  return [...keys];
}

function parseNormalizedRecord(
  raw: string | null,
  programId: string,
  nowMs: number,
  defaultFundingSubmitted: boolean,
): { record: PersistedDirectBurner } | null {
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
      fundingSubmitted: parsed.fundingSubmitted ?? defaultFundingSubmitted,
      ...(Number.isSafeInteger(parsed.fundedSlot) && parsed.fundedSlot! >= 0 ? { fundedSlot: parsed.fundedSlot } : {}),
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
    return { record };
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
  return baseParsed ? baseParsed.record : null;
}

/**
 * Enumerates all active Direct Self-Pay recovery sessions in storage.
 * Funded records (`FUND_KEY`) ALWAYS win over unsigned records (`BASE_KEY`) and are IMMUNE to `CLEAR_KEY`.
 */
function listActiveDirectBurners(
  storage: StorageLike | null | undefined,
  programId: string,
  nowMs = Date.now(),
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

  // 3. Opportunistic GC of expired CLEAR tombstones (> 24h old) ONLY when no base/fund key exists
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
function sameBurnerSnapshot(a: BurnerSnapshotKey, b: BurnerSnapshotKey): boolean {
  return (
    a.pubkey === b.pubkey &&
    a.revision === b.revision &&
    a.fundingSubmitted === b.fundingSubmitted &&
    a.fundedSlot === b.fundedSlot &&
    (a.fundingSignature ?? "") === (b.fundingSignature ?? "") &&
    (a.fundingLastValidBlockHeight ?? 0) === (b.fundingLastValidBlockHeight ?? 0) &&
    (a.bufferAddress ?? "") === (b.bufferAddress ?? "") &&
    (a.proofStateAddress ?? "") === (b.proofStateAddress ?? "")
  );
}

/**
 * Loads the highest-priority active Direct Self-Pay recovery session from storage.
 */
export function loadNormalizedDirectBurner(
  storage: StorageLike | null | undefined,
  programId: string,
  nowMs = Date.now(),
): PersistedDirectBurner | null {
  return listActiveDirectBurners(storage, programId, nowMs)[0] ?? null;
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
 * 1. In browsers with Web Locks (`navigator.locks`), `DIRECT_BURNER_LOCK_NAME` serializes every change across tabs.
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
 * Records what is known once the funding transaction was handed over (its signature, that it confirmed).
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
    fundingSubmitted: true,
    ...((record.fundedSlot ?? cur?.fundedSlot) !== undefined ? { fundedSlot: record.fundedSlot ?? cur?.fundedSlot } : {}),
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
 * Puts a funded session's record aside before it stops being shown. No seed or backup can derive this key, and
 * "it is empty" is only ever what one RPC provider said, so the wallet keeps the key instead of trusting that:
 * `reviveKeptDirectBurner` looks at it again later. Throws when the copy cannot be stored; the record then stays.
 */
function keepBurnerKey(storage: StorageLike, record: PersistedDirectBurner): void {
  const value = JSON.stringify(record);
  storageSetRetry(storage, keptKey(record.pubkey), value);
  if (storage.getItem(keptKey(record.pubkey)) !== value) {
    throw new Error("This browser could not store the temporary signer's key, so the session stays listed. Free up storage for this site and try again.");
  }
}

/**
 * Disjoint-key compare-and-delete:
 * - For UNSIGNED snapshots (`expected.fundingSubmitted === false`), executes disjoint-key write/read ordering:
 *   writes `CLEAR_KEY(pk)` FIRST, then checks `FUND_KEY(pk)`. NEVER touches or removes `FUND_KEY(pk)`!
 *   If `FUND_KEY(pk)` exists, returns `{ removed: false, replacement: fundRecord }`.
 * - For FUNDED snapshots (`expected.fundingSubmitted === true`), verifies full snapshot identity on `FUND_KEY(pk)`
 *   before removing `FUND_KEY(pk)`, `BASE_KEY(pk)`, `CLEAR_KEY(pk)`. The record itself is kept under `KEPT_KEY(pk)`.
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

    // Check the BASE_KEY(pk) snapshot before removing unsigned base record
    const baseParsed = parseNormalizedRecord(storage.getItem(baseKey(pk)), programId, nowMs, false);
    if (baseParsed && !sameBurnerSnapshot(baseParsed.record, expected)) {
      return { removed: false, replacement: baseParsed.record };
    }
    storageRemoveRetry(storage, baseKey(pk));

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
    keepBurnerKey(storage, fundParsed.record);
    storageRemoveRetry(storage, fundKey(pk));
  }
  storageRemoveRetry(storage, baseKey(pk));
  storageRemoveRetry(storage, clearKey(pk));

  const other = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (other && other.pubkey !== pk) {
    return { removed: false, replacement: other };
  }
  return { removed: true, replacement: null };
}

/** How long a session without a funding transaction stays reserved for the tab that opened it. */
export const DIRECT_BURNER_COOLDOWN_MS = 90_000;

/**
 * How long a funding transaction of unknown expiry may still arrive. A wallet extension that signs and sends in one
 * step may choose a newer blockhash than the one it was given, so its transaction has no expiry this wallet knows.
 */
export const UNKNOWN_EXPIRY_WAIT_MS = 600_000;

/**
 * How many blocks such a transaction is given after that, counted from a look at the chain while no payment runs.
 * A blockhash is valid for 150; twice that covers a wallet whose Solana node is ahead of ours, a prompt that was
 * answered late and a clock that was changed.
 */
export const UNKNOWN_EXPIRY_BLOCKS = 300;

/** How long after a session's last recorded step a background check leaves its record alone. */
export const DIRECT_BURNER_QUIET_MS = 300_000;

/**
 * Whether a background check may look into forgetting a session, by the rule of `safelyClearEmptyDirectBurner`.
 * The wait covers a payment that runs in another tab of a browser whose tabs cannot see each other's locks.
 */
export function directBurnerIsQuiet(entry: Pick<PersistedDirectBurner, "fundingSubmittedAtMs" | "createdAtMs">, nowMs: number): boolean {
  return nowMs - Math.max(entry.createdAtMs, entry.fundingSubmittedAtMs ?? 0) >= DIRECT_BURNER_QUIET_MS;
}

/** The lock a payment holds from creating its temporary signer until it is done with it, so no other tab empties or forgets the signer meanwhile. */
export const directPaymentLock = (pubkey: string): string => `audren:direct_payment:${pubkey}`;

/** Nothing worth a transaction is left: the network fee of a transfer is 5,000 lamports. */
const isEmpty = (held: BurnerHoldings): boolean => held.lamports <= 5_000n && held.buffer === null && held.proofState === null;

type BurnerReader = Pick<SolanaRpcClient, "getMultipleAccountsWithContext">;

/**
 * What a session holds, in one answer from a node that has reached `minSlot`. An RPC endpoint is many nodes, and
 * one that lags behind shows an account funded a moment ago as empty; the client waits for one that does not.
 */
export async function readDirectBurner(
  rpc: BurnerReader,
  session: Pick<PersistedDirectBurner, "pubkey" | "bufferAddress" | "proofStateAddress">,
  programId: string,
  minSlot?: number,
): Promise<BurnerHoldings> {
  // SOL somebody else sent to a proof account's address opens no proof account, and nobody can take it back.
  const open = (account: RichAccountInfo | null | undefined) => (account?.owner === programId ? account : null);
  const addresses = [session.pubkey, session.bufferAddress, ...(session.proofStateAddress ? [session.proofStateAddress] : [])];
  const { accounts } = await rpc.getMultipleAccountsWithContext(addresses, "confirmed", minSlot === undefined ? {} : { minContextSlot: minSlot });
  return { lamports: accounts[0]?.lamports ?? 0n, buffer: open(accounts[1]), proofState: open(accounts[2]) };
}

export type ClearEmptyOutcome =
  | { status: "cleared" }
  | { status: "replaced_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "updated_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "blockhash_still_valid"; blocksRemaining: number }
  | { status: "cooldown_active"; waitSeconds: number }
  | { status: "still_has_funds"; snapshot: PersistedDirectBurner; held: BurnerHoldings }
  | { status: "rpc_error"; message: string };

type FundingStillOpen = Extract<ClearEmptyOutcome, { status: "blockhash_still_valid" | "cooldown_active" }>;

/**
 * The slot from which Solana's state shows for certain whether a session's funding arrived: the slot it landed or
 * failed in, or one past its validity. Before there is such a slot, an empty account proves nothing. A funding
 * transaction of unknown expiry gets the block height `expiresAfter`, for the caller to store as its last valid one.
 */
async function fundingDecidedAt(
  rpc: Pick<SolanaRpcClient, "getSignatureOutcomes" | "getEpochInfo">,
  session: PersistedDirectBurner,
  nowMs: number,
): Promise<{ slot: number } | { expiresAfter: number } | FundingStillOpen> {
  if (session.fundedSlot !== undefined) return { slot: session.fundedSlot };
  if (session.fundingSignature) {
    const [funding] = await rpc.getSignatureOutcomes([session.fundingSignature]);
    if (funding.outcome !== "unknown" && funding.slot !== undefined) return { slot: funding.slot };
  }
  const lastValid = session.fundingLastValidBlockHeight;
  if (lastValid === undefined) {
    const since = session.fundingSubmittedAtMs ?? session.createdAtMs;
    const waitMs = since + (session.fundingSubmitted ? UNKNOWN_EXPIRY_WAIT_MS : DIRECT_BURNER_COOLDOWN_MS) - nowMs;
    if (waitMs > 0) return { status: "cooldown_active", waitSeconds: Math.ceil(waitMs / 1_000) };
  }
  // One answer carries both numbers, so the height is known to have been reached at that slot.
  const { absoluteSlot, blockHeight } = await rpc.getEpochInfo("confirmed");
  if (lastValid !== undefined && blockHeight <= lastValid) {
    return { status: "blockhash_still_valid", blocksRemaining: lastValid - blockHeight + 1 };
  }
  if (lastValid === undefined && session.fundingSubmitted) return { expiresAfter: blockHeight + UNKNOWN_EXPIRY_BLOCKS };
  return { slot: absoluteSlot };
}

/**
 * Stops showing a session, so that it no longer blocks the next payment. This happens in one case only: the outcome
 * of its funding is decided, and a read at or after that slot (and after `sinceSlot`, that of a transaction sent since)
 * shows it empty. The record is taken from storage before the reads and moved only if no tab changed it meanwhile.
 * The key of a funded session is never deleted (see `keepBurnerKey`).
 */
export async function safelyClearEmptyDirectBurner(params: {
  rpc: BurnerReader & Pick<SolanaRpcClient, "getSignatureOutcomes" | "getEpochInfo">;
  entry: PersistedDirectBurner;
  storage: StorageLike | null | undefined;
  programId: string;
  sinceSlot?: number;
  nowMs?: number;
}): Promise<ClearEmptyOutcome> {
  const { rpc, storage, programId } = params;
  const nowMs = params.nowMs ?? Date.now();
  const snapshot = await withDirectBurnerLock(
    () =>
      loadNormalizedDirectBurner(storage, programId, nowMs) ??
      // Key enumeration can shift while another tab writes; the record itself is still there.
      (storage ? loadRecordForPubkey(storage, params.entry.pubkey, programId, nowMs) : null),
  );
  if (!snapshot) return { status: "cleared" };
  if (snapshot.pubkey !== params.entry.pubkey) return { status: "replaced_by_other_tab", replacement: snapshot };
  try {
    const decided = await fundingDecidedAt(rpc, snapshot, nowMs);
    if ("status" in decided) return decided;
    if ("expiresAfter" in decided) {
      await withDirectBurnerLock(() => {
        const current = storage ? loadRecordForPubkey(storage, snapshot.pubkey, programId, nowMs) : null;
        if (current && sameBurnerSnapshot(current, snapshot)) {
          mergeDirectBurnerPostBroadcast(storage, { ...snapshot, fundingLastValidBlockHeight: decided.expiresAfter }, programId, nowMs);
        }
      });
      return { status: "blockhash_still_valid", blocksRemaining: UNKNOWN_EXPIRY_BLOCKS + 1 };
    }
    const held = await readDirectBurner(rpc, snapshot, programId, Math.max(decided.slot, params.sinceSlot ?? 0));
    if (!isEmpty(held)) return { status: "still_has_funds", snapshot, held };
    const { removed, replacement } = await withDirectBurnerLock(() => removeDirectBurnerIfMatches(storage, snapshot, programId, nowMs));
    if (removed || !replacement) return { status: "cleared" };
    return { status: replacement.pubkey === snapshot.pubkey ? "updated_by_other_tab" : "replaced_by_other_tab", replacement };
  } catch (err) {
    return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
  }
}

/** How many kept sessions one check looks at. Each has a request of its own: one that named several would tell the RPC that they belong together. */
const KEPT_PER_CHECK = 3;

/**
 * Looks again at temporary signers that an earlier RPC answer showed empty. One that holds SOL or an open proof
 * account becomes the active session again, to be recovered like any other. Returns it, or `null` when there is
 * none or another session is active. The newest kept key is checked every time, older ones from a random start.
 */
export async function reviveKeptDirectBurner(params: {
  rpc: BurnerReader;
  storage: StorageLike | null | undefined;
  cluster: DirectClusterId;
  programId: string;
  nowMs?: number;
  random?: () => number;
}): Promise<PendingDirectBurnerState | null> {
  const { rpc, storage, programId } = params;
  const nowMs = params.nowMs ?? Date.now();
  const random = params.random ?? Math.random;
  if (!storage || loadNormalizedDirectBurner(storage, programId, nowMs)) return null;
  const kept = enumerateKeys(storage)
    .filter((k) => k.startsWith(DIRECT_BURNER_KEPT_PREFIX))
    .flatMap((k) => parseNormalizedRecord(storage.getItem(k), programId, nowMs, true)?.record ?? [])
    .filter((r) => r.cluster === params.cluster)
    .sort((a, b) => b.createdAtMs - a.createdAtMs);
  const newest = kept.slice(0, 1);
  const older = kept.slice(newest.length);
  const start = Math.floor(random() * older.length);
  const turn = [...older.slice(start), ...older.slice(0, start)].slice(0, KEPT_PER_CHECK - newest.length);
  for (const record of [...newest, ...turn]) {
    const held = await readDirectBurner(rpc, record, programId, record.fundedSlot).catch(() => null);
    if (!held) continue;
    if (isEmpty(held)) continue;
    return withDirectBurnerLock(() => {
      if (loadNormalizedDirectBurner(storage, programId, nowMs)) return null;
      const res = mergeDirectBurnerPostBroadcast(storage, record, programId, nowMs);
      return res.ok ? { ...res.saved, held } : null;
    });
  }
  return null;
}

/**
 * Sends what a session holds back to the wallet that funded it, then forgets the session by the rule of `safelyClearEmptyDirectBurner`.
 * `sinceSlot` is that of the last transaction the session is known to have sent.
 */
export async function recoverDirectBurner(params: {
  rpc: SolanaRpcClient;
  entry: PersistedDirectBurner;
  burnerSigner: Ed25519Signer;
  storage: StorageLike | null | undefined;
  programId: string;
  sinceSlot?: number;
  nowMs?: number;
}): Promise<{ sweptLamports: bigint; sweepSignature?: string; cleared: ClearEmptyOutcome }> {
  const { rpc, entry, burnerSigner, storage, programId, nowMs } = params;
  const decided = await fundingDecidedAt(rpc, entry, nowMs ?? Date.now());
  const minSlot = "slot" in decided ? Math.max(decided.slot, params.sinceSlot ?? 0) : params.sinceSlot;
  const { sweptLamports, sweepSignature, lastSlot } = await reclaimDirectBurnerOnChain({
    rpc,
    burnerSigner,
    session: entry,
    programId,
    minSlot,
  });
  return { sweptLamports, sweepSignature, cleared: await safelyClearEmptyDirectBurner({ rpc, entry, storage, programId, nowMs, sinceSlot: lastSlot }) };
}

/** What closing one temporary account costs the session key: one signature plus the priority fee set below. */
const CLOSE_PRIORITY_FEE_LAMPORTS = 1_000n;
const CLOSE_FEE_LAMPORTS = 5_000n + CLOSE_PRIORITY_FEE_LAMPORTS;

/**
 * Closes a session's open proof accounts, which returns their rent to the session key, and sends what the key then
 * holds to the session's `owner`. Each read is at or after the transaction before it, the first one at or after `minSlot`; `lastSlot`
 * is that of the last transaction sent.
 */
export async function reclaimDirectBurnerOnChain(params: {
  rpc: BurnerReader & Pick<SolanaRpcClient, "sendAndConfirmV1" | "sendAndConfirmLegacy">;
  burnerSigner: Ed25519Signer;
  session: Pick<PersistedDirectBurner, "pubkey" | "owner" | "bufferAddress" | "bufferNonce" | "proofStateAddress">;
  programId: string;
  minSlot?: number;
}): Promise<{ sweptLamports: bigint; sweepSignature?: string; lastSlot?: number }> {
  const { rpc, burnerSigner, session, programId } = params;
  const payer = burnerSigner.publicKey;
  let lastSlot = params.minSlot;
  let held = await readDirectBurner(rpc, session, programId, lastSlot);

  const close = async (rentLamports: bigint, instruction: SolanaInstruction): Promise<void> => {
    if (held.lamports < CLOSE_FEE_LAMPORTS) {
      throw new Error(
        `Temporary session key ${payer} does not hold enough SOL to pay the fee for closing its proof account, which holds ${formatTokenAmount(rentLamports, 9, 4)} SOL of refundable rent. Send 0.001 SOL to ${payer}, then click "Recover SOL & close buffer" to get the full balance back.`,
      );
    }
    ({ slot: lastSlot } = await rpc.sendAndConfirmV1({
      feePayer: burnerSigner,
      instructions: [instruction],
      config: { computeUnitLimit: 30_000, priorityFeeLamports: CLOSE_PRIORITY_FEE_LAMPORTS },
    }));
    held = await readDirectBurner(rpc, session, programId, lastSlot);
  };

  if (session.proofStateAddress && held.proofState) {
    await close(held.proofState.lamports, ixCloseProofState({ payer, proofState: session.proofStateAddress, programId }));
  }
  if (held.buffer) {
    await close(held.buffer.lamports, ixCloseProofBuf({ authority: payer, nonce: BigInt(session.bufferNonce ?? "0"), programId }));
  }
  if (held.lamports <= 5_000n) return { sweptLamports: 0n, lastSlot };
  const sweptLamports = held.lamports - 5_000n;
  const transfer = await rpc.sendAndConfirmLegacy({
    feePayer: burnerSigner,
    instructions: [buildSystemTransferIx({ from: payer, to: session.owner, lamports: sweptLamports })],
  });
  return { sweptLamports, sweepSignature: transfer.signature, lastSlot: transfer.slot };
}
