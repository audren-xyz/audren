import {
  AudrenLedgerState,
  StaleLedgerSnapshotError,
  clearSenderBearerScanCache,
  clearVerifiedLedgerPageCache,
  type GmaRpcAccountReader,
  type LedgerFloors,
} from "@audren-xyz/sdk";

/**
 * Highest pool counters this wallet has accepted, per cluster, program and epoch. An RPC endpoint (or a
 * cache in front of it) can answer with an older state; a ledger behind these counters would hide notes
 * the wallet already saw or show spent notes as spendable, so such a snapshot is refused.
 *
 * The counters come from RPC answers, which are only checked for internal consistency. If a pool is
 * re-created with lower counters, or an RPC once overstated them, every honest answer afterwards looks
 * stale; `resetLedgerFloor` is the user's way out of that state.
 */
interface FloorStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const LEDGER_FLOOR_PREFIX = "audren_ledger_floor_v1:";

const sessionFloors = new Map<string, LedgerFloors>();
const COUNTERS = ["minNextSeq", "minNfCount", "minActiveMemoPage", "minActiveCtPage"] as const;

function floorKey(cluster: string, programId: string, epoch: number): string {
  return `${LEDGER_FLOOR_PREFIX}${cluster}:${programId}:${epoch}`;
}

function isCounter(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function zeroFloors(epoch: number): LedgerFloors {
  return { epoch, minNextSeq: 0, minNfCount: 0, minActiveMemoPage: 0, minActiveCtPage: 0 };
}

/** Field-by-field maximum. Each counter only ever moves up. */
function higher(a: LedgerFloors, b: LedgerFloors): LedgerFloors {
  const out = { ...a };
  for (const c of COUNTERS) out[c] = Math.max(a[c], b[c]);
  return out;
}

export function loadLedgerFloor(storage: FloorStorage | null, cluster: string, programId: string, epoch: number): LedgerFloors {
  const key = floorKey(cluster, programId, epoch);
  let floors = sessionFloors.get(key) ?? zeroFloors(epoch);
  try {
    const raw = storage?.getItem(key);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<LedgerFloors>;
      if (parsed.epoch === epoch && COUNTERS.every((c) => isCounter(parsed[c]))) {
        floors = higher(floors, parsed as LedgerFloors);
      }
    }
  } catch {
    // An unreadable stored floor leaves the session floor in force.
  }
  return floors;
}

/**
 * Raises the floor to the high-water marks of a verified ledger (`ledger.floors()`). Marks for another
 * epoch are ignored. Only `resetLedgerFloor` moves the floor down.
 */
export function raiseLedgerFloor(
  storage: FloorStorage | null,
  cluster: string,
  programId: string,
  verified: LedgerFloors,
): LedgerFloors {
  const key = floorKey(cluster, programId, verified.epoch);
  const current = loadLedgerFloor(storage, cluster, programId, verified.epoch);
  if (!COUNTERS.every((c) => isCounter(verified[c]))) return current;
  const next = higher(current, verified);
  sessionFloors.set(key, next);
  try {
    storage?.setItem(key, JSON.stringify(next));
  } catch {
    // The session floor above still protects this tab.
  }
  return next;
}

/**
 * Forgets the remembered chain position for one pool. The next sync accepts whatever state the RPC
 * returns, so this is an explicit user action for when the remembered position can no longer be reached.
 */
export function resetLedgerFloor(storage: FloorStorage | null, cluster: string, programId: string, epoch: number): void {
  const key = floorKey(cluster, programId, epoch);
  sessionFloors.delete(key);
  clearVerifiedLedgerPageCache();
  clearSenderBearerScanCache();
  try {
    storage?.removeItem(key);
  } catch {
    // The session floor is gone; a stored floor that cannot be removed is reported by the next sync.
  }
}

export const STALE_LEDGER_EXPLANATION =
  "A lagging RPC node catches up by itself, usually within seconds. It does not clear by itself if the pool was re-created with a shorter history (common on Devnet) or if an earlier RPC answer overstated the chain position; in that case reset the remembered chain position.";

/** Raised when the RPC returned a pool state older than one this wallet already accepted. */
export class StaleLedgerError extends Error {
  readonly floors: LedgerFloors;
  constructor(floors: LedgerFloors) {
    super("Solana RPC returned an older state than this wallet already saw. The wallet did not use that answer.");
    this.name = "StaleLedgerError";
    this.floors = floors;
  }
}

/**
 * The only way the wallet syncs the pool ledger: every sync is checked against the floor. A sync that
 * verified the nullifier shards it touched raises the floor; a sync with that verification switched
 * off is a convenience read and leaves the floor where it was.
 */
export async function syncLedgerAboveFloor(
  rpc: GmaRpcAccountReader,
  opts: {
    storage: FloorStorage | null;
    cluster: string;
    programId: string;
    epoch?: number;
    verifyTouchedShards?: boolean;
    /** The ledger sync to run. Defaults to the SDK's full sync from RPC. */
    sync?: typeof AudrenLedgerState.syncFromRpc;
  },
): Promise<AudrenLedgerState> {
  const epoch = opts.epoch ?? 0;
  const floors = loadLedgerFloor(opts.storage, opts.cluster, opts.programId, epoch);
  const verifyTouchedShards = opts.verifyTouchedShards ?? true;
  let ledger: AudrenLedgerState;
  try {
    ledger = await (opts.sync ?? AudrenLedgerState.syncFromRpc.bind(AudrenLedgerState))(rpc, {
      programId: opts.programId,
      epoch,
      commitment: "confirmed",
      verifyTouchedShards,
      floors,
    });
  } catch (err) {
    if (err instanceof StaleLedgerSnapshotError) throw new StaleLedgerError(floors);
    throw err;
  }
  if (verifyTouchedShards) raiseLedgerFloor(opts.storage, opts.cluster, opts.programId, ledger.floors());
  return ledger;
}
