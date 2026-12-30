import assert from "node:assert/strict";
import test from "node:test";
import { MAGIC, MASP_POOL_SIZE, POOL_CFG_AUTH_VERSION_OFF, POOL_CFG_AUTH_VERSION_V1, POOL_CFG_CLUSTER_ID_OFF, POOL_CONFIG_SIZE, clusterId, maspPoolPda, poolConfigPda } from "@audren-xyz/sdk";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const { StaleLedgerError, loadLedgerFloor, raiseLedgerFloor, resetLedgerFloor, syncLedgerAboveFloor } = await loadLib("ledger-floor");

const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";

function poolAccount({ nextSeq, nfCount, epoch = 0 }) {
  const d = new Uint8Array(MASP_POOL_SIZE);
  d.set(new TextEncoder().encode(MAGIC.POOL), 0);
  const dv = new DataView(d.buffer);
  dv.setUint32(8, epoch, true);
  dv.setUint32(16, nextSeq, true);
  dv.setUint32(32, nfCount, true);
  return d;
}

function configAccount(epoch = 0) {
  const d = new Uint8Array(POOL_CONFIG_SIZE);
  d.set(new TextEncoder().encode(MAGIC.CFG), 0);
  new DataView(d.buffer).setUint32(8, epoch, true);
  d[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  d.set(clusterId("devnet"), POOL_CFG_CLUSTER_ID_OFF);
  return d;
}

/** RPC double serving one pool state (and nothing else), the way a lagging node would. */
function rpcServing(pool) {
  const accounts = new Map([
    [maspPoolPda(PID, 0).address, pool],
    [poolConfigPda(PID, 0).address, configAccount()],
  ]);
  return {
    getAccountInfo: async (k) => (accounts.has(k) ? { owner: PID, lamports: 1n, executable: false, data: accounts.get(k) } : null),
    getMultipleAccountsRich: async (keys) =>
      keys.map((k) => (accounts.has(k) ? { owner: PID, lamports: 1n, executable: false, data: accounts.get(k) } : null)),
  };
}

const ZERO = { epoch: 0, minNextSeq: 0, minNfCount: 0, minActiveMemoPage: 0, minActiveCtPage: 0 };
const marks = (patch) => ({ ...ZERO, ...patch });

test("Each remembered counter only moves up, per cluster, program and epoch", () => {
  const storage = memoryStorage();
  assert.deepEqual(loadLedgerFloor(storage, "floor-a", PID, 0), ZERO);
  raiseLedgerFloor(storage, "floor-a", PID, marks({ minNextSeq: 40, minNfCount: 9, minActiveMemoPage: 2, minActiveCtPage: 5 }));
  raiseLedgerFloor(storage, "floor-a", PID, marks({ minNextSeq: 12, minNfCount: 11, minActiveMemoPage: 3, minActiveCtPage: 1 }));
  const expected = marks({ minNextSeq: 40, minNfCount: 11, minActiveMemoPage: 3, minActiveCtPage: 5 });
  assert.deepEqual(loadLedgerFloor(storage, "floor-a", PID, 0), expected);
  assert.deepEqual(loadLedgerFloor(storage, "floor-b", PID, 0), ZERO);
  assert.deepEqual(loadLedgerFloor(storage, "floor-a", "OtherProgram", 0), ZERO);
  assert.deepEqual(loadLedgerFloor(storage, "floor-a", PID, 1), { ...ZERO, epoch: 1 }, "a new epoch starts from zero");

  const reopened = memoryStorage();
  for (const [k, v] of storage.map) reopened.setItem(k, v);
  assert.deepEqual(loadLedgerFloor(reopened, "floor-a", PID, 0), expected);

  raiseLedgerFloor(storage, "floor-a", PID, marks({ minNextSeq: -1, minNfCount: 99 }));
  assert.deepEqual(loadLedgerFloor(storage, "floor-a", PID, 0), expected, "marks with an invalid counter are ignored as a whole");
});

test("The floor holds for the session when storage is unavailable or corrupted", () => {
  raiseLedgerFloor(null, "floor-c", PID, marks({ minNextSeq: 5, minNfCount: 2 }));
  assert.deepEqual(loadLedgerFloor(null, "floor-c", PID, 0), marks({ minNextSeq: 5, minNfCount: 2 }));
  const storage = memoryStorage();
  storage.setItem(`audren_ledger_floor_v2:floor-c:${PID}:0`, "{not json");
  assert.deepEqual(loadLedgerFloor(storage, "floor-c", PID, 0), marks({ minNextSeq: 5, minNfCount: 2 }));
});

test("A real pool account behind the floor is refused as stale, and the floor stays where it was", async () => {
  const storage = memoryStorage();
  raiseLedgerFloor(storage, "floor-d", PID, marks({ minNextSeq: 500, minNfCount: 20 }));

  const behindOnNotes = rpcServing(poolAccount({ nextSeq: 499, nfCount: 20 }));
  await assert.rejects(syncLedgerAboveFloor(behindOnNotes, { storage, cluster: "floor-d", programId: PID }), (e) => {
    assert.ok(e instanceof StaleLedgerError);
    assert.deepEqual(e.floors, marks({ minNextSeq: 500, minNfCount: 20 }));
    assert.match(e.message, /older state than this wallet already saw/);
    return true;
  });
  const behindOnSpends = rpcServing(poolAccount({ nextSeq: 500, nfCount: 19 }));
  await assert.rejects(syncLedgerAboveFloor(behindOnSpends, { storage, cluster: "floor-d", programId: PID }), StaleLedgerError);
  assert.deepEqual(loadLedgerFloor(storage, "floor-d", PID, 0), marks({ minNextSeq: 500, minNfCount: 20 }));

  const fresh = memoryStorage();
  await assert.rejects(
    syncLedgerAboveFloor(behindOnNotes, { storage: fresh, cluster: "floor-d-other", programId: PID }),
    (e) => !(e instanceof StaleLedgerError),
    "the same answer is not stale for a wallet that has seen nothing higher",
  );
});

test("A verified sync raises the floor and hands it to the next sync; a sync without shard verification leaves it alone", async () => {
  const storage = memoryStorage();
  const handed = [];
  /** Stands in for the SDK sync: records the floors it was given and returns a ledger with the given marks. */
  const syncReturning = (seen) => async (_rpc, o) => {
    handed.push({ floors: o.floors, verifyTouchedShards: o.verifyTouchedShards });
    return { floors: () => seen };
  };
  const base = { storage, cluster: "floor-f", programId: PID };

  await syncLedgerAboveFloor({}, { ...base, sync: syncReturning(marks({ minNextSeq: 7, minNfCount: 3, minActiveMemoPage: 1 })) });
  assert.deepEqual(loadLedgerFloor(storage, "floor-f", PID, 0), marks({ minNextSeq: 7, minNfCount: 3, minActiveMemoPage: 1 }));

  await syncLedgerAboveFloor({}, { ...base, verifyTouchedShards: false, sync: syncReturning(marks({ minNextSeq: 900, minNfCount: 900 })) });
  assert.deepEqual(
    loadLedgerFloor(storage, "floor-f", PID, 0),
    marks({ minNextSeq: 7, minNfCount: 3, minActiveMemoPage: 1 }),
    "counters from a sync that did not verify the nullifier shards are not remembered",
  );

  await syncLedgerAboveFloor({}, { ...base, sync: syncReturning(marks({ minNextSeq: 8, minNfCount: 3, minActiveMemoPage: 1 })) });
  assert.deepEqual(handed.map((h) => h.floors.minNextSeq), [0, 7, 7]);
  assert.deepEqual(handed.map((h) => h.verifyTouchedShards), [true, false, true]);
});

test("Resetting the remembered chain position lets a shorter chain be accepted again", async () => {
  const storage = memoryStorage();
  raiseLedgerFloor(storage, "floor-e", PID, marks({ minNextSeq: 9_000_000, minNfCount: 9_000_000 }));
  const recreatedPool = rpcServing(poolAccount({ nextSeq: 3, nfCount: 1 }));
  await assert.rejects(syncLedgerAboveFloor(recreatedPool, { storage, cluster: "floor-e", programId: PID }), StaleLedgerError);

  resetLedgerFloor(storage, "floor-e", PID, 0);
  assert.deepEqual(loadLedgerFloor(storage, "floor-e", PID, 0), ZERO);
  await assert.rejects(
    syncLedgerAboveFloor(recreatedPool, { storage, cluster: "floor-e", programId: PID }),
    (e) => !(e instanceof StaleLedgerError),
    "after the reset the same answer is no longer refused as stale",
  );
});
