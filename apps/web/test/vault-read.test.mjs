import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { currentVaultRead, nextVaultRead } = await loadLib("vault-read");
const cluster = "devnet";
const locked = { cluster, walletId: "", ledger: { epoch: 0 }, allVaultNotes: [], recoveredNotes: [], lastSyncedAt: 100 };
const notes = [{ globalPos: 1, amount: 100n }];
const unlocked = { ...locked, walletId: "one", allVaultNotes: notes, recoveredNotes: notes, lastSyncedAt: 110 };

test("Opening a Vault waits for its own notes, even when the pool is already synced", () => {
  assert.equal(currentVaultRead(locked, cluster, ""), locked);
  for (const read of [null, locked, unlocked, { ...unlocked, walletId: "two", cluster: "mainnet-beta" }]) {
    const pending = currentVaultRead(read, cluster, "two");
    assert.equal(pending.ledger, null);
    assert.equal(pending.lastSyncedAt, null);
    assert.deepEqual(pending.recoveredNotes, []);
    assert.deepEqual(pending.allVaultNotes, []);
  }
  assert.equal(currentVaultRead(unlocked, cluster, "one"), unlocked);
  const empty = { ...locked, walletId: "two" };
  assert.equal(currentVaultRead(empty, cluster, "two").ledger, empty.ledger);
});

test("A refresh publishes the new ledger without reusing another Vault's notes", () => {
  const refreshed = { ...unlocked, ledger: { epoch: 0 }, recoveredNotes: [...notes], lastSyncedAt: 120 };
  const same = nextVaultRead(unlocked, refreshed);
  assert.equal(same.ledger, refreshed.ledger);
  assert.equal(same.lastSyncedAt, 120);
  assert.equal(same.recoveredNotes, notes);
  for (const diff of [{ walletId: "two" }, { cluster: "mainnet-beta" }, { ledger: { epoch: 1 } }, { recoveredNotes: [] }]) {
    const next = { ...refreshed, ...diff };
    assert.equal(nextVaultRead(unlocked, next).recoveredNotes, next.recoveredNotes);
  }
});
