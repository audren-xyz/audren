import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { loadReceivedRead, markReceivedRead, receivedSince, receivedText, reviewReceived } = await loadLib("received");

const SOL = [1, 1];
const USDC = [2, 2];
const note = (globalPos, source, amount = 5n, assetId = SOL) => ({ globalPos, source, amount, assetId });

test("A payment that arrived is news until it was read, once for all tabs", () => {
  const store = memoryStorage();
  const old = [note(3, "xwing"), note(4, "self_backup")];
  // What a browser finds when it first opens a wallet is no news.
  assert.equal(reviewReceived(store, "devnet", old, 10), 10);
  assert.deepEqual(receivedSince(old, 10), []);
  assert.deepEqual(receivedSince(old, null), [], "nothing is said before the first complete read");

  // Change, a claimed link, a swap and an empty note are no payments from others.
  const own = [...old, note(10, "self_backup"), note(11, "defi_dst"), note(12, "defi_refund"), note(13, "xwing", 0n)];
  assert.equal(reviewReceived(store, "devnet", own, 14), 14);

  const notes = [...own, note(14, "xwing"), note(15, "self_backup"), note(17, "contact_channel")];
  const read = reviewReceived(store, "devnet", notes, 18);
  assert.equal(read, 14, "it stays news through any number of refreshes");
  assert.equal(reviewReceived(store, "devnet", notes, 20), 14);
  assert.deepEqual(receivedSince(notes, read).map((n) => n.globalPos), [14, 17]);

  assert.equal(markReceivedRead(store, "devnet", 20), true);
  assert.equal(markReceivedRead(store, "devnet", 18), true);
  assert.equal(loadReceivedRead(store, "devnet"), 20, "a tab that is behind takes nothing back");
  assert.deepEqual(receivedSince(notes, reviewReceived(store, "devnet", notes, 18)), []);
  assert.equal(loadReceivedRead(store, "mainnet-beta"), null, "each network has its own");

  store.setItem = () => { throw new Error("QuotaExceededError"); };
  assert.equal(markReceivedRead(store, "devnet", 21), false);
});

test("What arrived is told in one line, added up per token", () => {
  const amountOf = (assetId, amount) => (assetId === SOL || String(assetId) === String(SOL) ? `${amount} SOL` : String(assetId) === String(USDC) ? `${amount} USDC` : null);
  assert.equal(receivedText([note(1, "xwing")], amountOf), "You received 5 SOL.");
  assert.equal(receivedText([note(1, "xwing"), note(2, "xwing", 7n, USDC), note(3, "contact_channel", 2n, [...SOL])], amountOf), "You received 3 payments: 7 SOL, 7 USDC.");
  assert.equal(receivedText([note(1, "xwing", 5n, [9, 9])], amountOf), "You received a token that could not be confirmed.");
});

test("The watch reads only the pool, which names no wallet, and refreshes only when that has moved on", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const watch = wallet.slice(wallet.indexOf("return watchWallet("), wallet.indexOf("const findClosedSwaps = "));
  assert.match(watch, /allowed: \(\) => !document\.hidden && !watched\.current\.busy && watched\.current\.pool !== null,/);
  assert.match(watch, /getMultipleAccounts\(\[maspPoolPda\(AUDREN\.programId, 0\)\.address\], "confirmed"\)/);
  assert.match(watch, /if \(nextSeq <= shown\.nextSeq && nfCount <= shown\.nfCount\) return true;\n\s+return \(await syncAllRef\.current\?\.\(\)\) !== null;/);
  assert.match(wallet, /busy: syncing \|\| Boolean\(operationBusy\) \|\| mode !== "wallet"/);
});
