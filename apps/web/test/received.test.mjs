import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { forgetReceivedRead, loadReceivedRead, markReceivedRead, receivedSince, receivedText, reviewReceived } = await loadLib("received");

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

test("The watch reads only the pool, which names no wallet, and refreshes only when that has moved on or a refresh is due", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const watch = wallet.slice(wallet.indexOf("return watchWallet("), wallet.indexOf("const findClosedSwaps = "));
  assert.match(watch, /allowed: \(\) => !document\.hidden && !watched\.current\.busy && watched\.current\.pool !== null,/);
  assert.match(watch, /getMultipleAccounts\(\[maspPoolPda\(AUDREN\.programId, 0\)\.address\], "confirmed"\)/);
  assert.match(watch, /if \(!refreshDue\.current && nextSeq <= shown\.nextSeq && nfCount <= shown\.nfCount\) return true;\n\s+return \(await syncAllRef\.current\?\.\(\{ auto: true \}\)\) !== null;/);
  assert.match(wallet, /busy: syncing \|\| Boolean\(operationBusy\) \|\| mode !== "wallet"/);
});

test("A chain position the user resets takes the read position with it, so that later payments are news again", () => {
  const store = memoryStorage();
  markReceivedRead(store, "devnet", 500);
  markReceivedRead(store, "mainnet-beta", 700);
  forgetReceivedRead(store, "devnet");
  assert.equal(loadReceivedRead(store, "mainnet-beta"), 700);
  // The pool was created again. What is in it now counts as read, and the next payment is news.
  assert.equal(reviewReceived(store, "devnet", [note(3, "xwing")], 4), 4);
  const next = [note(3, "xwing"), note(6, "xwing")];
  assert.deepEqual(receivedSince(next, reviewReceived(store, "devnet", next, 7)).map((n) => n.globalPos), [6]);

  const wallet = readSource("components/DemoExperience.tsx");
  const button = wallet.slice(wallet.indexOf("resetLedgerFloor(getVaultStorage()"), wallet.indexOf("Reset remembered chain position"));
  const steps = ["forgetReceivedRead(walletRecords(), cluster);", "readLists();", "void syncAll({ force: true });"].map((step) => button.indexOf(step));
  assert.ok(steps.every((at, i) => at > 0 && (i === 0 || at > steps[i - 1])), `steps out of order: ${steps}`);
});

test("The notice about received payments waits until the whole Vault was searched, because reading it counts for all of it", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  assert.match(wallet, /const received = vaultScan\?\.complete \? receivedSince\(allVaultNotes, receivedRead\) : \[\];/);
  assert.equal(wallet.match(/receivedSince\(/g).length, 1, "nothing else shows it");
});

test("A refresh that started by itself leaves the last good read in place when it fails", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  // Every refresh the page starts by itself says so. The retry after an older state follows a refresh that showed an error.
  const own = [...wallet.matchAll(/syncAllRef\.current\?\.\((.*?)\)/g)].map((m) => m[1]);
  assert.deepEqual(own.filter((args) => !args.includes("auto: true")), ["opts", "{ force: true }"]);
  assert.equal(own.length, 9);
  assert.match(wallet, /retry\.timer = null;\n\s+void syncAllRef\.current\?\.\(\{ force: true \}\);/);
  assert.doesNotMatch(wallet, /syncAll\(\{[^)]*auto|refreshWallet\(\{[^)]*auto/, "what the user or their payment asked for shows its error");

  const sync = wallet.slice(wallet.indexOf("const syncAll = useCallback("), wallet.indexOf("// What others paid into this Vault is news"));
  // Only with a good read on the page, and not in the place of a refresh the user waits for.
  assert.match(sync, /const quiet = Boolean\(opts\?\.auto\) && watched\.current\.balanceReady && !refreshAsked\.current;\n\s+refreshAsked\.current = !quiet;/);
  assert.match(wallet, /balanceReady: vaultBalanceReady,/);
  const errors = [...sync.matchAll(/setSyncError\((?!null)|setStaleLedgerSeen\(true\)/g)].map((m) => sync.slice(0, m.index));
  assert.equal(errors.length, 5);
  for (const before of errors) {
    const lastGuard = Math.max(before.lastIndexOf("if (!superseded() && !quiet) {"), before.lastIndexOf("if (quiet) return failQuietly();"));
    assert.ok(lastGuard > before.lastIndexOf("catch"), before.slice(-200));
  }
  const decided = sync.indexOf("if (quiet && (!assets || !syncedLedger || (previous.cluster === reqCluster && knowsLess(previous.assets, assets)))) return failQuietly();");
  assert.ok(decided > 0);
  for (const shown of ["setAssetSnapshot(", "publishVaultRead(", "setVaultRead("]) assert.ok(sync.indexOf(shown) > decided, shown);
});

test("What the wallet pays or shields with is read when it is used, however old the page is", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const body = (name) => wallet.match(new RegExp(`\\n  async function ${name}\\([\\s\\S]*?\\n  \\}\\n`))?.[0] ?? assert.fail(name);
  for (const [name, use] of [
    ["handleLiveDeposit", "readDepositAccounts("],
    ["handlePrivateSend", "submitVaultSpend("],
    ["handleClaimBearerLink", "submitVaultSpend("],
    ["handleFundCardPrivately", "submitVaultSpend("],
    ["handleExecutePrivateSwap", "relayAndSettleSpend("],
    ["handleCancelSwap", "cancelSwapInstructions("],
    ["handleWithdrawOrExit", "submitVaultSpend("],
  ]) {
    const source = body(name);
    const read = source.indexOf("await syncLedger()");
    assert.ok(read > 0 && source.includes(use) && read < source.indexOf(use) + `${use}await syncLedger()`.length, name);
  }
});
