import assert from "node:assert/strict";
import test from "node:test";
import { AudrenWallet, bytesToHex, CH_DIR_INIT_TO_RESP, DEFAULT_MAX_CHANNEL_CHECKS, digestFromBytes, sendFirstContact } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { SCAN_STEP_CHECKS, continueVaultScan, markLookedUp, readVaultNotes, spentVaultNotes, SWAP_LOOKUP_RETRIES, SWAP_LOOKUP_RETRY_MS, swapLookupNotices, unfinishedScanHint, vaultScanNotices } = await loadLib("vault-scan");

/** A first payment of 5, thousands of strange memos, and a repeat payment of 7 after `rotations` key changes. */
function longLedger(wallet, rotations = 0) {
  const first = sendFirstContact({
    senderSeed: new Uint8Array(32).fill(2),
    recipient: { ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk },
    amount: 5n, assetId: [1, 2], cluster: "devnet",
  });
  const leaves = [first.cm];
  const memos = [];
  const strange = digestFromBytes(new Uint8Array(32));
  for (let i = 0; i < 6_000; i++) {
    leaves.push(strange);
    memos.push({ globalPos: leaves.length - 1, flags: 4, viewTag: new Uint8Array(3).fill(i & 255), payload: new Uint8Array(55).fill(i & 127) });
  }
  for (let i = 0; i < rotations; i++) first.channel.rotate();
  const repeat = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 7n, [1, 2]);
  leaves.push(repeat.cm);
  memos.push({ globalPos: leaves.length - 1, flags: 4, viewTag: repeat.viewTag, payload: repeat.memo55 });
  const spent = new Set();
  const imt = { contains: (nullifier) => spent.has(bytesToHex(nullifier)), has: (key) => spent.has(key) };
  return { spent, ledger: { epoch: 0, leaves, memos, mails: [{ globalPos: 0, mail: first.mail1166 }], imt } };
}

test("A long search for repeat payments runs in small steps and still finds the last payment", () => {
  const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(1));
  const { ledger } = longLedger(wallet);

  let read = readVaultNotes(wallet, ledger);
  assert.ok(SCAN_STEP_CHECKS * 8 <= DEFAULT_MAX_CHANNEL_CHECKS, "one step holds the page for a fraction of the SDK's default");
  assert.equal(read.channelScan.complete, false, "the example needs more than one step");
  assert.match(unfinishedScanHint(read), /still looking/);
  let steps = 1;
  for (; !read.channelScan.complete && steps < 10; steps++) {
    const left = read.channelScan.remainingChecks;
    read = readVaultNotes(wallet, ledger);
    assert.ok(read.channelScan.remainingChecks < left, "the next step continues instead of starting over");
  }
  assert.equal(read.channelScan.complete, true);
  assert.deepEqual(read.unspent.map((n) => n.amount), [5n, 7n]);
  assert.equal(unfinishedScanHint(read), "");
});

test("A spent note that a later step finds has its unfinished swap looked up, once", () => {
  const seed = new Uint8Array(32).fill(1);
  const { ledger, spent } = longLedger(AudrenWallet.fromSeed(seed), 50);
  const whole = AudrenWallet.fromSeed(seed).recoverFromLedger(ledger);
  spent.add(bytesToHex(whole.notes.find((n) => n.amount === 7n).nullifierBytes));

  // What a refresh does: it reads one step and looks up the swaps of the spent notes it knows by then.
  const wallet = AudrenWallet.fromSeed(seed);
  const lookedUp = new Set();
  const first = readVaultNotes(wallet, ledger);
  assert.equal(first.channelScan.complete, false);
  assert.deepEqual(spentVaultNotes(first.notes, ledger), [], "the spent note is not known yet");
  markLookedUp(lookedUp, spentVaultNotes(first.notes, ledger));

  const looks = [];
  let step;
  do {
    step = continueVaultScan(wallet, ledger, lookedUp);
    looks.push(step.lookForSwaps);
  } while (!step.read.channelScan.complete && looks.length < 20);
  assert.equal(step.read.channelScan.complete, true);
  assert.deepEqual(spentVaultNotes(step.read.notes, ledger).map((n) => n.amount), [7n]);
  assert.deepEqual([looks.at(-1), looks.slice(0, -1).some(Boolean)], [true, false]);
  assert.equal(continueVaultScan(wallet, ledger, lookedUp).lookForSwaps, false, "not a second time");

  const src = readSource("components/DemoExperience.tsx");
  assert.match(src, /continueVaultScan\(wallet, ledger, swapLookups\.current\.spent\);[\s\S]{0,120}if \(lookForSwaps\) void syncAllRef\.current\?\.\(\{ force: true, auto: true \}\);/);
  assert.match(src, /const notesNow = wallet && syncedLedger \? readVaultNotes\(wallet, syncedLedger\)\.notes : \[\];/);
  assert.match(src, /const spentNotesForDefi = syncedLedger \? spentVaultNotes\(notesNow, syncedLedger\) : \[\];/);
});

test("An unfinished search is explained in plain words, and a short one does not flash a notice", () => {
  assert.deepEqual(vaultScanNotices(null), []);
  assert.deepEqual(vaultScanNotices({ complete: true, remainingChecks: 0, channelsAtRotationLimit: 0 }), []);
  assert.deepEqual(vaultScanNotices({ complete: false, remainingChecks: 1_000, channelsAtRotationLimit: 0 }), []);
  assert.match(vaultScanNotices({ complete: false, remainingChecks: 1e8, channelsAtRotationLimit: 0 })[0], /missing from your balance until this finishes\. They are safe/);
  assert.match(vaultScanNotices({ complete: true, remainingChecks: 0, channelsAtRotationLimit: 1 })[0], /^One sender has/);
});

test("A list of open swaps that could not be read is asked for again a few times, and the page says so", () => {
  assert.deepEqual(swapLookupNotices(0), []);
  for (let failures = 1; failures <= SWAP_LOOKUP_RETRIES; failures++) {
    assert.match(swapLookupNotices(failures)[0], /funds are safe in its escrow.*The page checks again shortly\.$/, String(failures));
  }
  assert.match(swapLookupNotices(SWAP_LOOKUP_RETRIES + 1)[0], /Refresh to check again\.$/, "no promise of a check that does not come");
  assert.ok(SWAP_LOOKUP_RETRY_MS >= 10_000, "a busy RPC gets time");

  const src = readSource("components/DemoExperience.tsx");
  assert.match(src, /setFailedSwapLookups\(\(failed\) => \(openEscrows\.ok \? 0 : failed \+ 1\)\);/);
  assert.match(src, /if \(syncing \|\| failedSwapLookups === 0 \|\| failedSwapLookups > SWAP_LOOKUP_RETRIES\) return;/);
  assert.match(src, /\.\.\.swapLookupNotices\(failedSwapLookups\)/);
});

test("Every read of the Vault's notes in the app goes through the stepwise scan", () => {
  for (const file of ["components/DemoExperience.tsx", "components/demo/DemoPermissionsView.tsx"]) {
    const src = readSource(file);
    assert.doesNotMatch(src, /\.recoverFromLedger\(/, file);
    assert.match(src, /readVaultNotes\(/, file);
  }
});
