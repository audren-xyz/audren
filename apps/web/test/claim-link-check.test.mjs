import assert from "node:assert/strict";
import test from "node:test";
import { ImtClient, MEMO_FLAG, NATIVE_SOL_ASSET, createBearerClaimLink, deriveNativeSolAssetId, sealBearerFundingMemo } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { CLAIM_LINK_LOOK_MS, claimLinkText, lookInLedger, readClaimLink, watchClaimLink } = await loadLib("claim-link-check");
const SOL = deriveNativeSolAssetId();
const made = createBearerClaimLink(NATIVE_SOL_ASSET, new Uint8Array(32).fill(7));

/** A pool in which the link got `amounts`, of which the first `claimed` were taken. */
function pool(amounts = [], claimed = 0) {
  const notes = amounts.map((amount) => sealBearerFundingMemo(made.wallet, amount, SOL));
  const ledger = {
    epoch: 0,
    leaves: notes.map((n) => n.cm),
    mails: [],
    memos: notes.map((n, globalPos) => ({ globalPos, flags: MEMO_FLAG.CONTACT_CH, viewTag: n.viewTag, payload: n.backup55 })),
    imt: ImtClient.fromNullifiers([]),
  };
  const found = made.wallet.recoverFromLedger(ledger).notes;
  assert.equal(found.length, amounts.length);
  return { ...ledger, imt: ImtClient.fromNullifiers(found.slice(0, claimed).map((note) => note.nullifierBytes)) };
}
const settle = () => new Promise((r) => setTimeout(r, 0));

test("A link is called claimed only when its funds are seen to have come and gone", () => {
  const state = (...args) => readClaimLink(made.link, pool(...args)).state;
  assert.equal(state([5n]), "claimable");
  assert.equal(state([5n, 7n], 1), "claimable", "one of two notes is left");
  assert.equal(state([5n], 1), "claimed");
  assert.equal(state(), "unfunded", "a link nobody has paid yet, or one of the other network");
});

test("A pasted link is read from Solana now, and again until it can be claimed", async () => {
  const pending = new Map();
  let id = 0;
  const timers = { set: (fn, ms) => (pending.set(++id, { fn, ms }), id), clear: (h) => pending.delete(h) };
  const tick = async () => {
    const due = [...pending.values()];
    pending.clear();
    for (const { fn, ms } of due) {
      assert.equal(ms, CLAIM_LINK_LOOK_MS);
      fn();
    }
    await settle();
  };
  // The sender's payment lands a moment after the link was pasted; one read fails in between.
  const answers = [pool(), new Error("rpc busy"), pool([5n])];
  const seen = [];
  const readLedger = async () => {
    const next = answers.shift() ?? assert.fail("read once too often");
    if (next instanceof Error) throw next;
    return next;
  };
  const stop = watchClaimLink({ link: made.link, readLedger, describeFailure: (e) => `Solana RPC: ${e.message}.`, onLook: (look) => seen.push(look), timers });
  await settle();
  assert.deepEqual(seen.map((l) => l.state), ["unfunded"]);
  await tick();
  assert.deepEqual([seen[1].state, seen[1].reason], ["unread", "Solana RPC: rpc busy."]);
  await tick();
  assert.equal(seen[2].state, "claimable");
  assert.equal(pending.size, 0, "nothing is left to wait for");
  stop();

  // Another link is pasted while this one is being read: its answer is dropped.
  const late = [];
  const stopLate = watchClaimLink({ link: made.link, readLedger: async () => pool(), describeFailure: String, onLook: (look) => late.push(look), timers });
  stopLate();
  await settle();
  assert.deepEqual([late.length, pending.size], [0, 0]);
});

test("A ledger the wallet read for itself never says that a link is empty, and never unclaims one", () => {
  assert.equal(lookInLedger(null, made.link, pool()), null, "that ledger can be older than the link");
  assert.equal(lookInLedger(null, made.link, pool([5n])).state, "claimable");
  assert.equal(lookInLedger(null, made.link, pool([5n], 1)).state, "claimed");
  const claimable = readClaimLink(made.link, pool([5n]));
  assert.equal(lookInLedger(claimable, made.link, pool([5n], 1)).state, "claimed", "somebody else was faster");
  const claimed = readClaimLink(made.link, pool([5n], 1));
  assert.equal(lookInLedger(claimed, made.link, pool([5n])), claimed, "an older ledger");
});

test("The text about a link says what is known, and names the other network when the link does", () => {
  const url = (query) => `https://audren.xyz/demo/${query}#claim=${made.link}`;
  const look = (state) => (state === "unread" ? { state, reason: "Solana RPC did not answer." } : { state });
  assert.equal(claimLinkText(null, made.link, "Mainnet"), "Checking this link on Solana…");
  assert.match(claimLinkText(look("claimed"), made.link, "Mainnet"), /was already claimed/);
  for (const state of ["unfunded", "unread"]) assert.doesNotMatch(claimLinkText(look(state), made.link, "Mainnet"), /claimed/, state);
  assert.match(claimLinkText(look("unread"), made.link, "Mainnet"), /could not be checked\. Solana RPC did not answer\./);
  assert.match(claimLinkText(look("unfunded"), made.link, "Devnet"), /^No funds have arrived on this link on Devnet yet\./);
  assert.match(claimLinkText(look("unfunded"), url("?cluster=devnet&tab=links"), "Mainnet"), /was made for Devnet, and you are on Mainnet\. Switch/);
  assert.match(claimLinkText(look("unfunded"), url("?tab=links"), "Devnet"), /was made for Mainnet, and you are on Devnet\. Switch/);
  assert.match(claimLinkText(look("unfunded"), url("?cluster=devnet&tab=links"), "Devnet"), /^No funds have arrived/);
});

test("The wallet looks a link up on Solana as soon as it is there, and claims only what that look showed", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  assert.match(wallet, /watchClaimLink\(\{ link: validClaim, readLedger: syncLedger, /);
  assert.match(wallet, /const claimInspection = claimLook\?\.state === "claimable" \? claimLook\.inspection : null;/);
  assert.doesNotMatch(wallet, /Already claimed or|claimed or has no/);
});
