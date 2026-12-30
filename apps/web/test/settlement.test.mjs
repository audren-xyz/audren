import assert from "node:assert/strict";
import test from "node:test";
import { buildSystemTransferIx, generateEd25519Signer } from "@audren-xyz/sdk";
import { loadLib, memoryStorage } from "./helpers/load-lib.mjs";

const {
  InDoubtBlockError,
  PaymentNotCompletedError,
  RecordNotStoredError,
  UNRESOLVED_CHECK_MS,
  announceOutcome,
  applyLedgerSnapshot,
  attemptCannotLand,
  SPENT_NOTE_ONLY_CAVEAT,
  createSelfPayGate,
  settleSelfPaidSpend,
  createSessionRecordStore,
  discardInDoubtSpends,
  findUnjudgeableSpends,
  guardMessageIsCurrent,
  guardNewSpend,
  guardNewTap,
  liveRecordIds,
  loadInDoubtSpends,
  loadInDoubtTaps,
  loadOutcomes,
  markFollowUpDone,
  markNewsRead,
  paymentNotices,
  reconcileInDoubtSpends,
  reconcileInDoubtTaps,
  recordScope,
  relayAndSettleSpend,
  relayAndSettleTap,
  resolveSpend,
  resolveTap,
  saveInDoubtSpends,
  saveInDoubtTaps,
  sendSpendThroughGateway,
  sendTapThroughGateway,
  spendIntentKey,
  unreadNewsIds,
  watchUnresolvedPayments,
} = await loadLib("settlement");
const { WalletGateway } = await loadLib("gateway-fee");
const { explainOperationError } = await loadLib("gateway-url");

const NF_A = "aa".repeat(32);
const NF_B = "bb".repeat(32);
const NF_C = "cc".repeat(32);
const OUT_1 = "11".repeat(32);
const OUT_2 = "22".repeat(32);
const SCOPE = recordScope("mainnet-beta", "wallet-a");
const PAY_ALICE = spendIntentKey({ kind: "send", assetMint: "USDC", amountAtomic: 5_000_000n, recipient: "alice" });
const PAY_BOB = spendIntentKey({ kind: "send", assetMint: "USDC", amountAtomic: 5_000_000n, recipient: "bob" });
const CARD = "CardPda1111111111111111111111111111111111111";
const CARD_2 = "CardPda2222222222222222222222222222222222222";

/** Chain double: which nullifiers are spent and which output commitments exist, as of a context slot. */
function chain() {
  const state = { spent: new Set(), outputs: new Set(), asOfSlot: 100n, blockHeight: undefined, unavailable: false, reads: 0 };
  return {
    state,
    readEvidence: async (entries) => {
      state.reads++;
      if (state.unavailable) throw new Error("NullifierPage #3 is older than MaspPool.nfCount; retry or use another RPC.");
      return {
        evidence: entries.map((e) =>
          state.spent.has(e.nfHex)
            ? { spent: true, outputsOnChain: new Set(e.attempts.flatMap((a) => a.outputCommitmentsHex).filter((h) => state.outputs.has(h))), spentInputs: new Set(state.spent) }
            : { spent: false, outputsOnChain: null, spentInputs: new Set(state.spent) },
        ),
        view: {
          ...(state.asOfSlot !== undefined ? { asOfSlot: state.asOfSlot } : {}),
          ...(state.blockHeight !== undefined ? { blockHeight: state.blockHeight } : {}),
        },
      };
    },
  };
}

function harness(storage = memoryStorage()) {
  const c = chain();
  let t = 0;
  /** Card address to what Solana shows for it; a card not listed is a card the node does not show. */
  const cards = new Map();
  const deps = {
    storage,
    scope: SCOPE,
    readEvidence: c.readEvidence,
    readCard: async (pda) => {
      const view = cards.get(pda);
      if (view instanceof Error) throw view;
      return view ?? { state: "unknown", asOfSlot: c.state.asOfSlot };
    },
    now: () => t,
    sleep: async (ms) => void (t += ms),
  };
  return { deps, chain: c.state, cards, storage, elapsed: () => t };
}

const accepted = async (handOff) => {
  await handOff.leaving();
  return { status: "confirmed", signatures: ["sig"] };
};
const refused = async (handOff) => {
  await handOff.leaving();
  throw new Error("HTTP 500");
};

function spend(over = {}) {
  return {
    assertFeeAllowed: () => {},
    nullifiersHex: [NF_A],
    intentKey: PAY_ALICE,
    recipientIds: ["alice"],
    outputCommitmentsHex: [OUT_1],
    sinceNfCount: 7,
    sinceNextSeq: 40,
    validUntilSlot: 700n,
    label: "Private payment of 5 USDC",
    viaGateway: true,
    signerBound: false,
    describeFailure: (e) => `Gateway reported: ${e.message}`,
    send: accepted,
    ...over,
  };
}
const toBobFromB = { nullifiersHex: [NF_B], intentKey: PAY_BOB, recipientIds: ["bob"] };

const newsOf = (h) => paymentNotices(h.storage, SCOPE).news.map((n) => n.text);
const openOf = (h) => paymentNotices(h.storage, SCOPE).open.map((n) => n.text);
/** The user reads every notice. */
const readNews = (h) => markNewsRead(h.deps, loadOutcomes(h.storage, SCOPE).map((o) => o.id));
const staysOpen = async (payment) => assert.equal((await payment).outcome, "open");

const attemptOf = (over = {}) => ({
  nullifiersHex: [NF_A],
  outputCommitmentsHex: [OUT_1],
  validUntilSlot: "700",
  signerBound: false,
  label: "x",
  standing: "refused",
  viaGateway: true,
  createdAtMs: 0,
  ...over,
});
const entryOf = (over = {}) => ({ nfHex: NF_A, intentKey: PAY_ALICE, recipientIds: ["alice"], sinceNfCount: 7, sinceNextSeq: 40, attempts: [attemptOf()], ...over });
const tap = (leafIdx, over = {}) => ({
  cardPda: CARD,
  leafIdx,
  expirySlot: "600",
  recipientIds: ["merchant"],
  label: `Card payment #${leafIdx + 1}`,
  standing: "refused",
  viaGateway: true,
  createdAtMs: 0,
  ...over,
});

// ----------------------------------------------------------------------------- Vault spends

test("A gateway that reports confirmed without landing the payment is not believed", async () => {
  const h = harness();
  const res = await relayAndSettleSpend(h.deps, spend());
  assert.equal(res.outcome, "open");
  assert.ok(h.elapsed() >= 43_000 && h.elapsed() <= 45_000, "Solana is polled for about 45 s");
  const [record] = loadInDoubtSpends(h.storage, SCOPE);
  assert.equal(record.attempts[0].standing, "accepted");
  assert.deepEqual(record.attempts[0].outputCommitmentsHex, [OUT_1]);
  assert.deepEqual(record.recipientIds, ["alice"]);
});

test("A payment counts as landed only when its own outputs are on chain", async () => {
  const h = harness();
  let reads = 0;
  const base = h.deps.readEvidence;
  h.deps.readEvidence = async (entries) => {
    if (++reads === 3) {
      h.chain.spent.add(NF_A);
      h.chain.outputs.add(OUT_1);
    }
    return base(entries);
  };
  const res = await relayAndSettleSpend(h.deps, spend({ send: async (handOff) => (await handOff.leaving(), { status: "submitted", signatures: [] }) }));
  assert.equal(res.outcome, "landed");
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0);
});

test("A spent note whose outputs belong to an earlier attempt is reported as that earlier payment, not as this one", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ label: "First attempt", send: refused })));
  // The gateway kept the first proof and lands it while the retry is in flight.
  const retry = await relayAndSettleSpend(
    h.deps,
    spend({
      label: "Second attempt",
      outputCommitmentsHex: [OUT_2],
      send: async (handOff) => {
        await handOff.leaving();
        h.chain.spent.add(NF_A);
        h.chain.outputs.add(OUT_1);
        return { status: "confirmed", signatures: ["sig"] };
      },
    }),
  );
  assert.deepEqual(retry, { id: `spend:${NF_A}`, outcome: "earlier_landed", earlierLabel: "First attempt" });
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0);
});

test("A payment that landed after it was reported as failed stops the next one until the user has read it, in any tab", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ label: "Payment to Alice", send: refused })));
  assert.match(openOf(h)[0], /^It is not known yet whether your payment to Alice went through\./);
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_1);
  let sent = 0;
  const again = (nf, out) => spend({ nullifiersHex: [nf], outputCommitmentsHex: [out], send: async (handOff) => (await handOff.leaving(), sent++, { status: "confirmed", signatures: [] }) });

  // The background check of one page settles the record. That page goes away before anybody read what it found.
  await reconcileInDoubtSpends(h.deps, null, { background: true });
  assert.equal(liveRecordIds(h.storage, SCOPE).size, 0);
  // A page opened later, or another tab, sees the news and lets nothing out before it is read, however often it is tried.
  const later = { ...harness(h.storage).deps, readEvidence: h.deps.readEvidence };
  for (const attempt of [1, 2, 3]) {
    await assert.rejects(relayAndSettleSpend(later, again(NF_B, OUT_2)), (e) => {
      assert.equal(e.reason, "unread_news", `attempt ${attempt}`);
      assert.deepEqual(e.refersTo, [`spend:${NF_A}`]);
      return /^The new payment was not sent, because there is news about an earlier one\./.test(e.message);
    });
    await assert.rejects(guardNewTap(later, { cardPda: CARD, recipientIds: ["merchant"] }), (e) => e.reason === "unread_news");
  }
  assert.equal(sent, 0);
  assert.deepEqual(newsOf(h), ["Payment to Alice went through: Solana shows it. Do not send it again."]);

  await markNewsRead(later, [`spend:${NF_A}`]);
  assert.deepEqual(loadOutcomes(h.storage, SCOPE), [], "read, and nothing left to do: the record is complete");
  assert.equal((await relayAndSettleSpend(later, again(NF_B, OUT_2))).outcome, "open", "the user knows, and may pay again");
});

test("News that appears while a new payment is being proved stops it before it leaves", async () => {
  const h = harness();
  const tellFirst = async (handOff, ...args) => {
    await announceOutcome(h.deps, { id: `spend:${NF_C}`, state: "landed", news: { text: "x went through.", stopsNext: true }, todo: [] });
    await handOff.leaving(...args);
    assert.fail("the payment left");
  };
  await assert.rejects(relayAndSettleSpend(h.deps, spend({ send: tellFirst })), (e) => e.reason === "unread_news");
  const card = tapHarness();
  h.deps = card.deps;
  await assert.rejects(relayAndSettleTap(card.deps, pay({ send: (handOff) => tellFirst(handOff, { leafIdx: 4, expirySlot: 600n }) })), (e) => e.reason === "unread_news");
  assert.equal(liveRecordIds(card.storage, SCOPE).size, 0);
});

test("Every record ends in one of four states, and the user is told each time, once", async () => {
  const ends = {
    landed: [(c) => { c.spent.add(NF_A); c.outputs.add(OUT_1); }, /went through: Solana shows it\. Do not send it again\.$/, true],
    expired: [(c) => { c.asOfSlot = 701n; }, /did not go through and can no longer land\. Nothing was paid and the funds have not moved, so you can try again\. What was reported when it was sent: Gateway reported: HTTP 500$/, false],
    failed: [(c) => { c.spent.add(NF_A); }, /did not go through\. Its funds were spent by a transaction this browser did not make/, true],
    unknown: [(c) => { c.spent.add(NF_A); }, /Solana shows these funds were spent\. .*check that the destination received it\.$/, true, []],
  };
  for (const [state, [happen, text, stopsNext, outputCommitmentsHex = [OUT_1]]] of Object.entries(ends)) {
    const h = harness();
    await staysOpen(relayAndSettleSpend(h.deps, spend({ outputCommitmentsHex, send: refused })));
    assert.equal(openOf(h).length, 1);
    happen(h.chain);
    await reconcileInDoubtSpends(h.deps, null);
    const [outcome] = loadOutcomes(h.storage, SCOPE);
    assert.equal(outcome.state, state);
    assert.match(outcome.news.text, text);
    assert.deepEqual([newsOf(h).length, openOf(h).length], [1, 0], state);
    assert.equal(unreadNewsIds(h.storage, SCOPE).size, stopsNext ? 1 : 0);
    if (stopsNext) await assert.rejects(guardNewSpend(h.deps, toBobFromB), (e) => e.reason === "unread_news", state);
    else await assert.doesNotReject(guardNewSpend(h.deps, toBobFromB), "nothing was paid, so nothing can be paid twice");
    await readNews(h);
    await reconcileInDoubtSpends(h.deps, null);
    assert.deepEqual([newsOf(h), openOf(h)], [[], []], "told once");
  }
});

test("A record stays when its outcome cannot be stored", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  const set = h.storage.setItem.bind(h.storage);
  h.storage.setItem = (key, value) => {
    if (key.includes("outcomes")) throw new Error("QuotaExceededError");
    set(key, value);
  };
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_1);
  await reconcileInDoubtSpends(h.deps, null);
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 1, "nothing is forgotten before the user can be told");
  h.storage.setItem = set;
  await reconcileInDoubtSpends(h.deps, null);
  assert.match(newsOf(h)[0], /went through/);
});

test("A payment that is sent again takes back the news that its first try had expired", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  h.chain.asOfSlot = 701n;
  await reconcileInDoubtSpends(h.deps, null);
  assert.match(newsOf(h)[0], /can no longer land/);
  await staysOpen(relayAndSettleSpend(h.deps, spend({ validUntilSlot: 1_400n, outputCommitmentsHex: [OUT_2] })));
  assert.deepEqual(newsOf(h), []);
  assert.match(openOf(h)[0], /^Private payment of 5 USDC is on its way/);
});

test("What follows from a payment is stored with it and says for each proof whether it landed", async () => {
  const contact = (n) => ({ kind: "contact", contact: { peerOwnerPkHex: n } });
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused, followUps: [contact("first")] })));
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused, outputCommitmentsHex: [OUT_2], followUps: [contact("second")] })));
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_2);
  await reconcileInDoubtSpends(h.deps, null);
  const [outcome] = loadOutcomes(h.storage, SCOPE);
  assert.deepEqual(outcome.todo.map((t) => [t.followUp.contact.peerOwnerPkHex, t.landed]), [["first", false], ["second", true]]);
  await readNews(h);
  assert.equal(loadOutcomes(h.storage, SCOPE).length, 1, "read, but not done");
  for (const task of outcome.todo) await markFollowUpDone(h.deps, outcome.id, task);
  assert.deepEqual(loadOutcomes(h.storage, SCOPE), []);

  // A self-paid payment that stopped halfway can never land, so what was prepared for it can be cleared.
  const stopped = harness();
  await assert.rejects(relayAndSettleSpend(stopped.deps, spend({ viaGateway: false, signerBound: true, send: refused, followUps: [contact("x")] })), PaymentNotCompletedError);
  assert.deepEqual(loadOutcomes(stopped.storage, SCOPE).map((o) => [o.state, o.news, o.todo[0].landed]), [["failed", undefined, false]]);
  // One whose spent note says nothing about who spent it is not taken as either.
  const unknown = harness();
  await relayAndSettleSpend(unknown.deps, spend({ outputCommitmentsHex: [], followUps: [contact("x")], send: async (handOff) => { await handOff.leaving(); unknown.chain.spent.add(NF_A); return { status: "confirmed", signatures: [] }; } }));
  assert.equal(loadOutcomes(unknown.storage, SCOPE)[0].todo[0].landed, null);
});

test("A payment that creates no note of its own completes with a caveat, and is recorded as confirmed by the spent note only", async () => {
  // Withdrawing everything, or loading a Card with an exact note, leaves nothing on chain but the nullifier.
  const h = harness();
  const res = await relayAndSettleSpend(
    h.deps,
    spend({
      label: "Withdrawal of 5 USDC",
      outputCommitmentsHex: [],
      send: async (handOff) => {
        await handOff.leaving();
        h.chain.spent.add(NF_A);
        return { status: "confirmed", signatures: ["gateway-reported-signature"] };
      },
    }),
  );
  // The wallet shows it as completed, with one plain line; it is not an ordinary landing.
  assert.deepEqual(res, { id: `spend:${NF_A}`, outcome: "unattributable", reportedSignatures: ["gateway-reported-signature"] });
  const caveat =
    "Solana shows these funds were spent. A payment that leaves no private change cannot be told apart from another spend of the same funds, so if this seed is also open on another device, check that the destination received it.";
  assert.equal(SPENT_NOTE_ONLY_CAVEAT, caveat);
  assert.deepEqual(newsOf(h), [`Withdrawal of 5 USDC: ${caveat}`]);
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0, "the record is settled like any other");
  const confirmationOf = (at) => loadOutcomes(at.storage, SCOPE)[0].confirmation;
  assert.equal(confirmationOf(h), undefined, "nothing on chain names this payment");

  // A payment whose own note is on chain is recorded as that; a gateway's signature is still not kept.
  const withNote = harness();
  await relayAndSettleSpend(
    withNote.deps,
    spend({ send: async (handOff) => { await handOff.leaving(); withNote.chain.spent.add(NF_A); withNote.chain.outputs.add(OUT_1); return { status: "confirmed", signatures: ["gateway-reported-signature"] }; } }),
  );
  assert.deepEqual(confirmationOf(withNote), { confirmedBy: "own_outputs" });
  // The wallet's own broadcast whose signature its RPC confirmed is a plain landing, with its own signature.
  const own = harness();
  const selfPaid = await relayAndSettleSpend(
    own.deps,
    spend({
      viaGateway: false,
      signerBound: true,
      outputCommitmentsHex: [],
      send: async (handOff) => {
        await handOff.leaving();
        await handOff.settling({ lastValidBlockHeight: 5_000n });
        return { status: "confirmed", signatures: ["funding-signature", "own-settling-signature"] };
      },
    }),
  );
  assert.equal(selfPaid.outcome, "landed");
  assert.deepEqual(confirmationOf(own), { confirmedBy: "own_transaction", txSignature: "own-settling-signature" });

  // A gateway that answered with an error, and then the note is spent: the same outcome and the same one sentence.
  const failed = harness();
  const afterError = await relayAndSettleSpend(
    failed.deps,
    spend({ label: "Withdrawal of 5 USDC", outputCommitmentsHex: [], send: async (handOff) => { await handOff.leaving(); failed.chain.spent.add(NF_A); throw new Error("HTTP 500"); } }),
  );
  assert.deepEqual(afterError, { id: `spend:${NF_A}`, outcome: "unattributable", reportedSignatures: [] });
  assert.deepEqual(newsOf(failed), newsOf(h));

  // A note-creating attempt that is not on chain next to a note-less one: still not attributable.
  const mixed = entryOf({ attempts: [attemptOf(), attemptOf({ outputCommitmentsHex: [] })] });
  const spentInputs = new Set([NF_A]);
  assert.equal(resolveSpend(mixed, { spent: true, outputsOnChain: new Set(), spentInputs }, { asOfSlot: 1n }).state, "spent_unattributable");
  assert.deepEqual(resolveSpend(mixed, { spent: true, outputsOnChain: new Set([OUT_1]), spentInputs }, { asOfSlot: 1n }), { state: "landed", attemptIndex: 0 });
});

test("A payment from two notes is not taken as made when only one of them is spent", async () => {
  const h = harness();
  const withdrawal = { label: "Withdrawal of 5 USDC", nullifiersHex: [NF_A, NF_B], outputCommitmentsHex: [] };
  h.deps.readEvidence = async (entries) => ({
    evidence: entries.map(() => ({ spent: true, outputsOnChain: null, spentInputs: new Set([NF_A]) })),
    view: { asOfSlot: 101n },
  });
  const res = await relayAndSettleSpend(h.deps, spend(withdrawal));
  assert.equal(res.outcome, "open");
  await applyLedgerSnapshot(h.deps, { nfCount: 9, hasNullifier: (nf) => nf === NF_A, outputsSince: () => new Set() });
  assert.equal(liveRecordIds(h.storage, SCOPE).size, 0);
  assert.match(newsOf(h)[0], /^Withdrawal of 5 USDC did not go through\. Its funds were spent by a transaction this browser did not make/);

  const both = harness();
  both.chain.spent.add(NF_A).add(NF_B);
  assert.equal((await relayAndSettleSpend(both.deps, spend(withdrawal))).outcome, "unattributable");
});

test("A payment recorded while the guard was still reading stops the new one, whoever it pays", async () => {
  const cardLoad = (nf) => ({ nullifiersHex: [nf], recipientIds: [], intentKey: spendIntentKey({ kind: "card_load", assetMint: "SOL", amountAtomic: 10_000n, recipient: CARD }) });
  const h = harness();
  saveInDoubtTaps(h.storage, SCOPE, [tap(4, { cardPda: CARD_2 })]);
  // The other tab records its own load of the same Card while this tab reads the unrelated tap.
  h.deps.readCard = async () => {
    if (loadInDoubtSpends(h.storage, SCOPE).length === 0) saveInDoubtSpends(h.storage, SCOPE, [entryOf({ ...cardLoad(NF_B), nfHex: NF_B, attempts: [attemptOf({ nullifiersHex: [NF_B] })] })]);
    return { state: "open", nextTap: 4, asOfSlot: 100n };
  };
  let left = false;
  const send = async (handOff) => { await handOff.leaving(); left = true; return { status: "confirmed", signatures: [] }; };
  await assert.rejects(relayAndSettleSpend(h.deps, spend({ ...cardLoad(NF_A), send })), (e) => e.reason === "may_still_land");
  assert.equal(left, false);

  // The same holds when the note's earlier record had expired: the guard drops that one, and the other tab
  // records a new payment from the same note.
  const reused = harness();
  reused.chain.asOfSlot = 800n;
  saveInDoubtSpends(reused.storage, SCOPE, [entryOf({ ...cardLoad(NF_B), nfHex: NF_B, attempts: [attemptOf({ nullifiersHex: [NF_B] })] })]);
  saveInDoubtTaps(reused.storage, SCOPE, [tap(4, { cardPda: CARD_2, expirySlot: "900" })]);
  reused.deps.readCard = async () => {
    assert.equal(loadInDoubtSpends(reused.storage, SCOPE).length, 0, "the expired record is gone by now");
    saveInDoubtSpends(reused.storage, SCOPE, [entryOf({ ...cardLoad(NF_B), nfHex: NF_B, attempts: [attemptOf({ nullifiersHex: [NF_B], validUntilSlot: "1500" })] })]);
    return { state: "open", nextTap: 4, asOfSlot: 800n };
  };
  await assert.rejects(relayAndSettleSpend(reused.deps, spend({ ...cardLoad(NF_A), validUntilSlot: 1_500n, send })), (e) => e.reason === "may_still_land");
  assert.equal(left, false);
});

test("A repeat adds what it knows about the recipient to the record it joins", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ recipientIds: ["alice"], send: refused })));
  await staysOpen(relayAndSettleSpend(h.deps, spend({ recipientIds: ["alice", "alice-address"], outputCommitmentsHex: [OUT_2], send: refused })));
  const [record] = loadInDoubtSpends(h.storage, SCOPE);
  assert.deepEqual([record.recipientIds, record.attempts.length], [["alice", "alice-address"], 2]);
  await assert.rejects(guardNewTap(h.deps, { cardPda: CARD, recipientIds: ["alice-address"] }), (e) => e.reason === "same_recipient");
});

test("A note that is still unresolved can be reused only for the same payment", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  let relayed = 0;
  const toBob = spend({ intentKey: PAY_BOB, recipientIds: ["bob"], outputCommitmentsHex: [OUT_2], send: async (handOff) => (await handOff.leaving(), relayed++, { status: "confirmed", signatures: [] }) });
  await assert.rejects(relayAndSettleSpend(h.deps, toBob), (e) => {
    assert.ok(e instanceof InDoubtBlockError);
    assert.equal(e.reason, "different_payment");
    assert.match(e.message, /Private payment of 5 USDC/);
    return true;
  });
  assert.equal(relayed, 0, "the different payment never left the browser");

  const sameAgain = await relayAndSettleSpend(h.deps, spend({ outputCommitmentsHex: [OUT_2] }));
  assert.equal(sameAgain.outcome, "open", "the same payment may be repeated on the same note");
  assert.equal(loadInDoubtSpends(h.storage, SCOPE)[0].attempts.length, 2);
});

test("While a proof can still land, a spend from other funds is refused", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  await assert.rejects(guardNewSpend(h.deps, { nullifiersHex: [NF_B], intentKey: PAY_ALICE, recipientIds: ["alice"] }), (e) => e.reason === "may_still_land");

  const otherWallet = { ...h.deps, scope: recordScope("mainnet-beta", "wallet-b") };
  await assert.doesNotReject(guardNewSpend(otherWallet, { nullifiersHex: [NF_B], intentKey: PAY_ALICE, recipientIds: ["alice"] }), "records are kept per wallet");
  const otherCluster = { ...h.deps, scope: recordScope("devnet", "wallet-a") };
  await assert.doesNotReject(guardNewSpend(otherCluster, { nullifiersHex: [NF_B], intentKey: PAY_ALICE, recipientIds: ["alice"] }));
});

test("A payment from two notes ties up both of them", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ nullifiersHex: [NF_A, NF_B], send: refused })));
  // The second note alone, for another payment: both proofs could settle.
  await assert.rejects(guardNewSpend(h.deps, { nullifiersHex: [NF_B], intentKey: PAY_BOB, recipientIds: ["bob"] }), (e) => e.reason === "may_still_land");
  await assert.rejects(guardNewSpend(h.deps, { nullifiersHex: [NF_B, NF_C], intentKey: PAY_ALICE, recipientIds: ["alice"] }), InDoubtBlockError);
  // The first note again for another payment: refused as a different payment from tied-up funds.
  await assert.rejects(guardNewSpend(h.deps, { nullifiersHex: [NF_A, NF_C], intentKey: PAY_BOB, recipientIds: ["bob"] }), (e) => e.reason === "different_payment");
  // The same payment again, sharing the first note: Solana accepts at most one of the two proofs.
  await assert.doesNotReject(guardNewSpend(h.deps, { nullifiersHex: [NF_A, NF_C], intentKey: PAY_ALICE, recipientIds: ["alice"] }));
});

test("A repeat that pairs a note of the first attempt with another one is settled together with that attempt", async () => {
  // The first attempt spends A and B. The repeat selects C first, and A.
  const first = () => spend({ label: "First attempt", nullifiersHex: [NF_A, NF_B], send: refused });
  const repeat = (send) => spend({ label: "Repeat", nullifiersHex: [NF_C, NF_A], outputCommitmentsHex: [OUT_2], send });
  const during = async (change) => {
    const h = harness();
    await staysOpen(relayAndSettleSpend(h.deps, first()));
    let recorded;
    const outcome = await relayAndSettleSpend(h.deps, repeat(async (handOff) => {
      await handOff.leaving();
      recorded = loadInDoubtSpends(h.storage, SCOPE);
      change(h.chain);
      return { status: "submitted", signatures: [] };
    }));
    assert.deepEqual(recorded.map((e) => [e.nfHex, e.attempts.map((a) => a.label)]), [[NF_A, ["First attempt", "Repeat"]]]);
    return { outcome, news: newsOf(h), left: loadInDoubtSpends(h.storage, SCOPE).length };
  };
  const firstLands = await during((c) => { c.spent.add(NF_A).add(NF_B); c.outputs.add(OUT_1); });
  assert.deepEqual(firstLands.outcome, { id: `spend:${NF_A}`, outcome: "earlier_landed", earlierLabel: "First attempt" });
  assert.equal(firstLands.left, 0);
  const repeatLands = await during((c) => { c.spent.add(NF_C).add(NF_A); c.outputs.add(OUT_2); });
  assert.deepEqual([repeatLands.outcome.outcome, repeatLands.left], ["landed", 0]);
  const neither = await during((c) => { c.asOfSlot = 701n; });
  assert.equal(neither.outcome.outcome, "not_paid");
  assert.match(neither.news[0], /^Repeat did not go through and can no longer land\. Nothing was paid/);
  assert.equal(neither.left, 0);
});

test("Expiry is judged from the slot of the same read that says not spent", async () => {
  const attempt = attemptOf();
  assert.equal(attemptCannotLand(attempt, { asOfSlot: 700n }), false);
  assert.equal(attemptCannotLand(attempt, { asOfSlot: 701n }), true);
  assert.equal(attemptCannotLand(attempt, {}), false, "without a context slot nothing is judged expired");

  const entry = entryOf();
  assert.equal(resolveSpend(entry, { spent: false, outputsOnChain: null }, { asOfSlot: 650n }).state, "alive");
  assert.equal(resolveSpend(entry, { spent: false, outputsOnChain: null }, { asOfSlot: 701n }).state, "expired");
  assert.equal(resolveSpend(entry, { spent: true, outputsOnChain: null }, { asOfSlot: 701n }).state, "spent_unattributed");

  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  h.chain.asOfSlot = 700n;
  await assert.rejects(guardNewSpend(h.deps, toBobFromB), InDoubtBlockError);
  h.chain.asOfSlot = 701n;
  await assert.doesNotReject(guardNewSpend(h.deps, toBobFromB));
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0);
});

test("A transaction's expiry ends a proof only when nobody but the wallet's own signer can submit that proof", async () => {
  // A proof anyone may submit stays live until its own last slot, whatever happened to one transaction carrying it.
  const open = attemptOf({ signerBound: false, lastValidBlockHeight: "5000", validUntilSlot: "1900" });
  assert.equal(attemptCannotLand(open, { asOfSlot: 600n, blockHeight: 9_999n }), false);
  assert.equal(attemptCannotLand(open, { asOfSlot: 1_901n, blockHeight: 9_999n }), true);

  // Bound to a signer only the wallet holds, it is over once the one transaction that signer signed has expired.
  const bound = attemptOf({ signerBound: true, lastValidBlockHeight: "5000", validUntilSlot: "1900", viaGateway: false });
  assert.equal(attemptCannotLand(bound, { asOfSlot: 600n, blockHeight: 5_000n }), false);
  assert.equal(attemptCannotLand(bound, { asOfSlot: 600n, blockHeight: 5_001n }), true);
  assert.equal(attemptCannotLand(bound, { blockHeight: 9_999n }), false, "a block height without the read's slot decides nothing");
  assert.equal(attemptCannotLand({ ...bound, lastValidBlockHeight: undefined }, { asOfSlot: 600n, blockHeight: 9_999n }), false);

  const selfPaid = (signerBound) =>
    spend({
      viaGateway: false,
      signerBound,
      validUntilSlot: 1_900n,
      send: async (handOff) => {
        await handOff.leaving();
        await handOff.settling({ lastValidBlockHeight: 5_000n });
        throw new Error("confirmation timed out");
      },
    });

  const h = harness();
  h.chain.blockHeight = 4_990n;
  await staysOpen(relayAndSettleSpend(h.deps, selfPaid(true)));
  assert.equal(loadInDoubtSpends(h.storage, SCOPE)[0].attempts[0].lastValidBlockHeight, "5000");
  h.chain.blockHeight = 5_000n;
  await assert.rejects(guardNewSpend(h.deps, toBobFromB), /until its transaction expires/);
  h.chain.blockHeight = 5_001n;
  await assert.doesNotReject(guardNewSpend(h.deps, toBobFromB), "well before the proof's own slot 1,900");

  const unbound = harness();
  unbound.chain.blockHeight = 4_990n;
  await staysOpen(relayAndSettleSpend(unbound.deps, selfPaid(false)));
  unbound.chain.blockHeight = 5_001n;
  await assert.rejects(guardNewSpend(unbound.deps, toBobFromB), (e) => e.reason === "may_still_land", "an unbound proof can be replayed by anyone");
  unbound.chain.asOfSlot = 1_901n;
  await assert.doesNotReject(guardNewSpend(unbound.deps, toBobFromB));
});

test("The record is stored before the first proof byte is published, and the settling transaction is recorded before it is sent", async () => {
  const h = harness();
  const seen = [];
  await staysOpen(
    relayAndSettleSpend(
      h.deps,
      spend({
        viaGateway: false,
        signerBound: true,
        send: async (handOff) => {
          seen.push(loadInDoubtSpends(h.storage, SCOPE).length);
          await assert.rejects(handOff.settling({ lastValidBlockHeight: 1n }), /not recorded/, "a settling transaction without a record is refused");
          await handOff.leaving();
          const [afterLeaving] = loadInDoubtSpends(h.storage, SCOPE);
          seen.push(afterLeaving.attempts[0].signerBound, afterLeaving.attempts[0].lastValidBlockHeight);
          await handOff.settling({ lastValidBlockHeight: 5_000n });
          seen.push(loadInDoubtSpends(h.storage, SCOPE)[0].attempts[0].lastValidBlockHeight);
          throw new Error("dropped");
        },
      }),
    ),
  );
  assert.deepEqual(seen, [0, true, undefined, "5000"]);
});

test("A self-paid payment that stops after publishing proof bytes is an unfinished payment, never 'nothing was sent'", async () => {
  const h = harness();
  const stale = new Error("Solana RPC returned an older state than this wallet already saw.");
  let caught;
  await relayAndSettleSpend(
    h.deps,
    spend({
      label: "Private payment of 5 USDC",
      viaGateway: false,
      signerBound: true,
      describeFailure: (e) => e.message,
      send: async (handOff) => {
        await handOff.leaving(); // proof uploads start here
        throw stale; // the flow stops before the settling transaction is signed
      },
    }),
  ).catch((e) => (caught = e));
  assert.ok(caught instanceof PaymentNotCompletedError);
  assert.equal(caught.cause, stale);
  assert.match(caught.message, /^Private payment of 5 USDC was not made\. It stopped before its last step, so nothing was paid and nothing can be paid from it later\./);
  assert.match(caught.message, /older state than this wallet already saw/);
  assert.equal(/nothing was sent/i.test(caught.message), false);
  // The wallet's signer never signs the settling transaction, so the proof cannot land and other payments are free.
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0);
  await assert.doesNotReject(guardNewSpend(h.deps, toBobFromB));

  // The same failure with a proof a gateway holds leaves the outcome open and the record in place.
  const gw = harness();
  await staysOpen(relayAndSettleSpend(gw.deps, spend({ send: async (handOff) => { await handOff.leaving(); throw stale; } })));
  assert.equal(loadInDoubtSpends(gw.storage, SCOPE).length, 1);
});

test("A self-paid payment the wallet's own RPC confirmed has landed, whether or not it creates a note", async () => {
  const confirmed = async (handOff) => {
    await handOff.leaving();
    await handOff.settling({ lastValidBlockHeight: 5_000n });
    return { status: "confirmed", signatures: ["own-signature"] };
  };
  const h = harness();
  const res = await relayAndSettleSpend(h.deps, spend({ viaGateway: false, signerBound: true, outputCommitmentsHex: [], send: confirmed }));
  assert.deepEqual(res, { id: `spend:${NF_A}`, outcome: "landed", confirmedBy: "own_transaction", reportedSignatures: ["own-signature"] });
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0);

  // A flow that returns without having signed a settling transaction has confirmed nothing.
  const unsigned = harness();
  const notSettled = await relayAndSettleSpend(unsigned.deps, spend({ viaGateway: false, signerBound: true, send: accepted }));
  assert.equal(notSettled.outcome, "open");
  assert.equal(loadInDoubtSpends(unsigned.storage, SCOPE).length, 1);

  // The note is spent by this transaction, so an earlier attempt for the same payment is settled with it and
  // is not told afterwards as a payment that failed.
  const retry = harness();
  await staysOpen(relayAndSettleSpend(retry.deps, spend({ label: "First attempt", send: refused })));
  const second = await relayAndSettleSpend(
    retry.deps,
    spend({
      label: "Second attempt",
      viaGateway: false,
      signerBound: true,
      outputCommitmentsHex: [OUT_2],
      send: async (handOff) => {
        const out = await confirmed(handOff);
        retry.chain.spent.add(NF_A);
        retry.chain.outputs.add(OUT_2);
        return out;
      },
    }),
  );
  assert.equal(second.outcome, "landed");
  assert.deepEqual(loadInDoubtSpends(retry.storage, SCOPE), []);
  assert.deepEqual(newsOf(retry), ["Second attempt went through: Solana shows it. Do not send it again."]);
});

test("A settling transaction refused over a stale witness is replaced until the proof expires", async () => {
  const { signer } = generateEd25519Signer();
  const blockhash = "11111111111111111111111111111112";
  const stale = (sig) => new Error(`Transaction ${sig} failed on-chain: {"InstructionError":[0,{"Custom":7141}]}`);
  /** `answers[i]` is what attempt i meets: an error to throw, or null when it lands. */
  const run = async (answers, { validUntilSlot = 1_000n, slots = [], heights = [], now } = {}) => {
    const log = { heights: [], builds: [], fees: [], signatures: [] };
    const gate = createSelfPayGate({ onSettlementBroadcast: async (tx) => void log.heights.push(tx.lastValidBlockHeight) });
    const outcome = await settleSelfPaidSpend({
      gate,
      signer,
      validUntilSlot,
      config: { computeUnitLimit: 1_000, priorityFeeLamports: 2_000n },
      sleep: async () => {},
      now,
      build: async (retry) => {
        assert.ok(log.builds.length < 60, "the retries never end");
        log.builds.push(retry);
        return [buildSystemTransferIx({ from: signer.publicKey, to: signer.publicKey, lamports: 1n })];
      },
      rpc: {
        getLatestBlockhash: async () => ({ blockhash, lastValidBlockHeight: heights[log.signatures.length] ?? 500 + log.signatures.length }),
        getSlot: async () => slots[log.signatures.length - 1] ?? 100,
        sendRawTransaction: async (wire, opts) => {
          // The u64 priority fee is the first config value, right behind the account list.
          log.fees.push(new DataView(wire.buffer, wire.byteOffset).getBigUint64(42 + 32 * wire[41], true));
          log.signatures.push(opts.expectedSignature);
          const answer = answers[log.signatures.length - 1];
          if (answer) throw answer === "stale" ? stale(opts.expectedSignature) : answer;
          return opts.expectedSignature;
        },
        confirmTransaction: async () => ({ slot: 77 }),
      },
    }).catch((error) => ({ error }));
    return { outcome, log };
  };

  const landed = await run(["stale", "stale", "stale", null]);
  assert.deepEqual(landed.outcome, { signature: landed.log.signatures[3], slot: 77 });
  assert.deepEqual(landed.log.builds, [false, true, true, true], "every replacement asks for a fresh witness");
  assert.deepEqual(landed.log.fees, [2_000n, 4_000n, 8_000n, 16_000n]);
  assert.deepEqual(landed.log.heights, [500n, 501n, 502n, 503n], "each replacement is recorded before it is signed");

  // An RPC that names a lower height cannot shorten the time in which an earlier transaction may still land.
  assert.deepEqual((await run(["stale", null], { heights: [500, 400] })).log.heights, [500n, 500n]);
  // A preflight refusal has the same code in another notation. A full nullifier queue (7151) is answered the same way:
  // the replacement comes from the ledger as it is then, and the note stays usable.
  for (const code of ["0x1be5", "0x1bef"]) {
    const retried = await run([new Error(`Transaction simulation failed: custom program error: ${code}`), null]);
    assert.equal(retried.outcome.slot, 77, code);
    assert.deepEqual(retried.log.builds, [false, true], code);
  }
  const other = await run([new Error("Transaction simulation failed: custom program error: 0x1bdd"), null]);
  assert.equal(other.log.signatures.length, 1, "any other refusal stops the payment");

  const expired = await run(Array(9).fill("stale"), { slots: [100, 500, 990] });
  assert.match(expired.outcome.error.message, /7141/);
  assert.equal(expired.log.signatures.length, 3, "nothing is signed once the proof is about to expire");

  // An RPC whose slot stands still cannot keep the wallet signing: the tries and the time have limits of their own.
  const stopped = await run(Array(80).fill("stale"));
  assert.equal(stopped.log.signatures.length, 8);
  assert.match(explainOperationError(stopped.outcome.error), /^Solana refused it 8 times because other payments changed the ledger first, so the wallet stopped trying\.$/);
  // The time runs out while a refusal is awaited, or while the ledger is read again: nothing is signed after it.
  for (const [startsAt, step, signed] of [[0, 50_000, 2], [0, 130_000, 1], [0, 30_000, 2]]) {
    let clock = startsAt;
    const slow = await run(Array(80).fill("stale"), { now: () => (clock += step) });
    assert.equal(slow.log.signatures.length, signed, `a clock that moves ${step} ms at every look`);
    assert.match(slow.outcome.error.message, new RegExp(`refused it ${signed} time`));
    assert.match(explainOperationError(slow.outcome.error), /so the wallet stopped trying/);
    assert.equal(slow.log.heights.length, signed, "a replacement that is not signed is not recorded either");
  }

  for (const other of [new Error('failed on-chain: {"InstructionError":[0,{"Custom":7107}]}'), new Error("confirmation timed out after 60000 ms")]) {
    const once = await run([other, null]);
    assert.equal(once.outcome.error, other);
    assert.equal(once.log.signatures.length, 1);
  }
});

test("On the self-paid route the payment is recorded before its first proof upload, and the signer settles once", async () => {
  const h = harness();
  const log = [];
  /** The self-paid flow as the wallet runs it: proof uploads, then one settling transaction. */
  const selfPay = (uploads, afterUploads) => async (handOff) => {
    const gate = createSelfPayGate({ onProofPublish: () => handOff.leaving(), onSettlementBroadcast: (tx) => handOff.settling(tx) });
    for (let i = 0; i < uploads; i++) {
      await gate.beforeProofBytes();
      log.push(`upload ${i + 1} with ${loadInDoubtSpends(h.storage, SCOPE).length} record(s)`);
    }
    await afterUploads?.(gate);
    await gate.beforeSettlementSigning({ lastValidBlockHeight: 5_000n });
    log.push(`sign with height ${loadInDoubtSpends(h.storage, SCOPE)[0]?.attempts[0].lastValidBlockHeight}`);
    await assert.rejects(gate.beforeSettlementSigning({ lastValidBlockHeight: 6_000n }), /already been asked to sign/);
    log.push(`height still ${loadInDoubtSpends(h.storage, SCOPE)[0]?.attempts[0].lastValidBlockHeight}`);
    throw new Error("the settling transaction was dropped");
  };
  const bound = { viaGateway: false, signerBound: true };
  h.chain.blockHeight = 4_990n;
  await staysOpen(relayAndSettleSpend(h.deps, spend({ ...bound, send: selfPay(2) })));
  assert.deepEqual(log, ["upload 1 with 1 record(s)", "upload 2 with 1 record(s)", "sign with height 5000", "height still 5000"]);

  // A proof that travels inside the settling transaction is recorded before that transaction is signed.
  const order = [];
  const gate = createSelfPayGate({ onProofPublish: async () => void order.push("recorded"), onSettlementBroadcast: async () => void order.push("settling noted") });
  await gate.beforeSettlementSigning({ lastValidBlockHeight: 1n });
  assert.deepEqual(order, ["recorded", "settling noted"]);

  // A record that cannot be stored stops the flow before the first upload.
  const full = memoryStorage();
  full.setItem = () => {
    throw new Error("QuotaExceededError");
  };
  log.length = 0;
  await assert.rejects(relayAndSettleSpend(harness(full).deps, spend({ ...bound, send: selfPay(2) })), RecordNotStoredError);
  assert.deepEqual(log, [], "no proof byte was published");

  // The final step cannot be recorded: it is not taken, and the message does not claim the payment was never sent.
  const quota = memoryStorage();
  const writes = { n: 0 };
  const set = quota.setItem.bind(quota);
  quota.setItem = (k, v) => {
    if (++writes.n > 1) throw new Error("QuotaExceededError");
    set(k, v);
  };
  let unfinished;
  await relayAndSettleSpend(harness(quota).deps, spend({ ...bound, send: selfPay(1) })).catch((e) => (unfinished = e));
  assert.ok(unfinished instanceof PaymentNotCompletedError);
  assert.match(unfinished.message, /could not store the record of the final step/);
  assert.equal(/was not sent/.test(unfinished.message), false);

  // A flow that stops between the uploads and the settling transaction leaves an unfinished payment, not a live one.
  const stopped = harness();
  await assert.rejects(
    relayAndSettleSpend(stopped.deps, spend({ ...bound, send: selfPay(1, async () => { throw new Error("RPC returned an older state"); }) })),
    PaymentNotCompletedError,
  );
  assert.equal(loadInDoubtSpends(stopped.storage, SCOPE).length, 0);
});

test("An RPC answer that cannot be used is never a verdict and never a raw error", async () => {
  const h = harness();
  h.chain.unavailable = true;
  const res = await relayAndSettleSpend(h.deps, spend());
  assert.equal(res.outcome, "open", "an unreadable chain is 'not seen yet', not landed and not failed");

  let caught;
  await guardNewSpend(h.deps, toBobFromB).catch((e) => (caught = e));
  assert.ok(caught instanceof InDoubtBlockError);
  assert.equal(caught.reason, "evidence_unavailable");
  assert.equal(/NullifierPage|MaspPool/.test(caught.message), false, "the RPC's wording is not shown as the reason");
  assert.match(caught.message, /Try again shortly/);
  assert.equal(/within seconds/.test(caught.message), false, "nothing is promised about how soon it clears");
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 1, "nothing is dropped on an unusable answer");
});

test("A wait is stated in minutes only when the read gave a slot to count from", async () => {
  const blockedBy = async (change, over = {}) => {
    const h = harness();
    await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused, ...over })));
    change(h.chain);
    return guardNewSpend(h.deps, toBobFromB).then(() => assert.fail("not blocked"), (e) => e.message);
  };
  const noSlot = await blockedBy((c) => { c.asOfSlot = undefined; });
  assert.match(noSlot, /You can send again in a few minutes \(until Solana slot 700\)/);
  assert.equal(/about \d|\d{4,} minutes/.test(noSlot), false);
  assert.match(await blockedBy(() => {}), /in about 2 minutes \(until Solana slot 700\)/);
  const ownTransaction = { viaGateway: false, signerBound: true, send: async (handOff) => { await handOff.leaving(); await handOff.settling({ lastValidBlockHeight: 5_000n }); throw new Error("timed out"); } };
  assert.match(await blockedBy((c) => { c.blockHeight = 4_700n; }, ownTransaction), /in about 1 minute \(until its transaction expires\)/);
  assert.match(await blockedBy(() => {}, ownTransaction), /in a minute or two \(until its transaction expires\)/);
});

test("Nothing leaves the browser when the record cannot be stored", async () => {
  const full = memoryStorage();
  full.setItem = () => {
    throw new Error("QuotaExceededError");
  };
  const h = harness(full);
  let relayed = 0;
  const counting = async (handOff) => {
    await handOff.leaving();
    relayed++;
    return { status: "confirmed", signatures: [] };
  };
  await assert.rejects(relayAndSettleSpend(h.deps, spend({ send: counting })), (e) => e instanceof RecordNotStoredError && /^The payment was not sent\./.test(e.message));
  assert.equal(relayed, 0);

  const silent = memoryStorage();
  silent.setItem = () => {};
  await assert.rejects(relayAndSettleSpend(harness(silent).deps, spend({ send: counting })), RecordNotStoredError, "a write that does not read back counts as not stored");
  assert.equal(relayed, 0);

  const session = createSessionRecordStore();
  const h3 = harness(session);
  assert.equal((await relayAndSettleSpend(h3.deps, spend())).outcome, "open", "a wallet without browser storage records in its tab");
  assert.equal(loadInDoubtSpends(session, SCOPE).length, 1);
});

test("The fee gate runs before the guard and before anything is sent", async () => {
  const h = harness();
  let sent = 0;
  await assert.rejects(
    relayAndSettleSpend(h.deps, spend({ assertFeeAllowed: () => { throw new Error("fee blocked"); }, send: async () => (sent++, { status: "confirmed", signatures: [] }) })),
    /fee blocked/,
  );
  assert.equal(sent, 0);
  assert.equal(h.chain.reads, 0);
});

test("Whether a proof left the browser is decided by the hand-off, not by the kind of error", async () => {
  const h = harness();
  await assert.rejects(relayAndSettleSpend(h.deps, spend({ send: async () => { throw new Error("wallet declined funding"); } })), /wallet declined funding/);
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 0, "an error before the hand-off leaves no record");

  // Any error after the hand-off leaves the outcome open, whatever its type.
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: async (handOff) => { await handOff.leaving(); throw new RangeError("after hand-off"); } })));
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 1);
});

test("A slow check does not erase a record that was written while it waited for Solana", async () => {
  const h = harness();
  saveInDoubtSpends(h.storage, SCOPE, [entryOf({ attempts: [attemptOf({ label: "First attempt" })] })]);
  // The background check reads Solana through a slow RPC; the answer will say the first attempt has expired.
  let release;
  const gate = new Promise((r) => (release = r));
  const base = h.deps.readEvidence;
  const slow = { ...h.deps, readEvidence: async (entries) => (await gate, base(entries)) };
  h.chain.asOfSlot = 701n;
  const background = reconcileInDoubtSpends(slow, null);
  // Meanwhile the user retries the same payment: a second proof, valid for longer, is recorded for the same note.
  const retried = entryOf({ attempts: [attemptOf({ label: "First attempt" }), attemptOf({ label: "Second attempt", validUntilSlot: "900", outputCommitmentsHex: [OUT_2], createdAtMs: 5 })] });
  saveInDoubtSpends(h.storage, SCOPE, [retried]);
  release();
  await background;
  assert.deepEqual(loadInDoubtSpends(h.storage, SCOPE), [retried], "the record with the live second proof is still there");
  assert.deepEqual(newsOf(h), [], "and nobody is told that it expired");
  // And it still guards: a different payment from other funds is refused while the second proof can land.
  await assert.rejects(guardNewSpend(h.deps, toBobFromB), (e) => e.reason === "may_still_land");
});

test("A payment recorded by another tab after the guard ran stops the hand-off", async () => {
  const otherTabSpend = entryOf({ nfHex: NF_C, intentKey: PAY_BOB, recipientIds: ["bob"], attempts: [attemptOf({ label: "Payment from the other tab" })] });
  const h = harness();
  let relayed = 0;
  await assert.rejects(
    relayAndSettleSpend(
      h.deps,
      spend({
        send: async (handOff) => {
          saveInDoubtSpends(h.storage, SCOPE, [otherTabSpend]); // written by another tab while this one was proving
          await handOff.leaving();
          relayed++;
          return { status: "confirmed", signatures: [] };
        },
      }),
    ),
    (e) => e instanceof InDoubtBlockError && e.reason === "may_still_land" && /another tab/.test(e.message) && e.refersTo[0] === `spend:${NF_C}`,
  );
  assert.equal(relayed, 0);
  assert.deepEqual(loadInDoubtSpends(h.storage, SCOPE), [otherTabSpend], "this payment recorded nothing");

  // A Card tap to the same recipient stops it too; a tap to someone else does not.
  const sameRecipient = harness();
  await assert.rejects(
    relayAndSettleSpend(sameRecipient.deps, spend({ send: async (handOff) => { saveInDoubtTaps(sameRecipient.storage, SCOPE, [tap(4, { recipientIds: ["alice"] })]); await handOff.leaving(); relayed++; return { status: "confirmed", signatures: [] }; } })),
    InDoubtBlockError,
  );
  assert.equal(relayed, 0);
  const unrelated = harness();
  const res = await relayAndSettleSpend(unrelated.deps, spend({ send: async (handOff) => { saveInDoubtTaps(unrelated.storage, SCOPE, [tap(4)]); await handOff.leaving(); return { status: "confirmed", signatures: [] }; } }));
  assert.equal(res.outcome, "open");
});

test("A payment that landed is reported as landed even when another reader removed its record first", async () => {
  const h = harness();
  const res = await relayAndSettleSpend(
    h.deps,
    spend({
      send: async (handOff) => {
        await handOff.leaving();
        // The payment lands, and the background check (or another tab) settles and removes the record.
        h.chain.spent.add(NF_A);
        h.chain.outputs.add(OUT_1);
        saveInDoubtSpends(h.storage, SCOPE, []);
        return { status: "confirmed", signatures: ["sig"] };
      },
    }),
  );
  assert.equal(res.outcome, "landed");

  // An earlier attempt landed and its record was removed the same way: this attempt says so, instead of timing out.
  const retry = harness();
  await staysOpen(relayAndSettleSpend(retry.deps, spend({ label: "First attempt", send: refused })));
  const second = await relayAndSettleSpend(
    retry.deps,
    spend({
      label: "Second attempt",
      outputCommitmentsHex: [OUT_2],
      send: async (handOff) => {
        await handOff.leaving();
        retry.chain.spent.add(NF_A);
        retry.chain.outputs.add(OUT_1);
        saveInDoubtSpends(retry.storage, SCOPE, []);
        throw new Error("HTTP 500");
      },
    }),
  );
  assert.deepEqual(second, { id: `spend:${NF_A}`, outcome: "earlier_landed", earlierLabel: "First attempt" });
});

test("A full ledger settles recorded notes and keeps tail reads short", async () => {
  const storage = memoryStorage();
  const h = harness(storage);
  const mk = (nfHex, outs) => entryOf({ nfHex, attempts: [attemptOf({ outputCommitmentsHex: outs, label: `pay ${nfHex.slice(0, 2)}` })] });
  saveInDoubtSpends(storage, SCOPE, [mk(NF_A, [OUT_1]), mk(NF_B, [OUT_2])]);
  await applyLedgerSnapshot(h.deps, {
    nfCount: 500,
    hasNullifier: (nf) => nf === NF_A,
    outputsSince: (since, wanted) => new Set(wanted.filter((w) => w === OUT_1 && since === 40)),
  });
  assert.match(newsOf(h)[0], /^pay aa went through/);
  assert.equal(newsOf(h).length, 1);
  const [left] = loadInDoubtSpends(storage, SCOPE);
  assert.equal(left.nfHex, NF_B);
  assert.equal(left.sinceNfCount, 500, "the unspent note's tail read now starts at the ledger's counter");
});

test("Records made beyond what the pool now shows are found, and are discarded only on request", async () => {
  const h = harness();
  const judgeable = entryOf({ nfHex: NF_A, sinceNfCount: 7, sinceNextSeq: 40 });
  const beyondSpends = entryOf({ nfHex: NF_B, sinceNfCount: 9_000, sinceNextSeq: 40 });
  const beyondNotes = entryOf({ nfHex: NF_C, sinceNfCount: 7, sinceNextSeq: 9_000 });
  saveInDoubtSpends(h.storage, SCOPE, [judgeable, beyondSpends, beyondNotes]);
  // The pool was re-created (or the remembered chain position was reset to a shorter chain).
  const stuck = findUnjudgeableSpends(h.deps, { nfCount: 12, nextSeq: 60 });
  assert.deepEqual(stuck.map((e) => e.nfHex), [NF_B, NF_C]);
  assert.deepEqual(findUnjudgeableSpends(h.deps, { nfCount: 9_000, nextSeq: 9_000 }), []);
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 3, "finding them changes nothing");

  await discardInDoubtSpends(h.deps, stuck.map((e) => e.nfHex));
  assert.deepEqual(loadInDoubtSpends(h.storage, SCOPE), [judgeable]);
  assert.deepEqual(newsOf(h), [], "the user asked for it, so there is nothing to tell");
});

// ----------------------------------------------------------------------------- One guard over vault payments and Card taps

test("While a payment to a recipient is unresolved, no other payment to that recipient goes out by any route", async () => {
  // A Card tap to a merchant is unresolved (the gateway answered with an error and may still land it).
  const h = harness();
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 100n });
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  const toMerchant = { nullifiersHex: [NF_B], intentKey: spendIntentKey({ kind: "withdraw", assetMint: "USDC", amountAtomic: 1n, recipient: "merchant" }), recipientIds: ["merchant"] };
  await assert.rejects(guardNewSpend(h.deps, toMerchant), (e) => {
    assert.equal(e.reason, "same_recipient");
    assert.deepEqual(e.refersTo, [`tap:${CARD}:4`]);
    assert.match(e.message, /to the same recipient may still land, and sending again could pay them twice/);
    assert.match(e.message, /The new payment was not sent/);
    return true;
  });
  await assert.rejects(guardNewTap(h.deps, { cardPda: CARD_2, recipientIds: ["merchant"] }), (e) => e.reason === "same_recipient", "another Card to the same recipient");
  // A tap never blocks a payment to somebody else.
  await assert.doesNotReject(guardNewSpend(h.deps, toBobFromB));
  await assert.doesNotReject(guardNewTap(h.deps, { cardPda: CARD_2, recipientIds: ["someone-else"] }));
  // Once Solana shows the tap is past its expiry, the recipient is free again.
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 601n });
  await assert.doesNotReject(guardNewSpend(h.deps, toMerchant));

  // A vault payment to Alice is unresolved; she is known by her vault key and by her Solana address.
  const v = harness();
  saveInDoubtSpends(v.storage, SCOPE, [entryOf({ recipientIds: ["alice", "alice-solana-address"] })]);
  await assert.rejects(guardNewTap(v.deps, { cardPda: CARD, recipientIds: ["alice-solana-address"] }), (e) => {
    assert.equal(e.reason, "same_recipient");
    assert.deepEqual(e.refersTo, [`spend:${NF_A}`]);
    return true;
  });
  await assert.doesNotReject(guardNewTap(v.deps, { cardPda: CARD, recipientIds: ["merchant"] }), "a tap to an unrelated recipient goes out");
  // The identical vault payment from the same note is the one repeat that cannot pay twice.
  await assert.doesNotReject(guardNewSpend(v.deps, { nullifiersHex: [NF_A], intentKey: PAY_ALICE, recipientIds: ["alice"] }));
  // Any other vault payment waits, whoever it pays.
  await assert.rejects(guardNewSpend(v.deps, toBobFromB), (e) => e.reason === "may_still_land");

  // A vault payment that cannot be read from Solana still blocks a tap to its recipient, and only that.
  v.chain.unavailable = true;
  await assert.rejects(guardNewTap(v.deps, { cardPda: CARD, recipientIds: ["alice"] }), (e) => e.reason === "same_recipient");
  await assert.doesNotReject(guardNewTap(v.deps, { cardPda: CARD, recipientIds: ["merchant"] }));
});

// ----------------------------------------------------------------------------- Spending Card taps

test("A tap landed only when the card's counter stands exactly one past it", () => {
  assert.equal(resolveTap(tap(4), { state: "open", nextTap: 5, asOfSlot: 10n }).state, "landed");
  assert.equal(resolveTap(tap(4), { state: "open", nextTap: 4, asOfSlot: 10n }).state, "alive");
  assert.deepEqual(resolveTap(tap(4), { state: "open", nextTap: 7, asOfSlot: 10n }), { state: "undetermined", why: "overtaken" });
  assert.deepEqual(resolveTap(tap(4), { state: "closed", asOfSlot: 10n }), { state: "undetermined", why: "closed" });
  assert.equal(resolveTap(tap(4), { state: "open", nextTap: 4, asOfSlot: 600n }).state, "alive");
  assert.equal(resolveTap(tap(4), { state: "open", nextTap: 4, asOfSlot: 601n }).state, "expired");
  assert.equal(resolveTap(tap(4), { state: "open", nextTap: 4 }).state, "alive", "without a context slot nothing is judged expired");
});

test("A Card account the node does not show is unknown, not closed, and its record is kept", async () => {
  assert.equal(resolveTap(tap(4), { state: "unknown", asOfSlot: 10n }).state, "alive");
  assert.equal(resolveTap(tap(4), { state: "unknown" }).state, "alive");
  // Past its expiry it can no longer land, but with no counter read nothing says whether it landed before that.
  assert.deepEqual(resolveTap(tap(4), { state: "unknown", asOfSlot: 601n }), { state: "undetermined", why: "unreadable" });

  const h = harness(); // no card listed: a node that lags behind returns no account
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  await reconcileInDoubtTaps(h.deps);
  assert.deepEqual([newsOf(h).length, openOf(h).length], [0, 1]);
  await assert.rejects(guardNewTap(h.deps, { cardPda: CARD, recipientIds: ["x"] }), (e) => e.reason === "may_still_land");

  h.chain.asOfSlot = 601n;
  await reconcileInDoubtTaps(h.deps);
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 0);
  assert.match(newsOf(h)[0], /^It is not known whether your Card payment #5 went through: it can no longer land, but the wallet could not read this Card/);
});

test("One unresolved tap per card: a skipped or closed-over tap is reported, never called landed", async () => {
  const h = harness();
  const other = tap(0, { cardPda: CARD_2, recipientIds: ["other-merchant"] });
  const again = { cardPda: CARD, recipientIds: ["someone-new"] };
  h.cards.set(CARD_2, { state: "open", nextTap: 0, asOfSlot: 500n });

  saveInDoubtTaps(h.storage, SCOPE, [tap(4), other]);
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 500n });
  await assert.rejects(guardNewTap(h.deps, again), (e) => e.reason === "may_still_land");
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 2);

  h.cards.set(CARD, { state: "open", nextTap: 9, asOfSlot: 500n });
  await assert.rejects(guardNewTap(h.deps, again), (e) => e.reason === "unread_news");
  assert.match(newsOf(h)[0], /^It is not known whether your Card payment #5 went through: a later payment from this Card came first/);
  assert.deepEqual(loadInDoubtTaps(h.storage, SCOPE), [other]);
  await readNews(h);

  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  h.cards.set(CARD, { state: "closed", asOfSlot: 500n });
  await assert.rejects(guardNewTap(h.deps, again), (e) => e.reason === "unread_news");
  assert.match(newsOf(h)[0], /the Card was closed before Solana showed this payment/);
  await readNews(h);
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  h.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 500n });
  await assert.rejects(guardNewTap(h.deps, again), (e) => e.reason === "unread_news");
  assert.deepEqual(newsOf(h), ["Card payment #5 went through: Solana shows it. Do not send it again."]);
  await readNews(h);
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 601n });
  await assert.doesNotReject(guardNewTap(h.deps, again), "an expired tap paid nobody");
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 0);
  assert.match(newsOf(h)[0], /^Card payment #5 did not go through and can no longer land\./);
});

const pay = (over = {}) => ({
  assertFeeAllowed: () => {},
  cardPda: CARD,
  recipientIds: ["merchant"],
  label: "Card payment of 1 SOL",
  viaGateway: true,
  describeFailure: (e) => `Gateway reported: ${e.message}`,
  send: async (handOff) => {
    await handOff.leaving({ leafIdx: 4, expirySlot: 600n });
    return { status: "confirmed", signatures: [] };
  },
  ...over,
});
function tapHarness(storage) {
  const h = harness(storage);
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 100n });
  return h;
}

test("A card tap is settled from the card's counter, with the fee gate and the record before the hand-off", async () => {
  const h = tapHarness();
  assert.equal((await relayAndSettleTap(h.deps, pay())).outcome, "open", "a gateway's 'confirmed' alone settles nothing");
  const [record] = loadInDoubtTaps(h.storage, SCOPE);
  assert.equal(record.standing, "accepted");
  assert.deepEqual(record.recipientIds, ["merchant"]);
  await assert.rejects(relayAndSettleTap(h.deps, pay()), (e) => e.reason === "may_still_land");

  // A tap the wallet sent itself is confirmed by its own transaction, even when the Card cannot be read
  // afterwards. The record then stays, so no other tap is signed until the counter has been read.
  const direct = tapHarness();
  const sent = await relayAndSettleTap(direct.deps, pay({ viaGateway: false, send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); direct.cards.set(CARD, new Error("RPC down")); return { status: "confirmed", signatures: ["own"] }; } }));
  assert.deepEqual([sent.outcome, sent.confirmedBy, sent.reportedSignatures], ["landed", "own_transaction", ["own"]]);
  assert.deepEqual([openOf(direct), newsOf(direct)], [[], []], "the user was told that it landed");
  await assert.rejects(relayAndSettleTap(direct.deps, pay({ viaGateway: false })), (e) => e.reason === "may_still_land");
  direct.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 200n });
  await reconcileInDoubtTaps(direct.deps);
  assert.deepEqual([newsOf(direct), liveRecordIds(direct.storage, SCOPE).size], [[], 0], "and is not told again when the counter is read");

  const landed = tapHarness();
  const res = await relayAndSettleTap(landed.deps, pay({ send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); landed.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 101n }); throw new Error("HTTP 500"); } }));
  assert.deepEqual([res.outcome, res.confirmedBy], ["landed", "card_counter"], "a refused relay that the counter shows as consumed has landed");
  const confirmed = async (viaGateway) => {
    const own = tapHarness();
    return (await relayAndSettleTap(own.deps, pay({ viaGateway, send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); own.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 101n }); return { status: "confirmed", signatures: ["s"] }; } }))).confirmedBy;
  };
  assert.deepEqual([await confirmed(false), await confirmed(true)], ["own_transaction", "card_counter"], "what a gateway confirms rests on the counter");

  const skipped = tapHarness();
  const jumped = await relayAndSettleTap(skipped.deps, pay({ send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); skipped.cards.set(CARD, { state: "open", nextTap: 8, asOfSlot: 101n }); return { status: "confirmed", signatures: [] }; } }));
  assert.equal(jumped.outcome, "not_paid");
  assert.match(newsOf(skipped)[0], /^It is not known whether your Card payment of 1 SOL went through/);

  let signed = 0;
  const gated = tapHarness();
  await assert.rejects(relayAndSettleTap(gated.deps, pay({ assertFeeAllowed: () => { throw new Error("fee blocked"); }, send: async () => (signed++, { status: "confirmed", signatures: [] }) })), /fee blocked/);
  assert.equal(signed, 0, "no tap is signed for a blocked fee");

  const full = memoryStorage();
  full.setItem = () => { throw new Error("QuotaExceededError"); };
  let relayed = 0;
  await assert.rejects(relayAndSettleTap(tapHarness(full).deps, pay({ send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); relayed++; return { status: "confirmed", signatures: [] }; } })), RecordNotStoredError);
  assert.equal(relayed, 0);

  const declined = tapHarness();
  await assert.rejects(relayAndSettleTap(declined.deps, pay({ send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); await handOff.retract(); throw new Error("User rejected the request"); } })), /User rejected/);
  assert.equal(loadInDoubtTaps(declined.storage, SCOPE).length, 0, "a declined wallet prompt withdraws the hand-off");

  const lagging = tapHarness();
  lagging.cards.delete(CARD);
  // A node that does not show the Card yet decides nothing.
  await staysOpen(relayAndSettleTap(lagging.deps, pay({ send: async (handOff) => { await handOff.leaving({ leafIdx: 4, expirySlot: 600n }); throw new Error("HTTP 500"); } })));
  assert.equal(loadInDoubtTaps(lagging.storage, SCOPE).length, 1);
});

// ----------------------------------------------------------------------------- Handing a payment to a gateway

/** `fetch` double for a gateway: records what the wallet's storage held at the moment of each request. */
function gatewayDouble(storage, answer) {
  const requests = [];
  const gateway = new WalletGateway("https://gateway.example", {
    fetch: async (url, init) => {
      requests.push({
        path: new URL(String(url)).pathname,
        body: JSON.parse(init.body),
        spendRecords: loadInDoubtSpends(storage, SCOPE).length,
        tapRecords: loadInDoubtTaps(storage, SCOPE).length,
      });
      return new Response(JSON.stringify(answer), { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  return { gateway, requests };
}

test("A proof reaches the gateway only after its record is stored", async () => {
  const body = { operationId: "send-1", kind: "spend", suiteId: 1, proofBase64: "AA==", settlementIxBase64: "AA==", settlementAccounts: [], computeUnitLimit: 1 };
  const h = harness();
  const gw = gatewayDouble(h.storage, { status: "confirmed", signatures: [] });
  const res = await relayAndSettleSpend(h.deps, spend({ send: sendSpendThroughGateway(gw.gateway, async () => body) }));
  assert.equal(res.outcome, "open");
  assert.equal(gw.requests.length, 1);
  assert.equal(gw.requests[0].path, "/v1/relay/vault");
  assert.equal(gw.requests[0].spendRecords, 1, "the record was in storage when the request was made");
  assert.equal(gw.requests[0].body.operationId, "send-1");

  const full = memoryStorage();
  full.setItem = () => {
    throw new Error("QuotaExceededError");
  };
  const blocked = gatewayDouble(full, { status: "confirmed", signatures: [] });
  await assert.rejects(relayAndSettleSpend(harness(full).deps, spend({ send: sendSpendThroughGateway(blocked.gateway, async () => body) })), RecordNotStoredError);
  assert.equal(blocked.requests.length, 0, "no request is made without a stored record");
});

test("A proof goes to the gateway again, with a fresh ledger, only when other payments got ahead of it", async () => {
  const relay = async ({ answers, build }) => {
    const h = harness();
    const sent = [];
    const gateway = new WalletGateway("https://gateway.example", {
      fetch: async (_url, init) => {
        sent.push(JSON.parse(init.body).operationId);
        const { status, body } = answers[Math.min(sent.length, answers.length) - 1];
        return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
      },
    });
    const reads = [];
    const send = sendSpendThroughGateway(gateway, async (retry) => {
      reads.push(retry);
      if (retry && build) await build();
      return { operationId: `send-${reads.length}`, kind: "spend", suiteId: 1, proofBase64: "AA==", settlementIxBase64: "AA==", settlementAccounts: [], computeUnitLimit: 1 };
    });
    let left = 0;
    const result = await send({ leaving: async () => { left++; }, settling: async () => {}, retract: async () => {} }).then((ok) => ({ ok }), (err) => ({ err }));
    return { ...result, sent, reads, left };
  };
  const refusal = (code, status = 409) => ({ status, body: { error: code, message: "no" } });
  const done = { status: 200, body: { status: "confirmed", signatures: [] } };

  for (const code of ["LEDGER_CONTENTION", "STALE_LEDGER_ACCOUNTS"]) {
    const again = await relay({ answers: [refusal(code), done] });
    assert.equal(again.ok?.status, "confirmed", code);
    assert.deepEqual(again.sent, ["send-1", "send-2"], "another body needs an operation id of its own");
    assert.deepEqual(again.reads, [false, true]);
    assert.equal(again.left, 1, "one proof, one record");
  }
  const busy = await relay({ answers: [refusal("LEDGER_CONTENTION")] });
  assert.equal(busy.sent.length, 3, "it stops");
  assert.equal(busy.err.code, "LEDGER_CONTENTION");
  for (const [code, status] of [["NULLIFIER_ALREADY_SPENT", 409], ["LEDGER_CONTENTION", 500], ["SETTLEMENT_FAILED", 422]]) {
    assert.equal((await relay({ answers: [refusal(code, status), done] })).sent.length, 1, `${status} ${code} is final`);
  }
  const offline = await relay({ answers: [refusal("LEDGER_CONTENTION"), done], build: async () => { throw new Error("rpc down"); } });
  assert.equal(offline.err.code, "LEDGER_CONTENTION", "the gateway's answer is not replaced by the failed read");
  assert.equal(offline.sent.length, 1);
});

test("A Card tap reaches the gateway only after it is signed and its record is stored", async () => {
  const h = tapHarness();
  const gw = gatewayDouble(h.storage, { status: "confirmed", signatures: [] });
  const order = [];
  const sign = async () => {
    order.push(`signed with ${loadInDoubtTaps(h.storage, SCOPE).length} record(s)`);
    return { leafIdx: 4, expirySlot: 600n, body: { operationId: "cardpay-1", instructionBase64: "AA==", accounts: [{ pubkey: CARD, isSigner: false, isWritable: true }], computeUnitLimit: 1 } };
  };
  const res = await relayAndSettleTap(h.deps, pay({ send: sendTapThroughGateway(gw.gateway, sign) }));
  assert.equal(res.outcome, "open");
  assert.deepEqual(order, ["signed with 0 record(s)"]);
  assert.equal(gw.requests.length, 1);
  assert.equal(gw.requests[0].path, "/v1/relay/card");
  assert.equal(gw.requests[0].tapRecords, 1);
  assert.equal(loadInDoubtTaps(h.storage, SCOPE)[0].leafIdx, 4);
});

// ----------------------------------------------------------------------------- Messages that follow the records

/** Whether the message a guard showed still holds for what is stored now. */
const isCurrent = (h, shown, read) => guardMessageIsCurrent(shown, liveRecordIds(h.storage, SCOPE), unreadNewsIds(h.storage, SCOPE), read);

test("A guard message stops applying the moment the record it names is resolved or expired", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ label: "Payment to Alice", send: refused })));
  let shown;
  await guardNewSpend(h.deps, { nullifiersHex: [NF_A], intentKey: PAY_BOB, recipientIds: ["bob"] }).catch((e) => (shown = e));
  assert.equal(shown.reason, "different_payment");
  assert.deepEqual(shown.refersTo, [`spend:${NF_A}`]);
  assert.equal(isCurrent(h, shown), true, "true while the earlier payment can still land");

  // The earlier payment lands; the background check stores that and the guard message no longer applies.
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_1);
  await reconcileInDoubtSpends(h.deps, null);
  assert.equal(newsOf(h).length, 1);
  assert.equal(isCurrent(h, shown), false, "it must not stay next to the news");

  const other = harness();
  await staysOpen(relayAndSettleSpend(other.deps, spend({ send: refused })));
  let blocked;
  await guardNewSpend(other.deps, toBobFromB).catch((e) => (blocked = e));
  assert.equal(blocked.reason, "may_still_land");
  assert.equal(isCurrent(other, blocked), true);
  other.chain.asOfSlot = 701n;
  await reconcileInDoubtSpends(other.deps, null);
  assert.equal(isCurrent(other, blocked), false, "an expired record also retires its message");
});

test("A message about unread news stays until that is read, and a 'could not read Solana' message goes once a read succeeds", async () => {
  const h = harness();
  await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
  h.chain.unavailable = true;
  let unreadable;
  await guardNewSpend(h.deps, toBobFromB).catch((e) => (unreadable = e));
  assert.equal(unreadable.reason, "evidence_unavailable");
  assert.equal(isCurrent(h, unreadable, false), true);
  assert.equal(isCurrent(h, unreadable, true), false);

  h.chain.unavailable = false;
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_1);
  let stopped;
  await guardNewSpend(h.deps, toBobFromB).catch((e) => (stopped = e));
  assert.equal(stopped.reason, "unread_news");
  assert.equal(isCurrent(h, stopped), true, "the record is gone, the news is not");
  await readNews(h);
  assert.equal(isCurrent(h, stopped), false);
});

test("Recorded taps are brought up to date in the background, and their guard message retires with them", async () => {
  const h = harness();
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 500n });
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  let blocked;
  await guardNewTap(h.deps, { cardPda: CARD, recipientIds: ["someone-new"] }).catch((e) => (blocked = e));
  assert.deepEqual(blocked.refersTo, [`tap:${CARD}:4`]);
  assert.equal(isCurrent(h, blocked), true);

  h.cards.set(CARD, new Error("rpc down"));
  assert.deepEqual(await reconcileInDoubtTaps(h.deps), {});
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 1, "a card that cannot be read leaves its record in place");

  h.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 510n });
  assert.deepEqual(await reconcileInDoubtTaps(h.deps), { asOfSlot: 510n });
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 0);
  assert.match(newsOf(h)[0], /^Card payment #5 went through/);
  assert.equal(isCurrent(h, blocked), false);
});

/** Timers under the test's control: `tick()` runs what is due after one check interval. */
function watchClock() {
  const pending = new Map();
  let id = 0;
  return {
    pending,
    timers: { set: (fn, ms) => (pending.set(++id, { fn, ms }), id), clear: (handle) => pending.delete(handle) },
    async tick() {
      const due = Array.from(pending.entries());
      pending.clear();
      for (const [, t] of due) t.fn();
      await new Promise((r) => setTimeout(r, 5));
    },
  };
}

test("The wallet keeps checking an unresolved Card tap and an unresolved vault payment until Solana settles them", async () => {
  const h = harness();
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 300n });
  saveInDoubtTaps(h.storage, SCOPE, [tap(4, { standing: "accepted" })]);
  saveInDoubtSpends(h.storage, SCOPE, [entryOf({ attempts: [attemptOf({ label: "Payment to Alice" })] })]);
  const c = watchClock();
  const found = [];
  const stop = watchUnresolvedPayments(h.deps, (f) => found.push(f), c.timers);
  assert.deepEqual(Array.from(c.pending.values()).map((t) => t.ms), [UNRESOLVED_CHECK_MS]);

  await c.tick();
  assert.equal(found.length, 1);
  assert.deepEqual(newsOf(h), [], "nothing has changed yet");
  assert.deepEqual(found[0].slots, [100n, 300n]);
  assert.equal(c.pending.size, 1, "both are still unresolved, so another check is scheduled");

  // The tap lands: the user learns it, whatever they last saw.
  h.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 310n });
  await c.tick();
  assert.deepEqual(newsOf(h), ["Card payment #5 went through: Solana shows it. Do not send it again."]);
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 0);
  assert.equal(c.pending.size, 1, "the vault payment is still unresolved");

  // Solana cannot be read for a while: the watch says so and goes on.
  h.chain.unavailable = true;
  await c.tick();
  assert.equal(found[2].evidenceRead, false);
  assert.equal(found[2].needsFullLedger, false);
  assert.equal(c.pending.size, 1);

  // A check that fails outright (storage or lock trouble) does not end the watch.
  const read = h.storage.getItem.bind(h.storage);
  h.storage.getItem = () => {
    throw new Error("storage unavailable");
  };
  await c.tick();
  h.storage.getItem = read;
  assert.equal(found.length, 3, "nothing was reported for the failed check");
  assert.equal(c.pending.size, 1, "and the next check is scheduled");

  // The vault payment lands after it was reported as failed: that is told, and the watch ends.
  h.chain.unavailable = false;
  h.chain.spent.add(NF_A);
  h.chain.outputs.add(OUT_1);
  await c.tick();
  assert.match(newsOf(h)[1], /^Payment to Alice went through/);
  assert.equal(found[3].evidenceRead, true);
  assert.equal(found[3].needsFullLedger, false);
  assert.equal(c.pending.size, 0, "nothing is left to check");
  stop();
});

test("A watch with nothing to check schedules nothing, and a stopped watch reads and reports nothing more", async () => {
  const idle = harness();
  const c = watchClock();
  watchUnresolvedPayments(idle.deps, () => assert.fail("never called"), c.timers)();
  assert.equal(c.pending.size, 0);

  const h = harness();
  saveInDoubtTaps(h.storage, SCOPE, [tap(4)]);
  const stop = watchUnresolvedPayments(h.deps, () => assert.fail("never called"), c.timers);
  assert.equal(c.pending.size, 1);
  stop();
  assert.equal(c.pending.size, 0);

  // Stopped while a check is in flight: its result is dropped and no further check is scheduled.
  let release;
  const slow = { ...h.deps, readCard: () => new Promise((r) => (release = () => r({ state: "open", nextTap: 5, asOfSlot: 1n }))) };
  let reports = 0;
  const stopSlow = watchUnresolvedPayments(slow, () => reports++, c.timers);
  await c.tick();
  stopSlow();
  release();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(reports, 0);
  assert.equal(c.pending.size, 0);
  assert.equal(loadInDoubtTaps(h.storage, SCOPE).length, 0, "the check that was in flight still settled the record it read");
  assert.match(newsOf(h)[0], /went through/, "and what it found is kept for the user, although nobody listened any more");
});

test("A note seen spent without its outputs is left for a full ledger to attribute, and is never called a foreign spend on that read", async () => {
  // What a short read returns when the leaves were answered from just before the slot that spent the note.
  const skewed = (h) => async (entries) => ({
    evidence: entries.map((e) => (h.chain.spent.has(e.nfHex) ? { spent: true, outputsOnChain: null } : { spent: false, outputsOnChain: null })),
    view: { asOfSlot: h.chain.asOfSlot },
  });
  const h = harness();
  h.deps.readEvidence = skewed(h);
  await staysOpen(relayAndSettleSpend(
    h.deps,
    spend({ label: "Payment to Alice", send: async (handOff) => { await handOff.leaving(); h.chain.spent.add(NF_A); throw new Error("HTTP 500"); } }),
  ));
  assert.deepEqual(newsOf(h), []);
  assert.ok(h.elapsed() <= 6_000, "the wait ends after a few reads instead of running its full window");
  assert.equal(loadInDoubtSpends(h.storage, SCOPE).length, 1, "the record stays until the note is attributed");

  // The background check keeps the record, asks for a full ledger sync, and keeps other payments waiting.
  const bg = await reconcileInDoubtSpends(h.deps, null);
  assert.equal(bg.needsFullLedger, true);
  assert.deepEqual([newsOf(h).length, loadInDoubtSpends(h.storage, SCOPE).length], [0, 1]);
  await assert.rejects(guardNewSpend(h.deps, toBobFromB), (e) => e.reason === "evidence_unavailable");

  // The full ledger shows the payment's own output: it did land, after it had been reported as failed.
  await applyLedgerSnapshot(h.deps, { nfCount: 9, hasNullifier: (nf) => nf === NF_A, outputsSince: () => new Set([OUT_1]) });
  assert.match(newsOf(h)[0], /^Payment to Alice went through/);
  assert.equal(liveRecordIds(h.storage, SCOPE).size, 0);
});

test("Every update of the records runs inside the record lock", async () => {
  let held = 0;
  const outside = [];
  const inner = memoryStorage();
  const storage = {
    getItem: (k) => inner.getItem(k),
    setItem: (k, v) => {
      if (held === 0) outside.push(`write ${k}`);
      inner.setItem(k, v);
    },
    removeItem: (k) => {
      if (held === 0) outside.push(`remove ${k}`);
      inner.removeItem(k);
    },
  };
  const h = harness(storage);
  let lockCalls = 0;
  h.deps.withLock = async (fn) => {
    lockCalls++;
    held++;
    try {
      return await fn();
    } finally {
      held--;
    }
  };
  h.cards.set(CARD, { state: "open", nextTap: 4, asOfSlot: 100n });

  // A vault payment through every stage: hand-off, settling step, standing, expiry by the background check.
  h.chain.blockHeight = 4_990n;
  await staysOpen(
    relayAndSettleSpend(h.deps, spend({ viaGateway: false, signerBound: true, send: async (handOff) => { await handOff.leaving(); await handOff.settling({ lastValidBlockHeight: 5_000n }); throw new Error("dropped"); } })),
  );
  h.chain.blockHeight = 5_001n;
  await reconcileInDoubtSpends(h.deps, null);
  // A landed gateway payment, a full-ledger pass, an explicit discard, and a Card tap from hand-off to landing.
  await relayAndSettleSpend(h.deps, spend({ send: async (handOff) => { await handOff.leaving(); h.chain.spent.add(NF_A); h.chain.outputs.add(OUT_1); return { status: "confirmed", signatures: [] }; } }));
  await readNews(h);
  await relayAndSettleSpend(h.deps, spend({ ...toBobFromB, outputCommitmentsHex: [OUT_2] }));
  await applyLedgerSnapshot(h.deps, { nfCount: 500, hasNullifier: () => false, outputsSince: () => new Set() });
  await discardInDoubtSpends(h.deps, [NF_B]);
  await relayAndSettleTap(h.deps, pay());
  h.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 200n });
  await reconcileInDoubtTaps(h.deps);

  assert.deepEqual(outside, []);
  assert.ok(lockCalls >= 8);
  assert.equal(liveRecordIds(inner, SCOPE).size, 0);

  // A lock that refuses (this tab's vault key was replaced elsewhere) stops the hand-off before anything is sent.
  const replaced = harness();
  replaced.deps.withLock = async () => {
    throw new Error("Nothing was sent. This wallet's stored data was replaced in another tab.");
  };
  let relayed = 0;
  await assert.rejects(
    relayAndSettleSpend(replaced.deps, spend({ send: async (handOff) => { await handOff.leaving(); relayed++; return { status: "confirmed", signatures: [] }; } })),
    /replaced in another tab/,
  );
  assert.equal(relayed, 0);
});

test("A background check or a ledger sync leaves a payment alone that this page is still settling", async () => {
  // A relay can take longer than one check interval, so the check often sees the payment land first.
  const h = harness();
  const c = watchClock();
  const left = [];
  const landed = async (handOff) => {
    await handOff.leaving();
    assert.deepEqual(openOf(h), [], "the page shows its own progress");
    const stop = watchUnresolvedPayments(h.deps, () => left.push(loadInDoubtSpends(h.storage, SCOPE).length), c.timers);
    h.chain.spent.add(NF_A);
    h.chain.outputs.add(OUT_1);
    await c.tick();
    stop();
    return { status: "confirmed", signatures: ["sig"] };
  };
  assert.equal((await relayAndSettleSpend(h.deps, spend({ send: landed }))).outcome, "landed");
  assert.deepEqual(left, [1], "the record is left to the payment");

  const synced = harness();
  const viaSync = async (handOff) => {
    await handOff.leaving();
    synced.chain.spent.add(NF_A);
    synced.chain.outputs.add(OUT_1);
    await applyLedgerSnapshot(synced.deps, { nfCount: 9, hasNullifier: () => true, outputsSince: () => new Set([OUT_1]) });
    assert.equal(loadInDoubtSpends(synced.storage, SCOPE).length, 1);
    return { status: "confirmed", signatures: [] };
  };
  assert.equal((await relayAndSettleSpend(synced.deps, spend({ send: viaSync }))).outcome, "landed");

  const card = harness();
  const cardLeft = [];
  const tapLands = async (handOff) => {
    await handOff.leaving({ leafIdx: 4, expirySlot: 600n });
    const stop = watchUnresolvedPayments(card.deps, () => cardLeft.push(loadInDoubtTaps(card.storage, SCOPE).length), c.timers);
    card.cards.set(CARD, { state: "open", nextTap: 5, asOfSlot: 300n });
    await c.tick();
    stop();
    return { status: "confirmed", signatures: [] };
  };
  const tapped = await relayAndSettleTap(card.deps, {
    assertFeeAllowed: () => {}, cardPda: CARD, recipientIds: ["merchant"], label: "Card payment", viaGateway: true, send: tapLands, describeFailure: String,
  });
  assert.equal(tapped.outcome, "landed");
  assert.deepEqual(cardLeft, [1]);

  // Once the call has ended without an answer, the check settles that payment.
  const later = harness();
  await staysOpen(relayAndSettleSpend(later.deps, spend({ label: "Payment to Alice", send: refused })));
  later.chain.spent.add(NF_A);
  later.chain.outputs.add(OUT_1);
  await reconcileInDoubtSpends(later.deps, null, { background: true });
  assert.match(newsOf(later)[0], /^Payment to Alice went through/);
});

test("A payment that ends without an answer is still reported, whatever was learned while it was being settled", async () => {
  // A retry is on its way when another device with the same seed spends the note. The short read never
  // says by what, so only a full ledger sync can tell, and it may run while the retry is being settled.
  const spentByAnotherDevice = (h) => {
    h.chain.spent.add(NF_A);
    const read = h.deps.readEvidence;
    h.deps.readEvidence = async (entries) => {
      const r = await read(entries);
      return { ...r, evidence: r.evidence.map((e) => (e.spent ? { spent: true, outputsOnChain: null } : e)) };
    };
    return applyLedgerSnapshot(h.deps, { nfCount: 9, hasNullifier: () => true, outputsSince: () => new Set() });
  };
  const sync = (h) => applyLedgerSnapshot(h.deps, { nfCount: 9, hasNullifier: () => true, outputsSince: () => new Set() });

  for (const answer of ["error", "confirmed"]) {
    const h = harness();
    await staysOpen(relayAndSettleSpend(h.deps, spend({ send: refused })));
    let during;
    const retry = relayAndSettleSpend(h.deps, spend({
      outputCommitmentsHex: [OUT_2],
      send: async (handOff) => {
        await handOff.leaving();
        await spentByAnotherDevice(h);
        during = [newsOf(h).length, loadInDoubtSpends(h.storage, SCOPE).length];
        if (answer === "error") throw new Error("HTTP 409");
        return { status: "confirmed", signatures: ["sig"] };
      },
    }));
    await staysOpen(retry);
    assert.deepEqual(during, [0, 1], "the sync leaves the record to the payment");
    await sync(h);
    assert.equal(newsOf(h).length, 1, `after "${answer}" the user is told what became of the payment`);
    assert.match(newsOf(h)[0], /did not go through\. Its funds were spent by a transaction this browser did not make/);
    assert.equal(liveRecordIds(h.storage, SCOPE).size, 0);
  }
});
