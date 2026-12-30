import assert from "node:assert/strict";
import test from "node:test";
import { SUITE_1IN_UNION, SUITE_2IN_UNION, WSOL_MINT, deriveAssetId, zeroDigest } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { NoteQuotes, notesOfAsset } = await loadLib("note-quotes");
const { canReuseWithdrawalPreview, computeMaxSpendableWithFee, quotePreview, resolveSpendFeeQuote, resolveWithdrawalPlan, shownQuote, vaultQuoteRequest } = await loadLib("withdrawal-plan");

const assetId = deriveAssetId(WSOL_MINT, 9, 0);
const RENT = 3_048_800n;
/** A note, and the nullifier shard it would open (`null` when that shard is in use). */
const note = (amount, opens, globalPos) => ({ globalPos, assetId, amount, opens, rho: zeroDigest(), cm: zeroDigest(), source: "self_backup" });
const countNewShards = (spends) => new Set(spends.flatMap((n) => (n.opens === null ? [] : [n.opens]))).size;
const feeOf = (suiteId, shards, base = 620_322n) => base + (suiteId === SUITE_2IN_UNION ? 101_148n : 0n) + RENT * BigInt(shards);
const positions = (spends) => spends.map((n) => n.globalPos).sort((a, b) => a - b);

test("A payment never pays for a nullifier shard it does not open", async () => {
  const asked = [];
  const paid = await resolveSpendFeeQuote({
    notes: [note(101_000_000n, 1, 0), note(105_000_000n, null, 1)], assetId, targetAmount: 100_000_000n, nOut: 2, countNewShards,
    fetchQuote: async (suiteId, shards) => { asked.push(shards); return { totalFeeAtomic: feeOf(suiteId, shards).toString() }; },
  });
  assert.deepEqual([asked, positions(paid.selection.selected), paid.newImtShards, paid.quote.totalFeeAtomic], [[1, 0], [1], 0, "620322"]);
  assert.equal(paid.selection.change, 105_000_000n - 100_000_000n - 620_322n);
});

test("A withdrawal is quoted for the notes it selects, however its fee moves the choice", async () => {
  const quoting = (asked) => async (operation, suiteId, shards) => {
    asked.push([operation, suiteId, shards]);
    return { operation, feeAmt: feeOf(suiteId, shards, operation === "exit" ? 114_332n : 620_322n), feeDest: "gw", quoteId: `${operation}|${suiteId}|${shards}`, expiresAtMs: 60_000, quotedAtMs: 0 };
  };
  const base = { mint: WSOL_MINT, assetId, poolPauseState: 0, isDirect: false, countNewShards };
  const three = [note(100_100_000n, 1, 0), note(3_569_122n, 2, 1), note(107_814_254n, 3, 2)];
  const plan = await resolveWithdrawalPlan({ ...base, targetAmt: 100_000_000n, notes: three, fetchQuote: quoting([]) });
  const spent = plan.plan.selection.selected;
  assert.equal(plan.quote.quoteId, `spend|${spent.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION}|${countNewShards(spent)}`);
  assert.equal(plan.privateChange, plan.selectedTotal - 100_000_000n - plan.feeAmt);

  // A preview is not reused once another spend has opened the shard it would have paid for.
  const whole = await resolveWithdrawalPlan({ ...base, targetAmt: 50_000_000n, notes: [note(50_000_000n, 7, 0)], fetchQuote: quoting([]) });
  assert.deepEqual([whole.route, whole.newImtShards, whole.feeAmt], ["full_exit", 1, 114_332n + RENT]);
  const context = { mint: WSOL_MINT, targetAmt: 50_000_000n, dstOwner: "d", gatewayUrl: "g", dstAtaMissing: false, notesKey: "0:50000000", poolPauseState: 0, transferFeeKey: whole.transferFeeKey };
  const reusable = (count) => canReuseWithdrawalPreview({ preview: { ...context, plan: whole }, fresh: context, isDirect: false, countNewShards: count, nowMs: 1_000 });
  assert.equal(reusable(countNewShards), true);
  assert.equal(reusable(() => 0), false);
});

test("The maximum looks at every pair of notes, and a refused kind of payment leaves the others", async () => {
  const notes = [note(100_000_000n, null, 0), note(50_000_000n, 1, 1), note(49_000_000n, null, 2)];
  const max = (fetchQuote) => computeMaxSpendableWithFee({ notes, assetId, nOut: 2, countNewShards, fetchQuote });
  const best = await max(async (suiteId, shards) => ({ totalFeeAtomic: feeOf(suiteId, shards).toString() }));
  assert.deepEqual([positions(best.spends), best.maxAmount], [[0, 2], 149_000_000n - feeOf(SUITE_2IN_UNION, 0)]);

  const refusal = (code) => Object.assign(new Error(code), { code });
  const oneOnly = await max(async (suiteId, shards) => {
    if (suiteId === SUITE_2IN_UNION) throw refusal("DAILY_BUDGET_REACHED");
    return { totalFeeAtomic: feeOf(suiteId, shards).toString() };
  });
  assert.deepEqual([oneOnly.suiteId, oneOnly.maxAmount], [SUITE_1IN_UNION, 100_000_000n - 620_322n]);
  await assert.rejects(max(async () => { throw refusal("DAILY_BUDGET_REACHED"); }), /DAILY_BUDGET_REACHED/);
  let calls = 0;
  await assert.rejects(max(async () => { calls++; throw refusal("RATE_LIMITED"); }), /RATE_LIMITED/);
  assert.equal(calls, 1, "a gateway that answers nothing is not asked again");

  // A payment takes another note when the gateway does not open the first one's shard.
  const paid = await resolveSpendFeeQuote({
    notes: [note(60_000_000n, 4, 0), note(80_000_000n, null, 1)], assetId, targetAmount: 50_000_000n, nOut: 2, countNewShards,
    fetchQuote: async (_suiteId, shards) => { if (shards > 0) throw refusal("DAILY_BUDGET_REACHED"); return { totalFeeAtomic: "0" }; },
  });
  assert.deepEqual(positions(paid.selection.selected), [1]);
});

test("Whatever the notes and fees, the quote is the one of the notes chosen and no payable amount is missed", async () => {
  let seed = 7;
  const random = (n) => (seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % n;
  for (let round = 0; round < 400; round++) {
    const notes = Array.from({ length: 1 + random(6) }, (_, i) => note(BigInt(1 + random(40)), random(3) === 0 ? random(3) : null, i));
    const fees = new Map();
    const fee = (suiteId, shards) => { const k = `${suiteId}|${shards}`; if (!fees.has(k)) fees.set(k, BigInt(random(12))); return fees.get(k); };
    const choices = notes.flatMap((a, i) => [[a], ...notes.slice(i + 1).map((b) => [a, b])]).map((spends) => ({
      spends, total: spends.reduce((sum, n) => sum + n.amount, 0n), fee: fee(spends.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION, countNewShards(spends)),
    }));
    const amount = BigInt(1 + random(60));
    let asked = 0;
    const quotes = () => new NoteQuotes({ countNewShards, fetchQuote: async (suiteId, shards) => { asked++; return { of: `${suiteId}|${shards}`, fee: fee(suiteId, shards) }; }, feeOf: (q) => q.fee });
    const belongs = (found) => assert.equal(found.quote.of, `${found.spends.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION}|${countNewShards(found.spends)}`);
    const total = (found) => found.spends.reduce((sum, n) => sum + n.amount, 0n);
    const list = notesOfAsset(notes, assetId);

    const covered = await quotes().cover(list, amount);
    assert.equal(covered !== null, choices.some((c) => c.total >= amount + c.fee), `round ${round}`);
    if (covered) { belongs(covered); assert.ok(total(covered) >= amount + covered.fee); }

    const exact = await quotes().exact(list, amount, 12n);
    assert.equal(exact !== null, choices.some((c) => c.total === amount + c.fee));
    if (exact) { belongs(exact); assert.equal(total(exact), amount + exact.fee); }

    const most = await quotes().most(list);
    const bestNet = choices.reduce((best, c) => (c.total - c.fee > best ? c.total - c.fee : best), 0n);
    assert.equal(most ? total(most) - most.fee : 0n, bestNet);
    if (most) belongs(most);
    assert.ok(asked <= 15, "at most one quote per kind and search");
  }
});

test("A quote request says everything the price depends on, and every Vault form asks through it", () => {
  const asked = { mint: WSOL_MINT, suiteId: SUITE_1IN_UNION, nOut: 1, kemCount: 0, newImtShards: 0 };
  assert.deepEqual(vaultQuoteRequest(asked), {
    operation: "spend", mint: WSOL_MINT, suiteId: SUITE_1IN_UNION, nOut: 1, hasXwing: false, newImtShards: 0,
  });
  assert.equal(vaultQuoteRequest({ ...asked, kemCount: 1 }).hasXwing, true);
  assert.deepEqual(vaultQuoteRequest({ ...asked, nOut: 0, createRecipientAta: true }), {
    operation: "exit", mint: WSOL_MINT, suiteId: SUITE_1IN_UNION, newImtShards: 0, createRecipientAta: true,
  });
  assert.doesNotMatch(readSource("components/DemoExperience.tsx"), /operation: "(spend|exit)"/);
});

test("A payment that spends its notes whole is priced without change, from the Max button to the submission", async () => {
  const notes = [note(100_000_000n, null, 0), note(60_000_000n, null, 1), note(30_000_000n, null, 2)];
  // Each created note takes ledger space, so a payment with change costs more.
  const priced = (asked) => async (suiteId, shards, nOut) => {
    asked.push(nOut);
    return { totalFeeAtomic: (feeOf(suiteId, shards) + 168_667n * BigInt(nOut)).toString(), quoteId: `q${nOut}`, feeDest: "gw", expiresAtMs: 60_000 };
  };
  for (const [nOut, whole] of [[2, 1], [1, 0]]) {
    const fee = feeOf(SUITE_2IN_UNION, 0) + 168_667n * BigInt(whole);
    const max = await computeMaxSpendableWithFee({ notes, assetId, nOut, countNewShards, fetchQuote: priced([]) });
    assert.deepEqual([max.maxAmount, max.nOut, positions(max.spends)], [160_000_000n - fee, whole, [0, 1]]);

    const resolve = (targetAmount, asked = []) =>
      resolveSpendFeeQuote({ notes, assetId, targetAmount, nOut, countNewShards, fetchQuote: priced(asked) }).then((res) => ({ ...res, asked }));
    const paid = await resolve(max.maxAmount);
    assert.deepEqual([paid.quote.totalFeeAtomic, paid.nOut, paid.selection.change, positions(paid.selection.selected)], [fee.toString(), whole, 0n, [0, 1]]);

    // The displayed quote is used as shown for that amount, and for no other.
    const given = { mint: WSOL_MINT, kemCount: 0, gatewayUrl: "g" };
    const shown = (res, amount) => {
      const preview = { ...quotePreview(res.quote, { ...given, nOut: res.nOut, suiteId: res.suiteId, newImtShards: res.newImtShards, spends: res.selection.selected }), quotedAtMs: 1_000 };
      return shownQuote({ ...given, preview, nOut, nowMs: 2_000, amount, notes, countNewShards })?.spends.length ?? null;
    };
    assert.equal(shown(paid, max.maxAmount), 2);
    assert.equal(shown(paid, max.maxAmount - 1n), null, "less than the maximum leaves change, which this quote does not cover");
    assert.equal(shown(paid, max.maxAmount + 1n), null);

    const part = await resolve(20_000_000n);
    assert.deepEqual([part.nOut, part.asked, shown(part, 20_000_000n)], [nOut, [nOut], 1], "a payment with change is asked for once");
  }
});

/** Quotes of a gateway that may refuse some of them, as (operation, suite, shards). */
const withdrawing = (refuses = () => false) => async (operation, suiteId, shards) => {
  if (refuses(operation, suiteId, shards)) throw Object.assign(new Error("DAILY_BUDGET_REACHED"), { code: "DAILY_BUDGET_REACHED" });
  return { operation, feeAmt: feeOf(suiteId, shards, operation === "exit" ? 114_332n : 620_322n), feeDest: "gw", quoteId: `${operation}|${suiteId}|${shards}` };
};
const withdraw = (over) => resolveWithdrawalPlan({ mint: WSOL_MINT, assetId, poolPauseState: 0, isDirect: false, countNewShards, fetchQuote: withdrawing(), ...over });

test("A withdrawal without an amount pays out the most that one or two notes can", async () => {
  for (const poolPauseState of [0, 1]) {
    // The second note is worth less than what spending it adds to the fee.
    const dust = await withdraw({ poolPauseState, targetAmt: null, notes: [note(100_000_000n, null, 0), note(2_000_000n, 1, 1)] });
    assert.deepEqual([dust.route, positions(dust.plan.selection.selected), dust.recipientNet], ["full_exit", [0], 100_000_000n - 114_332n]);
    // The two largest are not the best pair when one of them opens a shard.
    const pair = await withdraw({ poolPauseState, targetAmt: null, notes: [note(100_000_000n, null, 0), note(50_000_000n, 1, 1), note(49_000_000n, null, 2)] });
    assert.deepEqual([positions(pair.plan.selection.selected), pair.recipientNet, pair.privateChange], [[0, 2], 149_000_000n - feeOf(SUITE_2IN_UNION, 0, 114_332n), 0n]);
    // A refused kind leaves the others.
    const one = await withdraw({ poolPauseState, targetAmt: null, notes: [note(9_000_000n, 1, 0), note(8_000_000n, null, 1)], fetchQuote: withdrawing((_op, _suite, shards) => shards > 0) });
    assert.deepEqual(positions(one.plan.selection.selected), [1]);
  }
  const worthless = await withdraw({ targetAmt: null, notes: [note(100n, null, 0)] });
  assert.equal(worthless.route, "insufficient_balance");
  const direct = await withdraw({ targetAmt: null, isDirect: true, notes: [note(5n, 1, 0), note(9n, 2, 1), note(7n, 3, 2)] });
  assert.deepEqual([direct.route, direct.recipientNet], ["full_exit", 16n], "without a gateway fee the two largest");
});

test("An exact withdrawal goes out whatever the other choices of notes cost or whether they are refused", async () => {
  const target = 50_000_000n;
  const fee = feeOf(SUITE_2IN_UNION, 2, 114_332n);
  const pair = [note(30_000_000n, 1, 0), note(target + fee - 30_000_000n, 2, 1)];
  // Another note covers the amount and opens no shard: cheaper while change is allowed, no way out during a soft pause.
  const notes = [...pair, note(target + 700_000n, null, 2)];
  const live = await withdraw({ targetAmt: target, notes });
  assert.deepEqual([live.route, live.feeAmt, live.privateChange], ["partial_spend_payout", 620_322n, 79_678n]);
  const soft = await withdraw({ poolPauseState: 1, targetAmt: target, notes });
  assert.deepEqual([soft.route, soft.feeAmt, soft.recipientNet, soft.privateChange], ["full_exit", fee, target, 0n]);
  const refused = await withdraw({ targetAmt: target, notes: [...pair, note(90_000_000n, null, 3)], fetchQuote: withdrawing((op) => op === "spend") });
  assert.deepEqual([refused.route, positions(refused.plan.selection.selected)], ["full_exit", [0, 1]]);

  // A whole note whose exit is refused leaves a withdrawal with change from another one.
  const other = await withdraw({ targetAmt: target, notes: [note(target, 1, 0), note(90_000_000n, null, 1)], fetchQuote: withdrawing((op) => op === "exit") });
  assert.deepEqual([other.route, positions(other.plan.selection.selected)], ["partial_spend_payout", [1]]);

  // With no other way, the refusal is what the user hears, not that the balance is too small.
  await assert.rejects(withdraw({ targetAmt: target, notes: [note(target, 1, 0)], fetchQuote: withdrawing(() => true) }), /DAILY_BUDGET_REACHED/);
  const short = await withdraw({ targetAmt: target, notes: [note(1_000_000n, 1, 0)], fetchQuote: withdrawing(() => true) });
  assert.equal(short.route, "insufficient_balance");
  const paused = await withdraw({ poolPauseState: 1, targetAmt: 10_000_000n, notes: [note(target, 1, 0)], fetchQuote: withdrawing(() => true) });
  assert.deepEqual([paused.route, /soft pause/i.test(paused.summary)], ["blocked", true]);
  // During a soft pause as well, whole notes that match the amount hear why the gateway refused them.
  await assert.rejects(withdraw({ poolPauseState: 1, targetAmt: target, notes: [note(target, 1, 0)], fetchQuote: withdrawing(() => true) }), /DAILY_BUDGET_REACHED/);
});

test("Whatever the notes, fees and refusals, what can be paid is paid as quoted, and a maximum is the maximum", async () => {
  let seed = 11;
  const random = (n) => (seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % n;
  for (let round = 0; round < 600; round++) {
    const notes = Array.from({ length: 1 + random(5) }, (_, i) => note(BigInt(1 + random(40)), random(3) === 0 ? random(3) : null, i));
    const answers = new Map();
    // A fee of 0..11, or a refusal, for each kind of payment.
    const answer = (...kind) => { const k = kind.join("|"); if (!answers.has(k)) answers.set(k, random(8) === 0 ? null : BigInt(random(12))); return answers.get(k); };
    const quote = (...kind) => {
      const fee = answer(...kind);
      if (fee === null) throw Object.assign(new Error("DAILY_BUDGET_REACHED"), { code: "DAILY_BUDGET_REACHED" });
      return { of: kind.join("|"), totalFeeAtomic: fee.toString(), feeAmt: fee, feeDest: "gw", quoteId: "q" };
    };
    const choices = notes.flatMap((a, i) => [[a], ...notes.slice(i + 1).map((b) => [a, b])]).map((spends) => {
      const kind = [spends.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION, countNewShards(spends)];
      return { total: spends.reduce((sum, n) => sum + n.amount, 0n), whole: answer("exit", ...kind), change: answer("spend", ...kind) };
    });
    const exact = (amount) => choices.some((c) => c.whole !== null && c.total === amount + c.whole);
    const covered = (amount) => choices.some((c) => c.change !== null && c.total >= amount + c.change);
    const most = choices.reduce((best, c) => (c.whole !== null && c.total - c.whole > best ? c.total - c.whole : best), 0n);
    // Three in four amounts are what some choice of notes is worth, before or after its fee: random ones hardly ever are.
    const pick = choices[random(choices.length)];
    const worth = pick.total - (random(2) === 0 ? 0n : (pick.whole ?? 0n));
    const amount = random(4) > 0 && worth > 0n ? worth : BigInt(1 + random(60));
    const settled = (promise) => promise.catch((err) => { assert.equal(err.code, "DAILY_BUDGET_REACHED"); return null; });
    const fetchQuote = async (suiteId, shards, nOut) => quote(nOut === 1 ? "spend" : "exit", suiteId, shards);

    const sent = await settled(resolveSpendFeeQuote({ notes, assetId, targetAmount: amount, nOut: 1, countNewShards, fetchQuote }));
    const pays = sent?.selection.ok && sent.quote.of === `${sent.nOut === 1 ? "spend" : "exit"}|${sent.suiteId}|${countNewShards(sent.selection.selected)}`;
    if (exact(amount) || covered(amount)) {
      assert.ok(pays, `round ${round}: payable, and quoted for its own notes`);
      assert.equal(sent.selection.totalSelected, amount + BigInt(sent.quote.totalFeeAtomic) + sent.selection.change);
      if (sent.nOut === 0) assert.equal(sent.selection.change, 0n);
    }
    const max = await settled(computeMaxSpendableWithFee({ notes, assetId, nOut: 1, countNewShards, fetchQuote }));
    assert.equal(max?.maxAmount ?? 0n, most, `round ${round}: maximum`);

    for (const poolPauseState of [0, 1]) {
      const plan = (targetAmt) => settled(withdraw({ poolPauseState, targetAmt, notes, fetchQuote: async (op, suiteId, shards) => quote(op, suiteId, shards) }));
      const all = await plan(null);
      assert.equal(all?.route === "full_exit" ? all.recipientNet : 0n, most, `round ${round}: blank withdrawal`);
      const part = await plan(amount);
      const asWhole = choices.some((c) => c.whole !== null && c.total === amount && c.total > c.whole);
      const possible = asWhole || exact(amount) || (poolPauseState === 0 && covered(amount));
      const runs = part?.route === "full_exit" || part?.route === "partial_spend_payout";
      if (runs) {
        assert.ok(possible, `round ${round}: only what can be paid`);
        assert.equal(part.selectedTotal, part.pubOut + part.feeAmt + part.privateChange);
        assert.equal(part.quote.of, `${part.route === "full_exit" ? "exit" : "spend"}|${part.plan.selection.selected.length === 2 ? SUITE_2IN_UNION : SUITE_1IN_UNION}|${countNewShards(part.plan.selection.selected)}`);
        assert.ok(part.pubOut === amount || (part.route === "full_exit" && part.selectedTotal === amount));
        if (poolPauseState === 1) assert.equal(part.privateChange, 0n);
      } else if (possible) {
        assert.fail(`round ${round}: a payable withdrawal was not offered`);
      }
    }
  }
});
