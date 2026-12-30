import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { cardLoadMessage, readArrivedAmount, shieldMessage, withdrawalMessage } = await loadLib("arrived-amount");
const { cardIssuerEstimate, issuerFeeAsShown } = await loadLib("wallet-input");
const format = (n) => `${n} T`;
const amounts = (text) => text.match(/\d+ T/g) ?? [];
const wallet = readSource("components/DemoExperience.tsx");
const handler = (name) => wallet.match(new RegExp(`\\n  (?:async )?function ${name}\\([\\s\\S]*?\\n  \\}\\n`))?.[0] ?? assert.fail(name);

test("A Card load names the amount that arrived as its own transaction records it", async () => {
  const held = (owner, amount, mint = "MINT") => ({ accountIndex: 3, owner, mint, uiTokenAmount: { amount: String(amount) } });
  const tx = (before, after, err = null) => ({ meta: { err, preTokenBalances: before, postTokenBalances: after } });
  /** `chain[signature]` is a list of answers, the last of which repeats. */
  const read = async (chain, signatures = Object.keys(chain)) => {
    const log = { waits: 0, asked: [] };
    const rpc = {
      call: async (method, [signature, config]) => {
        assert.deepEqual([method, config], ["getTransaction", { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 }]);
        log.asked.push(signature);
        const answers = chain[signature];
        const next = answers.length > 1 ? answers.shift() : answers[0];
        if (next instanceof Error) throw next;
        return next;
      },
    };
    const arrived = await readArrivedAmount(rpc, { signatures, owner: "CARD", mint: "MINT", sent: 100n, wait: async () => void log.waits++ });
    return { arrived, ...log };
  };
  const others = [held("someone", 7), held("CARD", 1_000, "OTHER")];
  assert.equal((await read({ s: [tx([held("CARD", 50), ...others], [held("CARD", 140), ...others])] })).arrived, 90n);
  assert.equal((await read({ s: [tx([], [held("CARD", 90)])] })).arrived, 90n, "the Card's first token account");
  assert.equal((await read({ s: [null, new Error("busy"), tx([], [held("CARD", 90)])] })).arrived, 90n, "an RPC that needs a moment");

  const never = await read({ s: [null] });
  assert.deepEqual([never.arrived, never.waits], [null, 3], "asked again a few times, then left open");
  assert.equal((await read({ s: [tx([held("CARD", 50)], [held("CARD", 151)])] })).arrived, null, "more than was sent is not this load");
  assert.equal((await read({ s: [tx([], [held("CARD", 90)], { InstructionError: [0, "x"] })] })).arrived, null);
  assert.equal((await read({ s: [tx(undefined, [held("CARD", 90)])] })).arrived, null, "an RPC that lists no balances");
  assert.equal((await read({ s: [tx([], [held("CARD", 40), held("CARD", 50)])] })).arrived, null, "two accounts of the Card");
  assert.deepEqual(await read({}), { arrived: null, waits: 0, asked: [] });

  // A self-paid load has many transactions before the one that pays the Card.
  const nothing = [tx([], [])];
  const long = await read({ a: nothing, b: nothing, c: nothing, d: [tx([], [held("CARD", 90)])], e: nothing });
  assert.deepEqual([long.arrived, long.asked], [90n, ["e", "d"]]);

  const open = cardLoadMessage({ sent: 100n, isToken2022: true, arrived: null }, format);
  assert.deepEqual(amounts(open.title), []);
  assert.deepEqual(amounts(open.detail), ["100 T"], "what left the Vault is certain");
  assert.match(open.detail, /still being confirmed\. Your funds are safe/);
  assert.deepEqual(amounts(cardLoadMessage({ sent: 100n, isToken2022: true, arrived: 90n }, format).title), ["90 T"]);
  assert.match(cardLoadMessage({ sent: 100n, isToken2022: true, arrived: 90n }, format).detail, /took 10 T/);
  assert.deepEqual(amounts(cardLoadMessage({ sent: 100n, isToken2022: false, arrived: null }, format).title), ["100 T"], "SOL and SPL arrive in full");

  assert.match(handler("handleFundCardPrivately"), /readArrivedAmount\(rpc, \{ signatures: paid\.signatures, owner: ctx\.cPda, mint: activeCardAsset\.mint, sent: amt \}\)/);
  assert.match(handler("handleFundCardPrivately"), /cardLoadMessage\(\{ sent: amt, isToken2022, arrived \}/);
  assert.doesNotMatch(wallet, /Loaded est\./);
});

test("A shield names the amount only once the Vault found its note", () => {
  const open = shieldMessage(null, format);
  assert.deepEqual(amounts(open.title + open.pending), []);
  assert.match(open.pending, /still being confirmed.*safe in your Vault.*before you shield again/);
  assert.deepEqual(shieldMessage({ amount: 90n }, format), { title: "Shielded 90 T", pending: "" });
  const deposit = handler("handleLiveDeposit");
  assert.match(deposit, /let message = shielded\(null\);/);
  assert.match(deposit, /const landed = note\.find\(postLedger\);\s*if \(landed\) \{\s*message = shielded\(landed\);/);
  assert.doesNotMatch(deposit, /shielded\w*\(netCredit\)/);
});

test("A withdrawal says what left the Vault, and calls the recipient's part an estimate while an issuer fee applies", () => {
  assert.deepEqual(withdrawalMessage({ sent: 100n, expected: 100n, to: "HvwN…z9KJ" }, format), { title: "Withdrawn 100 T to HvwN…z9KJ", pending: "" });
  const withFee = withdrawalMessage({ sent: 100n, expected: 90n, to: "HvwN…z9KJ" }, format);
  assert.deepEqual(amounts(withFee.title), ["100 T"]);
  assert.match(withFee.pending, /about 90 T, which this page has not read back/);
});

test("An issuer fee that changed is looked at again before anything is signed", () => {
  const shown = { hasTransferFee: true, transferFeeBps: 100, transferFeeMax: 1_000n };
  assert.equal(issuerFeeAsShown(shown, { ...shown }), true);
  for (const live of [{ transferFeeBps: 9_000 }, { transferFeeMax: 9_000n }]) assert.equal(issuerFeeAsShown(shown, { ...shown, ...live }), false);
  assert.equal(issuerFeeAsShown({ ...shown, transferFeeEpochUnknown: true }, shown), false, "a guess is not what was looked at");
  assert.equal(issuerFeeAsShown({}, shown), false, "no fee was shown");
  assert.equal(issuerFeeAsShown({}, { hasTransferFee: false }), true);

  const check = handler("requireShownIssuerFee");
  assert.match(check, /if \(issuerFeeAsShown\(asset, live\)\) return;\s*rememberIssuerFee\(asset, live\);[^;]*;\s*throw new WalletDraftError\(/);
  const signs = { handleLiveDeposit: "signAndSendWithExtension(", handleCardReclaim: ".signReclaim(" };
  for (const [name, sign] of Object.entries(signs)) {
    const body = handler(name);
    const at = body.indexOf("requireShownIssuerFee(");
    assert.ok(at > 0 && at < body.indexOf(sign), name);
  }
  assert.match(handler("verifyCardCredit"), /requireShownIssuerFee\(asset, live, action\)/);
  // The Shield form shows the net amount that is checked.
  assert.match(wallet, /const shieldCredit = cardIssuerEstimate\(activeAsset, depositInput\.amount\);/);
  assert.match(wallet, /<CardIssuerFee estimate=\{shieldCredit\}[^>]*destination="Vault"/);
  assert.equal(cardIssuerEstimate({ isToken2022: true, ...shown }, 1_000n).net, 990n);
});
