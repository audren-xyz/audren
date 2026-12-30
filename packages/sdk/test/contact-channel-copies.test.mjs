// First contacts: one fresh key for every payment, found again from the seed and the change notes alone. A first contact's
// ciphertext is public before it lands, and a deposit can carry any mail bytes, so some of these tests put copies of it on
// chain ahead of the real one.
import test from "node:test";
import assert from "node:assert/strict";

import {
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  MEMO_FLAG,
  bytesToHex,
  deriveFirstContactCoins,
  deriveNativeSolAssetId,
  digestFromSeed,
  digestToBytes,
  recoverOutgoingContactChannel,
  sealSelfBackupRandom,
  sendFirstContact,
} from "../dist/index.js";

const SOL = deriveNativeSolAssetId();
const scope = { cluster: "mainnet-beta" };
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x61));
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x62));
const otherNote = (i) => digestFromSeed("TEST-CM|", new Uint8Array(32).fill(i));
const send = (amount, recipient = bob) => sendFirstContact({ senderSeed: alice.masterSeed, recipient, amount, assetId: SOL, ...scope });
const recover = (ledger, salts, opts = {}) => recoverOutgoingContactChannel(alice.masterSeed, bob.ownerPk, bob.xwingPk, ledger, { ...scope, salts, ...opts });
const ledgerOf = (entries) => ({
  epoch: 0,
  leaves: entries.map((e) => e.cm),
  mails: entries.flatMap((e, i) => (e.mail ? [{ globalPos: i, mail: e.mail }] : [])),
  memos: entries.flatMap((e, i) => (e.memo ? [{ globalPos: i, flags: MEMO_FLAG.CONTACT_CH, viewTag: e.memo.viewTag, payload: e.memo.memo55 }] : [])),
});

test("two first contacts from one seed to one recipient share no key, whatever the wallet remembers", () => {
  // A wallet restored from its seed on two devices knows nothing about the other one's payments.
  const [first, second] = [send(1_000n), send(1_000n)];
  assert.notDeepEqual(first.salt, second.salt);
  assert.notDeepEqual(first.rho, second.rho);
  assert.notDeepEqual(first.cm, second.cm);
  assert.notDeepEqual(first.mail1166.slice(0, 1_120), second.mail1166.slice(0, 1_120), "another X-Wing ciphertext, so another secret");
  assert.notDeepEqual(first.channel.exportChannelKey(), second.channel.exportChannelKey());
  // Every input of the derivation separates the coins, the salt included.
  const coins = (over = {}) => {
    const p = { seed: alice.masterSeed, owner: digestToBytes(bob.ownerPk), xwing: bob.xwingPk, salt: first.salt, scope: { ...scope, epoch: 0 }, ...over };
    return bytesToHex(deriveFirstContactCoins(p.seed, p.owner, p.xwing, p.salt, p.scope));
  };
  const variants = [
    {}, { salt: second.salt }, { seed: bob.masterSeed }, { owner: digestToBytes(alice.ownerPk) }, { xwing: alice.xwingPk },
    { scope: { cluster: "devnet", epoch: 0 } }, { scope: { ...scope, epoch: 1 } }, { scope: { ...scope, programId: new Uint8Array(32).fill(3) } },
  ].map(coins);
  assert.equal(new Set(variants).size, variants.length);
  assert.throws(() => coins({ salt: first.salt.slice(1) }), RangeError);
});

test("the seed alone finds the channel again through the salt in the change note", () => {
  const payment = send(1_000n);
  const change = sealSelfBackupRandom(alice.fvk.selfBackupKey, alice.ownerPk, 5_000n, SOL, payment.salt);
  const ledger = {
    ...ledgerOf([{ cm: payment.cm, mail: payment.mail1166 }, { cm: change.cm }]),
    spentNullifiers: [],
  };
  ledger.memos.push({ globalPos: 1, flags: MEMO_FLAG.SPEND_CHG_SB, viewTag: change.viewTag, payload: change.backup55 });

  const restored = AudrenWallet.fromSeed(alice.masterSeed);
  const { notes } = restored.recoverFromLedger(ledger, { spentNullifiers: new Set() });
  assert.deepEqual(notes.map((n) => n.amount), [5_000n]);
  const found = recover(ledger, notes.map((n) => n.invRef));
  assert.deepEqual(found.salt, payment.salt);
  assert.equal(found.firstContactNote.amount, 1_000n);
  assert.deepEqual(found.earlierChannels, []);
  assert.equal(recover(ledger, []), null, "without a salt there is nothing to look for");
  assert.equal(recover(ledger, [new Uint8Array(11)]), null);
  assert.equal(recover(ledger, [payment.salt], { cluster: "devnet" }), null);
});

test("a copy of the first contact that lands before it does not hide the channel from its sender", () => {
  const real = send(1_000n);
  const garbled = real.mail1166.slice();
  garbled[1_130] ^= 1;
  const repeat = real.channel.clone().sealPaymentRandom(CH_DIR_INIT_TO_RESP, 2_000n, SOL);
  const ledger = ledgerOf([
    { cm: otherNote(1), mail: real.mail1166 }, // an exact copy next to somebody else's deposit
    { cm: otherNote(2), mail: garbled }, // the same ciphertext with another body
    { cm: real.cm, mail: real.mail1166 },
    { cm: repeat.cm, memo: repeat },
  ]);
  const found = recover(ledger, [real.salt]);
  assert.equal(found.firstContactGlobalPos, 2);
  assert.equal(found.firstContactNote.amount, 1_000n);
  assert.deepEqual(found.repeatPayments.map((p) => [p.globalPos, p.note.amount]), [[3, 2_000n]]);
  assert.equal(found.nextRotEpoch, 1);
  // The recipient reads the same channel, so a payment on it arrives.
  assert.deepEqual(bob.recoverFromLedger({ ...ledger, spentNullifiers: [] }, { spentNullifiers: new Set() }).notes.map((n) => n.amount), [1_000n, 2_000n]);
});

test("a payment the recipient made on the channel is not presented as the sender's", () => {
  const first = send(1_000n);
  // Bob opens the mail, which gives him the channel, and pays himself with it.
  const { channel } = bob.ivk.buildXwingScanner().scanMail(first.mail1166, first.cm);
  const made = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 777_000n, SOL);
  const found = recover(ledgerOf([{ cm: first.cm, mail: first.mail1166 }, { cm: made.cm, memo: made }]), [first.salt]);
  assert.deepEqual(found.repeatPayments.map((p) => [p.note.amount, p.createdBy]), [[777_000n, "either_side"]]);
});

test("a first contact that never landed is no channel, and the newest that did is the one to pay on", () => {
  const [first, second, lost] = [send(1_000n), send(5n), send(7n)];
  const salts = [lost.salt, first.salt, second.salt];
  const onlyFirst = ledgerOf([{ cm: first.cm, mail: first.mail1166 }, { cm: otherNote(3), mail: lost.mail1166 }]);
  assert.deepEqual(recover(onlyFirst, salts).salt, first.salt, "the recipient knows this channel, and cannot know the other");
  assert.equal(recover(ledgerOf([{ cm: otherNote(3), mail: lost.mail1166 }]), salts), null);

  const both = ledgerOf([{ cm: first.cm, mail: first.mail1166 }, { cm: second.cm, mail: second.mail1166 }]);
  const found = recover(both, salts);
  assert.deepEqual(found.salt, second.salt);
  assert.deepEqual(found.earlierChannels.map((c) => c.salt), [first.salt]);
  assert.deepEqual(recover(both, salts, { newestOnly: true }).earlierChannels, []);
});
