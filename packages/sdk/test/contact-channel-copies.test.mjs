// A first contact's ciphertext is public before it lands, and a deposit can carry any mail bytes. These tests put copies
// of it on chain ahead of the real one.
import test from "node:test";
import assert from "node:assert/strict";

import {
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  CONTACT_CHANNEL_INDICES,
  MEMO_FLAG,
  SYSTEM_PROGRAM_ID,
  deriveAssetId,
  digestFromSeed,
  recoverOutgoingContactChannel,
  sendStealthXwingSeedRecoverable,
} from "../dist/index.js";

const SOL = deriveAssetId(SYSTEM_PROGRAM_ID);
const scope = { cluster: "mainnet-beta" };
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x61));
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x62));
const otherNote = (i) => digestFromSeed("TEST-CM|", new Uint8Array(32).fill(i));
const send = (ledger, amount, opts = {}) => sendStealthXwingSeedRecoverable(alice.masterSeed, bob.ownerPk, bob.xwingPk, amount, SOL, ledger, { ...scope, ...opts });
const recover = (ledger) => recoverOutgoingContactChannel(alice.masterSeed, bob.ownerPk, bob.xwingPk, ledger, scope);
const ledgerOf = (entries) => ({
  epoch: 0,
  leaves: entries.map((e) => e.cm),
  mails: entries.flatMap((e, i) => (e.mail ? [{ globalPos: i, mail: e.mail }] : [])),
  memos: entries.flatMap((e, i) => (e.memo ? [{ globalPos: i, flags: MEMO_FLAG.CONTACT_CH, viewTag: e.memo.viewTag, payload: e.memo.memo55 }] : [])),
});

test("a copy of the first contact that lands before it does not hide the channel from its sender", () => {
  const real = send(ledgerOf([]), 1_000n);
  const garbled = real.mail1166.slice();
  garbled[1_130] ^= 1;
  const repeat = real.channel.clone().sealPaymentRandom(CH_DIR_INIT_TO_RESP, 2_000n, SOL);
  const ledger = ledgerOf([
    { cm: otherNote(1), mail: real.mail1166 }, // an exact copy next to somebody else's deposit
    { cm: otherNote(2), mail: garbled }, // the same ciphertext with another body
    { cm: real.cm, mail: real.mail1166 },
    { cm: repeat.cm, memo: repeat },
  ]);
  const found = recover(ledger);
  assert.equal(found.channelIndex, 0);
  assert.equal(found.firstContactGlobalPos, 2);
  assert.equal(found.firstContactNote.amount, 1_000n);
  assert.deepEqual(found.repeatPayments.map((p) => [p.globalPos, p.note.amount]), [[3, 2_000n]]);
  assert.equal(found.nextRotEpoch, 1);
  // The recipient reads the same channel, so a payment on it arrives.
  assert.deepEqual(bob.recoverFromLedger({ ...ledger, spentNullifiers: [] }, { spentNullifiers: new Set() }).notes.map((n) => n.amount), [1_000n, 2_000n]);
});

test("a payment the recipient made on the channel is not presented as the sender's", () => {
  const first = send(ledgerOf([]), 1_000n);
  const landed = [{ cm: first.cm, mail: first.mail1166 }];
  // Bob opens the mail, which gives him the channel, and pays himself with it.
  const { channel } = bob.ivk.buildXwingScanner().scanMail(first.mail1166, first.cm);
  const made = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 777_000n, SOL);
  const found = recover(ledgerOf([...landed, { cm: made.cm, memo: made }]));
  assert.deepEqual(found.repeatPayments.map((p) => [p.note.amount, p.createdBy]), [[777_000n, "either_side"]]);
});

test("a copy without its first contact is no channel, and does not hide an earlier one that did land", () => {
  const first = send(ledgerOf([]), 1_000n);
  const landed = [{ cm: first.cm, mail: first.mail1166 }];
  const second = send(ledgerOf(landed), 5n);
  assert.equal(second.channelIndex, 1);
  // The second payment never lands; only a stranger's copy of its message does.
  const ledger = ledgerOf([...landed, { cm: otherNote(3), mail: second.mail1166 }]);
  const found = recover(ledger);
  assert.equal(found.channelIndex, 0, "the recipient knows this channel, and cannot know the other");
  assert.equal(found.firstContactNote.amount, 1_000n);
  assert.equal(recover(ledgerOf([{ cm: otherNote(3), mail: second.mail1166 }])), null);

  // Sending is stricter: an index whose message was seen on chain, copy or not, is never used for another message.
  assert.equal(send(ledger, 6n).channelIndex, 2);
  assert.throws(() => send(ledger, 6n, { channelIndex: 1 }), /AEAD nonce reuse/);
  const lastIndex = send(ledgerOf([]), 7n, { channelIndex: CONTACT_CHANNEL_INDICES - 1 });
  assert.throws(() => send(ledgerOf([{ cm: otherNote(4), mail: lastIndex.mail1166 }]), 8n), /No unused outgoing contact channelIndex/);
});
