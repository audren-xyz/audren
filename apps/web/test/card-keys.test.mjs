import assert from "node:assert/strict";
import test from "node:test";
import { ASSET_KIND, AudrenWallet, DEFAULT_PROGRAM_ID, base58Encode } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { deriveCardMeta } = await loadLib("card-keys");
const { runCardDemoTap } = await loadLib("card-demo");

const terms = {
  programId: DEFAULT_PROGRAM_ID,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: base58Encode(new Uint8Array(32).fill(8)),
  inactivitySlots: 432_000n,
};

test("A Card's address comes from its own bound signer, which signs for no other Card", () => {
  const masterSeed32 = new Uint8Array(32).fill(5);
  const meta = deriveCardMeta({ ...terms, masterSeed32, effectiveCardNonce: 1_000_003 });
  const signer = AudrenWallet.fromSeed(masterSeed32).deriveSpendingCard({ ...terms, cardNonce: 1_000_003, expectedCardId: meta.cardId });
  assert.equal(signer.signReclaim(meta.cPda, terms.reclaimDest).length, 576, "the signer accepts the address on display");
  assert.throws(() => signer.signReclaim(base58Encode(new Uint8Array(32).fill(1)), terms.reclaimDest), /Nothing was signed/);
  assert.throws(
    () => deriveCardMeta({ ...terms, masterSeed32, effectiveCardNonce: 1_000_003, expectedCardId: new Uint8Array(32).fill(1) }),
    /does not match this wallet/,
  );
});

test("The app reaches Card keys only through signers bound to their Card", () => {
  for (const file of ["components/DemoExperience.tsx", "components/demo/card-tree.worker.ts"]) {
    assert.doesNotMatch(readSource(file), /signCardColdReclaim|PqSpendingCard|deriveCardSeedsFromMaster/, file);
  }
});

test("The sandbox Card reports what its checks found", async () => {
  const card = { seed: new Uint8Array(32).fill(6), nextTap: 0 };
  const first = await runCardDemoTap(card);
  assert.equal(first.ok, true);
  assert.equal(first.tapNumber, 1);
  assert.equal(card.nextTap, 1);
  assert.match(first.detail, /a changed amount fails · sending payment #1 again fails \(next is #2\)/);
  assert.equal((await runCardDemoTap(card)).tapNumber, 2);

  const forgetful = { seed: card.seed, get nextTap() { return 0; }, set nextTap(_) {} };
  const failed = await runCardDemoTap(forgetful);
  assert.equal(failed.ok, false, "a counter that does not move lets a payment through twice");
  assert.match(failed.detail, /PAYMENT #1 WAS ACCEPTED TWICE/);
  assert.doesNotMatch(failed.detail, /again fails/);
});
