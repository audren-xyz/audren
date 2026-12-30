import assert from "node:assert/strict";
import test from "node:test";
import { ASSET_KIND, DEFAULT_PROGRAM_ID, PqSpendingCard, SYSTEM_PROGRAM_ID, USDC_MINT, base58Encode } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { cardIdentityKey, cardName, deriveCardMeta, describesCard, shownCard } = await loadLib("card-keys");

const masterSeed = new Uint8Array(32).fill(5);
const cardNumber = 9_876_543_210_123_454_821n;
const terms = {
  programId: DEFAULT_PROGRAM_ID,
  cluster: "devnet",
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: SYSTEM_PROGRAM_ID,
  reclaimDest: base58Encode(new Uint8Array(32).fill(8)),
  inactivitySlots: 432_000n,
};
const meta = deriveCardMeta({ masterSeed, cardNumber, terms });

test("The address on display is the one the Card's own signer signs for, and it belongs to one network", () => {
  const signer = PqSpendingCard.fromSeed({ masterSeed, cardNumber, terms });
  assert.equal(signer.address, meta.cPda);
  assert.equal(signer.signReclaim().length, 576);
  assert.notEqual(deriveCardMeta({ masterSeed, cardNumber, terms: { ...terms, cluster: "mainnet-beta" } }).cPda, meta.cPda);
});

test("An account at a Card's address is taken for the Card only when every key in it is the wallet's own", () => {
  const onChain = { cardId: meta.cardId, wotsRoot: meta.root, recoveryRoot: meta.recoveryRoot, configHash: meta.configHash };
  assert.equal(describesCard(onChain, meta), true);
  for (const field of Object.keys(onChain)) {
    const changed = onChain[field].slice();
    changed[0] ^= 1;
    assert.equal(describesCard({ ...onChain, [field]: changed }, meta), false, field);
  }
});

test("A Card has a short name that the seed gives again", () => {
  assert.equal(cardName(cardNumber), "Card 4821");
  assert.equal(cardName(7n), "Card 0007");
  assert.equal(cardName((1n << 64n) - 1n), "Card 1615");
});

test("The same Card has the same key however its terms are written, and another Card another one", () => {
  const same = cardIdentityKey({ cardNumber, terms });
  // The listing gives bytes where the form has addresses, and no mint for a SOL Card.
  assert.equal(cardIdentityKey({ cardNumber, terms: { ...terms, mintKey: new Uint8Array(32), reclaimDest: new Uint8Array(32).fill(8) } }), same);
  for (const change of [
    { cluster: "mainnet-beta" },
    { assetKind: ASSET_KIND.SPL_TOKEN, mintKey: USDC_MINT },
    { reclaimDest: SYSTEM_PROGRAM_ID },
    { inactivitySlots: 1n },
  ]) {
    assert.notEqual(cardIdentityKey({ cardNumber, terms: { ...terms, ...change } }), same, Object.keys(change)[0]);
  }
  assert.notEqual(cardIdentityKey({ cardNumber: cardNumber + 1n, terms }), same);
});

test("The page shows the chosen Card, else one that can pay, else any, and a new one only when asked or when there is none", () => {
  const [a, b, c] = [1n, 2n, 3n].map((n) => ({ cardNumber: n, terms }));
  const canPay = (card) => card === b;
  assert.equal(shownCard({ choice: null, cards: [a, b], canPay }), b);
  assert.equal(shownCard({ choice: null, cards: [a, c], canPay }), a);
  assert.equal(shownCard({ choice: a, cards: [a, b], canPay }), a);
  assert.equal(shownCard({ choice: c, cards: [a, b], canPay }), c, "a Card that was just opened is not in the listing yet");
  assert.equal(shownCard({ choice: "new", cards: [a, b], canPay }), null);
  assert.equal(shownCard({ choice: null, cards: [], canPay }), null);
});

test("A Card number is never offered for a second Card, and a Card is recorded here before it exists on Solana", () => {
  const src = readSource("components/DemoExperience.tsx");
  const between = (from, to) => src.slice(src.indexOf(from), src.indexOf(to));
  const context = between("async function resolveActiveCardContext(", "async function recordNewCard(");
  // One number with two terms would be two Cards with the same one-time keys.
  assert.match(context, /setCardChoice\(\{ assetKey: cardAssetKey, card: shownIdentity \}\);\s*setNewCardNumber\(randomCardNumber\(\)\);/);
  const open = between("async function handleInitSpendingCard(", "function requireShownIssuerFee(");
  assert.ok(open.indexOf("await recordNewCard(") > 0 && open.indexOf("await recordNewCard(") < open.indexOf("signAndSendWithExtension("));
  const replace = src.slice(src.indexOf("if (replaceWithFresh) {"));
  assert.match(replace, /cardNumber: randomCardNumber\(\), terms: freshTerms/);
  assert.ok(replace.indexOf("await recordNewCard(") < replace.indexOf("signAndSendWithExtension("));
});

test("The app reaches Card keys only through signers bound to their Card", () => {
  for (const file of ["components/DemoExperience.tsx", "components/demo/card-tree.worker.ts"]) {
    assert.doesNotMatch(readSource(file), /deriveCardSeedsFromMaster|deriveCardRecoveryRoot|\.signTap\(/, file);
  }
});
