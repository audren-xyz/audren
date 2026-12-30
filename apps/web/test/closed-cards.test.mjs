import assert from "node:assert/strict";
import test from "node:test";
import { ASSET_KIND, CARD_ACCOUNT_SIZE, CARD_TOMBSTONE_SIZE, PqSpendingCard, ixCardSweepClosed } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { exportKnownCards, loadKnownCards, rememberCards, restoreKnownCards, solOnClosedCards } = await loadLib("closed-cards");
const { deriveCardMeta } = await loadLib("card-keys");
const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const SYSTEM = "11111111111111111111111111111111";
const DEST = "So11111111111111111111111111111111111111112";
const SCOPE = { cluster: "devnet", programId: PID };
const SEED = new Uint8Array(32).fill(7);

function memory(entries = {}) {
  const map = new Map(Object.entries(entries));
  return { getItem: (k) => map.get(k) ?? null, setItem: (k, v) => void map.set(k, v), map };
}

/** The number is above 2^53: it has to come back exact, or another Card's keys are derived. */
const terms = { programId: PID, cluster: "devnet", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM, reclaimDest: DEST, inactivitySlots: 216_000n };
const own = PqSpendingCard.fromSeed({ masterSeed: SEED, cardNumber: 18_446_744_073_709_551_557n, terms, nextTap: 0 });
const card = { cardNumber: 18_446_744_073_709_551_557n, terms, address: own.address };

test("A Card is known after it is closed, and its record is enough to bring SOL back", () => {
  const store = memory();
  assert.equal(rememberCards(store, SCOPE, [card]).stored, true);
  // Closed: Solana lists no Card anymore.
  const { cards } = rememberCards(store, SCOPE, []);
  assert.equal(cards.length, 1);
  assert.equal(cards[0].cardNumber, card.cardNumber);
  const meta = deriveCardMeta({ masterSeed: SEED, cardNumber: cards[0].cardNumber, terms: cards[0].terms });
  assert.equal(meta.cPda, own.address, "the stored number and terms derive the same Card");
  const ix = ixCardSweepClosed({ payer: DEST, card: meta });
  assert.deepEqual(ix.keys.map((k) => k.pubkey), [DEST, own.address, DEST]);
  assert.equal(rememberCards(store, SCOPE, [card, card]).cards.length, 1, "a Card is listed once");
  assert.equal(loadKnownCards(store, { ...SCOPE, cluster: "mainnet-beta" }).length, 0, "networks are kept apart");
});

test("A backup carries the list, and nothing that is not a Card gets in", () => {
  const raw = JSON.parse(JSON.stringify(exportKnownCards([card])));
  const store = memory();
  assert.equal(restoreKnownCards(store, SCOPE, raw), true);
  assert.equal(loadKnownCards(store, SCOPE)[0].address, card.address);
  for (const change of [{ number: "-1" }, { number: 5 }, { address: "x" }, { reclaimDest: "" }, { assetKind: 9 }, { inactivitySlots: null }]) {
    const other = memory();
    restoreKnownCards(other, SCOPE, [{ ...raw[0], ...change }, null, "card"]);
    assert.deepEqual(loadKnownCards(other, SCOPE), [], JSON.stringify(change));
  }
  assert.equal(restoreKnownCards(store, SCOPE, undefined), true, "a backup without Cards is fine");
  assert.deepEqual(loadKnownCards(memory({ "known_cards:devnet": "{broken" }), SCOPE), []);
  const full = { getItem: () => null, setItem: () => { throw new Error("QuotaExceededError"); } };
  assert.equal(restoreKnownCards(full, SCOPE, raw), false, "a list that was not kept is reported");
});

test("Only SOL above what Solana keeps for a closed Card of this program is offered", async () => {
  const kept = 1_002_240n;
  const read = (account) =>
    solOnClosedCards({ getMultipleAccountsRich: async () => [account], getMinimumBalanceForRentExemption: async () => kept }, PID, [card]);
  const closed = { owner: PID, data: new Uint8Array(CARD_TOMBSTONE_SIZE), lamports: kept + 500_000_000n, executable: false };
  assert.deepEqual((await read(closed)).map((f) => f.lamports), [500_000_000n]);
  assert.deepEqual(await read({ ...closed, lamports: kept }), []);
  assert.deepEqual(await read({ ...closed, lamports: kept + 5_000n }), [], "less than it costs to return");
  assert.deepEqual(await read({ ...closed, data: new Uint8Array(CARD_ACCOUNT_SIZE) }), [], "an open Card");
  assert.deepEqual(await read({ ...closed, owner: SYSTEM }), []);
  assert.deepEqual(await read(null), [], "a Card that was never opened");
  const silent = { getMultipleAccountsRich: async () => assert.fail("asked"), getMinimumBalanceForRentExemption: async () => assert.fail("asked") };
  assert.deepEqual(await solOnClosedCards(silent, PID, []), []);
});

test("The wallet writes a Card down before it opens it and at every listing, and puts the list into the backup", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const record = wallet.slice(wallet.indexOf("async function recordNewCard("), wallet.indexOf("async function handleInitSpendingCard("));
  assert.match(record, /rememberCards\(walletStore\(\), \{ cluster, programId: AUDREN\.programId \}, \[\{ \.\.\.card, address \}\]\)/);
  assert.match(wallet, /rememberCards\(walletStore\(\), \{ cluster: reqCluster, programId: AUDREN\.programId \}, cardRes\.active\)/);
  assert.match(wallet, /knownCardsByCluster: \{\s*"mainnet-beta": exportKnownCards\(/);
  assert.match(wallet, /restoreKnownCards\(records, \{ cluster: c, programId: AUDREN\.programId \}, keptCards\?\.\[c\]\)/);
});

test("A search that failed leaves the Cards already listed where they are, and says that it failed", () => {
  const source = readSource("components/DemoExperience.tsx");
  const from = source.indexOf("void discoverSpendingCards(");
  const search = source.slice(from, source.indexOf("} else {", from));
  const steps = ["if (!cardRes.searched) throw new Error(CARDS_NOT_LOOKED_UP);", "setDiscoveredActiveCards(cardRes.active);", "setClosedCards("].map((step) => search.indexOf(step));
  assert.ok(steps.every((at, i) => at > 0 && (i === 0 || at > steps[i - 1])), `steps out of order: ${steps}`);
  // Unless the page started the search by itself: then the Cards it shows are still those of the last good one.
  assert.match(search, /\.catch\(\(\) => \{\n\s+if \(!superseded\(\) && !quiet\) setCardDiscoveryWarnings\(\[CARDS_NOT_LOOKED_UP\]\);/);
  assert.doesNotMatch(search, /setDiscoveredActiveCards\(\[\]\)/);
});
