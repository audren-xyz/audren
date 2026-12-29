// Everything that identifies a card is public once it exists, so anyone can create a copy of it: on another cluster, or
// with a signing key of their own. These tests check that a wallet never signs for such a copy.
import test from "node:test";
import assert from "node:assert/strict";

import {
  ASSET_KIND,
  AudrenWallet,
  CARD_ACCOUNT_SIZE,
  DEFAULT_PROGRAM_ID,
  MAGIC,
  PqSpendingCard,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  base58Encode,
  cardPda,
  clusterCardNonceOffset,
  computeCardConfigHash,
  discoverSpendingCards,
  discoverSpendingCardsGmaAll,
  findNextFreshCardNonce,
  findNextUnusedCardNonce,
  isClusterCardNonce,
  matchCardAccountToMasterSeed,
  precomputeCardNonceSeeds,
  pubkeyBytes,
  recoverWalletPortfolio,
  sha256Slices,
  u64le,
  utf8,
  verifyCardReclaimSig,
} from "../dist/index.js";
import { buildMockLedgerAccounts } from "./mock-ledger.mjs";

const seed = new Uint8Array(32).fill(0x71);
const wallet = AudrenWallet.fromSeed(seed);
const owner = base58Encode(new Uint8Array(32).fill(0x72));
const terms = { assetKind: ASSET_KIND.NATIVE_SOL, mintKey: new Uint8Array(32), reclaimDest: owner, inactivitySlots: 432_000n };
const mainnetCard = wallet.deriveSpendingCard({ cardNonce: 0, ...terms });
const devnetCard = wallet.deriveSpendingCard({ cardNonce: clusterCardNonceOffset("devnet"), ...terms });

/** The account that InitSpendingCard writes for these values, whoever sends it. */
function cardAccount(card, { wotsRoot = card.root } = {}) {
  const configHash = computeCardConfigHash({ ...terms, wotsRoot, recoveryRoot: card.recoveryRoot });
  const data = new Uint8Array(CARD_ACCOUNT_SIZE);
  data.set(utf8(MAGIC.CARD), 0);
  data.set(card.cardId, 8);
  data.set(wotsRoot, 40);
  data[72] = terms.assetKind;
  data[73] = 9;
  data.set(card.recoveryRoot, 144);
  data.set(pubkeyBytes(terms.reclaimDest), 176);
  data.set(u64le(terms.inactivitySlots), 208);
  data.set(configHash, 256);
  return { pubkey: cardPda(DEFAULT_PROGRAM_ID, card.cardId, configHash).address, lamports: 10_000_000n, owner: DEFAULT_PROGRAM_ID, data };
}
const chain = (...accounts) => {
  const byKey = new Map(accounts.map((a) => [a.pubkey, a]));
  return {
    getAccountInfo: async (k) => byKey.get(k) ?? null,
    getMultipleAccountsRich: async (ks) => ks.map((k) => byKey.get(k) ?? null),
    getProgramAccounts: async () => accounts,
    getMinimumBalanceForRentExemption: async () => 2_895_360n,
  };
};
const gma = { ownerPubkey: owner, assets: [{ mint: WSOL_MINT, isNativeSol: true }], inactivitySlotsCandidates: [terms.inactivitySlots] };

test("devnet: a copy of a mainnet card is not this wallet's card, however it is looked up", async () => {
  const devnet = chain(cardAccount(mainnetCard), cardAccount(devnetCard));
  const window = { cluster: "devnet", maxNonce: 2 };
  for (const found of [
    await discoverSpendingCards(seed, devnet, window),
    await discoverSpendingCards(seed, devnet, { ...window, mode: "gma", ...gma }),
    await discoverSpendingCardsGmaAll(seed, devnet, { ...window, ...gma }),
  ]) {
    assert.deepEqual(found.active.map((c) => c.effectiveCardNonce), [1_000_000]);
  }
  // The same two accounts on mainnet: only the mainnet number is this wallet's there.
  assert.deepEqual((await discoverSpendingCards(seed, devnet, { maxNonce: 2 })).active.map((c) => c.effectiveCardNonce), [0]);

  assert.deepEqual(precomputeCardNonceSeeds(seed, { cluster: "devnet", maxNonce: 2 }).map((s) => s.effectiveCardNonce), [1_000_000, 1_000_001]);
  const [listed] = (await discoverSpendingCards(seed, devnet, { maxNonce: 1 })).active;
  const seeds = precomputeCardNonceSeeds(seed, { maxNonce: 1 });
  assert.equal(matchCardAccountToMasterSeed(seed, listed.cardAccount, { precomputedSeeds: seeds }).effectiveCardNonce, 0);
  assert.equal(matchCardAccountToMasterSeed(seed, listed.cardAccount, { precomputedSeeds: seeds, cluster: "devnet" }), null);
});

test("devnet: asking for mainnet card numbers by hand is refused with an explanation, and the other way round", async () => {
  const rpc = chain();
  const next = { ...terms, mintKey: WSOL_MINT };
  const refused = (e) => e instanceof RangeError && /does not belong to/.test(e.message) && /nonceOffset/.test(e.message);
  assert.throws(() => precomputeCardNonceSeeds(seed, { cluster: "devnet", nonceOffsets: [1_000_000, 0], maxNonce: 1 }), refused);
  assert.throws(() => precomputeCardNonceSeeds(seed, { cluster: "mainnet-beta", startNonce: 1_000_000, maxNonce: 1 }), refused);
  await assert.rejects(discoverSpendingCards(seed, rpc, { cluster: "devnet", nonceOffsets: [0], mode: "gma", ...gma }), refused);
  await assert.rejects(findNextUnusedCardNonce(seed, rpc, { ...next, cluster: "devnet", nonceOffset: 0 }), refused);
  await assert.rejects(findNextFreshCardNonce(seed, rpc, { ...next, cluster: "devnet", nonceOffset: 0 }), refused);
  await assert.rejects(findNextFreshCardNonce(seed, rpc, { ...next, cluster: "mainnet-beta", nonceOffset: 1_000_000 }), refused);
  assert.equal((await findNextUnusedCardNonce(seed, rpc, { ...next, cluster: "devnet" })).effectiveCardNonce, 1_000_000);
  assert.equal((await findNextFreshCardNonce(seed, rpc, { ...next, cluster: "devnet" })).effectiveCardNonce, 1_000_000);
});

test("mainnet, devnet and a local validator share no card number", async () => {
  const clusters = ["mainnet-beta", "devnet", "localnet"];
  const ownersOf = (n) => clusters.filter((c) => isClusterCardNonce(n, c));
  assert.deepEqual(clusters.map(clusterCardNonceOffset), [0, 1_000_000, 2_000_000]);
  assert.deepEqual([0, 999_999, 1_000_000, 1_999_999, 2_000_000, 9_000_000].map(ownersOf), [["mainnet-beta"], ["mainnet-beta"], ["devnet"], ["devnet"], ["localnet"], ["localnet"]]);
  assert.deepEqual([-1, 0.5, NaN].map(ownersOf), [[], [], []]);
  assert.throws(() => clusterCardNonceOffset("testnet"), /Unknown cluster "testnet"/);
  // A copy of the mainnet card on a local validator is not offered for signing there.
  assert.deepEqual((await discoverSpendingCards(seed, chain(cardAccount(mainnetCard)), { cluster: "localnet", maxNonce: 2 })).active, []);
  assert.equal((await findNextFreshCardNonce(seed, chain(), { ...terms, mintKey: WSOL_MINT, cluster: "localnet" })).effectiveCardNonce, 2_000_000);
});

test("cards of others are tested once, the scan lets other work run, and one false RPC answer hides nothing", async () => {
  const others = Array.from({ length: 1_000 }, (_, i) => {
    const account = cardAccount(mainnetCard);
    account.data.set(sha256Slices(utf8("other card"), u64le(BigInt(i))), 8);
    return { ...account, pubkey: `other-${i}` };
  });
  const mine = cardAccount(mainnetCard);
  const own = AudrenWallet.fromSeed(seed).masterSeed;
  const scan = async (master, ...accounts) => {
    let turns = 0;
    const timer = setInterval(() => turns++, 1);
    const start = performance.now();
    const { active } = await discoverSpendingCards(master, chain(...accounts), {});
    const ms = performance.now() - start;
    clearInterval(timer);
    return { ms, turns, found: active.map((c) => c.address) };
  };
  // The first answer changes a field of the wallet's own card.
  const altered = { ...mine, data: mine.data.slice() };
  altered.data[176] ^= 1;
  const first = await scan(own, ...others, altered);
  assert.deepEqual(first.found, []);
  assert.ok(first.turns >= 3, `other work ran ${first.turns} times in ${first.ms} ms`);
  const second = await scan(own, ...others, mine);
  assert.deepEqual(second.found, [mine.pubkey]);
  assert.ok(second.ms < first.ms / 2, `${second.ms} ms after ${first.ms} ms`);
  // The same array filled with another seed is another wallet.
  const reused = new Uint8Array(32).fill(0x13);
  assert.deepEqual((await scan(reused, mine)).found, []);
  reused.set(seed);
  assert.deepEqual((await scan(reused, mine)).found, [mine.pubkey]);
});

test("a card's amount is scaled with the registry's decimals, whatever the RPC writes into the account", async () => {
  const account = cardAccount(mainnetCard);
  account.data[73] = 0;
  assert.equal((await discoverSpendingCards(seed, chain(account), { maxNonce: 1 })).active[0].decimals, 9);
});

test("a look-alike card gets neither a tap nor a reclaim signature, and does not spoil the real card's", async () => {
  const real = cardAccount(mainnetCard);
  const fakes = [7, 8].map((fill) => cardAccount(mainnetCard, { wotsRoot: new Uint8Array(32).fill(fill) }));
  const { active } = await discoverSpendingCards(seed, chain(...fakes, real), { maxNonce: 1 });
  assert.equal(active.length, 3);
  const signatures = [];
  for (const card of active) {
    if (card.address === real.pubkey) continue;
    assert.throws(() => signatures.push(card.signColdReclaim()), /not this wallet's.*Nothing was signed/);
    assert.throws(() => card.openSigner(), /not this wallet's/);
  }
  assert.deepEqual(signatures, []);

  const own = active.find((c) => c.address === real.pubkey);
  const sig = own.signColdReclaim();
  assert.deepEqual(sig, mainnetCard.signReclaim(real.pubkey, owner));
  assert.equal(verifyCardReclaimSig({ cardId: own.cardId, cardPda: own.address, expectedRecoveryRoot: own.recoveryRoot, reclaimDest: owner, sig }), true);
});

test("an RPC that changes a card's reclaim account in its answer does not get a second message signed", async () => {
  const real = cardAccount(mainnetCard);
  const data = real.data.slice();
  data.set(pubkeyBytes(USDC_MINT), 176);
  const lying = chain({ ...real, data });
  const { active } = await discoverSpendingCards(seed, lying, { mode: "gma", maxNonce: 1, ...gma });
  assert.equal(active.length, 1);
  assert.throws(() => active[0].signColdReclaim(), /Nothing was signed/);
});

test("a card signer signs taps, swaps and reclaims for its own address only", async () => {
  const card = wallet.deriveSpendingCard({ cardNonce: 0, ...terms });
  const own = cardAccount(mainnetCard).pubkey;
  const lookAlike = cardAccount(mainnetCard, { wotsRoot: new Uint8Array(32).fill(7) }).pubkey;
  let persisted = 0;
  const tap = (address) => card.signTapPersisted({ cardPda: address, recipient: USDC_MINT, relayer: SYSTEM_PROGRAM_ID, amount: 1n, fee: 0n, flags: 0, expirySlot: 9n, persistNextTap: () => { persisted += 1; } });
  const swap = (address) => card.signSwapPersisted({
    cardPda: address, dstAta: USDC_MINT, routerProg: USDC_MINT, boundPayer: SYSTEM_PROGRAM_ID, maxIn: 1n, minOut: 1n, flags: 0, expirySlot: 9n,
    routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32), persistNextTap: () => { persisted += 1; },
  });
  await assert.rejects(tap(lookAlike), /Nothing was signed/);
  await assert.rejects(swap(lookAlike), /Nothing was signed/);
  assert.throws(() => card.signReclaim(lookAlike, owner), /Nothing was signed/);
  assert.throws(() => card.signReclaim(own, USDC_MINT), /one-time key/);
  assert.equal(persisted, 0, "a refused signature uses up no tap");
  assert.equal((await tap(own)).leafIdx, 0);
  assert.equal((await swap(own)).leafIdx, 1);
  assert.equal(card.signReclaim(own, owner).length, 576);

  // Another program derives another address for the same card, and has to be named.
  const other = base58Encode(new Uint8Array(32).fill(0x55));
  const elsewhere = wallet.deriveSpendingCard({ programId: other, cardNonce: 0, ...terms });
  assert.throws(() => elsewhere.signReclaim(own, owner), /Nothing was signed/);
  assert.equal(elsewhere.bindToCard({ programId: other, ...terms }), cardPda(other, card.cardId, computeCardConfigHash({ ...terms, wotsRoot: card.root, recoveryRoot: card.recoveryRoot })).address);
  assert.throws(() => elsewhere.bindToCard(terms), /belongs to another card/);

  // A signer rebuilt from stored state does not know its card, and still signs one reclaim message at most.
  const restored = PqSpendingCard.fromPersistedState(card.cardSeed, card.recoverySeed, card.cardId, 2);
  assert.equal(restored.signReclaim(own, owner).length, 576);
  assert.deepEqual(restored.signReclaim(own, owner), restored.signReclaim(own, owner));
  assert.throws(() => restored.signReclaim(lookAlike, owner), /one-time key/);
});

test("portfolio on devnet lists no copy of a mainnet card", async () => {
  const pool = buildMockLedgerAccounts({ leaves: [] });
  const cards = chain(cardAccount(mainnetCard));
  const rpc = {
    ...cards,
    getAccountInfo: async (k) => pool.accounts.get(k) ?? cards.getAccountInfo(k),
    getMultipleAccountsRich: async (ks) => Promise.all(ks.map(async (k) => pool.accounts.get(k) ?? (await cards.getAccountInfo(k)))),
    getProgramAccounts: async (_, { filters }) => (filters.some((f) => f.dataSize === CARD_ACCOUNT_SIZE) ? cards.getProgramAccounts() : []),
    getSlot: async () => 1,
  };
  const portfolio = await recoverWalletPortfolio(wallet, rpc, { cluster: "devnet", ownerPubkey: owner });
  assert.deepEqual(portfolio.cards.active, []);
});
