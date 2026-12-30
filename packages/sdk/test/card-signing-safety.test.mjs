// Everything that identifies a card is public once it exists, so anyone can create a copy of it: on another cluster, or
// with a signing key of their own. These tests check that a wallet never signs for such a copy.
import test from "node:test";
import assert from "node:assert/strict";

import {
  ASSET_KIND,
  AudrenWallet,
  CARD_ACCOUNT_SIZE,
  CARD_FLAGS,
  CLUSTER_ID_DEVNET,
  DEFAULT_PROGRAM_ID,
  MAGIC,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  base58Decode,
  base58Encode,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  discoverSpendingCards,
  matchCardAccountToMasterSeed,
  openCardHint,
  parseCardState,
  pubkeyBytes,
  randomCardNumber,
  recoverWalletPortfolio,
  selectNextSafeCardTap,
  sealCardHint,
  sha256Slices,
  u64le,
  utf8,
  verifyCardReclaimSig,
  verifyCardSig,
  verifyCardSwapSig,
} from "../dist/index.js";
import { buildMockLedgerAccounts } from "./mock-ledger.mjs";

const seed = new Uint8Array(32).fill(0x71);
const wallet = AudrenWallet.fromSeed(seed);
const owner = base58Encode(new Uint8Array(32).fill(0x72));
const terms = { cluster: "mainnet-beta", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM_PROGRAM_ID, reclaimDest: owner, inactivitySlots: 432_000n };
const NUMBER = 0x0123_4567_89ab_cdefn;
const mainnetCard = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms });
const devnetCard = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms, cluster: "devnet" });

/** The account that InitSpendingCard writes for these values, whoever sends it. */
function cardAccount(card, { wotsRoot = card.root, reclaimDest = card.terms.reclaimDest } = {}) {
  const configHash = computeCardConfigHash({ ...card.terms, cardId: card.cardId, wotsRoot, recoveryRoot: card.recoveryRoot, reclaimDest, hint: card.hint });
  const data = new Uint8Array(CARD_ACCOUNT_SIZE);
  data.set(utf8(MAGIC.CARD), 0);
  data.set(card.cardId, 8);
  data.set(wotsRoot, 40);
  data[72] = card.terms.assetKind;
  data[73] = 9;
  data.set(card.recoveryRoot, 144);
  data.set(pubkeyBytes(reclaimDest), 176);
  data.set(u64le(card.terms.inactivitySlots), 208);
  data.set(configHash, 256);
  data.set(card.hint, 288);
  return { pubkey: cardPda(card.terms.programId, card.cardId, configHash).address, lamports: 10_000_000n, owner: card.terms.programId, data };
}
const chain = (...accounts) => {
  const byKey = new Map(accounts.map((a) => [a.pubkey, a]));
  return {
    getAccountInfo: async (k) => byKey.get(k) ?? null,
    getMultipleAccountsRich: async (ks) => ks.map((k) => byKey.get(k) ?? null),
    getProgramAccounts: async () => accounts,
    getMinimumBalanceForRentExemption: async () => 3_006_720n,
  };
};
const addresses = (found) => found.active.map((c) => c.address);

test("the wallet seed alone finds a card and rebuilds its signer, whatever number and terms it has", async () => {
  const token = wallet.deriveSpendingCard({
    ...terms, assetKind: ASSET_KIND.SPL_TOKEN, mintKey: USDC_MINT, reclaimDest: base58Encode(new Uint8Array(32).fill(0x33)), inactivitySlots: 98_765n,
  });
  assert.ok(token.cardNumber > 0n && token.cardNumber !== NUMBER, "a new card gets a random number");
  assert.ok(new Set(Array.from({ length: 50 }, randomCardNumber)).size === 50);

  const account = cardAccount(mainnetCard);
  assert.equal(account.pubkey, mainnetCard.address);
  const [card] = (await discoverSpendingCards(seed, chain(account))).active;
  assert.equal(card.cardNumber, NUMBER);
  assert.equal(card.balance, 10_000_000n - 3_006_720n);
  assert.deepEqual(card.openSigner().root, mainnetCard.root);
  assert.equal(card.openSigner().address, mainnetCard.address);

  const parsed = { ...parseCardState(cardAccount(token).data), mintKey: USDC_MINT };
  assert.equal((await matchCardAccountToMasterSeed(seed, parsed, terms)).cardNumber, token.cardNumber);
  assert.deepEqual((await discoverSpendingCards(new Uint8Array(32).fill(1), chain(account))).active, [], "another seed finds nothing");
});

test("a hint opens with its own seed and card only, and shows neither the number nor the wallet", () => {
  const id = mainnetCard.cardId;
  assert.equal(openCardHint(seed, id, mainnetCard.hint), NUMBER);
  assert.equal(openCardHint(new Uint8Array(32).fill(1), id, mainnetCard.hint), null);
  assert.equal(openCardHint(seed, devnetCard.cardId, mainnetCard.hint), null);
  assert.equal(openCardHint(seed, id, new Uint8Array(16)), null);
  assert.equal(openCardHint(seed, id, mainnetCard.hint.subarray(0, 15)), null);
  for (const n of [0n, 1n, 2n ** 64n - 1n]) assert.equal(openCardHint(seed, id, sealCardHint(seed, id, n)), n);
  assert.throws(() => sealCardHint(seed, id, 2n ** 64n), RangeError);
  assert.throws(() => wallet.deriveSpendingCard({ cardNumber: 5, ...terms }), /bigint/);
});

test("a copy of a mainnet card on devnet is not this wallet's card there, and the other way round", async () => {
  assert.notDeepEqual(mainnetCard.cardId, devnetCard.cardId);
  const both = chain(cardAccount(mainnetCard), cardAccount(devnetCard));
  assert.deepEqual(addresses(await discoverSpendingCards(seed, both, { cluster: "devnet" })), [devnetCard.address]);
  assert.deepEqual(addresses(await discoverSpendingCards(seed, both)), [mainnetCard.address]);
  assert.deepEqual(addresses(await discoverSpendingCards(seed, both, { cluster: CLUSTER_ID_DEVNET })), [devnetCard.address]);
  const localId = base58Encode(new Uint8Array(32).fill(0x44));
  assert.deepEqual(addresses(await discoverSpendingCards(seed, both, { cluster: localId })), []);
  await assert.rejects(discoverSpendingCards(seed, both, { cluster: "localnet" }), /genesis hash/);
  await assert.rejects(discoverSpendingCards(seed, both, { cluster: "testnet" }), /genesis hash/);

  // Same card, copied to a program with another address.
  const elsewhere = base58Encode(new Uint8Array(32).fill(0x55));
  const copied = { ...cardAccount(mainnetCard), owner: elsewhere, pubkey: cardPda(elsewhere, mainnetCard.cardId, mainnetCard.configHash).address };
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(copied), { programId: elsewhere })), []);
});

test("a scan over thousands of cards of others lets other work run, and an altered answer matches nothing", async (t) => {
  const mine = cardAccount(mainnetCard);
  const others = Array.from({ length: 24_000 }, (_, i) => {
    const data = mine.data.slice();
    data.set(sha256Slices(utf8("other card"), u64le(BigInt(i))), 8);
    return { ...mine, data, pubkey: `other-${i}` };
  });
  const altered = { ...mine, data: mine.data.slice() };
  altered.data[176] ^= 1;
  let turns = 0;
  const timer = setInterval(() => turns++, 1);
  t.after(() => clearInterval(timer));
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(...others, altered))), []);
  assert.ok(turns >= 2, `other work ran ${turns} times`);
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(...others.slice(0, 50), altered, mine))), [mine.pubkey]);
});

test("a card's amount is scaled with the registry's decimals, whatever the RPC writes into the account", async () => {
  const account = cardAccount(mainnetCard);
  account.data[73] = 0;
  assert.equal((await discoverSpendingCards(seed, chain(account))).active[0].decimals, 9);
});

test("a look-alike of the wallet's card is never listed, alone or next to the genuine one, and gets nothing signed", async () => {
  const real = cardAccount(mainnetCard);
  // Everything public about the card, with the signing root of somebody else: whoever made it could spend what is sent there.
  const thief = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x66)).deriveSpendingCard({ cardNumber: NUMBER, ...terms });
  const fakes = [thief.root, ...[7, 8].map((fill) => new Uint8Array(32).fill(fill))].map((wotsRoot) => cardAccount(mainnetCard, { wotsRoot }));
  for (const fake of fakes) {
    fake.lamports = 900_000_000n;
    const { active, searched, warnings } = await discoverSpendingCards(seed, chain(fake));
    assert.deepEqual([active, searched, warnings], [[], true, []]);
    assert.equal(await matchCardAccountToMasterSeed(seed, parseCardState(fake.data), terms), null);
  }
  const { active } = await discoverSpendingCards(seed, chain(...fakes.slice(0, 2), real, fakes[2]));
  assert.deepEqual(active.map((c) => c.address), [real.pubkey]);

  const [own] = active;
  assert.equal(own.balance, 10_000_000n - 3_006_720n, "the money on a look-alike is not counted");
  const sig = own.signColdReclaim();
  assert.deepEqual(sig, mainnetCard.signReclaim());
  const check = { cardId: own.cardId, configHash: own.configHash, expectedRecoveryRoot: own.recoveryRoot, reclaimDest: owner, sig };
  assert.equal(verifyCardReclaimSig(check), true);
  // Even if the signature is public, it is worth nothing at the look-alikes, which share the card id and the recovery key.
  for (const fake of fakes) assert.equal(verifyCardReclaimSig({ ...check, configHash: fake.data.slice(256, 288) }), false);
});

test("a thousand look-alikes cost the wallet one check, and checking lets other work run", { timeout: 60_000 }, async (t) => {
  const real = cardAccount(mainnetCard);
  const fakes = Array.from({ length: 1_000 }, (_, i) => cardAccount(mainnetCard, { wotsRoot: sha256Slices(u64le(BigInt(i))) }));
  let turns = 0;
  const timer = setInterval(() => turns++, 1);
  t.after(() => clearInterval(timer));
  // One check takes about half a second, so a thousand would take many minutes.
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(...fakes, real))), [real.pubkey]);
  assert.ok(turns >= 5, `other work ran ${turns} times`);
});

test("a card whose reclaim account was changed, in the answer of an RPC or on chain, is not this wallet's", async () => {
  const lying = cardAccount(mainnetCard);
  lying.data.set(pubkeyBytes(USDC_MINT), 176);
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(lying))), []);
  // The same with a matching config hash and address: the card id is bound to the real reclaim account.
  assert.deepEqual(addresses(await discoverSpendingCards(seed, chain(cardAccount(mainnetCard, { reclaimDest: USDC_MINT })))), []);
});

test("a card signer signs for the card of its own terms, and changing its public fields does not redirect it", async () => {
  const card = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms });
  const persisted = [];
  const tap = { recipient: USDC_MINT, relayer: SYSTEM_PROGRAM_ID, amount: 1n, fee: 0n, flags: 0, expirySlot: 9n, persistNextTap: (n) => void persisted.push(n) };
  const check = ({ leafIdx, proof }, signer = mainnetCard) => {
    const { persistNextTap: _, ...message } = tap;
    return verifyCardSig({ ...message, cardId: signer.cardId, configHash: signer.configHash, expectedRoot: signer.root, leafIdx, proof });
  };
  const before = card.signReclaim();
  card.cardId.fill(1);
  card.configHash.fill(1);
  card.recoveryRoot.fill(1);
  assert.throws(() => {
    "use strict";
    card.terms.reclaimDest = USDC_MINT;
  }, TypeError);
  assert.deepEqual(card.signReclaim(), before);
  const signed = await card.signTapPersisted(tap);
  assert.deepEqual(persisted, [1], "the tap is saved before the signature exists");
  assert.equal(check(signed), true);
  assert.equal(check(signed, devnetCard), false);
  await assert.rejects(card.signTapPersisted({ ...tap, leafIdx: 0 }), /already used/);
  await assert.rejects(card.signTapPersisted({ ...tap, amount: 0n }), RangeError);
  assert.deepEqual(persisted, [1], "a refused signature uses up no tap");
  assert.equal((await card.signTapPersisted(tap)).leafIdx, 1);

  // Nothing accepts an address any more: one that is passed by habit changes nothing.
  assert.equal(card.signReclaim.length, 0);
  assert.deepEqual(card.signReclaim(devnetCard.address, USDC_MINT), before);
  // Every term gives other keys, so two different reclaim messages never share a one-time key.
  const other = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms, reclaimDest: USDC_MINT });
  assert.notDeepEqual(other.recoveryRoot, mainnetCard.recoveryRoot);
  assert.deepEqual(base58Decode(mainnetCard.terms.reclaimDest), pubkeyBytes(owner));
});

test("portfolio on devnet lists the devnet card, no copy of a mainnet card and no look-alike", async () => {
  const pool = buildMockLedgerAccounts({ leaves: [], clusterId: base58Decode(CLUSTER_ID_DEVNET) });
  const cards = chain(cardAccount(mainnetCard), cardAccount(devnetCard, { wotsRoot: new Uint8Array(32).fill(7) }), cardAccount(devnetCard));
  const rpc = {
    ...cards,
    getAccountInfo: async (k) => pool.accounts.get(k) ?? cards.getAccountInfo(k),
    getMultipleAccountsRich: async (ks) => Promise.all(ks.map(async (k) => pool.accounts.get(k) ?? (await cards.getAccountInfo(k)))),
    getProgramAccounts: async (_, { filters }) => (filters.some((f) => f.dataSize === CARD_ACCOUNT_SIZE) ? cards.getProgramAccounts() : []),
    getSlot: async () => 1,
  };
  const portfolio = await recoverWalletPortfolio(wallet, rpc, { cluster: "devnet", ownerPubkey: owner });
  assert.deepEqual(portfolio.cards.active.map((c) => c.address), [devnetCard.address]);
  assert.deepEqual(portfolio.warnings, []);
  await assert.rejects(recoverWalletPortfolio(wallet, rpc, { cluster: "mainnet-beta" }), /another Solana network/);
});

// What the program accepts (`card.rs`): the fee account when there is a fee, the payer when BIND_PAYER is set, nobody otherwise.
// Anything else would use up a tap for a payment that can never land.
const { BIND_PAYER, CLOSE_CARD, RE_SHIELD } = CARD_FLAGS;
const tapOf = (extra) => ({ recipient: USDC_MINT, amount: 5n, fee: 0n, flags: 0, expirySlot: 9n, ...extra });
const swapOf = (extra) => ({
  dstAta: USDC_MINT, routerProg: owner, maxIn: 5n, minOut: 1n, flags: 0, expirySlot: 9n, routerIxHash: new Uint8Array(32), routerAccsHash: new Uint8Array(32), ...extra,
});

test("a card does not sign a payment or swap that the program would refuse, and uses up no tap for it", async () => {
  const card = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms });
  const tokenCard = wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms, assetKind: ASSET_KIND.SPL_TOKEN, mintKey: USDC_MINT });
  const persistNextTap = () => assert.fail("a tap was used up");
  const refused = {
    "a fee without the account that receives it": [tapOf({ fee: 1n }), /feeDest/],
    "a fee and a zero account": [tapOf({ fee: 1n, relayer: SYSTEM_PROGRAM_ID }), /feeDest/],
    "a fee together with BIND_PAYER": [tapOf({ fee: 1n, relayer: owner, flags: BIND_PAYER }), /BIND_PAYER/],
    "BIND_PAYER without the payer": [tapOf({ flags: BIND_PAYER }), /payer/],
    "a payer that nothing binds": [tapOf({ relayer: owner }), /BIND_PAYER/],
    "a swap flag on a payment": [tapOf({ flags: RE_SHIELD }), /flags/],
    "a payment to the card itself": [tapOf({ recipient: card.address }), /card itself/],
    "no recipient": [tapOf({ recipient: SYSTEM_PROGRAM_ID }), /recipient/],
  };
  for (const [what, [tap, message]] of Object.entries(refused)) await assert.rejects(card.signTapPersisted({ ...tap, persistNextTap }), message, what);
  for (const [what, swap, message] of [
    ["BIND_PAYER without the payer", swapOf({ flags: BIND_PAYER }), /payer/],
    ["a payer that nothing binds", swapOf({ boundPayer: owner }), /BIND_PAYER/],
    ["the output into the card's own token account", swapOf({ dstAta: cardAtaPda(DEFAULT_PROGRAM_ID, tokenCard.address).address }), /card's own token account/],
    ["no output account", swapOf({ dstAta: SYSTEM_PROGRAM_ID }), /dstAta is missing/],
    ["the System Program as router", swapOf({ routerProg: SYSTEM_PROGRAM_ID }), /routerProg/],
    ["Audren as router", swapOf({ routerProg: pubkeyBytes(DEFAULT_PROGRAM_ID) }), /routerProg/],
  ]) {
    await assert.rejects(tokenCard.signSwapPersisted({ ...swap, persistNextTap }), message, what);
  }
  await assert.rejects(card.signSwapPersisted({ ...swapOf({}), persistNextTap }), /SOL card/);
  const tokenAccount = cardAtaPda(DEFAULT_PROGRAM_ID, tokenCard.address).address;
  await assert.rejects(tokenCard.signTapPersisted({ ...tapOf({ fee: 1n, relayer: tokenAccount }), persistNextTap }), /card itself/);
  assert.deepEqual([card.nextTap, tokenCard.nextTap], [0, 0]);

  const signerOf = (card) => ({ cardId: card.cardId, configHash: card.configHash, expectedRoot: card.root });
  for (const tap of [tapOf({}), tapOf({ relayer: SYSTEM_PROGRAM_ID }), tapOf({ fee: 1n, relayer: owner }), tapOf({ relayer: owner, flags: BIND_PAYER | CLOSE_CARD })]) {
    const signed = await card.signTapPersisted({ ...tap, persistNextTap() {} });
    assert.equal(verifyCardSig({ ...tap, ...signerOf(card), ...signed }), true);
  }
  for (const swap of [swapOf({ flags: RE_SHIELD }), swapOf({ boundPayer: owner, flags: BIND_PAYER })]) {
    const signed = await tokenCard.signSwapPersisted({ ...swap, persistNextTap() {} });
    assert.equal(verifyCardSwapSig({ ...swap, ...signerOf(tokenCard), ...signed }), true);
  }
});

test("the next tap is the first one that neither the chain nor this device has used, and is not guessed", () => {
  const account = cardAccount(mainnetCard).data;
  new DataView(account.buffer).setUint16(76, 5, true);
  assert.deepEqual([[account], [account, 3], [account, 9], [5, 5], [0, 1023]].map((args) => selectNextSafeCardTap(...args)), [5, 5, 9, 5, 1023]);
  for (const unread of [null, undefined]) for (const saved of [0, 7]) assert.throws(() => selectNextSafeCardTap(unread, saved), /account was not found.*Nothing was signed/);
  for (const saved of [NaN, -1, 1.5, 1025, "3"]) assert.throws(() => selectNextSafeCardTap(account, saved), /Invalid localMinNext/, String(saved));
  assert.throws(() => selectNextSafeCardTap(NaN), /Invalid on-chain nextTap/);
  assert.throws(() => selectNextSafeCardTap(new Uint8Array(CARD_ACCOUNT_SIZE)), /Invalid/, "no Card account");
  assert.throws(() => selectNextSafeCardTap(1024), /exhausted/);
});

test("a card is not made for a kind of token that the program does not know", () => {
  for (const assetKind of [3, 7, -1, 256, 0.5, undefined]) {
    assert.throws(() => wallet.deriveSpendingCard({ cardNumber: NUMBER, ...terms, assetKind, mintKey: USDC_MINT }), /assetKind/, String(assetKind));
  }
  // An account can claim any kind. It is not ours then, and must not end the search for the others.
  const odd = { ...parseCardState(cardAccount(mainnetCard).data), assetKind: 7 };
  return matchCardAccountToMasterSeed(seed, odd, terms).then((match) => assert.equal(match, null));
});
