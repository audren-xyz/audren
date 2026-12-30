import assert from "node:assert/strict";
import test from "node:test";
import { AudrenWallet, INV_REF_LEN, createPaymentReceipt, digestFromBytes } from "@audren-xyz/sdk";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const { forgottenClaimLinks, runFollowUps } = await loadLib("follow-ups");
const { announceOutcome, discardInDoubtSpends, loadInDoubtSpends, loadOutcomes, markNewsRead, reconcileInDoubtSpends, recordLists, recordScope, relayAndSettleSpend, spendIntentKey } = await loadLib("settlement");
const { loadContactSalts, loadContacts } = await loadLib("contact-channels");
const { loadOutgoingReceipts } = await loadLib("outgoing-records");
const { swapEndedSince } = await loadLib("swap-check");
const { claimLinkIsFunded, hiddenClaimLinkText, loadBearerLinks, loadPendingDefiTickets, mutateBearerLinksLocked, refreshPendingDefiTicketLocked, removePendingDefiTicketLocked, reserveNextBearerLinkIndexLocked, upsertPendingDefiTicket } = await loadLib("withdrawal-plan");
const { walletRecordStore } = await loadLib("wallet-scope");

const WALLET_ID = "aa".repeat(32);
const SCOPE = recordScope("devnet", WALLET_ID);
const NF = "0a".repeat(32);
const OUT = "0b".repeat(32);
const LINK = { link: "https://audren.xyz/demo/?tab=links#claim=audb1x", amountLabel: "1", symbol: "SOL", cluster: "devnet", createdAtMs: 1_000, status: "pending", linkIndex: 4, walletOwnerPkHex: WALLET_ID };
const CONTACT = { peerOwnerPkHex: "cc".repeat(32), chKeyHex: "dd".repeat(32), rotEpoch: 0, address: "audpq1bob", createdAtMs: 1, lastUsedAtMs: 1 };
const SALT = "ee".repeat(INV_REF_LEN);
const TICKET = { cluster: "devnet", ticketAddress: "ticket", nf1Hex: NF, defiNonceHex: "11".repeat(12), srcMint: "a", dstMint: "b", srcSymbol: "SOL", dstSymbol: "USDC", expirySlot: "900", status: "prepared" };
const OUT_DIGEST = digestFromBytes(new Uint8Array(32).fill(0x0b));

const receipt = () => {
  const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(2));
  const made = createPaymentReceipt({ cluster: "devnet", programId: "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt", epoch: 0, globalPos: 0, ownerPk: bob.ownerPk, rho: bob.ownerPk, amount: 5n, asset: { mint: "So11111111111111111111111111111111111111112", decimals: 9, attempt: 0 }, invRef: undefined });
  return { id: "sent:new", walletOwnerPkHex: WALLET_ID, cluster: "devnet", receipt: { ...made, commitmentHex: OUT }, symbol: "SOL", decimals: 9, recipientLabel: "audpq1bob", direction: "sent", createdAtMs: 1 };
};

/** A payment that left with everything it has to leave behind, and whose page then went away. */
async function openPayment() {
  const shared = memoryStorage();
  const records = walletRecordStore(shared, WALLET_ID);
  const solana = { spent: false, landed: false, asOfSlot: 100n };
  let t = 0;
  const deps = {
    storage: shared,
    scope: SCOPE,
    now: () => t,
    sleep: async (ms) => void (t += ms),
    readCard: async () => assert.fail("no Card here"),
    findTransaction: async () => null,
    readEvidence: async (entries) => ({
      evidence: entries.map(() => ({ spent: solana.spent, outputsOnChain: solana.spent ? new Set(solana.landed ? [OUT] : []) : null, spentInputs: new Set(solana.spent ? [NF] : []) })),
      view: { asOfSlot: solana.asOfSlot },
    }),
  };
  await mutateBearerLinksLocked(records, () => [LINK]);
  upsertPendingDefiTicket(records, TICKET);
  const sent = await relayAndSettleSpend(deps, {
    assertFeeAllowed: () => {},
    nullifiersHex: [NF],
    intentKey: spendIntentKey({ kind: "send", assetMint: "SOL", amountAtomic: 5n, recipient: "bob" }),
    recipientIds: ["bob"],
    outputCommitmentsHex: [OUT],
    sinceNfCount: 0,
    sinceNextSeq: 0,
    validUntilSlot: 700n,
    label: "Private payment of 5 SOL",
    viaGateway: true,
    signerBound: false,
    describeFailure: (e) => e.message,
    followUps: [
      { kind: "contact", contact: CONTACT, saltHex: SALT },
      { kind: "receipt", record: receipt() },
      { kind: "claim_link", link: LINK },
      { kind: "swap", cluster: "devnet", ticketAddress: "ticket", defiNonceHex: TICKET.defiNonceHex },
    ],
    send: async (handOff) => {
      await handOff.leaving();
      throw new Error("HTTP 504");
    },
  });
  assert.equal(sent.outcome, "open");
  const left = () => ({
    contacts: loadContacts(records, "devnet").toJSON().map((c) => c.address),
    salts: loadContactSalts(shared, { cluster: "devnet", walletId: WALLET_ID }),
    receipts: loadOutgoingReceipts(records, "devnet").map((r) => [r.receipt.globalPos, r.confirmedBy]),
    links: loadBearerLinks(records).map((l) => l.status),
    swaps: loadPendingDefiTickets(records).length,
  });
  const run = (leaves) => runFollowUps(deps, { cluster: "devnet", walletId: WALLET_ID, records, ledger: leaves ? { epoch: 0, leaves } : null });
  return { deps, records, solana, left, run };
}

test("What a payment leaves behind follows from its record, however late that ends", async () => {
  const p = await openPayment();
  await p.run([]);
  assert.deepEqual(p.left(), { contacts: [], salts: [], receipts: [], links: ["pending"], swaps: 1 }, "nothing is claimed while it is open");

  Object.assign(p.solana, { spent: true, landed: true });
  await reconcileInDoubtSpends(p.deps, null, { background: true });
  await p.run(null);
  const landed = { contacts: ["audpq1bob"], salts: [SALT], links: ["outstanding"], swaps: 1 };
  assert.deepEqual(p.left(), { ...landed, receipts: [] });
  assert.equal(loadOutcomes(p.deps.storage, SCOPE)[0].todo.length, 1, "the receipt waits for its position in the pool");
  await p.run([[1, 2, 3, 4, 5, 6, 7, 8]]);
  assert.equal(p.left().receipts.length, 0, "this ledger is from before the payment");
  await p.run([[1, 2, 3, 4, 5, 6, 7, 8], OUT_DIGEST]);
  assert.deepEqual(p.left(), { ...landed, receipts: [[1, "own_outputs"]] });

  await markNewsRead(p.deps, loadOutcomes(p.deps.storage, SCOPE).map((o) => o.id));
  assert.deepEqual(loadOutcomes(p.deps.storage, SCOPE), []);
});

test("A payment that expired takes its reserved link and its swap back, and makes nobody a contact", async () => {
  const p = await openPayment();
  p.solana.asOfSlot = 701n;
  await reconcileInDoubtSpends(p.deps, null, { background: true });
  await p.run(null);
  assert.deepEqual(p.left(), { contacts: [], salts: [], receipts: [], links: [], swaps: 0 });
  assert.deepEqual(loadOutcomes(p.deps.storage, SCOPE)[0].todo, []);
});

test("A payment the user stops watching can still land, so its claim link and its number stay taken", async () => {
  const p = await openPayment();
  await discardInDoubtSpends(p.deps, [NF]);
  await p.run(null);
  assert.deepEqual(p.left(), { contacts: [], salts: [], receipts: [], links: ["unknown"], swaps: 1 });
  assert.equal(claimLinkIsFunded(loadBearerLinks(p.records)[0]), false, "nobody knows whether there is anything in it");
  assert.match(hiddenClaimLinkText(loadBearerLinks(p.records)[0]), /does not know whether the payment into this link went through/);
  assert.match(hiddenClaimLinkText(LINK), /^The link appears here once its payment is on Solana\.$/);
  assert.equal(loadPendingDefiTickets(p.records)[0].status, "prepared", "nobody knows whether the swap opened");
  assert.deepEqual([...forgottenClaimLinks(p.deps, loadBearerLinks(p.records), { cluster: "devnet", nowMs: LINK.createdAtMs + 90 * 60_000 })], []);
  assert.deepEqual(loadOutcomes(p.deps.storage, SCOPE), []);
  const next = await reserveNextBearerLinkIndexLocked(p.records, {
    cluster: "devnet",
    walletOwnerPkHex: WALLET_ID,
    minIndex: 4n,
    buildForIndex: (index) => ({ payload: null, record: { ...LINK, link: `audb1-${index}` } }),
  });
  assert.equal(next.linkIndex, 5n, "a second payment into link 4 would go to whoever holds that link");
});

/** What a refresh does with a swap that Solana lists. `before`: what was stored, and when, as the refresh began. */
const refreshSwap = (p, before, found) =>
  refreshPendingDefiTicketLocked(p.records, loadPendingDefiTickets(p.records).find((t) => t.ticketAddress === found.ticketAddress) ?? null, found, () => swapEndedSince(p.deps, before, found));
const refreshBegins = (p) => ({ atMs: Date.now(), tickets: loadPendingDefiTickets(p.records) });
const settle = () => new Promise((r) => setTimeout(r, 3));

test("A swap that is open on Solana is shown, whichever of its attempts opened it and whatever became of its record", async () => {
  const p = await openPayment();
  // The first attempt got no answer. The same swap is started again from the same note, and then the first one lands.
  const second = { ...TICKET, defiNonceHex: "22".repeat(12) };
  let t = 0;
  const again = await relayAndSettleSpend({ ...p.deps, now: Date.now, sleep: async (ms) => void (t += ms) }, {
    assertFeeAllowed: () => {}, nullifiersHex: [NF], recipientIds: ["bob"], outputCommitmentsHex: ["0d".repeat(32)], sinceNfCount: 0, sinceNextSeq: 0,
    intentKey: spendIntentKey({ kind: "send", assetMint: "SOL", amountAtomic: 5n, recipient: "bob" }), validUntilSlot: 700n, label: "Private payment of 5 SOL",
    viaGateway: false, signerBound: true, describeFailure: (e) => e.message,
    followUps: [{ kind: "swap", cluster: "devnet", ticketAddress: "ticket", defiNonceHex: second.defiNonceHex }],
    send: async (handOff) => {
      await handOff.leaving();
      upsertPendingDefiTicket(p.records, second);
      await handOff.settling({ signature: "second", lastValidBlockHeight: 200n });
      Object.assign(p.solana, { spent: true, landed: true });
      throw new Error("RPC timeout");
    },
  });
  assert.equal(again.outcome, "earlier_landed");
  await p.run(null);
  const [kept] = loadPendingDefiTickets(p.records);
  assert.deepEqual([kept?.defiNonceHex, kept?.status], [TICKET.defiNonceHex, "submitted"], "the record is that of the attempt that opened it");

  // The list of swaps was damaged or cleared. The note was used here, long before this refresh.
  for (const t of loadPendingDefiTickets(p.records)) await removePendingDefiTicketLocked(p.records, t);
  await settle();
  const open = { ...TICKET, status: "open" };
  assert.deepEqual(await refreshSwap(p, refreshBegins(p), open), open);
  assert.deepEqual(loadPendingDefiTickets(p.records), [open]);
});

test("A swap that ended while a refresh ran is not brought back by it", async () => {
  // Another tab opens the swap and ends it, both between the two reads of this refresh.
  const p = await openPayment();
  for (const t of loadPendingDefiTickets(p.records)) await removePendingDefiTicketLocked(p.records, t);
  const open = { ...TICKET, status: "open" };
  const before = refreshBegins(p);
  await settle();
  Object.assign(p.solana, { spent: true, landed: true });
  await reconcileInDoubtSpends({ ...p.deps, now: Date.now }, null, { background: true });
  await p.run(null);
  assert.equal(await refreshSwap(p, before, open), null);
  // One that had a record when the refresh began ended since, whenever its note was used.
  await settle();
  assert.equal(await refreshSwap(p, { atMs: Date.now(), tickets: [open] }, open), null);
  assert.deepEqual(loadPendingDefiTickets(p.records), []);
  // With the next refresh Solana has the last word again, also when the clock was set back meanwhile.
  assert.deepEqual(await refreshSwap(p, refreshBegins(p), open), open);
  await removePendingDefiTicketLocked(p.records, open);
  p.deps.storage.setItem(recordLists(SCOPE)[2].key, JSON.stringify(loadOutcomes(p.deps.storage, SCOPE).map((o) => ({ ...o, atMs: Date.now() + 3_600_000 }))));
  assert.equal(loadOutcomes(p.deps.storage, SCOPE).length, 1);
  assert.deepEqual(await refreshSwap(p, refreshBegins(p), open), open);
});

test("A receipt that another tab stored first gets the transaction from the page that sent it", async () => {
  const p = await openPayment();
  Object.assign(p.solana, { spent: true, landed: true });
  await reconcileInDoubtSpends(p.deps, null, { background: true });
  await p.run([OUT_DIGEST]);
  const stored = () => loadOutgoingReceipts(p.records, "devnet").map((r) => [r.receipt.txSignature, r.confirmedBy]);
  assert.deepEqual(stored(), [[undefined, "own_outputs"]]);
  await announceOutcome(p.deps, { id: `spend:${NF}`, state: "landed", todo: [{ followUp: { kind: "receipt", record: receipt() }, landed: true }], confirmation: { confirmedBy: "own_transaction", txSignature: "settling" } });
  await p.run([OUT_DIGEST]);
  assert.deepEqual(stored(), [["settling", "own_transaction"]]);
});

test("A follow-up that could not be stored is done the next time", async () => {
  const p = await openPayment();
  Object.assign(p.solana, { spent: true, landed: true });
  await reconcileInDoubtSpends(p.deps, null);
  const set = p.deps.storage.setItem.bind(p.deps.storage);
  p.deps.storage.setItem = (key, value) => {
    if (key.includes("audren_contacts")) throw new Error("QuotaExceededError");
    set(key, value);
  };
  await p.run([OUT_DIGEST]);
  assert.deepEqual(p.left().contacts, []);
  assert.deepEqual(loadOutcomes(p.deps.storage, SCOPE)[0].todo.map((t) => t.followUp.kind), ["contact"]);
  p.deps.storage.setItem = set;
  await p.run([OUT_DIGEST]);
  assert.deepEqual(p.left().contacts, ["audpq1bob"]);
});

test("A reserved link goes only when no payment can fund it any more", async () => {
  const p = await openPayment();
  const at = (nowMs) => [...forgottenClaimLinks(p.deps, loadBearerLinks(p.records), { cluster: "devnet", nowMs })];
  assert.equal(loadInDoubtSpends(p.deps.storage, SCOPE).length, 1);
  assert.deepEqual(at(LINK.createdAtMs + 90 * 60_000), [], "its payment is still open");
  // A link whose page was closed while it made the proof has no payment that names it.
  await mutateBearerLinksLocked(p.records, (links) => [...links, { ...LINK, link: "audb1lost" }, { ...LINK, link: "audb1paid", status: "outstanding" }]);
  assert.deepEqual(at(LINK.createdAtMs + 29 * 60_000), [], "another tab may still be making its proof");
  assert.deepEqual(at(LINK.createdAtMs + 31 * 60_000), ["audb1lost"]);
});

test("Every payment hands over what it leaves behind before it goes out", () => {
  const wallet = readSource("components/DemoExperience.tsx");
  const body = (name) => wallet.match(new RegExp(`\\n  async function ${name}\\([\\s\\S]*?\\n  \\}\\n`))?.[0] ?? assert.fail(name);
  const send = body("handlePrivateSend");
  for (const kind of ["claim_link", "contact", "receipt"]) {
    const at = send.indexOf(`kind: "${kind}"`);
    assert.ok(at > 0 && at < send.indexOf("await submitVaultSpend("), kind);
  }
  assert.doesNotMatch(send, /saveOutgoingReceipts\(|saveChannel\((?!contactChannel)|addContactSalts\(/, "nothing is saved from the moment of the answer");
  assert.match(body("submitVaultSpend"), /followUps: p\.followUps,/);
  // A payment that was refused is no completed one, whatever Solana shows of its funds: its notice says what to check.
  assert.match(body("submitVaultSpend"), /\(settled\.outcome === "unattributable" && settled\.refused\)\) \{\n\s+await pointToNotices\(\);\n\s+return \{ paid: null,/);
  assert.match(body("handleExecutePrivateSwap"), /followUps: \[\{ kind: "swap",/);
  // They are carried out by every refresh, whoever made the payment, and before a newer refresh can cut this one short.
  const sync = wallet.slice(wallet.indexOf("const syncAll = useCallback("));
  assert.ok(sync.indexOf("await runFollowUps(") > 0 && sync.indexOf("await runFollowUps(") < sync.indexOf("if (superseded()) return null;"));
});
