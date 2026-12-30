import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";
import {
  ASSET_VAULT_SIZE,
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  FullViewingKey,
  ImtClient,
  IncomingViewingKey,
  KEM_MODE_XWING,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MAX_PROOF_ENVELOPE_BYTES,
  MEMO_FLAG,
  NATIVE_SOL_ASSET,
  STEALTH_DIR_HDR,
  STEALTH_DIR_SIG_OFF,
  STEALTH_DIR_SIZE,
  assetVaultPda,
  bytesToHex,
  clusterId,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  decodeFvk,
  deriveNativeSolAssetId,
  digestFromBytes,
  digestFromSeed,
  digestToBytes,
  directoryText,
  encodeFvk,
  generateEd25519Signer,
  hashNoteU64,
  leafPagePda,
  poolConfigPda,
  proveFvk,
  pubkeyBytes,
  recoverOutgoingContactChannel,
  sealSelfBackupRandom,
  sendFirstContact,
  stealthDirPda,
  verifyAudrenDisclosure,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { poolConfigData } from "./helpers/accounts.mjs";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { claimedText, disclosureParty, viewingKeyCautions } = await loadLib("disclosure-check");
const { keepOutgoingRecords, MAX_OUTGOING_RECEIPTS, mergeOutgoingRecord, outgoingFromScan, recipientCouldHaveMade, unfinishedScanNote } = await loadLib("outgoing-records");
const { RECEIPT_LINK_NOTE, payerReference } = await loadLib("receipt-scope");
const prover = await AudrenWasmProver.fromBytes(await readFile(new URL("../public/wasm/audren_prover.wasm", import.meta.url)));
const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const SOL = deriveNativeSolAssetId();
const utf8 = (s) => new TextEncoder().encode(s);
const { signer } = generateEd25519Signer();
const SOLANA = signer.publicKey;
const [company, other] = [11, 12].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const fvkText = new Map([[company, await proveFvk(prover, company.identity)], [other, await proveFvk(prover, other.identity)]]);
const pk = (w) => bytesToHex(digestToBytes(w.ownerPk));
const emptyLedger = () => ({ epoch: 0, leaves: [], memos: [], mails: [], imt: new ImtClient(), config: { clusterId: clusterId("devnet") } });
const noRpc = { getAccountInfo: async () => assert.fail("nothing has to be looked up") };
const downRpc = { getAccountInfo: async () => { throw new Error("https://rpc.example/secret"); } };

/** The directory entry of `SOLANA` for the keys of `w`, signed by that Solana wallet unless told otherwise. */
function directoryEntry(w, signed = true) {
  const data = new Uint8Array(STEALTH_DIR_SIZE);
  data.set(utf8(MAGIC.DIR));
  data.set(pubkeyBytes(SOLANA), 8);
  data.set(digestToBytes(w.ownerPk), 40);
  data[72] = KEM_MODE_XWING;
  if (signed) data.set(signer.sign(utf8(directoryText({ owner: SOLANA, ownerPk: w.ownerPk, xwingPk: w.xwingPk, cluster: "devnet" }))), STEALTH_DIR_SIG_OFF);
  data.set(w.xwingPk, STEALTH_DIR_HDR);
  return [stealthDirPda(PID, SOLANA).address, data];
}
const rpcWith = (...accounts) => {
  const byKey = new Map(accounts);
  return { getAccountInfo: async (key) => (byKey.has(key) ? { owner: PID, data: byKey.get(key) } : null) };
};

/** One payment of 5 lamports to each of these vaults, on chain, with their receipts. */
function paidTo(...wallets) {
  const page = new Uint8Array(LEAF_PAGE_SIZE);
  page.set(utf8(MAGIC.LEAF));
  new DataView(page.buffer).setUint16(16, wallets.length, true);
  const receipts = wallets.map((w, i) => {
    const rho = digestFromSeed("TEST-RHO|", new Uint8Array([i]));
    page.set(digestToBytes(hashNoteU64(w.ownerPk, rho, 5n, SOL)), LEAF_PAGE_HDR + 32 * i);
    return createPaymentReceipt({ cluster: "devnet", globalPos: i, asset: NATIVE_SOL_ASSET, amount: 5n, ownerPk: w.ownerPk, rho });
  });
  const vault = new Uint8Array(ASSET_VAULT_SIZE);
  vault.set(utf8(MAGIC.VAULT));
  new DataView(vault.buffer).setUint32(12, SOL[0], true);
  new DataView(vault.buffer).setUint32(16, SOL[1], true);
  vault[21] = NATIVE_SOL_ASSET.decimals;
  return { receipts, accounts: [[poolConfigPda(PID, 0).address, poolConfigData("devnet")], [leafPagePda(PID, 0, 0).address, page], [assetVaultPda(PID, 0, SOL).address, vault]] };
}

/** What the page does with a disclosure: the SDK checks it, and the app says whose it is. */
async function check(disclosure, expected, rpc = noRpc, ledger = emptyLedger()) {
  const verification = await verifyAudrenDisclosure(disclosure, rpc, { prover, ledger, cluster: "devnet", expectedRecipientAddress: expected || undefined });
  return { verification, party: disclosureParty(verification, expected) };
}
const keyOf = (w, kind) => (kind === "ivk" ? w.ivkBech32() : fvkText.get(w));

test("A viewing key of another vault is never confirmed for the recipient the user named", async () => {
  for (const kind of ["ivk", "fvk"]) {
    const foreign = await check(keyOf(other, kind), company.fullAddress());
    assert.equal(foreign.verification.ok, false);
    assert.deepEqual([foreign.party.check, foreign.party.ownerPkHexes], ["refused", [pk(other)]]);
    assert.match(foreign.party.reason, /belongs to another vault than the recipient you entered\. Ask/);

    const own = await check(keyOf(company, kind), company.fullAddress());
    assert.equal(own.verification.ok, true);
    assert.deepEqual(own.party, { ownerPkHexes: [pk(company)], check: "matches" });
    assert.deepEqual((await check(keyOf(other, kind), "")).party, { ownerPkHexes: [pk(other)], check: "not_checked" }, "says whose key it is, confirms nothing");
    // Anyone can copy an owner key: it is in every public deposit.
    const bare = (await check(keyOf(company, kind), pk(company))).party;
    assert.equal(bare.check, "refused");
    assert.match(bare.reason, /owner key alone cannot confirm/);
  }
  // A key that names the company's owner key but reads mail sealed to somebody else.
  const forged = new IncomingViewingKey(company.ownerPk, other.ivk.kem768Seed, other.ivk.x25519Sk);
  const seen = (await check(forged.toBech32(), company.fullAddress())).party;
  assert.equal(seen.check, "refused");
  assert.match(seen.reason, /another encryption key/);
});

test("A full viewing key whose spent status is made up is refused before anything is read with it", async () => {
  const { proof } = decodeFvk(fvkText.get(company));
  // With another nk every spent payment would look unspent.
  const forged = encodeFvk(new FullViewingKey(company.ownerPk, other.nk, company.selfBackupKey, company.ivk).toBytes(), proof);
  const { verification, party } = await check(forged, company.fullAddress());
  assert.equal(verification.ok, false);
  assert.match(verification.reason, /does not belong to the vault it names/);
  assert.deepEqual(party, { ownerPkHexes: [], check: "not_checked" });
  // The page passes the prover for exactly these keys. Without it the SDK refuses them all.
  assert.match(readSource("components/demo/DemoDisclosureViews.tsx"), /const prover = \/\^audfvk1\/i\.test\(text\) \? await loadVerifiedProver\(\) : undefined;\s*const res = await verifyAudrenDisclosure\(text, rpc, \{\s*prover,/);
});

test("A whole full viewing key fits through every length limit, also from a file that ends with a line break", async () => {
  const text = fvkText.get(company);
  assert.ok(text.length > 20_000 && text.length < MAX_PROOF_ENVELOPE_BYTES, `${text.length} characters`);
  assert.equal((await check(`${text}\n`, company.fullAddress())).party.check, "matches");
  assert.equal((await check(text.slice(0, -1), company.fullAddress())).verification.ok, false);
  const view = readSource("components/demo/DemoDisclosureViews.tsx");
  assert.doesNotMatch(view.slice(view.indexOf('name="auditorDisclosureInput"'), view.indexOf('name="auditorExpectedRecipient"')), /maxLength/);
  assert.match(view, /file\.size > MAX_PROOF_ENVELOPE_BYTES/);
});

test("Short and Solana addresses are looked up, and an address that cannot be checked confirms nothing", async () => {
  const short = company.compactAddress(SOLANA);
  const registered = rpcWith(directoryEntry(company));
  for (const address of [short, SOLANA]) {
    assert.equal((await check(company.ivkBech32(), address, registered)).party.check, "matches");
    assert.equal((await check(other.ivkBech32(), address, registered)).party.check, "refused");
    assert.equal((await check(company.ivkBech32(), address, rpcWith())).party.check, "refused");
    const down = (await check(company.ivkBech32(), address, downRpc)).party;
    assert.equal(down.check, "refused");
    assert.match(down.reason, /could not be looked up on Solana\. Try again/);
    // An RPC that answers with keys of its own choice.
    assert.equal((await check(other.ivkBech32(), address, rpcWith(directoryEntry(other, false)))).party.check, "refused");
  }
  assert.equal((await check(company.ivkBech32(), "bob")).party.check, "refused");
});

test("Receipts and bundles are confirmed only when every payment went to the named recipient", async () => {
  const short = company.compactAddress(SOLANA);
  for (const address of [company.fullAddress(), short, SOLANA, pk(company)]) {
    const outcome = async (...wallets) => {
      const { receipts, accounts } = paidTo(...wallets);
      const rpc = rpcWith(...accounts, directoryEntry(company));
      return check(wallets.length === 1 ? receipts[0] : createSelectiveDisclosureBundle({ label: "Audit", receipts }), address, rpc);
    };
    for (const wallets of [[company], [company, company]]) {
      const { verification, party } = await outcome(...wallets);
      assert.equal(verification.ok, true, verification.reason);
      assert.deepEqual(party, { ownerPkHexes: [pk(company)], check: "matches" });
    }
    for (const wallets of [[other], [company, other]]) {
      const { party } = await outcome(...wallets);
      assert.equal(party.check, "refused");
      assert.match(party.reason, /did not go to the recipient you entered\. Ask for a receipt/);
    }
  }
  const { receipts, accounts } = paidTo(company, other);
  const unnamed = await check(createSelectiveDisclosureBundle({ label: "Audit", receipts }), "", rpcWith(...accounts));
  assert.equal(unnamed.verification.ok, true);
  assert.deepEqual(unnamed.party, { ownerPkHexes: [pk(company), pk(other)], check: "not_checked" });
});

test("A disclosure that failed on its own keeps its own reason", async () => {
  for (const broken of ["nonsense", "audivk1broken", "audfvk1broken"]) {
    const { verification, party } = await check(broken, company.fullAddress());
    assert.equal(verification.ok, false);
    assert.deepEqual(party, { ownerPkHexes: [], check: "not_checked" });
  }
  const { receipts } = paidTo(company);
  const { party } = await check(receipts[0], company.fullAddress(), rpcWith());
  assert.deepEqual(party, { ownerPkHexes: [pk(company)], check: "not_checked" }, "the payment is not on Solana");
});

test("A reader of a full viewing key learns that the vault may hold more than the key shows", async () => {
  const sealed = sealSelfBackupRandom(company.selfBackupKey, company.ownerPk, 9n, SOL);
  const ledger = { ...emptyLedger(), leaves: [sealed.cm], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sealed.viewTag, payload: sealed.backup55 }] };
  const rpc = { getAccountInfo: async () => null, getMultipleAccounts: async (keys) => keys.map(() => null) };
  // This key belongs to the company, but the part of it that opens deposits was exchanged. Its proof is genuine.
  const hiding = await proveFvk(prover, { ...company.identity, fvk: new FullViewingKey(company.ownerPk, company.nk, other.selfBackupKey, company.ivk) });
  for (const [text, shown] of [[fvkText.get(company), 1], [hiding, 0]]) {
    const { verification, party } = await check(text, company.fullAddress(), rpc, ledger);
    assert.deepEqual([verification.ok, party.check, verification.notes.length], [true, "matches", shown]);
    assert.ok(viewingKeyCautions(verification).some((c) => /may have more than this key shows/.test(c)));
  }
  const view = readSource("components/demo/DemoDisclosureViews.tsx");
  assert.match(view, /viewingKeyCautions\(result\)\.map/);
  assert.match(view, /result\.spentStatusAvailable \? "Unspent, at least" : "Total received"/);
});

test("A check that stopped early says so in words for a reader", async () => {
  const mail = sendFirstContact({ senderSeed: other.masterSeed, recipient: company, amount: 5n, assetId: SOL, cluster: "devnet" });
  const leaves = [mail.cm];
  const memos = [];
  for (let i = 0; i < 50; i++) {
    leaves.push(digestFromBytes(new Uint8Array(32)));
    memos.push({ globalPos: i + 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: new Uint8Array(3).fill(i), payload: new Uint8Array(55) });
  }
  const ledger = { ...emptyLedger(), leaves, memos, mails: [{ globalPos: 0, mail: mail.mail1166 }] };
  const rpc = { getMultipleAccounts: async (keys) => keys.map(() => null), getAccountInfo: async () => null };
  for (const kind of ["ivk", "fvk"]) {
    const cautions = viewingKeyCautions(await verifyAudrenDisclosure(keyOf(company, kind), rpc, { prover, ledger, cluster: "devnet", maxChannelChecks: 1 }));
    assert.ok(cautions.some((c) => /Do not treat the list as complete/.test(c)), kind);
    for (const caution of cautions) assert.doesNotMatch(caution, /maxChannelChecks|wallet object|\bnk\b/, "no terms of the SDK's calls");
  }
  assert.deepEqual(viewingKeyCautions({ warnings: ["Token names could not be confirmed."] }), ["Token names could not be confirmed."]);
});

test("The watch-only key is made on request only, after its warning, and never for another wallet", async () => {
  const source = readSource("components/demo/WatchOnlyKeyExport.tsx");
  assert.match(source, /You cannot take this key back\.<\/strong> Whoever has it sees every payment of this vault, past and future/);
  assert.ok(source.indexOf("You cannot take this key back") < source.indexOf("Make watch-only key"), "the warning comes before the button");
  assert.equal(source.match(/proveViewingKeyInWorkerOrMain\(/g).length, 1);
  assert.equal(source.match(/makeKey\(\)/g).length, 2, "its definition and the button");
  assert.match(source, /useScopedState<Export>\(walletId, \{ status: "none" \}\)/);

  // Like every other key, it is not handed out while the seed could still be lost.
  let uses = 0;
  for (const file of (await readdir(new URL("../components/", import.meta.url), { recursive: true })).filter((f) => f.endsWith(".tsx"))) {
    const src = readSource(`components/${file}`);
    for (const found of src.matchAll(/<WatchOnlyKeyExport\b/g)) {
      assert.match(src.slice(Math.max(0, found.index - 520), found.index), /wallet && !keysRefusal/, file);
      uses++;
    }
  }
  assert.ok(uses > 0);
});

test("The salt of a contact channel is not shown or shared as a payment reference", () => {
  const invRef = new Uint8Array(11).fill(0x41);
  assert.equal(payerReference({ source: "self_backup", invRef }), undefined);
  for (const source of ["xwing", "contact_channel"]) assert.equal(payerReference({ source, invRef }), invRef);
  for (const view of ["components/demo/DemoDisclosureViews.tsx", "components/demo/DemoPermissionsView.tsx"]) {
    assert.doesNotMatch(readSource(view), /\bn\.invRef\b/, view);
  }
});

test("Labels and references cannot hide or reorder the text around them", () => {
  assert.equal(claimedText("Q4 \u202egnp.exe\u0007\u200b"), "Q4 gnp.exe");
  const ref = new Uint8Array(11);
  ref.set(new TextEncoder().encode("A\u202eB"));
  assert.equal(claimedText(ref), "AB");
});

test("A payment that the recipient could have made is not called sent", () => {
  const seed = company.masterSeed;
  const scope = { cluster: "devnet", programId: PID, epoch: 0 };
  const pay = (amount) => sendFirstContact({ senderSeed: seed, recipient: other, amount, assetId: [1, 2], ...scope });
  const find = (salts, ledger) => recoverOutgoingContactChannel(seed, other.ownerPk, other.xwingPk, ledger, { salts, ...scope });
  const first = pay(9n);
  // The recipient opens the channel's first message, so they hold its key and pay themselves on it.
  const theirs = other.ivk.buildXwingScanner().scanMail(first.mail1166, first.cm).channel;
  const fake = theirs.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 1_000_000n, [1, 2]);
  const ledger = {
    epoch: 0,
    leaves: [first.cm, fake.cm],
    mails: [{ globalPos: 0, mail: first.mail1166 }],
    memos: [{ globalPos: 1, flags: 4, viewTag: fake.viewTag, payload: fake.memo55 }],
  };
  assert.equal(find([], ledger), null, "without its salt a channel is not found");
  const found = find([first.salt], ledger);
  assert.deepEqual(found.repeatPayments.map((r) => r.note.amount), [1_000_000n], "the sender's seed finds the recipient's own payment");

  assert.deepEqual(found.repeatPayments.map((r) => r.createdBy), ["either_side"]);
  assert.deepEqual(
    outgoingFromScan(found).map(({ globalPos, note, sharedChannel }) => [globalPos, note.amount, sharedChannel]),
    [[0, found.firstContactNote.amount, false], [1, 1_000_000n, true]],
    "only the first contact is surely the user's own payment",
  );

  // A later first contact opens a second channel. What was paid on the first one stays in the list.
  const second = pay(20n);
  const repeat = second.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 21n, [1, 2]);
  const longer = {
    ...ledger,
    leaves: [...ledger.leaves, second.cm, repeat.cm],
    mails: [...ledger.mails, { globalPos: 2, mail: second.mail1166 }],
    memos: [...ledger.memos, { globalPos: 3, flags: 4, viewTag: repeat.viewTag, payload: repeat.memo55 }],
  };
  assert.deepEqual(
    outgoingFromScan(find([first.salt, second.salt], longer))
      .map(({ globalPos, note, sharedChannel }) => [globalPos, note.amount, sharedChannel]),
    [[0, 9n, false], [1, 1_000_000n, true], [2, 20n, false], [3, 21n, true]],
  );

  const record = (id, extra = {}, tx) => ({ id, createdAtMs: 1, receipt: { ...paidTo(other).receipts[0], txSignature: tx }, ...extra });
  assert.equal(recipientCouldHaveMade(record("out-seed:0:1:aa", { sharedChannel: true })), true);
  assert.equal(recipientCouldHaveMade(record("out-seed:0:1:aa")), true, "records stored before this mark are not trusted either");
  assert.equal(recipientCouldHaveMade(record("out-seed:0:0:aa", { sharedChannel: false })), false, "only the sender can make a first contact");
  assert.equal(recipientCouldHaveMade(record("sent:0:1:aa")), false);
  const merged = mergeOutgoingRecord(record("sent:0:1:aa", {}, "sig"), record("out-seed:0:1:aa", { sharedChannel: true, createdAtMs: 5 }));
  assert.equal(recipientCouldHaveMade(merged), false, "a scan does not make the user's own payment doubtful");
  assert.equal(merged.receipt.txSignature, "sig");
  assert.equal(merged.createdAtMs, 1);
});

test("A long history found by the seed does not push out what this browser recorded when it paid", () => {
  const rec = (id, globalPos, createdAtMs, more = {}) => ({
    id, walletOwnerPkHex: "me", createdAtMs,
    receipt: { epoch: 0, globalPos, commitmentHex: `c${globalPos}`, ...more },
  });
  // The payment made here is the oldest one. Every record the scan finds is dated later.
  const own = rec("sent:1", 3, 1_000, { txSignature: "SIG" });
  const found = Array.from({ length: MAX_OUTGOING_RECEIPTS + 20 }, (_, i) => rec(`out-seed:${i}`, 10 + i, 5_000));
  const { kept, leftOut } = keepOutgoingRecords([own, ...found]);
  assert.deepEqual([kept.length, leftOut], [MAX_OUTGOING_RECEIPTS, 21]);
  assert.equal(kept.at(-1).receipt.txSignature, "SIG", "shown as the oldest, but kept");
  const positions = kept.slice(0, -1).map((r) => r.receipt.globalPos);
  assert.deepEqual([positions[0], positions.at(-1)], [10 + MAX_OUTGOING_RECEIPTS + 19, 31], "the oldest of the found ones went");

  // Finding it again adds no second record and loses nothing, in whatever order the two come.
  for (const list of [[own, rec("out-seed:x", 3, 9_000)], [rec("out-seed:x", 3, 9_000), own]]) {
    const again = keepOutgoingRecords(list);
    assert.deepEqual([again.kept.length, again.leftOut, again.kept[0].id, again.kept[0].receipt.txSignature, again.kept[0].createdAtMs], [1, 0, "sent:1", "SIG", 1_000]);
  }
  assert.equal(keepOutgoingRecords([own, { ...own, walletOwnerPkHex: "another wallet" }]).kept.length, 2);
  assert.deepEqual(keepOutgoingRecords([]), { kept: [], leftOut: 0 });
  assert.match(readSource("components/demo/DemoDisclosureViews.tsx"), /persistRes\.leftOut > 0[\s\S]{0,250}not in the list/);
});

test("No page says that a receipt hides the vault's other payments, because it names the vault", async () => {
  const { FAQ_ENTRIES } = await loadLib("faq-data");
  assert.match(RECEIPT_LINK_NOTE, /public deposits and other receipts/);
  // Token-2022 deposits go to a one-time key (test/shield-note.test.mjs), so the general statement is not true of them.
  assert.match(RECEIPT_LINK_NOTE, /Token-2022 deposit is different: its receipt names a one-time key/);
  assert.match(readSource("public/llms-full.txt"), /receipt of such a deposit names no vault/);
  assert.match(readSource("public/llms-full.txt"), /swap outputs, refunds and the web wallet's Token-2022 deposits appear as unauthenticated hints/);
  assert.match(readSource("components/DemoExperience.tsx"), /activeAsset\.isToken2022 \? "a one-time receiving key that does not name your Vault"/);
  assert.ok(FAQ_ENTRIES.some((entry) => entry.a.includes(RECEIPT_LINK_NOTE)));
  const pages = ["components/demo/DemoDisclosureViews.tsx", "components/demo/DemoPermissionsView.tsx", "components/LandingExperience.tsx", "components/DemoPrivacyLens.tsx", "lib/faq-data.ts", "public/llms-full.txt", "public/llms.txt"];
  for (const page of pages) {
    assert.doesNotMatch(
      readSource(page),
      /other (?:payments|notes|nine transfers)[^.]{0,40}\b(?:private|sealed)|never revealing your other|ONLY those payments|ONE payment only|only this payment|nothing about any other transaction|rest of (?:the|your) vault\b/i,
      page,
    );
  }
  assert.equal(readSource("components/demo/DemoDisclosureViews.tsx").match(/\{RECEIPT_LINK_NOTE\}/g)?.length, 3);
});

test("A search for sent payments that stopped early says that its list may be incomplete", async () => {
  const ledger = { epoch: 0, leaves: [], mails: [], memos: [] };
  const scope = { cluster: "devnet", epoch: 0 };
  const first = sendFirstContact({ senderSeed: company.masterSeed, recipient: other, amount: 5n, assetId: SOL, ...scope });
  ledger.mails.push({ globalPos: 0, mail: first.mail1166 });
  ledger.leaves.push(first.cm);
  const repeat = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, 7n, SOL);
  ledger.memos.push({ globalPos: 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: repeat.viewTag, payload: repeat.memo55 });
  ledger.leaves.push(repeat.cm);
  const scan = (maxChannelChecks) => recoverOutgoingContactChannel(company.masterSeed, other.ownerPk, other.xwingPk, ledger, { ...scope, salts: [first.salt], maxChannelChecks });
  assert.deepEqual([scan(100).complete, scan(100).repeatPayments.length], [true, 1]);
  assert.deepEqual([scan(0).complete, scan(0).repeatPayments.length], [false, 0], "a payment is missing and the SDK says so");

  assert.equal(unfinishedScanNote(0), "");
  assert.match(unfinishedScanNote(1), /may be incomplete.*one contact.*not affected/);
  assert.match(unfinishedScanNote(3), /3 contacts/);
  const view = readSource("components/demo/DemoDisclosureViews.tsx");
  assert.match(view, /if \(!rec\.complete\) cutShort \+= 1;/);
  assert.equal(view.match(/\$\{incomplete\}/g)?.length, 3, "with results, with unknown tokens and without results");
});
