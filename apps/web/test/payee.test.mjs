import assert from "node:assert/strict";
import test from "node:test";
import {
  AudrenWallet,
  MAGIC,
  STEALTH_DIR_SIZE,
  buildAndSignV1Transaction,
  buildSetComputeUnitLimitIx,
  buildSystemTransferIx,
  bytesToHex,
  digestToBytes,
  generateEd25519Signer,
  ixRegisterStealthDir,
  pubkeyBytes,
  stealthDirPda,
} from "@audren-xyz/sdk";
import { loadLib, memoryStorage, readSource } from "./helpers/load-lib.mjs";

const {
  agreedPayee, directoryStatus, ownerSignedKeys, payeeCheckCode, payeeConcern, payeeFingerprint, pinPayee, pinnedPayee, readDirectoryEntry, signedRegistration,
} = await loadLib("payee");

const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const BLOCKHASH = "11111111111111111111111111111112";
const [bob, mallory] = [3, 4].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const bobSolana = generateEd25519Signer().signer;
const mallorySolana = generateEd25519Signer().signer;
const config = { computeUnitLimit: 60_000, priorityFeeLamports: 10_000n };
const register = (signer, w) => ixRegisterStealthDir({ programId: PID, owner: signer.publicKey, ownerPk: w.ownerPk, xwingPk: w.xwingPk });
const signed = (signer, instructions, extra = {}) =>
  buildAndSignV1Transaction({ feePayer: signer, recentBlockhash: BLOCKHASH, instructions, config, ...extra }).wireBytes;
const keysOf = (w) => ({ ownerPk: w.ownerPk, xwingPk: w.xwingPk });
const forBob = { programId: PID, owner: bobSolana.publicKey };

test("Only the recipient's own Solana signature proves which keys they registered", () => {
  const mine = signed(bobSolana, [register(bobSolana, bob)]);
  assert.equal(payeeFingerprint(signedRegistration(mine, forBob)), payeeFingerprint(keysOf(bob)));

  // Next to other instructions, without a priority fee, and with somebody else paying the fee.
  const busy = signed(bobSolana, [buildSetComputeUnitLimitIx(5), register(bobSolana, bob), buildSystemTransferIx({ from: bobSolana.publicKey, to: mallorySolana.publicKey, lamports: 1n })]);
  assert.ok(signedRegistration(busy, forBob));
  assert.ok(signedRegistration(signed(bobSolana, [register(bobSolana, bob)], { config: { computeUnitLimit: 1 } }), forBob));
  assert.ok(signedRegistration(signed(mallorySolana, [register(bobSolana, bob)], { extraSigners: [bobSolana] }), forBob));

  // A provider that wants to be paid instead can sign for its own address only, or change signed bytes.
  assert.equal(signedRegistration(signed(mallorySolana, [register(mallorySolana, mallory)]), forBob), null);
  for (const at of [mine.length - 1, mine.length - 64 - 1, 60]) {
    const forged = mine.slice();
    forged[at] ^= 1;
    assert.equal(signedRegistration(forged, forBob), null, `byte ${at}`);
  }
  // An instruction that names Bob without his signature.
  const unsigned = register(bobSolana, mallory);
  unsigned.keys = unsigned.keys.map((k) => ({ ...k, isSigner: false }));
  assert.equal(signedRegistration(signed(mallorySolana, [unsigned]), forBob), null);
  for (const junk of [new Uint8Array(0), new Uint8Array([0x81]), new Uint8Array(200).fill(0x81), mine.slice(0, 900), new Uint8Array(1500)]) {
    assert.equal(signedRegistration(junk, forBob), null);
  }
});

test("Keys count as proven only when a signed registration of exactly these keys is found", async () => {
  const b64 = (wire) => Buffer.from(wire).toString("base64");
  const chain = (transactions) => {
    const calls = [];
    return {
      calls,
      call: async (method, params) => {
        calls.push([method, params]);
        if (method === "getSignaturesForAddress") return transactions.map((t, i) => ({ signature: `s${i}`, err: t.err ?? null }));
        const t = transactions[Number(params[0].slice(1))];
        if (t.down) throw new Error("HTTP 500");
        return t.wire ? { transaction: [b64(t.wire), "base64"] } : null;
      },
    };
  };
  const proven = (rpc, w = bob) => ownerSignedKeys(rpc, { ...forBob, keys: keysOf(w) });
  const mine = { wire: signed(bobSolana, [register(bobSolana, bob)]) };

  const rpc = chain([{ down: true }, {}, { wire: signed(mallorySolana, [register(mallorySolana, bob)]) }, mine]);
  assert.equal(await proven(rpc), true);
  assert.equal(rpc.calls[0][1][0], stealthDirPda(PID, bobSolana.publicKey).address);
  assert.equal(await proven(chain([mine]), mallory), false, "the owner registered other keys than the provider now claims");
  assert.equal(await proven(chain([{ ...mine, err: { InstructionError: [0, "Custom"] } }])), false, "a registration that failed");
  assert.equal(await proven(chain([])), false);
  assert.equal(await proven({ call: async () => { throw new Error("offline"); } }), false);
  const flood = chain([...Array(40).fill({ wire: signed(mallorySolana, [register(mallorySolana, mallory)]) }), mine]);
  assert.equal(await proven(flood), false);
  assert.ok(flood.calls.length <= 9, "the search is bounded");
});

test("A directory entry is used only for the address it was asked for", async () => {
  // Built the way the program writes it: magic, owner, owner key, kem mode, bump, then the encryption key.
  const entry = (solana, w) => {
    const d = new Uint8Array(STEALTH_DIR_SIZE);
    d.set(new TextEncoder().encode(MAGIC.DIR));
    d.set(pubkeyBytes(solana), 8);
    d.set(digestToBytes(w.ownerPk), 40);
    d[72] = 3;
    d[73] = stealthDirPda(PID, solana).bump;
    d.set(w.xwingPk, STEALTH_DIR_SIZE - w.xwingPk.length);
    return { owner: PID, data: d };
  };
  const read = (account, extra = {}) => readDirectoryEntry({ getAccountInfo: async () => account }, { ...forBob, ...extra });
  const found = await read(entry(bobSolana.publicKey, bob));
  assert.equal(found.status, "found");
  assert.equal(payeeFingerprint(found.keys), payeeFingerprint(keysOf(bob)));
  await assert.rejects(read(entry(mallorySolana.publicKey, mallory)), /Nothing was sent/);
  assert.equal((await read(null)).status, "unregistered");
  assert.equal((await read({ ...entry(bobSolana.publicKey, bob), owner: bobSolana.publicKey })).status, "unregistered");
  assert.equal((await read(entry(bobSolana.publicKey, bob), { spendPk: digestToBytes(bob.ownerPk) })).status, "found");
  assert.equal((await read(entry(bobSolana.publicKey, mallory), { spendPk: digestToBytes(bob.ownerPk) })).status, "short_address_replaced");
});

test("The user is asked before paying keys that are new, unproven or changed, and not again after that", () => {
  const print = payeeFingerprint(keysOf(bob));
  const swapped = payeeFingerprint({ ownerPk: bob.ownerPk, xwingPk: mallory.xwingPk });
  const ownerPkHex = bytesToHex(digestToBytes(bob.ownerPk));
  const ask = (p) => payeeConcern({ fingerprint: print, pinned: null, ownerPkHex, shortAddress: false, signed: true, ...p });

  assert.equal(ask({}), "first");
  assert.equal(ask({ shortAddress: true }), null, "a short address carries the owner key, and the wallet signed the other one");
  assert.equal(ask({ signed: false }), "unproven");
  assert.equal(ask({ signed: false, shortAddress: true }), "unproven", "a replaced encryption key would hide the payment from its recipient");
  assert.equal(ask({ pinned: print, signed: false }), null);
  assert.equal(ask({ pinned: swapped }), "changed");
  assert.equal(ask({ pinned: swapped, shortAddress: true }), "changed");
  assert.equal(ask({ contactOwnerPkHex: "ab".repeat(32) }), "changed", "a contact paid before pins existed");
  assert.equal(ask({ contactOwnerPkHex: ownerPkHex }), "first");

  assert.notEqual(print, swapped);
  assert.match(payeeCheckCode(print), /^([0-9a-f]{4} ){4}[0-9a-f]{4}$/);

  const store = memoryStorage();
  const scope = { cluster: "mainnet-beta", walletId: "aa" };
  assert.equal(pinnedPayee(store, scope, "Bob"), null);
  pinPayee(store, scope, "Bob", print);
  pinPayee(store, scope, "Eve", swapped);
  assert.equal(pinnedPayee(store, scope, "Bob"), print);
  pinPayee(store, scope, "Bob", swapped);
  assert.equal(pinnedPayee(store, scope, "Bob"), swapped);
  assert.equal(pinnedPayee(store, { ...scope, cluster: "devnet" }, "Bob"), null);
  store.setItem([...store.map.keys()][0], "{broken");
  assert.equal(pinnedPayee(store, scope, "Bob"), null, "an unreadable record asks again");
});

test("A payment goes only to the keys the user just confirmed, whatever the next lookup returns", () => {
  const reviewed = payeeFingerprint(keysOf(bob));
  const other = payeeFingerprint({ ownerPk: bob.ownerPk, xwingPk: mallory.xwingPk });
  const ask = (p) => payeeConcern({ fingerprint: other, confirmed: reviewed, pinned: null, ownerPkHex: bytesToHex(digestToBytes(bob.ownerPk)), shortAddress: false, signed: true, ...p });
  assert.equal(ask({ fingerprint: reviewed }), null);
  assert.equal(ask({ fingerprint: reviewed, pinned: other, signed: false }), null, "the user saw these keys and agreed");
  assert.equal(ask({ pinned: other }), "replaced", "keys paid before are not the keys that were confirmed");
  assert.equal(ask({ shortAddress: true }), "replaced");
  assert.equal(ask({}), "replaced");
  // An older pin does not vouch for keys the user did not confirm, so their signature is checked again.
  assert.equal(agreedPayee({ confirmed: reviewed, pinned: other }), reviewed);
  assert.equal(agreedPayee({ pinned: other }), other);

  const send = readSource("components/DemoExperience.tsx").match(/async function handlePrivateSend[\s\S]*?\n  \}\n/)[0];
  assert.match(send, /const confirmed = opts\?\.confirmedPayee;/);
  assert.match(send, /payeeConcern\(\{\s*fingerprint,\s*confirmed,\s*pinned,/);
  assert.match(send, /if \(concern\) \{\s*setPayeeReview\(/, "every concern stops the payment");
});

test("The own directory entry counts as active only when both receiving keys are this Vault's", () => {
  assert.equal(directoryStatus(keysOf(bob), keysOf(bob)), "matched");
  assert.equal(directoryStatus(keysOf(mallory), keysOf(bob)), "other_vault");
  assert.equal(directoryStatus({ ownerPk: bob.ownerPk, xwingPk: mallory.xwingPk }, keysOf(bob)), "other_encryption_key");
});
