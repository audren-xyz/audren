// Whom a payment goes to. An RPC may answer anything here, so each of these tests plays one that lies.
import test from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";

import {
  AudrenWallet,
  CLUSTER_ID_MAINNET,
  DEFAULT_PROGRAM_ID,
  KEM_MODE_XWING,
  MAGIC,
  ReceivingKeysError,
  SYSTEM_PROGRAM_ID,
  STEALTH_DIR_SIZE,
  base58Decode,
  base58Encode,
  bytesToHex,
  decodeCompactAddress,
  deriveKeyId,
  digestToBytes,
  directoryText,
  encodeBech32m,
  encodeCompactAddress,
  ixRegisterStealthDir,
  ixRevokeStealthDir,
  lookupReceivingKeys,
  pubkeyBytes,
  recoverWalletPortfolio,
  stealthDirPda,
  utf8,
  verifyDirectoryEntry,
} from "../dist/index.js";
import { buildMockLedgerAccounts } from "./mock-ledger.mjs";

const fill = (b, n = 32) => new Uint8Array(n).fill(b);
const solana = (b) => ({ secret: fill(b), address: base58Encode(ed25519.getPublicKey(fill(b))) });
const bobSol = solana(1);
const mallorySol = solana(2);
const bob = AudrenWallet.fromSeed(fill(3));
const mallory = AudrenWallet.fromSeed(fill(4));
const scope = { cluster: "mainnet-beta" };

const keysOf = (wallet, sol = bobSol, over = {}) => ({ owner: sol.address, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk, cluster: "mainnet-beta", ...over });
const signed = (keys, sol = bobSol) => ({ ...keys, signature: ed25519.sign(utf8(directoryText(keys)), sol.secret) });

/** The account the program writes for a registration, or for a revoked entry. It checks no signature either. */
function entryAccount({ owner, ownerPk, xwingPk, signature }, { revoked = false } = {}) {
  const data = new Uint8Array(STEALTH_DIR_SIZE);
  const pda = stealthDirPda(DEFAULT_PROGRAM_ID, owner);
  data.set(utf8(MAGIC.DIR), 0);
  data.set(pubkeyBytes(owner), 8);
  data[73] = pda.bump;
  if (!revoked) {
    data.set(digestToBytes(ownerPk), 40);
    data[72] = KEM_MODE_XWING;
    data.set(signature, 80);
    data.set(xwingPk, 144);
  }
  return { data, owner: DEFAULT_PROGRAM_ID, lamports: 1n };
}
const rpcWith = (account, reads = []) => ({ getAccountInfo: async (address) => (reads.push(address), address === stealthDirPda(DEFAULT_PROGRAM_ID, bobSol.address).address ? account : null) });
const refused = (code, text) => (e) => e instanceof ReceivingKeysError && e.code === code && text.test(e.message);

test("the text a wallet signs names address, program, network and key id", () => {
  const text = directoryText(keysOf(bob));
  assert.equal(
    text,
    `Audren receiving keys\nSolana address: ${bobSol.address}\nProgram: ${DEFAULT_PROGRAM_ID}\nNetwork: ${CLUSTER_ID_MAINNET}\nKey ID: ${bytesToHex(bob.keyId)}`,
  );
  assert.deepEqual(bob.keyId, deriveKeyId(bob.ownerPk, bob.xwingPk));
});

test("one lookup turns a Solana address, an aud1 address and an audpq1 address into the same verified keys", async () => {
  const rpc = rpcWith(entryAccount(signed(keysOf(bob))));
  for (const recipient of [bobSol.address, `  ${bob.compactAddress(bobSol.address)}\n`, bob.fullAddress()]) {
    const keys = await lookupReceivingKeys(recipient, rpc, scope);
    assert.deepEqual([keys.ownerPk, keys.xwingPk, keys.keyId], [bob.ownerPk, bob.xwingPk, bob.keyId]);
    assert.equal(keys.solanaOwner, recipient === bob.fullAddress() ? undefined : bobSol.address);
  }
  // The long address holds both keys, so nobody is asked.
  await lookupReceivingKeys(bob.fullAddress(), { getAccountInfo: () => assert.fail("no lookup is needed") }, scope);
});

test("a forged or foreign signature, and replaced keys, are refused", async () => {
  const genuine = signed(keysOf(bob));
  const flipped = genuine.signature.slice();
  flipped[5] ^= 1;
  const forgeries = {
    "one bit changed": { ...genuine, signature: flipped },
    "no signature": { ...genuine, signature: fill(0, 64) },
    "signed by somebody else": signed(keysOf(bob), mallorySol),
    "the attacker's keys next to the real signature": { ...genuine, ownerPk: mallory.ownerPk, xwingPk: mallory.xwingPk },
    "only the X-Wing key replaced": { ...genuine, xwingPk: mallory.xwingPk },
    "only the owner key replaced": { ...genuine, ownerPk: mallory.ownerPk },
    "the attacker's keys, signed by the attacker": signed(keysOf(mallory), mallorySol),
    "signed for devnet": { ...genuine, signature: signed(keysOf(bob, bobSol, { cluster: "devnet" })).signature },
    "signed for another program": { ...genuine, signature: signed(keysOf(bob, bobSol, { programId: mallorySol.address })).signature },
  };
  assert.equal(verifyDirectoryEntry(genuine), true);
  for (const [name, entry] of Object.entries(forgeries)) {
    assert.equal(verifyDirectoryEntry({ ...entry, cluster: "mainnet-beta", programId: undefined }), false, name);
    await assert.rejects(lookupReceivingKeys(bobSol.address, rpcWith(entryAccount(entry)), scope), refused("KEYS_NOT_GENUINE", /Do not pay/), name);
    // An aud1 address commits to the keys: it needs no signature, and refuses any other keys.
    const viaCompact = lookupReceivingKeys(bob.compactAddress(bobSol.address), rpcWith(entryAccount(entry)), scope);
    if (bytesToHex(deriveKeyId(entry.ownerPk, entry.xwingPk)) === bytesToHex(bob.keyId)) assert.deepEqual((await viaCompact).ownerPk, bob.ownerPk, name);
    else await assert.rejects(viaCompact, refused("KEYS_NOT_GENUINE", /ask the recipient/), name);
  }
});

test("an RPC cannot pass off another account as the entry", async () => {
  const other = entryAccount(signed(keysOf(mallory, mallorySol), mallorySol));
  await assert.rejects(lookupReceivingKeys(bobSol.address, rpcWith(other), scope), refused("KEYS_NOT_GENUINE", /another RPC/));
  const good = entryAccount(signed(keysOf(bob)));
  await assert.rejects(lookupReceivingKeys(bobSol.address, rpcWith({ ...good, owner: mallorySol.address }), scope), refused("KEYS_NOT_GENUINE", /another RPC/));
  await assert.rejects(lookupReceivingKeys(bobSol.address, rpcWith({ ...good, data: good.data.slice(0, 100) }), scope), refused("KEYS_NOT_GENUINE", /another RPC/));
});

test("every other refusal says what is wrong and what to do", async () => {
  const ask = (text, account = null) => lookupReceivingKeys(text, rpcWith(account), scope);
  await assert.rejects(ask(bobSol.address), refused("NOT_REGISTERED", /audpq1/));
  // Anybody can send lamports to the address of an entry that does not exist yet. That is no entry, and no attack either.
  const dust = { data: new Uint8Array(0), owner: SYSTEM_PROGRAM_ID, lamports: 1n };
  await assert.rejects(ask(bobSol.address, dust), refused("NOT_REGISTERED", /audpq1/));
  await assert.rejects(ask(bob.compactAddress(bobSol.address), dust), refused("NOT_REGISTERED", /audpq1/));
  for (const odd of [{ ...dust, data: new Uint8Array(1) }, { ...dust, owner: DEFAULT_PROGRAM_ID }, { ...dust, owner: mallorySol.address }])
    await assert.rejects(ask(bobSol.address, odd), refused("KEYS_NOT_GENUINE", /another RPC/));
  const revoked = entryAccount(keysOf(bob), { revoked: true });
  for (const to of [bobSol.address, bob.compactAddress(bobSol.address)]) await assert.rejects(ask(to, revoked), refused("REVOKED", /another wallet/));
  await assert.rejects(ask("bob.sol"), refused("NOT_AN_ADDRESS", /missing or wrong/));
  await assert.rejects(ask(bob.fullAddress().slice(0, -1)), refused("NOT_AN_ADDRESS", /missing or wrong/));
  await assert.rejects(ask(bob.ivkBech32()), refused("NOT_AN_ADDRESS", /viewing key/));
  // An address of version 1 is no address any more.
  await assert.rejects(ask(encodeBech32m("aud", new Uint8Array(65).fill(1))), refused("NOT_AN_ADDRESS", /missing or wrong/));
  // A failing RPC is not a statement about the recipient.
  const down = { getAccountInfo: async () => { throw new Error("503"); } };
  await assert.rejects(lookupReceivingKeys(bobSol.address, down, scope), (e) => !(e instanceof ReceivingKeysError) && /503/.test(e.message));
});

test("a short address holds the key id and the Solana address, in any other version nothing", () => {
  const address = bob.compactAddress(bobSol.address);
  assert.match(address, /^aud1/);
  assert.deepEqual(decodeCompactAddress(address), { keyId: bob.keyId, solanaOwner: bobSol.address });
  assert.equal(encodeCompactAddress(bob.keyId, base58Decode(bobSol.address)), address);
  assert.equal(decodeCompactAddress(encodeBech32m("aud", new Uint8Array([1, ...bob.keyId, ...base58Decode(bobSol.address)]))), null);
  assert.equal(decodeCompactAddress(encodeBech32m("aud", new Uint8Array([2, ...bob.keyId]))), null);
  assert.equal(decodeCompactAddress(bob.fullAddress()), null);
});

test("a registration with a wrong signature is never built, one with the right signature can be sent again", () => {
  const genuine = signed(keysOf(bob));
  const ix = ixRegisterStealthDir(genuine);
  assert.equal(ix.data.length, 1_315);
  assert.deepEqual(ix.data.slice(1_251), genuine.signature);
  assert.deepEqual(ix.keys.map((k) => [k.pubkey, k.isSigner]).slice(0, 2), [[bobSol.address, true], [stealthDirPda(DEFAULT_PROGRAM_ID, bobSol.address).address, false]]);
  assert.deepEqual(ixRegisterStealthDir(signed(keysOf(bob))), ix);
  const wrong = /signature is not the one of .* nobody could pay that address.*directoryText/;
  assert.throws(() => ixRegisterStealthDir({ ...genuine, signature: fill(9, 64) }), wrong);
  assert.throws(() => ixRegisterStealthDir({ ...genuine, signature: fill(9, 63) }), wrong);
  assert.throws(() => ixRegisterStealthDir({ ...genuine, cluster: "devnet" }), wrong);
  assert.throws(() => ixRegisterStealthDir({ ...genuine, xwingPk: mallory.xwingPk }), wrong);
  assert.deepEqual([...ixRevokeStealthDir({ owner: bobSol.address }).data.slice(0, 2)], [0x06, 0]);
});

test("recovery says how the wallet's own entry looks to a sender, and how to repair a wrong signature", async () => {
  const pool = buildMockLedgerAccounts({ leaves: [] });
  const look = async (account) => {
    const rpc = {
      getAccountInfo: async (k) => pool.accounts.get(k) ?? rpcWith(account).getAccountInfo(k),
      getMultipleAccountsRich: async (ks) => Promise.all(ks.map((k) => rpc.getAccountInfo(k))),
      getProgramAccounts: async () => [],
      getSlot: async () => 1,
    };
    const { stealthDir, warnings } = await recoverWalletPortfolio(bob, rpc, { cluster: "mainnet-beta", ownerPubkey: bobSol.address });
    return { status: stealthDir.status, compactAddress: stealthDir.compactAddress, text: warnings.join("\n") };
  };
  const genuine = signed(keysOf(bob));
  const aud1 = bob.compactAddress(bobSol.address);
  assert.deepEqual(await look(entryAccount(genuine)), { status: "matched", compactAddress: aud1, text: "" });

  const wrong = await look(entryAccount({ ...genuine, signature: fill(9, 64) }));
  assert.deepEqual([wrong.status, wrong.compactAddress], ["wrong_signature", aud1]);
  assert.match(wrong.text, /your keys but a wrong signature.*Register again to repair it/);

  const foreign = await look(entryAccount(signed(keysOf(mallory))));
  assert.deepEqual([foreign.status, foreign.compactAddress], ["mismatched", undefined]);
  assert.match(foreign.text, /another Vault/);
  const fake = await look(entryAccount({ ...genuine, ownerPk: mallory.ownerPk }));
  assert.deepEqual([fake.status, fake.compactAddress], ["not_genuine", undefined]);
  assert.match(fake.text, /not signed by that wallet/);
  assert.equal((await look(entryAccount(genuine, { revoked: true }))).status, "revoked");
  assert.equal((await look(null)).status, "none");
  assert.deepEqual(await look({ data: new Uint8Array(0), owner: SYSTEM_PROGRAM_ID, lamports: 1n }), { status: "none", compactAddress: undefined, text: "" });
});
