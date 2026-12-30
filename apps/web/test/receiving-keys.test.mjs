import assert from "node:assert/strict";
import test from "node:test";
import {
  AudrenWallet,
  DIR_REVOKED,
  KEM_MODE_XWING,
  MAGIC,
  STEALTH_DIR_HDR,
  STEALTH_DIR_SIG_OFF,
  STEALTH_DIR_SIZE,
  SYSTEM_PROGRAM_ID,
  deriveKeyId,
  digestToBytes,
  directoryText,
  generateEd25519Signer,
  lookupReceivingKeys,
  pubkeyBytes,
  stealthDirPda,
} from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { readDirectoryState, shortAddressWorks, signDirectoryEntry } = await loadLib("receiving-keys");

const PID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const { signer } = generateEd25519Signer();
const owner = signer.publicKey;
const [vault, otherVault] = [1, 2].map((b) => AudrenWallet.fromSeed(new Uint8Array(32).fill(b)));
const keyId = deriveKeyId(vault.ownerPk, vault.xwingPk);
const keysOf = (wallet, cluster = "devnet") => ({ owner, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk, programId: PID, cluster });
const sign = async (message) => signer.sign(message);

/** The directory account of `owner` as the program writes it. */
function entry(wallet, signature, { state = KEM_MODE_XWING, listedOwner = owner } = {}) {
  const d = new Uint8Array(STEALTH_DIR_SIZE);
  d.set(new TextEncoder().encode(MAGIC.DIR));
  d.set(pubkeyBytes(listedOwner), 8);
  d.set(digestToBytes(wallet.ownerPk), 40);
  d[72] = state;
  d.set(signature, STEALTH_DIR_SIG_OFF);
  d.set(wallet.xwingPk, STEALTH_DIR_HDR);
  return { owner: PID, lamports: 1n, executable: false, data: d };
}
const serving = (account) => ({ getAccountInfo: async (key) => (key === stealthDirPda(PID, owner).address ? account : null) });
const stateOf = (account, cluster = "devnet") => readDirectoryState(serving(account), { owner, keyId, programId: PID, cluster });

test("The state of the user's own entry follows from its keys, its signature and its switch", async () => {
  const signature = await signDirectoryEntry(sign, keysOf(vault));
  const cases = [
    ["none", null],
    ["none", { owner: SYSTEM_PROGRAM_ID, lamports: 5n, executable: false, data: new Uint8Array(0) }],
    ["registered", entry(vault, signature)],
    ["bad_signature", entry(vault, new Uint8Array(64).fill(1))],
    ["other_keys", entry(otherVault, await signDirectoryEntry(sign, keysOf(otherVault)))],
    ["off", entry(vault, signature, { state: DIR_REVOKED })],
    ["unknown", { ...entry(vault, signature), owner: SYSTEM_PROGRAM_ID }],
    ["unknown", entry(vault, signature, { listedOwner: PID })],
    ["unknown", { ...entry(vault, signature), data: new Uint8Array(10) }],
  ];
  for (const [expected, account] of cases) assert.equal(await stateOf(account), expected);
  assert.equal(await stateOf(entry(vault, signature), "mainnet-beta"), "bad_signature", "a signature counts on its own network only");
  const down = { getAccountInfo: async () => { throw new Error("offline"); } };
  assert.equal(await readDirectoryState(down, { owner, keyId, programId: PID, cluster: "devnet" }), "unknown", "a failed read never looks like an unregistered address");
});

test("The short address is offered exactly when senders can pay it", async () => {
  const signature = await signDirectoryEntry(sign, keysOf(vault));
  const short = vault.compactAddress(pubkeyBytes(owner));
  const accounts = [null, entry(vault, signature), entry(vault, new Uint8Array(64).fill(1)), entry(otherVault, signature), entry(vault, signature, { state: DIR_REVOKED })];
  for (const account of accounts) {
    const state = await stateOf(account);
    const payable = await lookupReceivingKeys(short, serving(account), { cluster: "devnet", programId: PID }).then(() => true, () => false);
    assert.equal(shortAddressWorks(state), payable, state);
  }
  assert.equal(shortAddressWorks("unknown"), false);
});

test("Only a signature of the connected wallet over the directory text is accepted for sending", async () => {
  let shown;
  const signature = await signDirectoryEntry(async (message, display) => {
    shown = [new TextDecoder().decode(message), display];
    return { signature: await signer.sign(message) };
  }, keysOf(vault));
  assert.deepEqual(shown, [directoryText(keysOf(vault)), "utf8"]);
  assert.equal(await stateOf(entry(vault, signature)), "registered");

  const stranger = generateEd25519Signer().signer;
  const offchain = async (message) => signer.sign(new Uint8Array([255, ...message]));
  for (const wrong of [async (m) => stranger.sign(m), offchain, async () => new Uint8Array(64), async () => new Uint8Array(3)]) {
    await assert.rejects(signDirectoryEntry(wrong, keysOf(vault)), /^Error: Nothing was sent\..*audpq1/);
  }
  await assert.rejects(signDirectoryEntry(async () => { throw new Error("User rejected the request."); }, keysOf(vault)), /User rejected/);
});

test("The wallet signs before it sends, says that the keys are permanent, and asks in the page before switching off", () => {
  const source = readSource("components/DemoExperience.tsx");
  const register = source.match(/async function handleRegisterReceivingKeys\([\s\S]*?\n  \}\n/)[0];
  const steps = ["readDirectoryState(", "signDirectoryEntry(", "signAndSendWithExtension("].map((s) => register.indexOf(s));
  assert.ok(steps.every((at, i) => at > 0 && (i === 0 || at > steps[i - 1])), String(steps));
  const panel = readSource("components/demo/ReceivingDirectory.tsx");
  assert.match(panel, /permanent|cannot be changed/);
  assert.match(panel, /Switch off for good/);
  for (const text of [source, panel]) assert.doesNotMatch(text, /window\.confirm|(?<![\w.])confirm\(/);
});
