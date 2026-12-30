import assert from "node:assert/strict";
import test from "node:test";
import { loadLib } from "./helpers/load-lib.mjs";

const { standardSigner } = await loadLib("standard-wallet");

/** A page with these wallet extensions: each answers the event of the Wallet Standard. */
function pageWith(...wallets) {
  const page = new EventTarget();
  for (const wallet of wallets) page.addEventListener("wallet-standard:app-ready", (e) => e.detail.register(wallet));
  return page;
}

function extension(name, addresses, versions = ["legacy", 0, 1]) {
  const asked = [];
  return {
    name, asked, accounts: addresses.map((address) => ({ address })),
    features: { "solana:signTransaction": {
      supportedTransactionVersions: versions,
      signTransaction: async (input) => { asked.push(input); return [{ signedTransaction: new Uint8Array([...input.transaction, 9]) }]; },
    } },
  };
}

test("The connected wallet signs the exact bytes for the account and network on the page", async () => {
  const phantom = extension("Phantom", ["other", "mine"]);
  for (const [cluster, chain] of [["mainnet-beta", "solana:mainnet"], ["devnet", "solana:devnet"]]) {
    const signer = standardSigner("Phantom", "mine", cluster, pageWith(extension("Solflare", ["mine"]), phantom));
    assert.equal(signer.signsV1, true);
    assert.deepEqual(await signer.sign(new Uint8Array([0x81, 2])), new Uint8Array([0x81, 2, 9]));
    assert.deepEqual(phantom.asked.pop(), { account: { address: "mine" }, transaction: new Uint8Array([0x81, 2]), chain });
  }
});

test("A wallet without this interface, or without the account, is reached the older way, and no other wallet is asked", () => {
  const signerOn = (...wallets) => standardSigner("Phantom", "mine", "devnet", pageWith(...wallets));
  assert.equal(signerOn(), null);
  assert.equal(signerOn(extension("Solflare", ["mine"])), null, "another wallet with the same address");
  assert.equal(signerOn(extension("Phantom", ["other"])), null, "the wallet moved to another account");
  assert.equal(signerOn({ ...extension("Phantom", ["mine"]), features: {} }), null);
});

test("A wallet that does not sign version 1 transactions says so before the user approves anything", () => {
  assert.equal(standardSigner("Phantom", "mine", "devnet", pageWith(extension("Phantom", ["mine"], ["legacy", 0]))).signsV1, false);
});

test("What the user declines, or the wallet cannot do, reaches the caller unchanged", async () => {
  const declined = Object.assign(new Error("User rejected the request."), { code: 4001 });
  const wallet = extension("Phantom", ["mine"]);
  wallet.features["solana:signTransaction"].signTransaction = async () => { throw declined; };
  await assert.rejects(standardSigner("Phantom", "mine", "devnet", pageWith(wallet)).sign(new Uint8Array(1)), declined);
});
