import assert from "node:assert/strict";
import test from "node:test";
import { base58Encode } from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { solscanAccountUrl, solscanTxUrl } = await loadLib("explorer");

const SIG = base58Encode(new Uint8Array(64).fill(7));
const ADDR = base58Encode(new Uint8Array(32).fill(9));

test("Solscan links are built only from well-formed signatures and addresses", () => {
  assert.equal(solscanTxUrl(SIG, "mainnet-beta"), `https://solscan.io/tx/${SIG}`);
  assert.equal(solscanTxUrl(SIG, "devnet"), `https://solscan.io/tx/${SIG}?cluster=devnet`);
  assert.equal(solscanAccountUrl(ADDR, "mainnet-beta"), `https://solscan.io/account/${ADDR}`);
  assert.equal(solscanAccountUrl(ADDR, "devnet"), `https://solscan.io/account/${ADDR}?cluster=devnet`);

  for (const bad of ["../account/x", `${SIG}?cluster=devnet#`, `${SIG}/../../`, "", "x".repeat(88), ADDR, null, undefined, 5]) {
    assert.equal(solscanTxUrl(bad, "mainnet-beta"), null, `no transaction link for ${String(bad)}`);
  }
  for (const bad of ["../tx/x", `${ADDR}?x=1`, `${ADDR}#frag`, SIG, "", "0".repeat(40), null]) {
    assert.equal(solscanAccountUrl(bad, "mainnet-beta"), null, `no account link for ${String(bad)}`);
  }
});
