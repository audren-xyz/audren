// Token names and invoice references are text that somebody else chose. These tests check what a wallet shows of it.
import test from "node:test";
import assert from "node:assert/strict";

import { WELL_KNOWN_TOKENS_MAINNET, base58Encode, decodeInvRefUtf8, normalizeInvRef, resolveTokenLabel, shortMintLabel, utf8 } from "../dist/index.js";

const mint = base58Encode(new Uint8Array(32).fill(0x66));
const label = (embeddedSymbol, embeddedName) => resolveTokenLabel({ mint, cluster: "mainnet-beta", embeddedSymbol, embeddedName });

test("a token label that reads like a registry token's through look-alike characters is not shown", () => {
  for (const spoof of ["S0L", "5OL", "SO1", "wS0L", "U5DC", "U$DC", "U5D Coin", "Real U5DC", "80NK", "W1F", "WlF", "1NF", "JitoS0L", "Tether U5D", "S0lana", "So1ana", "SoIana"]) {
    assert.equal(label(spoof).symbol, shortMintLabel(mint), spoof);
  }
  for (const name of ["S0lana", "SoIana", "U5D Coin", "U5D C0in (Official)", "Wrapped 5OL", "He1ium"]) {
    assert.deepEqual([label("MYCOIN", name).symbol, label("MYCOIN", name).name], ["MYCOIN", `Token ${shortMintLabel(mint)}`], name);
  }
});

test("tokens with digits or similar letters of their own keep their labels", () => {
  for (const symbol of ["USD1", "USD0", "SOI", "JLP", "1INCH", "S", "PENGU", "W", "jupSOL", "SOLO", "PYUSD", "BONK2", "$MYRO"]) assert.equal(label(symbol).symbol, symbol);
  assert.equal(label("MYCOIN", "Island 51 Coin").name, "Island 51 Coin");
  for (const t of WELL_KNOWN_TOKENS_MAINNET) {
    assert.deepEqual(resolveTokenLabel({ mint: t.mint, cluster: "mainnet-beta", embeddedSymbol: "X" }), { symbol: t.symbol, name: t.name, verified: true });
  }
});

test("an invoice reference is shown without characters that hide or reorder text", () => {
  const shown = (text) => decodeInvRefUtf8(normalizeInvRef(typeof text === "string" ? utf8(text) : text));
  assert.equal(shown("INV-001"), "INV-001");
  assert.equal(shown("Ünï-7"), "Ünï-7");
  assert.equal(shown("A\u202e100"), "A100");
  assert.equal(shown("\u001b[2Jpaid"), "[2Jpaid");
  assert.equal(shown("A\u061c\u200b\n\u0007"), "A");
  assert.equal(shown("\u2066\u2069"), "");
  assert.equal(shown(new Uint8Array(11)), "");
});
