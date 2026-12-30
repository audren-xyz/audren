// A claim link is worth what is paid to its index. An index that is given out twice puts two payments into one link.
import assert from "node:assert/strict";
import { test } from "node:test";
import * as sdk from "../dist/index.js";
import { buildMockLedgerAccounts, mockAsset } from "./mock-ledger.mjs";

const cluster = "mainnet-beta";
const usdc = mockAsset(sdk.USDC_MINT);
const assetIdOf = ({ mint, decimals, attempt }) => sdk.deriveAssetId(mint, decimals, attempt);
const fresh = (byte) => new Uint8Array(32).fill(byte);

/** The pool after these payments to claim links. */
function poolWith(payments, clusterId) {
  const notes = payments.map(([link, amount, asset]) => sdk.sealBearerFundingMemo(link.wallet, amount, assetIdOf(asset)));
  return sdk.AudrenLedgerState.fromGmaVerified(
    buildMockLedgerAccounts({
      leaves: notes.map((n) => n.cm),
      memos: notes.map((n, globalPos) => ({ globalPos, flags: sdk.MEMO_FLAG.CONTACT_CH, viewTag: n.viewTag, payload: n.backup55 })),
      clusterId,
    }),
  );
}

test("no two claim links get one index, whether their payments landed, are under way or were lost", async () => {
  const seed = fresh(0x61);
  const stored = [];
  const reserve = (ledger, nextIndex, persistNextIndex = (next) => void stored.push(next)) =>
    sdk.reserveSenderBearerClaimLink(seed, ledger, sdk.NATIVE_SOL_ASSET, { cluster, nextIndex, persistNextIndex });
  const empty = poolWith([]);
  const first = await reserve(empty, 0);
  assert.deepEqual([first.linkIndex, stored], [0n, [1]]);
  assert.equal(first.link, sdk.createSenderBearerClaimLink(seed, 0, sdk.NATIVE_SOL_ASSET, { cluster }).link);

  // Its payment timed out and nothing of it is on chain. The caller passes the old number again, or two calls run at once.
  const others = await Promise.all([reserve(empty, 0), reserve(empty, 1), reserve(empty, 0)]);
  assert.deepEqual(others.map((l) => l.linkIndex), [1n, 2n, 3n]);
  assert.deepEqual(stored, [1, 2, 3, 4]);

  // The number is stored before the link is given out. When that fails there is no link, and its index stays unused.
  await assert.rejects(reserve(empty, 4, () => Promise.reject(new Error("disk full"))), /disk full/);
  assert.equal((await reserve(empty, 4)).linkIndex, 5n);

  for (const bad of [undefined, NaN, -1, 1.5, "0"]) await assert.rejects(reserve(empty, bad), /nextIndex must be/, String(bad));
  const devnet = poolWith([], sdk.clusterId("devnet"));
  await assert.rejects(reserve(devnet, 9), /another Solana network/);
});

test("a link on Solana is skipped, also when the number of links was lost", async () => {
  const seed = fresh(0x62);
  const at = (index) => sdk.createSenderBearerClaimLink(seed, index, usdc, { cluster });
  const next = await sdk.reserveSenderBearerClaimLink(seed, poolWith([[at(0), 5n, usdc], [at(7), 6n, usdc]]), usdc, { cluster, nextIndex: 0, persistNextIndex() {} });
  assert.equal(next.linkIndex, 8n);
});

test("everything in a link can be taken, two notes of a token at a time", () => {
  const link = sdk.createBearerClaimLink(sdk.NATIVE_SOL_ASSET, fresh(0x63));
  const sol = sdk.NATIVE_SOL_ASSET;
  const { spends, unspentNotes } = sdk.inspectBearerClaimLink(link.link, poolWith([[link, 1n, sol], [link, 20n, usdc], [link, 2n, sol], [link, 3n, sol]]));
  assert.equal(unspentNotes.length, 4);
  assert.deepEqual(spends.map((notes) => notes.map((n) => n.amount)), [[1n, 2n], [20n], [3n]]);
  for (const notes of spends) assert.equal(new Set(notes.map((n) => String(n.assetId))).size, 1);
  assert.deepEqual(sdk.inspectBearerClaimLink(link.link, poolWith([])).spends, []);
});
