import assert from "node:assert/strict";
import test from "node:test";
import {
  ASSET_VAULT_SIZE,
  AudrenWallet,
  MAGIC,
  MEMO_FLAG,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  assetIdToBytes,
  deriveAssetId,
  hashNoteU64,
  pubkeyBytes,
} from "@audren-xyz/sdk";
import { loadLib } from "./helpers/load-lib.mjs";

const { shieldNote, vaultForDeposit } = await loadLib("shield-note");
const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(7));
const MINT = "pumpCmXqMfrsAkQ5r49WcJnRayYRqmXz6ae8H7H9Dfn";

/** What the program writes for a deposit that credited `credit` (ix_deposit_masp, append_defi_dyn_memo). */
function land(deposit, assetId, credit) {
  const cm = hashNoteU64(deposit.ownerPk, deposit.rho, credit, assetId);
  if (deposit.sb55) {
    return { leaves: [cm], mails: [], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: deposit.sb55.viewTag, payload: deposit.sb55.backup55 }] };
  }
  const { defiNonce, viewTag, mask16 } = deposit.defiDst;
  const plain = new Uint8Array(16);
  new DataView(plain.buffer).setBigUint64(0, credit, true);
  plain.set(assetIdToBytes(assetId), 8);
  const payload = new Uint8Array(55);
  payload.set(defiNonce);
  payload.set(plain.map((b, i) => b ^ mask16[i]), 12);
  return { leaves: [cm], mails: [], memos: [{ globalPos: 0, flags: MEMO_FLAG.DEFI_DST, viewTag, payload }] };
}
const restore = (ledger) => AudrenWallet.fromSeed(new Uint8Array(32).fill(7)).recoverFromLedger(ledger, { spentNullifiers: new Set() }).unspent;

test("A Token-2022 deposit is found and spendable whatever transfer fee applied when it landed", () => {
  const assetId = deriveAssetId(MINT);
  for (const credited of [990_000n, 900_000n, 1_000_000n]) {
    const note = shieldNote(wallet, { isToken2022: true, assetId, expectedCredit: 990_000n, memoPageId: 4 });
    const ledger = land(note.deposit, assetId, credited);
    assert.deepEqual(note.find(ledger), { globalPos: 0, amount: credited });
    const [found] = restore(ledger);
    assert.equal(found?.amount, credited, "the seed alone restores it");
    assert.ok(found.ephemSpendSk && found.ephemNk, "with the keys that spend it");
    assert.equal(note.find({ leaves: [], memos: [] }), null);
  }
  const twice = [1, 2].map(() => shieldNote(wallet, { isToken2022: true, assetId, expectedCredit: 1n, memoPageId: 4 }).deposit.ownerPk);
  assert.notDeepEqual(twice[0], twice[1], "each deposit has its own one-time key");
});

test("SOL and classic SPL deposits, which arrive in full, keep the sealed memo of this wallet", () => {
  const assetId = deriveAssetId(USDC_MINT);
  const note = shieldNote(wallet, { isToken2022: false, assetId, expectedCredit: 5n, memoPageId: 4 });
  assert.equal(note.deposit.ownerPk, wallet.ownerPk);
  assert.equal(note.deposit.sb55.memoPageId, 4);
  const ledger = land(note.deposit, assetId, 5n);
  assert.deepEqual(note.find(ledger), { globalPos: 0, amount: 5n });
  assert.equal(restore(ledger)[0].amount, 5n);
});

test("A deposit stops when the vault holds another mint or counts in other decimals", () => {
  const vault = (mint, decimals) => {
    const d = new Uint8Array(ASSET_VAULT_SIZE);
    d.set(new TextEncoder().encode(MAGIC.VAULT));
    d[21] = decimals;
    d.set(pubkeyBytes(mint), 32);
    return d;
  };
  assert.equal(vaultForDeposit(null, { mint: MINT, decimals: 6 }), null);
  assert.equal(vaultForDeposit(vault(MINT, 6), { mint: MINT, decimals: 6 }).decimals, 6);
  assert.equal(vaultForDeposit(vault(SYSTEM_PROGRAM_ID, 9), { mint: "whatever names SOL", decimals: 9, isNativeSol: true }).decimals, 9);
  assert.throws(() => vaultForDeposit(vault(MINT, 9), { mint: MINT, decimals: 6 }), /Nothing was shielded/);
  assert.throws(() => vaultForDeposit(vault(USDC_MINT, 6), { mint: MINT, decimals: 6 }), /Nothing was shielded/);
});
