import assert from "node:assert/strict";
import test from "node:test";
import { SUITE_2IN_UNION, USDC_MINT, deriveAssetId, zeroDigest } from "@audren-xyz/sdk";
import { feeBasisLabel, resolveSpendFeeQuote, selectedNoteCount } from "../dist/test-lib/withdrawal-plan.js";

const assetId = deriveAssetId(USDC_MINT);
const note = (amount, globalPos) => ({ globalPos, assetId, amount, rho: zeroDigest(), cm: zeroDigest(), source: "self_backup" });
const quoting = (fee) => async () => ({ totalFeeAtomic: String(fee) });

test("The fee line mentions a 2-note merge only when two notes are really selected", async () => {
  const oneNoteFeeTooLarge = await resolveSpendFeeQuote({ notes: [note(1_000_000n, 0)], assetId, targetAmount: 100_000n, fetchQuote: quoting(5_000_000n) });
  assert.equal(oneNoteFeeTooLarge.suiteId, SUITE_2IN_UNION, "the quote falls back to the 2-input suite when nothing covers the fee");
  assert.equal(selectedNoteCount(oneNoteFeeTooLarge.selection), null);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNoteCount(oneNoteFeeTooLarge.selection), kemCount: 0, channel: true }), " (compact channel)");

  const twoNotes = await resolveSpendFeeQuote({ notes: [note(600_000n, 0), note(600_000n, 1)], assetId, targetAmount: 1_000_000n, fetchQuote: quoting(1_000n) });
  assert.equal(selectedNoteCount(twoNotes.selection), 2);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNoteCount(twoNotes.selection), kemCount: 1, channel: true }), " (2-note merge · first-contact handshake)");

  const oneNote = await resolveSpendFeeQuote({ notes: [note(5_000_000n, 0)], assetId, targetAmount: 1_000_000n, fetchQuote: quoting(1_000n) });
  assert.equal(selectedNoteCount(oneNote.selection), 1);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNoteCount(oneNote.selection), kemCount: 1, channel: true }), " (first-contact handshake)");

  assert.equal(feeBasisLabel({ selectedNotes: null }), "", "nothing is claimed about notes without a selection");
  assert.equal(feeBasisLabel({ selectedNotes: 2 }), " (2-note merge)");
  assert.equal(feeBasisLabel({}), "");
});
