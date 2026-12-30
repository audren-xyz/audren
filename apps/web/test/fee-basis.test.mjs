import { loadLib } from "./helpers/load-lib.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { SUITE_1IN_UNION, USDC_MINT, deriveAssetId, zeroDigest } from "@audren-xyz/sdk";
const { feeBasisLabel, resolveSpendFeeQuote } = await loadLib("withdrawal-plan");

const assetId = deriveAssetId(USDC_MINT, 6, 0);
const note = (amount, globalPos) => ({ globalPos, assetId, amount, rho: zeroDigest(), cm: zeroDigest(), source: "self_backup" });
const selectedNotes = ({ selection }) => (selection.ok ? selection.selected.length : null);
const quoting = (fee) => async () => ({ totalFeeAtomic: String(fee) });

test("The fee line mentions a 2-note merge only when two notes are really selected", async () => {
  const oneNoteFeeTooLarge = await resolveSpendFeeQuote({ notes: [note(1_000_000n, 0)], assetId, nOut: 2, targetAmount: 100_000n, fetchQuote: quoting(5_000_000n) });
  assert.equal(oneNoteFeeTooLarge.suiteId, SUITE_1IN_UNION, "when nothing covers the fee, it is the fee of the notes there are");
  assert.equal(selectedNotes(oneNoteFeeTooLarge), null);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNotes(oneNoteFeeTooLarge), kemCount: 0, channel: true }), " (compact channel)");

  const twoNotes = await resolveSpendFeeQuote({ notes: [note(600_000n, 0), note(600_000n, 1)], assetId, nOut: 2, targetAmount: 1_000_000n, fetchQuote: quoting(1_000n) });
  assert.equal(selectedNotes(twoNotes), 2);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNotes(twoNotes), kemCount: 1, channel: true }), " (2-note merge · first-contact handshake)");

  const oneNote = await resolveSpendFeeQuote({ notes: [note(5_000_000n, 0)], assetId, nOut: 2, targetAmount: 1_000_000n, fetchQuote: quoting(1_000n) });
  assert.equal(selectedNotes(oneNote), 1);
  assert.equal(feeBasisLabel({ selectedNotes: selectedNotes(oneNote), kemCount: 1, channel: true }), " (first-contact handshake)");

  assert.equal(feeBasisLabel({ selectedNotes: null }), "", "nothing is claimed about notes without a selection");
  assert.equal(feeBasisLabel({ selectedNotes: 2 }), " (2-note merge)");
  assert.equal(feeBasisLabel({}), "");
});
