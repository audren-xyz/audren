import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { accountSwitchRefusal, answerFor, CARD_CHANGED, heldFor, isReviewedCard, isReviewedNote, scopeOf } = await loadLib("operation-scope");

const wallet = readSource("components/DemoExperience.tsx");
const handler = (name) => {
  const found = wallet.match(new RegExp(`\\n  (?:async )?function ${name}\\([\\s\\S]*?\\n  \\}\\n`));
  assert.ok(found, name);
  return found[0];
};

test("An answer for one account, Card, link or network never shows under another", () => {
  const a = scopeOf("mainnet-beta", "seed", 0, "A");
  const b = scopeOf("mainnet-beta", "seed", 1, "B");
  const underA = { scope: a, value: "none" };
  assert.deepEqual(answerFor(underA, a, "matched"), { scope: a, value: "matched" });

  // The person moved to B. What was asked for A arrives late and changes nothing, and A's value is not shown either.
  const underB = { scope: b, value: "none" };
  assert.equal(answerFor(underB, a, "matched"), underB);
  assert.equal(heldFor({ scope: a, value: "matched" }, b, "none"), "none");
  assert.deepEqual(answerFor({ scope: a, value: [1] }, a, (before) => [...before, 2]).value, [1, 2]);

  // Back on A after B is a new session, so an answer from the first one is still late.
  assert.notEqual(scopeOf("mainnet-beta", "seed", 2, "A"), a);
  assert.notEqual(scopeOf("devnet", "seed", 0, "A"), a);
  assert.notEqual(scopeOf("a", "b:c"), scopeOf("a:b", "c"), "parts cannot run into each other");
  assert.equal(scopeOf("a", undefined), scopeOf("a", null));
});

test("Only the Card that was on the review screen is closed", () => {
  const reviewed = { address: "CardA", configHash: "aa", reclaimDest: "WalletA", account: "WalletA" };
  assert.equal(isReviewedCard(reviewed, { ...reviewed }), true);
  for (const other of [{ address: "CardB" }, { configHash: "bb" }, { reclaimDest: "WalletB" }, { account: "WalletB" }]) {
    assert.equal(isReviewedCard(reviewed, { ...reviewed, ...other }), false, JSON.stringify(other));
  }
  assert.equal(isReviewedCard(null, reviewed), false);
  assert.match(CARD_CHANGED, /Nothing was signed/);

  const review = readSource("components/demo/CardReclaim.tsx");
  assert.match(review, /onConfirm\(card, replace\)/, "the review hands over the Card it showed");
  assert.match(wallet, /onConfirm=\{\(reviewed, replace\) => void handleCardReclaim\(reviewed, replace\)\}/);
  const reclaim = handler("handleCardReclaim");
  const check = reclaim.indexOf("isReviewedCard(reviewed, ctx.reviewed)");
  assert.ok(check > 0 && check < reclaim.indexOf(".signReclaim("), "the match comes before the Card's one-time recovery signature");
  for (const name of ["handleInitSpendingCard", "handleFundCardPrivately", "handleCardPay1Tx"]) {
    assert.match(handler(name), /isReviewedCard\(cardLiveInfo, ctx\.reviewed\)/, name);
  }
});

test("The wallet extension is not asked to sign for an account the person moved away from", () => {
  assert.equal(accountSwitchRefusal("A", "A"), null);
  assert.equal(accountSwitchRefusal("A", null), null, "an extension that does not say decides itself");
  assert.match(accountSwitchRefusal("A", "B"), /switched to another account.*Nothing was signed/);
  const sign = handler("signAndSendWithExtension");
  const check = sign.indexOf("accountSwitchRefusal(");
  assert.ok(check > sign.lastIndexOf("compileV1Message("), "after everything that waits");
  assert.ok(check > 0 && check < sign.indexOf(".signTransaction!(") && check < sign.indexOf(".signAndSendTransaction!("));
  // Each time the wallet is asked, also when an approval came too late and it is asked again.
  assert.match(sign, /const prepare = async \(\) => \{[^}]*\} = compile\(bh\.blockhash\);\s*refuseAnotherAccount\(\);/);
  assert.match(sign, /signInTime\(rpc, prepare, /);
  // Writing the record before a wallet that sends by itself can wait too. A refusal after it says that nothing was
  // sent, which is what makes both callers take the record back.
  assert.match(sign, /await callbacks\?\.onBeforeBroadcast\?\.\(\);[\s/\w,.]*refuseAnotherAccount\(\);\s*try \{\s*const sent = await inj\.provider\.signAndSendTransaction!/);
  assert.match(wallet, /class AccountSwitchedError extends WalletDraftError \{\s*readonly __audrenWalletPromptRejected = true;/);
  assert.match(handler("handleCardPay1Tx"), /__audrenWalletPromptRejected\) await handOff\.retract\(\);/);
  assert.match(handler("executeDirectSelfPay"), /__audrenWalletPromptRejected\) \{[\s\S]{0,160}removeDirectBurnerIfMatches\(/);
});

test("A Claim Link is claimed for the note on screen, and only that link is cleared afterwards", async () => {
  const shown = { globalPos: 7, amount: 5n, assetId: [1, 2] };
  assert.equal(isReviewedNote(shown, { ...shown, assetId: [1, 2] }), true);
  for (const other of [{ globalPos: 8 }, { amount: 4n }, { assetId: [1, 3] }]) assert.equal(isReviewedNote(shown, { ...shown, ...other }), false);
  assert.equal(isReviewedNote(undefined, shown), false);

  const { holdsClaimLink } = await loadLib("wallet-input");
  const { createBearerClaimLink, NATIVE_SOL_ASSET } = await import("@audren-xyz/sdk");
  const [first, second] = [1, 2].map((b) => createBearerClaimLink(NATIVE_SOL_ASSET, new Uint8Array(32).fill(b)).link);
  for (const text of [first, `#claim=${first}`, `https://audren.xyz/demo/?tab=links#claim=${first}`]) {
    assert.equal(holdsClaimLink(text, first), true, text.slice(0, 20));
    assert.equal(holdsClaimLink(text, second), false, text.slice(0, 20));
  }
  assert.equal(holdsClaimLink("", first), false);

  const claim = handler("handleClaimBearerLink");
  assert.match(claim, /setClaimLinkInput\(\(shown\) => \(holdsClaimLink\(shown, freshInsp\.link\) \? "" : shown\)\);\s*clearClaimFragment\(freshInsp\.link\);/);
  assert.doesNotMatch(claim, /setClaimLinkInput\(""\)|clearClaimFragment\(\)/);
});

test("What an earlier action reports does not read as if it were about the page now", () => {
  // Counted from what the action started with. The layout effect runs before the person can change anything again.
  assert.match(wallet, /const pageMovedOn = \(\) => operationStartedAt\.current !== null && operationStartedAt\.current !== walletDraftRevision\.current;/);
  assert.match(wallet, /useLayoutEffect\(\(\) => \{[^}]*operationStartedAt\.current = operationBusy \? \(operationStartedAt\.current \?\? walletDraftRevision\.current\) : null;/);
  assert.match(handler("showDraftError"), /pageMovedOn\(\) \? `\$\{ABOUT_EARLIER_ACTION\} \$\{message\}` : message/);

  // "Pay this fee anyway" repeats the action with what the page holds now, so it is not offered for an earlier one.
  const report = handler("reportOperationError");
  const moved = report.indexOf("if (pageMovedOn()) {");
  assert.ok(moved > 0 && moved < report.indexOf("setFeeBlock({ error: e, action })"));
  assert.match(report.slice(moved), /^if \(pageMovedOn\(\)\) \{[\s\S]*?showDraftError\([\s\S]*?return;\s*\}\s*setFeeBlock/);
});

test("Everything the wallet shows about an account, Card or link is kept with its scope", () => {
  const declared = (name) => wallet.match(new RegExp(`\\[${name}, set\\w+\\] = (useScopedState|useState)[\\s\\S]*?>\\(([^,)]+)`))?.slice(1);
  const scopes = {
    accountScope: ["directoryState", "directoryReview", "discoveredActiveCards", "cardChoice", "cardDiscoveryWarnings", "closedCards", "closedCardSol"],
    walletScope: ["resolvedRecipient", "sendRecipient", "sendInvRef", "linkInvRef"],
    seedScope: ["pendingBurner", "notices"],
    cardInfoScope: ["cardLiveInfo", "cardLookupError"],
    claimScope: ["claimLook", "claimFeePreview", "claimFeePreviewStatus", "claimFeePreviewError"],
    assetScope: ["depositAmount", "sendAmount", "linkAmount", "swapAmount", "swapOutAssetKey", "exitAmount"],
    cardScope: ["cardFundAmount", "cardPayAmount", "cardPayRecipient"],
  };
  for (const [scope, names] of Object.entries(scopes)) for (const name of names) assert.deepEqual(declared(name), ["useScopedState", scope], name);
  assert.match(wallet, /const accountScope = scopeOf\(walletScope, connectedPubkey\);/);
  assert.match(wallet, /const cardInfoScope = scopeOf\(accountScope, shownCardKey, seedRestoreNonce\);/);
  assert.match(wallet, /const shownCardKey = shownIdentity \? cardIdentityKey\(shownIdentity\) : "";/);
  assert.match(wallet, /\[claimLinkInstead, setClaimLinkInstead\] = useScopedState<boolean>\(scopeOf\(walletScope, sendRecipient\), false\);/);
  assert.match(wallet, /const claimScope = scopeOf\(seedScope, validClaim\);/);

  // From the first payment helper on, a handler can outlast the account it started with: it writes saved lists only
  // for the wallet on the page, and refreshes what is on the page.
  const handlers = wallet.slice(wallet.indexOf("function reportOperationError("), wallet.indexOf("function approveBlockedFeeAndRetry("));
  const restore = handler("executeImportEncryptedBackup");
  const others = handlers.replace(restore, "");
  assert.notEqual(others, handlers);
  assert.doesNotMatch(others, /setSavedBearerLinks\(|setPendingDefiTickets\(|setOutgoingReceipts\(/);
  assert.doesNotMatch(others, /[^.\w]syncAll\(|[^.\w]refreshCardInfo\(/);
  assert.doesNotMatch(wallet.slice(wallet.indexOf("function approveBlockedFeeAndRetry(")), /setSavedBearerLinks\(|setPendingDefiTickets\(|setOutgoingReceipts\(/);
});

test("A refresh that was overtaken while it cleaned up writes nothing to the page", () => {
  assert.match(wallet, /await endSwap\(ticket, result, decimalsOf\(ticket\)\);\s*if \(superseded\(\)\) return;/);
});

test("A live balance proof is shown only for the wallet that made it", () => {
  const view = readSource("components/demo/DemoPermissionsView.tsx");
  assert.match(view, /const liveTerms = scopeOf\(terms, wallet && bytesToHex\(digestToBytes\(wallet\.ownerPk\)\)\);/);
  assert.match(view, /activeResult\.terms !== \(activeResult\.sourceLabel === "live_vault" \? liveTerms : terms\)\) setActiveResult\(null\)/);
  assert.match(view, /const checked = await checkLive\([\s\S]*?\}\);\s*setActiveResult\(\{ \.\.\.checked, terms: liveTerms \}\)/);
});
