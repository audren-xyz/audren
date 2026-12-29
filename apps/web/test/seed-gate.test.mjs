import assert from "node:assert/strict";
import test from "node:test";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { handOutRefusal, restoredSeedMessage, unsavedSeedRefusal } = await loadLib("seed-gate");

test("Nothing is directed to a Vault whose seed exists only in this tab", () => {
  const before = "registering an address that others will pay";
  assert.match(unsavedSeedRefusal({ persisted: false, backedUp: false }, before), /Copy the seed or export a backup.*registering an address/);
  assert.equal(unsavedSeedRefusal({ persisted: true, backedUp: false }, before), null);
  assert.equal(unsavedSeedRefusal({ persisted: false, backedUp: true }, before), null);

  const src = readSource("components/DemoExperience.tsx");
  for (const handler of ["handleRegisterStealthDir", "handleLiveDeposit", "handleClaimBearerLink"]) {
    const at = src.indexOf(`async function ${handler}(`);
    if (at < 0) assert.fail(`${handler} was renamed: point this test at its new name`);
    const body = src.slice(at, src.indexOf("setOpBusy(", at));
    assert.match(body, /unsavedSeedRefusal\(/, `${handler} asks before it does anything`);
  }
});

test("No address, check code or viewing key of an unsaved seed is handed out", () => {
  assert.match(handOutRefusal({ persisted: false, backedUp: false }), /only in this tab.*would be lost when the tab closes.*copy the seed or export a backup/);
  assert.equal(handOutRefusal({ persisted: true, backedUp: false }), null);
  assert.equal(handOutRefusal({ persisted: false, backedUp: true }), null);

  // Whatever others could pay or watch comes out of the wallet in these ways only, each behind the same refusal.
  const gated = { "DemoExperience.tsx": 0, "demo/DemoDisclosureViews.tsx": 0 };
  for (const file of Object.keys(gated)) {
    const src = readSource(`components/${file}`);
    for (const found of src.matchAll(/(?<![\w.])wallet\.(?:fullAddress|compactAddress|exportIvk|exportFvk)\(|payeeFingerprint\(wallet\)/g)) {
      const before = src.slice(Math.max(0, found.index - 520), found.index);
      assert.match(before, /wallet && !keysRefusal|wallet && fullAddr|fullAddr && wallet/, `${file}: ${found[0]}`);
      gated[file]++;
    }
  }
  assert.deepEqual(gated, { "DemoExperience.tsx": 5, "demo/DemoDisclosureViews.tsx": 3 });
  const src = readSource("components/DemoExperience.tsx");
  assert.match(src, /const keysRefusal = handOutRefusal\(seedState\);/);
  assert.match(src, /\{fullAddr && <div[^>]*>\s*<WalletCopyButton label="Copy receiving address"/);
});

test("A restore counts as done only when the seed was stored, and never as a backup of it", () => {
  assert.equal(restoredSeedMessage(true, "seed").title, "Recovery seed restored");
  assert.equal(restoredSeedMessage(true, "backup").title, "Vault restored from encrypted backup");
  for (const from of ["seed", "backup"]) {
    const message = restoredSeedMessage(false, from);
    assert.match(message.title, /in this tab only/);
    assert.doesNotMatch(message.title, /restored/i);
    assert.match(message.reload, /After a reload.*funds stay on Solana/);
  }
  const src = readSource("components/DemoExperience.tsx");
  assert.deepEqual(src.match(/restoredSeedMessage\(\w+, "\w+"\)/g), ['restoredSeedMessage(persistedSeed, "backup")', 'restoredSeedMessage(persisted, "seed")']);
  // Only the user's own confirmation opens the gate, and it belongs to one seed.
  assert.deepEqual(src.match(/setSeedBackupAck\([^)]*\)/g), ["setSeedBackupAck(true)"]);
  assert.match(src, /onClick=\{\(\) => setSeedBackupAck\(true\)\}>\s*I saved my seed or encrypted backup/);
  assert.match(src, /\[seedBackupAck, setSeedBackupAck\] = useScopedState<boolean>\(scopeOf\(walletId\), false\)/);
});
