import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  AudrenWallet,
  CommitmentTree,
  ContactChannelBook,
  ContactChannelTable,
  DOM,
  DOM_STEALTH,
  GmaLedgerState,
  IndexedNullifierTree,
  PAGE_HDR_LEN,
  PAGE_LEN,
  PAUSE_STATE,
  POOL_LEN,
  POOL_OFF,
  USDC_MINT,
  WSOL_MINT,
  base58Decode,
  bytesToHex,
  computeNoteCmKb,
  decodeCompactAddress,
  deriveAssetIdKb,
  deriveKb4,
  deriveKb8,
  digestToBytes,
  encodeDepositMemo,
  encodeTxMemo,
  generateEd25519Signer,
  hexToBytes,
  kemKeyRegistryPda,
  sha256Slices,
  spongeHash2,
  utf8,
  zeroDigestAt,
} from "@audren-xyz/sdk";
import {
  DIRECT_BURNER_CLEAR_PREFIX,
  DIRECT_BURNER_COOLDOWN_MS,
  DIRECT_BURNER_STORAGE_KEY,
  advanceDirectBurnerPreBroadcast,
  canAutoClearOnSync,
  createDirectBurnerRecord,
  isWalletPromptUserRejection,
  loadNormalizedDirectBurner,
  mergeDirectBurnerPostBroadcast,
  reclaimDirectBurnerOnChain,
  removeDirectBurnerIfMatches,
  safelyClearEmptyDirectBurner,
} from "../dist/test-lib/direct-recovery.js";
import {
  acquireContactCounterClaim,
  advanceCardFloor,
  advanceContactChannelFloor,
  appendReceiptForEpoch,
  applyCardFloors,
  applyContactFloors,
  applyPermissionRevocations,
  buildExitIntentKey,
  buildSendIntentKey,
  canReuseWithdrawalPreview,
  checkWithdrawalQuoteDrift,
  computeDefaultSelfSplitAmount,
  contactClaimKey,
  contactFloorKey,
  contactItemKey,
  defaultFullExitTarget,
  filterNotesByMint,
  foldPendingOps,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  hasActiveContactCounterClaim,
  isActiveEpochSeedMatching,
  isDefiniteGatewayPreBroadcastRefusal,
  isSendQuoteReusable,
  isWithdrawalQuoteReusable,
  kemRegistryAddressFromKemId,
  mergeContactChannels,
  mergePermissionStates,
  mergeReconciledPendingOps,
  parseStrictWebAmount,
  readCardFloor,
  readCardsForEpoch,
  readConsistentActiveWalletSnapshot,
  readContactChannelFloor,
  readContactsForEpoch,
  readPendingOpsFromStorage,
  readPermsForEpoch,
  readReceiptsForEpoch,
  readSeedForEpoch,
  readVerifiedActiveEpochForSeed,
  reconcilePendingOpsJournal,
  reconcilePendingOpsJournalState,
  releaseContactCounterClaim,
  repairRecoveredTentativeEpoch,
  replacePendingOpsJournal,
  reserveCardTapIndex,
  resolveWithdrawalPlan,
  revertContactChannelFloorIfOwned,
  saveCardsForEpoch,
  saveContactsForEpoch,
  shouldReuseSavedContactChannel,
  shrinkContactCounterClaimForCommit,
  upsertPendingOpsJournal,
  upsertPendingOpsJournalState,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  withCardTapLock,
  withContactChannelLock,
  withWalletPublishLock,
  writePermsForEpoch,
  writeSeedForEpoch,
} from "../dist/test-lib/withdrawal-plan.js";

const PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
const T22_MINT = "So11111111111111111111111111111111111111113"; // synthetic 6-decimal Token-2022 mint (5% transfer fee)
const DIRECT_RECOVERY_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/test-lib/direct-recovery.js"),
).href;
const WITHDRAWAL_PLAN_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/test-lib/withdrawal-plan.js"),
).href;

function makeMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    key(i) {
      return Array.from(map.keys())[i] ?? null;
    },
    getItem(k) {
      return map.has(k) ? map.get(k) : null;
    },
    setItem(k, v) {
      map.set(k, String(v));
    },
    removeItem(k) {
      map.delete(k);
    },
    raw() {
      return Object.fromEntries(map.entries());
    },
  };
}

function makeNote(mint, amount, leafIdx) {
  return {
    leafIdx,
    assetId: deriveAssetIdKb(mint),
    amount,
    eph: new Uint8Array(32).fill((leafIdx + 1) & 0xff),
    blind4: zeroDigestAt(0),
    cm: zeroDigestAt(0),
    nf: zeroDigestAt(0),
    txIndex: leafIdx,
  };
}

test("Direct Self-Pay: wallet-prompt rejection never matches confirmation HTTP 504 'declined'", () => {
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: "User rejected" }), true);
  assert.equal(isWalletPromptUserRejection(new Error("User rejected the request.")), true);
  assert.equal(isWalletPromptUserRejection(new Error("User denied transaction signature")), true);
  assert.equal(isWalletPromptUserRejection(new Error("User cancelled")), true);
  assert.equal(isWalletPromptUserRejection(new Error("User canceled")), true);
  assert.equal(isWalletPromptUserRejection(new Error("Transaction rejected by user")), true);
  assert.equal(isWalletPromptUserRejection(new Error("Transaction rejected by the user")), true);
  assert.equal(isWalletPromptUserRejection(new Error("User has rejected the request.")), true);
  assert.equal(isWalletPromptUserRejection({ message: "User rejected the request." }), true);

  // Critical regression guards: RPC/upstream/compound errors MUST NEVER match!
  assert.equal(
    isWalletPromptUserRejection(
      new Error("Solana RPC confirmTransaction HTTP 504: upstream declined the request"),
    ),
    false,
  );
  assert.equal(
    isWalletPromptUserRejection(new Error("RPC upstream rejected the request")),
    false,
  );
  assert.equal(
    isWalletPromptUserRejection(new Error("Broadcast timed out, not rejected by user")),
    false,
  );
  assert.equal(
    isWalletPromptUserRejection(new Error("Transaction submitted, confirmation cancelled by user")),
    false,
  );
  assert.equal(
    isWalletPromptUserRejection({ code: 4001, message: "Transaction submitted, confirmation timed out" }),
    false,
  );
  for (const ambiguous4001 of [
    "Transaction broadcasted, user closed the window",
    "Transaction sent; user dismissed the dialog",
    "Waiting for 32 confirmations, user closed popup",
    "confirmTransaction failed: HTTP 504",
    "Transaction timed-out while awaiting a response",
    "Transaction sent, awaiting finality",
    "Broadcasting transaction failed",
  ]) {
    assert.equal(
      isWalletPromptUserRejection({ code: 4001, message: ambiguous4001 }),
      false,
      `code 4001 with ambiguous message "${ambiguous4001}" MUST NOT delete recovery key`,
    );
  }
  assert.equal(isWalletPromptUserRejection({ code: 4001 }), true);
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: "" }), true);
  // Malformed non-string message (object / array / number / null) on BOTH plain objects AND Error instances MUST return false without throwing!
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: { reason: "submitted" } }), false);
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: ["timed out"] }), false);
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: 123 }), false);
  assert.equal(isWalletPromptUserRejection({ code: 4001, message: null }), false);
  for (const badMsg of [{ reason: "submitted" }, ["timed out"], 123, null]) {
    const malformedErr = Object.assign(new Error("x"), { code: 4001, message: badMsg });
    assert.equal(isWalletPromptUserRejection(malformedErr), false);
  }
  assert.equal(isWalletPromptUserRejection(new Error("upstream declined")), false);
  assert.equal(isWalletPromptUserRejection(new Error("HTTP 504 Gateway Timeout")), false);
  assert.equal(isWalletPromptUserRejection(new Error("Wallet disconnected")), false);
});

test("Direct Self-Pay: legacy untimestamped entry receives full 90s cooldown & persists timestamp", async () => {
  const { signer } = generateEd25519Signer();
  const storage = makeMemoryStorage({
    [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify({
      secretHex: "aa".repeat(64),
      pubkey: signer.publicKey,
      owner: signer.publicKey,
      cluster: "mainnet-beta",
      fundingSubmitted: true,
      fundingConfirmed: false,
      // Deliberately omit createdAtMs, fundingSubmittedAtMs & revision (legacy untimestamped entry)
    }),
  });

  const t0 = 1_700_000_000_000;
  const loaded = loadNormalizedDirectBurner(storage, PROGRAM_ID, t0);
  assert.ok(loaded);
  assert.equal(loaded.createdAtMs, t0);
  assert.equal(loaded.revision, 1);
  // Timestamp must be written back immediately so reloads cannot bypass the cooldown
  const persistedAgain = JSON.parse(storage.getItem(DIRECT_BURNER_STORAGE_KEY));
  assert.equal(persistedAgain.createdAtMs, t0);

  let rpcCalls = 0;
  const checkLive = async () => {
    rpcCalls++;
    return { lamports: 0n, bufferOpen: false, ticketOpen: false };
  };

  // Blocked at +1s and +89.999s
  const r1 = await safelyClearEmptyDirectBurner({
    entry: loaded,
    storage,
    programId: PROGRAM_ID,
    checkLive,
    nowMs: t0 + 1_000,
  });
  assert.equal(r1.status, "cooldown_active");
  assert.equal(rpcCalls, 0);
  assert.ok(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 1_000));

  const r2 = await safelyClearEmptyDirectBurner({
    entry: loaded,
    storage,
    programId: PROGRAM_ID,
    checkLive,
    nowMs: t0 + DIRECT_BURNER_COOLDOWN_MS - 1,
  });
  assert.equal(r2.status, "cooldown_active");
  assert.equal(rpcCalls, 0);

  // Permitted at +90s once live RPC verifies 0 SOL and no open buffer/ticket
  const r3 = await safelyClearEmptyDirectBurner({
    entry: loaded,
    storage,
    programId: PROGRAM_ID,
    checkLive,
    nowMs: t0 + DIRECT_BURNER_COOLDOWN_MS,
  });
  assert.equal(r3.status, "cleared");
  assert.equal(rpcCalls, 1);
  assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + DIRECT_BURNER_COOLDOWN_MS), null);
});

test("Direct Self-Pay: lastValidBlockHeight blocks clearing until expired on-chain, even after 120s wall time", async () => {
  const { signer } = generateEd25519Signer();
  const t0 = 1_700_000_000_000;
  const entry = {
    secretHex: "bb".repeat(64),
    pubkey: signer.publicKey,
    owner: signer.publicKey,
    cluster: "mainnet-beta",
    bufferAddress: signer.publicKey,
    fundingSubmitted: true,
    fundingConfirmed: false,
    fundingSignature: "5sig",
    fundingLastValidBlockHeight: 1000,
    fundingSubmittedAtMs: t0,
    createdAtMs: t0,
    revision: 2,
  };
  const storage = makeMemoryStorage({
    [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify(entry),
  });

  // Still valid at blockHeight 1000 even 120s later!
  const blocked = await safelyClearEmptyDirectBurner({
    entry,
    storage,
    programId: PROGRAM_ID,
    getBlockHeight: async () => 1000,
    checkLive: async () => ({ lamports: 0n, bufferOpen: false, ticketOpen: false }),
    nowMs: t0 + 120_000,
  });
  assert.equal(blocked.status, "blockhash_still_valid");
  assert.equal(blocked.blocksRemaining, 1);
  assert.ok(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 120_000));

  // Expired at blockHeight 1001, but live RPC sees late funding (102_000_000 lamports) -> refuses to clear!
  const funded = await safelyClearEmptyDirectBurner({
    entry,
    storage,
    programId: PROGRAM_ID,
    getBlockHeight: async () => 1001,
    checkLive: async () => ({ lamports: 102_000_000n, bufferOpen: false, ticketOpen: false }),
    nowMs: t0 + 120_000,
  });
  assert.equal(funded.status, "still_has_funds");
  assert.equal(funded.lamports, 102_000_000n);
  assert.ok(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 120_000));

  // Expired at blockHeight 1001 and live RPC confirms empty -> clears cleanly!
  const cleared = await safelyClearEmptyDirectBurner({
    entry,
    storage,
    programId: PROGRAM_ID,
    getBlockHeight: async () => 1001,
    checkLive: async () => ({ lamports: 0n, bufferOpen: false, ticketOpen: false }),
    nowMs: t0 + 120_000,
  });
  assert.equal(cleared.status, "cleared");
  assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 120_000), null);
});

test("Direct Self-Pay: same-pubkey revision race & pre-broadcast abort prevent ALL multi-tab key loss", async () => {
  const { signer: signerA } = generateEd25519Signer();
  const { signer: signerB } = generateEd25519Signer();
  const t0 = 1_700_000_000_000;

  // Scenario A (same-pubkey delayed empty check race):
  // Tab 1 creates A (rev 1, unsigned). At 90.5s, Tab 2 starts checkLive() on A.
  // Mid-RPC, Tab 1 signs A, advances rev 1->2 (lastValidBlockHeight=2000), and persists fundingSignature (rev 2->3).
  // Tab 2's zero-balance RPC returns -> MUST NOT delete A!
  {
    const storage = makeMemoryStorage();
    const created = createDirectBurnerRecord(
      storage,
      {
        secretHex: "11".repeat(64),
        pubkey: signerA.publicKey,
        owner: signerA.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: signerA.publicKey,
        fundingSubmitted: false,
        fundingConfirmed: false,
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(created.ok, true);
    const rev1 = created.saved;
    assert.equal(rev1.revision, 1);

    const outcome = await safelyClearEmptyDirectBurner({
      entry: rev1,
      storage,
      programId: PROGRAM_ID,
      nowMs: t0 + 90_500,
      checkLive: async () => {
        const pre = advanceDirectBurnerPreBroadcast(
          storage,
          rev1,
          { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 90_600, fundingLastValidBlockHeight: 2000 },
          PROGRAM_ID,
          t0 + 90_600,
        );
        assert.equal(pre.ok, true);
        assert.equal(pre.saved.revision, 2);
        const post = mergeDirectBurnerPostBroadcast(
          storage,
          { ...pre.saved, fundingSignature: "5LateFundingSig1111111111111111111111111111" },
          PROGRAM_ID,
          t0 + 90_650,
        );
        assert.equal(post.ok, true);
        assert.equal(post.saved.revision, 3);
        return { lamports: 0n, bufferOpen: false, ticketOpen: false };
      },
    });
    assert.equal(outcome.status, "updated_by_other_tab");
    assert.equal(outcome.replacement.pubkey, signerA.publicKey);
    assert.equal(outcome.replacement.revision, 3);
    assert.equal(outcome.replacement.fundingSignature, "5LateFundingSig1111111111111111111111111111");
    assert.equal(outcome.replacement.fundingLastValidBlockHeight, 2000);
    // Storage MUST still hold rev 3 with the signature intact (even though CLEAR_KEY(A) was written)!
    const storedAfter = loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 91_000);
    assert.ok(storedAfter);
    assert.equal(storedAfter.pubkey, signerA.publicKey);
    assert.equal(storedAfter.revision, 3);
    assert.equal(storedAfter.fundingSignature, "5LateFundingSig1111111111111111111111111111");
  }

  // Scenario B (pre-broadcast abort when Tab 2 cleared A or replaced A with B before Tab 1 approves):
  {
    const storage = makeMemoryStorage();
    const createdA = createDirectBurnerRecord(
      storage,
      {
        secretHex: "11".repeat(64),
        pubkey: signerA.publicKey,
        owner: signerA.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: signerA.publicKey,
        fundingSubmitted: false,
        fundingConfirmed: false,
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(createdA.ok, true);
    const revA = createdA.saved;

    const clearedA = await safelyClearEmptyDirectBurner({
      entry: revA,
      storage,
      programId: PROGRAM_ID,
      nowMs: t0 + 95_000,
      checkLive: async () => ({ lamports: 0n, bufferOpen: false, ticketOpen: false }),
    });
    assert.equal(clearedA.status, "cleared");

    // Case B1: Storage has CLEAR_KEY(A) -> Tab 1's pre-broadcast MUST fail closed (`cleared_by_other_tab`)!
    const abortEmpty = advanceDirectBurnerPreBroadcast(
      storage,
      revA,
      { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 96_000, fundingLastValidBlockHeight: 2050 },
      PROGRAM_ID,
      t0 + 96_000,
    );
    assert.equal(abortEmpty.ok, false);
    assert.equal(abortEmpty.reason, "cleared_by_other_tab");
    assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 96_000), null);

    // Case B2: Tab 2 starts session B -> Tab 1's pre-broadcast MUST fail closed and leave B untouched!
    const createdB = createDirectBurnerRecord(
      storage,
      {
        secretHex: "22".repeat(64),
        pubkey: signerB.publicKey,
        owner: signerA.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: signerB.publicKey,
        fundingSubmitted: false,
        fundingConfirmed: false,
        createdAtMs: t0 + 97_000,
      },
      PROGRAM_ID,
      t0 + 97_000,
    );
    assert.equal(createdB.ok, true);
    const abortReplaced = advanceDirectBurnerPreBroadcast(
      storage,
      revA,
      { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 98_000, fundingLastValidBlockHeight: 2060 },
      PROGRAM_ID,
      t0 + 98_000,
    );
    assert.equal(abortReplaced.ok, false);
    const casRm = removeDirectBurnerIfMatches(storage, revA, PROGRAM_ID, t0 + 99_000);
    assert.equal(casRm.removed, false);
    assert.equal(casRm.replacement?.pubkey, signerB.publicKey);
    assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 99_000)?.pubkey, signerB.publicKey);
  }

  // Scenario C: Different pubkey B created mid-RPC preserves B
  {
    const storage = makeMemoryStorage();
    const createdA = createDirectBurnerRecord(
      storage,
      {
        secretHex: "11".repeat(64),
        pubkey: signerA.publicKey,
        owner: signerA.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: signerA.publicKey,
        fundingSubmitted: false,
        fundingConfirmed: false,
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(createdA.ok, true);
    const entryA = createdA.saved;
    const resMid = await safelyClearEmptyDirectBurner({
      entry: entryA,
      storage,
      programId: PROGRAM_ID,
      checkLive: async () => {
        // Another tab creates session B mid-RPC
        storage.setItem(
          `audren_demo_direct_burner_v2_fund:${signerB.publicKey}`,
          JSON.stringify({
            secretHex: "22".repeat(64),
            pubkey: signerB.publicKey,
            owner: signerA.publicKey,
            cluster: "mainnet-beta",
            bufferAddress: signerB.publicKey,
            fundingSubmitted: true,
            fundingConfirmed: false,
            fundingSubmittedAtMs: t0 + 100_000,
            createdAtMs: t0 + 100_000,
            revision: 2,
          }),
        );
        return { lamports: 0n, bufferOpen: false, ticketOpen: false };
      },
      nowMs: t0 + 101_000,
    });
    assert.equal(resMid.status, "replaced_by_other_tab");
    assert.equal(resMid.replacement.pubkey, signerB.publicKey);
    assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 101_000)?.pubkey, signerB.publicKey);
  }

  // canAutoClearOnSync strictly requires confirmed + verified 0 + closed accounts
  assert.equal(canAutoClearOnSync({ fundingConfirmed: false }, { lamports: 0n, bufferOpen: false, ticketOpen: false }), false);
  assert.equal(canAutoClearOnSync({ fundingConfirmed: true }, { lamports: null, bufferOpen: false, ticketOpen: false }), false);
  assert.equal(canAutoClearOnSync({ fundingConfirmed: true }, { lamports: 0n, bufferOpen: true, ticketOpen: false }), false);
  assert.equal(canAutoClearOnSync({ fundingConfirmed: true }, { lamports: 0n, bufferOpen: false, ticketOpen: false }), true);
});

test("Direct Self-Pay: concurrent two-worker race (400 lost-reply trials) has 0/400 recovery losses without navigator.locks", async () => {
  // Uses a shared directory-backed atomic-file KV store (or native Web Storage) across TWO real OS Worker threads
  // synchronized at microsecond precision via SharedArrayBuffer + Atomics to prove disjoint-key write/read ordering has 0/400 losses!
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "audren-direct-race-"));
  try {
    const TRIALS = 400;
    const sab = new SharedArrayBuffer(16);
    const ctrl = new Int32Array(sab); // [0]=readyCount, [1]=goEpoch

    // Shared atomic per-key directory storage (each key is its own file with atomic rename — identical per-key linearizability to Web Storage SQLite, ZERO cross-key locking!)
    const workerCode = `
      import fs from "node:fs";
      import path from "node:path";
      import { parentPort, workerData } from "node:worker_threads";
      const mod = await import(workerData.modUrl);

      function makeSharedDirStorage(dir) {
        const keyToFile = (k) => path.join(dir, encodeURIComponent(k) + ".val");
        return {
          get length() {
            return fs.readdirSync(dir).filter((f) => f.endsWith(".val")).length;
          },
          key(i) {
            const files = fs.readdirSync(dir).filter((f) => f.endsWith(".val")).sort();
            const f = files[i];
            return f ? decodeURIComponent(f.slice(0, -4)) : null;
          },
          getItem(k) {
            try {
              return fs.readFileSync(keyToFile(k), "utf8");
            } catch {
              return null;
            }
          },
          setItem(k, v) {
            const dst = keyToFile(k);
            const tmp = dst + "." + workerData.role + "." + Math.random().toString(36).slice(2);
            fs.writeFileSync(tmp, String(v), "utf8");
            fs.renameSync(tmp, dst);
          },
          removeItem(k) {
            try {
              fs.unlinkSync(keyToFile(k));
            } catch {}
          },
        };
      }

      const storage = makeSharedDirStorage(workerData.tmpDir);
      const ctrl = new Int32Array(workerData.sab);

      parentPort.on("message", (msg) => {
        if (msg.type === "stop") process.exit(0);
        const { trial, snapshot, nowMs, programId, spinMs } = msg;
        Atomics.add(ctrl, 0, 1);
        Atomics.notify(ctrl, 0);
        // Spin/wait until main thread fires the exact barrier for this trial
        while (Atomics.load(ctrl, 1) < trial) {
          Atomics.wait(ctrl, 1, trial - 1, 5);
        }
        if (spinMs > 0) {
          const until = performance.now() + spinMs;
          while (performance.now() < until) {}
        }
        if (workerData.role === "funder") {
          const adv = mod.advanceDirectBurnerPreBroadcast(
            storage,
            snapshot,
            { fundingSubmitted: true, fundingSubmittedAtMs: nowMs, fundingLastValidBlockHeight: 2000 + trial },
            programId,
            nowMs,
          );
          // Lost reply: if adv.ok === true, funding tx is broadcast and NO onSignature reply arrives!
          parentPort.postMessage({ trial, sent: adv.ok });
        } else {
          const rm = mod.removeDirectBurnerIfMatches(storage, snapshot, programId, nowMs);
          parentPort.postMessage({ trial, removed: rm.removed });
        }
      });
    `;

    const makeWorker = (role) =>
      new Worker(workerCode, {
        eval: true,
        workerData: { role, tmpDir, sab, modUrl: DIRECT_RECOVERY_URL },
      });

    const funder = makeWorker("funder");
    const cleaner = makeWorker("cleaner");
    const waitMsg = (w) => new Promise((resolve) => w.once("message", resolve));

    const makeMainStorage = (dir) => {
      const keyToFile = (k) => path.join(dir, encodeURIComponent(k) + ".val");
      return {
        get length() {
          return fs.readdirSync(dir).filter((f) => f.endsWith(".val")).length;
        },
        key(i) {
          const files = fs.readdirSync(dir).filter((f) => f.endsWith(".val")).sort();
          const f = files[i];
          return f ? decodeURIComponent(f.slice(0, -4)) : null;
        },
        getItem(k) {
          try {
            return fs.readFileSync(keyToFile(k), "utf8");
          } catch {
            return null;
          }
        },
        setItem(k, v) {
          fs.writeFileSync(keyToFile(k), String(v), "utf8");
        },
        removeItem(k) {
          try {
            fs.unlinkSync(keyToFile(k));
          } catch {}
        },
      };
    };

    let sends = 0;
    let aborts = 0;
    let misses = 0;
    let bothClearedAndSent = 0;
    const t0 = 1_700_000_000_000;

    try {
      for (let trial = 1; trial <= TRIALS; trial++) {
        const trialDir = tmpDir;
        for (const f of fs.readdirSync(trialDir)) fs.unlinkSync(path.join(trialDir, f));
        const mainStorage = makeMainStorage(trialDir);
        const { signer } = generateEd25519Signer();
        const created = createDirectBurnerRecord(
          mainStorage,
          {
            secretHex: "aa".repeat(64),
            pubkey: signer.publicKey,
            owner: signer.publicKey,
            cluster: "mainnet-beta",
            bufferAddress: signer.publicKey,
            fundingSubmitted: false,
            fundingConfirmed: false,
            createdAtMs: t0,
          },
          PROGRAM_ID,
          t0,
        );
        assert.equal(created.ok, true);
        const snapshot = created.saved;

        Atomics.store(ctrl, 0, 0);
        const pF = waitMsg(funder);
        const pC = waitMsg(cleaner);
        // Sweep micro-jitter across both workers so both orderings and exact concurrent overlap collide head-on!
        const spinC = (trial % 20) * 0.02;
        const spinF = ((trial * 3) % 5) * 0.02;
        funder.postMessage({ trial, snapshot, nowMs: t0 + 90_500, programId: PROGRAM_ID, spinMs: spinF });
        cleaner.postMessage({ trial, snapshot, nowMs: t0 + 90_500, programId: PROGRAM_ID, spinMs: spinC });
        while (Atomics.load(ctrl, 0) < 2) {
          Atomics.wait(ctrl, 0, Atomics.load(ctrl, 0), 5);
        }
        Atomics.store(ctrl, 1, trial);
        Atomics.notify(ctrl, 1);

        const [resF, resC] = await Promise.all([pF, pC]);
        const restored = loadNormalizedDirectBurner(mainStorage, PROGRAM_ID, t0 + 91_000);
        if (resF.sent) {
          sends++;
          if (resC.removed) bothClearedAndSent++;
          if (!restored || restored.pubkey !== signer.publicKey || !restored.fundingSubmitted) {
            misses++;
          }
        } else {
          aborts++;
        }
      }
    } finally {
      funder.postMessage({ type: "stop" });
      cleaner.postMessage({ type: "stop" });
      await Promise.all([funder.terminate(), cleaner.terminate()]);
    }

    assert.equal(misses, 0, `Expected 0 recovery losses across ${TRIALS} concurrent trials (sends=${sends}, aborts=${aborts})`);
    assert.equal(bothClearedAndSent, 0, "Expected zero lost keys between broadcast and clear");
    assert.equal(sends + aborts, TRIALS);
    assert.ok(sends > 0, `Expected real sends to exercise concurrent overlap (sends=${sends}, aborts=${aborts})`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Direct Self-Pay: 0-SOL open 36 KB proof buffer gives actionable top-up guidance with exact pubkey", async () => {
  const { signer } = generateEd25519Signer();
  const fakeRpc = {
    async getAccountInfo() {
      return { lamports: 93_200_000n, owner: PROGRAM_ID, executable: false, data: new Uint8Array(0) };
    },
    async getBalance() {
      return 0n;
    },
  };
  await assert.rejects(
    () =>
      reclaimDirectBurnerOnChain({
        rpc: fakeRpc,
        burnerSigner: signer,
        dst: signer.publicKey,
        bufferAddress: signer.publicKey,
        programId: PROGRAM_ID,
      }),
    (err) => {
      assert.ok(err instanceof Error);
      assert.ok(err.message.includes(signer.publicKey));
      assert.ok(err.message.includes("0.001 SOL"));
      assert.ok(err.message.includes("Recover SOL & close buffer"));
      return true;
    },
  );
});

test("Withdrawal SSOT: quote-drift between preview & click requires human-readable reconfirmation (blocks silent payout drop)", async () => {
  const notes = [makeNote(T22_MINT, 100_000_000n, 0), makeNote(T22_MINT, 20_000_000n, 1)];
  const targetAmt = 99_985_414n;

  // Step 1: Preview resolves 0x0B Full Exit at exitFee = 14_586 (1 hop, recipientNet = 94_986_143)
  const preview = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt,
    notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: op === "exit" ? 14_586n : 29_844n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: `q-preview-${op}`,
      ataRentLam: 0n,
    }),
  });
  assert.equal(preview.route, "full_exit");
  assert.equal(preview.feeAmt, 14_586n);
  assert.equal(preview.recipientNet, 94_986_143n);
  assert.equal(preview.transferFeeHops, 1);

  // Control: unchanged price on click proceeds immediately on 1 click!
  const unchangedClick = verifyWithdrawalExecutionPlan({
    previewPlan: preview,
    freshPlan: preview,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(unchangedClick.status, "proceed");

  // Step 2: 61s later, exit quote rises by 1 atomic unit (14_586 -> 14_587).
  // Fresh click plan shifts to 0x0A Escrow (2 hops, fee 29_844, recipientNet 90_236_835 — 4.749308 fewer tokens!).
  const driftedFresh = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt,
    notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: op === "exit" ? 14_587n : 29_844n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: `q-drifted-${op}`,
      ataRentLam: 0n,
    }),
  });
  assert.equal(driftedFresh.route, "one_way_escrow_payout");
  assert.equal(driftedFresh.feeAmt, 29_844n);
  assert.equal(driftedFresh.recipientNet, 90_236_835n);
  assert.equal(driftedFresh.transferFeeHops, 2);

  // Drift detector MUST block silent execution and format human-readable amounts pointing to preview below!
  const drift = checkWithdrawalQuoteDrift(preview, driftedFresh, { decimals: 6, symbol: "T22" });
  assert.equal(drift.ok, false);
  assert.ok(drift.changes.length >= 4);

  const firstClick = verifyWithdrawalExecutionPlan({
    previewPlan: preview,
    freshPlan: driftedFresh,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(firstClick.status, "reconfirm");
  assert.equal(firstClick.freshPlan.recipientNet, 90_236_835n);
  assert.ok(firstClick.reason.includes("0.014586 T22 → 0.029844 T22"));
  assert.ok(firstClick.reason.includes("94.986143 T22 → 90.236835 T22"));
  assert.ok(firstClick.reason.includes("preview below"));
  assert.ok(!firstClick.reason.includes("preview above"));

  // Step 3: After UI updates preview to `firstClick.freshPlan`, user's second click proceeds cleanly!
  const secondClick = verifyWithdrawalExecutionPlan({
    previewPlan: firstClick.freshPlan,
    freshPlan: driftedFresh,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(secondClick.status, "proceed");

  // Also: clicking Withdraw in gateway mode before preview has resolved requires 1 confirmation!
  const blindClick = verifyWithdrawalExecutionPlan({
    previewPlan: null,
    freshPlan: preview,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(blindClick.status, "reconfirm");
  assert.ok(blindClick.reason.includes("below"));

  // Quote reuse freshness window: avoids spurious 2nd click on tiny live USDC ticks while still re-quoting before expiry!
  const tQuote = 1_700_000_000_000;
  const timedPreview = {
    ...preview,
    quote: { ...preview.quote, quotedAtMs: tQuote, expiresAtMs: tQuote + 60_000 },
  };
  assert.equal(isWithdrawalQuoteReusable(timedPreview, tQuote + 16_000), true); // 44s left >= 15s margin
  assert.equal(isWithdrawalQuoteReusable(timedPreview, tQuote + 44_999), true); // >15s left
  assert.equal(isWithdrawalQuoteReusable(timedPreview, tQuote + 45_001), false); // <15s margin -> re-quote!
  assert.equal(isWithdrawalQuoteReusable(timedPreview, tQuote + 61_000), false); // expired -> re-quote!
  // Guard against misconfigured remote clock returning far-future expiresAtMs: cap at 55s client age
  const skewedClock = {
    ...preview,
    quote: { ...preview.quote, quotedAtMs: tQuote, expiresAtMs: tQuote + 86_400_000 },
  };
  assert.equal(isWithdrawalQuoteReusable(skewedClock, tQuote + 56_000), false);

  // Full precision drift fallback: 1-lamport SOL fee change MUST display full 9 decimals (never "0.000247 SOL → 0.000247 SOL"!)
  const solBefore = await resolveWithdrawalPlan({
    mint: WSOL_MINT,
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 247_425n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: "q-sol-1",
      ataRentLam: 0n,
    }),
  });
  const solAfter = await resolveWithdrawalPlan({
    mint: WSOL_MINT,
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 247_426n,
      feeAta: "FeeAta1111111111111111111111111111111111111",
      quoteId: "q-sol-2",
      ataRentLam: 0n,
    }),
  });
  const solDrift = verifyWithdrawalExecutionPlan({
    previewPlan: solBefore,
    freshPlan: solAfter,
    isDirect: false,
    format: { decimals: 9, symbol: "SOL" },
  });
  assert.equal(solDrift.status, "reconfirm");
  assert.ok(solDrift.reason.includes("0.000247425 SOL → 0.000247426 SOL"), solDrift.reason);
  assert.ok(solDrift.reason.includes("0.999752575 SOL → 0.999752574 SOL"), solDrift.reason);
});

test("Direct Self-Pay: stale tab empty-check reads fresh ticketAddress from storage & resists shifting enumeration", async () => {
  const { signer } = generateEd25519Signer();
  const t0 = 1_700_000_000_000;
  const storage = makeMemoryStorage();
  const created = createDirectBurnerRecord(
    storage,
    {
      secretHex: "cc".repeat(64),
      pubkey: signer.publicKey,
      owner: signer.publicKey,
      cluster: "mainnet-beta",
      bufferAddress: signer.publicKey,
      fundingSubmitted: false,
      fundingConfirmed: false,
      createdAtMs: t0,
    },
    PROGRAM_ID,
    t0,
  );
  assert.equal(created.ok, true);
  const pre = advanceDirectBurnerPreBroadcast(
    storage,
    created.saved,
    { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 1_000, fundingLastValidBlockHeight: 3000 },
    PROGRAM_ID,
    t0 + 1_000,
  );
  assert.equal(pre.ok, true);
  // Tab 2 holds stale React state (confirmed, NO ticketAddress yet)
  const staleTab2Entry = { ...pre.saved, fundingConfirmed: true };
  // Tab 1 mints a verification ticket and saves ticketAddress into storage!
  const withTicket = mergeDirectBurnerPostBroadcast(
    storage,
    { ...staleTab2Entry, ticketAddress: "TicketPda1111111111111111111111111111111111" },
    PROGRAM_ID,
    t0 + 2_000,
  );
  assert.equal(withTicket.ok, true);

  let inspectedTicket = null;
  const outcome = await safelyClearEmptyDirectBurner({
    entry: staleTab2Entry,
    storage,
    programId: PROGRAM_ID,
    nowMs: t0 + 3_000,
    checkLive: async (snapshot) => {
      inspectedTicket = snapshot.ticketAddress ?? null;
      return {
        lamports: 0n,
        bufferOpen: false,
        ticketOpen: inspectedTicket === "TicketPda1111111111111111111111111111111111",
      };
    },
  });
  assert.equal(inspectedTicket, "TicketPda1111111111111111111111111111111111");
  assert.equal(outcome.status, "still_has_funds");
  assert.equal(outcome.ticketOpen, true);
  assert.equal(outcome.snapshot.ticketAddress, "TicketPda1111111111111111111111111111111111");
  assert.equal(outcome.snapshot.revision, withTicket.saved.revision);
  assert.ok(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 3_000));
});

test("Withdrawal SSOT: quote reuse blocks stale pause, spent/incoming notes, and Token-2022 transfer-fee changes", async () => {
  const t0 = 1_700_000_000_000;
  const gwUrl = "https://gateway.audren.xyz";
  const dst = "11111111111111111111111111111111";
  const quoteFetcher = async (op) => ({
    operation: op,
    feeAmt: op === "exit" ? 13_856n : 28_351n,
    feeAta: "FeeAta1111111111111111111111111111111111111",
    quoteId: `q-${op}`,
    ataRentLam: 0n,
    quotedAtMs: t0,
    expiresAtMs: t0 + 60_000,
  });

  // Preview on open pool with single 100 USDC note requesting partial 40 USDC (0x0A escrow)
  const initialNotes = [makeNote(USDC_MINT, 100_000_000n, 0)];
  const previewPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    notes: initialNotes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  assert.equal(previewPlan.route, "one_way_escrow_payout");

  const baseCtx = {
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    dstOwner: dst,
    gatewayUrl: gwUrl,
    dstAtaMissing: false,
    escrowAtaMissing: false,
    notesKey: formatWithdrawalNotesKey(initialNotes),
    poolPauseState: PAUSE_STATE.OPEN,
    transferFeeKey: formatTransferFeeKey({}),
  };
  const previewRecord = { ...baseCtx, plan: previewPlan };

  // 0. Unchanged fresh state within 16s -> REUSABLE in 1 click!
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: baseCtx, isDirect: false, nowMs: t0 + 16_000 }),
    true,
  );

  // 1. Soft Pause flips on-chain before click -> MUST NOT reuse; fresh resolve -> blocked!
  const softCtx = { ...baseCtx, poolPauseState: PAUSE_STATE.SOFT };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: softCtx, isDirect: false, nowMs: t0 + 16_000 }),
    false,
  );
  const softFresh = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    notes: initialNotes,
    poolPauseState: PAUSE_STATE.SOFT,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan, freshPlan: softFresh, isDirect: false }).status,
    "blocked",
  );

  // 2. Hard Freeze flips on-chain before click -> MUST NOT reuse; fresh resolve -> blocked!
  const hardCtx = { ...baseCtx, poolPauseState: PAUSE_STATE.HARD_FREEZE };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: hardCtx, isDirect: false, nowMs: t0 + 16_000 }),
    false,
  );
  const hardFresh = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    notes: initialNotes,
    poolPauseState: PAUSE_STATE.HARD_FREEZE,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan, freshPlan: hardFresh, isDirect: false }).status,
    "blocked",
  );

  // 3. Incoming exact-match note (40.013856 USDC) lands before click -> MUST NOT reuse; fresh resolve -> reconfirm (cheaper 0x0B)!
  const notesWithIncoming = [...initialNotes, makeNote(USDC_MINT, 40_013_856n, 5)];
  const incomingCtx = { ...baseCtx, notesKey: formatWithdrawalNotesKey(notesWithIncoming) };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: incomingCtx, isDirect: false, nowMs: t0 + 16_000 }),
    false,
  );
  const incomingFresh = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    notes: notesWithIncoming,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  assert.equal(incomingFresh.route, "full_exit");
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan, freshPlan: incomingFresh, isDirect: false }).status,
    "reconfirm",
  );

  // 4. Previously selected note (leaf 0) spent while identical-amount replacement note (leaf 7) remains -> MUST NOT reuse; reconfirm!
  const replacementNotes = [makeNote(USDC_MINT, 100_000_000n, 7)];
  const spentCtx = { ...baseCtx, notesKey: formatWithdrawalNotesKey(replacementNotes) };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: spentCtx, isDirect: false, nowMs: t0 + 16_000 }),
    false,
  );
  const spentFresh = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    notes: replacementNotes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  const spentCheck = verifyWithdrawalExecutionPlan({ previewPlan, freshPlan: spentFresh, isDirect: false });
  assert.equal(spentCheck.status, "reconfirm");
  assert.ok(spentCheck.reason.includes("selected shielded notes changed"));

  // 5. Token-2022 transfer fee changes on-chain (5% -> 10%) -> MUST NOT reuse; reconfirm!
  const t22Notes = [makeNote(T22_MINT, 100_000_000n, 0)];
  const t22Preview = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt: 40_000_000n,
    notes: t22Notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: quoteFetcher,
  });
  const t22CtxBefore = {
    ...baseCtx,
    mint: T22_MINT,
    notesKey: formatWithdrawalNotesKey(t22Notes),
    transferFeeKey: formatTransferFeeKey({ hasTransferFee: true, transferFeeBps: 500, transferFeeMax: 100_000_000_000n }),
  };
  const t22CtxAfter = {
    ...t22CtxBefore,
    transferFeeKey: formatTransferFeeKey({ hasTransferFee: true, transferFeeBps: 1000, transferFeeMax: 100_000_000_000n }),
  };
  assert.equal(
    canReuseWithdrawalPreview({
      preview: { ...t22CtxBefore, plan: t22Preview },
      fresh: t22CtxAfter,
      isDirect: false,
      nowMs: t0 + 16_000,
    }),
    false,
  );
  const t22Fresh = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt: 40_000_000n,
    notes: t22Notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 1000,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: quoteFetcher,
  });
  assert.equal(
    verifyWithdrawalExecutionPlan({
      previewPlan: t22Preview,
      freshPlan: t22Fresh,
      isDirect: false,
      format: { decimals: 6, symbol: "T22" },
    }).status,
    "reconfirm",
  );
});

test("Withdrawal SSOT: 100% preview-to-execution parity across all 20+ USDC, Token-2022, SOL, multi-note & pause cases", async () => {
  const makeQuoteFetcher = (fees) => {
    const calls = [];
    const fetchQuote = async (op) => {
      calls.push(op);
      const feeAmt = fees[op];
      return {
        operation: op,
        feeAmt,
        feeAta: "FeeAta1111111111111111111111111111111111111",
        quoteId: `q-${op}-${calls.length}`,
        ataRentLam: op === "swap" ? (fees.swapRent ?? 0n) : (fees.exitRent ?? 0n),
      };
    };
    return { fetchQuote, calls };
  };

  // 1. T22 5% note = 100, request = 99.920749 (100 - swapFee 79_251, exitFee 14_586)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 14_586n, swap: 79_251n });
    const res = await resolveWithdrawalPlan({
      mint: T22_MINT,
      targetAmt: 99_920_749n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000_000n,
      fetchQuote,
    });
    assert.equal(res.route, "one_way_escrow_payout");
    assert.equal(res.quote?.operation, "swap");
    assert.equal(res.feeAmt, 79_251n);
    assert.equal(res.privateChange, 0n);
    assert.equal(res.transferFeeHops, 2);
    assert.equal(res.recipientNet, 90_178_475n);
  }

  // 2. USDC note = 100, request = 99.986144 (100 - exitFee 13_856)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 99_986_144n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.quote?.operation, "exit");
    assert.equal(res.feeAmt, 13_856n);
    assert.equal(res.pubOut, 99_986_144n);
    assert.equal(res.privateChange, 0n);
  }

  // 3. SOL note = 1, request = 0.999752575 (1 - exitFee) & 0.999493743 (1 - swapFee)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 247_425n, swap: 506_257n });
    const resExit = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 999_752_575n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(resExit.route, "full_exit");
    assert.equal(resExit.feeAmt, 247_425n);

    const resZeroEscrow = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 999_493_743n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(resZeroEscrow.route, "one_way_escrow_payout");
    assert.equal(resZeroEscrow.feeAmt, 506_257n);
    assert.equal(resZeroEscrow.privateChange, 0n);
  }

  // 4. Multi-note exact exits: [100, 20], [60, 40, 20], [60, 40, 101], [60, 40, 150] in Open & Soft Pause
  for (const noteAmounts of [
    [100_000_000n, 20_000_000n],
    [60_000_000n, 40_000_000n, 20_000_000n],
    [60_000_000n, 40_000_000n, 101_000_000n],
    [60_000_000n, 40_000_000n, 150_000_000n],
  ]) {
    for (const pauseState of [PAUSE_STATE.OPEN, PAUSE_STATE.SOFT]) {
      const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
      const res = await resolveWithdrawalPlan({
        mint: USDC_MINT,
        targetAmt: 99_986_144n,
        notes: noteAmounts.map((a, idx) => makeNote(USDC_MINT, a, idx)),
        poolPauseState: pauseState,
        isDirect: false,
        fetchQuote,
      });
      assert.equal(res.route, "full_exit");
      assert.equal(res.quote?.operation, "exit");
      assert.equal(res.feeAmt, 13_856n);
      assert.equal(res.selectedTotal, 100_000_000n);
      assert.equal(res.pubOut, 99_986_144n);
    }
  }

  // 5. Blank Full Note / typed 0.01 on [0.01, 100]
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 10_000n,
      notes: [makeNote(USDC_MINT, 10_000n, 0), makeNote(USDC_MINT, 100_000_000n, 1)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "one_way_escrow_payout");
    assert.equal(res.quote?.operation, "swap");
    assert.equal(res.targetAmt, 10_000n);
    assert.equal(res.feeAmt, 28_351n);
    assert.equal(res.privateChange, 100_000_000n - 10_000n - 28_351n);
  }

  // 6. Soft Pause & Hard Freeze enforcement
  {
    const { fetchQuote, calls } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const blockedPartial = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 40_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.SOFT,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(blockedPartial.route, "blocked");

    const callsBeforeHard = calls.length;
    const blockedHard = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 100_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.HARD_FREEZE,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(blockedHard.route, "blocked");
    assert.equal(calls.length, callsBeforeHard);
  }

  // 7. Direct Self-Pay Token-2022: 1 hop on Full Exit (95.0), 2 hops on Partial Escrow (40 -> 36.1)
  {
    const fullDirect = await resolveWithdrawalPlan({
      mint: T22_MINT,
      targetAmt: 100_000_000n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: true,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000_000n,
    });
    assert.equal(fullDirect.route, "full_exit");
    assert.equal(fullDirect.transferFeeHops, 1);
    assert.equal(fullDirect.recipientNet, 95_000_000n);

    const partialDirect = await resolveWithdrawalPlan({
      mint: T22_MINT,
      targetAmt: 40_000_000n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: true,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000_000n,
    });
    assert.equal(partialDirect.route, "one_way_escrow_payout");
    assert.equal(partialDirect.transferFeeHops, 2);
    assert.equal(partialDirect.recipientNet, 36_100_000n);
    assert.equal(partialDirect.privateChange, 60_000_000n);
  }
});

function buildVerifiedGmaWithDeposits(entries) {
  const z0 = zeroDigestAt(0);
  const cmTree = new CommitmentTree();
  const imt = new IndexedNullifierTree();
  const lp = new Uint8Array(PAGE_LEN);
  lp.set(new TextEncoder().encode("AUDRLEDG"), 0);
  const ldv = new DataView(lp.buffer);
  let pos = PAGE_HDR_LEN;
  for (const e of entries) {
    cmTree.appendBundle(e.commitment, z0, z0);
    ldv.setUint16(pos, 54, true);
    lp[pos + 2] = 1; // deposit record kind
    lp.set(digestToBytes(e.commitment), pos + 3);
    lp.set(e.memo, pos + 35);
    pos += 56;
  }
  ldv.setUint32(12, pos, true);
  const pool = new Uint8Array(POOL_LEN);
  pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
  const pdv = new DataView(pool.buffer);
  pdv.setBigUint64(POOL_OFF.NEXT_BUNDLE, BigInt(entries.length), true);
  pool.set(cmTree.rootBytes(), POOL_OFF.CM_ROOT);
  pool.set(imt.root(), POOL_OFF.NF_ROOT);
  return GmaLedgerState.fromPagesVerified(pool, [lp], [null]);
}

function buildUsdcCardRentSweepDeposit(wallet, cardNonce, cardMint, rentLamports, closeCard = true) {
  const cnb = new Uint8Array(8);
  new DataView(cnb.buffer).setBigUint64(0, BigInt(cardNonce), true);
  const recClose = sha256Slices(utf8(DOM.REC_CLOSE), wallet.masterSeed, cnb);
  const recSweep = sha256Slices(utf8(DOM.REC_SWEEP), recClose);
  const mintBytes = base58Decode(cardMint);
  const rsalt = new Uint8Array(33);
  rsalt.set(mintBytes, 0);
  rsalt[32] = closeCard ? 1 : 0;
  const padR = sha256Slices(utf8(DOM.REC_PAD_R), recSweep, rsalt);
  const pdv = new DataView(padR.buffer, padR.byteOffset, padR.byteLength);
  const wsolAsset = deriveAssetIdKb(WSOL_MINT);
  const eph = deriveKb8(DOM.REC_EPH_R, recSweep, rsalt);
  const bl4 = deriveKb4(DOM.REC_BL_R, recSweep, rsalt);
  const st = spongeHash2(DOM_STEALTH, wallet.view.spendPk, eph);
  const commitment = computeNoteCmKb(st, wsolAsset, rentLamports, bl4);
  const memo = new Uint8Array(21);
  memo.set(padR.subarray(0, 3), 0);
  const mdv = new DataView(memo.buffer);
  mdv.setBigUint64(11, rentLamports ^ pdv.getBigUint64(3, true), true);
  mdv.setUint16(19, (wsolAsset[0] & 0xffff) ^ pdv.getUint16(11, true), true);
  return { commitment, memo };
}

test("Withdrawal refresh: real mixed-wallet recovery filters by mint, preserves card rent sweeps, and never duplicates SOL", async () => {
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x52));
  const wsolAsset = deriveAssetIdKb(WSOL_MINT);
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const allMints = [WSOL_MINT, USDC_MINT];
  const classicSplMints = [WSOL_MINT, USDC_MINT];
  const tNow = 1_700_000_000_000;
  const dstOwner = "DestOwner11111111111111111111111111111111111";

  // Scenario A: Older 2 SOL note + 100 USDC note, withdraw USDC with BLANK amount
  {
    const dSol = encodeDepositMemo(alice.view.selfSs, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, wsolAsset, 2_000_000_000n);
    const dUsdc = encodeDepositMemo(alice.view.selfSs, new Uint8Array([2, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, usdcAsset, 100_000_000n);
    const gma = buildVerifiedGmaWithDeposits([dSol, dUsdc]);

    const initialRec = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    assert.equal(initialRec.unspent.length, 2, "real SDK recovers both SOL and USDC");
    const previewUsdcNotes = filterNotesByMint(initialRec.unspent, USDC_MINT);
    assert.equal(previewUsdcNotes.length, 1);
    assert.equal(previewUsdcNotes[0].amount, 100_000_000n);

    const previewTarget = previewUsdcNotes[0].amount;
    const previewPlan = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: previewTarget,
      notes: initialRec.unspent,
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote: async (op) => ({
        operation: op,
        feeAmt: 13_856n,
        feeAta: "FeeAta1111111111111111111111111111111111111",
        quoteId: `q-${op}`,
        ataRentLam: 0n,
        quotedAtMs: tNow,
        expiresAtMs: tNow + 60_000,
      }),
    });
    assert.equal(previewPlan.route, "full_exit");
    assert.equal(previewPlan.recipientNet, 99_986_144n);

    const previewRec = {
      mint: USDC_MINT,
      targetAmt: previewTarget,
      dstOwner,
      gatewayUrl: "https://gateway.audren.xyz",
      dstAtaMissing: false,
      escrowAtaMissing: false,
      notesKey: formatWithdrawalNotesKey(previewUsdcNotes),
      poolPauseState: PAUSE_STATE.OPEN,
      transferFeeKey: formatTransferFeeKey({}),
      plan: previewPlan,
    };

    // Click refresh recovers full mint set and filters strictly to USDC_MINT
    const freshRec = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    const freshUsdcNotes = filterNotesByMint(freshRec.unspent, USDC_MINT);
    assert.equal(freshUsdcNotes.length, 1);
    assert.equal(freshUsdcNotes[0].amount, 100_000_000n, "MUST select 100 USDC, NEVER the older 2 SOL note!");
    const freshTarget = freshUsdcNotes[0].amount;
    const freshCtx = {
      ...previewRec,
      targetAmt: freshTarget,
      notesKey: formatWithdrawalNotesKey(freshUsdcNotes),
    };
    assert.equal(
      canReuseWithdrawalPreview({ preview: previewRec, fresh: freshCtx, isDirect: false, nowMs: tNow + 5_000 }),
      true,
      "unchanged mixed wallet reuses displayed USDC preview quote cleanly",
    );
    // Direct Self-Pay also resolves cleanly to full_exit of 100 USDC (never blocked by 2 SOL!)
    const directPlan = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: freshTarget,
      notes: freshUsdcNotes,
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: true,
    });
    assert.equal(directPlan.route, "full_exit");
    assert.equal(directPlan.recipientNet, 100_000_000n);
    // Replacing liveSync.notes with freshRec.unspent keeps SOL balance at exactly 2 SOL (zero duplication!)
    assert.equal(filterNotesByMint(freshRec.unspent, WSOL_MINT).length, 1);
    assert.equal(filterNotesByMint(freshRec.unspent, WSOL_MINT)[0].amount, 2_000_000_000n);
  }

  // Scenario B: Older 0.05 SOL (50_000_000n) + 100 USDC (100_000_000n), withdraw USDC blank amount -> 100 USDC, NOT 50 USDC!
  {
    const dSol = encodeDepositMemo(alice.view.selfSs, new Uint8Array([3, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, wsolAsset, 50_000_000n);
    const dUsdc = encodeDepositMemo(alice.view.selfSs, new Uint8Array([4, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, usdcAsset, 100_000_000n);
    const gma = buildVerifiedGmaWithDeposits([dSol, dUsdc]);
    const freshRec = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    const freshUsdcNotes = filterNotesByMint(freshRec.unspent, USDC_MINT);
    assert.equal(freshUsdcNotes.length, 1);
    assert.equal(freshUsdcNotes[0].amount, 100_000_000n);
  }

  // Scenario C: 100 USDC + 2 SOL, withdraw 40 USDC -> notesKey matches & quote reuses cleanly
  {
    const dUsdc = encodeDepositMemo(alice.view.selfSs, new Uint8Array([5, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, usdcAsset, 100_000_000n);
    const dSol = encodeDepositMemo(alice.view.selfSs, new Uint8Array([6, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, wsolAsset, 2_000_000_000n);
    const gma = buildVerifiedGmaWithDeposits([dUsdc, dSol]);
    const rec1 = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    const rec2 = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    assert.equal(
      formatWithdrawalNotesKey(filterNotesByMint(rec1.unspent, USDC_MINT)),
      formatWithdrawalNotesKey(filterNotesByMint(rec2.unspent, USDC_MINT)),
    );
  }

  // Scenario D: Wallet whose ONLY SOL is rent swept from a USDC Spending Card -> full classicSplMints recovers it!
  {
    const cardRentDep = buildUsdcCardRentSweepDeposit(alice, 0, USDC_MINT, 2_039_280n, true);
    const gma = buildVerifiedGmaWithDeposits([cardRentDep]);
    // Regression check: passing only [WSOL_MINT] misses the USDC-card rent sweep note
    const narrowRec = alice.recoverAllFromGma(gma, [WSOL_MINT], 16, 0, [WSOL_MINT]);
    assert.equal(filterNotesByMint(narrowRec.unspent, WSOL_MINT).length, 0);
    // Passing full recoveryMints & recoveryClassicSplMints recovers the exact swept SOL rent note!
    const fullRec = alice.recoverAllFromGma(gma, allMints, 16, 0, classicSplMints);
    const solNotes = filterNotesByMint(fullRec.unspent, WSOL_MINT);
    assert.equal(solNotes.length, 1);
    assert.equal(solNotes[0].amount, 2_039_280n);
  }
});

test("Withdrawal quote drift: capped Token-2022 5% -> 10% rate change and unknown epoch both fail closed", async () => {
  const tNow = 1_700_000_000_000;
  const notes = [makeNote(T22_MINT, 100_000_000n, 0)];
  const quote = {
    operation: "exit",
    feeAmt: 10_000n,
    feeAta: "FeeAta1111111111111111111111111111111111111",
    quoteId: "q-cap-1",
    ataRentLam: 0n,
    quotedAtMs: tNow,
    expiresAtMs: tNow + 60_000,
  };

  // Both 5% and 10% of 99.99 exceed the 1.00 max fee cap, so recipientNet is IDENTICAL (98.99 T22)!
  const preview5 = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt: 100_000_000n,
    notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 1_000_000n,
    fetchQuote: async () => quote,
  });
  const fresh10 = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt: 100_000_000n,
    notes,
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 1000,
    transferFeeMax: 1_000_000n,
    fetchQuote: async () => quote,
  });
  assert.equal(preview5.recipientNet, 98_990_000n);
  assert.equal(fresh10.recipientNet, 98_990_000n, "capped payout is numerically identical");
  assert.equal(preview5.transferFeeHops, fresh10.transferFeeHops);

  // Even with identical capped recipientNet, transferFeeKey changed -> preview reuse MUST be rejected AND execution MUST reconfirm!
  const ctx5 = {
    mint: T22_MINT,
    targetAmt: 100_000_000n,
    dstOwner: "Dest111111111111111111111111111111111111111",
    gatewayUrl: "https://gateway.audren.xyz",
    dstAtaMissing: false,
    escrowAtaMissing: false,
    notesKey: formatWithdrawalNotesKey(notes),
    poolPauseState: PAUSE_STATE.OPEN,
    transferFeeKey: preview5.transferFeeKey,
  };
  assert.equal(
    canReuseWithdrawalPreview({
      preview: { ...ctx5, plan: preview5 },
      fresh: { ...ctx5, transferFeeKey: fresh10.transferFeeKey },
      isDirect: false,
      nowMs: tNow + 5_000,
    }),
    false,
  );
  const check = verifyWithdrawalExecutionPlan({
    previewPlan: preview5,
    freshPlan: fresh10,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(check.status, "reconfirm", "capped 5% -> 10% config change MUST force reconfirm, NEVER proceed!");
  assert.ok(check.reason.includes("Token-2022 transfer fee config changed"), check.reason);
  assert.ok(check.reason.includes("5.00%"), check.reason);
  assert.ok(check.reason.includes("10.00%"), check.reason);

  // Direct Self-Pay also requires reconfirm on capped rate drift
  const directCheck = verifyWithdrawalExecutionPlan({
    previewPlan: preview5,
    freshPlan: fresh10,
    isDirect: true,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(directCheck.status, "reconfirm");

  // Direct Self-Pay MUST ALSO require reconfirm when clicking Withdraw on a Token-2022 transfer-fee mint
  // while the live preview is still loading or failed (`previewPlan: null`) — NEVER silently proceed!
  const directUnloadedT22 = verifyWithdrawalExecutionPlan({
    previewPlan: null,
    freshPlan: fresh10,
    isDirect: true,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(directUnloadedT22.status, "reconfirm");
  assert.ok(directUnloadedT22.reason.includes("Live Token-2022 transfer fee just loaded"), directUnloadedT22.reason);
  // Second click once preview displays `fresh10` proceeds cleanly in Direct Self-Pay
  const directSecondClick = verifyWithdrawalExecutionPlan({
    previewPlan: directUnloadedT22.freshPlan,
    freshPlan: fresh10,
    isDirect: true,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(directSecondClick.status, "proceed");

  // Control: non-transfer-fee mints (SOL, wallet-discovered USDC with transferFeeMax=0n, and fee-free Token-2022)
  // canonicalize to "0:0:" and MUST proceed on 1 click in Direct Self-Pay even with previewPlan: null!
  assert.equal(formatTransferFeeKey({ hasTransferFee: false, transferFeeBps: 0, transferFeeMax: 0n }), "0:0:");
  const directSolPlan = await resolveWithdrawalPlan({
    mint: WSOL_MINT,
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: true,
  });
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan: null, freshPlan: directSolPlan, isDirect: true }).status,
    "proceed",
  );
  const directDiscoveredUsdcPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 100_000_000n,
    notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: true,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
  });
  assert.equal(directDiscoveredUsdcPlan.transferFeeKey, "0:0:");
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan: null, freshPlan: directDiscoveredUsdcPlan, isDirect: true }).status,
    "proceed",
    "wallet-discovered USDC (transferFeeMax: 0n) must NEVER fire false Token-2022 reconfirm!",
  );
  const directFeeFreeT22Plan = await resolveWithdrawalPlan({
    mint: T22_MINT,
    targetAmt: 100_000_000n,
    notes: [makeNote(T22_MINT, 100_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: true,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
  });
  assert.equal(directFeeFreeT22Plan.transferFeeKey, "0:0:");
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan: null, freshPlan: directFeeFreeT22Plan, isDirect: true }).status,
    "proceed",
    "fee-free Token-2022 (hasTransferFee: false, transferFeeMax: 0n) must NEVER fire false Token-2022 reconfirm!",
  );

  // Legacy v1 + v2 funded record coexistence: removing matching funded snapshot MUST remove BOTH v2 and legacy v1!
  {
    const { signer: legSigner } = generateEd25519Signer();
    const legStorage = makeMemoryStorage();
    const t0 = 1_700_000_000_000;
    const created = createDirectBurnerRecord(
      legStorage,
      {
        secretHex: "dd".repeat(64),
        pubkey: legSigner.publicKey,
        owner: legSigner.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: legSigner.publicKey,
        fundingSubmitted: false,
        fundingConfirmed: false,
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(created.ok, true);
    const funded = advanceDirectBurnerPreBroadcast(
      legStorage,
      created.saved,
      { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 10 },
      PROGRAM_ID,
      t0 + 10,
    );
    assert.equal(funded.ok, true);
    // Simulate identical legacy v1 key coexisting with funded v2 record
    legStorage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(funded.saved));
    const rem = removeDirectBurnerIfMatches(legStorage, funded.saved, PROGRAM_ID, t0 + 20);
    assert.equal(rem.removed, true);
    assert.equal(rem.replacement, null);
    assert.equal(legStorage.getItem(DIRECT_BURNER_STORAGE_KEY), null, "matching legacy v1 key MUST be removed!");
    assert.equal(loadNormalizedDirectBurner(legStorage, PROGRAM_ID, t0 + 20), null);
  }

  // Unknown epoch key MUST NEVER allow preview quote reuse even if both preview and fresh saw unknown epoch!
  const unknownKey = formatTransferFeeKey({
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 1_000_000n,
    transferFeeEpochUnknown: true,
  });
  assert.ok(unknownKey.endsWith(":epoch-unknown"));
  assert.equal(
    canReuseWithdrawalPreview({
      preview: { ...ctx5, transferFeeKey: unknownKey, plan: preview5 },
      fresh: { ...ctx5, transferFeeKey: unknownKey },
      isDirect: false,
      nowMs: tNow + 5_000,
    }),
    false,
    "unknown epoch fee MUST fail closed on preview reuse",
  );
});

test("defaultFullExitTarget exits 1-2 notes in one atomic proof and selects top 2 on 3+ note vaults", async () => {
  const makeLocalFetcher = (fees) => async (op) => ({
    operation: op,
    feeAmt: fees[op],
    feeAta: PROGRAM_ID,
    quoteId: `q-${op}`,
    ataRentLam: 0n,
    expiresAtMs: Date.now() + 60_000,
    quotedAtMs: Date.now(),
  });
  assert.equal(defaultFullExitTarget([]), null);
  assert.equal(defaultFullExitTarget([makeNote(WSOL_MINT, 0n, 0)]), null);

  // 1 note -> exact single note
  const one = [makeNote(WSOL_MINT, 5_000_000n, 0)];
  assert.equal(defaultFullExitTarget(one), 5_000_000n);

  // 2 notes -> combines BOTH notes (0.005 + 0.00908 = 0.01408 SOL) into one atomic 0x0B Full Exit!
  const two = [makeNote(WSOL_MINT, 5_000_000n, 0), makeNote(WSOL_MINT, 9_080_000n, 1)];
  const targetTwo = defaultFullExitTarget(two);
  assert.equal(targetTwo, 14_080_000n);
  {
    const fetchQuote = makeLocalFetcher({ exit: 247_425n, swap: 506_257n });
    const res = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: targetTwo,
      notes: two,
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.plan.selection.ok, true);
    assert.equal(res.plan.selection.selected.length, 2);
    assert.equal(res.selectedTotal, 14_080_000n);
    assert.equal(res.feeAmt, 247_425n);
    assert.equal(res.recipientNet, 14_080_000n - 247_425n);
    assert.equal(res.privateChange, 0n);
  }

  // 3 notes -> atomically exits the 2 largest notes (14M) leaving the smallest note (2M) untouched in Vault
  const three = [
    makeNote(WSOL_MINT, 2_000_000n, 0),
    makeNote(WSOL_MINT, 9_000_000n, 1),
    makeNote(WSOL_MINT, 5_000_000n, 2),
  ];
  const targetThree = defaultFullExitTarget(three);
  assert.equal(targetThree, 14_000_000n);
  for (const pauseState of [PAUSE_STATE.OPEN, PAUSE_STATE.SOFT]) {
    const fetchQuote = makeLocalFetcher({ exit: 247_425n, swap: 506_257n });
    const res = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: targetThree,
      notes: three,
      poolPauseState: pauseState,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.plan.selection.ok, true);
    assert.equal(res.plan.selection.selected.length, 2);
    assert.equal(res.selectedTotal, 14_000_000n);
    assert.equal(res.recipientNet, 14_000_000n - 247_425n);
    assert.equal(res.privateChange, 0n);
  }

  // 2 notes where note[0] alone (100k) is smaller than exitFee (247k), but combined sum (5.1M) exits cleanly!
  const smallFirst = [makeNote(WSOL_MINT, 100_000n, 0), makeNote(WSOL_MINT, 5_000_000n, 1)];
  const targetSmallFirst = defaultFullExitTarget(smallFirst);
  assert.equal(targetSmallFirst, 5_100_000n);
  {
    const fetchQuote = makeLocalFetcher({ exit: 247_425n, swap: 506_257n });
    const res = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: targetSmallFirst,
      notes: smallFirst,
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.plan.selection.selected.length, 2);
    assert.equal(res.recipientNet, 5_100_000n - 247_425n);
  }

  // Zero-net Token-2022 payouts MUST be blocked on BOTH Full Exit and Escrow Payout (never burn a note for 0 net!)
  {
    const fetchQuote = makeLocalFetcher({ exit: 14_586n, swap: 28_351n });
    const zeroNetFullExit = await resolveWithdrawalPlan({
      mint: T22_MINT,
      targetAmt: 14_587n,
      notes: [makeNote(T22_MINT, 14_587n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000n,
      fetchQuote,
    });
    assert.equal(zeroNetFullExit.route, "insufficient_balance");
    assert.equal(zeroNetFullExit.recipientNet, 0n);
    const gate1 = verifyWithdrawalExecutionPlan({
      previewPlan: zeroNetFullExit,
      freshPlan: zeroNetFullExit,
      isDirect: false,
    });
    assert.equal(gate1.status, "blocked");

    for (const tiny of [1n, 2n]) {
      const zeroNetEscrow = await resolveWithdrawalPlan({
        mint: T22_MINT,
        targetAmt: tiny,
        notes: [makeNote(T22_MINT, 100_000n, 0)],
        poolPauseState: PAUSE_STATE.OPEN,
        isDirect: false,
        hasTransferFee: true,
        transferFeeBps: 500,
        transferFeeMax: 100_000_000n,
        fetchQuote,
      });
      assert.equal(zeroNetEscrow.route, "insufficient_balance");
      assert.equal(zeroNetEscrow.recipientNet, 0n);
      const gate2 = verifyWithdrawalExecutionPlan({
        previewPlan: zeroNetEscrow,
        freshPlan: zeroNetEscrow,
        isDirect: false,
      });
      assert.equal(gate2.status, "blocked");
      assert.match(gate2.reason, /Token-2022 transfer fees is 0/i);
    }

    // Soft-pause partial withdrawal MUST preserve the soft-pause explanation (never overwritten by zero-net reason!)
    const softPartial = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 250_000_000n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.SOFT,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(softPartial.route, "blocked");
    const gateSoft = verifyWithdrawalExecutionPlan({
      previewPlan: null,
      freshPlan: softPartial,
      isDirect: false,
    });
    assert.equal(gateSoft.status, "blocked");
    assert.match(gateSoft.reason, /soft-pause/i, "soft-pause reason MUST be preserved");
    assert.doesNotMatch(gateSoft.reason, /Net payout after fees is 0/i);

    // Independent defense-in-depth gate: synthetic runnable plan with recipientNet = 0n MUST be blocked
    const validPlan = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 1_000_000_000n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(validPlan.route, "full_exit");
    const gateDefense = verifyWithdrawalExecutionPlan({
      previewPlan: validPlan,
      freshPlan: { ...validPlan, recipientNet: 0n },
      isDirect: false,
    });
    assert.equal(gateDefense.status, "blocked");
    assert.match(gateDefense.reason, /Net payout after fees is 0/i);
  }
});

test("Send fee confirmation gate prevents silent higher fees on recipient change or price drift", async () => {
  const now = 1_700_000_000_000;
  const repeatPreview = {
    mint: WSOL_MINT,
    kemCount: 0,
    gatewayUrl: "https://gateway.audren.xyz",
    feeLam: 506_257n,
    quoteId: "q-rep",
    feeAta: PROGRAM_ID,
    expiresAtMs: now + 45_000,
    quotedAtMs: now,
  };
  // Matching repeat quote with >= 15s left is reusable without re-quoting
  assert.equal(
    isSendQuoteReusable({
      preview: repeatPreview,
      mint: WSOL_MINT,
      kemCount: 0,
      gatewayUrl: "https://gateway.audren.xyz",
      nowMs: now + 10_000,
    }),
    true,
  );
  // Switching from blank/saved contact (kemCount=0) to new AUDPQ1 (kemCount=1) MUST invalidate quote & force reconfirm!
  assert.equal(
    isSendQuoteReusable({
      preview: repeatPreview,
      mint: WSOL_MINT,
      kemCount: 1,
      gatewayUrl: "https://gateway.audren.xyz",
      nowMs: now + 1_000,
    }),
    false,
  );
  const kemChanged = verifySendFeeConfirmation({
    preview: repeatPreview,
    fresh: { ...repeatPreview, kemCount: 1, feeLam: 3_620_977n, quoteId: "q-kem" },
    format: { decimals: 9, symbol: "SOL" },
  });
  assert.equal(kemChanged.status, "reconfirm");
  assert.match(kemChanged.reason, /0\.003620977 SOL/);

  // Price drift on same kemCount (0.050626 -> 0.051132 USDC) MUST force reconfirm with exact drift!
  const usdcPrev = {
    mint: USDC_MINT,
    kemCount: 0,
    gatewayUrl: "https://gateway.audren.xyz",
    feeLam: 50_626n,
    quoteId: "q-u1",
    feeAta: PROGRAM_ID,
    expiresAtMs: now + 5_000,
    quotedAtMs: now,
  };
  const priceDrift = verifySendFeeConfirmation({
    preview: usdcPrev,
    fresh: { ...usdcPrev, feeLam: 51_132n, quoteId: "q-u2" },
    format: { decimals: 6, symbol: "USDC" },
  });
  assert.equal(priceDrift.status, "reconfirm");
  assert.match(priceDrift.reason, /0\.050626 USDC → 0\.051132 USDC/);

  // Same fee after re-quote proceeds cleanly
  const sameFee = verifySendFeeConfirmation({
    preview: usdcPrev,
    fresh: { ...usdcPrev, quoteId: "q-u3" },
    format: { decimals: 6, symbol: "USDC" },
  });
  assert.equal(sameFee.status, "proceed");

  // Strict decimal parser MUST reject European decimal commas ("0,01" must NEVER become 1 SOL!)
  assert.throws(() => parseStrictWebAmount("0,01", 9), /commas are not allowed/i);
  assert.throws(() => parseStrictWebAmount("1,000", 6), /commas are not allowed/i);
  assert.throws(() => parseStrictWebAmount("-0.5", 9), /valid decimal/i);
  assert.throws(() => parseStrictWebAmount("1e3", 9), /valid decimal/i);
  assert.equal(parseStrictWebAmount("0.01", 9), 10_000_000n);
  assert.equal(parseStrictWebAmount(".5", 9), 500_000_000n);
  assert.equal(parseStrictWebAmount("5.", 9), 5_000_000_000n);
  assert.equal(parseStrictWebAmount("0.000000001", 9), 1n);

  // Direct Self-Pay null-preview target growth (1 SOL -> 1.5 SOL) MUST require reconfirmation!
  {
    const directGrown = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 1_500_000_000n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0), makeNote(WSOL_MINT, 500_000_000n, 1)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: true,
    });
    assert.equal(directGrown.route, "full_exit");
    const gateDirectGrowth = verifyWithdrawalExecutionPlan({
      previewPlan: null,
      freshPlan: directGrown,
      isDirect: true,
      expectedTargetAmt: 1_000_000_000n,
      format: { decimals: 9, symbol: "SOL" },
    });
    assert.equal(gateDirectGrowth.status, "reconfirm");
    assert.match(gateDirectGrowth.reason, /1 SOL → 1\.5 SOL/);
  }

  // Blank self-split SSOT: halves balance AFTER fee so preview change matches execution to the exact lamport!
  const splitAmt = computeDefaultSelfSplitAmount(10_000_000n, 506_257n);
  assert.equal(splitAmt, 4_746_871n);
  assert.equal(10_000_000n - splitAmt - 506_257n, 4_746_872n);
  assert.equal(computeDefaultSelfSplitAmount(900_000n, 506_257n), 196_871n);
  assert.equal(computeDefaultSelfSplitAmount(506_257n, 506_257n), 0n);

  // Compact aud1… KemKeyRegistry lookup MUST match registration PDA (zero double-hash of kemId!)
  const w = AudrenWallet.fromSeed(new Uint8Array(32).fill(7));
  const decCompact = decodeCompactAddress(w.view.compactAddress);
  assert.ok(decCompact);
  assert.equal(
    kemRegistryAddressFromKemId(PROGRAM_ID, decCompact.kemId),
    kemKeyRegistryPda(PROGRAM_ID, w.view.xwingPk).address,
    "compact address kemId lookup MUST match registerKemKey PDA",
  );

  // User-intent keys MUST survive background RPC refreshes (Token-2022 metadata / busy pool) while aborting on ANY user edit!
  const baseSend = {
    mode: "wallet",
    walletTab: "send",
    cluster: "mainnet-beta",
    seedHex: "22".repeat(32),
    mint: WSOL_MINT,
    amountInput: "0.25",
    recipientInput: w.view.compactAddress,
    submissionMode: "default",
    gatewayUrl: "https://gateway.audren.xyz",
  };
  assert.equal(buildSendIntentKey(baseSend), buildSendIntentKey({ ...baseSend, amountInput: " 0.25 " }));
  assert.notEqual(buildSendIntentKey(baseSend), buildSendIntentKey({ ...baseSend, amountInput: "0.05" }));
  assert.notEqual(buildSendIntentKey(baseSend), buildSendIntentKey({ ...baseSend, mint: USDC_MINT }));
  assert.notEqual(buildSendIntentKey(baseSend), buildSendIntentKey({ ...baseSend, recipientInput: "" }));

  const baseExit = {
    mode: "wallet",
    walletTab: "exit",
    cluster: "mainnet-beta",
    seedHex: "22".repeat(32),
    mint: T22_MINT,
    amountInput: "",
    dstOwner: PROGRAM_ID,
    submissionMode: "default",
    gatewayUrl: "https://gateway.audren.xyz",
  };
  assert.equal(buildExitIntentKey(baseExit), buildExitIntentKey({ ...baseExit }));
  assert.notEqual(buildExitIntentKey(baseExit), buildExitIntentKey({ ...baseExit, mint: USDC_MINT }));
  assert.notEqual(buildExitIntentKey(baseExit), buildExitIntentKey({ ...baseExit, amountInput: "1" }));
  assert.notEqual(buildExitIntentKey(baseExit), buildExitIntentKey({ ...baseExit, submissionMode: "direct", gatewayUrl: "direct" }));
});

test("mergeReconciledPendingOps & lock-free CRDT cross-tab journal preserve terminal states, tx metadata, quota memory, and pruning", async () => {
  const current = [
    { operationId: "op-new", status: "uploading", createdAtMs: 5000, updatedAtMs: 5000, signatures: [] },
    { operationId: "op-cancel", status: "cancelled_local", createdAtMs: 4000, updatedAtMs: 4000, signatures: [] },
    { operationId: "op-done", status: "confirmed", createdAtMs: 3000, updatedAtMs: 3000, signatures: ["sigDone"], finalSignature: "sigDone", slot: 100 },
    { operationId: "op-live", status: "submitted", createdAtMs: 2000, updatedAtMs: 5500, signatures: ["sigA", "sigB"], finalSignature: "sigB", slot: 222 },
    { operationId: "op-newer", status: "buffer_funded", createdAtMs: 3500, updatedAtMs: 3500, signatures: ["sigFund"] },
    { operationId: "op-cancel-confirmed", status: "cancelled_local", createdAtMs: 4100, updatedAtMs: 4100, signatures: [] },
  ];
  const staleReconciled = [
    { operationId: "op-cancel", status: "uploading", createdAtMs: 4000, updatedAtMs: 4500, signatures: [] },
    { operationId: "op-done", status: "uploading", createdAtMs: 3000, updatedAtMs: 4500, signatures: [] },
    // Older spentNfs confirmation WITH POPULATED stale sigA/slot 110 MUST NOT overwrite newer submitted sigB/slot 222 or regress updatedAtMs!
    { operationId: "op-live", status: "confirmed", createdAtMs: 2000, updatedAtMs: 4500, signatures: ["sigA"], finalSignature: "sigA", slot: 110 },
    { operationId: "op-newer", status: "uploading", createdAtMs: 3500, updatedAtMs: 2500, signatures: [] },
    { operationId: "op-cancel-confirmed", status: "confirmed", createdAtMs: 4100, updatedAtMs: 4600, signatures: ["sigChain"], finalSignature: "sigChain", slot: 333 },
    { operationId: "op-pruned", status: "uploading", createdAtMs: 1000, updatedAtMs: 1000, signatures: [] },
  ];
  const merged = mergeReconciledPendingOps(current, staleReconciled);
  assert.deepEqual(
    merged.map((x) => [x.operationId, x.status]),
    [
      ["op-new", "uploading"],
      ["op-cancel", "cancelled_local"],
      ["op-done", "confirmed"],
      ["op-live", "confirmed"],
      ["op-newer", "buffer_funded"],
      ["op-cancel-confirmed", "confirmed"],
    ],
  );
  const liveConfirmed = merged.find((x) => x.operationId === "op-live");
  assert.deepEqual(liveConfirmed.signatures, ["sigA", "sigB"]);
  assert.equal(liveConfirmed.finalSignature, "sigB");
  assert.equal(liveConfirmed.slot, 222);
  assert.equal(liveConfirmed.updatedAtMs, 5500);

  // Storage-full failure MUST retain in-memory operations and in-memory cancellations across subsequent reconcile!
  {
    const baseMem = makeMemoryStorage();
    let failWrites = false;
    const quotaStorage = {
      get length() { return baseMem.length; },
      key: (i) => baseMem.key(i),
      getItem: (k) => baseMem.getItem(k),
      setItem: (k, v) => {
        if (failWrites) throw new Error("QuotaExceededError");
        baseMem.setItem(k, v);
      },
      removeItem: (k) => baseMem.removeItem(k),
    };
    const opA = { operationId: "op-a", status: "uploading", createdAtMs: 1000, updatedAtMs: 1000, signatures: [] };
    let mem = upsertPendingOpsJournal({ storage: quotaStorage, memoryOps: [], op: opA });
    failWrites = true;
    const opB = { operationId: "op-b", status: "uploading", createdAtMs: 2000, updatedAtMs: 2000, signatures: [] };
    mem = upsertPendingOpsJournal({ storage: quotaStorage, memoryOps: mem, op: opB });
    mem = upsertPendingOpsJournal({ storage: quotaStorage, memoryOps: mem, op: { ...opA, status: "cancelled_local", updatedAtMs: 2500 } });
    assert.deepEqual(mem.map((x) => [x.operationId, x.status]), [["op-b", "uploading"], ["op-a", "cancelled_local"]]);
    // Reconcile while storage still has only old op-a:uploading MUST retain op-b AND op-a:cancelled_local!
    const afterRec = reconcilePendingOpsJournal({
      storage: quotaStorage,
      memoryOps: mem,
      reconciledOps: [{ ...opA, status: "uploading", updatedAtMs: 2200 }],
    });
    assert.deepEqual(afterRec.map((x) => [x.operationId, x.status]), [["op-b", "uploading"], ["op-a", "cancelled_local"]]);
  }

  // Backup restore explicitly replaces old disjoint v2 keys cleanly
  {
    const st = makeMemoryStorage();
    upsertPendingOpsJournal({ storage: st, memoryOps: [], op: { operationId: "old-1", status: "confirmed", createdAtMs: 1000, updatedAtMs: 1000, signatures: [] } });
    const replaced = replacePendingOpsJournal({
      storage: st,
      ops: [{ operationId: "restored-1", status: "confirmed", createdAtMs: 500, updatedAtMs: 500, signatures: ["sR"] }],
    });
    assert.equal(replaced.persisted, true);
    assert.deepEqual(replaced.ops.map((x) => x.operationId), ["restored-1"]);
    assert.deepEqual(readPendingOpsFromStorage(st).ops.map((x) => x.operationId), ["restored-1"]);
  }

  // Adversarial two-tab concurrent interleaving (Tab A reads before Tab B commits, then Tab A writes AFTER Tab B!)
  // Disjoint CRDT lane keys make ALL 3 lost-update races mathematically impossible with ZERO locks!
  {
    const makeInterleavedStorage = () => {
      const inner = makeMemoryStorage();
      let onReadHook = null;
      return {
        inner,
        setHook(fn) { onReadHook = fn; },
        get length() { return inner.length; },
        key: (i) => inner.key(i),
        getItem: (k) => {
          const v = inner.getItem(k);
          if (onReadHook) {
            const h = onReadHook;
            onReadHook = null;
            h();
          }
          return v;
        },
        setItem: (k, v) => inner.setItem(k, v),
        removeItem: (k) => inner.removeItem(k),
      };
    };

    const op0 = { operationId: "op-0", status: "uploading", createdAtMs: 1000, updatedAtMs: 1000, signatures: [] };

    // Interleaving 1: Tab B writes confirmed mid-Tab-A-read -> Tab A writes submitted -> confirmed MUST survive!
    const s1 = makeInterleavedStorage();
    const tabA1 = upsertPendingOpsJournal({ storage: s1.inner, memoryOps: [], op: op0 });
    s1.setHook(() => {
      upsertPendingOpsJournal({
        storage: s1.inner,
        memoryOps: tabA1,
        op: { ...op0, status: "confirmed", signatures: ["sigB"], finalSignature: "sigB", slot: 777, updatedAtMs: 2500 },
      });
    });
    const res1 = reconcilePendingOpsJournal({
      storage: s1,
      memoryOps: tabA1,
      reconciledOps: [{ ...op0, status: "submitted", signatures: ["sigA"], updatedAtMs: 1800 }],
    });
    assert.equal(res1[0].status, "confirmed");
    assert.equal(res1[0].finalSignature, "sigB");
    assert.equal(readPendingOpsFromStorage(s1.inner).ops[0].status, "confirmed");

    // Interleaving 2: Tab B writes cancelled_local mid-Tab-A-read -> Tab A writes submitted -> cancelled_local MUST survive!
    const s2 = makeInterleavedStorage();
    const tabA2 = upsertPendingOpsJournal({ storage: s2.inner, memoryOps: [], op: op0 });
    s2.setHook(() => {
      upsertPendingOpsJournal({
        storage: s2.inner,
        memoryOps: tabA2,
        op: { ...op0, status: "cancelled_local", updatedAtMs: 2200 },
      });
    });
    const res2 = reconcilePendingOpsJournal({
      storage: s2,
      memoryOps: tabA2,
      reconciledOps: [{ ...op0, status: "submitted", updatedAtMs: 1800 }],
    });
    assert.equal(res2[0].status, "cancelled_local");
    assert.equal(readPendingOpsFromStorage(s2.inner).ops[0].status, "cancelled_local");

    // Interleaving 3: Tab B commits op-1..op-20 mid-Tab-A-read -> Tab A writes op-0 -> op-20..op-1 MUST ALL survive & op-0 pruned!
    const s3 = makeInterleavedStorage();
    const tabA3 = upsertPendingOpsJournal({ storage: s3.inner, memoryOps: [], op: op0 });
    s3.setHook(() => {
      let tabB = tabA3;
      for (let i = 1; i <= 20; i++) {
        tabB = upsertPendingOpsJournal({
          storage: s3.inner,
          memoryOps: tabB,
          op: { operationId: `op-${i}`, status: "confirmed", createdAtMs: 1000 + i, updatedAtMs: 1000 + i, signatures: [`s${i}`] },
        });
      }
    });
    const res3 = reconcilePendingOpsJournal({
      storage: s3,
      memoryOps: tabA3,
      reconciledOps: [{ ...op0, status: "submitted", updatedAtMs: 9999 }],
    });
    assert.equal(res3.length, 20);
    assert.equal(res3.some((x) => x.operationId === "op-0"), false);
    assert.equal(res3[0].operationId, "op-20");
    assert.equal(res3[19].operationId, "op-1");
    const persistedTop = readPendingOpsFromStorage(s3.inner).ops;
    assert.equal(persistedTop.length, 20);
    assert.equal(persistedTop.some((x) => x.operationId === "op-0"), false);
    assert.equal(persistedTop[0].operationId, "op-20");
    assert.equal(persistedTop[19].operationId, "op-1");

    // Interleaving 4 (Upsert concurrent pruning): 20 ops stored; Tab A writes op-21 + prunes while Tab B writes op-22 + prunes -> op-22 MUST NOT be deleted!
    const s4 = makeInterleavedStorage();
    let base20 = [];
    for (let i = 1; i <= 20; i++) {
      base20 = upsertPendingOpsJournal({
        storage: s4.inner,
        memoryOps: base20,
        op: { operationId: `op-${String(i).padStart(2, "0")}`, status: "confirmed", createdAtMs: 1000 + i, updatedAtMs: 1000 + i, signatures: [`s${i}`], finalSignature: `s${i}`, slot: i },
      });
    }
    s4.setHook(() => {
      upsertPendingOpsJournal({
        storage: s4.inner,
        memoryOps: base20,
        op: { operationId: "op-22", status: "confirmed", createdAtMs: 1022, updatedAtMs: 1022, signatures: ["s22"], finalSignature: "s22", slot: 22 },
      });
    });
    const res4 = upsertPendingOpsJournal({
      storage: s4,
      memoryOps: base20,
      op: { operationId: "op-21", status: "uploading", createdAtMs: 1021, updatedAtMs: 1021, signatures: [] },
    });
    assert.equal(res4.some((x) => x.operationId === "op-22"), true);
    assert.equal(res4.some((x) => x.operationId === "op-21"), true);
    const persisted4 = readPendingOpsFromStorage(s4.inner).ops;
    assert.equal(persisted4.some((x) => x.operationId === "op-22"), true);
    assert.equal(persisted4.some((x) => x.operationId === "op-21"), true);
    assert.equal(persisted4.length, 20);

    // Interleaving 5 (Rich confirmation lanes): spentNfs confirmation inheriting partial signatures OR finalSignature
    // MUST NOT overwrite a richer concurrent confirmation with finalSignature + slot!
    const s5 = makeInterleavedStorage();
    const opWithSig = { ...op0, status: "submitted", signatures: ["s1"], finalSignature: "s2" };
    const tabA5 = upsertPendingOpsJournal({ storage: s5.inner, memoryOps: [], op: opWithSig });
    s5.setHook(() => {
      upsertPendingOpsJournal({
        storage: s5.inner,
        memoryOps: tabA5,
        op: { ...opWithSig, status: "confirmed", signatures: ["s1", "s2"], finalSignature: "s2", slot: 222, updatedAtMs: 3000 },
      });
    });
    const res5 = reconcilePendingOpsJournal({
      storage: s5,
      memoryOps: tabA5,
      reconciledOps: [{ ...opWithSig, status: "confirmed", signatures: ["s1"], finalSignature: "s2", slot: undefined, updatedAtMs: 2000 }],
    });
    assert.equal(res5[0].status, "confirmed");
    assert.equal(res5[0].finalSignature, "s2");
    assert.equal(res5[0].slot, 222);
    assert.deepEqual(res5[0].signatures, ["s1", "s2"]);
    const persisted5 = readPendingOpsFromStorage(s5.inner).ops[0];
    assert.equal(persisted5.finalSignature, "s2");
    assert.equal(persisted5.slot, 222);
    assert.equal(persisted5.updatedAtMs, 3000);

    // Interleaving 5b: uploading with ["s1"] -> spentNfs confirmation (sigs only) vs Tab B full confirmation (finalSig + slot)
    const s5b = makeInterleavedStorage();
    const opPartial = { ...op0, status: "uploading", signatures: ["s1"] };
    const tabA5b = upsertPendingOpsJournal({ storage: s5b.inner, memoryOps: [], op: opPartial });
    s5b.setHook(() => {
      upsertPendingOpsJournal({
        storage: s5b.inner,
        memoryOps: tabA5b,
        op: { ...opPartial, status: "confirmed", signatures: ["s1", "s2"], finalSignature: "s2", slot: 222, updatedAtMs: 3000 },
      });
    });
    const res5b = reconcilePendingOpsJournal({
      storage: s5b,
      memoryOps: tabA5b,
      reconciledOps: [{ ...opPartial, status: "confirmed", signatures: ["s1"], updatedAtMs: 2000 }],
    });
    assert.equal(res5b[0].finalSignature, "s2");
    assert.equal(res5b[0].slot, 222);
    assert.equal(readPendingOpsFromStorage(s5b.inner).ops[0].slot, 222);

    // Interleaving 5c: LATER signature-only spentNfs confirmation (s1, no slot, t=3000) MUST NOT overwrite earlier full confirmation (s2, slot 222, t=2000)!
    const s5c = makeMemoryStorage();
    upsertPendingOpsJournal({
      storage: s5c,
      memoryOps: [],
      op: { ...op0, status: "confirmed", signatures: ["s2"], finalSignature: "s2", slot: 222, updatedAtMs: 2000 },
    });
    reconcilePendingOpsJournal({
      storage: s5c,
      memoryOps: [{ ...op0, status: "submitted", signatures: ["s1"], finalSignature: "s1", updatedAtMs: 1500 }],
      reconciledOps: [{ ...op0, status: "confirmed", signatures: ["s1"], finalSignature: "s1", slot: undefined, updatedAtMs: 3000 }],
    });
    const reloaded5c = readPendingOpsFromStorage(s5c).ops[0];
    assert.equal(reloaded5c.finalSignature, "s2");
    assert.equal(reloaded5c.slot, 222);

    // Interleaving 5d: Cross-tab backup restore epoch prevents stale Tab B (holding 20 newer ops) from wiping restored op!
    const sEpoch = makeMemoryStorage();
    let tabB20 = [];
    for (let i = 1; i <= 20; i++) {
      tabB20 = upsertPendingOpsJournal({
        storage: sEpoch,
        memoryOps: tabB20,
        op: { operationId: `old-${String(i).padStart(2, "0")}`, status: "confirmed", createdAtMs: 5000 + i, updatedAtMs: 5000 + i, signatures: [] },
      });
    }
    const tabBEpochBefore = readPendingOpsFromStorage(sEpoch).epoch;
    const restoredTabA = replacePendingOpsJournal({
      storage: sEpoch,
      ops: [{ operationId: "restored-old-ts", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: ["sR"], finalSignature: "sR", slot: 10 }],
    });
    assert.equal(restoredTabA.persisted, true);
    const afterStaleTabB = reconcilePendingOpsJournal({
      storage: sEpoch,
      memoryOps: tabB20,
      reconciledOps: tabB20,
      expectedEpoch: tabBEpochBefore,
    });
    assert.deepEqual(afterStaleTabB.map((x) => x.operationId), ["restored-old-ts"]);
    assert.deepEqual(readPendingOpsFromStorage(sEpoch).ops.map((x) => x.operationId), ["restored-old-ts"]);

    // Stale Tab B Send completing AFTER first restore ("" -> newEpoch) MUST NOT evict restored backup via stale memoryOps!
    const afterStaleUpsert = upsertPendingOpsJournal({
      storage: sEpoch,
      memoryOps: tabB20,
      op: { operationId: "stale-send-done", status: "confirmed", createdAtMs: 9999, updatedAtMs: 9999, signatures: ["sLate"], finalSignature: "sLate", slot: 99 },
      expectedEpoch: tabBEpochBefore,
    });
    assert.deepEqual(afterStaleUpsert.map((x) => x.operationId), ["restored-old-ts"]);
    assert.deepEqual(readPendingOpsFromStorage(sEpoch).ops.map((x) => x.operationId), ["restored-old-ts"]);

    // Interleaving 5e (Overlapping restore MID-read/MID-write/MID-prune): epoch-isolated namespaces make it
    // mathematically IMPOSSIBLE for a stale upsert or reconcile to delete or pollute restored operations!
    for (const mode of ["upsert", "reconcile"]) {
      const sOverlap = makeInterleavedStorage();
      let old20 = [];
      for (let i = 1; i <= 20; i++) {
        old20 = upsertPendingOpsJournal({
          storage: sOverlap.inner,
          memoryOps: old20,
          op: { operationId: `ov-${String(i).padStart(2, "0")}`, status: "uploading", createdAtMs: 6000 + i, updatedAtMs: 6000 + i, signatures: [] },
        });
      }
      const oldEpoch = readPendingOpsFromStorage(sOverlap.inner).epoch;
      // Fire backup restore RIGHT AFTER Tab B reads the epoch key (before enumerating or writing!)
      sOverlap.setHook(() => {
        const rep = replacePendingOpsJournal({
          storage: sOverlap.inner,
          ops: [{ operationId: "restored-mid-op", status: "confirmed", createdAtMs: 50, updatedAtMs: 50, signatures: ["sMid"], finalSignature: "sMid", slot: 5 }],
        });
        assert.equal(rep.persisted, true);
      });
      const resOverlap =
        mode === "upsert"
          ? upsertPendingOpsJournal({
              storage: sOverlap,
              memoryOps: old20,
              op: { operationId: "ov-21", status: "confirmed", createdAtMs: 9999, updatedAtMs: 9999, signatures: ["s21"], finalSignature: "s21", slot: 21 },
              expectedEpoch: oldEpoch,
            })
          : reconcilePendingOpsJournal({
              storage: sOverlap,
              memoryOps: old20,
              reconciledOps: old20.map((x) => ({ ...x, status: "submitted", updatedAtMs: 7000 })),
              expectedEpoch: oldEpoch,
            });
      assert.deepEqual(resOverlap.map((x) => x.operationId), ["restored-mid-op"]);
      assert.deepEqual(readPendingOpsFromStorage(sOverlap.inner).ops.map((x) => x.operationId), ["restored-mid-op"]);
    }

    // Interleaving 5f (Second restore E1 -> E2): stale E1 upsert/reconcile cannot disturb E2!
    const sE2 = makeMemoryStorage();
    const rE1 = replacePendingOpsJournal({
      storage: sE2,
      ops: [{ operationId: "e1-op", status: "confirmed", createdAtMs: 5000, updatedAtMs: 5000, signatures: [] }],
    });
    const rE2 = replacePendingOpsJournal({
      storage: sE2,
      ops: [{ operationId: "e2-op", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: [] }],
    });
    assert.notEqual(rE1.epoch, rE2.epoch);
    const staleE1Upsert = upsertPendingOpsJournal({
      storage: sE2,
      memoryOps: rE1.ops,
      op: { operationId: "e1-new", status: "confirmed", createdAtMs: 9000, updatedAtMs: 9000, signatures: [] },
      expectedEpoch: rE1.epoch,
    });
    assert.deepEqual(staleE1Upsert.map((x) => x.operationId), ["e2-op"]);
    assert.deepEqual(readPendingOpsFromStorage(sE2).ops.map((x) => x.operationId), ["e2-op"]);

    // Quota failure at 20/20 capacity MUST NOT prune an existing persisted op when replacement fails to write!
    {
      const mapCap = new Map();
      const totalBytesCap = () => {
        let n = 0;
        for (const [k, v] of mapCap.entries()) n += k.length + v.length;
        return n;
      };
      let limitBytes = Infinity;
      const capStorage = {
        get length() { return mapCap.size; },
        key: (i) => Array.from(mapCap.keys())[i] ?? null,
        getItem: (k) => (mapCap.has(k) ? mapCap.get(k) : null),
        setItem: (k, v) => {
          const prev = mapCap.get(k);
          const nextTotal = totalBytesCap() - (prev !== undefined ? k.length + prev.length : 0) + k.length + String(v).length;
          if (nextTotal > limitBytes) throw new Error("QuotaExceededError");
          mapCap.set(k, String(v));
        },
        removeItem: (k) => mapCap.delete(k),
      };
      const init20 = Array.from({ length: 20 }, (_, i) => ({
        operationId: `cap-${String(i).padStart(2, "0")}`,
        status: "uploading",
        createdAtMs: 10_000 + i,
        updatedAtMs: 10_000 + i,
        signatures: [],
      }));
      const seeded = replacePendingOpsJournal({ storage: capStorage, ops: init20 });
      assert.equal(seeded.persisted, true);
      limitBytes = totalBytesCap();
      const bigUnsavedCap20 = {
        operationId: "cap-20",
        status: "uploading",
        createdAtMs: 10_020,
        updatedAtMs: 10_020,
        signatures: ["x".repeat(600)],
      };
      let memAfterFail = upsertPendingOpsJournal({
        storage: capStorage,
        memoryOps: seeded.ops,
        op: bigUnsavedCap20,
        expectedEpoch: seeded.epoch,
      });
      const reloadedAfterQuota = readPendingOpsFromStorage(capStorage).ops;
      assert.equal(reloadedAfterQuota.length, 20, "failed write at capacity MUST NOT prune existing persisted record");
      assert.equal(reloadedAfterQuota.some((x) => x.operationId === "cap-00"), true);

      // Delayed quota eviction guard (upsert + reconcile): give enough headroom for smaller `cap-19` updates
      // while keeping `cap-20` (> 600 B) strictly above quota so `cap-20` remains unsaved in memory!
      // Both `upsertPendingOpsJournal` and `reconcilePendingOpsJournalState` MUST actually execute `setItem`
      // for `cap-19` AND prune strictly against PERSISTED records (keeping all 20 persisted records, including `cap-00`)!
      let capSetItemSuccesses = 0;
      const countedCapStorage = {
        get length() { return capStorage.length; },
        key: (i) => capStorage.key(i),
        getItem: (k) => capStorage.getItem(k),
        setItem: (k, v) => {
          capStorage.setItem(k, v);
          capSetItemSuccesses += 1;
        },
        removeItem: (k) => capStorage.removeItem(k),
      };
      limitBytes = totalBytesCap() + 450;
      memAfterFail = upsertPendingOpsJournal({
        storage: countedCapStorage,
        memoryOps: memAfterFail,
        op: { operationId: "cap-19", status: "submitted", createdAtMs: 10_019, updatedAtMs: 10_025, signatures: ["sig19"] },
        expectedEpoch: seeded.epoch,
      });
      assert.equal(capSetItemSuccesses, 1, "subsequent upsert on cap-19 MUST succeed in storage");
      assert.equal(memAfterFail.length, 20);
      assert.equal(memAfterFail.some((x) => x.operationId === "cap-20"), true, "unsaved cap-20 MUST remain present in memory after upsert");
      assert.equal(readPendingOpsFromStorage(capStorage).ops.some((x) => x.operationId === "cap-20"), false);
      assert.equal(readPendingOpsFromStorage(capStorage).ops.length, 20, "subsequent upsert MUST NOT drop persisted storage to 19");

      // Identical persisted-only pruning test for `reconcilePendingOpsJournalState`!
      limitBytes = totalBytesCap() + 450;
      const successesBeforeReconcile = capSetItemSuccesses;
      const recCapRes = reconcilePendingOpsJournalState({
        storage: countedCapStorage,
        memoryOps: memAfterFail,
        reconciledOps: [
          { operationId: "cap-19", status: "confirmed", createdAtMs: 10_019, updatedAtMs: 10_030, signatures: ["sig19"], finalSignature: "sig19", slot: 77 },
        ],
        expectedEpoch: seeded.epoch,
      });
      assert.equal(capSetItemSuccesses, successesBeforeReconcile + 1, "reconcile on cap-19 MUST succeed while big cap-20 stays unsaved");
      assert.equal(recCapRes.epoch, seeded.epoch);
      assert.equal(recCapRes.ops.some((x) => x.operationId === "cap-20"), true, "unsaved cap-20 MUST remain present in memory after reconcile");
      assert.equal(readPendingOpsFromStorage(capStorage).ops.some((x) => x.operationId === "cap-20"), false);
      assert.equal(readPendingOpsFromStorage(capStorage).ops.length, 20, "reconcile MUST NOT drop persisted storage to 19");
      assert.equal(
        readPendingOpsFromStorage(capStorage).ops.find((x) => x.operationId === "cap-19")?.status,
        "confirmed",
      );
    }

    // Atomic { ops, epoch } return: restore during pruning OR during setItem MUST strictly pair epoch with matching ops!
    {
      // Case A: restore fires during removeItem inside pruneExcessV2Keys (AFTER liveNow read) ->
      // upsert MUST return oldEpoch paired with oldOps (NEVER newEpoch paired with oldOps!).
      const sPair = makeInterleavedStorage();
      let old20 = [];
      for (let i = 1; i <= 20; i++) {
        old20 = upsertPendingOpsJournal({
          storage: sPair.inner,
          memoryOps: old20,
          op: { operationId: `pair-${String(i).padStart(2, "0")}`, status: "uploading", createdAtMs: 8000 + i, updatedAtMs: 8000 + i, signatures: [] },
        });
      }
      const oldEpoch = readPendingOpsFromStorage(sPair.inner).epoch;
      let rmCount = 0;
      let newEpochFromPrune = "";
      const hookStore = {
        get length() { return sPair.inner.length; },
        key: (i) => sPair.inner.key(i),
        getItem: (k) => sPair.inner.getItem(k),
        setItem: (k, v) => sPair.inner.setItem(k, v),
        removeItem: (k) => {
          rmCount += 1;
          if (rmCount === 1) {
            const rep = replacePendingOpsJournal({
              storage: sPair.inner,
              ops: [{ operationId: "restored-during-prune", status: "confirmed", createdAtMs: 50, updatedAtMs: 50, signatures: [] }],
            });
            newEpochFromPrune = rep.epoch;
          }
          sPair.inner.removeItem(k);
        },
      };
      const stateRes = upsertPendingOpsJournalState({
        storage: hookStore,
        memoryOps: old20,
        op: { operationId: "pair-21", status: "uploading", createdAtMs: 8021, updatedAtMs: 8021, signatures: [] },
        expectedEpoch: oldEpoch,
      });
      assert.ok(newEpochFromPrune.length > 0 && newEpochFromPrune !== oldEpoch);
      assert.equal(stateRes.epoch, oldEpoch, "prune-time restore MUST NOT mispair newEpoch with old ops");
      assert.equal(stateRes.ops.some((x) => x.operationId === "pair-21"), true);
      const nextRec = reconcilePendingOpsJournalState({
        storage: sPair.inner,
        memoryOps: stateRes.ops,
        reconciledOps: stateRes.ops,
        expectedEpoch: stateRes.epoch,
      });
      assert.equal(nextRec.epoch, newEpochFromPrune);
      assert.deepEqual(nextRec.ops.map((x) => x.operationId), ["restored-during-prune"]);

      // Case B: restore fires during setItem (BEFORE liveNow read) ->
      // upsert MUST atomically adopt newEpoch paired STRICTLY with restored ops!
      const sPairB = makeMemoryStorage();
      const seededB = replacePendingOpsJournal({
        storage: sPairB,
        ops: [{ operationId: "before-b", status: "uploading", createdAtMs: 100, updatedAtMs: 100, signatures: [] }],
      });
      let injectedDuringWrite = false;
      let newEpochFromWrite = "";
      const hookWriteStore = {
        get length() { return sPairB.length; },
        key: (i) => sPairB.key(i),
        getItem: (k) => sPairB.getItem(k),
        setItem: (k, v) => {
          sPairB.setItem(k, v);
          if (!injectedDuringWrite && k.includes("mid-write-op")) {
            injectedDuringWrite = true;
            const rep = replacePendingOpsJournal({
              storage: sPairB,
              ops: [{ operationId: "restored-during-setitem", status: "confirmed", createdAtMs: 70, updatedAtMs: 70, signatures: [] }],
            });
            newEpochFromWrite = rep.epoch;
          }
        },
        removeItem: (k) => sPairB.removeItem(k),
      };
      const writeStateRes = upsertPendingOpsJournalState({
        storage: hookWriteStore,
        memoryOps: seededB.ops,
        op: { operationId: "mid-write-op", status: "uploading", createdAtMs: 900, updatedAtMs: 900, signatures: [] },
        expectedEpoch: seededB.epoch,
      });
      assert.ok(newEpochFromWrite.length > 0 && newEpochFromWrite !== seededB.epoch);
      assert.equal(writeStateRes.epoch, newEpochFromWrite, "mid-write restore MUST return exact newEpoch");
      assert.deepEqual(writeStateRes.ops.map((x) => x.operationId), ["restored-during-setitem"]);
      assert.deepEqual(readPendingOpsFromStorage(sPairB).ops.map((x) => x.operationId), ["restored-during-setitem"]);
    }

    // Two overlapping restores (A and B) with distinct seeds, contacts, and receipts:
    // Ordering 1 (B runs right after A flips epoch, before A's Step 3 cleanup) AND
    // Ordering 2 (both read prevEpoch before either commits; A commits, then B commits):
    // Reload MUST read B's seed paired with B's ops/contacts/receipts (NEVER A's seed + B's journal),
    // AND A's superseded contact secrets MUST be cleaned up!
    {
      const seed0 = "10".repeat(32);
      const seedA = "aa".repeat(32);
      const seedB = "bb".repeat(32);
      const ch = (d, ctr) => ({
        spendPkHex: d.repeat(64),
        channelSsHex: d.repeat(64),
        nextCounter: ctr,
        createdAtMs: 100,
        updatedAtMs: 200,
      });

      // Ordering 1
      const inner1 = makeMemoryStorage();
      const base1 = replacePendingOpsJournal({
        storage: inner1,
        ops: [{ operationId: "orig-0", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: [] }],
        receipts: [{ sig: "r0", timestampMs: 100 }],
        contacts: [ch("0", 1)],
        seed: { seedHex: seed0, backedUp: true },
      });
      let injectedB1 = false;
      let resB1 = null;
      const overlap1 = {
        get length() { return inner1.length; },
        key: (i) => inner1.key(i),
        getItem: (k) => inner1.getItem(k),
        setItem: (k, v) => {
          inner1.setItem(k, v);
          if (!injectedB1 && k === "audren_demo_pending_op_v2_epoch") {
            injectedB1 = true;
            resB1 = replacePendingOpsJournal({
              storage: inner1,
              ops: [{ operationId: "restore-B-op", status: "confirmed", createdAtMs: 300, updatedAtMs: 300, signatures: ["sB"], finalSignature: "sB", slot: 9 }],
              receipts: [{ sig: "rB", timestampMs: 300 }],
              contacts: [ch("b", 8)],
              seed: { seedHex: seedB, backedUp: true },
            });
          }
        },
        removeItem: (k) => inner1.removeItem(k),
      };
      const resA1 = replacePendingOpsJournal({
        storage: overlap1,
        ops: [{ operationId: "restore-A-op", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: ["sA"], finalSignature: "sA", slot: 8 }],
        receipts: [{ sig: "rA", timestampMs: 200 }],
        contacts: [ch("a", 4)],
        seed: { seedHex: seedA, backedUp: true },
      });
      assert.equal(base1.persisted, true);
      assert.equal(resA1.persisted, true);
      assert.equal(resB1?.persisted, true);
      const reloaded1 = readPendingOpsFromStorage(inner1);
      assert.equal(reloaded1.epoch, resB1.epoch);
      assert.deepEqual(reloaded1.ops.map((x) => x.operationId), ["restore-B-op"]);
      assert.equal(readSeedForEpoch(inner1, reloaded1.epoch)?.seedHex, seedB);
      assert.deepEqual(readReceiptsForEpoch(inner1, reloaded1.epoch).map((r) => r.sig), ["rB"]);
      assert.deepEqual(readContactsForEpoch(inner1, reloaded1.epoch).map((c) => [c.spendPkHex[0], c.nextCounter]), [["b", 8]]);
      assert.deepEqual(readContactsForEpoch(inner1, resA1.epoch), [], "superseded A contact secrets MUST be cleaned up");

      // Ordering 2: B starts while EPOCH is still base2.epoch; during B's staging write, A commits completely; then B flips EPOCH!
      const inner2 = makeMemoryStorage();
      const base2 = replacePendingOpsJournal({
        storage: inner2,
        ops: [{ operationId: "orig-2", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: [] }],
        receipts: [{ sig: "r0", timestampMs: 100 }],
        contacts: [ch("0", 1)],
        seed: { seedHex: seed0, backedUp: true },
      });
      assert.equal(base2.persisted, true);
      let injectedA2 = false;
      let resA2 = null;
      const overlap2 = {
        get length() { return inner2.length; },
        key: (i) => inner2.key(i),
        getItem: (k) => inner2.getItem(k),
        setItem: (k, v) => {
          inner2.setItem(k, v);
          if (!injectedA2 && k.includes("restore-B2-op")) {
            injectedA2 = true;
            resA2 = replacePendingOpsJournal({
              storage: inner2,
              ops: [{ operationId: "restore-A2-op", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: [] }],
              receipts: [{ sig: "rA2", timestampMs: 200 }],
              contacts: [ch("a", 4)],
              seed: { seedHex: seedA, backedUp: true },
            });
          }
        },
        removeItem: (k) => inner2.removeItem(k),
      };
      const resB2 = replacePendingOpsJournal({
        storage: overlap2,
        ops: [{ operationId: "restore-B2-op", status: "confirmed", createdAtMs: 300, updatedAtMs: 300, signatures: [] }],
        receipts: [{ sig: "rB2", timestampMs: 300 }],
        contacts: [ch("b", 8)],
        seed: { seedHex: seedB, backedUp: true },
      });
      assert.equal(resA2?.persisted, true);
      assert.equal(resB2.persisted, true);
      const reloaded2 = readPendingOpsFromStorage(inner2);
      assert.equal(reloaded2.epoch, resB2.epoch);
      assert.equal(readSeedForEpoch(inner2, reloaded2.epoch)?.seedHex, seedB);
      assert.deepEqual(reloaded2.ops.map((x) => x.operationId), ["restore-B2-op"]);
      assert.deepEqual(readContactsForEpoch(inner2, reloaded2.epoch).map((c) => [c.spendPkHex[0], c.nextCounter]), [["b", 8]]);
      assert.deepEqual(readContactsForEpoch(inner2, resA2.epoch), [], "flipPrevEpoch cleanup MUST remove A2 contact secrets");
    }

    // Epoch-isolated receipts, monotonic disjoint contacts, cross-epoch matching-channel counter bump,
    // concurrent same-epoch saves, quota-failed receipt retention, stale-tab same-seed import, and real-SDK scanner check!
    {
      const ch = (hexDigit, ctr, ts, ssDigit = hexDigit) => ({
        spendPkHex: hexDigit.repeat(64),
        channelSsHex: ssDigit.repeat(64),
        nextCounter: ctr,
        createdAtMs: 100,
        updatedAtMs: ts,
      });

      // 1) Cross-epoch import during active Send (Claude Blocker #1) + real ContactChannelTable verification:
      //    Send starts at counter 5 in epoch "", same-seed backup lands in epoch E1 with counter 5 (plus another contact),
      //    Send finishes advancing counter 5 -> 6 AND tries an unrelated channel `x` ->
      //    E1 MUST bump matching (spendPkHex, channelSsHex) to 6 AND NEVER insert unknown channel `x`!
      {
        const stSendRace = makeMemoryStorage();
        const recipWallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
        const recipPkHex = bytesToHex(digestToBytes(recipWallet.view.spendPk));
        const chanSsBytes = new Uint8Array(32).fill(0x77);
        const chanSsHex = bytesToHex(chanSsBytes);
        const sameChan = (ctr, ts) => ({
          spendPkHex: recipPkHex,
          channelSsHex: chanSsHex,
          nextCounter: ctr,
          createdAtMs: 100,
          updatedAtMs: ts,
        });
        saveContactsForEpoch({ storage: stSendRace, epoch: "", memoryContacts: [], updates: [sameChan(5, 100)] });
        // Same-seed backup restores at counter 5 into a brand-new epoch E1 while Send using counter 5 is in flight!
        const restoredE1 = replacePendingOpsJournal({
          storage: stSendRace,
          ops: [{ operationId: "rc-op", status: "confirmed", createdAtMs: 500, updatedAtMs: 500, signatures: [] }],
          receipts: [{ sig: "restored-rcpt", timestampMs: 500 }],
          contacts: [sameChan(5, 400), ch("b", 7, 500)],
          seed: { seedHex: "11".repeat(32), backedUp: true },
        });
        assert.equal(restoredE1.persisted, true);

        // Finishing Send from stale epoch "" reports counter 6 for the SAME channel + an unknown channel `x`!
        const postSend = saveContactsForEpoch({
          storage: stSendRace,
          epoch: "",
          memoryContacts: [sameChan(5, 100)],
          updates: [sameChan(6, 600), ch("e", 3, 600)],
        });
        assert.equal(postSend.epochChanged, true);
        assert.equal(postSend.epoch, restoredE1.epoch);
        const liveAfter = readContactsForEpoch(stSendRace, restoredE1.epoch);
        const recipEntry = liveAfter.find((c) => c.spendPkHex === recipPkHex);
        assert.equal(recipEntry?.nextCounter, 6, "cross-epoch matching channel MUST bump 5 -> 6");
        assert.equal(liveAfter.some((c) => c.spendPkHex === "e".repeat(64)), false, "unknown channel MUST NOT leak across epoch");
        assert.equal(liveAfter.find((c) => c.spendPkHex === "b".repeat(64))?.nextCounter, 7);

        // Verify cryptographically with real ContactChannelTable that payment #1 (counter 5) AND next payment #2 (counter 6)
        // are BOTH decrypted by the recipient (whereas counter reuse 5 & 5 misses payment #2)!
        const table = new ContactChannelTable();
        table.registerChannel(chanSsBytes);
        const assetId = deriveAssetIdKb(USDC_MINT);
        const nfA = deriveKb8("test/nf/a", chanSsBytes, new Uint8Array([1]));
        const nfB = deriveKb8("test/nf/b", chanSsBytes, new Uint8Array([2]));
        const pay1 = encodeTxMemo(chanSsBytes, nfA, 1, recipWallet.view.spendPk, assetId, 1_000_000n, 5);
        const cm1 = digestToBytes(computeNoteCmKb(pay1.stealth, assetId, 1_000_000n, pay1.effBlind4));
        const pay2 = encodeTxMemo(chanSsBytes, nfB, 1, recipWallet.view.spendPk, assetId, 2_000_000n, recipEntry.nextCounter);
        const cm2 = digestToBytes(computeNoteCmKb(pay2.stealth, assetId, 2_000_000n, pay2.effBlind4));
        const dec1 = table.tryDecryptTx(recipWallet.view.selfSs, recipWallet.view.spendPk, digestToBytes(nfA), 1, cm1, pay1.memo, [assetId]);
        const dec2 = table.tryDecryptTx(recipWallet.view.selfSs, recipWallet.view.spendPk, digestToBytes(nfB), 1, cm2, pay2.memo, [assetId]);
        assert.equal(dec1?.amount, 1_000_000n);
        assert.equal(dec2?.amount, 2_000_000n, "recipient MUST detect second payment after bumped counter 6");
      }

      // 2) Same-epoch concurrent contact writes (Astra Blocker #3):
      //    Tab 1 adds contact B while Tab 2 concurrently advances contact A (1 -> 2), AND same-contact out-of-order writes (2 then 1):
      //    MUST NEVER regress 2 -> 1 or lose contact B!
      {
        const innerC = makeMemoryStorage();
        saveContactsForEpoch({ storage: innerC, epoch: "", memoryContacts: [], updates: [ch("a", 1, 100)] });
        let injectedTab2 = false;
        const racedC = {
          get length() { return innerC.length; },
          key: (i) => innerC.key(i),
          getItem: (k) => innerC.getItem(k),
          setItem: (k, v) => {
            if (!injectedTab2 && k.includes("b".repeat(64))) {
              injectedTab2 = true;
              // Tab 2 advances contact A (1 -> 2) right before Tab 1 writes contact B!
              saveContactsForEpoch({ storage: innerC, epoch: "", memoryContacts: [ch("a", 1, 100)], updates: [ch("a", 2, 200)] });
            }
            innerC.setItem(k, v);
          },
          removeItem: (k) => innerC.removeItem(k),
        };
        const resTab1 = saveContactsForEpoch({
          storage: racedC,
          epoch: "",
          memoryContacts: [ch("a", 1, 100)],
          updates: [ch("b", 1, 150)],
        });
        assert.equal(resTab1.epochChanged, false);
        assert.deepEqual(
          readContactsForEpoch(innerC, "").map((c) => [c.spendPkHex[0], c.nextCounter]).sort(),
          [["a", 2], ["b", 1]],
        );
        // True raced delayed lower write on the SAME contact: Tab 1 starts saving `a:1` BEFORE Tab 2 saves `a:2`,
        // Tab 2 commits `a:2` right before Tab 1's `setItem` actually writes the `:1` key ->
        // verify `:1` WAS genuinely written AFTER `:2`, AND disk STILL resolves monotonically to `a:2`!
        const innerSame = makeMemoryStorage();
        let injectedA2 = false;
        const writtenKeysOrder = [];
        const racedSame = {
          get length() { return innerSame.length; },
          key: (i) => innerSame.key(i),
          getItem: (k) => innerSame.getItem(k),
          setItem: (k, v) => {
            if (!injectedA2 && k.endsWith(":1")) {
              injectedA2 = true;
              saveContactsForEpoch({ storage: innerSame, epoch: "", memoryContacts: [], updates: [ch("a", 2, 200)] });
              writtenKeysOrder.push("A:2");
            }
            innerSame.setItem(k, v);
            writtenKeysOrder.push(k.endsWith(":1") ? "A:1" : k);
          },
          removeItem: (k) => innerSame.removeItem(k),
        };
        saveContactsForEpoch({ storage: racedSame, epoch: "", memoryContacts: [], updates: [ch("a", 1, 90)] });
        assert.deepEqual(writtenKeysOrder, ["A:2", "A:1"], "delayed lower write MUST actually write :1 AFTER :2");
        assert.equal(readContactsForEpoch(innerSame, "").find((c) => c.spendPkHex.startsWith("a"))?.nextCounter, 2);

        // 2b) Reverse interleaving (Claude Blocker #1 & Astra P0 #1):
        //     Send saves `5 -> 6` into `prevEpoch` during Import's staging (BEFORE Import's epoch flip!)
        //     across ALL 5 staging writes (marker, op, receipt, contact, seed) ->
        //     BOTH `replaced.contacts` AND persisted `nextEpoch` MUST hold `6` (NEVER roll back to `5`)
        //     AND real `ContactChannelTable` MUST detect both payments (5 and 6)!
        for (const triggerIdx of [1, 2, 3, 4, 5]) {
          const stRev = makeMemoryStorage();
          const seedS = "66".repeat(32);
          const recipWallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x51));
          const recipPkHex = bytesToHex(digestToBytes(recipWallet.view.spendPk));
          const chanSsBytes = new Uint8Array(32).fill(0x88);
          const chanSsHex = bytesToHex(chanSsBytes);
          const mkChan = (ctr, ts) => ({
            spendPkHex: recipPkHex,
            channelSsHex: chanSsHex,
            nextCounter: ctr,
            createdAtMs: 100,
            updatedAtMs: ts,
          });
          const baseEp = replacePendingOpsJournal({
            storage: stRev,
            ops: [{ operationId: "rev-old", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: [] }],
            receipts: [{ sig: "r0", timestampMs: 100 }],
            contacts: [mkChan(5, 100)],
            seed: { seedHex: seedS, backedUp: true },
          });
          let stageWrites = 0;
          let injectedSend = false;
          const hookedRev = {
            get length() { return stRev.length; },
            key: (i) => stRev.key(i),
            getItem: (k) => stRev.getItem(k),
            setItem: (k, v) => {
              stRev.setItem(k, v);
              stageWrites += 1;
              if (!injectedSend && stageWrites === triggerIdx) {
                injectedSend = true;
                // Concurrent Send finishes on `baseEp.epoch` advancing 5 -> 6 BEFORE import flips EPOCH!
                const sendSave = saveContactsForEpoch({
                  storage: stRev,
                  epoch: baseEp.epoch,
                  memoryContacts: [mkChan(5, 100)],
                  updates: [mkChan(6, 500)],
                });
                assert.equal(sendSave.epochChanged, false);
              }
            },
            removeItem: (k) => stRev.removeItem(k),
          };
          const imported = replacePendingOpsJournal({
            storage: hookedRev,
            ops: [{ operationId: "rev-new", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: [] }],
            receipts: [{ sig: "r1", timestampMs: 200 }],
            contacts: [mkChan(5, 100)],
            seed: { seedHex: seedS, backedUp: true },
          });
          assert.equal(imported.persisted, true);
          assert.equal(injectedSend, true);
          const diskEntry = readContactsForEpoch(stRev, imported.epoch).find((c) => c.spendPkHex === recipPkHex);
          const retEntry = imported.contacts?.find((c) => c.spendPkHex === recipPkHex);
          assert.equal(diskEntry?.nextCounter, 6, `trigger ${triggerIdx}: persisted counter MUST stay 6`);
          assert.equal(retEntry?.nextCounter, 6, `trigger ${triggerIdx}: returned contacts MUST reflect catch-up 6`);

          if (triggerIdx === 4) {
            const table = new ContactChannelTable();
            table.registerChannel(chanSsBytes);
            const assetId = deriveAssetIdKb(USDC_MINT);
            const nf1 = deriveKb8("rev/nf/1", chanSsBytes, new Uint8Array([1]));
            const nf2 = deriveKb8("rev/nf/2", chanSsBytes, new Uint8Array([2]));
            const p1 = encodeTxMemo(chanSsBytes, nf1, 1, recipWallet.view.spendPk, assetId, 1_000_000n, 5);
            const c1 = digestToBytes(computeNoteCmKb(p1.stealth, assetId, 1_000_000n, p1.effBlind4));
            const p2 = encodeTxMemo(chanSsBytes, nf2, 1, recipWallet.view.spendPk, assetId, 2_000_000n, diskEntry.nextCounter);
            const c2 = digestToBytes(computeNoteCmKb(p2.stealth, assetId, 2_000_000n, p2.effBlind4));
            assert.equal(
              table.tryDecryptTx(recipWallet.view.selfSs, recipWallet.view.spendPk, digestToBytes(nf1), 1, c1, p1.memo, [assetId])?.amount,
              1_000_000n,
            );
            assert.equal(
              table.tryDecryptTx(recipWallet.view.selfSs, recipWallet.view.spendPk, digestToBytes(nf2), 1, c2, p2.memo, [assetId])?.amount,
              2_000_000n,
            );
          }
        }

        // 2c) Double-flip retry inside `bumpMatchingChannelsInEpoch` (Astra P1 #4):
        //     Restore E1 lands; Send enters cross-epoch bump on E1; right BEFORE reading E1's contacts,
        //     a second restore E2 flips & deletes E1 -> Send MUST detect E2, retry, and bump E2 to 6!
        {
          const stDbl = makeMemoryStorage();
          const e1 = replacePendingOpsJournal({
            storage: stDbl,
            ops: [],
            receipts: [],
            contacts: [ch("a", 5, 100)],
            seed: { seedHex: "77".repeat(32), backedUp: true },
          });
          let injectedE2 = false;
          let e2 = null;
          const hookedDbl = {
            get length() {
              if (!injectedE2) {
                injectedE2 = true;
                e2 = replacePendingOpsJournal({
                  storage: stDbl,
                  ops: [],
                  receipts: [],
                  contacts: [ch("a", 5, 200)],
                  seed: { seedHex: "77".repeat(32), backedUp: true },
                });
              }
              return stDbl.length;
            },
            key: (i) => stDbl.key(i),
            getItem: (k) => stDbl.getItem(k),
            setItem: (k, v) => stDbl.setItem(k, v),
            removeItem: (k) => stDbl.removeItem(k),
          };
          const dblRes = saveContactsForEpoch({
            storage: hookedDbl,
            epoch: "",
            memoryContacts: [ch("a", 5, 100)],
            updates: [ch("a", 6, 300)],
          });
          assert.equal(e1.persisted, true);
          assert.equal(e2?.persisted, true);
          assert.equal(dblRes.epochChanged, true);
          assert.equal(dblRes.epoch, e2.epoch);
          assert.equal(readContactsForEpoch(stDbl, e2.epoch).find((c) => c.spendPkHex.startsWith("a"))?.nextCounter, 6);
        }

        // 2d) Overlapping restore C committing strictly between B's `flipPrevEpoch` read and `EPOCH = eB` write (Astra P1 #5):
        //     `EPOCH` ends on `eB`, `eB` is intact, and ZERO keys (seed, contacts, receipts, ops, marker) remain for `eC`!
        {
          const stMid = makeMemoryStorage();
          const seedA = "aa".repeat(32);
          const seedB = "bb".repeat(32);
          const seedC = "cc".repeat(32);
          replacePendingOpsJournal({
            storage: stMid,
            ops: [{ operationId: "op0", status: "confirmed", createdAtMs: 10, updatedAtMs: 10, signatures: [] }],
            receipts: [{ sig: "r0", timestampMs: 10 }],
            contacts: [ch("a", 1, 10)],
            seed: { seedHex: seedA, backedUp: true },
          });
          let injectedC = false;
          let resC = null;
          const hookedMid = {
            get length() { return stMid.length; },
            key: (i) => stMid.key(i),
            getItem: (k) => stMid.getItem(k),
            setItem: (k, v) => {
              if (!injectedC && k === "audren_demo_pending_op_v2_epoch") {
                injectedC = true;
                // Restore C runs completely AFTER B read `flipPrevEpoch` and BEFORE B's pointer write lands!
                resC = replacePendingOpsJournal({
                  storage: stMid,
                  ops: [{ operationId: "opC", status: "confirmed", createdAtMs: 20, updatedAtMs: 20, signatures: [] }],
                  receipts: [{ sig: "rC", timestampMs: 20 }],
                  contacts: [ch("c", 7, 20)],
                  seed: { seedHex: seedC, backedUp: true },
                });
              }
              stMid.setItem(k, v);
            },
            removeItem: (k) => stMid.removeItem(k),
          };
          const resB = replacePendingOpsJournal({
            storage: hookedMid,
            ops: [{ operationId: "opB", status: "confirmed", createdAtMs: 30, updatedAtMs: 30, signatures: [] }],
            receipts: [{ sig: "rB", timestampMs: 30 }],
            contacts: [ch("b", 9, 30)],
            seed: { seedHex: seedB, backedUp: true },
          });
          assert.equal(resC?.persisted, true);
          assert.equal(resB.persisted, true);
          const liveMid = readPendingOpsFromStorage(stMid);
          assert.equal(liveMid.epoch, resB.epoch);
          assert.equal(readSeedForEpoch(stMid, liveMid.epoch)?.seedHex, seedB);
          assert.deepEqual(readContactsForEpoch(stMid, resC.epoch), [], "superseded C contact secrets MUST be wiped");
          assert.deepEqual(readReceiptsForEpoch(stMid, resC.epoch), [], "superseded C receipts MUST be wiped");
          const leftoverCKeys = [];
          for (let i = 0; i < stMid.length; i++) {
            const k = stMid.key(i);
            if (k && k.includes(resC.epoch)) leftoverCKeys.push(k);
          }
          assert.deepEqual(leftoverCKeys, [], "ZERO keys from superseded C may remain on disk");
        }

        // 2e) Session-only mode (`storage: null` with non-empty `expectedEpoch`, Astra P1 #3):
        //     BOTH `upsertPendingOpsJournalState` and `reconcilePendingOpsJournalState` MUST preserve & update ops!
        {
          const op1 = { operationId: "sess-1", status: "uploading", createdAtMs: 100, updatedAtMs: 100, signatures: [] };
          const upSess = upsertPendingOpsJournalState({
            storage: null,
            memoryOps: [op1],
            op: { operationId: "sess-2", status: "uploading", createdAtMs: 200, updatedAtMs: 200, signatures: [] },
            expectedEpoch: "session_999",
          });
          assert.equal(upSess.epoch, "session_999");
          assert.deepEqual(upSess.ops.map((x) => x.operationId), ["sess-2", "sess-1"]);
          const recSess = reconcilePendingOpsJournalState({
            storage: null,
            memoryOps: upSess.ops,
            reconciledOps: [{ ...op1, status: "confirmed", updatedAtMs: 300, finalSignature: "sigS1", signatures: ["sigS1"] }],
            expectedEpoch: "session_999",
          });
          assert.equal(recSess.epoch, "session_999");
          assert.deepEqual(recSess.ops.map((x) => [x.operationId, x.status]), [["sess-2", "uploading"], ["sess-1", "confirmed"]]);
        }

        // 2f) Active wallet MUST NEVER be deleted during overlapping restores (Claude Blocker #1 & Astra P0 #1):
        //     Inject Restore D right AFTER B commits its marker (between marker write, marker scan, and deleteEpochs) ->
        //     D's seed, ops, contacts, and receipts MUST survive 100% intact on disk!
        for (const injectStage of ["after-marker-write", "during-marker-scan", "during-delete"]) {
          const stLive = makeMemoryStorage();
          const seed0 = "10".repeat(32);
          const seedB = "20".repeat(32);
          const seedD = "40".repeat(32);
          replacePendingOpsJournal({
            storage: stLive,
            ops: [{ operationId: "init-0", status: "confirmed", createdAtMs: 10, updatedAtMs: 10, signatures: [] }],
            receipts: [{ sig: "r0", timestampMs: 10 }],
            contacts: [ch("a", 1, 10)],
            seed: { seedHex: seed0, backedUp: true },
          });
          let markerFlipped = false;
          let injectedD = false;
          let resD = null;
          const runD = () => {
            if (injectedD) return;
            injectedD = true;
            resD = replacePendingOpsJournal({
              storage: stLive,
              ops: [{ operationId: "live-D", status: "confirmed", createdAtMs: 50, updatedAtMs: 50, signatures: [] }],
              receipts: [{ sig: "rD", timestampMs: 50 }],
              contacts: [ch("d", 7, 50)],
              seed: { seedHex: seedD, backedUp: true },
            });
          };
          const hookedLive = {
            get length() {
              if (injectStage === "during-marker-scan" && markerFlipped && !injectedD) runD();
              return stLive.length;
            },
            key: (i) => stLive.key(i),
            getItem: (k) => stLive.getItem(k),
            setItem: (k, v) => {
              stLive.setItem(k, v);
              if (k.startsWith("audren_demo_epoch_committed_v2:") && v === "1") {
                markerFlipped = true;
                if (injectStage === "after-marker-write") runD();
              }
            },
            removeItem: (k) => {
              if (injectStage === "during-delete" && markerFlipped && !injectedD) runD();
              stLive.removeItem(k);
            },
          };
          const resB = replacePendingOpsJournal({
            storage: hookedLive,
            ops: [{ operationId: "old-B", status: "confirmed", createdAtMs: 20, updatedAtMs: 20, signatures: [] }],
            receipts: [{ sig: "rB", timestampMs: 20 }],
            contacts: [ch("b", 3, 20)],
            seed: { seedHex: seedB, backedUp: true },
          });
          assert.equal(resB.persisted, true);
          assert.equal(resD?.persisted, true);
          const liveNow = readPendingOpsFromStorage(stLive);
          assert.equal(liveNow.epoch, resD.epoch, `${injectStage}: active epoch MUST stay D`);
          assert.equal(readSeedForEpoch(stLive, resD.epoch)?.seedHex, seedD, `${injectStage}: D seed MUST survive`);
          assert.deepEqual(liveNow.ops.map((x) => x.operationId), ["live-D"], `${injectStage}: D ops MUST survive`);
          assert.deepEqual(readReceiptsForEpoch(stLive, resD.epoch).map((r) => r.sig), ["rD"]);
          assert.deepEqual(readContactsForEpoch(stLive, resD.epoch).map((c) => [c.spendPkHex[0], c.nextCounter]), [["d", 7]]);
        }

        // 2g) Step 2b catch-up under quota (Astra P0 #2):
        //     Case A: quota freezes right after staging flip so Step 2b's pre-cleanup bump throws, then Step 3 frees prevEpoch ->
        //             deferred retry MUST persist counter `6` cleanly and remove `5`!
        //     Case B: persistent quota failure on `:6` even after Step 3 -> lower counter `5` MUST NOT be deleted (NEVER `[]`)!
        {
          // Case A: deferred retry succeeds after Step 3 frees old epoch
          const mapQ = new Map();
          const bytesUsed = () => {
            let n = 0;
            for (const [k, v] of mapQ.entries()) n += k.length + v.length;
            return n;
          };
          let capLimit = Infinity;
          const qStore = {
            get length() { return mapQ.size; },
            key: (i) => Array.from(mapQ.keys())[i] ?? null,
            getItem: (k) => (mapQ.has(k) ? mapQ.get(k) : null),
            setItem: (k, v) => {
              const prev = mapQ.get(k);
              const next = bytesUsed() - (prev !== undefined ? k.length + prev.length : 0) + k.length + String(v).length;
              if (next > capLimit) throw new Error("QuotaExceededError");
              mapQ.set(k, String(v));
            },
            removeItem: (k) => mapQ.delete(k),
          };
          const ep0 = replacePendingOpsJournal({
            storage: qStore,
            ops: [{ operationId: "q-0", status: "confirmed", createdAtMs: 10, updatedAtMs: 10, signatures: [] }],
            receipts: [{ sig: "qr0", timestampMs: 10 }],
            contacts: [ch("a", 5, 10)],
            seed: { seedHex: "88".repeat(32), backedUp: true },
          });
          let injectedSendA = false;
          const hookedQA = {
            get length() { return qStore.length; },
            key: (i) => qStore.key(i),
            getItem: (k) => qStore.getItem(k),
            setItem: (k, v) => {
              if (!injectedSendA && k === "audren_demo_pending_op_v2_epoch") {
                injectedSendA = true;
                saveContactsForEpoch({ storage: qStore, epoch: ep0.epoch, memoryContacts: [], updates: [ch("a", 6, 50)] });
                qStore.setItem(k, v);
                // Freeze quota at exact current usage right after flip so Step 2b's pre-cleanup write of :6 throws,
                // forcing deferred retry AFTER Step 3 frees ep0!
                capLimit = bytesUsed();
                return;
              }
              qStore.setItem(k, v);
            },
            removeItem: (k) => qStore.removeItem(k),
          };
          const repA = replacePendingOpsJournal({
            storage: hookedQA,
            ops: [{ operationId: "q-1", status: "confirmed", createdAtMs: 20, updatedAtMs: 20, signatures: [] }],
            receipts: [{ sig: "qr1", timestampMs: 20 }],
            contacts: [ch("a", 5, 10)],
            seed: { seedHex: "88".repeat(32), backedUp: true },
          });
          assert.equal(repA.persisted, true);
          assert.deepEqual(
            readContactsForEpoch(qStore, repA.epoch).map((c) => [c.spendPkHex[0], c.nextCounter]),
            [["a", 6]],
            "deferred retry after Step 3 cleanup MUST persist bumped counter 6",
          );

          // Case B: persistent quota failure on `:6` MUST keep existing `:5` intact (NEVER delete `:5` leaving `[]`)!
          const stQB = makeMemoryStorage();
          const epB0 = replacePendingOpsJournal({
            storage: stQB,
            ops: [],
            receipts: [],
            contacts: [ch("a", 5, 10)],
            seed: { seedHex: "99".repeat(32), backedUp: true },
          });
          let injectedSendB = false;
          let failSix = false;
          const hookedQB = {
            get length() { return stQB.length; },
            key: (i) => stQB.key(i),
            getItem: (k) => stQB.getItem(k),
            setItem: (k, v) => {
              if (failSix && k.endsWith(":6")) throw new Error("QuotaExceededError");
              if (!injectedSendB && k === "audren_demo_pending_op_v2_epoch") {
                injectedSendB = true;
                saveContactsForEpoch({ storage: stQB, epoch: epB0.epoch, memoryContacts: [], updates: [ch("a", 6, 50)] });
                failSix = true;
              }
              stQB.setItem(k, v);
            },
            removeItem: (k) => stQB.removeItem(k),
          };
          const repB = replacePendingOpsJournal({
            storage: hookedQB,
            ops: [],
            receipts: [],
            contacts: [ch("a", 5, 10)],
            seed: { seedHex: "99".repeat(32), backedUp: true },
          });
          assert.equal(repB.persisted, true);
          assert.equal(repB.catchUpPersisted, false, "persistent quota failure on catch-up MUST report catchUpPersisted=false");
          assert.deepEqual(
            readContactsForEpoch(stQB, repB.epoch).map((c) => [c.spendPkHex[0], c.nextCounter]),
            [["a", 5]],
            "failed catch-up write MUST preserve existing counter 5 on disk rather than deleting it to []",
          );
        }

        // 2h) Contact-channel lifecycle SSOT:
        //     - `isDefiniteGatewayPreBroadcastRefusal`: 400 `GATEWAY_ERROR` (post-broadcast confirmation timeout),
        //       `RPC_UNAVAILABLE`, 5xx, and unknown errors MUST return `false` (ambiguous -> advance counter!);
        //       known pre-broadcast refusal codes (`RATE_LIMITED`, `MINT_NOT_ALLOWED`, `INVALID_REQUEST`, etc.) return `true`!
        //     - `shouldReuseSavedContactChannel` + persisted `unconfirmedGap`: survives reload, forces fresh X-Wing
        //       at `unconfirmedGap = 14` (< 16 lookahead) for BOTH preview (`kemCount=1`) and click (`verifySendFeeConfirmation -> proceed`),
        //       and resets cleanly to `0` on confirmation!
        //     - `acquireContactCounterClaim` / `releaseContactCounterClaim`: blocks concurrent second tab at the same counter
        //       without burning counters on definite pre-broadcast refusal!
        {
          // Definite refusal vs ambiguous post-broadcast failure classification (strict code + HTTP status pairing!)
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 400, code: "GATEWAY_ERROR" }), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 500, code: "INVALID_REQUEST" }), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 400, code: "BUFFERS_BUSY" }), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 503, code: "RPC_UNAVAILABLE" }), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 500, code: "INTERNAL_ERROR" }), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal(new Error("fetch failed")), false);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 429, code: "RATE_LIMITED" }), true);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 422, code: "MINT_NOT_ALLOWED" }), true);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 400, code: "INVALID_REQUEST" }), true);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 402, code: "INSUFFICIENT_FEE" }), true);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 503, code: "BUFFERS_BUSY" }), true);
          assert.equal(isDefiniteGatewayPreBroadcastRefusal({ status: 503, code: "SOL_PRICE_UNAVAILABLE" }), true);

          // Persisted unconfirmedGap across reloads + cross-tab stale-book refresh (ZERO reconfirm loop!)
          const stLife = makeMemoryStorage();
          const epLife = replacePendingOpsJournal({
            storage: stLife,
            ops: [],
            receipts: [],
            contacts: [ch("a", 1, 10)],
            seed: { seedHex: "ab".repeat(32), backedUp: true },
          });
          // Simulate 13 drops in both tabs, then Tab A hits drop 14 while Tab B still holds stale gap 13 in memory!
          let tabBStaleBook = ContactChannelBook.fromJSON(readContactsForEpoch(stLife, epLife.epoch));
          for (let i = 1; i <= 14; i++) {
            const cur = readContactsForEpoch(stLife, epLife.epoch)[0];
            assert.equal(shouldReuseSavedContactChannel(cur), true, `gap ${i - 1} must still reuse channel`);
            saveContactsForEpoch({
              storage: stLife,
              epoch: epLife.epoch,
              memoryContacts: [cur],
              updates: [{ ...cur, nextCounter: cur.nextCounter + 1, unconfirmedGap: (cur.unconfirmedGap ?? 0) + 1, updatedAtMs: 100 + i }],
            });
            if (i === 13) {
              tabBStaleBook = ContactChannelBook.fromJSON(readContactsForEpoch(stLife, epLife.epoch));
            }
          }
          // Reload from storage: unconfirmedGap=14 MUST survive reload and force fresh X-Wing (kemCount=1)
          const reloadedLife = readContactsForEpoch(stLife, epLife.epoch)[0];
          assert.equal(reloadedLife.nextCounter, 15);
          assert.equal(reloadedLife.unconfirmedGap, 14);
          assert.equal(shouldReuseSavedContactChannel(reloadedLife), false, "at 14 unconfirmed drops, MUST force fresh X-Wing before 16-counter lookahead");

          // Stale Tab B: click 1 had preview kemCount=0 (gap 13), click merges disk (gap 14) -> updates React book to gap 14,
          // returns reconfirm with fresh kemCount=1 quote -> click 2 has preview kemCount=1 === fresh kemCount=1 -> PROCEEDS!
          const stalePreviewKem = shouldReuseSavedContactChannel(tabBStaleBook.get(reloadedLife.spendPkHex)) ? 0 : 1;
          assert.equal(stalePreviewKem, 0);
          const mergedTabBBook = ContactChannelBook.fromJSON(
            mergeContactChannels(readContactsForEpoch(stLife, epLife.epoch), tabBStaleBook.toJSON()),
          );
          const click1Kem = shouldReuseSavedContactChannel(mergedTabBBook.get(reloadedLife.spendPkHex)) ? 0 : 1;
          assert.equal(click1Kem, 1);
          const mkFee = (kemCount) => ({
            mint: USDC_MINT,
            kemCount,
            gatewayUrl: "https://gateway.audren.xyz",
            feeLam: kemCount === 1 ? 50_000n : 10_000n,
            quoteId: `q-kem-${kemCount}`,
            feeAta: PROGRAM_ID,
            expiresAtMs: Date.now() + 60_000,
            quotedAtMs: Date.now(),
          });
          assert.equal(verifySendFeeConfirmation({ preview: mkFee(stalePreviewKem), fresh: mkFee(click1Kem) }).status, "reconfirm");
          // After click 1 synced React contactBook = mergedTabBBook, click 2's preview derives kemCount=1 -> PROCEEDS!
          const click2PreviewKem = shouldReuseSavedContactChannel(mergedTabBBook.get(reloadedLife.spendPkHex)) ? 0 : 1;
          assert.equal(click2PreviewKem, 1);
          assert.equal(verifySendFeeConfirmation({ preview: mkFee(click2PreviewKem), fresh: mkFee(1) }).status, "proceed");

          // Equal-counter confirmation reset `(15, 14) -> (15, 0)` across a same-seed epoch flip!
          const epPostRestore = replacePendingOpsJournal({
            storage: stLife,
            ops: [],
            receipts: [],
            contacts: [reloadedLife],
            seed: { seedHex: "ab".repeat(32), backedUp: true },
          });
          const crossEpochReset = saveContactsForEpoch({
            storage: stLife,
            epoch: epLife.epoch,
            memoryContacts: [reloadedLife],
            updates: [{ ...reloadedLife, unconfirmedGap: 0, updatedAtMs: 999 }],
          });
          assert.equal(crossEpochReset.epochChanged, true);
          assert.equal(crossEpochReset.epoch, epPostRestore.epoch);
          const afterCrossReset = readContactsForEpoch(stLife, epPostRestore.epoch)[0];
          assert.equal(afterCrossReset.nextCounter, 15);
          assert.equal(afterCrossReset.unconfirmedGap ?? 0, 0, "equal-counter confirmation MUST reset unconfirmedGap across epochs");
          assert.equal(shouldReuseSavedContactChannel(afterCrossReset), true);

          // Cross-tab counter claim survives same-seed epoch flip (`e1 -> e2`), blocks concurrent Tab 2,
          // fails closed on storage quota errors, and releases cleanly on definite refusal!
          const claimNow = Date.now();
          const c1 = acquireContactCounterClaim({
            storage: stLife,
            epoch: epPostRestore.epoch,
            spendPkHex: reloadedLife.spendPkHex,
            channelSsHex: reloadedLife.channelSsHex,
            counter: 15,
            opId: "op-tab-1",
            nowMs: claimNow,
          });
          assert.equal(c1.acquired, true);
          // Same-seed restore flips epoch while Tab 1 holds the claim on counter 15 -> claim MUST SURVIVE!
          const epAfterClaimRestore = replacePendingOpsJournal({
            storage: stLife,
            ops: [],
            receipts: [],
            contacts: [afterCrossReset],
            seed: { seedHex: "ab".repeat(32), backedUp: true },
          });
          const c2AcrossRestore = acquireContactCounterClaim({
            storage: stLife,
            epoch: epAfterClaimRestore.epoch,
            spendPkHex: reloadedLife.spendPkHex,
            channelSsHex: reloadedLife.channelSsHex,
            counter: 15,
            opId: "op-tab-2",
            nowMs: claimNow + 5,
          });
          assert.equal(c2AcrossRestore.acquired, false, "claim MUST survive same-seed epoch flip");
          assert.equal(c2AcrossRestore.reason, "claimed_by_other");
          assert.equal(
            hasActiveContactCounterClaim({
              storage: stLife,
              epoch: epAfterClaimRestore.epoch,
              spendPkHex: reloadedLife.spendPkHex,
              channelSsHex: reloadedLife.channelSsHex,
              counter: 15,
              excludeOpId: "op-tab-2",
              nowMs: claimNow + 5,
            }),
            true,
          );
          // Quota error during claim acquisition MUST fail closed (`reason: "storage_full"`)!
          const throwingClaimStore = {
            get length() { return stLife.length; },
            key: (i) => stLife.key(i),
            getItem: (k) => stLife.getItem(k),
            setItem: () => { throw new Error("QuotaExceededError"); },
            removeItem: (k) => stLife.removeItem(k),
          };
          const cQuota = acquireContactCounterClaim({
            storage: throwingClaimStore,
            epoch: epAfterClaimRestore.epoch,
            spendPkHex: reloadedLife.spendPkHex,
            channelSsHex: reloadedLife.channelSsHex,
            counter: 15,
            opId: "op-tab-1",
            nowMs: claimNow + 5,
          });
          assert.equal(cQuota.acquired, false);
          assert.equal(cQuota.reason, "storage_full");
          // Tab 1 gets definite pre-broadcast refusal -> releases claim; Tab 2 can now acquire counter 15 with 0 counters burned!
          releaseContactCounterClaim({
            storage: stLife,
            epoch: epPostRestore.epoch,
            spendPkHex: reloadedLife.spendPkHex,
            channelSsHex: reloadedLife.channelSsHex,
            counter: 15,
            opId: "op-tab-1",
          });
          const c2Retry = acquireContactCounterClaim({
            storage: stLife,
            epoch: epAfterClaimRestore.epoch,
            spendPkHex: reloadedLife.spendPkHex,
            channelSsHex: reloadedLife.channelSsHex,
            counter: 15,
            opId: "op-tab-2",
            nowMs: claimNow + 10,
          });
          assert.equal(c2Retry.acquired, true);
          assert.equal(readContactsForEpoch(stLife, epAfterClaimRestore.epoch)[0].nextCounter, 15, "definite refusal MUST burn 0 counters");
        }
      }

      // 3) Concurrent same-epoch receipt appends (Astra Blocker #3) + receipt retention after quota failure (Claude NB #3)!
      {
        const innerR = makeMemoryStorage();
        appendReceiptForEpoch({ storage: innerR, epoch: "", memoryReceipts: [], receipt: { sig: "orig", timestampMs: 10 } });
        let injectedB = false;
        const racedR = {
          get length() { return innerR.length; },
          key: (i) => innerR.key(i),
          getItem: (k) => innerR.getItem(k),
          setItem: (k, v) => {
            if (!injectedB && k.includes("sigA")) {
              injectedB = true;
              appendReceiptForEpoch({ storage: innerR, epoch: "", memoryReceipts: [], receipt: { sig: "sigB", timestampMs: 20 } });
            }
            innerR.setItem(k, v);
          },
          removeItem: (k) => innerR.removeItem(k),
        };
        appendReceiptForEpoch({ storage: racedR, epoch: "", memoryReceipts: [], receipt: { sig: "sigA", timestampMs: 30 } });
        assert.deepEqual(
          readReceiptsForEpoch(innerR, "").map((r) => r.sig),
          ["sigA", "sigB", "orig"],
          "concurrent same-epoch receipt appends MUST retain ALL entries",
        );

        // Receipt retention across quota failure: save 1, fail 2, save 3 -> memory MUST retain [3, 2, 1]!
        const innerQ = makeMemoryStorage();
        let failSig2 = false;
        const flakyR = {
          get length() { return innerQ.length; },
          key: (i) => innerQ.key(i),
          getItem: (k) => innerQ.getItem(k),
          setItem: (k, v) => {
            if (failSig2) throw new Error("QuotaExceededError");
            innerQ.setItem(k, v);
          },
          removeItem: (k) => innerQ.removeItem(k),
        };
        let memR = appendReceiptForEpoch({ storage: flakyR, epoch: "", memoryReceipts: [], receipt: { sig: "r1", timestampMs: 1 } }).receipts;
        failSig2 = true;
        memR = appendReceiptForEpoch({ storage: flakyR, epoch: "", memoryReceipts: memR, receipt: { sig: "r2", timestampMs: 2 } }).receipts;
        failSig2 = false;
        memR = appendReceiptForEpoch({ storage: flakyR, epoch: "", memoryReceipts: memR, receipt: { sig: "r3", timestampMs: 3 } }).receipts;
        assert.deepEqual(memR.map((r) => r.sig), ["r3", "r2", "r1"]);
      }

      // 4) Stale-tab same-seed backup import (Astra Blocker #1):
      //    Tab A is stale on epoch "" (a:1), Tab B restored E1 (same seed S, a:9);
      //    Tab A imports older backup (S, a:3) reading LIVE disk epoch -> persisted counter MUST be 9 (NOT 3)!
      {
        const stStaleImport = makeMemoryStorage();
        const seedS = "55".repeat(32);
        writeSeedForEpoch({ storage: stStaleImport, epoch: "", seedHex: seedS, backedUp: true });
        saveContactsForEpoch({ storage: stStaleImport, epoch: "", memoryContacts: [], updates: [ch("a", 1, 100)] });
        const tabBRestore = replacePendingOpsJournal({
          storage: stStaleImport,
          ops: [{ operationId: "b-high", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: [] }],
          receipts: [{ sig: "high", timestampMs: 200 }],
          contacts: [ch("a", 9, 200)],
          seed: { seedHex: seedS, backedUp: true },
        });
        assert.equal(tabBRestore.persisted, true);

        // Stale Tab A (still holding journalEpoch = "" and memory [a:1]) reads LIVE epoch & seed before committing older backup [a:3]:
        const liveStored = readPendingOpsFromStorage(stStaleImport);
        const liveDiskSeed = readSeedForEpoch(stStaleImport, liveStored.epoch)?.seedHex;
        assert.equal(liveDiskSeed, seedS);
        const merged = mergeContactChannels(
          mergeContactChannels(readContactsForEpoch(stStaleImport, liveStored.epoch), [ch("a", 1, 100)]),
          [ch("a", 3, 150)],
        );
        const tabARestore = replacePendingOpsJournal({
          storage: stStaleImport,
          ops: [{ operationId: "a-old", status: "confirmed", createdAtMs: 150, updatedAtMs: 150, signatures: [] }],
          receipts: [{ sig: "old", timestampMs: 150 }],
          contacts: ContactChannelBook.fromJSON(merged).toJSON(),
          seed: { seedHex: seedS, backedUp: true },
        });
        assert.equal(tabARestore.persisted, true);
        assert.equal(readContactsForEpoch(stStaleImport, tabARestore.epoch).find((c) => c.spendPkHex.startsWith("a"))?.nextCounter, 9);
      }

      // 5) Legacy SEED_V1_KEY upgrade compatibility vs epoch-isolated v2 seed precedence & stale-epoch writeSeedForEpoch guard:
      {
        const stSeed = makeMemoryStorage({
          audren_demo_pending_op_v2_epoch: "e_pre_upgrade",
          audren_demo_seed_hex: "22".repeat(32),
          audren_demo_seed_backed_up: "22".repeat(32),
        });
        assert.deepEqual(readSeedForEpoch(stSeed, "e_pre_upgrade"), { seedHex: "22".repeat(32), backedUp: true });
        // Stale epoch writeSeedForEpoch MUST fail closed without clobbering active epoch!
        assert.equal(writeSeedForEpoch({ storage: stSeed, epoch: "", seedHex: "33".repeat(32), backedUp: false }), false);
        assert.equal(readSeedForEpoch(stSeed, "e_pre_upgrade")?.seedHex, "22".repeat(32));
        // Once a v2 seed is committed for a new epoch, v2 strictly supersedes legacy v1!
        const nextEp = replacePendingOpsJournal({
          storage: stSeed,
          ops: [],
          receipts: [],
          contacts: [],
          seed: { seedHex: "44".repeat(32), backedUp: true },
        });
        assert.equal(readSeedForEpoch(stSeed, nextEp.epoch)?.seedHex, "44".repeat(32));
      }
    }

    // Interleaving 6 (Equal createdAtMs tie-break immutability): completing a pruned equal-timestamp op MUST NOT displace surviving ops!
    const stEq = makeMemoryStorage();
    let eqMem = [];
    for (let i = 0; i <= 20; i++) {
      eqMem = upsertPendingOpsJournal({
        storage: stEq,
        memoryOps: eqMem,
        op: { operationId: `op-eq-${String(i).padStart(2, "0")}`, status: "uploading", createdAtMs: 5000, updatedAtMs: 5000, signatures: [] },
      });
    }
    assert.equal(eqMem.some((x) => x.operationId === "op-eq-00"), false);
    const afterDelayedEq = upsertPendingOpsJournal({
      storage: stEq,
      memoryOps: eqMem,
      op: { operationId: "op-eq-00", status: "confirmed", createdAtMs: 5000, updatedAtMs: 99999, signatures: ["sLate"], finalSignature: "sLate", slot: 99 },
    });
    assert.equal(afterDelayedEq.length, 20);
    assert.equal(afterDelayedEq.some((x) => x.operationId === "op-eq-00"), false);
    assert.equal(readPendingOpsFromStorage(stEq).ops.length, 20);
  }

  // Quota-failure recovery + reload: cancelled attempt A failed to persist while storage was full,
  // then storage recovers, retry B confirms -> reconcile MUST persist cancel:A so reload STILL sees A cancelled_local!
  {
    const rawMem = makeMemoryStorage();
    let failWrites = false;
    const flakyStorage = {
      get length() { return rawMem.length; },
      key: (i) => rawMem.key(i),
      getItem: (k) => rawMem.getItem(k),
      setItem: (k, v) => {
        if (failWrites) throw new Error("QuotaExceededError");
        rawMem.setItem(k, v);
      },
      removeItem: (k) => rawMem.removeItem(k),
    };
    const opA = { operationId: "op-attempt-A", status: "uploading", createdAtMs: 1000, updatedAtMs: 1000, nullifier0Hex: "aa".repeat(32), signatures: [] };
    let mem = upsertPendingOpsJournal({ storage: flakyStorage, memoryOps: [], op: opA });
    failWrites = true;
    mem = upsertPendingOpsJournal({ storage: flakyStorage, memoryOps: mem, op: { ...opA, status: "cancelled_local", updatedAtMs: 1500 } });
    // Storage still has uploading for A! Now storage recovers and retry B confirms.
    failWrites = false;
    const opB = { operationId: "op-attempt-B", status: "submitted", createdAtMs: 2000, updatedAtMs: 2000, nullifier0Hex: "aa".repeat(32), signatures: ["sigB"] };
    mem = upsertPendingOpsJournal({ storage: flakyStorage, memoryOps: mem, op: opB });
    const foldedForSync = foldPendingOps([readPendingOpsFromStorage(flakyStorage).ops, mem]);
    assert.deepEqual(
      foldedForSync.map((x) => [x.operationId, x.status]),
      [["op-attempt-B", "submitted"], ["op-attempt-A", "cancelled_local"]],
    );
    // Reconcile confirms B and leaves A cancelled_local -> MUST flush cancel:A to storage!
    reconcilePendingOpsJournal({
      storage: flakyStorage,
      memoryOps: mem,
      reconciledOps: [
        { ...opB, status: "confirmed", updatedAtMs: 2500 },
        { ...opA, status: "cancelled_local", updatedAtMs: 1500 },
      ],
    });
    // Simulate full page reload reading ONLY from storage!
    const reloaded = readPendingOpsFromStorage(rawMem).ops;
    assert.deepEqual(
      reloaded.map((x) => [x.operationId, x.status]),
      [["op-attempt-B", "confirmed"], ["op-attempt-A", "cancelled_local"]],
    );
  }

  // Legacy v1 (20 ops) + new v2 (20 ops) MUST migrate & retire legacy key so raw storage stays bounded <= 20!
  {
    const stLeg = makeMemoryStorage({
      audren_demo_pending_ops_v1: JSON.stringify(
        Array.from({ length: 20 }, (_, i) => ({
          operationId: `leg-${String(i).padStart(2, "0")}`,
          status: "confirmed",
          createdAtMs: 100 + i,
          updatedAtMs: 100 + i,
          signatures: [],
        })),
      ),
    });
    let memLeg = [];
    for (let i = 0; i < 20; i++) {
      memLeg = upsertPendingOpsJournal({
        storage: stLeg,
        memoryOps: memLeg,
        op: { operationId: `new-${String(i).padStart(2, "0")}`, status: "confirmed", createdAtMs: 1000 + i, updatedAtMs: 1000 + i, signatures: [] },
      });
    }
    assert.equal(stLeg.getItem("audren_demo_pending_ops_v1"), null);
    assert.equal(readPendingOpsFromStorage(stLeg).ops.length, 20);
  }

  // Atomic replacePendingOpsJournal rollback on mid-write quota error preserves ALL previous persisted ops
  // AND returns `{ persisted: false, ops: previous }` so memory and storage NEVER diverge!
  {
    const rawMem = makeMemoryStorage();
    upsertPendingOpsJournal({ storage: rawMem, memoryOps: [], op: { operationId: "prev-1", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: ["p1"], finalSignature: "p1" } });
    upsertPendingOpsJournal({ storage: rawMem, memoryOps: [], op: { operationId: "prev-2", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: ["p2"], finalSignature: "p2" } });
    let newWriteCount = 0;
    const flakyStorage = {
      get length() { return rawMem.length; },
      key: (i) => rawMem.key(i),
      getItem: (k) => rawMem.getItem(k),
      setItem: (k, v) => {
        if (k.includes("new-")) {
          newWriteCount += 1;
          if (newWriteCount === 2) throw new Error("QuotaExceededError");
        }
        rawMem.setItem(k, v);
      },
      removeItem: (k) => rawMem.removeItem(k),
    };
    const res = replacePendingOpsJournal({
      storage: flakyStorage,
      ops: [
        { operationId: "new-1", status: "confirmed", createdAtMs: 300, updatedAtMs: 300, signatures: [] },
        { operationId: "new-2", status: "confirmed", createdAtMs: 400, updatedAtMs: 400, signatures: [] },
        { operationId: "new-3", status: "confirmed", createdAtMs: 500, updatedAtMs: 500, signatures: [] },
      ],
    });
    assert.equal(res.persisted, false);
    assert.deepEqual(res.ops.map((x) => x.operationId), ["prev-2", "prev-1"]);
    const afterRollback = readPendingOpsFromStorage(rawMem).ops;
    assert.deepEqual(afterRollback.map((x) => x.operationId), ["prev-2", "prev-1"]);
  }

  // Tight byte-budget rollback with colliding shrink-then-grow keys (A: 3->2 sigs, B: 2->3 sigs, C fails):
  // shrink-first rollback MUST restore BOTH A (3 sigs) AND B (2 sigs) with ZERO extra peak quota!
  {
    const map = new Map();
    const totalBytes = () => {
      let n = 0;
      for (const [k, v] of map.entries()) n += k.length + v.length;
      return n;
    };
    let maxBytes = Infinity;
    const byteQuotaStorage = {
      get length() { return map.size; },
      key: (i) => Array.from(map.keys())[i] ?? null,
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => {
        const prev = map.get(k);
        const nextTotal = totalBytes() - (prev !== undefined ? k.length + prev.length : 0) + k.length + String(v).length;
        if (nextTotal > maxBytes) throw new Error("QuotaExceededError");
        map.set(k, String(v));
      },
      removeItem: (k) => map.delete(k),
    };
    const origA = { operationId: "coll-A", status: "confirmed", createdAtMs: 100, updatedAtMs: 100, signatures: ["sigA1111", "sigA2222", "sigA3333"], finalSignature: "sigA3333", slot: 10 };
    const origB = { operationId: "coll-B", status: "confirmed", createdAtMs: 200, updatedAtMs: 200, signatures: ["sigB1111", "sigB2222"], finalSignature: "sigB2222", slot: 20 };
    upsertPendingOpsJournal({ storage: byteQuotaStorage, memoryOps: [], op: origA });
    upsertPendingOpsJournal({ storage: byteQuotaStorage, memoryOps: [], op: origB });
    // Freeze quota at EXACT current byte usage (zero spare headroom!)
    maxBytes = totalBytes();
    const replA = { ...origA, signatures: ["sigA1111", "sigA2222"], finalSignature: "sigA2222", slot: 11 }; // shrinks!
    const replB = { ...origB, signatures: ["sigB1111", "sigB2222", "sigB3333"], finalSignature: "sigB3333", slot: 21 }; // grows into A's freed bytes!
    const replC = { operationId: "coll-C", status: "confirmed", createdAtMs: 300, updatedAtMs: 300, signatures: ["sigC1111"], finalSignature: "sigC1111", slot: 30 }; // exceeds quota!
    const res = replacePendingOpsJournal({ storage: byteQuotaStorage, ops: [replA, replB, replC] });
    assert.equal(res.persisted, false);
    const restored = readPendingOpsFromStorage(byteQuotaStorage).ops;
    assert.deepEqual(restored.map((x) => [x.operationId, x.signatures.length, x.finalSignature]), [
      ["coll-B", 2, "sigB2222"],
      ["coll-A", 3, "sigA3333"],
    ]);
  }

  // Withdrawal preview reuse MUST reject decimals or tokenProgram changes!
  const nowQ = Date.now();
  const realPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    targetAmt: 1_000_000n,
    notes: [makeNote(USDC_MINT, 1_000_000n, 0)],
    poolPauseState: PAUSE_STATE.OPEN,
    isDirect: false,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 1000n,
      feeAta: PROGRAM_ID,
      quoteId: "q-dec-1",
      ataRentLam: 0n,
      expiresAtMs: nowQ + 60_000,
      quotedAtMs: nowQ,
    }),
  });
  const previewRec = {
    mint: USDC_MINT,
    targetAmt: 1_000_000n,
    dstOwner: PROGRAM_ID,
    gatewayUrl: "https://gateway.audren.xyz",
    dstAtaMissing: false,
    escrowAtaMissing: false,
    notesKey: "0:1000000",
    poolPauseState: 0,
    transferFeeKey: "0:0:",
    decimals: 6,
    tokenProgram: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    plan: realPlan,
  };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRec, fresh: { ...previewRec, decimals: 9 }, isDirect: false, nowMs: nowQ }),
    false,
  );
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRec, fresh: { ...previewRec, tokenProgram: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }, isDirect: false, nowMs: nowQ }),
    false,
  );
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRec, fresh: { ...previewRec }, isDirect: false, nowMs: nowQ }),
    true,
  );
});

test("Multi-tab storage isolation: Web Lock & 2-key mutual exclusion, monotonic contact/card/permission floors, quota recovery, and atomic epoch switches", async () => {
  const pk = "aa".repeat(32);
  const ss = "bb".repeat(32);
  const longAudpq = `audpq1${"q".repeat(1999)}`;
  const mkContact = (nextCounter, unconfirmedGap = 0) => ({
    spendPkHex: pk,
    channelSsHex: ss,
    nextCounter,
    address: longAudpq,
    createdAtMs: 100,
    updatedAtMs: 100 + nextCounter,
    ...(unconfirmedGap > 0 ? { unconfirmedGap } : {}),
  });

  // 1) TRUE two-worker-thread SharedArrayBuffer race (20 controlled trials):
  //    BOTH workers genuinely execute `acquireContactCounterClaim`, BOTH write their own disjoint
  //    AND fixed claim keys concurrently, AND an earlier unrelated key is deleted mid-scan ->
  //    0/20 dual acquisitions!
  {
    const trials = 20;
    const sab = new SharedArrayBuffer(16 * 4 * trials);
    const workerCode = `
      import { workerData, parentPort } from "node:worker_threads";
      const { acquireContactCounterClaim, contactClaimKey } = await import(workerData.modUrl);
      const { id, n, buf, pk, ss, c } = workerData;
      const fixed = contactClaimKey("", pk, ss, c);
      const keys = ["unrelated", contactClaimKey("", pk, ss, c, "a"), contactClaimKey("", pk, ss, c, "b"), fixed];
      const results = [];
      for (let i = 0; i < n; i++) {
        const a = new Int32Array(buf, i * 16 * 4, 16);
        const get = (j) => Atomics.load(a, j);
        const set = (j, v) => { Atomics.store(a, j, v); Atomics.notify(a, j); };
        const wait = (j, goal) => {
          let val;
          while ((val = get(j)) !== goal) {
            if (Atomics.wait(a, j, val, 5000) === "timed-out") throw new Error("stalled " + j);
          }
        };
        const both = (j) => { Atomics.add(a, j, 1); Atomics.notify(a, j); wait(j, 2); };
        set(0, 1);
        both(4);
        const order = () => keys.filter((_, j) => get(j));
        let afterFixed = false;
        const storage = {
          get length() { return order().length; },
          key(index) {
            if (id === 2 && afterFixed && index === 1 && get(0) === 1) {
              set(0, 0);
              set(8, 1);
            }
            const k = order()[index] ?? null;
            if (id === 2 && afterFixed && index === 0 && k === keys[1]) set(10, 1);
            return k;
          },
          getItem(k) {
            const idx = keys.indexOf(k);
            if (idx < 0 || !get(idx)) return null;
            return idx === 0 ? "unused" : JSON.stringify({ opId: get(idx) === 1 ? "a" : "b", expiresAtMs: 310000 });
          },
          setItem(k) {
            const idx = keys.indexOf(k);
            if (idx === id) {
              both(5);
              set(idx, id);
              both(6);
            } else if (idx === 3) {
              both(13);
              if (id === 1) { set(3, id); set(11, 1); } else { wait(11, 1); set(3, id); }
              both(7);
              afterFixed = true;
              if (id === 1) wait(12, 1);
            } else {
              throw new Error("Unexpected key " + k);
            }
          },
          removeItem(k) {
            const idx = keys.indexOf(k);
            if (idx >= 0) set(idx, 0);
          },
        };
        results.push(acquireContactCounterClaim({ storage, spendPkHex: pk, channelSsHex: ss, epoch: "", counter: c, opId: id === 1 ? "a" : "b", nowMs: 10000 }));
        if (id === 2) set(12, 1);
      }
      parentPort.postMessage(results);
    `;
    const workers = [1, 2].map(
      (id) =>
        new Worker(workerCode, {
          eval: true,
          workerData: { id, n: trials, buf: sab, pk, ss, c: 5, modUrl: WITHDRAWAL_PLAN_URL },
        }),
    );
    const out = await Promise.all(
      workers.map(
        (w) =>
          new Promise((resolve, reject) => {
            w.once("message", resolve);
            w.once("error", reject);
          }),
      ),
    );
    let dual = 0;
    for (let i = 0; i < trials; i++) {
      const a = new Int32Array(sab, i * 16 * 4, 16);
      assert.equal(a[6], 2, `trial ${i}: BOTH workers MUST have written their own disjoint claim key`);
      assert.equal(a[7], 2, `trial ${i}: BOTH workers MUST have written the fixed claim key`);
      assert.equal(a[8], 1, `trial ${i}: unrelated key MUST have been deleted mid-scan`);
      if (out[0][i].acquired && out[1][i].acquired) dual += 1;
    }
    assert.equal(dual, 0, "2-worker concurrent race with mid-scan deletion MUST have 0 dual wins");

    // Verify clean sequential acquisition grants Tab A and blocks Tab B
    const clean = makeMemoryStorage();
    const a = acquireContactCounterClaim({ storage: clean, epoch: "", spendPkHex: pk, channelSsHex: ss, counter: 5, opId: "op-a", nowMs: 10_000 });
    const b = acquireContactCounterClaim({ storage: clean, epoch: "", spendPkHex: pk, channelSsHex: ss, counter: 5, opId: "op-b", nowMs: 10_000 });
    assert.equal(a.acquired, true);
    assert.equal(b.acquired, false);
    assert.equal(b.reason, "claimed_by_other");
  }

  // 2) Web Locks (`withContactChannelLock`): keyed strictly by `spendPkHex` so even if a restore
  //    replaces `channelSsHex` (`ss -> ss2`), a second caller for the SAME recipient `spendPkHex`
  //    is STILL serialized (`acquired: false`) while the first holds the lock!
  {
    const ss2 = "cc".repeat(32);
    let secondResult = null;
    const r1 = await withContactChannelLock({
      spendPkHex: pk,
      channelSsHex: ss,
      fn: async () => {
        secondResult = await withContactChannelLock({
          spendPkHex: pk,
          channelSsHex: ss2,
          fn: async () => "should-not-run",
        });
        return "winner";
      },
    });
    assert.deepEqual(r1, { acquired: true, value: "winner" });
    if (typeof navigator !== "undefined" && typeof navigator.locks?.request === "function") {
      assert.deepEqual(secondResult, { acquired: false }, "native Web Locks MUST serialize same spendPkHex even on channel replacement");
    }
    const r3 = await withContactChannelLock({
      spendPkHex: pk,
      channelSsHex: ss2,
      fn: async () => "after-release",
    });
    assert.deepEqual(r3, { acquired: true, value: "after-release" });
  }

  // 3) Padded quota reservation + 2-stage shrink (floor + full contact) across tight budgets:
  //    EVERY budget MUST either fail closed BEFORE broadcast (`storage_full`) OR guarantee BOTH
  //    permanent `advanceContactChannelFloor` AND `saveContactsForEpoch` succeed!
  for (const freeBytes of [0, 100, 156, 300, 642, 1200, 2000, 2350, 2700, 2900, 3100, 3500, 5000]) {
    const map = new Map();
    const usedBytes = () => {
      let n = 0;
      for (const [k, v] of map.entries()) n += k.length + v.length;
      return n;
    };
    let maxBytes = Infinity;
    const qStore = {
      get length() { return map.size; },
      key: (i) => Array.from(map.keys())[i] ?? null,
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => {
        const prev = map.get(k);
        const nextTotal = usedBytes() - (prev !== undefined ? k.length + prev.length : 0) + k.length + String(v).length;
        if (nextTotal > maxBytes) throw new Error("QuotaExceededError");
        map.set(k, String(v));
      },
      removeItem: (k) => map.delete(k),
    };
    const ep = replacePendingOpsJournal({
      storage: qStore,
      ops: [],
      receipts: [],
      contacts: [mkContact(5)],
      seed: { seedHex: "22".repeat(32), backedUp: true },
    });
    assert.equal(ep.persisted, true);
    const nextEntry = mkContact(6, 1);
    const contactReserve =
      contactItemKey(ep.epoch, pk, nextEntry.nextCounter, ss).length +
      JSON.stringify(nextEntry).length +
      128;
    const floorReserve = contactFloorKey(pk, ss).length + 160;
    maxBytes = usedBytes() + freeBytes;

    const claim = acquireContactCounterClaim({
      storage: qStore,
      epoch: ep.epoch,
      spendPkHex: pk,
      channelSsHex: ss,
      counter: 5,
      opId: "op-quota",
      reserveBytes: contactReserve + floorReserve,
      nowMs: 20_000,
    });
    if (!claim.acquired) {
      assert.equal(claim.reason, "storage_full", `budget ${freeBytes} should fail closed with storage_full`);
      continue;
    }
    // Stage 1: pre-broadcast permanent floor write (shrinking claim to keep contactReserve intact if needed)
    let fl = advanceContactChannelFloor({
      storage: qStore,
      spendPkHex: pk,
      channelSsHex: ss,
      nextCounter: 6,
      unconfirmedGap: 1,
      opId: "op-quota",
    });
    if (!fl.persisted) {
      shrinkContactCounterClaimForCommit({
        storage: qStore,
        epoch: ep.epoch,
        spendPkHex: pk,
        channelSsHex: ss,
        counter: 5,
        opId: "op-quota",
        keepPadBytes: contactReserve,
        nowMs: 20_000,
      });
      fl = advanceContactChannelFloor({
        storage: qStore,
        spendPkHex: pk,
        channelSsHex: ss,
        nextCounter: 6,
        unconfirmedGap: 1,
        opId: "op-quota",
      });
    }
    assert.equal(fl.persisted, true, `budget ${freeBytes}: pre-broadcast floor MUST fit`);

    // Stage 2: persist full contact record (shrinking claim to 0 pad while staying active & locked!)
    let saved = saveContactsForEpoch({
      storage: qStore,
      epoch: ep.epoch,
      memoryContacts: [mkContact(5)],
      updates: [nextEntry],
    });
    if (!saved.persisted) {
      assert.equal(
        shrinkContactCounterClaimForCommit({
          storage: qStore,
          epoch: ep.epoch,
          spendPkHex: pk,
          channelSsHex: ss,
          counter: 5,
          opId: "op-quota",
          keepPadBytes: 0,
          nowMs: 20_000,
        }),
        true,
      );
      assert.equal(
        hasActiveContactCounterClaim({
          storage: qStore,
          epoch: ep.epoch,
          spendPkHex: pk,
          channelSsHex: ss,
          counter: 5,
          excludeOpId: "op-tab-2",
          nowMs: 20_000,
        }),
        true,
      );
      saved = saveContactsForEpoch({
        storage: qStore,
        epoch: ep.epoch,
        memoryContacts: [mkContact(5)],
        updates: [nextEntry],
      });
    }
    assert.equal(saved.persisted, true, `budget ${freeBytes}: full contact MUST persist after shrink`);
    assert.equal(readContactsForEpoch(qStore, ep.epoch)[0]?.nextCounter, 6);
    releaseContactCounterClaim({
      storage: qStore,
      epoch: ep.epoch,
      spendPkHex: pk,
      channelSsHex: ss,
      counter: 5,
      opId: "op-quota",
    });
  }

  // 4) Permanent non-expiring contact floor survives:
  //    (a) wallet switch mid-relay (A -> B -> restore old A backup at counter 5) -> lifts 5 -> 6!
  //    (b) >5 minute wait (past CONTACT_CLAIM_TTL_MS = 300s) -> STILL blocks counter 5 (`counter_moved`)!
  //    (c) definite pre-broadcast refusal rolls owned floor back 6 -> 5 (`0` burned)!
  //    (d) same-counter expired claim pruning actually deletes expired claim keys on counter 5!
  {
    const st = makeMemoryStorage();
    const epA = replacePendingOpsJournal({
      storage: st,
      ops: [],
      receipts: [],
      contacts: [mkContact(5)],
      cards: { cardA: 9 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(epA.persisted, true);

    // Pre-broadcast refusal test: provisional floor 5 -> 6 MUST NOT freeze into a concurrent same-seed
    // restore OR sibling-tab sync (`includeProvisionalFloors: false`), while STILL protecting counter 5
    // on crash/reload (`includeProvisionalFloors: true`), AND reverting cleanly to 5 on definite refusal!
    assert.equal(
      advanceContactChannelFloor({
        storage: st,
        spendPkHex: pk,
        channelSsHex: ss,
        nextCounter: 6,
        unconfirmedGap: 1,
        opId: "op-refused",
        provisional: true,
      }).persisted,
      true,
    );
    // Crash/reload read (default `includeProvisionalFloors: true`) sees 6; sibling/restore read sees 5!
    assert.equal(readContactsForEpoch(st, epA.epoch)[0]?.nextCounter, 6);
    assert.equal(readContactsForEpoch(st, epA.epoch, { includeProvisionalFloors: false })[0]?.nextCounter, 5);
    const concurrentRestoreDuringProvisional = replacePendingOpsJournal({
      storage: st,
      ops: [],
      receipts: [],
      contacts: [mkContact(5)],
      cards: { cardA: 9 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(concurrentRestoreDuringProvisional.persisted, true);
    assert.equal(
      revertContactChannelFloorIfOwned({
        storage: st,
        spendPkHex: pk,
        channelSsHex: ss,
        expectedNextCounter: 6,
        revertToCounter: 5,
        revertGap: 0,
        opId: "op-refused",
      }),
      true,
    );
    assert.equal(readContactChannelFloor(st, pk, ss)?.minNextCounter, 5);
    assert.equal(
      readContactsForEpoch(st, concurrentRestoreDuringProvisional.epoch)[0]?.nextCounter,
      5,
      "concurrent restore during provisional floor MUST remain at 5 after definite refusal rollback",
    );

    // Actual broadcast: bump permanent floor 5 -> 6 BEFORE relay!
    assert.equal(
      advanceContactChannelFloor({ storage: st, spendPkHex: pk, channelSsHex: ss, nextCounter: 6, unconfirmedGap: 1, opId: "op-live" }).persisted,
      true,
    );
    // Mid-relay wallet switch to Wallet B (NO matching channel!) — deletes Wallet A epoch & cards!
    const epB = replacePendingOpsJournal({
      storage: st,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { cardB: 2 },
      seed: { seedHex: "bb".repeat(32), backedUp: true },
    });
    assert.equal(epB.persisted, true);
    assert.deepEqual(readCardsForEpoch(st, epB.epoch), { cardB: 2 }, "Wallet B cards MUST NOT contain Wallet A cards");

    // 10 minutes later (2x past 300s claim TTL!), restore Wallet A's OLD backup (counter 5, cardA: 9):
    const epA2 = replacePendingOpsJournal({
      storage: st,
      ops: [],
      receipts: [],
      contacts: [mkContact(5)],
      cards: { cardA: 9 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(epA2.persisted, true);
    assert.deepEqual(readCardsForEpoch(st, epA2.epoch), { cardA: 9 }, "Restored Wallet A cards MUST NOT contain Wallet B cards");
    // Permanent floor MUST lift restored backup counter 5 -> 6 automatically!
    assert.equal(readContactsForEpoch(st, epA2.epoch)[0]?.nextCounter, 6);
    assert.equal(readContactsForEpoch(st, epA2.epoch)[0]?.unconfirmedGap, 1);
    const reuseAfter10Min = acquireContactCounterClaim({
      storage: st,
      epoch: epA2.epoch,
      spendPkHex: pk,
      channelSsHex: ss,
      counter: 5,
      opId: "op-reuse-10m",
      nowMs: 1_000_000,
    });
    assert.equal(reuseAfter10Min.acquired, false);
    assert.equal(reuseAfter10Min.reason, "counter_moved");
    // Session-only `applyContactFloors` ALSO lifts stale memory contact 5 -> 6 so session-only tab never gets stuck!
    const liftedSession = applyContactFloors(st, [mkContact(5)]);
    assert.equal(liftedSession[0].nextCounter, 6);
    // Confirmation on counter 6 resets floor gap to 0!
    assert.equal(
      advanceContactChannelFloor({ storage: st, spendPkHex: pk, channelSsHex: ss, nextCounter: 7, unconfirmedGap: 0 }).persisted,
      true,
    );
    assert.equal(readContactChannelFloor(st, pk, ss)?.unconfirmedGap, 0);

    // Same-counter expired claim pruning: seed expired fixed + disjoint claims on counter 7,
    // then acquire counter 7 AFTER expiry -> MUST prune BOTH expired keys and succeed!
    const expFixed = contactClaimKey(epA2.epoch, pk, ss, 7);
    const expDisjoint = contactClaimKey(epA2.epoch, pk, ss, 7, "op-expired-old");
    st.setItem(expFixed, JSON.stringify({ opId: "op-expired-old", expiresAtMs: 50_000 }));
    st.setItem(expDisjoint, JSON.stringify({ opId: "op-expired-old", expiresAtMs: 50_000 }));
    const fresh7 = acquireContactCounterClaim({
      storage: st,
      epoch: epA2.epoch,
      spendPkHex: pk,
      channelSsHex: ss,
      counter: 7,
      opId: "op-fresh-7",
      nowMs: 500_000,
    });
    assert.equal(fresh7.acquired, true);
    assert.equal(st.getItem(expDisjoint), null, "expired disjoint claim on counter 7 MUST be pruned");
    assert.equal(JSON.parse(st.getItem(expFixed)).opId, "op-fresh-7");
  }

  // 5) Per-epoch atomic cards rollback on quota failure + `saveContactsForEpoch({ storage: null })` -> `persisted: false`
  {
    const nullSave = saveContactsForEpoch({
      storage: null,
      epoch: "session_1",
      memoryContacts: [mkContact(5)],
      updates: [mkContact(6, 1)],
    });
    assert.equal(nullSave.persisted, false, "null storage MUST report persisted: false");

    const base = makeMemoryStorage();
    const ep1 = replacePendingOpsJournal({
      storage: base,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { walletACard: 4 },
      seed: { seedHex: "11".repeat(32), backedUp: true },
    });
    assert.equal(ep1.persisted, true);
    // Quota failure right on the cards key rolls back the ENTIRE Wallet B restore so disk stays 100% Wallet A!
    const failOnCards = {
      get length() { return base.length; },
      key: (i) => base.key(i),
      getItem: (k) => base.getItem(k),
      setItem: (k, v) => {
        if (k.startsWith("audren_demo_cards_v2:ep:")) throw new Error("QuotaExceededError");
        base.setItem(k, v);
      },
      removeItem: (k) => base.removeItem(k),
    };
    const failedImportB = replacePendingOpsJournal({
      storage: failOnCards,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { walletBCard: 7 },
      seed: { seedHex: "22".repeat(32), backedUp: true },
    });
    assert.equal(failedImportB.persisted, false);
    assert.equal(readPendingOpsFromStorage(base).epoch, ep1.epoch);
    assert.equal(readSeedForEpoch(base, ep1.epoch)?.seedHex, "11".repeat(32));
    assert.deepEqual(readCardsForEpoch(base, ep1.epoch), { walletACard: 4 });

    // Once space is freed, retrying Wallet B commits cleanly with ZERO Wallet A card contamination!
    const okB = replacePendingOpsJournal({
      storage: base,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { walletBCard: 7 },
      seed: { seedHex: "22".repeat(32), backedUp: true },
    });
    assert.equal(okB.persisted, true);
    assert.deepEqual(readCardsForEpoch(base, okB.epoch), { walletBCard: 7 });
    // Stale tab trying `saveCardsForEpoch` against old Wallet A epoch MUST NOT overwrite Wallet B's cards!
    const staleTap = saveCardsForEpoch({ storage: base, epoch: ep1.epoch, cards: { walletACard: 5 } });
    assert.equal(staleTap.epochChanged, true);
    assert.equal(staleTap.persisted, false);
    assert.deepEqual(readCardsForEpoch(base, okB.epoch), { walletBCard: 7 });

    // 6) Permanent per-`cardPda` floor survives A tap (#0,#1,#2 -> 3) -> New seed B -> Restore A -> next index = 3!
    //    AND same-seed concurrent card tap (9 -> 10) during `replacePendingOpsJournal` staging MUST NOT roll back!
    const cardSt = makeMemoryStorage();
    const epCardA = replacePendingOpsJournal({
      storage: cardSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaCardA: 3 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(epCardA.persisted, true);
    assert.equal(readCardFloor(cardSt, "pdaCardA"), 3);
    // Switch to Wallet B (deletes Wallet A epoch)
    const epCardB = replacePendingOpsJournal({
      storage: cardSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "bb".repeat(32), backedUp: true },
    });
    assert.equal(epCardB.persisted, true);
    // Wallet B MUST NOT see Wallet A's card, while Wallet A's permanent `cardPda` floor stays 3!
    assert.deepEqual(readCardsForEpoch(cardSt, epCardB.epoch), {});
    assert.equal(readCardFloor(cardSt, "pdaCardA"), 3);
    assert.deepEqual(applyCardFloors(cardSt, { pdaCardA: 0 }), { pdaCardA: 3 });

    // Same-seed concurrent tap during staging (tap writes 10 into epBase while restore stages 9 -> MUST catch up to 10!)
    const epBase = replacePendingOpsJournal({
      storage: cardSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaCardA: 9 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(epBase.persisted, true);
    let injectedCardTap = false;
    const racedCardSt = {
      get length() { return cardSt.length; },
      key: (i) => cardSt.key(i),
      getItem: (k) => cardSt.getItem(k),
      setItem: (k, v) => {
        if (!injectedCardTap && k === "audren_demo_pending_op_v2_epoch") {
          injectedCardTap = true;
          saveCardsForEpoch({ storage: cardSt, epoch: epBase.epoch, cards: { pdaCardA: 10 } });
        }
        cardSt.setItem(k, v);
      },
      removeItem: (k) => cardSt.removeItem(k),
    };
    const epAfterRace = replacePendingOpsJournal({
      storage: racedCardSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaCardA: 9 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.equal(injectedCardTap, true);
    assert.equal(epAfterRace.persisted, true);
    assert.equal(readCardsForEpoch(cardSt, epAfterRace.epoch).pdaCardA, 10, "Step 2b MUST fold same-seed concurrent card advance 9 -> 10");
    assert.equal(readCardFloor(cardSt, "pdaCardA"), 10);
    assert.equal(advanceCardFloor(cardSt, "pdaCardA", 11), true);
    assert.equal(readCardFloor(cardSt, "pdaCardA"), 11);
  }

  // 7) Card floor migration, concurrent reservations, cross-wallet isolation, and quota recovery:
  //    (a) Legacy `audren_demo_card_indices_v1` migration before `deleteEpochs` deletes it on A -> B -> A!
  //    (b) True 2-worker `reserveCardTapIndex` mutual exclusion at #3 (0/20 dual reservations) + quota fail-closed!
  //    (c) Overlapping cross-wallet restores (B superseded by A at flip) NEVER mix B's cards into A or A's contacts into B!
  //    (d) Refused op cancellation updates carried `uploading` op across same-seed epoch flip AND succeeds under tight quota after claim release!
  {
    // (a) Legacy upgrade -> A -> B -> A preserves floor = 3 (never resets to 0!)
    const upgSt = makeMemoryStorage({
      audren_demo_seed_hex: "aa".repeat(32),
      audren_demo_card_indices_v1: JSON.stringify({ pdaLegacyA: 3 }),
    });
    const swB = replacePendingOpsJournal({
      storage: upgSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "bb".repeat(32), backedUp: true },
    });
    assert.equal(swB.persisted, true);
    assert.equal(upgSt.getItem("audren_demo_card_indices_v1"), null, "legacy v1 key cleaned up");
    assert.equal(readCardFloor(upgSt, "pdaLegacyA"), 3, "legacy card floor MUST survive A -> B switch");
    assert.deepEqual(applyCardFloors(upgSt, { pdaLegacyA: 0 }), { pdaLegacyA: 3 });

    // (b) 2-worker concurrent `reserveCardTapIndex` race at #3 -> 0/20 dual reservations of #3!
    const cardTrials = 20;
    const cardSab = new SharedArrayBuffer(16 * 4 * cardTrials);
    const cardWorkerCode = `
      import { workerData, parentPort } from "node:worker_threads";
      const { reserveCardTapIndex } = await import(workerData.modUrl);
      const { id, n, buf, pda } = workerData;
      const fixed3 = "audren_demo_card_claim_v1:" + pda + ":3";
      const keys = ["audren_demo_card_claim_v1:" + pda + ":3:w1", "audren_demo_card_claim_v1:" + pda + ":3:w2", fixed3, "audren_demo_card_floor_v1:" + pda];
      const out = [];
      for (let i = 0; i < n; i++) {
        const a = new Int32Array(buf, i * 16 * 4, 16);
        const get = (j) => Atomics.load(a, j);
        const set = (j, v) => { Atomics.store(a, j, v); Atomics.notify(a, j); };
        const wait = (j, goal) => {
          let val;
          while ((val = get(j)) !== goal) {
            if (Atomics.wait(a, j, val, 5000) === "timed-out") throw new Error("card stalled " + j);
          }
        };
        const both = (j) => { Atomics.add(a, j, 1); Atomics.notify(a, j); wait(j, 2); };
        set(3, 3); // initial floor = 3
        both(4);
        const present = () => keys.filter((_, j) => get(j) > 0);
        const storage = {
          get length() { return present().length; },
          key(idx) { return present()[idx] ?? null; },
          getItem(k) {
            const idx = keys.indexOf(k);
            if (idx < 0 || get(idx) === 0) return null;
            if (idx === 3) return JSON.stringify({ minNextIndex: get(3) });
            return JSON.stringify({ opId: get(idx) === 1 ? "w1" : "w2", expiresAtMs: 999_999 });
          },
          setItem(k, v) {
            const idx = keys.indexOf(k);
            if (idx === id - 1) {
              both(5);
              set(idx, id);
              both(6);
            } else if (idx === 2) {
              both(7);
              if (id === 1) { set(2, 1); set(8, 1); } else { wait(8, 1); set(2, 2); }
              both(9);
            } else if (idx === 3) {
              set(3, JSON.parse(v).minNextIndex);
            }
          },
          removeItem(k) {
            const idx = keys.indexOf(k);
            if (idx >= 0 && idx < 3) set(idx, 0);
          },
        };
        out.push(reserveCardTapIndex({ storage, cardPda: pda, minIndex: 3, opId: id === 1 ? "w1" : "w2", nowMs: 1000 }));
      }
      parentPort.postMessage(out);
    `;
    const cardWorkers = [1, 2].map(
      (id) =>
        new Worker(cardWorkerCode, {
          eval: true,
          workerData: { id, n: cardTrials, buf: cardSab, pda: "pdaRaceCard", modUrl: WITHDRAWAL_PLAN_URL },
        }),
    );
    const cardRes = await Promise.all(
      cardWorkers.map(
        (w) =>
          new Promise((resolve, reject) => {
            w.once("message", resolve);
            w.once("error", reject);
          }),
      ),
    );
    let dualCard3 = 0;
    for (let i = 0; i < cardTrials; i++) {
      const r1 = cardRes[0][i];
      const r2 = cardRes[1][i];
      if (r1.reserved && r2.reserved && r1.index === r2.index) dualCard3 += 1;
    }
    assert.equal(dualCard3, 0, "concurrent card taps MUST NEVER reserve the same LMS index");
    // Quota failure on `cardFloor` (after claim keys succeed!) MUST fail closed (`storage_full`) with zero lingering claim keys!
    const fullCardBacking = makeMemoryStorage();
    const fullCardSt = {
      get length() { return fullCardBacking.length; },
      key: (i) => fullCardBacking.key(i),
      getItem: (k) => fullCardBacking.getItem(k),
      setItem: (k, v) => {
        if (k.startsWith("audren_demo_card_floor_v1:")) throw new Error("QuotaExceededError");
        fullCardBacking.setItem(k, v);
      },
      removeItem: (k) => fullCardBacking.removeItem(k),
    };
    const quotaTap = reserveCardTapIndex({ storage: fullCardSt, cardPda: "pdaFull", minIndex: 0, opId: "op-full", nowMs: 1000 });
    assert.equal(quotaTap.reserved, false);
    assert.equal(quotaTap.reason, "storage_full");
    assert.equal(fullCardBacking.length, 0, "temporary card claim keys MUST be cleaned up on storage_full");
    const exhaustedTap = reserveCardTapIndex({ storage: fullCardBacking, cardPda: "pdaMax", minIndex: 1024, opId: "op-max", nowMs: 1000 });
    assert.equal(exhaustedTap.reserved, false);
    assert.equal(exhaustedTap.reason, "exhausted");
    // Native `withCardTapLock` serializes concurrent taps on the same `cardPda` via `navigator.locks`!
    const heldCardLocks = new Set();
    const origCardNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        locks: {
          async request(name, opts, cb) {
            if (opts?.ifAvailable && heldCardLocks.has(name)) return cb(null);
            heldCardLocks.add(name);
            try {
              return await cb({ name });
            } finally {
              heldCardLocks.delete(name);
            }
          },
        },
      },
    });
    try {
      let releaseCardLock;
      const cardBarrier = new Promise((r) => { releaseCardLock = r; });
      const lock1 = withCardTapLock({ cardPda: "pdaLock1", fn: async () => { await cardBarrier; return "ok"; } });
      const lock2 = await withCardTapLock({ cardPda: "pdaLock1", fn: () => "second" });
      assert.equal(lock2.acquired, false, "second concurrent card tap MUST lose native card Web Lock");
      releaseCardLock();
      const lock1Res = await lock1;
      assert.equal(lock1Res.acquired, true);
    } finally {
      if (origCardNav) Object.defineProperty(globalThis, "navigator", origCardNav);
      else delete globalThis.navigator;
    }

    // (c) Overlapping cross-wallet restores (B flips, A supersedes B before B's Step 2b):
    //     A's active epoch cards MUST NOT contain B's cards, and B's return MUST NOT contain A's contacts!
    const ovSt = makeMemoryStorage();
    replacePendingOpsJournal({
      storage: ovSt,
      ops: [],
      receipts: [],
      contacts: [mkContact(5)],
      cards: { pdaA: 3 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    let injectedWinnerA = false;
    const contactB = {
      spendPkHex: "cc".repeat(32),
      channelSsHex: "dd".repeat(32),
      nextCounter: 2,
      createdAtMs: 200,
      updatedAtMs: 200,
    };
    const hookedOv = {
      get length() { return ovSt.length; },
      key: (i) => ovSt.key(i),
      getItem: (k) => ovSt.getItem(k),
      setItem: (k, v) => {
        ovSt.setItem(k, v);
        if (!injectedWinnerA && k === "audren_demo_pending_op_v2_epoch") {
          injectedWinnerA = true;
          // Winner A flips right after losing B flipped!
          replacePendingOpsJournal({
            storage: ovSt,
            ops: [],
            receipts: [],
            contacts: [],
            cards: {},
            seed: { seedHex: "aa".repeat(32), backedUp: true },
          });
        }
      },
      removeItem: (k) => ovSt.removeItem(k),
    };
    const losingB = replacePendingOpsJournal({
      storage: hookedOv,
      ops: [],
      receipts: [],
      contacts: [contactB],
      cards: { pdaB: 7 },
      seed: { seedHex: "bb".repeat(32), backedUp: true },
    });
    assert.equal(injectedWinnerA, true);
    const liveWinEp = readPendingOpsFromStorage(ovSt).epoch;
    assert.equal(readSeedForEpoch(ovSt, liveWinEp)?.seedHex, "aa".repeat(32));
    assert.equal(readCardsForEpoch(ovSt, liveWinEp).pdaB, undefined, "Winner A cards MUST NOT contain losing B's pdaB");
    assert.equal(readCardsForEpoch(ovSt, liveWinEp).pdaA, 3, "Winner A cards MUST preserve pdaA: 3");
    assert.deepEqual(
      (losingB.contacts ?? []).map((x) => x.spendPkHex),
      ["cc".repeat(32)],
      "Losing B return MUST NOT contain Winner A's contacts",
    );

    // (d) Refused op cancellation updates carried `uploading` op across same-seed epoch flip AND tight 0-byte quota!
    const refSt = makeMemoryStorage();
    const uploadingOp = {
      operationId: "send-refused-1",
      status: "uploading",
      createdAtMs: 100,
      updatedAtMs: 100,
      signatures: [],
    };
    const epRef0 = replacePendingOpsJournal({
      storage: refSt,
      ops: [uploadingOp],
      receipts: [],
      contacts: [mkContact(5)],
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    // Mid-relay same-seed restore carries `uploadingOp` into `epRef1`!
    const epRef1 = replacePendingOpsJournal({
      storage: refSt,
      ops: [uploadingOp],
      receipts: [],
      contacts: [mkContact(5)],
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    assert.notEqual(epRef1.epoch, epRef0.epoch);
    // Refusal cancels against stale `epRef0` -> MUST carry cancellation into `epRef1`!
    const cancelled = upsertPendingOpsJournalState({
      storage: refSt,
      memoryOps: [uploadingOp],
      op: { ...uploadingOp, status: "cancelled_local", updatedAtMs: 200 },
      expectedEpoch: epRef0.epoch,
    });
    assert.equal(cancelled.epoch, epRef1.epoch);
    assert.equal(readPendingOpsFromStorage(refSt).ops[0]?.status, "cancelled_local");

    // Tight EXACT 0-byte free quota (no padded claim!) -> `:init:` freed so compact `:cancel:` tombstone persists!
    const tightCancelBase = makeMemoryStorage();
    const epTight = replacePendingOpsJournal({
      storage: tightCancelBase,
      ops: [uploadingOp],
      receipts: [],
      contacts: [],
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    const usedBytes = (() => {
      let n = 0;
      for (let i = 0; i < tightCancelBase.length; i++) {
        const k = tightCancelBase.key(i);
        n += k.length + (tightCancelBase.getItem(k)?.length ?? 0);
      }
      return n;
    })();
    const maxBytes = usedBytes; // ZERO spare characters!
    const tightCancelSt = {
      get length() { return tightCancelBase.length; },
      key: (i) => tightCancelBase.key(i),
      getItem: (k) => tightCancelBase.getItem(k),
      setItem: (k, v) => {
        let cur = 0;
        for (let i = 0; i < tightCancelBase.length; i++) {
          const ek = tightCancelBase.key(i);
          if (ek !== k) cur += ek.length + (tightCancelBase.getItem(ek)?.length ?? 0);
        }
        if (cur + k.length + v.length > maxBytes) throw new Error("QuotaExceededError");
        tightCancelBase.setItem(k, v);
      },
      removeItem: (k) => tightCancelBase.removeItem(k),
    };
    upsertPendingOpsJournalState({
      storage: tightCancelSt,
      memoryOps: [uploadingOp],
      op: { ...uploadingOp, status: "cancelled_local", updatedAtMs: 250 },
      expectedEpoch: epTight.epoch,
    });
    const afterTightCancel = readPendingOpsFromStorage(tightCancelBase).ops;
    assert.equal(afterTightCancel.length, 1, "0-byte free cancellation MUST persist compact tombstone instead of vanishing");
    assert.equal(afterTightCancel.some((x) => x.status === "uploading"), false, "0-byte free quota MUST NEVER leave a refused op stuck as uploading");
    assert.equal(afterTightCancel[0]?.status, "cancelled_local");

    // (e) Scoped provisional floor isolation (`includeProvisionalForSpendPkHex`):
    //     Bob's live `provisional: true` floor `6` MUST NOT leak into Carol's send or `saveContactsForEpoch`,
    //     while Bob's own locked send DOES observe Bob's orphaned provisional floor `6`!
    const provIsoSt = makeMemoryStorage();
    const bobC = { spendPkHex: "11".repeat(32), channelSsHex: "22".repeat(32), nextCounter: 5, createdAtMs: 1, updatedAtMs: 1 };
    const carolC = { spendPkHex: "33".repeat(32), channelSsHex: "44".repeat(32), nextCounter: 2, createdAtMs: 1, updatedAtMs: 1 };
    const epIso = replacePendingOpsJournal({
      storage: provIsoSt,
      ops: [],
      receipts: [],
      contacts: [bobC, carolC],
      seed: { seedHex: "aa".repeat(32), backedUp: true },
    });
    advanceContactChannelFloor({
      storage: provIsoSt,
      spendPkHex: bobC.spendPkHex,
      channelSsHex: bobC.channelSsHex,
      nextCounter: 6,
      unconfirmedGap: 1,
      opId: "bob-in-flight",
      provisional: true,
    });
    const carolView = readContactsForEpoch(provIsoSt, epIso.epoch, {
      includeProvisionalFloors: false,
      includeProvisionalForSpendPkHex: carolC.spendPkHex,
    });
    assert.equal(carolView.find((c) => c.spendPkHex === bobC.spendPkHex)?.nextCounter, 5, "Carol MUST NOT absorb Bob's live provisional floor");
    const savedCarol = saveContactsForEpoch({
      storage: provIsoSt,
      epoch: epIso.epoch,
      memoryContacts: carolView,
      updates: [{ ...carolC, nextCounter: 3, updatedAtMs: 2 }],
    });
    assert.equal(savedCarol.contacts.find((c) => c.spendPkHex === bobC.spendPkHex)?.nextCounter, 5, "saveContactsForEpoch for Carol MUST NOT pull Bob's provisional floor");
    const bobView = readContactsForEpoch(provIsoSt, epIso.epoch, {
      includeProvisionalFloors: false,
      includeProvisionalForSpendPkHex: bobC.spendPkHex,
    });
    assert.equal(bobView.find((c) => c.spendPkHex === bobC.spendPkHex)?.nextCounter, 6, "Bob's own locked send MUST observe Bob's orphaned provisional floor");

    // (f) Step 2b ops catch-up: cancellation landing AFTER staging `uploading` and BEFORE atomic epoch flip
    //     MUST NEVER be resurrected as `uploading`!
    for (let trial = 0; trial < 5; trial++) {
      const raceOpSt = makeMemoryStorage();
      const raceOp = { ...uploadingOp, operationId: `send-race-${trial}` };
      const epR0 = replacePendingOpsJournal({
        storage: raceOpSt,
        ops: [raceOp],
        receipts: [],
        contacts: [],
        seed: { seedHex: "aa".repeat(32), backedUp: true },
      });
      let cancelledBeforeFlip = false;
      const hookedRace = {
        get length() { return raceOpSt.length; },
        key: (i) => raceOpSt.key(i),
        getItem: (k) => raceOpSt.getItem(k),
        setItem: (k, v) => {
          if (!cancelledBeforeFlip && k === "audren_demo_pending_op_v2_epoch") {
            cancelledBeforeFlip = true;
            // Refusal completes in old epoch `epR0` AFTER Step 1 staged `uploading` and BEFORE flip!
            upsertPendingOpsJournalState({
              storage: raceOpSt,
              memoryOps: [raceOp],
              op: { ...raceOp, status: "cancelled_local", updatedAtMs: 300 },
              expectedEpoch: epR0.epoch,
            });
          }
          raceOpSt.setItem(k, v);
        },
        removeItem: (k) => raceOpSt.removeItem(k),
      };
      const epR1 = replacePendingOpsJournal({
        storage: hookedRace,
        ops: [raceOp],
        receipts: [],
        contacts: [],
        seed: { seedHex: "aa".repeat(32), backedUp: true },
      });
      assert.equal(cancelledBeforeFlip, true);
      assert.equal(epR1.ops[0]?.status, "cancelled_local", "Step 2b MUST fold pre-flip cancellation into returned ops");
      assert.equal(readPendingOpsFromStorage(raceOpSt).ops[0]?.status, "cancelled_local", "Step 2b MUST NOT resurrect uploading on disk");
    }

    // Post-flip cancellation & confirmation race: terminal transition lands RIGHT AFTER `PENDING_OP_EPOCH_KEY` flips!
    // BOTH disk AND returned `epPost.ops` MUST reflect the terminal status (`0` stale `uploading` returns)!
    for (const termStatus of ["cancelled_local", "confirmed"]) {
      const postFlipSt = makeMemoryStorage();
      const postOp = { ...uploadingOp, operationId: `send-postflip-${termStatus}` };
      const epP0 = replacePendingOpsJournal({
        storage: postFlipSt,
        ops: [postOp],
        receipts: [],
        contacts: [],
        seed: { seedHex: "aa".repeat(32), backedUp: true },
      });
      let injectedPostFlip = false;
      const hookedPost = {
        get length() { return postFlipSt.length; },
        key: (i) => postFlipSt.key(i),
        getItem: (k) => postFlipSt.getItem(k),
        setItem: (k, v) => {
          postFlipSt.setItem(k, v);
          if (!injectedPostFlip && k === "audren_demo_pending_op_v2_epoch") {
            injectedPostFlip = true;
            // Concurrent cancellation / confirmation lands right AFTER epoch flip!
            upsertPendingOpsJournalState({
              storage: postFlipSt,
              memoryOps: [postOp],
              op: {
                ...postOp,
                status: termStatus,
                updatedAtMs: 400,
                ...(termStatus === "confirmed" ? { finalSignature: "sigPostFlip", slot: 123 } : {}),
              },
              expectedEpoch: epP0.epoch,
            });
          }
        },
        removeItem: (k) => postFlipSt.removeItem(k),
      };
      const epPost = replacePendingOpsJournal({
        storage: hookedPost,
        ops: [postOp],
        receipts: [],
        contacts: [],
        seed: { seedHex: "aa".repeat(32), backedUp: true },
      });
      assert.equal(injectedPostFlip, true);
      assert.equal(epPost.ops[0]?.status, termStatus, `Post-flip ${termStatus} MUST appear in returned replacePendingOpsJournal.ops`);
      assert.equal(readPendingOpsFromStorage(postFlipSt).ops[0]?.status, termStatus, `Post-flip ${termStatus} MUST appear on disk`);
    }

    // (g) Legacy `CARDS_V1_KEY` deferred floor retry under tight quota + unavailable storage fail-closed + per-epoch perms:
    const unavailTap = reserveCardTapIndex({ storage: null, cardPda: "pdaNull", minIndex: 0, opId: "op-null", nowMs: 1000 });
    assert.equal(unavailTap.reserved, false);
    assert.equal(unavailTap.reason, "storage_unavailable");

    const legQBase = makeMemoryStorage();
    legQBase.setItem("audren_demo_seed_hex", "aa".repeat(32));
    legQBase.setItem("audren_demo_card_indices_v1", JSON.stringify({ pdaLegQ: 3 }));
    legQBase.setItem("audren_demo_permissions_v1", JSON.stringify({ controller: { grants: [{ recipient: "DeskA" }] }, verifier: {} }));
    let allowFloorWrites = false;
    const legQSt = {
      get length() { return legQBase.length; },
      key: (i) => legQBase.key(i),
      getItem: (k) => legQBase.getItem(k),
      setItem: (k, v) => {
        if (!allowFloorWrites && k.startsWith("audren_demo_card_floor_v1:")) {
          throw new Error("QuotaExceededError");
        }
        legQBase.setItem(k, v);
      },
      removeItem: (k) => {
        legQBase.removeItem(k);
        // Once `deleteEpochs` frees the old epoch's seed/perms, space is available for the deferred floor retry!
        if (k === "audren_demo_seed_hex") allowFloorWrites = true;
      },
    };
    const swLegQ = replacePendingOpsJournal({
      storage: legQSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "bb".repeat(32), backedUp: true },
      perms: null,
    });
    assert.equal(swLegQ.persisted, true);
    assert.equal(readCardFloor(legQBase, "pdaLegQ"), 3, "deferred floor retry after deleteEpochs MUST persist legacy card floor 3");
    assert.equal(legQBase.getItem("audren_demo_card_indices_v1"), null, "legacy CARDS_V1_KEY cleaned up once floor persisted");
    assert.equal(readPermsForEpoch(legQBase, swLegQ.epoch), null, "Wallet A permissions MUST NOT leak into Wallet B");
    assert.equal(legQBase.getItem("audren_demo_permissions_v1"), null, "legacy global permissions key MUST be cleaned up on wallet switch");
    assert.equal(
      writePermsForEpoch({
        storage: legQBase,
        epoch: swLegQ.epoch,
        perms: {
          controller: { grants: [{ grantIdHex: "bb".repeat(32), recipient: "DeskB", revokedAtSec: null }] },
          verifier: { grants: [{ grantIdHex: "bb".repeat(32), recipient: "DeskB", revokedAtSec: null }] },
        },
      }),
      true,
    );
    assert.equal(readPermsForEpoch(legQBase, swLegQ.epoch)?.controller?.grants?.[0]?.recipient, "DeskB");

    // (h) Monotonic permission CRDT (`mergePermissionStates` + `writePermsForEpoch` + Step 2b):
    //     Revocation ALWAYS wins across concurrent same-wallet tabs AND older same-seed restores, and
    //     quota failure on `writePermsForEpoch` returns `false` without mutating disk!
    const permCrdtSt = makeMemoryStorage();
    const g1Active = { grantIdHex: "11".repeat(32), recipient: "Desk1", revokedAtSec: null };
    const g1Revoked = { grantIdHex: "11".repeat(32), recipient: "Desk1", revokedAtSec: 1700000100 };
    const g2Active = { grantIdHex: "22".repeat(32), recipient: "Desk2", revokedAtSec: null };
    const epP = replacePendingOpsJournal({
      storage: permCrdtSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [g1Active], issuedCounts: { [g1Active.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [g1Active], consumedNonces: ["n1"], consumedPeriods: [], consumedCounts: { [g1Active.grantIdHex]: 1 } },
      },
    });
    // Tab P revokes g1:
    assert.equal(
      writePermsForEpoch({
        storage: permCrdtSt,
        epoch: epP.epoch,
        expectedSeedHex: "aa".repeat(32),
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [g1Revoked], issuedCounts: { [g1Active.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [g1Revoked], consumedNonces: ["n1"], consumedPeriods: [], consumedCounts: { [g1Active.grantIdHex]: 1 } },
        },
      }),
      true,
    );
    // Concurrent Tab Q (stale snapshot with g1Active) approves g2 -> MUST NOT un-revoke g1!
    assert.equal(
      writePermsForEpoch({
        storage: permCrdtSt,
        epoch: epP.epoch,
        expectedSeedHex: "aa".repeat(32),
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [g1Active, g2Active], issuedCounts: { [g1Active.grantIdHex]: 1, [g2Active.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [g1Active, g2Active], consumedNonces: ["n1", "n2"], consumedPeriods: [], consumedCounts: { [g1Active.grantIdHex]: 1, [g2Active.grantIdHex]: 1 } },
        },
      }),
      true,
    );
    const afterConcurrentApprove = readPermsForEpoch(permCrdtSt, epP.epoch);
    assert.equal(afterConcurrentApprove.controller.grants.length, 2);
    assert.equal(afterConcurrentApprove.controller.grants.find((g) => g.grantIdHex === g1Active.grantIdHex)?.revokedAtSec, 1700000100, "concurrent tab approval MUST preserve g1 revocation in controller");
    assert.equal(afterConcurrentApprove.verifier.grants.find((g) => g.grantIdHex === g1Active.grantIdHex)?.revokedAtSec, 1700000100, "concurrent tab approval MUST preserve g1 revocation in verifier");
    // Older same-seed backup with g1Active merged monotonically -> g1 MUST stay revoked!
    const mergedOlder = mergePermissionStates(afterConcurrentApprove, {
      controller: { version: "audren-permission-store/v1", grants: [g1Active], issuedCounts: { [g1Active.grantIdHex]: 1 }, issuedPeriods: [] },
      verifier: { version: "audren-permission-verifier/v1", grants: [g1Active], consumedNonces: ["n1"], consumedPeriods: [], consumedCounts: { [g1Active.grantIdHex]: 1 } },
    });
    assert.equal(mergedOlder.controller.grants.find((g) => g.grantIdHex === g1Active.grantIdHex)?.revokedAtSec, 1700000100, "older same-seed backup MUST NEVER resurrect revoked grant");
    assert.equal(mergedOlder.verifier.grants.find((g) => g.grantIdHex === g1Active.grantIdHex)?.revokedAtSec, 1700000100);
    // Quota failure on `writePermsForEpoch` returns `false`!
    const fullPermSt = {
      get length() { return permCrdtSt.length; },
      key: (i) => permCrdtSt.key(i),
      getItem: (k) => permCrdtSt.getItem(k),
      setItem: () => { throw new Error("QuotaExceededError"); },
      removeItem: () => {},
    };
    const g3Revoked = { grantIdHex: "33".repeat(32), recipient: "Desk3", revokedAtSec: 1700000200 };
    assert.equal(
      writePermsForEpoch({
        storage: fullPermSt,
        epoch: epP.epoch,
        expectedSeedHex: "aa".repeat(32),
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [g3Revoked], issuedCounts: {}, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [g3Revoked], consumedNonces: [], consumedPeriods: [], consumedCounts: {} },
        },
      }),
      false,
    );

    // `writeSeedForEpoch` NEVER overwrites an existing epoch that belongs to a DIFFERENT wallet seed!
    assert.equal(
      writeSeedForEpoch({ storage: permCrdtSt, epoch: epP.epoch, seedHex: "bb".repeat(32), backedUp: true }),
      false,
      "writeSeedForEpoch MUST refuse to overwrite Wallet A's epoch with Wallet B's seed",
    );
    assert.equal(readSeedForEpoch(permCrdtSt, epP.epoch)?.seedHex, "aa".repeat(32));

    // Genuine 2-worker-thread `SharedArrayBuffer` 40-trial concurrent permission test:
    // Worker 1 revokes g1 while Worker 2 (with stale unrevoked g1) approves g2 simultaneously ->
    // 0/40 lost revocations AND 0/40 lost grants!
    const permTrials = 40;
    const permSab = new SharedArrayBuffer(128 * 1024);
    const permWorkerCode = `
      const { parentPort, workerData } = require("node:worker_threads");
      const { id, n, buf, modUrl } = workerData;
      const ctrl = new Int32Array(buf, 0, 16);
      const dataLen = new Int32Array(buf, 64, 1);
      const dataBytes = new Uint8Array(buf, 68);
      const dec = new TextDecoder();
      const enc = new TextEncoder();
      function lock() {
        while (Atomics.compareExchange(ctrl, 0, 0, 1) !== 0) {
          Atomics.wait(ctrl, 0, 1, 1);
        }
      }
      function unlock() {
        Atomics.store(ctrl, 0, 0);
        Atomics.notify(ctrl, 0, 1);
      }
      function loadMap() {
        const len = Atomics.load(dataLen, 0);
        if (len === 0) return {};
        return JSON.parse(dec.decode(dataBytes.slice(0, len)));
      }
      function saveMap(obj) {
        const bytes = enc.encode(JSON.stringify(obj));
        dataBytes.set(bytes, 0);
        Atomics.store(dataLen, 0, bytes.length);
      }
      const sharedSt = {
        get length() { lock(); try { return Object.keys(loadMap()).length; } finally { unlock(); } },
        key(i) { lock(); try { return Object.keys(loadMap())[i] ?? null; } finally { unlock(); } },
        getItem(k) { lock(); try { const m = loadMap(); return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; } finally { unlock(); } },
        setItem(k, v) { lock(); try { const m = loadMap(); m[k] = String(v); saveMap(m); } finally { unlock(); } },
        removeItem(k) { lock(); try { const m = loadMap(); delete m[k]; saveMap(m); } finally { unlock(); } },
      };
      (async () => {
        const mod = await import(modUrl);
        let lostRev = 0, lostGrant = 0, g1OverlapWrites = 0;
        for (let t = 0; t < n; t++) {
          const g1Id = (t.toString(16).padStart(4, "0") + "a").repeat(12) + "aaaa";
          const g2Id = (t.toString(16).padStart(4, "0") + "b").repeat(12) + "bbbb";
          const g1Key = "audren_demo_perm_g_v2:ep:ep_" + t + ":" + g1Id;
          const g1A = { grantIdHex: g1Id, recipient: "Desk1", revokedAtSec: null };
          const g1R = { grantIdHex: g1Id, recipient: "Desk1", revokedAtSec: 1700000100 + t };
          const g2A = { grantIdHex: g2Id, recipient: "Desk2", revokedAtSec: null };
          let w2WroteG1 = false;
          const trackedSt = id === 2 ? {
            get length() { return sharedSt.length; },
            key: (i) => sharedSt.key(i),
            getItem: (k) => sharedSt.getItem(k),
            setItem: (k, v) => { if (k === g1Key) w2WroteG1 = true; sharedSt.setItem(k, v); },
            removeItem: (k) => sharedSt.removeItem(k),
          } : sharedSt;
          if (id === 1) {
            lock();
            saveMap({
              audren_demo_pending_op_v2_epoch: "ep_" + t,
              ["audren_demo_seed_v2:ep:ep_" + t]: JSON.stringify({ seedHex: "aa".repeat(32), backedUp: true }),
              [g1Key]: JSON.stringify({
                controller: { version: "audren-permission-store/v1", grants: [g1A], issuedCounts: { [g1Id]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [g1A], consumedNonces: [], consumedPeriods: [], consumedCounts: { [g1Id]: 1 } },
              }),
            });
            unlock();
            Atomics.store(ctrl, 1, t + 1);
            Atomics.notify(ctrl, 1, 2);
          } else {
            while (Atomics.load(ctrl, 1) < t + 1) Atomics.wait(ctrl, 1, t, 5);
          }
          // Barrier so both workers execute writePermsForEpoch simultaneously!
          Atomics.add(ctrl, 2, 1);
          Atomics.notify(ctrl, 2, 2);
          while (Atomics.load(ctrl, 2) < (t + 1) * 2) Atomics.wait(ctrl, 2, (t + 1) * 2 - 1, 5);
          if (id === 1) {
            mod.writePermsForEpoch({
              storage: trackedSt,
              epoch: "ep_" + t,
              expectedSeedHex: "aa".repeat(32),
              perms: {
                controller: { version: "audren-permission-store/v1", grants: [g1R], issuedCounts: { [g1Id]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [g1R], consumedNonces: [], consumedPeriods: [], consumedCounts: { [g1Id]: 1 } },
              },
            });
          } else {
            mod.writePermsForEpoch({
              storage: trackedSt,
              epoch: "ep_" + t,
              expectedSeedHex: "aa".repeat(32),
              perms: {
                controller: { version: "audren-permission-store/v1", grants: [g1A, g2A], issuedCounts: { [g1Id]: 1, [g2Id]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [g1A, g2A], consumedNonces: ["n_" + t], consumedPeriods: [], consumedCounts: { [g1Id]: 1, [g2Id]: 1 } },
              },
            });
            if (w2WroteG1) g1OverlapWrites++;
          }
          Atomics.add(ctrl, 3, 1);
          Atomics.notify(ctrl, 3, 2);
          while (Atomics.load(ctrl, 3) < (t + 1) * 2) Atomics.wait(ctrl, 3, (t + 1) * 2 - 1, 5);
          if (id === 1) {
            const finalPerms = mod.readPermsForEpoch(sharedSt, "ep_" + t);
            const cg1 = finalPerms?.controller?.grants?.find((g) => g.grantIdHex === g1Id);
            const vg1 = finalPerms?.verifier?.grants?.find((g) => g.grantIdHex === g1Id);
            const cg2 = finalPerms?.controller?.grants?.find((g) => g.grantIdHex === g2Id);
            if (!cg1?.revokedAtSec || !vg1?.revokedAtSec) lostRev++;
            if (!cg2) lostGrant++;
          }
        }
        parentPort.postMessage({ lostRev, lostGrant, g1OverlapWrites });
      })();
    `;
    const permWorkers = [1, 2].map(
      (id) =>
        new Worker(permWorkerCode, {
          eval: true,
          workerData: { id, n: permTrials, buf: permSab, modUrl: WITHDRAWAL_PLAN_URL },
        }),
    );
    const permRes = await Promise.all(
      permWorkers.map(
        (w) =>
          new Promise((resolve, reject) => {
            w.once("message", resolve);
            w.once("error", reject);
          }),
      ),
    );
    assert.equal(permRes[0].lostRev, 0, "concurrent 2-worker revoke + approve MUST lose 0/40 revocations");
    assert.equal(permRes[0].lostGrant, 0, "concurrent 2-worker revoke + approve MUST lose 0/40 grants");
    assert.equal(permRes[1].g1OverlapWrites, 0, "Worker 2 approving g2 MUST NEVER overwrite g1 (0/40 overlapping writes)");

    // (i) Persistent quota failure preserving 4 legacy revocations across wallet switch -> storage recovery -> older backup restore:
    const pqLegBase = makeMemoryStorage();
    const legIds = ["01", "02", "03", "04"].map((h) => h.repeat(32));
    const legGrantsRev = legIds.map((id, idx) => ({ grantIdHex: id, recipient: `Desk${idx}`, revokedAtSec: 1700001000 + idx }));
    const legGrantsAct = legIds.map((id, idx) => ({ grantIdHex: id, recipient: `Desk${idx}`, revokedAtSec: null }));
    pqLegBase.setItem("audren_demo_seed_hex", "aa".repeat(32));
    pqLegBase.setItem(
      "audren_demo_permissions_v1",
      JSON.stringify({
        controller: { version: "audren-permission-store/v1", grants: legGrantsRev, issuedCounts: {}, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: legGrantsRev, consumedNonces: [], consumedPeriods: [], consumedCounts: {} },
      }),
    );
    let revWritesAllowed = 2; // Only 2 of 4 tombstones succeed during persistent quota!
    const pqLegQuotaSt = {
      get length() { return pqLegBase.length; },
      key: (i) => pqLegBase.key(i),
      getItem: (k) => pqLegBase.getItem(k),
      setItem: (k, v) => {
        if (k.startsWith("audren_demo_perm_rev_v1:")) {
          if (revWritesAllowed <= 0) throw new Error("QuotaExceededError");
          revWritesAllowed--;
        }
        pqLegBase.setItem(k, v);
      },
      removeItem: (k) => pqLegBase.removeItem(k),
    };
    const swToB = replacePendingOpsJournal({
      storage: pqLegQuotaSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "bb".repeat(32), backedUp: true },
      perms: null,
    });
    assert.equal(swToB.persisted, true);
    assert.equal(swToB.catchUpPersisted, false);
    assert.notEqual(pqLegBase.getItem("audren_demo_permissions_v1"), null, "legacy perms key MUST stay preserved when 2/4 tombstones hit persistent quota");
    // Storage recovers! User restores older backup of Wallet A where all 4 grants are active:
    const olderABackupPerms = {
      controller: { version: "audren-permission-store/v1", grants: legGrantsAct, issuedCounts: {}, issuedPeriods: [] },
      verifier: { version: "audren-permission-verifier/v1", grants: legGrantsAct, consumedNonces: [], consumedPeriods: [], consumedCounts: {} },
    };
    const appliedMem = applyPermissionRevocations(pqLegBase, olderABackupPerms);
    assert.equal(appliedMem.controller.grants.filter((g) => g.revokedAtSec !== null).length, 4, "in-memory applyPermissionRevocations MUST preserve 4/4 legacy revocations");
    const restoredA = replacePendingOpsJournal({
      storage: pqLegBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: appliedMem,
    });
    assert.equal(restoredA.persisted, true);
    assert.equal(pqLegBase.getItem("audren_demo_permissions_v1"), null, "orphaned legacy perms key cleaned up once all 4 tombstones persisted");
    const reloadedAPerms = readPermsForEpoch(pqLegBase, restoredA.epoch);
    assert.equal(reloadedAPerms.controller.grants.filter((g) => g.revokedAtSec !== null).length, 4, "reloaded controller MUST keep 4/4 revocations");
    assert.equal(reloadedAPerms.verifier.grants.filter((g) => g.revokedAtSec !== null).length, 4, "reloaded verifier MUST keep 4/4 revocations");

    // (j) Sibling grant + nonce arriving right before same-seed restore flip under tight quota:
    //     superseded perm keys MUST NOT be deleted before `deferredPermsCatchUp` succeeds, AND returned
    //     `replaced.perms` MUST include the merged sibling grant + nonce!
    const sibBase = makeMemoryStorage();
    const gBase = { grantIdHex: "a1".repeat(32), recipient: "DeskBase", revokedAtSec: null };
    const gSib = { grantIdHex: "b2".repeat(32), recipient: "DeskSib", revokedAtSec: null };
    const epSib0 = replacePendingOpsJournal({
      storage: sibBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    let injectedSib = false;
    let blockNewGrantWrites = true;
    const hookedSibSt = {
      get length() { return sibBase.length; },
      key: (i) => sibBase.key(i),
      getItem: (k) => sibBase.getItem(k),
      setItem: (k, v) => {
        if (!injectedSib && k === "audren_demo_pending_op_v2_epoch") {
          injectedSib = true;
          // Sibling approves `gSib` + `nsib` in old epoch `epSib0` right before flip!
          writePermsForEpoch({
            storage: sibBase,
            epoch: epSib0.epoch,
            expectedSeedHex: "aa".repeat(32),
            perms: {
              controller: { version: "audren-permission-store/v1", grants: [gBase, gSib], issuedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
              verifier: { version: "audren-permission-verifier/v1", grants: [gBase, gSib], consumedNonces: ["nbase", "nsib"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 } },
            },
          });
          sibBase.setItem(k, v);
          return;
        }
        // Reject Step 2b `gSib` write BEFORE Step 3 `deleteEpochs` frees old epoch seed!
        if (injectedSib && blockNewGrantWrites && (k.includes(gSib.grantIdHex) || k.includes("nsib"))) {
          throw new Error("QuotaExceededError");
        }
        sibBase.setItem(k, v);
      },
      removeItem: (k) => {
        sibBase.removeItem(k);
        // Once Step 3 removes the old epoch's cards key (while intentionally keeping seed + committed marker
        // + perms until the deferred retry succeeds!), quota opens up for the deferred retry!
        if (k.startsWith("audren_demo_cards_v2:ep:")) blockNewGrantWrites = false;
      },
    };
    const epSib1 = replacePendingOpsJournal({
      storage: hookedSibSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(epSib1.persisted, true);
    assert.equal(epSib1.catchUpPersisted, true);
    assert.equal(epSib1.perms?.controller?.grants?.some((g) => g.grantIdHex === gSib.grantIdHex), true, "returned perms MUST include deferred sibling grant");
    assert.equal(epSib1.perms?.verifier?.consumedNonces?.includes("nsib"), true, "returned perms MUST include deferred sibling nonce");
    const diskSib1 = readPermsForEpoch(sibBase, epSib1.epoch);
    assert.equal(diskSib1?.controller?.grants?.some((g) => g.grantIdHex === gSib.grantIdHex), true, "disk perms MUST include deferred sibling grant after Step 3 retry");
    assert.equal(diskSib1?.verifier?.consumedNonces?.includes("nsib"), true, "disk perms MUST include deferred sibling nonce after Step 3 retry");

    // Persistent quota failure on `deferredPermsCatchUp` (retry ALSO fails!):
    // Superseded epoch's seed, committed marker, and sibling perm/nonce keys MUST stay on disk so
    // BOTH reload (`readPermsForEpoch`) AND a later re-import after storage recovers preserve 2/2 grants & nonces!
    const pqSibBase = makeMemoryStorage();
    const epPqSib0 = replacePendingOpsJournal({
      storage: pqSibBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    let injectedPqSib = false;
    const hookedPqSibSt = {
      get length() { return pqSibBase.length; },
      key: (i) => pqSibBase.key(i),
      getItem: (k) => pqSibBase.getItem(k),
      setItem: (k, v) => {
        if (!injectedPqSib && k === "audren_demo_pending_op_v2_epoch") {
          injectedPqSib = true;
          writePermsForEpoch({
            storage: pqSibBase,
            epoch: epPqSib0.epoch,
            expectedSeedHex: "aa".repeat(32),
            perms: {
              controller: { version: "audren-permission-store/v1", grants: [gBase, gSib], issuedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
              verifier: { version: "audren-permission-verifier/v1", grants: [gBase, gSib], consumedNonces: ["nbase", "nsib"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 } },
            },
          });
          pqSibBase.setItem(k, v);
          return;
        }
        // Persistent quota blocks BOTH Step 2b AND Step 3 retry for `gSib`/`nsib`!
        if (injectedPqSib && (k.includes(gSib.grantIdHex) || k.includes("nsib"))) {
          throw new Error("QuotaExceededError");
        }
        pqSibBase.setItem(k, v);
      },
      removeItem: (k) => pqSibBase.removeItem(k),
    };
    const epPqSib1 = replacePendingOpsJournal({
      storage: hookedPqSibSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(epPqSib1.persisted, true);
    assert.equal(epPqSib1.catchUpPersisted, false);
    // Simulate full page reload reading active epoch `epPqSib1.epoch`: MUST still see 2 grants & 2 nonces!
    const reloadedPqSib = readPermsForEpoch(pqSibBase, epPqSib1.epoch);
    assert.equal(reloadedPqSib?.controller?.grants?.length, 2, "reload after persistent-quota catch-up failure MUST still see 2/2 grants");
    assert.equal(reloadedPqSib?.verifier?.consumedNonces?.includes("nsib"), true, "reload MUST still see deferred sibling nonce");
    // Storage recovers -> re-import older backup with only gBase -> Step 2b MUST fold preserved epPqSib0 & clean it up!
    const epPqSib2 = replacePendingOpsJournal({
      storage: pqSibBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(epPqSib2.persisted, true);
    assert.equal(epPqSib2.catchUpPersisted, true);
    const finalPqSib = readPermsForEpoch(pqSibBase, epPqSib2.epoch, { includeDeferredSameSeedEpochs: false });
    assert.equal(finalPqSib?.controller?.grants?.length, 2, "re-import after storage recovery MUST materialize 2/2 grants directly in active epoch");
    assert.equal(finalPqSib?.verifier?.consumedNonces?.includes("nsib"), true, "re-import after storage recovery MUST materialize sibling nonce directly in active epoch");

    // Pure-read guarantee: `readPermsForEpoch` MUST NOT perform any storage `setItem` writes (so a same-seed
    // epoch adoption before clicking Revoke NEVER consumes the last free slot ahead of the clicked revocation)!
    let readWriteCount = 0;
    const readOnlyProbe = {
      get length() { return pqSibBase.length; },
      key: (i) => pqSibBase.key(i),
      getItem: (k) => pqSibBase.getItem(k),
      setItem: () => { readWriteCount++; throw new Error("unexpected write during read"); },
      removeItem: () => {},
    };
    pqSibBase.setItem(
      "audren_demo_permissions_v1",
      JSON.stringify({
        controller: { version: "audren-permission-store/v1", grants: [{ ...gBase, revokedAtSec: 1700009999 }], issuedCounts: {}, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [{ ...gBase, revokedAtSec: 1700009999 }], consumedNonces: [], consumedPeriods: [], consumedCounts: {} },
      }),
    );
    const pureReadRes = readPermsForEpoch(readOnlyProbe, epPqSib2.epoch);
    assert.equal(readWriteCount, 0, "readPermsForEpoch MUST be strictly read-only (0 storage writes)");
    assert.equal(pureReadRes?.controller?.grants?.find((g) => g.grantIdHex === gBase.grantIdHex)?.revokedAtSec, 1700009999);

    // (k) Overlapping restores under persistent quota — Worker 1's final self-cleanup
    //     MUST NOT delete `ep1` when Worker 2 (`ep2`) deliberately preserved `ep1` after persistent quota!
    const ovBase = makeMemoryStorage();
    const epOv0 = replacePendingOpsJournal({
      storage: ovBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaOv: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(epOv0.persisted, true);
    let worker2Result = null;
    let blockOvSib = false;
    const ovQuotaProxy = {
      get length() { return ovBase.length; },
      key: (i) => ovBase.key(i),
      getItem: (k) => ovBase.getItem(k),
      setItem: (k, v) => {
        if (blockOvSib && (k.includes(gSib.grantIdHex) || k.includes("nsib"))) {
          throw new Error("QuotaExceededError");
        }
        ovBase.setItem(k, v);
      },
      removeItem: (k) => ovBase.removeItem(k),
    };
    const worker1HookSt = {
      get length() { return ovQuotaProxy.length; },
      key: (i) => ovQuotaProxy.key(i),
      getItem: (k) => ovQuotaProxy.getItem(k),
      setItem: (k, v) => ovQuotaProxy.setItem(k, v),
      removeItem: (k) => {
        ovQuotaProxy.removeItem(k);
        // Right during Worker 1's Step 3 cleanup of `epOv0`, overlapping Worker 2 runs an older backup
        // restore under persistent quota, flipping `EPOCH` from `ep1` -> `ep2` and deliberately preserving `ep1`!
        if (!worker2Result && k === `audren_demo_cards_v2:ep:${epOv0.epoch}`) {
          blockOvSib = true;
          worker2Result = replacePendingOpsJournal({
            storage: ovQuotaProxy,
            ops: [],
            receipts: [],
            contacts: [],
            cards: { pdaOv: 1 },
            seed: { seedHex: "aa".repeat(32), backedUp: true },
            perms: {
              controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
              verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
            },
          });
        }
      },
    };
    const worker1Result = replacePendingOpsJournal({
      storage: worker1HookSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaOv: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase, gSib], issuedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase, gSib], consumedNonces: ["nbase", "nsib"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 } },
      },
    });
    assert.ok(worker2Result && worker2Result.persisted === true, "Worker 2 MUST commit overlapping restore");
    assert.equal(worker2Result.catchUpPersisted, false, "Worker 2 MUST report persistent quota catch-up failure");
    assert.equal(worker1Result.catchUpPersisted, false, "Worker 1 self-clean MUST detect persistent quota and preserve ep1");
    // Immediately after Worker 1 finishes self-clean (simulating reload on live ep2): MUST STILL have 2/2 grants & nonces!
    const afterOvReload = readPermsForEpoch(ovBase, worker2Result.epoch);
    assert.equal(afterOvReload?.controller?.grants?.length, 2, "overlapping Worker 1 self-clean MUST preserve 2/2 grants in ep1");
    assert.equal(afterOvReload?.verifier?.consumedNonces?.includes("nsib"), true, "overlapping Worker 1 self-clean MUST preserve sibling nonce");
    // Storage recovers -> re-import older backup with only gBase -> MUST materialize 2/2 directly in ep3 & clean up ep1!
    const epOv3 = replacePendingOpsJournal({
      storage: ovBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaOv: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(epOv3.persisted, true);
    assert.equal(epOv3.catchUpPersisted, true);
    const directOv3 = readPermsForEpoch(ovBase, epOv3.epoch, { includeDeferredSameSeedEpochs: false });
    assert.equal(directOv3?.controller?.grants?.length, 2, "re-import after overlapping persistent quota MUST materialize 2/2 grants");
    assert.equal(directOv3?.verifier?.consumedNonces?.includes("nsib"), true, "re-import MUST materialize sibling nonce");
    assert.equal(ovBase.getItem(`audren_demo_seed_v2:ep:${worker1Result.epoch}`), null, "preserved ep1 seed cleaned up after recovery");

    // (l) `writePermsForEpoch` MUST enforce `expectedSeedHex` even when `epoch === liveEpoch`
    //     so a concurrent wallet switch can NEVER mix Wallet A's permissions into Wallet B!
    const isoSt = makeMemoryStorage();
    const gWalletB = { grantIdHex: "c3".repeat(32), recipient: "DeskWalletB", revokedAtSec: null };
    const epIsoB = replacePendingOpsJournal({
      storage: isoSt,
      ops: [],
      receipts: [],
      contacts: [],
      cards: {},
      seed: { seedHex: "bb".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gWalletB], issuedCounts: { [gWalletB.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gWalletB], consumedNonces: ["nb1"], consumedPeriods: [], consumedCounts: { [gWalletB.grantIdHex]: 1 } },
      },
    });
    assert.equal(
      writePermsForEpoch({
        storage: isoSt,
        epoch: epIsoB.epoch,
        expectedSeedHex: "aa".repeat(32),
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [gBase, gSib], issuedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gBase, gSib], consumedNonces: ["nbase", "nsib"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 } },
        },
      }),
      false,
      "writePermsForEpoch MUST refuse cross-wallet write even when epoch === liveEpoch",
    );
    const isoBPerms = readPermsForEpoch(isoSt, epIsoB.epoch);
    assert.equal(isoBPerms?.controller?.grants?.length, 1, "Wallet B MUST still have only its 1 grant");
    assert.equal(isoBPerms?.controller?.grants?.[0]?.grantIdHex, gWalletB.grantIdHex);
    assert.deepEqual(isoBPerms?.verifier?.consumedNonces, ["nb1"]);

    // (m) Legacy epoch `""` cleanup: preserved legacy v1 seed + perms after persistent quota
    //     MUST be folded & deleted on both same-seed recovery AND wallet switch once space recovers!
    for (const mode of ["same_seed", "switch_wallet"]) {
      const legCleanBase = makeMemoryStorage();
      legCleanBase.setItem("audren_demo_seed_hex", "aa".repeat(32));
      legCleanBase.setItem("audren_demo_seed_backed_up", "aa".repeat(32));
      legCleanBase.setItem(
        "audren_demo_permissions_v1",
        JSON.stringify({
          controller: { version: "audren-permission-store/v1", grants: [gBase, gSib], issuedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gBase, gSib], consumedNonces: ["nbase", "nsib"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1, [gSib.grantIdHex]: 1 } },
        }),
      );
      const legQuota = {
        get length() { return legCleanBase.length; },
        key: (i) => legCleanBase.key(i),
        getItem: (k) => legCleanBase.getItem(k),
        setItem: (k, v) => {
          if (k.includes(gSib.grantIdHex) || k.includes("nsib")) throw new Error("QuotaExceededError");
          legCleanBase.setItem(k, v);
        },
        removeItem: (k) => legCleanBase.removeItem(k),
      };
      const legEp1 = replacePendingOpsJournal({
        storage: legQuota,
        ops: [],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: "aa".repeat(32), backedUp: true },
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
        },
      });
      assert.equal(legEp1.persisted, true);
      assert.equal(legEp1.catchUpPersisted, false);
      assert.equal(legCleanBase.getItem("audren_demo_seed_hex"), "aa".repeat(32), "legacy seed preserved during persistent quota");
      assert.equal(readPermsForEpoch(legCleanBase, legEp1.epoch)?.controller?.grants?.length, 2, "reload sees 2/2 grants from preserved legacy epoch");
      // Storage recovers -> next restore (same-seed OR switch to Wallet B) MUST clean up legacy `""` keys completely!
      const legEp2 = replacePendingOpsJournal({
        storage: legCleanBase,
        ops: [],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: mode === "same_seed" ? "aa".repeat(32) : "bb".repeat(32), backedUp: true },
        perms:
          mode === "same_seed"
            ? {
                controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
              }
            : null,
      });
      assert.equal(legEp2.persisted, true);
      assert.equal(legEp2.catchUpPersisted, true);
      assert.equal(legCleanBase.getItem("audren_demo_seed_hex"), null, `${mode}: legacy SEED_V1_KEY MUST be deleted once recovered`);
      assert.equal(legCleanBase.getItem("audren_demo_seed_backed_up"), null, `${mode}: legacy SEED_BACKED_UP_V1_KEY MUST be deleted`);
      assert.equal(legCleanBase.getItem("audren_demo_permissions_v1"), null, `${mode}: legacy PERMS_V1_KEY MUST be deleted`);
      if (mode === "same_seed") {
        const recovered = readPermsForEpoch(legCleanBase, legEp2.epoch, { includeDeferredSameSeedEpochs: false });
        assert.equal(recovered?.controller?.grants?.length, 2, "same_seed: MUST materialize 2/2 legacy grants into active epoch");
        assert.equal(recovered?.verifier?.consumedNonces?.includes("nsib"), true, "same_seed: MUST materialize legacy sibling nonce");
      } else {
        assert.equal(readPermsForEpoch(legCleanBase, legEp2.epoch), null, "switch_wallet: Wallet A legacy perms MUST NOT leak into Wallet B");
      }
    }

    // (n) Card-floor switch detection, v2 epoch-0 seed reload recovery, and isolated epoch-0 prefix cleanup:
    //     1. `saveCardsForEpoch` detects wallet switch during `advanceCardFloor` (`epochChanged === true`, `epoch === epB`)!
    //     2. Preserved v2 epoch-0 seed (`audren_demo_seed_v2:ep:0` without `SEED_V1_KEY`) recovers 2/2 grants & nonces on reload!
    //     3. Isolated epoch-0 disjoint op, receipt, and contact keys are cleaned up in BOTH same-seed & wallet-switch modes!
    const cfBase = makeMemoryStorage();
    const epCfA = replacePendingOpsJournal({
      storage: cfBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaCf: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: null,
    });
    let epCfB = null;
    const cfSwitchHook = {
      get length() { return cfBase.length; },
      key: (i) => cfBase.key(i),
      getItem: (k) => cfBase.getItem(k),
      setItem: (k, v) => {
        cfBase.setItem(k, v);
        // Simulate another tab switching disk to Wallet B RIGHT during `advanceCardFloor`!
        if (!epCfB && k === "audren_demo_card_floor_v1:pdaCf") {
          epCfB = replacePendingOpsJournal({
            storage: cfBase,
            ops: [],
            receipts: [],
            contacts: [],
            cards: {},
            seed: { seedHex: "bb".repeat(32), backedUp: true },
            perms: null,
          });
        }
      },
      removeItem: (k) => cfBase.removeItem(k),
    };
    const cfRes = saveCardsForEpoch({
      storage: cfSwitchHook,
      epoch: epCfA.epoch,
      cards: { pdaCf: 2 },
    });
    assert.ok(epCfB, "concurrent switch to Wallet B fired during advanceCardFloor");
    assert.equal(cfRes.epochChanged, true, "saveCardsForEpoch MUST report epochChanged when epoch flips during advanceCardFloor");
    assert.equal(cfRes.epoch, epCfB.epoch, "saveCardsForEpoch MUST report the new live epoch");
    assert.equal(readCardsForEpoch(cfBase, epCfB.epoch).pdaCf, undefined, "Wallet A card key MUST NOT leak into Wallet B");

    // Concurrent switch during final `advanceCardFloor`: `replacePendingOpsJournal` for Wallet A when another tab switches disk to
    // Wallet B RIGHT during the final `advanceCardFloor` write -> final self-clean removes Wallet A's superseded
    // epoch cleanly AND live disk seed revalidation detects Wallet B (`!== Wallet A`) with zero cross-wallet leak!
    const repCfBase = makeMemoryStorage();
    const epRepCf0 = replacePendingOpsJournal({
      storage: repCfBase,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaRepCf: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: null,
    });
    assert.equal(epRepCf0.persisted, true);
    let epRepCfB = null;
    const repCfSwitchHook = {
      get length() { return repCfBase.length; },
      key: (i) => repCfBase.key(i),
      getItem: (k) => repCfBase.getItem(k),
      setItem: (k, v) => {
        repCfBase.setItem(k, v);
        if (!epRepCfB && k === "audren_demo_card_floor_v1:pdaRepCf") {
          epRepCfB = replacePendingOpsJournal({
            storage: repCfBase,
            ops: [],
            receipts: [],
            contacts: [],
            cards: {},
            seed: { seedHex: "bb".repeat(32), backedUp: true },
            perms: null,
          });
        }
      },
      removeItem: (k) => repCfBase.removeItem(k),
    };
    const repCfA = replacePendingOpsJournal({
      storage: repCfSwitchHook,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaRepCf: 2 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.ok(epRepCfB, "Wallet B switch fired during replacePendingOpsJournal final advanceCardFloor");
    const liveAfterRepCf = readPendingOpsFromStorage(repCfBase);
    assert.equal(liveAfterRepCf.epoch, epRepCfB.epoch, "live epoch MUST belong to Wallet B");
    assert.equal(
      readSeedForEpoch(repCfBase, liveAfterRepCf.epoch)?.seedHex,
      "bb".repeat(32),
      "live disk seed revalidation MUST detect Wallet B (!== Wallet A)",
    );
    assert.equal(repCfBase.getItem(`audren_demo_seed_v2:ep:${repCfA.epoch}`), null, "Wallet A superseded seed MUST be cleaned up");
    assert.equal(readPermsForEpoch(repCfBase, epRepCfB.epoch), null, "Wallet A perms MUST NOT leak into Wallet B");
    assert.equal(readCardsForEpoch(repCfBase, epRepCfB.epoch).pdaRepCf, undefined, "Wallet A card key MUST NOT leak into Wallet B");

    // Direct test for `migrateOrphanedPermissionRevocations` protecting preserved v2 epoch-0 (`audren_demo_seed_v2:ep:0`,
    // NO `SEED_V1_KEY`) when epoch `""` is NOT in `supersededEpochs` (arriving concurrently right before orphan sweep):
    const migEp0Base = makeMemoryStorage();
    const epMigInit = replacePendingOpsJournal({
      storage: migEp0Base,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaMig: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: null,
    });
    let plantedV2Ep0 = false;
    const migEp0Hook = {
      get length() { return migEp0Base.length; },
      key: (i) => migEp0Base.key(i),
      getItem: (k) => migEp0Base.getItem(k),
      setItem: (k, v) => migEp0Base.setItem(k, v),
      removeItem: (k) => {
        migEp0Base.removeItem(k);
        // Right during Step 3 cleanup of `epMigInit` (BEFORE `migrateOrphanedPermissionRevocations` runs),
        // plant a same-seed preserved v2 epoch-0 with NO `SEED_V1_KEY` so `""` is NOT in `keepForOrphanPerms`!
        if (!plantedV2Ep0 && k === `audren_demo_cards_v2:ep:${epMigInit.epoch}`) {
          plantedV2Ep0 = true;
          migEp0Base.setItem("audren_demo_seed_v2:ep:0", JSON.stringify({ seedHex: "aa".repeat(32), backedUp: true }));
          migEp0Base.setItem(
            `audren_demo_perm_g_v2:ep:0:${gSib.grantIdHex}`,
            JSON.stringify({
              controller: { version: "audren-permission-store/v1", grants: [gSib], issuedCounts: { [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
              verifier: { version: "audren-permission-verifier/v1", grants: [gSib], consumedNonces: [], consumedPeriods: [], consumedCounts: { [gSib.grantIdHex]: 1 } },
            }),
          );
          migEp0Base.setItem("audren_demo_perm_n_v2:ep:0:nsib", "1");
        }
      },
    };
    const epMigNext = replacePendingOpsJournal({
      storage: migEp0Hook,
      ops: [],
      receipts: [],
      contacts: [],
      cards: { pdaMig: 1 },
      seed: { seedHex: "aa".repeat(32), backedUp: true },
      perms: {
        controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
        verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
      },
    });
    assert.equal(plantedV2Ep0, true);
    assert.equal(epMigNext.persisted, true);
    assert.notEqual(
      migEp0Base.getItem(`audren_demo_perm_g_v2:ep:0:${gSib.grantIdHex}`),
      null,
      "migrateOrphanedPermissionRevocations MUST preserve v2 epoch-0 grant matching live wallet seed",
    );
    assert.equal(
      migEp0Base.getItem("audren_demo_perm_n_v2:ep:0:nsib"),
      "1",
      "migrateOrphanedPermissionRevocations MUST preserve v2 epoch-0 nonce matching live wallet seed",
    );

    for (const mode of ["same_seed", "switch_wallet"]) {
      const ep0Base = makeMemoryStorage();
      // Only v2 epoch-0 seed (`audren_demo_seed_v2:ep:0`), NO `SEED_V1_KEY`, plus epoch-0 disjoint perms!
      ep0Base.setItem("audren_demo_seed_v2:ep:0", JSON.stringify({ seedHex: "aa".repeat(32), backedUp: true }));
      ep0Base.setItem(
        `audren_demo_perm_g_v2:ep:0:${gSib.grantIdHex}`,
        JSON.stringify({
          controller: { version: "audren-permission-store/v1", grants: [gSib], issuedCounts: { [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gSib], consumedNonces: [], consumedPeriods: [], consumedCounts: { [gSib.grantIdHex]: 1 } },
        }),
      );
      ep0Base.setItem("audren_demo_perm_n_v2:ep:0:nsib", "1");
      const ep0Quota = {
        get length() { return ep0Base.length; },
        key: (i) => ep0Base.key(i),
        getItem: (k) => ep0Base.getItem(k),
        setItem: (k, v) => {
          if (k.includes(gSib.grantIdHex) || k.includes("nsib")) throw new Error("QuotaExceededError");
          ep0Base.setItem(k, v);
        },
        removeItem: (k) => ep0Base.removeItem(k),
      };
      const ep0R1 = replacePendingOpsJournal({
        storage: ep0Quota,
        ops: [],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: "aa".repeat(32), backedUp: true },
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
        },
      });
      assert.equal(ep0R1.persisted, true);
      assert.equal(ep0R1.catchUpPersisted, false);
      // Reload MUST recover 2/2 grants & 2/2 nonces even when ONLY v2 epoch-0 seed exists!
      const ep0Reload = readPermsForEpoch(ep0Base, ep0R1.epoch);
      assert.equal(ep0Reload?.controller?.grants?.length, 2, `${mode}: reload with v2 epoch-0 seed MUST recover 2/2 grants`);
      assert.equal(ep0Reload?.verifier?.consumedNonces?.includes("nsib"), true, `${mode}: reload with v2 epoch-0 seed MUST recover 2/2 nonces`);

      const ep0R2 = replacePendingOpsJournal({
        storage: ep0Base,
        ops: [],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: mode === "same_seed" ? "aa".repeat(32) : "bb".repeat(32), backedUp: true },
        perms:
          mode === "same_seed"
            ? {
                controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
              }
            : null,
      });
      assert.equal(ep0R2.persisted, true);
      assert.equal(ep0R2.catchUpPersisted, true);
      assert.equal(ep0Base.getItem("audren_demo_seed_v2:ep:0"), null, `${mode}: v2 epoch-0 seed MUST be cleaned up`);
      if (mode === "same_seed") {
        const ep0Direct = readPermsForEpoch(ep0Base, ep0R2.epoch, { includeDeferredSameSeedEpochs: false });
        assert.equal(ep0Direct?.controller?.grants?.length, 2, "same_seed: v2 epoch-0 grants materialized into active epoch");
        assert.equal(ep0Direct?.verifier?.consumedNonces?.includes("nsib"), true, "same_seed: v2 epoch-0 nonces materialized into active epoch");
      }

      // Plant EACH of the 5 isolated epoch-0 disjoint key types ONE AT A TIME (with NO other legacy/ep0 keys)
      // so reverting the op, receipt, or contact prefix in `supersededSet` fails immediately and perm cleanup is verified too!
      const singleIsoCases = [
        {
          label: "op",
          key: "audren_demo_pending_op_v2:ep:0:init:op_ep0_iso",
          val: JSON.stringify({ operationId: "op_ep0_iso", kind: "send", status: "confirmed", updatedAtMs: 1 }),
        },
        {
          label: "receipt",
          key: "audren_demo_receipt_v2:ep:0:sig_ep0_iso",
          val: JSON.stringify({ sig: "sig_ep0_iso", status: "confirmed", timestampMs: 1 }),
        },
        {
          label: "contact",
          key: `audren_demo_contact_v2:ep:0:${"ab".repeat(32)}:00000000:1`,
          val: JSON.stringify({ spendPkHex: "ab".repeat(32), channelSsHex: "cd".repeat(32), nextCounter: 1 }),
        },
        {
          label: "permGrant",
          key: `audren_demo_perm_g_v2:ep:0:${gSib.grantIdHex}`,
          val: JSON.stringify({
            controller: { version: "audren-permission-store/v1", grants: [gSib], issuedCounts: { [gSib.grantIdHex]: 1 }, issuedPeriods: [] },
            verifier: { version: "audren-permission-verifier/v1", grants: [gSib], consumedNonces: [], consumedPeriods: [], consumedCounts: { [gSib.grantIdHex]: 1 } },
          }),
        },
        {
          label: "permNonce",
          key: "audren_demo_perm_n_v2:ep:0:nsib_iso",
          val: "1",
        },
      ];
      for (const tc of singleIsoCases) {
        const isoOnlyBase = makeMemoryStorage();
        replacePendingOpsJournal({
          storage: isoOnlyBase,
          ops: [],
          receipts: [],
          contacts: [],
          cards: {},
          seed: { seedHex: "aa".repeat(32), backedUp: true },
          perms: null,
        });
        isoOnlyBase.setItem(tc.key, tc.val);
        const isoClean = replacePendingOpsJournal({
          storage: isoOnlyBase,
          ops: [],
          receipts: [],
          contacts: [],
          cards: {},
          seed: { seedHex: mode === "same_seed" ? "aa".repeat(32) : "bb".repeat(32), backedUp: true },
          perms: null,
        });
        assert.equal(isoClean.persisted, true);
        assert.equal(isoOnlyBase.getItem(tc.key), null, `${mode}: isolated-only epoch-0 ${tc.label} key MUST be swept`);
      }
    }

    // (o) Atomic hydration snapshots, double-checked seed verification, publish locks, and 3-state markers (5/5 trials each):
    //     1. `readConsistentActiveWalletSnapshot` retries cleanly if Wallet B finishes switching mid-hydration
    //        (between reading Wallet A's seed/ops), never returning `seed: null` or mixing Wallet A's ops into Wallet B!
    //     2. `isActiveEpochSeedMatching` / `readVerifiedActiveEpochForSeed` double-checks `PENDING_OP_EPOCH_KEY`
    //        before & after reading the seed, rejecting a stale epoch even if Wallet B flipped BEFORE deleting A's seed!
    for (let trial = 0; trial < 5; trial += 1) {
      const hydBase = makeMemoryStorage();
      const epHydA = replacePendingOpsJournal({
        storage: hydBase,
        ops: [{ operationId: `op_hyd_a_${trial}`, kind: "send", status: "confirmed", updatedAtMs: 100 + trial }],
        receipts: [{ sig: `sig_hyd_a_${trial}`, status: "confirmed", timestampMs: 100 + trial }],
        contacts: [{ spendPkHex: "11".repeat(32), channelSsHex: "22".repeat(32), nextCounter: 2 }],
        cards: { pdaHydA: 3 },
        seed: { seedHex: "aa".repeat(32), backedUp: true },
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [gBase], issuedCounts: { [gBase.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gBase], consumedNonces: ["nbase"], consumedPeriods: [], consumedCounts: { [gBase.grantIdHex]: 1 } },
        },
      });
      let epHydB = null;
      const hydRaceHook = {
        get length() { return hydBase.length; },
        key: (i) => hydBase.key(i),
        getItem: (k) => {
          const val = hydBase.getItem(k);
          // Right after attempt 0 reads `epHydA`'s seed (while still reading `epHydA`), Wallet B completes its switch!
          if (!epHydB && k === `audren_demo_seed_v2:ep:${epHydA.epoch}`) {
            epHydB = replacePendingOpsJournal({
              storage: hydBase,
              ops: [{ operationId: `op_hyd_b_${trial}`, kind: "deposit", status: "confirmed", updatedAtMs: 200 + trial }],
              receipts: [],
              contacts: [],
              cards: {},
              seed: { seedHex: "bb".repeat(32), backedUp: true },
              perms: {
                controller: { version: "audren-permission-store/v1", grants: [gWalletB], issuedCounts: { [gWalletB.grantIdHex]: 1 }, issuedPeriods: [] },
                verifier: { version: "audren-permission-verifier/v1", grants: [gWalletB], consumedNonces: ["nb1"], consumedPeriods: [], consumedCounts: { [gWalletB.grantIdHex]: 1 } },
              },
            });
          }
          return val;
        },
        setItem: (k, v) => hydBase.setItem(k, v),
        removeItem: (k) => hydBase.removeItem(k),
      };
      const snap = readConsistentActiveWalletSnapshot(hydRaceHook);
      assert.ok(epHydB, `trial ${trial}: Wallet B switch fired mid-hydration`);
      assert.equal(snap.consistent, true, `trial ${trial}: hydration snapshot MUST retry and converge cleanly`);
      assert.equal(snap.epoch, epHydB.epoch, `trial ${trial}: hydration MUST adopt winning Wallet B epoch`);
      assert.equal(snap.seed?.seedHex, "bb".repeat(32), `trial ${trial}: hydration MUST adopt Wallet B seed (never null/new Wallet C)`);
      assert.deepEqual(snap.pending.ops.map((o) => o.operationId), [`op_hyd_b_${trial}`], `trial ${trial}: Wallet A ops MUST NOT leak into Wallet B`);
      assert.deepEqual(snap.contacts, [], `trial ${trial}: Wallet A contacts MUST NOT leak into Wallet B`);
      assert.deepEqual(snap.cards, {}, `trial ${trial}: Wallet A cards MUST NOT leak into Wallet B`);
      assert.equal(snap.perms?.controller?.grants?.[0]?.grantIdHex, gWalletB.grantIdHex);

      // Now test double-checked `isActiveEpochSeedMatching`: Wallet B publishes `epB` (WITHOUT deleting `epA`'s seed yet!)
      // right after `isActiveEpochSeedMatching` reads `epBefore === epA`, BEFORE `epAfter`!
      const dcBase = makeMemoryStorage();
      const epDcA = replacePendingOpsJournal({
        storage: dcBase,
        ops: [],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: "aa".repeat(32), backedUp: true },
        perms: null,
      });
      let flippedBeforeCleanup = false;
      const dcRaceHook = {
        get length() { return dcBase.length; },
        key: (i) => dcBase.key(i),
        getItem: (k) => {
          const val = dcBase.getItem(k);
          if (!flippedBeforeCleanup && k === `audren_demo_seed_v2:ep:${epDcA.epoch}`) {
            flippedBeforeCleanup = true;
            // Wallet B stages its seed & flips the epoch pointer BEFORE deleting `epDcA`'s seed!
            dcBase.setItem(`audren_demo_seed_v2:ep:ep_dc_b_${trial}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
            dcBase.setItem("audren_demo_pending_op_v2_epoch", `ep_dc_b_${trial}`);
          }
          return val;
        },
        setItem: (k, v) => dcBase.setItem(k, v),
        removeItem: (k) => dcBase.removeItem(k),
      };
      assert.equal(
        isActiveEpochSeedMatching(dcRaceHook, "aa".repeat(32)),
        false,
        `trial ${trial}: isActiveEpochSeedMatching MUST reject stale epA when Wallet B flips before cleanup`,
      );
      assert.equal(
        readVerifiedActiveEpochForSeed(dcRaceHook, "aa".repeat(32)),
        null,
        `trial ${trial}: readVerifiedActiveEpochForSeed MUST return null on mismatch`,
      );
      assert.equal(
        isActiveEpochSeedMatching(dcBase, "bb".repeat(32)),
        true,
        `trial ${trial}: isActiveEpochSeedMatching MUST return true on stable winning Wallet B`,
      );
      assert.equal(
        readVerifiedActiveEpochForSeed(dcBase, "bb".repeat(32)),
        `ep_dc_b_${trial}`,
      );

      // (o.3) Fresh-wallet creation serialization & lockless safety net (5/5 trials each, BOTH orderings + BOTH lockless injection timings):
      //       Fresh-wallet creation (`onlyIfEmptyWallet: true`) MUST NEVER overwrite or delete a wallet
      //       published concurrently by another tab:
      //       (i) During fresh-seed staging (Timing 1, lockless fallback)
      //       (ii) After the final pre-commit epoch read, right before `setItem(EPOCH, nextEpoch)` (Timing 2, lockless fallback)
      //       (iii) Serialized via `withWalletPublishLock` in BOTH orderings (other tab first -> hydration adopts;
      //             hydration first -> other tab cleanly supersedes hydration without losing either write)!
      for (const timing of ["during_staging", "after_precommit_read"]) {
        const fwBase = makeMemoryStorage();
        let epOtherB = null;
        let sawPreFlipRead = false;
        const fwHook = {
          get length() { return fwBase.length; },
          key: (i) => fwBase.key(i),
          getItem: (k) => fwBase.getItem(k),
          setItem: (k, v) => {
            // Timing 1: Wallet B commits RIGHT while hydration is staging its fresh seed key!
            if (timing === "during_staging" && !epOtherB && k.startsWith("audren_demo_seed_v2:ep:")) {
              fwBase.setItem(k, v);
              epOtherB = replacePendingOpsJournal({
                storage: fwBase,
                ops: [{ operationId: `op_b_fw_${trial}`, kind: "deposit", status: "confirmed", updatedAtMs: 500 + trial }],
                receipts: [],
                contacts: [],
                cards: {},
                seed: { seedHex: "bb".repeat(32), backedUp: true },
                perms: null,
              });
              return;
            }
            // Timing 2: Wallet B commits AFTER hydration's final pre-commit epoch read, RIGHT before flipping EPOCH!
            if (timing === "after_precommit_read" && !epOtherB && k === "audren_demo_pending_op_v2_epoch") {
              sawPreFlipRead = true;
              epOtherB = replacePendingOpsJournal({
                storage: fwBase,
                ops: [{ operationId: `op_b_fw2_${trial}`, kind: "deposit", status: "confirmed", updatedAtMs: 600 + trial }],
                receipts: [],
                contacts: [],
                cards: {},
                seed: { seedHex: "bb".repeat(32), backedUp: true },
                perms: null,
              });
              fwBase.setItem(k, v);
              return;
            }
            fwBase.setItem(k, v);
          },
          removeItem: (k) => fwBase.removeItem(k),
        };
        const freshRes = replacePendingOpsJournal({
          storage: fwHook,
          ops: [],
          receipts: [],
          contacts: [],
          seed: { seedHex: "cc".repeat(32), backedUp: false },
          perms: null,
          onlyIfEmptyWallet: true,
          sampleSeedHex: "00".repeat(32),
        });
        assert.ok(epOtherB, `trial ${trial} (${timing}): concurrent Wallet B published`);
        if (timing === "after_precommit_read") assert.equal(sawPreFlipRead, true);
        assert.equal(freshRes.persisted, false, `trial ${trial} (${timing}): fresh hydration MUST NOT claim persisted`);
        assert.equal(freshRes.abortedDueToExistingWallet, true, `trial ${trial} (${timing}): fresh hydration MUST yield to Wallet B`);
        assert.equal(isActiveEpochSeedMatching(fwBase, "bb".repeat(32)), true, `trial ${trial} (${timing}): Wallet B MUST remain active on disk`);
        assert.equal(isActiveEpochSeedMatching(fwBase, "cc".repeat(32)), false, `trial ${trial} (${timing}): fresh seed MUST NOT own disk`);
        const adoptedAfterYield = readConsistentActiveWalletSnapshot(fwBase);
        assert.equal(adoptedAfterYield.consistent, true);
        assert.equal(adoptedAfterYield.epoch, epOtherB.epoch);
        assert.equal(adoptedAfterYield.seed?.seedHex, "bb".repeat(32), `trial ${trial} (${timing}): hydration MUST adopt Wallet B`);
        assert.equal(fwBase.getItem(`audren_demo_seed_v2:ep:${freshRes.epoch}`) !== null, true, `trial ${trial} (${timing}): winning Wallet B seed key intact`);
      }

      // (iii) `withWalletPublishLock` FIFO serialization across BOTH orderings:
      const makeMockExclusiveLocks = () => {
        const queues = new Map();
        return {
          request: async (name, _opts, cb) => {
            const prev = queues.get(name) ?? Promise.resolve();
            let release;
            const next = new Promise((r) => { release = r; });
            queues.set(name, prev.then(() => next));
            await prev;
            try {
              await cb({ name });
            } finally {
              release();
            }
          },
        };
      };
      for (const ordering of ["other_first", "hydration_first"]) {
        const lkBase = makeMemoryStorage();
        const locks = makeMockExclusiveLocks();
        const orderLog = [];
        const runHydration = () =>
          withWalletPublishLock({
            locks,
            fn: async ({ locked }) => {
              assert.equal(locked, true);
              orderLog.push("hydration_start");
              await Promise.resolve();
              const snapNow = readConsistentActiveWalletSnapshot(lkBase);
              if (snapNow.consistent && snapNow.seed) {
                orderLog.push("hydration_adopted_existing");
                return { adopted: snapNow.seed.seedHex };
              }
              const created = replacePendingOpsJournal({
                storage: lkBase,
                ops: [],
                receipts: [],
                contacts: [],
                seed: { seedHex: "cc".repeat(32), backedUp: false },
                perms: null,
                onlyIfEmptyWallet: true,
                sampleSeedHex: "00".repeat(32),
              });
              orderLog.push("hydration_created_fresh");
              return { created: created.persisted, seed: "cc".repeat(32) };
            },
          });
        const runWalletBPublish = () =>
          withWalletPublishLock({
            locks,
            fn: async ({ locked }) => {
              assert.equal(locked, true);
              orderLog.push("walletB_start");
              await Promise.resolve();
              const pub = replacePendingOpsJournal({
                storage: lkBase,
                ops: [],
                receipts: [],
                contacts: [],
                seed: { seedHex: "bb".repeat(32), backedUp: true },
                perms: null,
              });
              orderLog.push("walletB_done");
              return { persisted: pub.persisted && isActiveEpochSeedMatching(lkBase, "bb".repeat(32)) };
            },
          });
        const [r1, r2] =
          ordering === "other_first"
            ? await Promise.all([runWalletBPublish(), runHydration()])
            : await Promise.all([runHydration(), runWalletBPublish()]);
        assert.equal(isActiveEpochSeedMatching(lkBase, "bb".repeat(32)), true, `trial ${trial} (${ordering}): Wallet B MUST own disk`);
        if (ordering === "other_first") {
          assert.equal(r1.persisted, true);
          assert.equal(r2.adopted, "bb".repeat(32), `trial ${trial}: hydration queued after Wallet B MUST adopt Wallet B`);
          assert.deepEqual(orderLog, ["walletB_start", "walletB_done", "hydration_start", "hydration_adopted_existing"]);
        } else {
          assert.equal(r1.created, true);
          assert.equal(r2.persisted, true, `trial ${trial}: Wallet B queued after hydration MUST cleanly supersede fresh seed`);
          assert.deepEqual(orderLog, ["hydration_start", "hydration_created_fresh", "walletB_start", "walletB_done"]);
        }
      }

      // (iv) Lockless overlapping committed-import cleanup AND ready-to-flip `"r"` marker schedules (5/5 each):
      //      1. Hydration completes final pre-flip read -> Import B commits & marks `"1"` -> Hydration flips
      //         its tentative `"t"` epoch BEFORE Import B finishes cleanup -> Import B MUST NOT self-delete
      //         and re-asserts its epoch; Hydration yields cleanly so Import B wins 5/5!
      //      2. Import B flips EPOCH while marker is still `"0"` (before marking `"1"`) -> Hydration flips `"t"`
      //         and scans -> Hydration yields to in-flight `"0"` real-seed epoch -> Import B marks `"1"` and wins 5/5!
      //      3. `withWalletPublishLock` reports `locked === false` when locks are null or reject (triggering
      //         conservative session-only fresh creation with zero disk writes in DemoExperience).
      const ovImpBase = makeMemoryStorage();
      let ovFreshRes = null;
      let ovImpStep = 0;
      const ovImpHook = {
        get length() { return ovImpBase.length; },
        key: (i) => ovImpBase.key(i),
        getItem: (k) => ovImpBase.getItem(k),
        setItem: (k, v) => {
          ovImpBase.setItem(k, v);
          // Right after Import B sets its commit marker to `"1"` (BEFORE Import B runs Step 3 cleanup & self-clean!),
          // simulate tentative hydration flipping EPOCH to its own `"t"` epoch, then let Import B finish cleanup,
          // then let hydration run its post-flip scan!
          if (!ovFreshRes && k.startsWith("audren_demo_epoch_committed_v2:") && v === "1") {
            ovImpStep = 1;
            const epH = `e${Date.now() + 1}_tentative_${trial}`;
            ovImpBase.setItem(`audren_demo_epoch_committed_v2:${epH}`, "t");
            ovImpBase.setItem(`audren_demo_seed_v2:ep:${epH}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
            ovImpBase.setItem("audren_demo_pending_op_v2_epoch", epH);
            ovFreshRes = { epH };
          }
        },
        removeItem: (k) => ovImpBase.removeItem(k),
      };
      const ovImpB = replacePendingOpsJournal({
        storage: ovImpHook,
        ops: [{ operationId: `op_imp_b_${trial}`, kind: "deposit", status: "confirmed", updatedAtMs: 700 + trial }],
        receipts: [],
        contacts: [],
        cards: {},
        seed: { seedHex: "bb".repeat(32), backedUp: true },
        perms: null,
      });
      assert.equal(ovImpStep, 1, `trial ${trial}: tentative hydration flipped before Import B cleanup`);
      assert.equal(ovImpB.persisted, true);
      // Import B MUST NOT have self-deleted its own seed or yielded disk to the tentative `"t"` hydration!
      assert.equal(
        isActiveEpochSeedMatching(ovImpBase, "bb".repeat(32)),
        true,
        `trial ${trial}: Import B MUST re-assert its epoch over tentative "t" hydration during cleanup`,
      );
      assert.notEqual(
        ovImpBase.getItem(`audren_demo_seed_v2:ep:${ovImpB.epoch}`),
        null,
        `trial ${trial}: Import B seed MUST NOT be self-deleted during cleanup`,
      );
      // And when hydration actually runs through `replacePendingOpsJournal({ onlyIfEmptyWallet: true })`
      // overlapping a fully-staged ready-to-flip `"r"` explicit publication (flipped pointer, not yet marked `"1"`):
      const infBase = makeMemoryStorage();
      let infInjected = false;
      const epInfB = `e${Date.now() + 2}_inflight_${trial}`;
      const infHook = {
        get length() { return infBase.length; },
        key: (i) => infBase.key(i),
        getItem: (k) => infBase.getItem(k),
        setItem: (k, v) => {
          if (!infInjected && k === "audren_demo_pending_op_v2_epoch") {
            infInjected = true;
            // Explicit Import B finished staging ALL keys (`"r"` ready-to-flip) + flipped pointer, paused right BEFORE `"1"`!
            infBase.setItem(`audren_demo_epoch_committed_v2:${epInfB}`, "r");
            infBase.setItem(`audren_demo_seed_v2:ep:${epInfB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
            infBase.setItem("audren_demo_pending_op_v2_epoch", epInfB);
          }
          infBase.setItem(k, v);
        },
        removeItem: (k) => infBase.removeItem(k),
      };
      const infFresh = replacePendingOpsJournal({
        storage: infHook,
        ops: [],
        receipts: [],
        contacts: [],
        seed: { seedHex: "cc".repeat(32), backedUp: false },
        perms: null,
        onlyIfEmptyWallet: true,
        sampleSeedHex: "00".repeat(32),
      });
      assert.equal(infInjected, true);
      assert.equal(infFresh.persisted, false);
      assert.equal(infFresh.abortedDueToExistingWallet, true, `trial ${trial}: hydration MUST yield to ready "r" explicit wallet`);
      assert.equal(isActiveEpochSeedMatching(infBase, "bb".repeat(32)), true, `trial ${trial}: ready "r" explicit Import B MUST remain active`);

      // (v) Incomplete `"0"` staging MUST NEVER be activated by hydration (5/5 trials each):
      //     Case 1: Interrupted import that wrote `"0"` + seed (missing cards & perms) -> locked hydration
      //             MUST ignore `"0"` and persist its clean fresh wallet (NEVER adopting incomplete import!).
      const incBase = makeMemoryStorage();
      const epInc = `e${Date.now() + 3}_incomplete_${trial}`;
      incBase.setItem(`audren_demo_epoch_committed_v2:${epInc}`, "0");
      incBase.setItem(`audren_demo_seed_v2:ep:${epInc}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      const incFresh = replacePendingOpsJournal({
        storage: incBase,
        ops: [],
        receipts: [],
        contacts: [],
        seed: { seedHex: "cc".repeat(32), backedUp: false },
        perms: null,
        onlyIfEmptyWallet: true,
        sampleSeedHex: "00".repeat(32),
      });
      assert.equal(incFresh.persisted, true, `trial ${trial}: hydration MUST ignore incomplete "0" import and persist fresh wallet`);
      assert.equal(incFresh.abortedDueToExistingWallet, undefined);
      assert.equal(isActiveEpochSeedMatching(incBase, "cc".repeat(32)), true, `trial ${trial}: fresh wallet MUST be active (not incomplete import)`);

      //     Case 2: Overlapping import that writes `"0"` + seed, hydration runs while import is still `"0"`,
      //             then import hits quota during card staging and rolls back -> NO dangling epoch pointer!
      const qRollBase = makeMemoryStorage();
      let qHydRes = null;
      const qRollHook = {
        get length() { return qRollBase.length; },
        key: (i) => qRollBase.key(i),
        getItem: (k) => qRollBase.getItem(k),
        setItem: (k, v) => {
          if (!qHydRes && k.startsWith("audren_demo_cards_v2:ep:")) {
            // Hydration runs RIGHT as Import B is about to fail quota during card staging (marker is STILL `"0"`)!
            qHydRes = replacePendingOpsJournal({
              storage: qRollBase,
              ops: [],
              receipts: [],
              contacts: [],
              seed: { seedHex: "cc".repeat(32), backedUp: false },
              perms: null,
              onlyIfEmptyWallet: true,
              sampleSeedHex: "00".repeat(32),
            });
            throw new Error("QuotaExceededError");
          }
          qRollBase.setItem(k, v);
        },
        removeItem: (k) => qRollBase.removeItem(k),
      };
      const qImpRes = replacePendingOpsJournal({
        storage: qRollHook,
        ops: [],
        receipts: [],
        contacts: [],
        cards: { pdaFail: 2 },
        seed: { seedHex: "bb".repeat(32), backedUp: true },
        perms: {
          controller: { version: "audren-permission-store/v1", grants: [gWalletB], issuedCounts: { [gWalletB.grantIdHex]: 1 }, issuedPeriods: [] },
          verifier: { version: "audren-permission-verifier/v1", grants: [gWalletB], consumedNonces: ["nb1"], consumedPeriods: [], consumedCounts: { [gWalletB.grantIdHex]: 1 } },
        },
      });
      assert.equal(qImpRes.persisted, false, `trial ${trial}: quota-failed import MUST roll back`);
      assert.ok(qHydRes && qHydRes.persisted === true, `trial ${trial}: hydration MUST persist clean fresh wallet instead of promoting failed "0" import`);
      assert.equal(isActiveEpochSeedMatching(qRollBase, "cc".repeat(32)), true, `trial ${trial}: active pointer MUST reference live fresh wallet (no dangling epoch!)`);
      const qSnap = readConsistentActiveWalletSnapshot(qRollBase);
      assert.equal(qSnap.consistent, true);
      assert.equal(qSnap.seed?.seedHex, "cc".repeat(32));

      // (vi) Marker-aware tentative startup recovery & mutation-proof tests (5/5 trials each):
      //      1. Interruption immediately after tentative `"t"` pointer write with existing `"1"` OR `"r"`
      //         explicit wallet -> startup `readConsistentActiveWalletSnapshot` recovers the explicit wallet!
      for (const existingMarker of ["1", "r"]) {
        const tentBase = makeMemoryStorage();
        const epExp = `e${Date.now() + 4}_explicit_${existingMarker}_${trial}`;
        const epTent = `e${Date.now() + 5}_tentative_${existingMarker}_${trial}`;
        tentBase.setItem(`audren_demo_epoch_committed_v2:${epExp}`, existingMarker);
        tentBase.setItem(`audren_demo_seed_v2:ep:${epExp}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
        tentBase.setItem(`audren_demo_cards_v2:ep:${epExp}`, JSON.stringify({ pdaExp: 4 }));
        // Tentative hydration wrote `"t"` + its fresh seed + flipped active pointer, then crashed before post-flip scan!
        tentBase.setItem(`audren_demo_epoch_committed_v2:${epTent}`, "t");
        tentBase.setItem(`audren_demo_seed_v2:ep:${epTent}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
        tentBase.setItem("audren_demo_pending_op_v2_epoch", epTent);
        const recSnap = readConsistentActiveWalletSnapshot(tentBase, { sampleSeedHex: "00".repeat(32) });
        assert.equal(recSnap.consistent, true, `trial ${trial} (${existingMarker}): consistent snapshot`);
        assert.equal(recSnap.recoveredFromTentative, true, `trial ${trial} (${existingMarker}): MUST detect interrupted tentative "t"`);
        assert.equal(recSnap.tentativeEpoch, epTent);
        assert.equal(recSnap.epoch, epExp, `trial ${trial} (${existingMarker}): MUST recover explicit wallet epoch`);
        assert.equal(recSnap.seed?.seedHex, "bb".repeat(32), `trial ${trial} (${existingMarker}): MUST recover explicit wallet seed`);
        assert.equal(recSnap.cards.pdaExp, 4, `trial ${trial} (${existingMarker}): MUST recover explicit wallet cards`);
      }

      //      2. Mutation-proof real `"r"` transition test: run ACTUAL `replacePendingOpsJournal` for explicit
      //         Import B, trigger hydration RIGHT on Import B's `PENDING_OP_EPOCH_KEY` write (so `replacePendingOpsJournal`
      //         ITSELF must have transitioned `"0"` -> `"r"` beforehand!). Removing `"r"` transition fails immediately!
      const realRBase = makeMemoryStorage();
      let realRHydRes = null;
      const realRHook = {
        get length() { return realRBase.length; },
        key: (i) => realRBase.key(i),
        getItem: (k) => realRBase.getItem(k),
        setItem: (k, v) => {
          if (!realRHydRes && k === "audren_demo_pending_op_v2_epoch") {
            // Import B finished staging all keys & transitioned `"0"` -> `"r"`, paused right at EPOCH flip:
            realRHydRes = replacePendingOpsJournal({
              storage: realRBase,
              ops: [],
              receipts: [],
              contacts: [],
              seed: { seedHex: "cc".repeat(32), backedUp: false },
              perms: null,
              onlyIfEmptyWallet: true,
              sampleSeedHex: "00".repeat(32),
            });
          }
          realRBase.setItem(k, v);
        },
        removeItem: (k) => realRBase.removeItem(k),
      };
      const realRImp = replacePendingOpsJournal({
        storage: realRHook,
        ops: [],
        receipts: [],
        contacts: [],
        cards: { pdaRealR: 5 },
        seed: { seedHex: "bb".repeat(32), backedUp: true },
        perms: null,
      });
      assert.equal(realRImp.persisted, true);
      assert.ok(realRHydRes && realRHydRes.abortedDueToExistingWallet === true, `trial ${trial}: hydration MUST yield to actual "r" transition`);
      assert.equal(isActiveEpochSeedMatching(realRBase, "bb".repeat(32)), true);

      //      3. Mutation-proof rollback pointer recheck test: Import B transitions `"0"` -> `"r"`, hydration
      //         promotes `epB` into `PENDING_OP_EPOCH_KEY`, THEN Import B's `PENDING_OP_EPOCH_KEY` write throws
      //         QuotaExceededError (`epochFlipped === false` yet `getItem(EPOCH) === epB`!). Capture the
      //         promoted pointer and assert OUTSIDE the hook (never swallowed by `catch`!).
      const rbPtrBase = makeMemoryStorage();
      let rbHydPromoted = false;
      let rbExpectedEpoch = null;
      let rbPromotedPointerSeen = null;
      const rbPtrHook = {
        get length() { return rbPtrBase.length; },
        key: (i) => rbPtrBase.key(i),
        getItem: (k) => rbPtrBase.getItem(k),
        setItem: (k, v) => {
          if (!rbHydPromoted && k === "audren_demo_pending_op_v2_epoch") {
            rbHydPromoted = true;
            rbExpectedEpoch = v;
            // Hydration runs after `"r"` is written and promotes `v` (`epB`) into `PENDING_OP_EPOCH_KEY`!
            replacePendingOpsJournal({
              storage: rbPtrBase,
              ops: [],
              receipts: [],
              contacts: [],
              seed: { seedHex: "cc".repeat(32), backedUp: false },
              perms: null,
              onlyIfEmptyWallet: true,
              sampleSeedHex: "00".repeat(32),
            });
            rbPromotedPointerSeen = rbPtrBase.getItem("audren_demo_pending_op_v2_epoch");
            throw new Error("QuotaExceededError");
          }
          rbPtrBase.setItem(k, v);
        },
        removeItem: (k) => rbPtrBase.removeItem(k),
      };
      const rbPtrImp = replacePendingOpsJournal({
        storage: rbPtrHook,
        ops: [],
        receipts: [],
        contacts: [],
        seed: { seedHex: "bb".repeat(32), backedUp: true },
        perms: null,
      });
      assert.equal(rbHydPromoted, true);
      assert.ok(rbExpectedEpoch, `trial ${trial}: captured Import B epoch`);
      assert.equal(
        rbPromotedPointerSeen,
        rbExpectedEpoch,
        `trial ${trial}: hydration MUST have promoted ready epB before Import B quota failure`,
      );
      assert.equal(rbPtrImp.persisted, false);
      assert.equal(
        rbPtrBase.getItem("audren_demo_pending_op_v2_epoch"),
        null,
        `trial ${trial}: rollback MUST clear dangling pointer to rolled-back epB even when epochFlipped===false`,
      );

      // (vii) Lock-gated tentative repair, read-only snapshots, and post-write exact-epoch checks (5/5 trials each):
      //       1. `repairRecoveredTentativeEpoch` re-reads inside lock: if an explicit ready `"r"` wallet
      //          rolled back BEFORE lock acquisition, it MUST NOT point disk to the deleted epoch or delete T;
      //          instead it keeps T and promotes lone `"t"` -> `"1"`.
      const staleRepBase = makeMemoryStorage();
      const epStaleT = `e${Date.now() + 6}_staleT_${trial}`;
      const epRolledB = `e${Date.now() + 7}_rolledB_${trial}`;
      staleRepBase.setItem(`audren_demo_epoch_committed_v2:${epStaleT}`, "t");
      staleRepBase.setItem(`audren_demo_seed_v2:ep:${epStaleT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
      staleRepBase.setItem("audren_demo_pending_op_v2_epoch", epStaleT);
      staleRepBase.setItem(`audren_demo_epoch_committed_v2:${epRolledB}`, "r");
      staleRepBase.setItem(`audren_demo_seed_v2:ep:${epRolledB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      // Pre-lock snapshot saw `epRolledB` (`recoveredFromTentative === true`), then Import B rolled back!
      const preLockSnap = readConsistentActiveWalletSnapshot(staleRepBase, { sampleSeedHex: "00".repeat(32) });
      assert.equal(preLockSnap.recoveredFromTentative, true);
      assert.equal(preLockSnap.epoch, epRolledB);
      staleRepBase.removeItem(`audren_demo_epoch_committed_v2:${epRolledB}`);
      staleRepBase.removeItem(`audren_demo_seed_v2:ep:${epRolledB}`);
      // Inside the lock, `repairRecoveredTentativeEpoch` re-reads fresh state: MUST keep `epStaleT`, promote `"t"`->`"1"`, NEVER point to deleted `epRolledB`!
      const postRollbackRepair = repairRecoveredTentativeEpoch(staleRepBase, { sampleSeedHex: "00".repeat(32), allowWrite: true });
      assert.equal(postRollbackRepair.snapshot.epoch, epStaleT, `trial ${trial}: MUST retain live tentative seed when Import B rolled back`);
      assert.equal(postRollbackRepair.snapshot.seed?.seedHex, "cc".repeat(32));
      assert.equal(staleRepBase.getItem("audren_demo_pending_op_v2_epoch"), epStaleT);
      assert.notEqual(staleRepBase.getItem(`audren_demo_seed_v2:ep:${epStaleT}`), null, `trial ${trial}: retained tentative seed key MUST stay on disk`);
      assert.equal(staleRepBase.getItem(`audren_demo_epoch_committed_v2:${epStaleT}`), "1", `trial ${trial}: lone "t" promoted to "1"`);

      //       2. `repairRecoveredTentativeEpoch` with surviving explicit `"r"` wallet repairs pointer, promotes `"r"`->`"1"`, removes BOTH `"t"` seed & marker!
      const okRepBase = makeMemoryStorage();
      const epOkT = `e${Date.now() + 8}_okT_${trial}`;
      const epOkB = `e${Date.now() + 9}_okB_${trial}`;
      okRepBase.setItem(`audren_demo_epoch_committed_v2:${epOkT}`, "t");
      okRepBase.setItem(`audren_demo_seed_v2:ep:${epOkT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
      okRepBase.setItem("audren_demo_pending_op_v2_epoch", epOkT);
      okRepBase.setItem(`audren_demo_epoch_committed_v2:${epOkB}`, "r");
      okRepBase.setItem(`audren_demo_seed_v2:ep:${epOkB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      const okRep = repairRecoveredTentativeEpoch(okRepBase, { sampleSeedHex: "00".repeat(32), allowWrite: true });
      assert.equal(okRep.repaired, true);
      assert.equal(okRep.snapshot.recoveredFromTentative, false);
      assert.equal(okRep.snapshot.epoch, epOkB);
      assert.equal(okRepBase.getItem("audren_demo_pending_op_v2_epoch"), epOkB);
      assert.equal(okRepBase.getItem(`audren_demo_epoch_committed_v2:${epOkB}`), "1");
      assert.equal(okRepBase.getItem(`audren_demo_seed_v2:ep:${epOkT}`), null, `trial ${trial}: tentative seed removed`);
      assert.equal(okRepBase.getItem(`audren_demo_epoch_committed_v2:${epOkT}`), null, `trial ${trial}: tentative "t" marker removed`);

      //       3. Lockless repair (`allowWrite: false`): MUST perform 0 storage writes and MUST NOT clear `recoveredFromTentative`
      //          so uncommitted B is never adopted while disk still points at T!
      const nlRepBase = makeMemoryStorage();
      const epNlT = `e${Date.now() + 12}_nlT_${trial}`;
      const epNlB = `e${Date.now() + 13}_nlB_${trial}`;
      nlRepBase.setItem(`audren_demo_epoch_committed_v2:${epNlT}`, "t");
      nlRepBase.setItem(`audren_demo_seed_v2:ep:${epNlT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
      nlRepBase.setItem("audren_demo_pending_op_v2_epoch", epNlT);
      nlRepBase.setItem(`audren_demo_epoch_committed_v2:${epNlB}`, "r");
      nlRepBase.setItem(`audren_demo_seed_v2:ep:${epNlB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      let nlRepWrites = 0;
      const nlRepProbe = {
        get length() { return nlRepBase.length; },
        key: (i) => nlRepBase.key(i),
        getItem: (k) => nlRepBase.getItem(k),
        setItem: () => { nlRepWrites += 1; throw new Error("unexpected write when allowWrite=false"); },
        removeItem: () => { nlRepWrites += 1; throw new Error("unexpected remove when allowWrite=false"); },
      };
      const nlRepRes = repairRecoveredTentativeEpoch(nlRepProbe, { sampleSeedHex: "00".repeat(32), allowWrite: false });
      assert.equal(nlRepWrites, 0, `trial ${trial}: allowWrite=false MUST perform 0 storage writes`);
      assert.equal(nlRepRes.repaired, false);
      assert.equal(nlRepRes.snapshot.recoveredFromTentative, true);
      assert.equal(nlRepBase.getItem("audren_demo_pending_op_v2_epoch"), epNlT);
      assert.equal(isActiveEpochSeedMatching(nlRepBase, "bb".repeat(32)), false, `trial ${trial}: uncommitted B MUST NOT match active disk pointer`);

      //       4. Failed repair under quota (`allowWrite: true`, `QuotaExceededError` on pointer write):
      //          MUST return `repaired: false` with `recoveredFromTentative: true`, disk still selects T,
      //          and `isActiveEpochSeedMatching(B) === false` so uncommitted B is NEVER adopted as live!
      const qRepBase = makeMemoryStorage();
      const epQT = `e${Date.now() + 14}_qT_${trial}`;
      const epQB = `e${Date.now() + 15}_qB_${trial}`;
      qRepBase.setItem(`audren_demo_epoch_committed_v2:${epQT}`, "t");
      qRepBase.setItem(`audren_demo_seed_v2:ep:${epQT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
      qRepBase.setItem("audren_demo_pending_op_v2_epoch", epQT);
      qRepBase.setItem(`audren_demo_epoch_committed_v2:${epQB}`, "r");
      qRepBase.setItem(`audren_demo_seed_v2:ep:${epQB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      const qRepHook = {
        get length() { return qRepBase.length; },
        key: (i) => qRepBase.key(i),
        getItem: (k) => qRepBase.getItem(k),
        setItem: (k, v) => {
          if (k === "audren_demo_pending_op_v2_epoch") throw new Error("QuotaExceededError");
          qRepBase.setItem(k, v);
        },
        removeItem: (k) => qRepBase.removeItem(k),
      };
      const qRepRes = repairRecoveredTentativeEpoch(qRepHook, { sampleSeedHex: "00".repeat(32), allowWrite: true });
      assert.equal(qRepRes.repaired, false, `trial ${trial}: quota-failed repair MUST return repaired=false`);
      assert.equal(qRepRes.snapshot.recoveredFromTentative, true, `trial ${trial}: failed repair MUST keep recoveredFromTentative=true`);
      assert.equal(qRepBase.getItem("audren_demo_pending_op_v2_epoch"), epQT, `trial ${trial}: disk pointer remains on T`);
      assert.equal(isActiveEpochSeedMatching(qRepBase, "bb".repeat(32)), false, `trial ${trial}: uncommitted B MUST NOT pass active-pointer verification`);

      //       5. Final revalidation guard inside `repairRecoveredTentativeEpoch`: if explicit B disappears right
      //          after the inner snapshot read (before writing the pointer), repair MUST refuse (`repaired: false`)!
      const rvBase = makeMemoryStorage();
      const epRvT = `e${Date.now() + 16}_rvT_${trial}`;
      const epRvB = `e${Date.now() + 17}_rvB_${trial}`;
      rvBase.setItem(`audren_demo_epoch_committed_v2:${epRvT}`, "t");
      rvBase.setItem(`audren_demo_seed_v2:ep:${epRvT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
      rvBase.setItem("audren_demo_pending_op_v2_epoch", epRvT);
      rvBase.setItem(`audren_demo_epoch_committed_v2:${epRvB}`, "r");
      rvBase.setItem(`audren_demo_seed_v2:ep:${epRvB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
      let rvEpochReads = 0;
      const rvHook = {
        get length() { return rvBase.length; },
        key: (i) => rvBase.key(i),
        getItem: (k) => {
          if (k === "audren_demo_pending_op_v2_epoch") {
            rvEpochReads += 1;
            // After inner snapshot completes (reads 1 & 2 = epBefore/epAfter), delete explicit B right at read 3 (livePtr revalidation)!
            if (rvEpochReads === 3) {
              rvBase.removeItem(`audren_demo_epoch_committed_v2:${epRvB}`);
              rvBase.removeItem(`audren_demo_seed_v2:ep:${epRvB}`);
            }
          }
          return rvBase.getItem(k);
        },
        setItem: (k, v) => rvBase.setItem(k, v),
        removeItem: (k) => rvBase.removeItem(k),
      };
      const rvRes = repairRecoveredTentativeEpoch(rvHook, { sampleSeedHex: "00".repeat(32), allowWrite: true });
      assert.equal(rvRes.repaired, false, `trial ${trial}: final revalidation guard MUST abort repair when explicit B disappears`);
      assert.equal(rvBase.getItem("audren_demo_pending_op_v2_epoch"), epRvT, `trial ${trial}: pointer MUST NOT move to deleted B`);
      assert.notEqual(rvBase.getItem(`audren_demo_seed_v2:ep:${epRvT}`), null, `trial ${trial}: tentative T seed MUST stay intact`);

      //       5b. Post-write exact-epoch verification inside `repairRecoveredTentativeEpoch`: if another tab
      //           switches `PENDING_OP_EPOCH_KEY` immediately after the repair pointer write (BOTH to a different
      //           seed AND to a newer same-seed epoch!), `repairRecoveredTentativeEpoch` MUST return
      //           `repaired: false` AND preserve BOTH tentative T's seed AND tentative T's `"t"` marker!
      for (const variant of ["different_seed", "same_seed"]) {
        const pwBase = makeMemoryStorage();
        const epPwT = `e${Date.now() + 18}_pwT_${variant}_${trial}`;
        const epPwB = `e${Date.now() + 19}_pwB_${variant}_${trial}`;
        const epPwC = `e${Date.now() + 20}_pwC_${variant}_${trial}`;
        const seedC = variant === "same_seed" ? "bb".repeat(32) : "dd".repeat(32);
        pwBase.setItem(`audren_demo_epoch_committed_v2:${epPwT}`, "t");
        pwBase.setItem(`audren_demo_seed_v2:ep:${epPwT}`, JSON.stringify({ seedHex: "cc".repeat(32), backedUp: false }));
        pwBase.setItem("audren_demo_pending_op_v2_epoch", epPwT);
        pwBase.setItem(`audren_demo_epoch_committed_v2:${epPwB}`, "r");
        pwBase.setItem(`audren_demo_seed_v2:ep:${epPwB}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: true }));
        let pwSwitched = false;
        const pwHook = {
          get length() { return pwBase.length; },
          key: (i) => pwBase.key(i),
          getItem: (k) => pwBase.getItem(k),
          setItem: (k, v) => {
            pwBase.setItem(k, v);
            if (!pwSwitched && k === "audren_demo_pending_op_v2_epoch" && v === epPwB) {
              pwSwitched = true;
              // Concurrent tab switches disk to epoch C immediately after repair wrote `epPwB`!
              pwBase.setItem(`audren_demo_epoch_committed_v2:${epPwC}`, "1");
              pwBase.setItem(`audren_demo_seed_v2:ep:${epPwC}`, JSON.stringify({ seedHex: seedC, backedUp: true }));
              pwBase.setItem("audren_demo_pending_op_v2_epoch", epPwC);
            }
          },
          removeItem: (k) => pwBase.removeItem(k),
        };
        const pwRes = repairRecoveredTentativeEpoch(pwHook, { sampleSeedHex: "00".repeat(32), allowWrite: true });
        assert.equal(pwSwitched, true);
        assert.equal(pwRes.repaired, false, `trial ${trial} (${variant}): post-write exact-epoch check MUST fail`);
        assert.notEqual(pwBase.getItem(`audren_demo_seed_v2:ep:${epPwT}`), null, `trial ${trial} (${variant}): tentative T seed MUST stay intact`);
        assert.equal(pwBase.getItem(`audren_demo_epoch_committed_v2:${epPwT}`), "t", `trial ${trial} (${variant}): tentative T marker MUST stay intact`);
      }

      //       6. Two `"t"` epochs (NO explicit `"1"`/`"r"` wallet): MUST NOT recover a second `"t"` epoch!
      const twoTBase = makeMemoryStorage();
      const epT1 = `e${Date.now() + 10}_t1_${trial}`;
      const epT2 = `e${Date.now() + 11}_t2_${trial}`;
      twoTBase.setItem(`audren_demo_epoch_committed_v2:${epT1}`, "t");
      twoTBase.setItem(`audren_demo_seed_v2:ep:${epT1}`, JSON.stringify({ seedHex: "aa".repeat(32), backedUp: false }));
      twoTBase.setItem("audren_demo_pending_op_v2_epoch", epT1);
      twoTBase.setItem(`audren_demo_epoch_committed_v2:${epT2}`, "t");
      twoTBase.setItem(`audren_demo_seed_v2:ep:${epT2}`, JSON.stringify({ seedHex: "bb".repeat(32), backedUp: false }));
      const twoTSnap = readConsistentActiveWalletSnapshot(twoTBase, { sampleSeedHex: "00".repeat(32) });
      assert.equal(twoTSnap.recoveredFromTentative, false, `trial ${trial}: second "t" epoch MUST NOT be treated as explicit wallet`);
      assert.equal(twoTSnap.epoch, epT1);

      //       4. Pure read-only guarantee: `readConsistentActiveWalletSnapshot` on a legacy wallet with `CARDS_V1_KEY`
      //          MUST perform ZERO storage writes (`setItem` / `removeItem`) while returning card index 4!
      const roBase = makeMemoryStorage({
        audren_demo_seed_hex: "aa".repeat(32),
        audren_demo_card_indices_v1: JSON.stringify({ pdaRoLeg: 4 }),
      });
      let roWrites = 0;
      const roProbe = {
        get length() { return roBase.length; },
        key: (i) => roBase.key(i),
        getItem: (k) => roBase.getItem(k),
        setItem: () => { roWrites += 1; throw new Error("unexpected write during read-only snapshot"); },
        removeItem: () => { roWrites += 1; throw new Error("unexpected remove during read-only snapshot"); },
      };
      const roSnap = readConsistentActiveWalletSnapshot(roProbe, { sampleSeedHex: "00".repeat(32) });
      assert.equal(roWrites, 0, `trial ${trial}: readConsistentActiveWalletSnapshot MUST perform 0 storage writes`);
      assert.equal(roSnap.consistent, true);
      assert.equal(roSnap.seed?.seedHex, "aa".repeat(32));
      assert.equal(roSnap.cards.pdaRoLeg, 4);

      //       4b. `loadNormalizedDirectBurner(..., { readOnly: true })` performs 0 writes & 0 deletes even
      //           with an unstamped legacy recovery key + an expired clear tombstone, while still returning
      //           the active recovery session for the banner!
      const { signer: roBurnerSigner } = generateEd25519Signer();
      const expiredClearKey = `${DIRECT_BURNER_CLEAR_PREFIX}22222222222222222222222222222222`;
      const roBurnerBase = makeMemoryStorage({
        [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify({
          secretHex: "aa".repeat(64),
          pubkey: roBurnerSigner.publicKey,
          owner: roBurnerSigner.publicKey,
          cluster: "mainnet-beta",
          fundingSubmitted: true,
          fundingConfirmed: false,
        }),
        [expiredClearKey]: JSON.stringify({
          clearedAtMs: 1,
        }),
      });
      let roBurnerWrites = 0;
      const roBurnerProbe = {
        get length() { return roBurnerBase.length; },
        key: (i) => roBurnerBase.key(i),
        getItem: (k) => roBurnerBase.getItem(k),
        setItem: () => { roBurnerWrites += 1; throw new Error("unexpected write in readOnly mode"); },
        removeItem: () => { roBurnerWrites += 1; throw new Error("unexpected delete in readOnly mode"); },
      };
      const roBurner = loadNormalizedDirectBurner(roBurnerProbe, PROGRAM_ID, 999_999_999_999, { readOnly: true });
      assert.equal(roBurnerWrites, 0, `trial ${trial}: readOnly direct burner load MUST perform 0 writes/deletes`);
      assert.equal(roBurner?.pubkey, roBurnerSigner.publicKey, `trial ${trial}: readOnly load MUST still return funded recovery session`);
      assert.notEqual(
        roBurnerBase.getItem(expiredClearKey),
        null,
        `trial ${trial}: readOnly load MUST NOT delete expired clear tombstones`,
      );
      // Writable control: with `readOnly: false` (default), the exact same expired tombstone IS collected!
      const rwBurner = loadNormalizedDirectBurner(roBurnerBase, PROGRAM_ID, 999_999_999_999);
      assert.equal(rwBurner?.pubkey, roBurnerSigner.publicKey);
      assert.equal(
        roBurnerBase.getItem(expiredClearKey),
        null,
        `trial ${trial}: writable control MUST collect the same expired clear tombstone`,
      );

      // Verify `withWalletPublishLock` passes `locked: false` when Web Locks are absent or reject:
      const nullLockRes = await withWalletPublishLock({ locks: null, fn: ({ locked }) => locked });
      assert.equal(nullLockRes, false, "withWalletPublishLock MUST report locked=false when locks unavailable");
      const errLockRes = await withWalletPublishLock({
        locks: { request: async () => { throw new Error("SecurityError"); } },
        fn: ({ locked }) => locked,
      });
      assert.equal(errLockRes, false, "withWalletPublishLock MUST report locked=false when locks reject");
    }
  }
});
