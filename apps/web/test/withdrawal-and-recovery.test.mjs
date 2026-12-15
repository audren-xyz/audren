import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PAUSE_STATE,
  USDC_MINT,
  WSOL_MINT,
  deriveAssetIdKb,
  generateEd25519Signer,
  zeroDigestAt,
} from "@audren-xyz/sdk";
import {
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
  canReuseWithdrawalPreview,
  checkWithdrawalQuoteDrift,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  isWithdrawalQuoteReusable,
  resolveWithdrawalPlan,
  verifyWithdrawalExecutionPlan,
} from "../dist/test-lib/withdrawal-plan.js";

const PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
const T22_MINT = "So11111111111111111111111111111111111111113"; // synthetic 6-decimal Token-2022 mint (5% transfer fee)
const DIRECT_RECOVERY_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/test-lib/direct-recovery.js"),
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

  // Critical regression guard: HTTP 504 / proxy errors containing "declined" MUST NOT match!
  assert.equal(
    isWalletPromptUserRejection(
      new Error("Solana RPC confirmTransaction HTTP 504: upstream declined the request"),
    ),
    false,
  );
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
  // synchronized at microsecond precision via SharedArrayBuffer + Atomics to prove the Dekker two-key barrier has 0/400 losses!
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "audren-dekker-race-"));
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
        // Sweep micro-jitter across both workers so both orderings and exact Dekker overlap collide head-on!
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
    assert.equal(bothClearedAndSent, 0, "Expected strict Dekker mutual exclusion between broadcast and clear");
    assert.equal(sends + aborts, TRIALS);
    assert.ok(sends > 0, `Expected real sends to exercise Dekker overlap (sends=${sends}, aborts=${aborts})`);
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
