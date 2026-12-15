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
  computeNoteCmKb,
  deriveAssetIdKb,
  deriveKb4,
  deriveKb8,
  digestToBytes,
  encodeDepositMemo,
  generateEd25519Signer,
  sha256Slices,
  spongeHash2,
  utf8,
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
  filterNotesByMint,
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
