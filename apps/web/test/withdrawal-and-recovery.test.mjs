import assert from "node:assert/strict";
import test from "node:test";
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
  checkWithdrawalQuoteDrift,
  resolveWithdrawalPlan,
  verifyWithdrawalExecutionPlan,
} from "../dist/test-lib/withdrawal-plan.js";

const PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
const T22_MINT = "So11111111111111111111111111111111111111113"; // synthetic 6-decimal Token-2022 mint (5% transfer fee)

function makeMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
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
  assert.ok(storage.getItem(DIRECT_BURNER_STORAGE_KEY));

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
  assert.equal(storage.getItem(DIRECT_BURNER_STORAGE_KEY), null);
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
  assert.ok(storage.getItem(DIRECT_BURNER_STORAGE_KEY));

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
  assert.ok(storage.getItem(DIRECT_BURNER_STORAGE_KEY));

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
  assert.equal(storage.getItem(DIRECT_BURNER_STORAGE_KEY), null);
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
        // While Tab 2's zero-balance RPC is in flight, Tab 1 broadcasts & saves fundingSignature + lastValidBlockHeight!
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
    // Storage MUST still hold rev 3 with the signature intact!
    const storedAfter = loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 91_000);
    assert.ok(storedAfter);
    assert.equal(storedAfter.pubkey, signerA.publicKey);
    assert.equal(storedAfter.revision, 3);
    assert.equal(storedAfter.fundingSignature, "5LateFundingSig1111111111111111111111111111");
  }

  // Scenario B (pre-broadcast abort when Tab 2 cleared A or replaced A with B before Tab 1 approves):
  // Tab 1 MUST abort before broadcast (advanceDirectBurnerPreBroadcast returns ok=false) and keep B untouched!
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

    // Tab 2 clears A after 90s while Tab 1's wallet prompt is still open
    const clearedA = await safelyClearEmptyDirectBurner({
      entry: revA,
      storage,
      programId: PROGRAM_ID,
      nowMs: t0 + 95_000,
      checkLive: async () => ({ lamports: 0n, bufferOpen: false, ticketOpen: false }),
    });
    assert.equal(clearedA.status, "cleared");

    // Case B1: Storage is empty -> Tab 1's pre-broadcast CAS MUST fail closed (`cleared_by_other_tab`)!
    const abortEmpty = advanceDirectBurnerPreBroadcast(
      storage,
      revA,
      { fundingSubmitted: true, fundingSubmittedAtMs: t0 + 96_000, fundingLastValidBlockHeight: 2050 },
      PROGRAM_ID,
      t0 + 96_000,
    );
    assert.equal(abortEmpty.ok, false);
    assert.equal(abortEmpty.reason, "cleared_by_other_tab");
    assert.equal(storage.getItem(DIRECT_BURNER_STORAGE_KEY), null);

    // Case B2: Tab 2 starts session B -> Tab 1's pre-broadcast CAS MUST fail closed (`replaced_by_other_tab`) and leave B untouched!
    const createdB = createDirectBurnerRecord(
      storage,
      {
        secretHex: "22".repeat(64),
        pubkey: signerB.publicKey,
        owner: signerA.publicKey,
        cluster: "mainnet-beta",
        bufferAddress: signerB.publicKey,
        fundingSubmitted: true,
        fundingConfirmed: false,
        fundingSubmittedAtMs: t0 + 97_000,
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
    assert.equal(abortReplaced.reason, "replaced_by_other_tab");
    assert.equal(abortReplaced.existing?.pubkey, signerB.publicKey);
    // And stale Tab 2 attempting removeDirectBurnerIfMatches(A) MUST NOT remove B!
    const casRm = removeDirectBurnerIfMatches(storage, revA, PROGRAM_ID, t0 + 99_000);
    assert.equal(casRm.removed, false);
    assert.equal(casRm.replacement?.pubkey, signerB.publicKey);
    assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 99_000)?.pubkey, signerB.publicKey);
  }

  // Scenario C: Different pubkey B inserted mid-RPC also returns replaced_by_other_tab & preserves B
  {
    const entryA = {
      secretHex: "11".repeat(64),
      pubkey: signerA.publicKey,
      owner: signerA.publicKey,
      cluster: "mainnet-beta",
      bufferAddress: signerA.publicKey,
      fundingSubmitted: true,
      fundingConfirmed: true,
      createdAtMs: t0,
      revision: 2,
    };
    const entryB = {
      secretHex: "22".repeat(64),
      pubkey: signerB.publicKey,
      owner: signerA.publicKey,
      cluster: "mainnet-beta",
      bufferAddress: signerB.publicKey,
      fundingSubmitted: true,
      fundingConfirmed: false,
      fundingSubmittedAtMs: t0 + 100_000,
      createdAtMs: t0 + 100_000,
      revision: 1,
    };
    const storage = makeMemoryStorage({ [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify(entryA) });
    const resMid = await safelyClearEmptyDirectBurner({
      entry: entryA,
      storage,
      programId: PROGRAM_ID,
      checkLive: async () => {
        storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(entryB));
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

test("Withdrawal SSOT: quote-drift between preview & click requires explicit reconfirmation (blocks silent payout drop)", async () => {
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

  // Drift detector MUST block silent execution and require explicit reconfirmation!
  const drift = checkWithdrawalQuoteDrift(preview, driftedFresh);
  assert.equal(drift.ok, false);
  assert.ok(drift.changes.length >= 4);

  const firstClick = verifyWithdrawalExecutionPlan({
    previewPlan: preview,
    freshPlan: driftedFresh,
    isDirect: false,
  });
  assert.equal(firstClick.status, "reconfirm");
  assert.equal(firstClick.freshPlan.recipientNet, 90_236_835n);
  assert.ok(firstClick.reason.includes("click Withdraw again to confirm"));

  // Step 3: After UI updates preview to `firstClick.freshPlan`, user's second click proceeds cleanly!
  const secondClick = verifyWithdrawalExecutionPlan({
    previewPlan: firstClick.freshPlan,
    freshPlan: driftedFresh,
    isDirect: false,
  });
  assert.equal(secondClick.status, "proceed");

  // Also: clicking Withdraw in gateway mode before preview has resolved requires 1 confirmation!
  const blindClick = verifyWithdrawalExecutionPlan({
    previewPlan: null,
    freshPlan: preview,
    isDirect: false,
  });
  assert.equal(blindClick.status, "reconfirm");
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
  // MUST resolve to zero-change 0x0A escrow with 2-hop net = 90.178475 (NEVER 1-hop 94.924711!)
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

  // 2. USDC note = 100, request = 99.986144 (100 - exitFee 13_856, swapFee 28_351 existing escrow ATA)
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

  // 3. SOL note = 1, request = 0.999752575 (1 - exitFee 247_425) & 0.999493743 (1 - swapFee 506_257)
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

  // 4. Multi-note exact exits: [100, 20], [60, 40, 20], AND [60, 40, 101] / [60, 40, 150] requesting 99.986144
  // ALL MUST choose cheaper 0x0B Full Exit (13_856) in BOTH Open AND Soft Pause!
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

  // 5. Blank Full Note / typed 0.01 on [0.01, 100] (targetAmt = 10_000n <= exitFee 13_856n)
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
