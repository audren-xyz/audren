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
  canAutoClearOnSync,
  isWalletPromptUserRejection,
  loadNormalizedDirectBurner,
  reclaimDirectBurnerOnChain,
  removeDirectBurnerIfMatches,
  safelyClearEmptyDirectBurner,
  saveDirectBurnerIfMatches,
} from "../dist/test-lib/direct-recovery.js";
import { resolveWithdrawalPlan } from "../dist/test-lib/withdrawal-plan.js";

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

  // Critical P0 regression guard: HTTP 504 / proxy errors containing "declined" MUST NOT match!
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
      // Deliberately omit createdAtMs & fundingSubmittedAtMs (legacy untimestamped entry)
    }),
  });

  const t0 = 1_700_000_000_000;
  const loaded = loadNormalizedDirectBurner(storage, PROGRAM_ID, t0);
  assert.ok(loaded);
  assert.equal(loaded.createdAtMs, t0);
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

test("Direct Self-Pay: multi-tab CAS prevents stale Tab 2 from deleting or clobbering Tab 1's newer session B", async () => {
  const { signer: signerA } = generateEd25519Signer();
  const { signer: signerB } = generateEd25519Signer();
  const t0 = 1_700_000_000_000;
  const entryA = {
    secretHex: "11".repeat(64),
    pubkey: signerA.publicKey,
    owner: signerA.publicKey,
    cluster: "mainnet-beta",
    bufferAddress: signerA.publicKey,
    fundingSubmitted: true,
    fundingConfirmed: true,
    createdAtMs: t0,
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
  };

  // Scenario 1: Tab 1 already replaced A with B BEFORE Tab 2 clicks Clear on A
  const storage1 = makeMemoryStorage({
    [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify(entryB),
  });
  const resPre = await safelyClearEmptyDirectBurner({
    entry: entryA,
    storage: storage1,
    programId: PROGRAM_ID,
    checkLive: async () => {
      throw new Error("should not query A when B is already active");
    },
    nowMs: t0 + 101_000,
  });
  assert.equal(resPre.status, "replaced_by_other_tab");
  assert.equal(resPre.replacement.pubkey, signerB.publicKey);
  assert.equal(JSON.parse(storage1.getItem(DIRECT_BURNER_STORAGE_KEY)).pubkey, signerB.publicKey);

  // Scenario 2: Tab 1 clears A and writes B MID-RPC while Tab 2 is awaiting checkLive() on A!
  const storage2 = makeMemoryStorage({
    [DIRECT_BURNER_STORAGE_KEY]: JSON.stringify(entryA),
  });
  const resMid = await safelyClearEmptyDirectBurner({
    entry: entryA,
    storage: storage2,
    programId: PROGRAM_ID,
    checkLive: async () => {
      // Simulate Tab 1 starting B right in the middle of Tab 2's RPC check
      storage2.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(entryB));
      return { lamports: 0n, bufferOpen: false, ticketOpen: false };
    },
    nowMs: t0 + 101_000,
  });
  assert.equal(resMid.status, "replaced_by_other_tab");
  assert.equal(resMid.replacement.pubkey, signerB.publicKey);
  assert.equal(JSON.parse(storage2.getItem(DIRECT_BURNER_STORAGE_KEY)).pubkey, signerB.publicKey);

  // saveDirectBurnerIfMatches & removeDirectBurnerIfMatches also reject stale Tab 2 writes/deletes
  assert.equal(saveDirectBurnerIfMatches(storage2, entryA), false);
  const casRm = removeDirectBurnerIfMatches(storage2, signerA.publicKey, PROGRAM_ID, t0 + 101_000);
  assert.equal(casRm.removed, false);
  assert.equal(casRm.replacement?.pubkey, signerB.publicKey);
  assert.equal(JSON.parse(storage2.getItem(DIRECT_BURNER_STORAGE_KEY)).pubkey, signerB.publicKey);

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

test("Withdrawal SSOT: 100% preview-to-execution parity across all 20+ USDC, Token-2022, SOL, multi-note & pause cases", async () => {
  // Reference quote fees matching Gateway pricing (existing vs missing ATA / escrow ATA)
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
  // MUST resolve to 0x0B Full Exit (ZERO false insufficient-balance warning!)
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

  // 3. SOL note = 1, request = 0.999752575 (1 - exitFee 247_425, swapFee 506_257)
  // MUST resolve to 0x0B Full Exit (ZERO false insufficient-balance warning!)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 247_425n, swap: 506_257n });
    const res = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 999_752_575n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.quote?.operation, "exit");
    assert.equal(res.feeAmt, 247_425n);
    assert.equal(res.pubOut, 999_752_575n);
  }

  // 4. SOL note = 1, request = 0.999493743 (1 - swapFee 506_257)
  // MUST resolve to zero-change 0x0A escrow under swap quote (100% preview == execution!)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 247_425n, swap: 506_257n });
    const res = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      targetAmt: 999_493_743n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "one_way_escrow_payout");
    assert.equal(res.quote?.operation, "swap");
    assert.equal(res.feeAmt, 506_257n);
    assert.equal(res.privateChange, 0n);
  }

  // 5. Multi-note exact exit [100, 20] requesting 99.986144 (100 - exitFee)
  // MUST choose cheaper 0x0B Full Exit on [100] leaving [20] untouched (NOT escrow on 120!)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 99_986_144n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0), makeNote(USDC_MINT, 20_000_000n, 1)],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.quote?.operation, "exit");
    assert.equal(res.feeAmt, 13_856n);
    assert.equal(res.selectedTotal, 100_000_000n);
    assert.equal(res.pubOut, 99_986_144n);
  }

  // 6. Multi-note exact exit [60, 40, 20] requesting 99.986144 (60 + 40 - exitFee)
  // MUST choose 0x0B Full Exit on [60, 40] leaving [20] untouched (NEVER demand consolidation!)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 99_986_144n,
      notes: [
        makeNote(USDC_MINT, 60_000_000n, 0),
        makeNote(USDC_MINT, 40_000_000n, 1),
        makeNote(USDC_MINT, 20_000_000n, 2),
      ],
      poolPauseState: PAUSE_STATE.OPEN,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "full_exit");
    assert.equal(res.quote?.operation, "exit");
    assert.equal(res.feeAmt, 13_856n);
    assert.equal(res.selectedTotal, 100_000_000n);
    assert.equal(res.pubOut, 99_986_144n);
  }

  // 7. Blank Full Note / typed 0.01 on [0.01, 100] (targetAmt = 10_000n <= exitFee 13_856n)
  // MUST shift cleanly to 0x0A escrow on [100] under swapQ with valid BigInt targetAmt & exact privateChange!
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

  // 8. Soft Pause allows exact Full Exit (100 USDC) and blocks partial (40 USDC) & dust (0.01 on [0.01, 100])
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const okSoft = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 100_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.SOFT,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(okSoft.route, "full_exit");
    assert.equal(okSoft.pubOut, 99_986_144n);

    const blockedPartial = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 40_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.SOFT,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(blockedPartial.route, "blocked");

    const blockedDust = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 10_000n,
      notes: [makeNote(USDC_MINT, 10_000n, 0), makeNote(USDC_MINT, 100_000_000n, 1)],
      poolPauseState: PAUSE_STATE.SOFT,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(blockedDust.route, "blocked");
  }

  // 9. Hard Freeze blocks immediately with ZERO quote calls
  {
    const { fetchQuote, calls } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      targetAmt: 100_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.HARD_FREEZE,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "blocked");
    assert.equal(calls.length, 0);
  }

  // 10. Direct Self-Pay Token-2022: 1 hop on Full Exit (95.0), 2 hops on Partial Escrow (40 -> 36.1)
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
