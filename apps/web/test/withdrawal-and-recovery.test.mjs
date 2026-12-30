import { loadLib, readSource } from "./helpers/load-lib.mjs";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ACTIVE_SLOTS,
  ASSET_KIND,
  AudrenLedgerState,
  AudrenWallet,
  CLUSTER_ID_MAINNET,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  DOM_MEMO_CHAIN,
  FOREST_SUBTREES,
  ImtClient,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  PAUSE_STATE,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_CLUSTER_ID_OFF,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  PqSpendingCard,
  RedundantForestClient,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  buildCreateAtaIdempotentIx,
  cardAtaPda,
  computeHistoryChainStep,
  deriveAssetId,
  digestToBytes,
  generateEd25519Signer,
  ixCardReclaim,
  ixInitSpendingCard,
  sealSelfBackupRandom,
  utf8,
  zeroDigest,
} from "@audren-xyz/sdk";
const {
  DIRECT_BURNER_COOLDOWN_MS,
  UNKNOWN_EXPIRY_BLOCKS,
  UNKNOWN_EXPIRY_WAIT_MS,
  DIRECT_BURNER_FUND_PREFIX,
  advanceDirectBurnerPreBroadcast,
  createDirectBurnerRecord,
  isWalletPromptUserRejection,
  loadNormalizedDirectBurner,
  mergeDirectBurnerPostBroadcast,
  reclaimDirectBurnerOnChain,
  recoverDirectBurner,
  removeDirectBurnerIfMatches,
  reviveKeptDirectBurner,
  safelyClearEmptyDirectBurner,
} = await loadLib("direct-recovery");
const {
  CARD_TAP_FLOOR_PREFIX,
  WALLET_RESTORE_GEN_KEY,
  advanceWalletRestoreGeneration,
  startWalletRestore,
  canReuseWithdrawalPreview,
  checkWithdrawalQuoteDrift,
  evaluateCardTapEligibility,
  exportCardTapFloors,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  inspectCardTapFloor,
  isSendQuoteReusable,
  isWithdrawalQuoteReusable,
  claimLinkIsFunded,
  loadBearerLinks,
  loadPendingDefiTickets,
  markCardLocalCreated,
  mergeBearerLinkLists,
  mergeRestoredBearerLinks,
  mutateBearerLinksLocked,
  parseStrictWebAmount,
  persistBearerLinksStrict,
  readCardProvenance,
  readCardTapFloor,
  readWalletRestoreGeneration,
  removePendingDefiTicket,
  refreshPendingDefiTicketLocked,
  removePendingDefiTicketLocked,
  reserveCardTapFloor,
  reserveNextBearerLinkIndexLocked,
  resolveMergeFeeQuote,
  resolveSpendFeeQuote,
  withdrawalAmounts,
  resolveWithdrawalPlan,
  restoreCardTapFloorsLocked,
  selectAtomicOrSplitReclaimPlan,
  upsertBearerLinkStrictLocked,
  upsertPendingDefiTicket,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  walletRestoreGenLockName,
  newImtShardsOf,
  quotedNotes,
  quotePreview,
} = await loadLib("withdrawal-plan");
const { runExclusive } = await loadLib("named-lock");
const { notesOfAsset } = await loadLib("note-quotes");

const PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
const T22_MINT = "So11111111111111111111111111111111111111113"; // synthetic 6-decimal Token-2022 mint (5% transfer fee)
const DIRECT_RECOVERY_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/test-lib-modules/direct-recovery.mjs"),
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

const ASSET_IDS = {
  [T22_MINT]: deriveAssetId(T22_MINT, 6, 0),
  [USDC_MINT]: deriveAssetId(USDC_MINT, 6, 0),
  [WSOL_MINT]: deriveAssetId(WSOL_MINT, 9, 0),
};

function makeNote(mint, amount, globalPos) {
  return {
    globalPos,
    assetId: ASSET_IDS[mint],
    amount,
    rho: zeroDigest(),
    cm: zeroDigest(),
    source: "self_backup",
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

/**
 * Solana as an RPC endpoint shows it: many nodes, some behind. `funding` is what the chain knows of the funding
 * transaction, `held` what the session's accounts hold. With `behind`, the node asked first has not seen the funding:
 * a read that names no slot gets its empty answer, one that does is answered by a node that has reached the slot, or
 * by none when `behind` is "every".
 */
function sessionChain(state = {}) {
  const chain = { slot: 5_000, height: 1_001, funding: "unknown", fundedAt: 4_000, held: {}, behind: false, reads: [], sent: 0, down: false, onRead: null, ...state };
  const up = () => { if (chain.down) throw new Error("RPC down"); };
  const account = (lamports, owner) => ({ lamports, owner, executable: false, data: new Uint8Array(0) });
  const rpc = {
    getSignatureOutcomes: async () => { up(); return [chain.funding === "unknown" ? { outcome: "unknown" } : { outcome: chain.funding, slot: chain.fundedAt }]; },
    getEpochInfo: async () => { up(); return { absoluteSlot: chain.slot, blockHeight: chain.height }; },
    getMultipleAccountsWithContext: async (keys, _commitment, { minContextSlot } = {}) => {
      up();
      chain.reads.push({ keys, minContextSlot });
      if (chain.behind && minContextSlot === undefined) return { slot: 1, accounts: keys.map(() => null) };
      if (chain.behind === "every") throw new Error("Solana RPC getMultipleAccounts error (-32016): Minimum context slot has not been reached");
      await chain.onRead?.(keys);
      const { lamports = 0n, buffer = 0n, proofState = 0n, strangerBuffer = 0n } = chain.held;
      return {
        slot: chain.slot,
        accounts: [
          lamports > 0n ? account(lamports, "11111111111111111111111111111111") : null,
          buffer > 0n ? account(buffer, PROGRAM_ID) : strangerBuffer > 0n ? account(strangerBuffer, "11111111111111111111111111111111") : null,
          proofState > 0n ? account(proofState, PROGRAM_ID) : null,
        ].slice(0, keys.length),
      };
    },
    // Closing an account returns its rent to the session key; the transfer empties the key.
    sendAndConfirmV1: async () => {
      chain.sent++;
      const which = chain.held.proofState ? "proofState" : "buffer";
      chain.held = { ...chain.held, lamports: chain.held.lamports - 6_000n + chain.held[which], [which]: 0n };
      return { signature: "close", slot: ++chain.slot };
    },
    sendAndConfirmLegacy: async ({ instructions: [transfer] }) => { chain.sent++; chain.paid = transfer.keys[1].pubkey; chain.held = { ...chain.held, lamports: 0n }; return { signature: "sweep", slot: ++chain.slot }; },
  };
  return { chain, rpc };
}

/** A session record in storage, as the wallet left it at `t0`. */
function storedSession(patch, t0 = 1_700_000_000_000) {
  const { signer, secretKey64 } = generateEd25519Signer();
  const record = {
    secretHex: Buffer.from(secretKey64).toString("hex"),
    pubkey: signer.publicKey,
    owner: generateEd25519Signer().signer.publicKey,
    cluster: "devnet",
    bufferAddress: generateEd25519Signer().signer.publicKey,
    fundingSubmitted: true,
    fundingSubmittedAtMs: t0,
    createdAtMs: t0,
    revision: 1,
    ...patch,
  };
  const key = `${record.fundingSubmitted ? DIRECT_BURNER_FUND_PREFIX : "audren_demo_direct_burner_v2_base:"}${signer.publicKey}`;
  const storage = makeMemoryStorage({ [key]: JSON.stringify(record) });
  return { signer, record, storage, t0, kept: () => loadNormalizedDirectBurner(storage, PROGRAM_ID, t0) };
}

test("Direct Self-Pay: a session is forgotten only once its funding can no longer arrive unseen", async () => {
  const clear = (session, rpc, nowMs) =>
    safelyClearEmptyDirectBurner({ rpc, entry: session.kept() ?? session.record, storage: session.storage, programId: PROGRAM_ID, nowMs });

  // Known expiry: only the block height counts, however much time has passed.
  const signed = storedSession({ fundingSignature: "5sig", fundingLastValidBlockHeight: 1_000 });
  const { chain, rpc } = sessionChain({ height: 1_000 });
  assert.deepEqual(await clear(signed, rpc, signed.t0 + 9e9), { status: "blockhash_still_valid", blocksRemaining: 1 });
  assert.equal(chain.reads.length, 0, "an empty account before that proves nothing, so it is not even read");
  chain.height = 1_001;
  chain.held = { lamports: 102_000_000n };
  const funded = await clear(signed, rpc, signed.t0);
  assert.deepEqual([funded.status, funded.held.lamports], ["still_has_funds", 102_000_000n]);
  assert.ok(signed.kept());
  chain.held = {};
  assert.equal((await clear(signed, rpc, signed.t0)).status, "cleared");
  assert.equal(chain.reads.at(-1).minContextSlot, chain.slot, "read at or after the slot in which the expiry was seen");
  assert.equal(signed.kept(), null);

  // A wallet that sends by itself may have chosen a newer blockhash: the expiry is not known, so time has to pass,
  // and then as many blocks as a transaction signed just before this look could still land in.
  const byWallet = storedSession({});
  const wallet = sessionChain();
  assert.deepEqual(await clear(byWallet, wallet.rpc, byWallet.t0 + UNKNOWN_EXPIRY_WAIT_MS - 1), { status: "cooldown_active", waitSeconds: 1 });
  assert.ok(byWallet.kept());
  for (const at of [UNKNOWN_EXPIRY_WAIT_MS, 9e9]) {
    assert.deepEqual(await clear(byWallet, wallet.rpc, byWallet.t0 + at), { status: "blockhash_still_valid", blocksRemaining: UNKNOWN_EXPIRY_BLOCKS + 1 });
    assert.equal(byWallet.kept().secretHex, byWallet.record.secretHex);
  }
  assert.equal(wallet.chain.reads.length, 0);
  wallet.chain.height += UNKNOWN_EXPIRY_BLOCKS + 1;
  wallet.chain.held = { lamports: 70_000_000n };
  assert.equal((await clear(byWallet, wallet.rpc, byWallet.t0 + 9e9)).status, "still_has_funds");
  wallet.chain.held = {};
  assert.equal((await clear(byWallet, wallet.rpc, byWallet.t0 + 9e9)).status, "cleared");
  assert.equal(byWallet.kept(), null);

  // Never handed to a wallet: reserved for the tab that opened it, then gone.
  const unsigned = storedSession({ fundingSubmitted: false, fundingSubmittedAtMs: undefined });
  assert.equal((await clear(unsigned, sessionChain().rpc, unsigned.t0 + DIRECT_BURNER_COOLDOWN_MS - 1)).status, "cooldown_active");
  assert.equal((await clear(unsigned, sessionChain().rpc, unsigned.t0 + DIRECT_BURNER_COOLDOWN_MS)).status, "cleared");

  // Without an answer from Solana nothing is decided.
  const offline = storedSession({ fundedSlot: 4_000 });
  assert.deepEqual(await clear(offline, sessionChain({ down: true }).rpc, offline.t0 + 9e9), { status: "rpc_error", message: "RPC down" });
  assert.ok(offline.kept());
});

test("Direct Self-Pay: a node that lags behind the funding never makes the wallet forget a key that holds SOL", async () => {
  for (const funding of [{ fundedSlot: 4_000 }, { fundingSignature: "5sig", fundingLastValidBlockHeight: 1_000 }]) {
    const recover = (session, rpc) =>
      recoverDirectBurner({ rpc, entry: session.kept(), burnerSigner: session.signer, storage: session.storage, programId: PROGRAM_ID, nowMs: session.t0 });

    // The SOL is found on a node that has seen the funding, and returned.
    const lagging = storedSession(funding);
    const a = sessionChain({ funding: "landed", held: { lamports: 70_000_000n }, behind: true });
    const got = await recover(lagging, a.rpc);
    assert.deepEqual([got.sweptLamports, got.cleared.status, lagging.kept()], [69_995_000n, "cleared", null]);
    assert.equal(got.sweepSignature, "sweep", "the receipt links the confirmed SOL return separately from settlement");
    assert.equal(a.chain.reads[0].minContextSlot, 4_000);
    assert.equal(a.chain.reads.at(-1).minContextSlot, a.chain.slot, "and it is forgotten only as of the transfer that emptied it");

    // No node has seen it: the key stays.
    const stuck = storedSession(funding);
    const b = sessionChain({ funding: "landed", held: { lamports: 70_000_000n }, behind: "every" });
    await assert.rejects(recover(stuck, b.rpc), /Minimum context slot/);
    assert.equal(stuck.kept().secretHex, stuck.record.secretHex);
    const cleared = await safelyClearEmptyDirectBurner({ rpc: b.rpc, entry: stuck.kept(), storage: stuck.storage, programId: PROGRAM_ID, nowMs: stuck.t0 + 9e9 });
    assert.equal(cleared.status, "rpc_error");
    assert.ok(stuck.kept());
    assert.equal(b.chain.sent, 0);
  }
});

test("Direct Self-Pay: one RPC answer that shows a funded signer empty never costs its key", async () => {
  const session = storedSession({ fundedSlot: 4_000 });
  const { chain, rpc } = sessionChain({ funding: "landed" });
  const look = () => reviveKeptDirectBurner({ rpc, storage: session.storage, cluster: "devnet", programId: PROGRAM_ID, nowMs: session.t0 });
  assert.equal(await look(), null, "an active session is not looked at twice");

  // The provider says the signer is empty although it holds SOL. The session stops blocking payments; its key stays.
  const cleared = await safelyClearEmptyDirectBurner({ rpc, entry: session.kept(), storage: session.storage, programId: PROGRAM_ID, nowMs: session.t0 });
  assert.equal(cleared.status, "cleared");
  assert.equal(session.kept(), null);
  assert.equal(await look(), null, "still shown empty");
  assert.equal(session.kept(), null);

  // A later answer shows the SOL: the session is offered for recovery again, and the SOL goes back.
  chain.held = { lamports: 70_000_000n };
  assert.equal(await reviveKeptDirectBurner({ rpc, storage: session.storage, cluster: "mainnet-beta", programId: PROGRAM_ID }), null, "sessions belong to one network");
  const revived = await look();
  assert.deepEqual([revived.pubkey, revived.secretHex, revived.held.lamports], [session.record.pubkey, session.record.secretHex, 70_000_000n]);
  assert.equal(session.kept().pubkey, session.record.pubkey);
  const got = await recoverDirectBurner({ rpc, entry: session.kept(), burnerSigner: session.signer, storage: session.storage, programId: PROGRAM_ID, nowMs: session.t0 });
  assert.deepEqual([got.sweptLamports, got.cleared.status], [69_995_000n, "cleared"]);

  // A browser that cannot store the copy keeps the session listed.
  const full = storedSession({ fundedSlot: 4_000 });
  const write = full.storage.setItem;
  full.storage.setItem = (k, v) => { if (k.includes("_kept:")) throw new Error("QuotaExceededError"); return write(k, v); };
  assert.equal((await safelyClearEmptyDirectBurner({ rpc: sessionChain().rpc, entry: full.kept(), storage: full.storage, programId: PROGRAM_ID, nowMs: full.t0 })).status, "rpc_error");
  assert.ok(full.kept());
});

test("Direct Self-Pay: past temporary signers are looked at a few at a time, and no request names two of them", async () => {
  const t0 = 1_700_000_000_000;
  const sessions = Array.from({ length: 8 }, (_, i) => storedSession({ fundedSlot: 4_000, proofStateAddress: generateEd25519Signer().signer.publicKey }, t0 - i * 1_000));
  const storage = makeMemoryStorage(Object.fromEntries(sessions.map(({ record }) => [`audren_demo_direct_burner_v2_kept:${record.pubkey}`, JSON.stringify(record)])));
  const holding = new Set();
  const requests = [];
  const rpc = {
    getMultipleAccountsWithContext: async (keys, _commitment, { minContextSlot } = {}) => {
      requests.push({ keys, minContextSlot });
      if (keys[0] === sessions[0].record.pubkey) throw new Error("RPC busy");
      return { slot: 5_000, accounts: keys.map((k) => (holding.has(k) ? { lamports: 70_000_000n, owner: "11111111111111111111111111111111", executable: false, data: new Uint8Array(0) } : null)) };
    },
  };
  const look = (random) => reviveKeptDirectBurner({ rpc, storage, cluster: "devnet", programId: PROGRAM_ID, nowMs: t0, random: () => random });
  assert.equal(await look(0.5), null);
  const named = requests.map(({ keys }) => sessions.filter(({ record }) => [record.pubkey, record.bufferAddress, record.proofStateAddress].some((k) => keys.includes(k))));
  assert.deepEqual(named.map((s) => s.length), [1, 1, 1], "one session in each request, three at most");
  assert.equal(named[0][0], sessions[0], "the newest one every time");
  assert.ok(requests.every((r) => r.minContextSlot === 4_000), "a node that has not seen the funding does not answer");

  // Every older one has its turn, and an unreadable one does not hide the others.
  const seen = new Set();
  for (let i = 0; i < 7; i++) {
    requests.length = 0;
    await look(i / 7);
    for (const { keys } of requests) seen.add(keys[0]);
  }
  assert.equal(seen.size, 8);
  holding.add(sessions[7].record.pubkey);
  assert.equal((await look(6 / 7))?.pubkey, sessions[7].record.pubkey);
  assert.match(readSource("app/privacy/page.tsx"), /keys of past temporary signers[\s\S]*RPC can guess that these payments came from the same browser/);
});

test("Direct Self-Pay: same-pubkey revision race & pre-broadcast abort prevent ALL multi-tab key loss", async () => {
  const { signer: signerA } = generateEd25519Signer();
  const { signer: signerB } = generateEd25519Signer();
  const t0 = 1_700_000_000_000;

  // Scenario A (same-pubkey delayed empty check race):
  // Tab 1 creates A (rev 1, unsigned). At 90.5s, Tab 2 starts reading A's accounts.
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
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(created.ok, true);
    const rev1 = created.saved;
    assert.equal(rev1.revision, 1);

    const { rpc } = sessionChain({
      onRead: () => {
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
      },
    });
    const outcome = await safelyClearEmptyDirectBurner({ rpc, entry: rev1, storage, programId: PROGRAM_ID, nowMs: t0 + 90_500 });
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
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(createdA.ok, true);
    const revA = createdA.saved;

    const clearedA = await safelyClearEmptyDirectBurner({ rpc: sessionChain().rpc, entry: revA, storage, programId: PROGRAM_ID, nowMs: t0 + 95_000 });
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
        createdAtMs: t0,
      },
      PROGRAM_ID,
      t0,
    );
    assert.equal(createdA.ok, true);
    const entryA = createdA.saved;
    const { rpc } = sessionChain({
      onRead: () => {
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
            fundingSubmittedAtMs: t0 + 100_000,
            createdAtMs: t0 + 100_000,
            revision: 2,
          }),
        );
      },
    });
    const resMid = await safelyClearEmptyDirectBurner({ rpc, entry: entryA, storage, programId: PROGRAM_ID, nowMs: t0 + 101_000 });
    assert.equal(resMid.status, "replaced_by_other_tab");
    assert.equal(resMid.replacement.pubkey, signerB.publicKey);
    assert.equal(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 101_000)?.pubkey, signerB.publicKey);
  }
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

test("Direct Self-Pay: a session key without SOL names itself, the rent it holds and the top-up it needs", async () => {
  const { signer, record } = storedSession({});
  const { rpc } = sessionChain({ held: { buffer: 93_200_000n } });
  await assert.rejects(
    () => reclaimDirectBurnerOnChain({ rpc, burnerSigner: signer, session: record, programId: PROGRAM_ID }),
    (err) => {
      assert.ok(err instanceof Error);
      assert.ok(err.message.includes(signer.publicKey));
      assert.ok(err.message.includes("0.0932 SOL of refundable rent"));
      assert.ok(err.message.includes("Send 0.001 SOL"));
      assert.ok(err.message.includes("Recover SOL & close buffer"));
      return true;
    },
  );
});

test("Withdrawal SSOT: quote-drift between preview & click requires human-readable reconfirmation (blocks silent payout drop)", async () => {
  const notes = [makeNote(T22_MINT, 100_000_000n, 0), makeNote(T22_MINT, 20_000_000n, 1)];
  const targetAmt = 99_985_414n;

  // Step 1: Preview resolves `0x04 SpendMasp` full exit at exitFee = 14_586 (1 hop, recipientNet = 94_986_143)
  const preview = await resolveWithdrawalPlan({
    mint: T22_MINT,
    assetId: ASSET_IDS[T22_MINT],
    targetAmt,
    notes,
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: op === "exit" ? 14_586n : 29_844n,
      quoteId: `q-preview-${op}`,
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
  // Fresh click plan shifts to 0x04 partial withdrawal (1 hop, fee 29_844, private change 19_984_742).
  const driftedFresh = await resolveWithdrawalPlan({
    mint: T22_MINT,
    assetId: ASSET_IDS[T22_MINT],
    targetAmt,
    notes,
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 100_000_000_000n,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: op === "exit" ? 14_587n : 29_844n,
      quoteId: `q-drifted-${op}`,
    }),
  });
  assert.equal(driftedFresh.route, "partial_spend_payout");
  assert.equal(driftedFresh.feeAmt, 29_844n);
  assert.equal(driftedFresh.recipientNet, 94_986_143n);
  assert.equal(driftedFresh.transferFeeHops, 1);

  // Drift detector MUST block silent execution and format human-readable amounts pointing to preview below!
  const drift = checkWithdrawalQuoteDrift(preview, driftedFresh, { decimals: 6, symbol: "T22" });
  assert.equal(drift.ok, false);
  assert.ok(drift.changes.length >= 3);

  const firstClick = verifyWithdrawalExecutionPlan({
    previewPlan: preview,
    freshPlan: driftedFresh,
    isDirect: false,
    format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(firstClick.status, "reconfirm");
  assert.equal(firstClick.freshPlan.recipientNet, 94_986_143n);
  assert.ok(firstClick.reason.includes("0.014586 T22 → 0.029844 T22"));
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
    assetId: ASSET_IDS[WSOL_MINT],
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 247_425n,
      quoteId: "q-sol-1",
    }),
  });
  const solAfter = await resolveWithdrawalPlan({
    mint: WSOL_MINT,
    assetId: ASSET_IDS[WSOL_MINT],
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    fetchQuote: async (op) => ({
      operation: op,
      feeAmt: 247_426n,
      quoteId: "q-sol-2",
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

test("Direct Self-Pay: stale tab empty-check reads the latest proofStateAddress from storage & resists shifting enumeration", async () => {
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
  // Tab 2 holds stale React state (funded, no proofStateAddress yet)
  const staleTab2Entry = { ...pre.saved, fundedSlot: 4_000 };
  // Tab 1 opens a proof state and saves its address into storage.
  const withProofState = mergeDirectBurnerPostBroadcast(
    storage,
    { ...staleTab2Entry, proofStateAddress: "StatePda11111111111111111111111111111111111" },
    PROGRAM_ID,
    t0 + 2_000,
  );
  assert.equal(withProofState.ok, true);

  const { chain, rpc } = sessionChain({ held: { proofState: 30_000_000n } });
  const outcome = await safelyClearEmptyDirectBurner({ rpc, entry: staleTab2Entry, storage, programId: PROGRAM_ID, nowMs: t0 + 3_000 });
  assert.equal(chain.reads[0].keys[2], "StatePda11111111111111111111111111111111111");
  assert.equal(outcome.status, "still_has_funds");
  assert.equal(outcome.held.proofState.lamports, 30_000_000n);
  assert.equal(outcome.snapshot.proofStateAddress, "StatePda11111111111111111111111111111111111");
  assert.equal(outcome.snapshot.revision, withProofState.saved.revision);
  assert.ok(loadNormalizedDirectBurner(storage, PROGRAM_ID, t0 + 3_000));
});

test("Withdrawal SSOT: quote reuse blocks stale pause, spent/incoming notes, and Token-2022 transfer-fee changes", async () => {
  const t0 = 1_700_000_000_000;
  const gwUrl = "https://gateway.audren.xyz";
  const dst = "11111111111111111111111111111111";
  const quoteFetcher = async (op) => ({
    operation: op,
    feeAmt: op === "exit" ? 13_856n : 28_351n,
    quoteId: `q-${op}`,
    quotedAtMs: t0,
    expiresAtMs: t0 + 60_000,
  });

  // Preview on open pool with single 100 USDC note requesting partial 40 USDC (0x0A escrow)
  const initialNotes = [makeNote(USDC_MINT, 100_000_000n, 0)];
  const previewPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    assetId: ASSET_IDS[USDC_MINT],
    targetAmt: 40_000_000n,
    notes: initialNotes,
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    fetchQuote: quoteFetcher,
  });
  assert.equal(previewPlan.route, "partial_spend_payout");

  const baseCtx = {
    mint: USDC_MINT,
    targetAmt: 40_000_000n,
    dstOwner: dst,
    gatewayUrl: gwUrl,
    dstAtaMissing: false,
    escrowAtaMissing: false,
    notesKey: formatWithdrawalNotesKey(initialNotes),
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[USDC_MINT],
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

  // A Soft Pause closes merges too, so nobody is told to merge notes first.
  const threeNotes = { mint: USDC_MINT, assetId: ASSET_IDS[USDC_MINT], targetAmt: 55_000_000n, notes: [20_000_000n, 20_000_001n, 20_000_002n].map((amount, i) => makeNote(USDC_MINT, amount, i)), isDirect: true, fetchQuote: quoteFetcher };
  assert.equal((await resolveWithdrawalPlan({ ...threeNotes, poolPauseState: PAUSE_STATE.LIVE })).route, "consolidate_first");
  const pausedThree = await resolveWithdrawalPlan({ ...threeNotes, poolPauseState: PAUSE_STATE.SOFT });
  assert.equal(pausedThree.route, "blocked");
  assert.match(pausedThree.plan.summary, /only withdrawals of one or two whole notes are open/);

  // 2. Hard Freeze flips on-chain before click -> MUST NOT reuse; fresh resolve -> blocked!
  const hardCtx = { ...baseCtx, poolPauseState: PAUSE_STATE.HARD };
  assert.equal(
    canReuseWithdrawalPreview({ preview: previewRecord, fresh: hardCtx, isDirect: false, nowMs: t0 + 16_000 }),
    false,
  );
  const hardFresh = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    assetId: ASSET_IDS[USDC_MINT],
    targetAmt: 40_000_000n,
    notes: initialNotes,
    poolPauseState: PAUSE_STATE.HARD,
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
    assetId: ASSET_IDS[USDC_MINT],
    targetAmt: 40_000_000n,
    notes: notesWithIncoming,
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[USDC_MINT],
    targetAmt: 40_000_000n,
    notes: replacementNotes,
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[T22_MINT],
    targetAmt: 40_000_000n,
    notes: t22Notes,
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[T22_MINT],
    targetAmt: 40_000_000n,
    notes: t22Notes,
    poolPauseState: PAUSE_STATE.LIVE,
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
      const feeAmt = op === "spend" ? (fees.spend ?? fees.swap) : fees[op];
      return {
        operation: op,
        feeAmt,
        quoteId: `q-${op}-${calls.length}`,
      };
    };
    return { fetchQuote, calls };
  };

  // 1. T22 5% note = 100, request = 99.920749 (100 - spendFee 79_251, exitFee 14_586)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 14_586n, swap: 79_251n });
    const res = await resolveWithdrawalPlan({
      mint: T22_MINT,
      assetId: ASSET_IDS[T22_MINT],
      targetAmt: 99_920_749n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: false,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000_000n,
      fetchQuote,
    });
    assert.equal(res.route, "partial_spend_payout");
    assert.equal(res.quote?.operation, "spend");
    assert.equal(res.feeAmt, 79_251n);
    assert.equal(res.privateChange, 0n);
    assert.equal(res.transferFeeHops, 1);
    assert.equal(res.recipientNet, 94_924_711n);
  }

  // 2. USDC note = 100, request = 99.986144 (100 - exitFee 13_856)
  {
    const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const res = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      assetId: ASSET_IDS[USDC_MINT],
      targetAmt: 99_986_144n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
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
      assetId: ASSET_IDS[WSOL_MINT],
      targetAmt: 999_752_575n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(resExit.route, "full_exit");
    assert.equal(resExit.feeAmt, 247_425n);

    const resZeroEscrow = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      assetId: ASSET_IDS[WSOL_MINT],
      targetAmt: 999_493_743n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(resZeroEscrow.route, "partial_spend_payout");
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
    for (const pauseState of [PAUSE_STATE.LIVE, PAUSE_STATE.SOFT]) {
      const { fetchQuote } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
      const res = await resolveWithdrawalPlan({
        mint: USDC_MINT,
        assetId: ASSET_IDS[USDC_MINT],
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
      assetId: ASSET_IDS[USDC_MINT],
      targetAmt: 10_000n,
      notes: [makeNote(USDC_MINT, 10_000n, 0), makeNote(USDC_MINT, 100_000_000n, 1)],
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: false,
      fetchQuote,
    });
    assert.equal(res.route, "partial_spend_payout");
    assert.equal(res.quote?.operation, "spend");
    assert.equal(res.targetAmt, 10_000n);
    assert.equal(res.feeAmt, 28_351n);
    assert.equal(res.privateChange, 100_000_000n - 10_000n - 28_351n);
  }

  // 6. Soft Pause & Hard Freeze enforcement
  {
    const { fetchQuote, calls } = makeQuoteFetcher({ exit: 13_856n, swap: 28_351n });
    const blockedPartial = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      assetId: ASSET_IDS[USDC_MINT],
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
      assetId: ASSET_IDS[USDC_MINT],
      targetAmt: 100_000_000n,
      notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.HARD,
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
      assetId: ASSET_IDS[T22_MINT],
      targetAmt: 100_000_000n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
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
      assetId: ASSET_IDS[T22_MINT],
      targetAmt: 40_000_000n,
      notes: [makeNote(T22_MINT, 100_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: true,
      hasTransferFee: true,
      transferFeeBps: 500,
      transferFeeMax: 100_000_000_000n,
    });
    assert.equal(partialDirect.route, "partial_spend_payout");
    assert.equal(partialDirect.transferFeeHops, 1);
    assert.equal(partialDirect.recipientNet, 38_000_000n);
    assert.equal(partialDirect.privateChange, 60_000_000n);
  }
});

function buildVerifiedGmaWithDeposits(entries) {
  const forest = new RedundantForestClient();
  const lp = new Uint8Array(LEAF_PAGE_SIZE);
  lp.set(utf8(MAGIC.LEAF), 0);
  const ldv = new DataView(lp.buffer);
  ldv.setUint32(8, 0, true);
  ldv.setUint32(12, 0, true);
  ldv.setUint16(16, entries.length, true);

  const mp = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  mp.set(utf8(MAGIC.CMP), 0);
  const mdv = new DataView(mp.buffer);
  mdv.setUint32(8, 0, true);
  mdv.setUint32(12, 0, true);
  mdv.setUint16(16, entries.length, true);
  let memoHead = new Uint8Array(32);

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const gpos = forest.append(e.cm);
    lp.set(digestToBytes(e.cm), LEAF_PAGE_HDR + i * 32);
    const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
    mp[off] = 0;
    mdv.setUint32(off + 1, gpos, true);
    mp[off + 5] = MEMO_FLAG.DEPOSIT_SB;
    mp.set(e.viewTag, off + 6);
    mp.set(e.backup55, off + 9);
    memoHead = computeHistoryChainStep(DOM_MEMO_CHAIN, base58Decode(PROGRAM_ID), 0, i, memoHead, mp.subarray(off, off + COMPACT_MEMO_ENTRY));
  }

  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(utf8(MAGIC.POOL), 0);
  const pdv = new DataView(pool.buffer);
  pdv.setUint32(8, 0, true);
  pool[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  pool.set(forest.digits, 20);
  pdv.setUint32(32, 0, true);
  for (let i = 0; i < ACTIVE_SLOTS; i++) {
    pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  }
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);
  }

  const cfg = new Uint8Array(POOL_CONFIG_SIZE);
  cfg.set(utf8(MAGIC.CFG), 0);
  const cdv = new DataView(cfg.buffer);
  cfg.set(memoHead, POOL_CFG_MEMO_HEAD_OFF);
  cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, entries.length, true);
  cfg[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
  cfg.set(base58Decode(CLUSTER_ID_MAINNET), POOL_CFG_CLUSTER_ID_OFF);

  return AudrenLedgerState.fromGmaVerified({
    poolData: pool,
    cfgData: cfg,
    leafPages: [lp],
    nfPages: [],
    memoPages: [mp],
    ctPages: [null],
  });
}

test("Withdrawal refresh: real mixed-wallet recovery filters by mint and never duplicates SOL", async () => {
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x52));
  const wsolAsset = ASSET_IDS[WSOL_MINT];
  const usdcAsset = ASSET_IDS[USDC_MINT];
  const tNow = 1_700_000_000_000;
  const dstOwner = "DestOwner11111111111111111111111111111111111";

  {
    const dSol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 2_000_000_000n, wsolAsset);
    const dUsdc = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 100_000_000n, usdcAsset);
    const gma = buildVerifiedGmaWithDeposits([dSol, dUsdc]);

    const initialRec = alice.recoverFromLedger(gma);
    assert.equal(initialRec.unspent.length, 2, "real SDK recovers both SOL and USDC");
    const previewUsdcNotes = notesOfAsset(initialRec.unspent, usdcAsset);
    assert.equal(previewUsdcNotes.length, 1);
    assert.equal(previewUsdcNotes[0].amount, 100_000_000n);

    const previewTarget = previewUsdcNotes[0].amount;
    const previewPlan = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      assetId: ASSET_IDS[USDC_MINT],
      targetAmt: previewTarget,
      notes: initialRec.unspent,
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: false,
      fetchQuote: async (op) => ({
        operation: op,
        feeAmt: 13_856n,
        quoteId: `q-${op}`,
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
      notesKey: formatWithdrawalNotesKey(previewUsdcNotes),
      poolPauseState: PAUSE_STATE.LIVE,
      transferFeeKey: formatTransferFeeKey({}),
      plan: previewPlan,
    };

    const freshRec = alice.recoverFromLedger(gma);
    const freshUsdcNotes = notesOfAsset(freshRec.unspent, usdcAsset);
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
    const directPlan = await resolveWithdrawalPlan({
      mint: USDC_MINT,
      assetId: ASSET_IDS[USDC_MINT],
      targetAmt: freshTarget,
      notes: freshUsdcNotes,
      poolPauseState: PAUSE_STATE.LIVE,
      isDirect: true,
    });
    assert.equal(directPlan.route, "full_exit");
    assert.equal(directPlan.recipientNet, 100_000_000n);
    assert.equal(notesOfAsset(freshRec.unspent, wsolAsset).length, 1);
    assert.equal(notesOfAsset(freshRec.unspent, wsolAsset)[0].amount, 2_000_000_000n);
  }

  {
    const dSol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 50_000_000n, wsolAsset);
    const dUsdc = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 100_000_000n, usdcAsset);
    const gma = buildVerifiedGmaWithDeposits([dSol, dUsdc]);
    const freshRec = alice.recoverFromLedger(gma);
    const freshUsdcNotes = notesOfAsset(freshRec.unspent, usdcAsset);
    assert.equal(freshUsdcNotes.length, 1);
    assert.equal(freshUsdcNotes[0].amount, 100_000_000n);
  }

  {
    const dUsdc = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 100_000_000n, usdcAsset);
    const dSol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 2_000_000_000n, wsolAsset);
    const gma = buildVerifiedGmaWithDeposits([dUsdc, dSol]);
    const rec1 = alice.recoverFromLedger(gma);
    const rec2 = alice.recoverFromLedger(gma);
    assert.equal(
      formatWithdrawalNotesKey(notesOfAsset(rec1.unspent, usdcAsset)),
      formatWithdrawalNotesKey(notesOfAsset(rec2.unspent, usdcAsset)),
    );
  }
});

test("A withdrawal spends only notes of its own asset id, also when another asset has the same mint", async () => {
  const usdc = ASSET_IDS[USDC_MINT];
  const others = [deriveAssetId(USDC_MINT, 6, 1), deriveAssetId(USDC_MINT, 9, 0), [usdc[0], usdc[1] ^ 1], [usdc[0] ^ 1, usdc[1]]];
  const plan = (notes, targetAmt, isDirect) => resolveWithdrawalPlan({
    mint: USDC_MINT, assetId: usdc, targetAmt, notes, poolPauseState: PAUSE_STATE.LIVE, isDirect,
    fetchQuote: async (operation) => ({ operation, feeAmt: 0n, quoteId: "q" }),
  });
  for (const assetId of others) {
    const foreign = [40_000_000n, 90_000_000n].map((amount, i) => ({ ...makeNote(USDC_MINT, amount, i), assetId }));
    for (const isDirect of [true, false]) {
      const label = `asset ${assetId}, ${isDirect ? "self-paid" : "through the gateway"}`;
      assert.equal((await plan(foreign, 40_000_000n, isDirect)).route, "insufficient_balance", label);
      const own = [...foreign, makeNote(USDC_MINT, 100_000_000n, 2)];
      const part = await plan(own, 40_000_000n, isDirect);
      assert.deepEqual([part.route, part.selectedTotal, part.privateChange], ["partial_spend_payout", 100_000_000n, 60_000_000n], label);
      const most = await plan(own, null, isDirect);
      assert.deepEqual([most.route, most.selectedTotal, most.targetAmt], ["full_exit", 100_000_000n, 100_000_000n], label);
    }
  }
});

test("Withdrawal quote drift: capped Token-2022 5% -> 10% rate change and unknown epoch both fail closed", async () => {
  const tNow = 1_700_000_000_000;
  const notes = [makeNote(T22_MINT, 100_000_000n, 0)];
  const quote = {
    operation: "exit",
    feeAmt: 10_000n,
    quoteId: "q-cap-1",
    quotedAtMs: tNow,
    expiresAtMs: tNow + 60_000,
  };

  // Both 5% and 10% of 99.99 exceed the 1.00 max fee cap, so recipientNet is IDENTICAL (98.99 T22)!
  const preview5 = await resolveWithdrawalPlan({
    mint: T22_MINT,
    assetId: ASSET_IDS[T22_MINT],
    targetAmt: 100_000_000n,
    notes,
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: false,
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 1_000_000n,
    fetchQuote: async () => quote,
  });
  const fresh10 = await resolveWithdrawalPlan({
    mint: T22_MINT,
    assetId: ASSET_IDS[T22_MINT],
    targetAmt: 100_000_000n,
    notes,
    poolPauseState: PAUSE_STATE.LIVE,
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
    notesKey: formatWithdrawalNotesKey(notes),
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[WSOL_MINT],
    targetAmt: 1_000_000_000n,
    notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
    poolPauseState: PAUSE_STATE.LIVE,
    isDirect: true,
  });
  assert.equal(
    verifyWithdrawalExecutionPlan({ previewPlan: null, freshPlan: directSolPlan, isDirect: true }).status,
    "proceed",
  );
  const directDiscoveredUsdcPlan = await resolveWithdrawalPlan({
    mint: USDC_MINT,
    assetId: ASSET_IDS[USDC_MINT],
    targetAmt: 100_000_000n,
    notes: [makeNote(USDC_MINT, 100_000_000n, 0)],
    poolPauseState: PAUSE_STATE.LIVE,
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
    assetId: ASSET_IDS[T22_MINT],
    targetAmt: 100_000_000n,
    notes: [makeNote(T22_MINT, 100_000_000n, 0)],
    poolPauseState: PAUSE_STATE.LIVE,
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

  // Unknown epoch key MUST NEVER allow preview quote reuse even if both preview and fresh saw unknown epoch!
  const unknownKey = formatTransferFeeKey({
    hasTransferFee: true,
    transferFeeBps: 500,
    transferFeeMax: 1_000_000n,
    transferFeeEpochUnknown: true,
  });
  assert.ok(unknownKey.endsWith(":epoch-unknown"));
  const unconfirmed = { ...preview5, transferFeeKey: unknownKey };
  const confirmed = verifyWithdrawalExecutionPlan({
    previewPlan: unconfirmed, freshPlan: preview5, isDirect: false, format: { decimals: 6, symbol: "T22" },
  });
  assert.equal(confirmed.status, "reconfirm");
  assert.match(confirmed.reason, /issuer fee confirmed at 5\.00% \(cap 1 T22\)/);
  assert.doesNotMatch(confirmed.reason, /changed|→/);
  assert.equal(verifyWithdrawalExecutionPlan({
    previewPlan: preview5, freshPlan: unconfirmed, isDirect: true,
  }).status, "blocked");
  const capOnly = {
    ...preview5,
    transferFeeMax: 1_100_000n,
    transferFeeKey: formatTransferFeeKey({ hasTransferFee: true, transferFeeBps: 500, transferFeeMax: 1_100_000n }),
  };
  const capChange = checkWithdrawalQuoteDrift(preview5, capOnly, { decimals: 6, symbol: "T22" });
  assert.equal(capChange.ok, false);
  assert.match(capChange.reason, /cap 1 T22.*→.*cap 1\.1 T22/);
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

test("A withdrawal without an amount takes one or two whole notes, and none pays out nothing", async () => {
  const makeLocalFetcher = (fees) => async (op) => ({
    operation: op,
    feeAmt: op === "spend" ? (fees.spend ?? fees.swap) : fees[op],
    quoteId: `q-${op}`,
    expiresAtMs: Date.now() + 60_000,
    quotedAtMs: Date.now(),
  });
  // One note; two notes in one proof; the two largest of three, during a soft pause as well; and a first note that
  // alone is worth less than the fee.
  for (const [amounts, total] of [
    [[5_000_000n], 5_000_000n],
    [[5_000_000n, 9_080_000n], 14_080_000n],
    [[2_000_000n, 9_000_000n, 5_000_000n], 14_000_000n],
    [[100_000n, 5_000_000n], 5_100_000n],
  ]) {
    for (const poolPauseState of [PAUSE_STATE.LIVE, PAUSE_STATE.SOFT]) {
      const res = await resolveWithdrawalPlan({
        mint: WSOL_MINT,
        assetId: ASSET_IDS[WSOL_MINT],
        targetAmt: null,
        notes: amounts.map((amount, i) => makeNote(WSOL_MINT, amount, i)),
        poolPauseState,
        isDirect: false,
        fetchQuote: makeLocalFetcher({ exit: 247_425n, swap: 506_257n }),
      });
      assert.deepEqual(
        [res.route, res.plan.selection.ok, res.plan.selection.selected.length, res.selectedTotal, res.feeAmt, res.recipientNet, res.privateChange],
        ["full_exit", true, Math.min(2, amounts.length), total, 247_425n, total - 247_425n, 0n],
      );
    }
  }

  // Zero-net Token-2022 payouts MUST be blocked on BOTH Full Exit and Escrow Payout (never burn a note for 0 net!)
  {
    const fetchQuote = makeLocalFetcher({ exit: 14_586n, swap: 28_351n });
    const zeroNetFullExit = await resolveWithdrawalPlan({
      mint: T22_MINT,
      assetId: ASSET_IDS[T22_MINT],
      targetAmt: 14_587n,
      notes: [makeNote(T22_MINT, 14_587n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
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

    // Single-hop SpendMasp partial withdrawal: 1n loses 1n ceiling fee -> 0n net (blocked),
    // while 2n pays 1n ceiling fee -> 1n net (succeeds cleanly).
    {
      const zeroNetTiny = await resolveWithdrawalPlan({
        mint: T22_MINT,
        assetId: ASSET_IDS[T22_MINT],
        targetAmt: 1n,
        notes: [makeNote(T22_MINT, 100_000n, 0)],
        poolPauseState: PAUSE_STATE.LIVE,
        isDirect: false,
        hasTransferFee: true,
        transferFeeBps: 500,
        transferFeeMax: 100_000_000n,
        fetchQuote,
      });
      assert.equal(zeroNetTiny.route, "insufficient_balance");
      assert.equal(zeroNetTiny.recipientNet, 0n);
      const gate2 = verifyWithdrawalExecutionPlan({
        previewPlan: zeroNetTiny,
        freshPlan: zeroNetTiny,
        isDirect: false,
      });
      assert.equal(gate2.status, "blocked");
      assert.match(gate2.reason, /Token-2022 transfer fees is 0/i);
    }
    {
      const oneNetTiny = await resolveWithdrawalPlan({
        mint: T22_MINT,
        assetId: ASSET_IDS[T22_MINT],
        targetAmt: 2n,
        notes: [makeNote(T22_MINT, 100_000n, 0)],
        poolPauseState: PAUSE_STATE.LIVE,
        isDirect: false,
        hasTransferFee: true,
        transferFeeBps: 500,
        transferFeeMax: 100_000_000n,
        fetchQuote,
      });
      assert.equal(oneNetTiny.route, "partial_spend_payout");
      assert.equal(oneNetTiny.transferFeeHops, 1);
      assert.equal(oneNetTiny.recipientNet, 1n);
    }

    // Soft-pause partial withdrawal MUST preserve the soft-pause explanation (never overwritten by zero-net reason!)
    const softPartial = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      assetId: ASSET_IDS[WSOL_MINT],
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
    assert.match(gateSoft.reason, /soft[- ]pause/i, "soft-pause reason MUST be preserved");
    assert.doesNotMatch(gateSoft.reason, /Net payout after fees is 0/i);

    // Independent defense-in-depth gate: synthetic runnable plan with recipientNet = 0n MUST be blocked
    const validPlan = await resolveWithdrawalPlan({
      mint: WSOL_MINT,
      assetId: ASSET_IDS[WSOL_MINT],
      targetAmt: 1_000_000_000n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0)],
      poolPauseState: PAUSE_STATE.LIVE,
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
      assetId: ASSET_IDS[WSOL_MINT],
      targetAmt: 1_500_000_000n,
      notes: [makeNote(WSOL_MINT, 1_000_000_000n, 0), makeNote(WSOL_MINT, 500_000_000n, 1)],
      poolPauseState: PAUSE_STATE.LIVE,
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
});

test("Production safety helpers: fail-closed WOTS+ card tap floor, durable Claim Links (>20), multi-ticket DeFi journal, and custom fee actionLabel", async () => {
  const storage = makeMemoryStorage();

  assert.equal(readCardTapFloor(storage, "CardPda1"), 0);
  reserveCardTapFloor(storage, "CardPda1", 1);
  assert.equal(readCardTapFloor(storage, "CardPda1"), 1);
  // A tap that another tab already reserved is refused.
  assert.throws(() => reserveCardTapFloor(storage, "CardPda1", 1), /already reserved/i);
  assert.throws(() => reserveCardTapFloor(storage, "CardPda1", 0), /already reserved/i);
  assert.equal(readCardTapFloor(storage, "CardPda1"), 1);
  reserveCardTapFloor(storage, "CardPda1", 2);
  assert.equal(readCardTapFloor(storage, "CardPda1"), 2);
  assert.throws(() => reserveCardTapFloor(null, "CardPda1", 3), /storage is unavailable/i);
  const brokenStorage = {
    getItem() { return null; },
    setItem() { throw new Error("QuotaExceededError"); },
    removeItem() {},
  };
  assert.throws(() => reserveCardTapFloor(brokenStorage, "CardPda1", 3), /durably save/i);

  for (let i = 0; i < 25; i++) {
    await upsertBearerLinkStrictLocked(storage, {
      link: `https://audren.xyz/demo/?cluster=mainnet-beta#claim=audb1test${i}`,
      amountLabel: "1",
      symbol: "USDC",
      cluster: "mainnet-beta",
      createdAtMs: 1_000 + i,
      status: "outstanding",
    });
  }
  assert.equal(loadBearerLinks(storage).length, 25);
  assert.throws(() => persistBearerLinksStrict(brokenStorage, loadBearerLinks(storage)), /could not save the claim link: site storage is full or blocked/);
  const merged = mergeRestoredBearerLinks(storage, [
    {
      link: "https://audren.xyz/demo/?cluster=devnet#claim=audb1restored",
      amountLabel: "2",
      symbol: "SOL",
      cluster: "devnet",
      createdAtMs: 9_999,
      status: "outstanding",
    },
  ]);
  assert.equal(merged.persisted, true);
  assert.equal(merged.links.length, 26);

  // Each Card has its own counter, and it never repeats or goes back.
  reserveCardTapFloor(storage, "CardAddr1", 5);
  assert.equal(readCardTapFloor(storage, "CardAddr1"), 5);
  assert.throws(() => reserveCardTapFloor(storage, "CardAddr1", 5), /already reserved/i);
  assert.throws(() => reserveCardTapFloor(storage, "CardAddr1", 4), /already reserved/i);

  // A swap record that cannot be stored stops the swap, and a backup restore reports that nothing was persisted.
  const failingStorage = {
    getItem: () => null,
    setItem: () => { throw new Error("QuotaExceededError"); },
    removeItem: () => {},
  };
  const mkTkt = (cluster, addr) => ({
    cluster,
    ticketAddress: addr,
    nf1Hex: "11".repeat(32),
    defiNonceHex: "22".repeat(12),
    srcAssetId: [1, 2],
    srcMint: USDC_MINT,
    srcTokProg: PROGRAM_ID,
    escrowSrcAta: PROGRAM_ID,
    escrowDstAta: PROGRAM_ID,
    dstAssetId: [3, 4],
    dstMint: WSOL_MINT,
    dstTokProg: PROGRAM_ID,
    expirySlot: "5000",
    srcSymbol: "USDC",
    dstSymbol: "WSOL",
  });
  assert.throws(() => upsertPendingDefiTicket(failingStorage, mkTkt("mainnet-beta", "TktFail")), /could not save the record that returns the funds of a failed swap/);
  const partialRestore = mergeRestoredBearerLinks(failingStorage, [
    { link: "audb1test", amountLabel: "1", symbol: "SOL", cluster: "mainnet-beta", createdAtMs: 1 },
  ]);
  assert.equal(partialRestore.persisted, false);
  assert.equal(partialRestore.links.length, 1);

  upsertPendingDefiTicket(storage, mkTkt("mainnet-beta", "TktA"));
  upsertPendingDefiTicket(storage, mkTkt("mainnet-beta", "TktB"));
  upsertPendingDefiTicket(storage, mkTkt("devnet", "TktC"));
  assert.equal(loadPendingDefiTickets(storage).length, 3);
  removePendingDefiTicket(storage, { cluster: "mainnet-beta", ticketAddress: "TktA" });
  const rem = loadPendingDefiTickets(storage);
  assert.equal(rem.length, 2);
  assert.deepEqual(rem.map((r) => r.ticketAddress).sort(), ["TktB", "TktC"]);

  const chk = verifySendFeeConfirmation({
    preview: null,
    fresh: { mint: USDC_MINT, kemCount: 0, gatewayUrl: "https://gateway.audren.xyz", feeLam: 1000n },
    format: { decimals: 6, symbol: "USDC" },
    actionLabel: "Load Card",
  });
  assert.equal(chk.status, "reconfirm");
  assert.match(chk.reason, /click Load Card again/i);

  // [4M, 6.651338M, 20M]: the suite of the quote matches the number of notes selected.
  const usdcAsset = ASSET_IDS[USDC_MINT];
  const usdcNote = (pos, amount) => ({
    globalPos: pos,
    assetId: usdcAsset,
    amount,
    rho: zeroDigest(),
    cm: zeroDigest(),
    source: "self_backup",
  });
  const collapsed = await resolveSpendFeeQuote({
    notes: [usdcNote(0, 4_000_000n), usdcNote(1, 6_651_338n), usdcNote(2, 20_000_000n)],
    assetId: usdcAsset,
    targetAmount: 10_000_000n,
    fetchQuote: async (sid) => ({
      totalFeeAtomic: sid === SUITE_1IN_UNION ? "651338" : "752486",
    }),
  });
  assert.equal(collapsed.suiteId, SUITE_1IN_UNION, "Collapsed 2-in -> 1-in selection MUST return SUITE_1IN_UNION");
  assert.equal(collapsed.selection.ok, true);
  assert.equal(collapsed.selection.selected.length, 1);
  assert.equal(collapsed.selection.selected[0].amount, 20_000_000n);

  // [5.3M, 5.4M] cannot pay 10M plus the two-note fee: the quote stays the two-note one and the selection says so.
  const infeasible = await resolveSpendFeeQuote({
    notes: [usdcNote(0, 5_300_000n), usdcNote(1, 5_400_000n)],
    assetId: usdcAsset,
    targetAmount: 10_000_000n,
    fetchQuote: async (sid) => ({
      totalFeeAtomic: sid === SUITE_1IN_UNION ? "651338" : "752486",
    }),
  });
  assert.equal(infeasible.suiteId, SUITE_2IN_UNION);
  assert.equal(infeasible.selection.ok, false, "Infeasible 2-in spend MUST propagate selection.ok=false instead of downgrading to SUITE_1IN_UNION");

  // Interleaved Claim Link writes are all kept, and merging keeps links that exist only in memory.
  const lockStorage = makeMemoryStorage();
  await Promise.all([
    mutateBearerLinksLocked(lockStorage, (cur) => [
      { link: "audb1linkA", amountLabel: "1", symbol: "USDC", cluster: "mainnet-beta", createdAtMs: 100 },
      ...cur,
    ]),
    mutateBearerLinksLocked(lockStorage, (cur) => [
      { link: "audb1linkB", amountLabel: "2", symbol: "USDC", cluster: "mainnet-beta", createdAtMs: 200 },
      ...cur,
    ]),
  ]);
  const lockedLinks = loadBearerLinks(lockStorage);
  assert.deepEqual(["pending", "unknown", "outstanding", "claimed"].map((status) => claimLinkIsFunded({ status, archived: true })), [false, false, true, true]);
  assert.equal(lockedLinks.length, 2, "Locked concurrent mutations MUST preserve both links");
  const exportMerged = mergeBearerLinkLists(
    [],
    [{ link: "audb1memonly", amountLabel: "3", symbol: "SOL", cluster: "mainnet-beta", createdAtMs: 300 }],
  );
  assert.equal(exportMerged.length, 1);
  assert.equal(exportMerged[0].link, "audb1memonly");

  // Archiving a link while storage fails keeps the other links that exist only in memory.
  const memRestored = [
    { link: "audb1mem1", amountLabel: "1", symbol: "SOL", cluster: "mainnet-beta", createdAtMs: 10 },
    { link: "audb1mem2", amountLabel: "2", symbol: "SOL", cluster: "mainnet-beta", createdAtMs: 20 },
  ];
  const afterArchive = await mutateBearerLinksLocked(
    failingStorage,
    (cur) => cur.map((x) => (x.link === "audb1mem1" ? { ...x, archived: true } : x)),
    { strict: false, fallbackLinks: memRestored },
  );
  assert.equal(afterArchive.persisted, false);
  assert.equal(afterArchive.links.length, 2, "Sibling restored link MUST NOT be wiped on storage quota failure");
  assert.equal(afterArchive.links.find((x) => x.link === "audb1mem1")?.archived, true);
  assert.equal(afterArchive.links.find((x) => x.link === "audb1mem2")?.archived, undefined);

  // A second swap that selects the same note does not overwrite the open ticket of the first.
  const openTkt = { ...mkTkt("mainnet-beta", "TktRace"), status: "open" };
  upsertPendingDefiTicket(storage, openTkt);
  assert.throws(
    () => upsertPendingDefiTicket(storage, { ...mkTkt("mainnet-beta", "TktRace"), dstMint: USDC_MINT, status: "prepared" }),
    /already open/,
  );
  // Updating an already-open ticket to open with same mints still succeeds cleanly
  upsertPendingDefiTicket(storage, { ...openTkt, status: "open" });

  // Deterministic Claim Link reservation: wallet-owner scoping, concurrent lock, and createdAtMs preservation
  const rStore = makeMemoryStorage();
  // Seed 12 links for Wallet A -> Wallet B MUST still start at index 0!
  for (let i = 0; i < 12; i++) {
    await upsertBearerLinkStrictLocked(rStore, {
      link: `audb1walletA_${i}`, amountLabel: "1", symbol: "SOL", cluster: "mainnet-beta",
      createdAtMs: 1_000 + i, status: "outstanding", linkIndex: i, walletOwnerPkHex: "aa".repeat(32),
    });
  }
  const [res0, res1] = await Promise.all([
    reserveNextBearerLinkIndexLocked(rStore, {
      cluster: "mainnet-beta", walletOwnerPkHex: "bb".repeat(32), minIndex: 0n,
      buildForIndex: (idx) => ({
        payload: idx,
        record: { link: `audb1walletB_${idx}`, amountLabel: "5", symbol: "USDC", cluster: "mainnet-beta", createdAtMs: 3_000, status: "pending" },
      }),
    }),
    reserveNextBearerLinkIndexLocked(rStore, {
      cluster: "mainnet-beta", walletOwnerPkHex: "bb".repeat(32), minIndex: 0n,
      buildForIndex: (idx) => ({
        payload: idx,
        record: { link: `audb1walletB_${idx}`, amountLabel: "5", symbol: "USDC", cluster: "mainnet-beta", createdAtMs: 3_001, status: "pending" },
      }),
    }),
  ]);
  assert.deepEqual([res0.linkIndex, res1.linkIndex].sort((a, b) => Number(a - b)), [0n, 1n], "Wallet B MUST start at index 0 and serialize concurrent reservations");

  // Re-upserting an existing link MUST preserve original historical createdAtMs
  const updatedA0 = await upsertBearerLinkStrictLocked(rStore, {
    link: "audb1walletA_0", amountLabel: "1", symbol: "SOL", cluster: "mainnet-beta",
    createdAtMs: 9_999_999, status: "claimed", linkIndex: 0, walletOwnerPkHex: "aa".repeat(32),
  });
  assert.equal(updatedA0.find((x) => x.link === "audb1walletA_0")?.createdAtMs, 1_000, "Rescanning existing link MUST preserve original createdAtMs");
});

test("A fee quote names the nullifier shards the notes it will spend open, and is reused only for as many", async () => {
  const nf = (shard, tail) => { const b = new Uint8Array(32).fill(tail); b[0] = shard; return b; };
  const imt = ImtClient.fromNullifiers([nf(5, 1)]);
  const note = (amount, nullifierBytes, pos) => ({ ...makeNote(WSOL_MINT, amount, pos), nullifierBytes });
  const assetId = ASSET_IDS[WSOL_MINT];
  const ledger = { imt };
  const big = note(100_000_000n, nf(5, 2), 0); // its shard is in use
  const small = note(1_000_000n, nf(6, 2), 1); // its shard is not
  assert.equal(newImtShardsOf(ledger, [big]), 0);
  assert.equal(newImtShardsOf(ledger, [big, small]), 1);
  assert.equal(newImtShardsOf(null, [big]), undefined);
  assert.equal(newImtShardsOf(ledger, [big, note(5n, undefined, 5)]), undefined, "unknown nullifier: let the gateway decide");

  // A gateway that charges the rent of each new shard on top of its fee.
  const count = (spends) => newImtShardsOf(ledger, spends);
  const FEE = 651_338n, RENT = 3_048_800n;
  const quoting = (asked) => async (suiteId, shards) => {
    asked.push(shards);
    return { totalFeeAtomic: (FEE * (suiteId === SUITE_2IN_UNION ? 2n : 1n) + RENT * BigInt(shards ?? 1)).toString() };
  };
  const resolve = async (notes, targetAmount) => {
    const asked = [];
    return { ...(await resolveSpendFeeQuote({ notes, assetId, targetAmount, nOut: 2, countNewShards: count, fetchQuote: quoting(asked) })), asked };
  };
  const paid = await resolve([big, small], 50_000_000n);
  assert.deepEqual([paid.asked, paid.newImtShards, paid.quote.totalFeeAtomic], [[0], 0, FEE.toString()], "a small note it does not spend costs nothing");

  // The fee moves the payment to another note: the quote is asked for again, for that note's shard.
  const nearly = note(50_100_000n, nf(5, 3), 2);
  const larger = note(60_000_000n, nf(7, 2), 3);
  const moved = await resolve([nearly, larger], 50_000_000n);
  assert.deepEqual([moved.asked, moved.newImtShards, moved.selection.selected[0].globalPos], [[0, 1, 0], 1, 3], "and once whether the first note pays it whole");
  // Each note is judged by its own fee: the first one is short by its shard's rent, the second opens none.
  const covers = note(51_000_000n, nf(8, 2), 4);
  const settled = await resolve([covers, note(70_000_000n, nf(5, 4), 5)], 50_000_000n);
  assert.deepEqual([settled.asked, settled.selection.selected[0].globalPos, settled.quote.totalFeeAtomic], [[1, 0], 5, FEE.toString()]);

  // What is on screen is reused only with the notes it was quoted for, while they open as many shards.
  const preview = quotePreview({ ...paid.quote, quoteId: "q" }, {
    mint: WSOL_MINT, kemCount: 0, nOut: 2, gatewayUrl: "g", suiteId: paid.suiteId, newImtShards: paid.newImtShards, spends: paid.selection.selected,
  });
  const reused = (notes, counted = count) => quotedNotes(preview, notes, counted)?.map((n) => n.globalPos) ?? null;
  assert.deepEqual(reused([big, small]), [0]);
  assert.deepEqual(reused([small, larger, big]), [0], "a note that arrived since then changes nothing");
  assert.equal(reused([small, larger]), null, "the quoted note has been spent");
  assert.equal(reused([big, small], () => 1), null, "the quoted note opens another number of shards");
  assert.equal(quotedNotes({ ...preview, notesKey: undefined }, [big], count), null, "nothing covered the payment");

  // Withdrawals follow the same rule.
  const exits = [];
  const plan = await resolveWithdrawalPlan({
    mint: WSOL_MINT, assetId, targetAmt: 50_000_000n, notes: [big, small], poolPauseState: 0, isDirect: false, countNewShards: count,
    fetchQuote: async (operation, suiteId, shards) => { exits.push([operation, shards]); return { operation, feeAmt: FEE + RENT * BigInt(shards ?? 1), feeDest: "gw", quoteId: "q" }; },
  });
  assert.equal(plan.route, "partial_spend_payout");
  assert.deepEqual(exits, [["spend", 0]]);
});

test("Direct Self-Pay: Recover SOL returns everything a session holds and keeps the key while more can arrive", async () => {
  const start = (patch, state) => {
    const session = storedSession({ fundingSignature: "5sig", fundingLastValidBlockHeight: 1_000, ...patch });
    const { chain, rpc } = sessionChain(state);
    const recover = () => recoverDirectBurner({ rpc, entry: session.kept(), burnerSigner: session.signer, storage: session.storage, programId: PROGRAM_ID, nowMs: session.t0 });
    return { ...session, chain, recover };
  };

  // Clicked before the funding is visible: nothing to send yet, and the key that will hold it stays.
  const early = start({}, { height: 990 });
  assert.deepEqual([(await early.recover()).cleared.status, early.chain.sent], ["blockhash_still_valid", 0]);
  assert.equal(early.kept().secretHex, early.record.secretHex);
  Object.assign(early.chain, { funding: "landed", held: { lamports: 70_000_000n } });
  const second = await early.recover();
  assert.deepEqual([second.sweptLamports, second.cleared.status, early.kept()], [69_995_000n, "cleared", null]);
  assert.equal(early.chain.paid, early.record.owner, "it goes back to the wallet that funded it, whichever is connected now");

  // Both temporary accounts are closed first, so their rent is part of what comes back.
  const open = start({ fundedSlot: 4_000, bufferNonce: "7", proofStateAddress: generateEd25519Signer().signer.publicKey }, { held: { lamports: 1_000_000n, buffer: 60_000_000n, proofState: 30_000_000n } });
  const all = await open.recover();
  assert.deepEqual([all.sweptLamports, open.chain.sent, all.cleared.status], [91_000_000n - 12_000n - 5_000n, 3, "cleared"]);
  assert.equal(all.sweepSignature, "sweep", "a proof account close is not the SOL return");
  assert.deepEqual(open.chain.reads.map((read) => read.minContextSlot), [4_000, 5_001, 5_002, 5_003], "every read is at or after the transaction before it");

  // SOL from someone else does not show that the funding arrived, and SOL sent to a proof account's address opens none.
  const stranger = start({}, { height: 990, held: { lamports: 6_000n } });
  assert.equal((await stranger.recover()).cleared.status, "blockhash_still_valid");
  assert.ok(stranger.kept());
  const dusted = start({ fundedSlot: 4_000 }, { held: { lamports: 70_000_000n, strangerBuffer: 890_880n } });
  assert.deepEqual([(await dusted.recover()).cleared.status, dusted.chain.sent], ["cleared", 1]);

  // The funding failed on chain, or never landed and its last valid block has passed.
  for (const state of [{ height: 990, funding: "failed" }, { height: 1_001 }]) {
    const none = start({}, state);
    assert.deepEqual([(await none.recover()).cleared.status, none.kept(), none.chain.sent], ["cleared", null, 0]);
  }

  const offline = start({}, { down: true });
  await assert.rejects(offline.recover(), /RPC down/);
  assert.ok(offline.kept());
});

test("A Card pays only in the browser that opened it, until its seed is restored there, and a Card is closed and replaced in one transaction when it fits", async () => {
  const mkStore = (initial = {}, hiddenEntries = new Set()) => {
    const map = new Map(Object.entries(initial));
    return {
      get length() { return map.size; },
      key(i) { return Array.from(map.keys())[i] ?? null; },
      getItem(k) { return map.has(k) ? map.get(k) : null; },
      setItem(k, v) { map.set(k, String(v)); },
      removeItem(k) { map.delete(k); },
      clear() { map.clear(); },
      hasEntry(k) { return map.has(k) || hiddenEntries.has(k); },
      _map: map,
    };
  };

  // 1. A tap counter without a record of where the Card was opened: the counter is kept, paying is off.
  const counterOnly = mkStore({ [`${CARD_TAP_FLOOR_PREFIX}CounterOnly`]: "7", unrelatedKey: "hello" });
  assert.equal(readCardTapFloor(counterOnly, "CounterOnly"), 7);
  const counterElig = evaluateCardTapEligibility({
    storage: counterOnly,
    cardAddress: "CounterOnly",
    chainNextTap: 0,
    originWebLocks: true,
  });
  assert.equal(counterElig.exclusive, false);
  assert.equal(counterElig.status, "unknown_origin");
  assert.equal(counterElig.safeNextTap, 7);

  // 2. Withheld first tap (`nextTap == 0`, no provenance) -> NOT exclusive!
  const withheldElig = evaluateCardTapEligibility({
    storage: mkStore(),
    cardAddress: "WithheldCard",
    chainNextTap: 0,
    originWebLocks: true,
  });
  assert.equal(withheldElig.exclusive, false);
  assert.equal(withheldElig.status, "unknown_origin");

  // 3. Local creation -> plain decimal `"0"` floor FIRST, then `"local"` provenance matching current generation LAST -> exclusive!
  const localStore = mkStore();
  const created = markCardLocalCreated(localStore, "CardA", 0);
  assert.equal(created.ok, true);
  assert.equal(localStore.getItem(`${CARD_TAP_FLOOR_PREFIX}CardA`), "0");
  assert.deepEqual(readCardProvenance(localStore, "CardA"), { status: "local", generation: 0 });
  const localElig = evaluateCardTapEligibility({
    storage: localStore,
    cardAddress: "CardA",
    chainNextTap: 0,
    originWebLocks: true,
  });
  assert.equal(localElig.exclusive, true);
  assert.equal(localElig.remainingTaps, 1024);

  // Missing origin Web Locks disables tapping while preserving floor/reclaim availability!
  const noLocksElig = evaluateCardTapEligibility({
    storage: localStore,
    cardAddress: "CardA",
    chainNextTap: 0,
    originWebLocks: false,
  });
  assert.equal(noLocksElig.exclusive, false);
  assert.equal(noLocksElig.status, "no_web_locks");

  // 4. Zero-floor backup export & restore round-trip: `"0"` exported, provenance excluded, restored card becomes `"imported"` & reclaim-only!
  localStore.setItem(`${CARD_TAP_FLOOR_PREFIX}Damaged`, "not-a-number");
  localStore.setItem("unrelatedKey", "hello");
  localStore.setItem(WALLET_RESTORE_GEN_KEY, "0");
  assert.deepEqual(exportCardTapFloors(localStore), { CardA: 0 }, "every readable counter, a 0 included, and nothing else");
  assert.deepEqual(exportCardTapFloors(null), {});

  // Same-seed older-backup omitted-entry invalidation via wallet-local restore generation!
  const genAdv = advanceWalletRestoreGeneration(localStore);
  assert.equal(genAdv.ok, true);
  assert.equal(genAdv.generation, 1);
  assert.deepEqual(readWalletRestoreGeneration(localStore), { status: "valid", generation: 1 });
  // CardA was NOT in an older backup, yet advancing restore generation invalidates its prior gen-0 local provenance!
  const staleElig = evaluateCardTapEligibility({
    storage: localStore,
    cardAddress: "CardA",
    chainNextTap: 0,
    originWebLocks: true,
  });
  assert.equal(staleElig.exclusive, false);
  assert.equal(staleElig.status, "stale_generation");
  // Floor > chain, lower imported floor, and explicit "0" round-trip on fresh store
  const freshStore = mkStore();
  const restored = await restoreCardTapFloorsLocked(
    freshStore,
    { CardA: 0, CardHigh: 12, TooHigh: 1_025, Negative: -1 },
    async (cPda, fn) => runExclusive(`audren-card-tap:${cPda}`, fn),
  );
  assert.deepEqual(restored, { attemptedFloors: 2, failedFloors: 0 });
  const unwritable = { ...mkStore(), setItem() { throw new Error("QuotaExceededError"); } };
  assert.deepEqual(
    await restoreCardTapFloorsLocked(unwritable, { CardA: 3 }, async (_cPda, fn) => fn()),
    { attemptedFloors: 1, failedFloors: 1 },
    "a counter that was not stored is reported",
  );
  assert.equal(freshStore.getItem(`${CARD_TAP_FLOOR_PREFIX}CardA`), "0");
  assert.deepEqual(readCardProvenance(freshStore, "CardA"), { status: "imported" });
  const importedElig = evaluateCardTapEligibility({
    storage: freshStore,
    cardAddress: "CardA",
    chainNextTap: 0,
    originWebLocks: true,
  });
  assert.equal(importedElig.exclusive, false);
  assert.equal(importedElig.status, "imported");
  // Lower imported floor never lowers an existing higher floor
  await restoreCardTapFloorsLocked(
    freshStore,
    { CardHigh: 4 },
    async (cPda, fn) => runExclusive(`audren-card-tap:${cPda}`, fn),
  );
  assert.equal(readCardTapFloor(freshStore, "CardHigh"), 12);

  // 5. Unreadable/indeterminate (via hasEntry), malformed, exhausted 1024, blocked storage, interrupted write
  const unreadableStore = mkStore({}, new Set([`${CARD_TAP_FLOOR_PREFIX}HiddenCard`]));
  assert.deepEqual(inspectCardTapFloor(unreadableStore, "HiddenCard"), { status: "unreadable" });
  assert.equal(
    evaluateCardTapEligibility({ storage: unreadableStore, cardAddress: "HiddenCard", chainNextTap: 0, originWebLocks: true }).status,
    "unreadable_state",
  );
  const malformedStore = mkStore({ [`${CARD_TAP_FLOOR_PREFIX}BadCard`]: "not-a-number" });
  assert.deepEqual(inspectCardTapFloor(malformedStore, "BadCard"), { status: "malformed" });
  assert.equal(
    evaluateCardTapEligibility({ storage: malformedStore, cardAddress: "BadCard", chainNextTap: 0, originWebLocks: true }).status,
    "unreadable_state",
  );
  // Exhausted 1024
  const exStore = mkStore();
  markCardLocalCreated(exStore, "FullCard", 0);
  exStore.setItem(`${CARD_TAP_FLOOR_PREFIX}FullCard`, "1024");
  const fullElig = evaluateCardTapEligibility({ storage: exStore, cardAddress: "FullCard", chainNextTap: 1024, originWebLocks: true });
  assert.equal(fullElig.exclusive, false);
  assert.equal(fullElig.status, "exhausted");
  // Blocked storage / null storage
  assert.equal(
    evaluateCardTapEligibility({ storage: null, cardAddress: "CardA", chainNextTap: 0, originWebLocks: true }).status,
    "no_storage",
  );
  // Interrupted local creation (floor written, provenance throws) stays fail-closed!
  let writeCount = 0;
  const flakyStore = {
    map: new Map(),
    getItem(k) { return this.map.get(k) ?? null; },
    setItem(k, v) {
      writeCount += 1;
      if (writeCount === 2) throw new Error("QuotaExceededError");
      this.map.set(k, v);
    },
    removeItem(k) { this.map.delete(k); },
  };
  assert.equal(markCardLocalCreated(flakyStore, "InterruptedCard", 0).ok, false);
  assert.equal(
    evaluateCardTapEligibility({ storage: flakyStore, cardAddress: "InterruptedCard", chainNextTap: 0, originWebLocks: true }).exclusive,
    false,
  );
  // Concurrent restore vs tap reservation serialized cleanly under wallet-level restore-gen lock + per-card lock
  const concStore = mkStore();
  markCardLocalCreated(concStore, "RaceCard", 0);
  const lockName = walletRestoreGenLockName("11".repeat(32));
  const order = [];
  await Promise.all([
    runExclusive(lockName, async () => {
      await new Promise((r) => setTimeout(r, 15));
      advanceWalletRestoreGeneration(concStore);
      order.push("restore");
    }),
    runExclusive(lockName, async () => {
      await runExclusive("audren-card-tap:RaceCard", () => {
        const el = evaluateCardTapEligibility({ storage: concStore, cardAddress: "RaceCard", chainNextTap: 0, originWebLocks: true });
        order.push(el.exclusive ? "tap-allowed" : `tap-blocked:${el.status}`);
      });
    }),
  ]);
  assert.deepEqual(order, ["restore", "tap-blocked:stale_generation"]);

  const owner = generateEd25519Signer().signer.publicKey;
  const solTerms = {
    programId: PROGRAM_ID, cluster: "devnet", assetKind: ASSET_KIND.NATIVE_SOL, mintKey: SYSTEM_PROGRAM_ID, reclaimDest: owner, inactivitySlots: 432_000n,
  };
  const closing = PqSpendingCard.fromSeed({ masterSeed: new Uint8Array(32).fill(0x37), cardNumber: 1n, terms: solTerms });
  /** Keys only fill bytes here, so none are derived. */
  const replacement = (terms) => ({
    terms, cardId: new Uint8Array(32).fill(2), root: new Uint8Array(32).fill(3), recoveryRoot: new Uint8Array(32).fill(4), hint: closing.hint,
  });

  // 6. Atomic 0x11 + 0x0C transaction wire-size preflight (at most 1,232 bytes)
  const bh = base58Encode(new Uint8Array(32).fill(9));
  const coldSig = closing.signReclaim();
  const solReclaimIx = ixCardReclaim({
    programId: PROGRAM_ID,
    payer: owner,
    cardPda: closing.address,
    assetKind: ASSET_KIND.NATIVE_SOL,
    reclaimDest: owner,
    coldSig,
  });
  const solInitIx = ixInitSpendingCard({ payer: owner, card: replacement(solTerms) }).instruction;
  const solAtomic = selectAtomicOrSplitReclaimPlan({
    feePayer: owner,
    recentBlockhash: bh,
    reclaimIxs: [solReclaimIx],
    replaceIxs: [solInitIx],
  });
  assert.equal(solAtomic.mode, "atomic");
  assert.ok(solAtomic.wireBytes <= 1_232, `SOL atomic wireBytes=${solAtomic.wireBytes} <= 1232`);

  const ownerUsdcAta = associatedTokenAddress(owner, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const splCardAta = cardAtaPda(PROGRAM_ID, closing.address).address;
  const splReclaimIx = ixCardReclaim({
    programId: PROGRAM_ID,
    payer: owner,
    cardPda: closing.address,
    assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: splCardAta,
    mint: USDC_MINT,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
    reclaimDest: ownerUsdcAta,
    coldSig,
  });
  const splInitIx = ixInitSpendingCard({
    payer: owner,
    card: replacement({ ...solTerms, assetKind: ASSET_KIND.SPL_TOKEN, mintKey: USDC_MINT, reclaimDest: ownerUsdcAta }),
    allowFreezable: true,
    tokenProg: SPL_TOKEN_PROGRAM_ID,
  }).instruction;
  const createAtaIx = buildCreateAtaIdempotentIx({
    payer: owner,
    owner,
    mint: USDC_MINT,
    tokenProgramId: SPL_TOKEN_PROGRAM_ID,
  }).instruction;
  const splPlan = (reclaimIxs) => selectAtomicOrSplitReclaimPlan({ feePayer: owner, recentBlockhash: bh, reclaimIxs, replaceIxs: [splInitIx] });
  const splAtomic = splPlan([splReclaimIx]);
  assert.equal(splAtomic.mode, "atomic");
  assert.ok(splAtomic.wireBytes <= 1_232, `SPL atomic wireBytes=${splAtomic.wireBytes} <= 1232`);
  // Creating the missing token account as well does not fit, so the Card is closed first and replaced after that.
  const withNewAta = splPlan([createAtaIx, splReclaimIx]);
  assert.equal(withNewAta.mode, "split_2tx");
  assert.ok(withNewAta.combinedWireBytes > 1_232, `SPL with a new token account: ${withNewAta.combinedWireBytes} > 1232`);
});

test("The record of a swap is replaced only while its escrow is not open, and only its own attempt can remove it", async () => {
  const { memoryStorage } = await import("./helpers/load-lib.mjs");
  const storage = memoryStorage();
  const ticket = {
    cluster: "devnet", ticketAddress: "ticket-A", status: "prepared", nf1Hex: "11".repeat(32), defiNonceHex: "aa".repeat(12),
    srcMint: "source", dstMint: "destination", expirySlot: "600", createdAtMs: 1,
  };
  const later = { ...ticket, defiNonceHex: "bb".repeat(12), createdAtMs: 2 };
  // The first attempt can no longer land (the guard let the second one pass), so its record does not stand in the way.
  upsertPendingDefiTicket(storage, ticket);
  assert.deepEqual(upsertPendingDefiTicket(storage, later), [later]);
  assert.deepEqual(removePendingDefiTicket(storage, ticket), [later], "the end of the first attempt leaves the second alone");
  const live = { ...later, status: "open" };
  upsertPendingDefiTicket(storage, live);
  assert.throws(() => upsertPendingDefiTicket(storage, ticket), /already open\. Its notice at the top of the wallet lets you cancel it/);
  assert.deepEqual(loadPendingDefiTickets(storage), [live]);
  assert.deepEqual(removePendingDefiTicket(storage, later), []);

  // Two tabs can find the same end. Only the one that removes the record tells it.
  upsertPendingDefiTicket(storage, live);
  let told = 0;
  await Promise.all([1, 2].map(() => removePendingDefiTicketLocked(storage, live, async () => void told++)));
  assert.equal(told, 1);
  upsertPendingDefiTicket(storage, live);
  await assert.rejects(removePendingDefiTicketLocked(storage, live, async () => { throw new Error("full"); }));
  assert.deepEqual(loadPendingDefiTickets(storage), [live], "what could not be told stays");
  // What does not fit next to the record goes in its place.
  const ends = [];
  await removePendingDefiTicketLocked(storage, live, async () => {
    if (loadPendingDefiTickets(storage).length > 0) throw new Error("full");
    ends.push("told");
  });
  assert.deepEqual([ends, loadPendingDefiTickets(storage)], [["told"], []]);
});

test("A refresh does not bring back a swap that ended while it waited for Solana", async () => {
  const { memoryStorage } = await import("./helpers/load-lib.mjs");
  const storage = memoryStorage();
  const read = {
    cluster: "devnet", ticketAddress: "ticket-A", status: "prepared", nf1Hex: "11".repeat(32), defiNonceHex: "aa".repeat(12),
    srcMint: "source", dstMint: "destination", expirySlot: "600", createdAtMs: 1,
  };
  const open = { ...read, status: "open" };
  const elsewhere = () => false;
  upsertPendingDefiTicket(storage, read);
  assert.deepEqual(await refreshPendingDefiTicketLocked(storage, read, open, () => true), open);
  assert.deepEqual(loadPendingDefiTickets(storage), [open]);
  // Another tab changed it: what that tab knows holds.
  const cancelled = { ...open, failure: "The route failed." };
  upsertPendingDefiTicket(storage, cancelled);
  assert.deepEqual(await refreshPendingDefiTicketLocked(storage, read, open, () => true), cancelled);
  assert.deepEqual(loadPendingDefiTickets(storage), [cancelled]);
  // Another tab removed it.
  removePendingDefiTicket(storage, read);
  assert.equal(await refreshPendingDefiTicketLocked(storage, read, open, elsewhere), null);
  assert.equal(await refreshPendingDefiTicketLocked(storage, null, open, () => true), null, "opened here after this refresh had read the list");
  assert.deepEqual(loadPendingDefiTickets(storage), []);
  // One that another device opened is new here.
  assert.deepEqual(await refreshPendingDefiTicketLocked(storage, null, open, elsewhere), open);
  assert.deepEqual(loadPendingDefiTickets(storage), [open]);

  const wallet = readSource("components/DemoExperience.tsx");
  const sync = wallet.slice(wallet.indexOf("const syncAll = useCallback("), wallet.indexOf("// What others paid into this Vault is news"));
  const afterFailure = wallet.slice(wallet.indexOf("await awaitSwapResult("), wallet.indexOf("async function handleCancelSwap("));
  for (const part of [sync, afterFailure]) {
    assert.match(part, /refreshPendingDefiTicketLocked\(walletRecords\(\), /);
    assert.doesNotMatch(part, /upsertPendingDefiTicket/, "by then another tab can have ended the swap");
  }
  // Whether it ended meanwhile is judged from the moment this refresh began, before it asked for anything.
  assert.ok(sync.indexOf("const swapsBefore = ") > 0 && sync.indexOf("const swapsBefore = ") < sync.indexOf("discoverDynamicAssets("));
  assert.match(sync, /swapEndedSince\(\{ storage: getRecordStore\(\), scope: recordScope\(reqCluster, walletId\) \}, swapsBefore, found\)/);
});

test("A merge quotes only two notes and one output, separately from the unfinished payment", async () => {
  const topTwo = [makeNote(USDC_MINT, 20_000_000n, 3), makeNote(USDC_MINT, 3_000_000n, 7)];
  const calls = [];
  const request = (...args) => {
    calls.push(args);
    return Promise.resolve({ totalFeeAtomic: "2400" });
  };
  await assert.rejects(() => resolveMergeFeeQuote(topTwo.slice(0, 1), () => 0, request), /two notes/);
  const merge = await resolveMergeFeeQuote(topTwo, (notes) => { assert.equal(notes, topTwo); return 2; }, request);
  assert.deepEqual(calls, [[SUITE_2IN_UNION, 2, 1]]);
  assert.equal(merge.nOut, 1);
  assert.equal(merge.quote.totalFeeAtomic, "2400");
});

test("Withdrawal totals include untouched notes, change, issuer fees and gateway fees exactly once", () => {
  const plan = {
    route: "full_exit", selectedTotal: 33_348_662n, privateChange: 0n, feeAmt: 0n,
    pubOut: 33_348_662n, recipientNet: 33_348_662n,
  };
  assert.deepEqual(withdrawalAmounts(plan, 35_577_267n), { debit: 33_348_662n, remaining: 2_228_605n, issuerFee: 0n });
  assert.deepEqual(withdrawalAmounts({
    ...plan, route: "partial_spend_payout", selectedTotal: 20_000n, privateChange: 800n, feeAmt: 200n,
    pubOut: 19_000n, recipientNet: 18_500n,
  }, 25_000n), { debit: 19_200n, remaining: 5_800n, issuerFee: 500n });
  for (const route of ["insufficient_balance", "blocked", "consolidate_first"]) {
    assert.equal(withdrawalAmounts({ ...plan, route }, 35_577_267n), null);
  }
  assert.equal(withdrawalAmounts(null, 20n), null);
  assert.equal(withdrawalAmounts(plan, 10n), null);
  assert.equal(withdrawalAmounts({ ...plan, recipientNet: 0n }, plan.pubOut), null);
  assert.equal(withdrawalAmounts({ ...plan, feeAmt: 1n }, plan.pubOut), null);
});

test("A restore stops when this browser cannot store the new restore generation", () => {
  const stored = makeMemoryStorage();
  startWalletRestore(stored);
  assert.equal(readWalletRestoreGeneration(stored).generation, 1);
  const full = { ...makeMemoryStorage(), setItem() { throw new Error("QuotaExceededError"); } };
  assert.throws(() => startWalletRestore(full), /Nothing was restored.*Your funds are safe/s);
  const silent = { ...makeMemoryStorage(), setItem() {} };
  assert.throws(() => startWalletRestore(silent), /Nothing was restored/, "a write that is not read back does not count");
  assert.doesNotThrow(() => startWalletRestore(null), "without storage no Card is payable, so nothing needs to be invalidated");

  const src = fs.readFileSync(new URL("../components/DemoExperience.tsx", import.meta.url), "utf8");
  assert.equal(src.match(/startWalletRestore\(scoped\)/g)?.length, 2, "both the seed and the backup restore start here");
  assert.doesNotMatch(src, /advanceWalletRestoreGeneration/, "no caller may ignore a failed generation");
});
