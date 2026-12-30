// Anyone can append notes, spends, messages and repeat payments to the shared pool. These tests check that a stranger
// who does so on purpose can neither stop a wallet from syncing nor make it miss its own funds.
import test from "node:test";
import assert from "node:assert/strict";

import {
  AudrenLedgerState,
  AudrenWallet,
  CH_DIR_INIT_TO_RESP,
  COMPACT_MEMO_CAP,
  ContactChannel,
  DEFAULT_PROGRAM_ID,
  IMT_SHARDS,
  ImtClient,
  ImtShardClient,
  MEMO_FLAG,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  clearVerifiedLedgerPageCache,
  clusterId,
  deriveNativeSolAssetId,
  digestFromSeed,
  getVerifiedLedgerPageCacheStats,
  imtShardOf,
  imtShardPda,
  leafPagePda,
  memoPagePda,
  nfPagePda,
  poolConfigPda,
  scanLedgerWithFvk,
  scanLedgerWithIvk,
  sealSelfBackupDeterministic,
  sendStealthXwingDeterministic,
  sha256Slices,
  syncLedgerFromGateway,
  u32le,
  utf8,
  verifyAudrenDisclosure,
  verifyImtUnspent,
} from "../dist/index.js";
import { buildMockLedgerAccounts, mockImtShard } from "./mock-ledger.mjs";

const SOL = deriveNativeSolAssetId();
const wallet = (fill) => AudrenWallet.fromSeed(new Uint8Array(32).fill(fill));
const nullifier = (label, i, shard) => {
  const nf = sha256Slices(utf8(`nf|${label}|`), u32le(i));
  if (shard !== undefined) nf[0] = shard;
  return nf;
};

/** `count` deposits of `owner`: one note and one self-backup memo each. */
function deposits(owner, count, from = 0) {
  const leaves = [];
  const memos = [];
  for (let i = from; i < from + count; i++) {
    const nonce = new Uint8Array(12);
    new DataView(nonce.buffer).setUint32(0, i + 1, true);
    const sb = sealSelfBackupDeterministic(owner.selfBackupKey, owner.ownerPk, BigInt(1_000 + i), SOL, nonce);
    leaves.push(sb.cm);
    memos.push({ globalPos: i, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sb.viewTag, payload: sb.backup55 });
  }
  return { leaves, memos };
}

test("nullifier tree: a shard an attacker fills on purpose rebuilds as fast as any other, with the same root and witnesses", () => {
  const nfs = Array.from({ length: 40 }, (_, i) => nullifier("mixed", i, i % 3 === 0 ? undefined : 7));
  const oneByOne = new ImtClient();
  for (const nf of nfs) oneByOne.claim(nf);
  const built = ImtClient.fromNullifiers(nfs);
  const absent = nullifier("absent", 1, 7);
  for (let s = 0; s < IMT_SHARDS; s++) {
    assert.deepEqual(built.shards[s].leaves, oneByOne.shards[s].leaves);
    assert.deepEqual(built.shards[s].root(), oneByOne.shards[s].root());
  }
  assert.deepEqual(built.buildWitness(absent), oneByOne.buildWitness(absent));
  assert.equal(verifyImtUnspent(built.snapshotFor([absent])[0], absent, built.buildWitness(absent)), true);
  // Spending after a bulk build continues the same tree.
  built.claim(absent);
  oneByOne.claim(absent);
  assert.deepEqual(built.shards[7].root(), oneByOne.shards[7].root());
  assert.throws(() => ImtShardClient.fromNullifiers([absent, absent]), /already present/);
  assert.throws(() => ImtShardClient.fromNullifiers([new Uint8Array(32)]), /already present/);
  assert.throws(() => ImtShardClient.fromNullifiers([new Uint8Array(32).fill(0xff)]), /Invalid IMT non-membership interval/);
  assert.throws(() => ImtShardClient.fromNullifiers([new Uint8Array(31)]), RangeError);
});

test("nullifier tree: a ledger whose spends all sit in one shard is verified without a scan per spend", () => {
  const steered = Array.from({ length: 40_000 }, (_, i) => nullifier("steered", i, 0x2a));
  const { poolData, cfgData, nfPages } = steeredLedger(steered);
  const t0 = performance.now();
  const ledger = AudrenLedgerState.fromGmaVerified({ poolData, cfgData, leafPages: [], nfPages, memoPages: [null], ctPages: [null] });
  const ms = performance.now() - t0;
  assert.equal(ledger.imt.shards[0x2a].nextIdx(), 40_001);
  // About 0.2 s here, against about 15 s when every insert walked the whole shard.
  assert.ok(ms < 3_000, `verifying took ${Math.round(ms)} ms`);
});

/** Pool, config and nullifier pages only: building the mock's own tree one insert at a time would dominate the test. */
function steeredLedger(nullifiers) {
  const base = buildMockLedgerAccounts({ leaves: [], nullifiers: nullifiers.slice(0, 1) });
  const poolData = base.poolData.slice();
  new DataView(poolData.buffer).setUint32(32, nullifiers.length, true);
  const nfPages = [];
  for (let p = 0; p * 256 < nullifiers.length; p++) {
    const page = base.nfPages[0].slice();
    const slice = nullifiers.slice(p * 256, (p + 1) * 256);
    const dv = new DataView(page.buffer);
    dv.setUint32(12, p, true);
    dv.setUint16(16, slice.length, true);
    slice.forEach((nf, i) => page.set(nf, page.length - (256 - i) * 32));
    nfPages.push(page);
  }
  return { poolData, cfgData: base.cfgData, nfPages };
}

/** An RPC whose pool gains one more version before every call, like a pool someone keeps depositing into. */
function growingRpc(versions, { fromCall = 0 } = {}) {
  const calls = [];
  const at = () => versions[Math.min(Math.max(0, calls.length - fromCall), versions.length - 1)].accounts;
  return {
    calls,
    async getAccountInfo(k) {
      const accounts = at();
      calls.push([k]);
      return accounts.get(k) ?? null;
    },
    async getMultipleAccountsRich(ks) {
      const accounts = at();
      calls.push([...ks]);
      return ks.map((k) => accounts.get(k) ?? null);
    },
  };
}

test("syncFromRpc: a pool that grows during every read neither fails the sync nor costs the wallet its page cache", async () => {
  clearVerifiedLedgerPageCache();
  const alice = wallet(0x41);
  const all = deposits(alice, 270);
  const mailFor = (fill) => sendStealthXwingDeterministic(alice.ownerPk, alice.xwingPk, 5n, SOL, new Uint8Array(64).fill(fill));
  // 6 mails, 248 deposits and 255 spends: the active page of every kind fills up within the next few versions.
  const n = 254;
  const first = Array.from({ length: 6 }, (_, i) => mailFor(i + 1));
  const leaves = [...first.map((m) => m.cm), ...all.leaves.slice(6, n)];
  const memos = all.memos.slice(6, n);
  const sent = first.map((m, i) => ({ globalPos: i, mail: m.mail1166 }));
  const nullifiers = Array.from({ length: 255 }, (_, i) => nullifier("early", i));
  const versions = [buildMockLedgerAccounts({ leaves: leaves.slice(), memos: memos.slice(), mails: sent.slice(), nullifiers: nullifiers.slice() })];
  for (let v = 1; v <= 9; v++) {
    const mail = mailFor(100 + v);
    const pos = leaves.length;
    const d = deposits(alice, 1, pos + 1);
    leaves.push(mail.cm, d.leaves[0]);
    sent.push({ globalPos: pos, mail: mail.mail1166 });
    memos.push({ ...d.memos[0], globalPos: pos + 1 });
    nullifiers.push(nullifier("late", v), nullifier("late-same-shard", v, imtShardOf(nullifiers[0])));
    versions.push(buildMockLedgerAccounts({ leaves: leaves.slice(), memos: memos.slice(), mails: sent.slice(), nullifiers: nullifiers.slice() }));
  }

  // One attempt is enough, cold, although the pool is a different one at every call.
  const scope = "growing-pool";
  const rpc = growingRpc(versions);
  const cold = await AudrenLedgerState.syncFromRpc(rpc, { cacheScope: scope, maxAttempts: 1 });
  assert.equal(cold.leaves.length, n);
  assert.equal(cold.memos.length, n - 6);
  assert.equal(cold.mails.length, 6);
  assert.equal(cold.spentNullifiers.length, 255);
  const expected = AudrenLedgerState.fromGmaVerified({
    poolData: versions[0].poolData,
    cfgData: versions[0].cfgData,
    leafPages: versions[0].leafPages,
    nfPages: versions[0].nfPages,
    memoPages: versions[0].memoPages,
    ctPages: versions[0].ctPages,
  });
  assert.deepEqual(cold.memos, expected.memos);
  assert.deepEqual(cold.mails, expected.mails);
  assert.deepEqual(cold.spentNullifiers, expected.spentNullifiers);
  const grownShard = imtShardOf(nullifiers[0]);
  assert.deepEqual(cold.imt.shards[grownShard].root(), ImtClient.fromNullifiers(cold.spentNullifiers).shards[grownShard].root(), "the spends that were read, not the later ones");

  // A warm sync over the same kind of stream keeps its completed pages and does not read them again.
  const later = versions.slice(5);
  const warmed = await AudrenLedgerState.syncFromRpc(growingRpc(later.slice(0, 1)), { cacheScope: scope });
  const kept = getVerifiedLedgerPageCacheStats().pages;
  assert.ok(kept >= 4, `expected leaf, nullifier, memo and mail pages to be kept, got ${kept}`);
  const warmRpc = growingRpc(later);
  const warm = await AudrenLedgerState.syncFromRpc(warmRpc, { cacheScope: scope, maxAttempts: 1 });
  assert.equal(warm.leaves.length, warmed.leaves.length);
  assert.equal(getVerifiedLedgerPageCacheStats().pages, kept);
  assert.equal(warmRpc.calls.flat().includes(leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address), false);
  clearVerifiedLedgerPageCache();
});

test("syncFromRpc: pages older than the pool, a wrong page or a wrong spend history are still refused", async () => {
  const alice = wallet(0x42);
  const d = deposits(alice, 300);
  const nullifiers = Array.from({ length: 5 }, (_, i) => nullifier("s", i, i));
  const older = buildMockLedgerAccounts({ leaves: d.leaves.slice(0, 290), memos: d.memos.slice(0, 290), nullifiers: nullifiers.slice(0, 4) });
  const now = buildMockLedgerAccounts({ leaves: d.leaves, memos: d.memos, nullifiers });
  const rpcFor = (pick) => ({
    getAccountInfo: async (k) => pick(k) ?? null,
    getMultipleAccountsRich: async (ks) => ks.map((k) => pick(k) ?? null),
  });
  const serve = (patch) => rpcFor((k) => (k in patch ? patch[k] : now.accounts.get(k)));
  const key = { leaf1: leafPagePda(DEFAULT_PROGRAM_ID, 0, 1).address, memo2: memoPagePda(DEFAULT_PROGRAM_ID, 0, 2).address, nf0: nfPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, shard1: imtShardPda(DEFAULT_PROGRAM_ID, 0, 1).address };
  const opts = { usePageCache: false };
  assert.equal((await AudrenLedgerState.syncFromRpc(serve({}), opts)).leaves.length, 300);
  await assert.rejects(AudrenLedgerState.syncFromRpc(serve({ [key.leaf1]: older.accounts.get(key.leaf1) }), opts), /Leaf count/);
  await assert.rejects(AudrenLedgerState.syncFromRpc(serve({ [key.memo2]: older.accounts.get(key.memo2) }), opts), /counts 300 memos, but the pages hold 290/);
  await assert.rejects(AudrenLedgerState.syncFromRpc(serve({ [key.nf0]: older.accounts.get(key.nf0) }), opts), /Nullifier count/);
  // A shard whose spends are fewer or others than the nullifier pages show is not explained by later spends.
  const shard = (data) => serve({ [key.shard1]: { ...now.accounts.get(key.shard1), data } });
  const others = [nullifier("other", 1, 1), nullifier("other", 2, 1)];
  for (const data of [mockImtShard(1, []), mockImtShard(1, others.slice(0, 1)), mockImtShard(1, others), mockImtShard(1, others, { folded: 0 })]) {
    await assert.rejects(AudrenLedgerState.syncFromRpc(shard(data), opts), /on-chain verification mismatch/);
  }
  const contradicting = now.accounts.get(key.shard1).data.slice();
  contradicting[40] ^= 1;
  await assert.rejects(AudrenLedgerState.syncFromRpc(shard(contradicting), opts), /contradict each other/);
  // Later spends in the shard, folded or not, are no reason to refuse.
  for (const folded of [1, 2, 3]) {
    const later = await AudrenLedgerState.syncFromRpc(shard(mockImtShard(1, [nullifiers[1], ...others], { folded })), opts);
    assert.equal(later.imt.contains(nullifiers[1]), true);
  }
});

test("syncFromRpc: a failed read keeps verified pages when the pool moved or the RPC failed, and drops them when they are the fault", async () => {
  const alice = wallet(0x43);
  const d = deposits(alice, 400);
  const v1 = buildMockLedgerAccounts({ leaves: d.leaves.slice(0, 300), memos: d.memos.slice(0, 300) });
  const v2 = buildMockLedgerAccounts({ leaves: d.leaves, memos: d.memos });
  const scope = "keep-or-drop";
  const key = { leaf0: leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, leaf1: leafPagePda(DEFAULT_PROGRAM_ID, 0, 1).address, cfg: poolConfigPda(DEFAULT_PROGRAM_ID, 0).address };
  const make = (read) => ({ getAccountInfo: async (k) => read([k])[0], getMultipleAccountsRich: async (ks) => read(ks) });
  const honest = (v) => make((ks) => ks.map((k) => v.accounts.get(k) ?? null));
  clearVerifiedLedgerPageCache();
  await AudrenLedgerState.syncFromRpc(honest(v1), { cacheScope: scope });
  const kept = getVerifiedLedgerPageCacheStats().pages;
  assert.equal(kept, 3, "one leaf page and two memo pages are complete");

  // The active page comes from a node that lags behind once, while the pool moves on: retried, without a cold read.
  let leafReads = 0;
  let cfgReads = 0;
  const read = [];
  const lagging = make((ks) => ks.map((k) => {
    read.push(k);
    if (k === key.cfg && ++cfgReads > 1) return moved(v2.accounts.get(k));
    if (k === key.leaf1 && ++leafReads === 1) return v1.accounts.get(k);
    return v2.accounts.get(k) ?? null;
  }));
  assert.equal((await AudrenLedgerState.syncFromRpc(lagging, { cacheScope: scope })).leaves.length, 400);
  assert.equal(read.includes(key.leaf0), false, "the completed page was not read again");
  assert.ok(getVerifiedLedgerPageCacheStats().pages >= kept);

  // An RPC error says nothing about the pages.
  const broken = make((ks) => {
    if (ks.includes(key.leaf1)) throw new Error("RPC timeout");
    return ks.map((k) => v2.accounts.get(k) ?? null);
  });
  await assert.rejects(AudrenLedgerState.syncFromRpc(broken, { cacheScope: scope }), /RPC timeout/);
  assert.ok(getVerifiedLedgerPageCacheStats().pages >= kept);

  // Another chain at the same address (a reset test validator): the kept pages do not fit, and the sync recovers alone.
  const other = deposits(wallet(0x44), 300);
  const reset = buildMockLedgerAccounts({ leaves: other.leaves, memos: other.memos });
  const fresh = await AudrenLedgerState.syncFromRpc(honest(reset), { cacheScope: scope });
  assert.deepEqual(fresh.leaves, other.leaves);
  clearVerifiedLedgerPageCache();
});

/** The pool config with its pause flag changed: the account moved, and still describes the same notes. */
function moved(acc) {
  const data = acc.data.slice();
  data[13] ^= 1;
  return { ...acc, data };
}

test("syncLedgerFromGateway: a gateway that announces more pages than one sync may read is refused before they are read", async () => {
  const { poolData, cfgData } = buildMockLedgerAccounts({ leaves: [] });
  const huge = cfgData.slice();
  new DataView(huge.buffer).setUint32(160, 40_000, true);
  new DataView(huge.buffer).setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, 40_000 * COMPACT_MEMO_CAP, true);
  const b64 = (u8) => Buffer.from(u8).toString("base64");
  let calls = 0;
  const gateway = {
    async ledgerPages() {
      calls += 1;
      return {
        protocol: "audren-gateway/v1", epoch: 0, programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", nextSeq: 0, nfCount: 0,
        leafPageCount: 0, nfPageCount: 0, memoPageCount: 40_001, ctPageCount: 1, poolBase64: b64(poolData), configBase64: b64(huge),
        checkpointRingBase64: null, leafPages: [], nfPages: [], memoPages: [], ctPages: [], hasMore: true,
        nextCursor: { fromLeafPage: 0, fromNfPage: 0, fromMemoPage: calls, fromCtPage: 0 },
      };
    },
  };
  await assert.rejects(syncLedgerFromGateway(gateway), /above this sync's budget/);
  assert.equal(calls, 1);
});

/** A ledger with first contacts and repeat payments in it, as the scans see it. */
class ChannelLedger {
  epoch = 0;
  config = { clusterId: clusterId("mainnet-beta") };
  leaves = [];
  memos = [];
  mails = [];
  imt = new ImtClient();
  spentNullifiers = [];
  /** A first message to `recipient`; returns the channel its sender holds. */
  contact(recipient, fill, amount = 1n) {
    const sent = sendStealthXwingDeterministic(recipient.ownerPk, recipient.xwingPk, amount, SOL, new Uint8Array(64).fill(fill));
    this.mails.push({ globalPos: this.leaves.push(sent.cm) - 1, kemMode: 1, viewTag: sent.mail1166.slice(1120, 1123), mail: sent.mail1166 });
    return sent.channel;
  }
  pay(channel, amount) {
    const p = channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amount, SOL);
    this.memos.push({ globalPos: this.leaves.push(p.cm) - 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: p.viewTag, payload: p.memo55 });
  }
  /** Repeat payments between other people. */
  strangers(count, label = "x") {
    for (let i = 0; i < count; i++) {
      const bytes = sha256Slices(utf8(`stranger|${label}|`), u32le(i));
      const payload = new Uint8Array(55);
      payload.set(bytes);
      this.memos.push({ globalPos: this.leaves.push(digestFromSeed("TEST-CM|", bytes)) - 1, flags: MEMO_FLAG.CONTACT_CH, viewTag: bytes.slice(29), payload });
    }
  }
}

/** Counts the checks a scan runs, whichever way it runs them. */
async function countingChecks(run) {
  const proto = ContactChannel.prototype;
  const { openPayment, viewTagMatcher } = proto;
  let checks = 0;
  proto.openPayment = function (...args) {
    checks += 1;
    return openPayment.apply(this, args);
  };
  if (viewTagMatcher) {
    proto.viewTagMatcher = function (dir) {
      const matches = viewTagMatcher.call(this, dir);
      return (tag, memo) => {
        checks += 1;
        return matches(tag, memo);
      };
    };
  }
  try {
    return { result: await run(), checks: () => checks, reset: () => { checks = 0; } };
  } finally {
    proto.openPayment = openPayment;
    if (viewTagMatcher) proto.viewTagMatcher = viewTagMatcher;
  }
}

test("contact channels: a sender who spaces rotations out in reverse order cannot make the scan repeat itself", async () => {
  const bob = wallet(0x51);
  const ledger = new ChannelLedger();
  const attacker = ledger.contact(bob, 0x11);
  ledger.strangers(150);
  const K = 14;
  const rotated = [attacker.clone()];
  for (let r = 1; r <= 64 * K; r++) {
    const next = rotated[r - 1].clone();
    next.rotate();
    rotated.push(next);
  }
  for (let k = K; k >= 1; k--) ledger.pay(rotated[64 * k], BigInt(k));
  const honest = ledger.contact(bob, 0x12);
  ledger.pay(honest, 777n);
  for (const scan of [() => bob.recoverFromLedger(ledger), () => scanLedgerWithFvk(bob.exportFvk(), ledger), () => scanLedgerWithIvk(bob.exportIvk(), ledger)]) {
    const { result, checks } = await countingChecks(scan);
    assert.equal(result.notes.length, 2 + K + 1, "every payment is found, in whatever order it arrived");
    // One channel searched to rotation 64 * 15, one to rotation 64: each memo once per rotation.
    assert.ok(checks() <= ledger.memos.length * (64 * (K + 1) + 1 + 65) + 2 * K, `${checks()} checks`);
    assert.equal(result.channelScan.complete, true);
    assert.equal(result.incomingChannels[0].rotEpoch, 64 * K);
  }
});

test("contact channels: rotations past the ceiling are reported, and found when the caller looks further", () => {
  const bob = wallet(0x52);
  const ledger = new ChannelLedger();
  const ch = ledger.contact(bob, 0x21);
  for (let r = 1; r <= 1_100; r++) {
    ch.rotate();
    if (r % 50 === 0) ledger.pay(ch, BigInt(r));
  }
  const capped = bob.recoverFromLedger(ledger);
  assert.equal(capped.notes.length, 1 + 20, "rotations 50 to 1,000");
  assert.equal(capped.channelScan.channelsAtRotationLimit, 1);
  const further = bob.recoverFromLedger(ledger, { maxChannelRotations: 2_048 });
  assert.equal(further.notes.length, 1 + 22);
  assert.deepEqual(further.channelScan, { complete: true, remainingChecks: 0, channelsAtRotationLimit: 1 });
  assert.equal(wallet(0x52).recoverFromLedger(ledger, { maxChannelRotations: 4_096 }).channelScan.channelsAtRotationLimit, 1);
  for (const bad of [-1, 1.5, Infinity, NaN]) assert.throws(() => bob.recoverFromLedger(ledger, { maxChannelRotations: bad }), RangeError);
});

test("contact channels: a wallet remembers what it checked, so channels strangers open to it cost one pass and not one per sync", async () => {
  const shop = wallet(0x53);
  const ledger = new ChannelLedger();
  for (let i = 0; i < 6; i++) ledger.contact(shop, 0x31 + i);
  const customer = ledger.contact(shop, 0x41);
  ledger.strangers(100);
  ledger.pay(customer, 50n);
  const perMemo = 7 * 65;
  const { checks, reset, result } = await countingChecks(async () => {
    const first = shop.recoverFromLedger(ledger);
    return { first };
  });
  assert.equal(result.first.notes.length, 8);
  assert.ok(checks() <= 101 * perMemo + 2);
  reset();

  const again = await countingChecks(() => shop.recoverFromLedger(ledger));
  assert.equal(again.result.notes.length, 8, "a payment found before is still in the next result");
  assert.ok(again.checks() <= 1, `${again.checks()} checks in a sync that brought nothing new`);

  ledger.strangers(10, "later");
  ledger.pay(customer, 60n);
  const next = await countingChecks(() => shop.recoverFromLedger(ledger));
  assert.equal(next.result.notes.length, 9);
  assert.ok(next.checks() <= 11 * perMemo + 3, `${next.checks()} checks for 11 new memos`);

  // What was learnt from one ledger says nothing about another: a different history is scanned from the start.
  const fork = new ChannelLedger();
  fork.contact(shop, 0x31);
  const forkCustomer = fork.contact(shop, 0x41);
  fork.pay(forkCustomer, 70n);
  assert.deepEqual(shop.recoverFromLedger(fork).notes.map((n) => n.amount), [1n, 1n, 70n]);
  assert.equal(shop.recoverFromLedger(ledger).notes.length, 9);
});

test("contact channels: a scan that reaches its limit says so, finds ordinary payments first, and finishes on the next calls", async () => {
  const shop = wallet(0x54);
  const ledger = new ChannelLedger();
  const attacker = ledger.contact(shop, 0x51);
  for (let i = 0; i < 4; i++) ledger.contact(shop, 0x52 + i);
  ledger.strangers(60);
  for (let r = 1; r <= 60; r++) attacker.rotate();
  ledger.pay(attacker, 9n);
  const customer = ledger.contact(shop, 0x61);
  ledger.pay(customer, 1_000n);
  customer.rotate();
  ledger.pay(customer, 2_000n);

  const everything = wallet(0x54).recoverFromLedger(ledger, { maxChannelChecks: Infinity });
  assert.equal(everything.channelScan.complete, true);
  assert.equal(everything.notes.length, 6 + 3);

  const maxChannelChecks = 800;
  const first = shop.recoverFromLedger(ledger, { maxChannelChecks });
  assert.equal(first.channelScan.complete, false);
  assert.ok(first.channelScan.remainingChecks > 0);
  assert.deepEqual(first.notes.filter((n) => n.source === "contact_channel").map((n) => n.amount), [1_000n, 2_000n]);
  let last = first;
  let calls = 1;
  while (!last.channelScan.complete) {
    const before = last.channelScan.remainingChecks;
    last = shop.recoverFromLedger(ledger, { maxChannelChecks });
    calls += 1;
    assert.ok(last.channelScan.remainingChecks < before || last.notes.length > first.notes.length);
    assert.ok(calls < 100);
  }
  assert.deepEqual(last.notes, everything.notes);
  for (const bad of [-1, 0.5, NaN]) assert.throws(() => shop.recoverFromLedger(ledger, { maxChannelChecks: bad }), RangeError);

  // Whoever checks a viewing key chooses the limit too, and is told when it was reached.
  const rpc = { getMultipleAccountsRich: async (keys) => keys.map(() => null) };
  const check = (maxChannelChecks) => verifyAudrenDisclosure(shop.exportIvk().toBech32(), rpc, { ledger, maxChannelChecks });
  const partial = await check(800);
  assert.ok(partial.warnings.some((w) => /^Not every repeat payment/.test(w)), partial.warnings.join("\n"));
  const full = await check(Infinity);
  assert.equal(full.notes.length, everything.notes.length);
  assert.ok(!full.warnings.some((w) => /^Not every repeat payment/.test(w)));
});

test("contact channels: a first message that is on chain twice is one channel", () => {
  const bob = wallet(0x55);
  const ledger = new ChannelLedger();
  const ch = ledger.contact(bob, 0x71);
  ledger.contact(bob, 0x71);
  ledger.pay(ch, 5n);
  const got = bob.recoverFromLedger(ledger);
  assert.equal(got.incomingChannels.length, 1);
  assert.deepEqual(got.notes.map((n) => n.amount), [1n, 1n, 5n]);
});
