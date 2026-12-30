import assert from "node:assert/strict";
import test from "node:test";
import {
  IMT_RING,
  IMT_SHARDS,
  ImtClient,
  ImtShardClient,
  buildFoldInstructions,
  bytesToHex,
  computeImtRootsDigest,
  imtShardOf,
  imtShardPda,
  parseImtShard,
  sha256Slices,
  utf8,
  verifyImtUnspent,
  DEFAULT_PROGRAM_ID,
} from "../dist/index.js";
import { ProgramShard } from "./program-shard.mjs";
import { mockImtShard } from "./mock-ledger.mjs";

const SHARD = 5;
const nullifier = (label, shard = SHARD) => {
  const nf = sha256Slices(utf8(`shard-test|${label}`));
  nf[0] = (nf[0] & 0xc0) | shard;
  return nf;
};
/** A spend with a witness of the current state, on both sides. */
const spendNow = (program, imt, nf) => {
  program.claim(nf, imt.buildWitness(nf));
  imt.claim(nf);
};
/** What a client does after others spent: it takes over from the account which spends are pending. */
const follow = (program, imt) => {
  const account = parseImtShard(program.account());
  const claims = Array.from({ length: account.claimed }, (_, i) => program.history[i]);
  imt.shards[SHARD] = ImtShardClient.fromNullifiers(claims.map((nf) => new Uint8Array(nf)));
  imt.matchShard(account);
};
const refusedWith = (code) => (e) => e.code === code;

/** Applies fold instructions to the program model. */
const sendFolds = (program, folds) => folds.forEach((ix) => program.foldInstruction(ix.data));
const foldsFor = (imt, nf, opts = {}) => buildFoldInstructions({ epoch: 0, imt, nullifiers: [nf], ...opts });

test("a nullifier's shard is its first byte modulo 64", () => {
  assert.equal(IMT_SHARDS, 64);
  for (const [byte, shard] of [[0, 0], [63, 63], [64, 0], [69, 5], [255, 63]]) {
    assert.equal(imtShardOf(new Uint8Array(32).fill(byte)), shard);
  }
  assert.throws(() => imtShardPda(DEFAULT_PROGRAM_ID, 0, 64), /shard/i);
  assert.throws(() => imtShardOf(new Uint8Array(31)), RangeError);
});

test("a claim landing with a stale witness succeeds, and the mirror follows the program", () => {
  const program = new ProgramShard(SHARD);
  const imt = new ImtClient();
  const before = nullifier("already there");
  spendNow(program, imt, before);

  // Three wallets read the same shard. All of them get through, whoever lands first.
  const wallets = ["a", "b", "c"].map((w) => nullifier(w));
  const witnesses = wallets.map((nf) => imt.buildWitness(nf));
  wallets.forEach((nf, i) => program.claim(nf, witnesses[i]));
  assert.equal(program.claimed, 4);
  assert.equal(program.folded, 2, "the first of the three went straight into the tree, the others wait");

  follow(program, imt);
  const mirror = imt.shards[SHARD];
  const account = parseImtShard(program.account());
  assert.equal(bytesToHex(mirror.root()), bytesToHex(account.root));
  assert.deepEqual(mirror.pending, account.pending);
  assert.deepEqual(account.pending, wallets.slice(1));
  assert.equal(account.claimed, mirror.claimed());

  // Spending again fails for all of them: with the witness of before, and because no new one can be made.
  wallets.forEach((nf, i) => {
    assert.throws(() => program.claim(nf, witnesses[i]), refusedWith(7109));
    assert.equal(imt.contains(nf), true);
    assert.throws(() => imt.buildWitness(nf), /already present/);
    assert.throws(() => imt.claim(nf), /already present/);
  });

  // Anybody can fold. Afterwards everything is in the tree on both sides.
  sendFolds(program, foldsFor(imt, wallets[0]));
  assert.equal(program.folded, 4);
  assert.equal(mirror.fold().length, 2);
  assert.equal(bytesToHex(mirror.root()), bytesToHex(program.root()));
  assert.equal(mirror.pending.length, 0);
});

test("a full queue is refused with 7151, a fold makes room, and the same spend then works", () => {
  const program = new ProgramShard(SHARD);
  const imt = new ImtClient();
  spendNow(program, imt, nullifier("first"));
  const crowd = Array.from({ length: IMT_RING + 1 }, (_, i) => nullifier(`crowd ${i}`));
  const witnesses = crowd.map((nf) => imt.buildWitness(nf));
  const late = nullifier("late");
  const lateWitness = imt.buildWitness(late);
  // From one tree exactly IMT_RING + 1 spends land: base + 32 claims are the last the log can prove.
  crowd.forEach((nf, i) => program.claim(nf, witnesses[i]));
  follow(program, imt);
  assert.equal(program.claimed - program.folded, IMT_RING);
  assert.throws(() => program.claim(late, lateWitness), refusedWith(7151));
  assert.throws(() => imt.claim(late), /folded/);

  const folds = foldsFor(imt, late);
  assert.equal(folds.length, 1);
  assert.ok(folds[0].data.length <= 900, `${folds[0].data.length} bytes fit a transaction of its own`);
  sendFolds(program, folds);
  imt.shards[SHARD].fold(folds[0].data[6]);
  assert.equal(bytesToHex(imt.shards[SHARD].root()), bytesToHex(program.root()));
  spendNow(program, imt, late);
  assert.equal(imt.contains(late), true);
});

test("a witness is too old after 32 other claims, and says 7141 instead of accepting it", () => {
  const program = new ProgramShard(SHARD);
  const imt = new ImtClient();
  const late = nullifier("sleeper");
  const old = imt.buildWitness(late);
  for (let i = 0; i <= IMT_RING; i++) {
    const nf = nullifier(`other ${i}`);
    spendNow(program, imt, nf);
  }
  assert.throws(() => program.claim(late, old), refusedWith(7141));
  program.claim(late, imt.buildWitness(late));
});

test("folds that somebody else sent first are skipped, not refused", () => {
  const program = new ProgramShard(SHARD);
  const imt = new ImtClient();
  const nfs = Array.from({ length: 6 }, (_, i) => nullifier(`f${i}`));
  const witnesses = nfs.map((nf) => imt.buildWitness(nf));
  nfs.forEach((nf, i) => program.claim(nf, witnesses[i]));
  follow(program, imt);
  const folds = foldsFor(imt, nfs[0]);
  const untouched = bytesToHex(imt.shards[SHARD].root());
  sendFolds(program, folds);
  const root = bytesToHex(program.root());
  sendFolds(program, folds);
  assert.equal(bytesToHex(program.root()), root);
  assert.equal(bytesToHex(imt.shards[SHARD].root()), untouched, "building folds does not change the mirror");
  assert.deepEqual(foldsFor(new ImtClient(), nfs[0]), [], "nothing pending, nothing to send");
  // A witness made by the same mirror before the folds landed is still good after them.
  const next = nullifier("next");
  program.claim(next, imt.buildWitness(next));
});

test("one spend with two notes in the same shard survives somebody else's spend in between", () => {
  const [one, two, other] = ["one", "two", "other"].map((l) => nullifier(l));
  for (const landsFirst of [[], [other]]) {
    const program = new ProgramShard(SHARD);
    const imt = new ImtClient();
    spendNow(program, imt, nullifier("before"));
    const [w1, w2, wOther] = [one, two, other].map((nf) => imt.buildWitness(nf));
    landsFirst.forEach((nf) => program.claim(nf, wOther));
    program.claim(one, w1);
    assert.throws(() => program.claim(one, w1), refusedWith(7109), "the same note twice in one spend");
    program.claim(two, w2);
    assert.equal(program.claimed, 3 + landsFirst.length);
  }
});

test("mirror and program agree over a long random run of stale claims and folds", () => {
  const program = new ProgramShard(SHARD);
  const imt = new ImtClient();
  let seed = 7;
  const random = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  const waiting = [];
  let made = 0;
  for (let step = 0; step < 260; step++) {
    const action = random(10);
    if (action < 4) {
      const nf = nullifier(`run ${made++}`);
      waiting.push([nf, imt.buildWitness(nf)]);
    } else if (action < 9 && waiting.length > 0) {
      const [nf, witness] = waiting.splice(random(waiting.length), 1)[0];
      try {
        program.claim(nf, witness);
        follow(program, imt);
      } catch (e) {
        assert.ok(e.code === 7141 || e.code === 7151, String(e));
        if (e.code === 7141) waiting.push([nf, imt.buildWitness(nf)]);
      }
    } else {
      const max = 1 + random(5);
      const [ix] = foldsFor(imt, nullifier("any"), { maxDataBytes: 7 + 300 * max });
      if (ix) {
        program.foldInstruction(ix.data);
        imt.shards[SHARD].fold(ix.data[6]);
      }
    }
    const account = parseImtShard(program.account());
    assert.equal(bytesToHex(imt.shards[SHARD].root()), bytesToHex(account.root), `step ${step}`);
    assert.deepEqual(imt.shards[SHARD].pending, account.pending, `step ${step}`);
  }
  assert.ok(program.claimed > 60, `${program.claimed} claims`);
  // The same shard rebuilt from its nullifier log alone.
  const claims = [...imt.shards[SHARD].leaves.slice(1).map((l) => l.val), ...imt.shards[SHARD].pending];
  const rebuilt = ImtClient.fromNullifiers(claims);
  rebuilt.matchShard(parseImtShard(program.account()));
  assert.equal(bytesToHex(rebuilt.shards[SHARD].root()), bytesToHex(program.root()));
  assert.deepEqual(rebuilt.shards[SHARD].pending, imt.shards[SHARD].pending);
});

test("pending nullifiers count as spent for whoever checks a snapshot", () => {
  const imt = new ImtClient();
  const [inTree, waiting, unspent] = ["in tree", "waiting", "unspent"].map((l) => nullifier(l));
  imt.shards[SHARD] = ImtShardClient.fromNullifiers([inTree, waiting], 1);
  const [snapshot] = imt.snapshotFor([unspent]);
  assert.deepEqual(snapshot.pending, [waiting]);
  assert.equal(verifyImtUnspent(snapshot, unspent, imt.buildWitness(unspent)), true);

  // The tree alone does not know the pending one, so a witness against it can be made. The check must still say spent.
  const treeOnly = ImtShardClient.fromNullifiers([inTree]);
  const witness = treeOnly.buildWitness(waiting);
  assert.equal(verifyImtUnspent({ ...snapshot, pending: [] }, waiting, witness), true);
  assert.equal(verifyImtUnspent(snapshot, waiting, witness), false);
  // Leaving the pending list out changes the snapshot's digest.
  assert.notDeepEqual(computeImtRootsDigest([snapshot]), computeImtRootsDigest([{ ...snapshot, pending: [] }]));
  // Another shard's snapshot, an old base, and a missing list prove nothing.
  assert.equal(verifyImtUnspent({ ...snapshot, shardId: SHARD + 1 }, unspent, imt.buildWitness(unspent)), false);
  assert.equal(verifyImtUnspent(snapshot, unspent, new ImtClient().buildWitness(unspent)), false);
  assert.equal(verifyImtUnspent({ ...snapshot, pending: undefined }, unspent, imt.buildWitness(unspent)), false);
});

test("a shard account must hold the nullifiers of the mirror", () => {
  const claims = ["1", "2", "3", "4"].map((l) => nullifier(l));
  const mirrorOf = (list) => ImtClient.fromNullifiers(list);

  const same = mirrorOf(claims);
  same.matchShard(parseImtShard(mockImtShard(SHARD, claims, { folded: 2 })));
  assert.deepEqual(same.shards[SHARD].pending, claims.slice(2));
  assert.equal(same.contains(claims[3]), true);

  // The account may be read after more spends landed, folded or not.
  const program = new ProgramShard(SHARD);
  const later = new ImtClient();
  for (const nf of [...claims, nullifier("5"), nullifier("6")]) spendNow(program, later, nf);
  mirrorOf(claims).matchShard(parseImtShard(program.account()));

  const refuse = (list, account) => assert.throws(() => mirrorOf(list).matchShard(parseImtShard(account)), /mismatch/);
  refuse(claims, mockImtShard(SHARD, claims.slice(0, 3)));
  refuse(claims, mockImtShard(SHARD, [...claims.slice(0, 3), nullifier("other")]));
  refuse(claims, mockImtShard(SHARD, [...claims.slice(0, 3), nullifier("other")], { folded: 3 }));
  refuse([claims[1], claims[0], ...claims.slice(2)], mockImtShard(SHARD, claims));

  // Accounts that contradict themselves are not read at all.
  const broken = (edit) => {
    const data = mockImtShard(SHARD, claims, { folded: 2 });
    edit(data, new DataView(data.buffer));
    return () => parseImtShard(data);
  };
  assert.throws(broken((d) => (d[32] ^= 1)), /contradict/);
  assert.throws(broken((_, dv) => dv.setUint32(20, 1, true)), /contradict/);
  assert.throws(broken((_, dv) => dv.setUint32(20, 2 + IMT_RING + 1, true)), /contradict/);
  assert.throws(broken((d) => (d[12] = 64)), /contradict/);
  assert.throws(() => parseImtShard(mockImtShard(SHARD, claims).slice(0, 1056)), /Invalid ImtShard/);
});
