import { createHash } from "node:crypto";

// The rules of the program for one nullifier shard (`ImtShardMut::claim` and `fold`), written on their own from the
// protocol text and with Node's own SHA-256, so that the SDK's mirror and witnesses are checked against something else.
const RING = 32;
const DEPTH = 30;
const sha = (...parts) => parts.reduce((h, p) => h.update(p), createHash("sha256")).digest();
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};
const leafHash = (leaf) => sha("AUDR-IMTL|", leaf.val, leaf.nextVal, u32(leaf.nextIdx));
const nodeHash = (level, left, right) => sha("AUDR-IMTN|", Buffer.from([level]), left, right);
const EMPTY = [sha("AUDR-IMTE|")];
for (let k = 0; k < DEPTH; k++) EMPTY.push(nodeHash(k, EMPTY[k], EMPTY[k]));

export const imtDepth = (leaves) => {
  let d = 0;
  while (2 ** d < leaves) d++;
  return d;
};
export const witnessLength = (bytes) => 76 + 32 * imtDepth(Buffer.from(bytes).readUInt32LE(72) + 1);

class ProgramError extends Error {
  constructor(code) {
    super(`custom program error: 0x${code.toString(16)}`);
    this.code = code;
  }
}

export class ProgramShard {
  leaves = [{ val: Buffer.alloc(32), nextVal: Buffer.alloc(32, 0xff), nextIdx: 0 }];
  /** Every nullifier in the order it was spent, as the nullifier pages keep them. */
  history = [];
  log = Array.from({ length: RING }, () => Buffer.alloc(32));
  roots = Array.from({ length: RING }, () => Buffer.alloc(32));

  constructor(shard) {
    this.shard = shard;
    this.roots[0] = this.treeRoot();
  }

  get claimed() {
    return this.history.length;
  }

  get folded() {
    return this.leaves.length - 1;
  }

  root() {
    return this.roots[this.folded % RING];
  }

  treeRoot() {
    let level = this.leaves.map(leafHash);
    for (let k = 0; k < DEPTH; k++) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) next.push(nodeHash(k, level[i], level[i + 1] ?? EMPTY[k]));
      level = next;
    }
    return level[0];
  }

  /** Steps 4 and 5: the witness excludes `nf` from the tree that had `base` nullifiers. */
  checkExcluded(nf, witness, base) {
    const low = { val: witness.subarray(0, 32), nextVal: witness.subarray(32, 64), nextIdx: witness.readUInt32LE(64) };
    const lowIdx = witness.readUInt32LE(68);
    if (lowIdx >= base + 1 || Buffer.compare(low.val, nf) >= 0 || Buffer.compare(nf, low.nextVal) >= 0) throw new ProgramError(7109);
    let hash = leafHash(low);
    for (let k = 0; k < DEPTH; k++) {
      const sibling = 76 + k * 32 < witness.length ? witness.subarray(76 + k * 32, 108 + k * 32) : EMPTY[k];
      hash = (lowIdx >>> k) & 1 ? nodeHash(k, sibling, hash) : nodeHash(k, hash, sibling);
    }
    if (!hash.equals(this.roots[base % RING])) throw new ProgramError(7141);
    return lowIdx;
  }

  insert(nf, lowIdx) {
    const low = this.leaves[lowIdx];
    this.leaves.push({ val: Buffer.from(nf), nextVal: low.nextVal, nextIdx: low.nextIdx });
    this.leaves[lowIdx] = { val: low.val, nextVal: Buffer.from(nf), nextIdx: this.leaves.length - 1 };
    this.roots[this.folded % RING] = this.treeRoot();
  }

  /** What a spend does. Throws an error with the program's `code` when it is refused. */
  claim(nullifier, witnessBytes) {
    const nf = Buffer.from(nullifier);
    const witness = Buffer.from(witnessBytes);
    if ((nf[0] & 63) !== this.shard) throw new ProgramError(7104);
    const base = witness.readUInt32LE(72);
    const { folded, claimed } = this;
    if (claimed - folded === RING) throw new ProgramError(7151);
    if (base > folded || folded - base >= RING || claimed - base > RING) throw new ProgramError(7141);
    if (witness.length !== witnessLength(witness)) throw new ProgramError(7141);
    for (let i = base; i < claimed; i++) if (this.log[i % RING].equals(nf)) throw new ProgramError(7109);
    const lowIdx = this.checkExcluded(nf, witness, base);
    if (base === folded && folded === claimed) this.insert(nf, lowIdx);
    this.log[claimed % RING] = nf;
    this.history.push(nf);
  }

  /** `0x17 FoldNullifiers` with this instruction data. */
  foldInstruction(data) {
    const ix = Buffer.from(data);
    if (ix[0] !== 0x17 || ix[5] !== this.shard || ix[6] === 0) throw new ProgramError(7101);
    let off = 7;
    for (let i = 0; i < ix[6]; i++) {
      const witness = ix.subarray(off, off + witnessLength(ix.subarray(off)));
      off += witness.length;
      const { folded } = this;
      if (witness.readUInt32LE(72) !== folded || folded === this.claimed) continue;
      const nf = this.log[folded % RING];
      this.insert(nf, this.checkExcluded(nf, witness, folded));
    }
    if (off !== ix.length) throw new ProgramError(7101);
  }

  /** The `ImtShard` account as the program stores it (without the frontier, which no reader needs). */
  account(epoch = 0) {
    const data = Buffer.alloc(3072);
    data.write("AUDRIMT2", 0);
    data.writeUInt32LE(epoch, 8);
    data[12] = this.shard;
    data.writeUInt32LE(this.leaves.length, 16);
    data.writeUInt32LE(this.claimed, 20);
    this.root().copy(data, 32);
    this.roots.forEach((r, i) => r.copy(data, 1024 + i * 32));
    this.log.forEach((nf, i) => nf.copy(data, 2048 + i * 32));
    return new Uint8Array(data);
  }
}
