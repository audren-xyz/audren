/**
 * `O(1)` `<= 1`-Hash Regular Redundant 4-ary `16 × 16` MASP Forest (`889,192,448` notes/epoch),
 * 64-shard depth-30 SHA-256 indexed nullifier tree with a queue for spends that land together,
 * parsers for Audren accounts read with `getMultipleAccounts` (`gMA`),
 * and Seed-Only Cold Wallet Recovery.
 *
 * Matches `crates/audren-stark-core/src/wallet.rs` and `crates/audren-client/src/trees.rs` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import {
  ACTIVE_CKPT_SIZE,
  ACTIVE_SLOTS,
  ACTIVE_SLOT_BASE,
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  CARD_ACCOUNT_SIZE,
  CARD_HINT_LEN,
  CARD_TOMBSTONE_SIZE,
  CHECKPOINT_RING_SIZE,
  CKPT_RING_CAP,
  CKPT_RING_HDR,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  CT_REC_TOTAL,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_CANCEL_HASH_OFF,
  DEFI_TICKET_SALT_OFF,
  DEFI_TICKET_SIZE,
  DIR_REVOKED,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  EPOCH_CAPACITY,
  FOREST_SUBTREES,
  IMT_DEPTH,
  IMT_FRONTIER_OFF,
  IMT_LOG_OFF,
  IMT_MAX_LEAVES_PER_SHARD,
  IMT_RING,
  IMT_ROOTS_OFF,
  IMT_SHARDS,
  IMT_SHARD_SIZE,
  IMT_WITNESS_HDR,
  KEM_MODE_XWING,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MAX_ASSET_ID_ATTEMPT,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  MERKLE_DEPTH_4ARY,
  NF_PAGE_CAP,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  POOL_CFG_AUTH_CT_COUNT_OFF,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_CLUSTER_ID_OFF,
  POOL_CFG_CT_HEAD_OFF,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  PROOF_STATE_SIZE,
  SEALED_SLOTS,
  SELF_BACKUP_LEN,
  SPEND_EXT_FLAGS,
  SPEND_FLAGS,
  STEALTH_DIR_HDR,
  STEALTH_DIR_SIG_OFF,
  STEALTH_DIR_SIZE,
  STEALTH_XWING_MAIL_LEN,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  UNOCCUPIED_BASE_POS,
  VAULT_ATTEMPT_OFF,
  VIEW_TAG_LEN,
  XWING_CT_LEN,
  XWING_PK_LEN,
} from "./constants.js";
import { isNotCreated, judgeSpend } from "./internal.js";
import { encodeCompactAddress, encodeFullAddress } from "./address.js";
import { PqSpendingCard, randomCardNumber, type CardTerms } from "./card.js";
import {
  assetVaultPda,
  base58Encode,
  bytesCompare,
  bytesEqual,
  bytesToHex,
  hexToBytes,
  checkpointRingPda,
  ctPagePda,
  deriveAssetId,
  deriveKeyId,
  imtShardOf,
  imtShardPda,
  isByteArray,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  poolConfigPda,
  pubkeyBytes,
  sha256Slices,
  u32le,
  utf8,
  type AssetRef,
} from "./pda.js";
import {
  UNOCCUPIED_ROOT,
  digestEqual,
  digestFromBytes,
  digestToBytes,
  hashMerkle4ary,
  hashNullifier,
  zeroDigest,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";
import {
  AudrenIdentity,
  CH_DIR_INIT_TO_RESP,
  ContactChannel,
  DEFAULT_MAX_CHANNEL_CHECKS,
  FullViewingKey,
  IncomingViewingKey,
  DEFAULT_CHANNEL_ROTATION_GAP,
  MAX_CHANNEL_ROTATIONS,
  deriveTicketCancelKey,
  openDefiDynMemo,
  openSelfBackupWithKey,
  ticketCancelHash,
  type DecryptedNote,
} from "./xwing.js";

// =============================================================================
// 1. O(1) <= 1-Hash Regular Redundant 4-ary 16×16 MASP Forest Client
// =============================================================================

export interface AudrenInputWitness {
  spendSk: DigestKb;
  nk: DigestKb;
  rho: DigestKb;
  amount: bigint;
  assetId: AssetIdKb;
  slot: number;
  height: number;
  basePos: number;
  localPath: number;
  /** `11` levels × `3` siblings (`DigestKb`). */
  siblings: DigestKb[][];
}

export interface ForestUndoDelta {
  mergedK: number; // 0xFF if 0-hash append, else 0..=10
  leafSlot0: number;
  dstSlot: number;
  oldBasePos: [number, number, number, number];
  oldDigests: [DigestKb, DigestKb, DigestKb, DigestKb];
}

export function buildFullBasePos(activeBasePos: Uint32Array, sealedCount: number): Uint32Array {
  const out = new Uint32Array(FOREST_SUBTREES);
  for (let s = 0; s < SEALED_SLOTS; s++) {
    out[s] = s < sealedCount ? (s << (2 * MERKLE_DEPTH_4ARY)) >>> 0 : UNOCCUPIED_BASE_POS;
  }
  for (let i = 0; i < ACTIVE_SLOTS; i++) {
    out[ACTIVE_SLOT_BASE + i] = activeBasePos[i];
  }
  return out;
}

export function computeForestSnapshotHash(
  forestRoots: readonly DigestKb[],
  forestBasePos: Uint32Array,
): Uint8Array {
  const buf = new Uint8Array(FOREST_SUBTREES * 36);
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    buf.set(digestToBytes(forestRoots[i]), i * 32);
  }
  const dv = new DataView(buf.buffer, FOREST_SUBTREES * 32, FOREST_SUBTREES * 4);
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    dv.setUint32(i * 4, forestBasePos[i] >>> 0, true);
  }
  return sha256Slices(utf8("AUDR-FOREST-SNAP|"), buf);
}

export class RedundantForestClient {
  readonly roots: DigestKb[];
  readonly activeBasePos: Uint32Array;
  readonly digits: Uint8Array;
  sealedCount: number;
  nextSeq: number;
  private readonly nodes: Array<Map<number, DigestKb>>;

  constructor() {
    this.roots = Array.from({ length: FOREST_SUBTREES }, () => UNOCCUPIED_ROOT.slice());
    this.activeBasePos = new Uint32Array(ACTIVE_SLOTS).fill(UNOCCUPIED_BASE_POS);
    this.digits = new Uint8Array(MERKLE_DEPTH_4ARY);
    this.sealedCount = 0;
    this.nextSeq = 0;
    this.nodes = Array.from({ length: MERKLE_DEPTH_4ARY + 1 }, () => new Map<number, DigestKb>());
  }

  static fromLeafCommitments(leaves: readonly DigestKb[]): RedundantForestClient {
    const f = new RedundantForestClient();
    for (const cm of leaves) f.append(cm);
    return f;
  }

  append(cm: DigestKb): number {
    if (this.nextSeq >= EPOCH_CAPACITY) throw new Error("Audren epoch capacity reached (889,192,448 notes)");
    let mergeK = -1;
    for (let k = 0; k < MERKLE_DEPTH_4ARY; k++) {
      if (this.digits[k] === 4) {
        mergeK = k;
        break;
      }
    }
    if (mergeK >= 0) {
      const baseSlot = ACTIVE_SLOT_BASE + 4 * mergeK;
      const baseAct = 4 * mergeK;
      const c0 = this.roots[baseSlot];
      const c1 = this.roots[baseSlot + 1];
      const c2 = this.roots[baseSlot + 2];
      const c3 = this.roots[baseSlot + 3];
      const parent = hashMerkle4ary(mergeK, c0, c1, c2, c3);
      const parentBp = this.activeBasePos[baseAct];
      for (let s = 0; s < 4; s++) {
        this.roots[baseSlot + s] = UNOCCUPIED_ROOT.slice();
        this.activeBasePos[baseAct + s] = UNOCCUPIED_BASE_POS;
      }
      this.digits[mergeK] = 0;

      if (mergeK + 1 < MERKLE_DEPTH_4ARY) {
        const dstS = this.digits[mergeK + 1];
        const dstAct = 4 * (mergeK + 1) + dstS;
        this.roots[ACTIVE_SLOT_BASE + dstAct] = parent;
        this.activeBasePos[dstAct] = parentBp;
        this.digits[mergeK + 1] = dstS + 1;
      } else {
        if (this.sealedCount >= SEALED_SLOTS) throw new Error("Epoch sealed subtrees exhausted");
        this.roots[this.sealedCount] = parent;
        this.sealedCount += 1;
      }
      this.nodes[mergeK + 1].set(parentBp >>> (2 * (mergeK + 1)), parent);
    }

    const s0 = this.digits[0];
    const globalPos = this.nextSeq;
    this.roots[ACTIVE_SLOT_BASE + s0] = cm.slice();
    this.activeBasePos[s0] = globalPos;
    this.digits[0] = s0 + 1;
    this.nextSeq = globalPos + 1;
    this.nodes[0].set(globalPos, cm.slice());
    return globalPos;
  }

  forestRoots(): DigestKb[] {
    return this.roots.map((r) => r.slice());
  }

  forestBasePos(): Uint32Array {
    return buildFullBasePos(this.activeBasePos, this.sealedCount);
  }

  snapshotHash(): Uint8Array {
    return computeForestSnapshotHash(this.roots, this.forestBasePos());
  }

  findPeakFor(globalPos: number): { slot: number; height: number; basePos: number } {
    if (globalPos < 0 || globalPos >= this.nextSeq) {
      throw new RangeError(`globalPos ${globalPos} out of bounds (nextSeq=${this.nextSeq})`);
    }
    const sealedIdx = globalPos >>> (2 * MERKLE_DEPTH_4ARY);
    if (sealedIdx < this.sealedCount) {
      return {
        slot: sealedIdx,
        height: MERKLE_DEPTH_4ARY,
        basePos: (sealedIdx << (2 * MERKLE_DEPTH_4ARY)) >>> 0,
      };
    }
    for (let k = 0; k < MERKLE_DEPTH_4ARY; k++) {
      const span = 1 << (2 * k);
      const cnt = this.digits[k];
      for (let s = 0; s < cnt; s++) {
        const act = 4 * k + s;
        const bp = this.activeBasePos[act];
        if (globalPos >= bp && globalPos < bp + span) {
          return { slot: ACTIVE_SLOT_BASE + act, height: k, basePos: bp };
        }
      }
    }
    throw new Error(`No active peak found for globalPos=${globalPos}`);
  }

  witnessFor(
    spendSk: DigestKb,
    nk: DigestKb,
    rho: DigestKb,
    amount: bigint,
    assetId: AssetIdKb,
    globalPos: number,
  ): AudrenInputWitness {
    const { slot, height, basePos } = this.findPeakFor(globalPos);
    const localPath = globalPos - basePos;
    const siblings: DigestKb[][] = Array.from({ length: MERKLE_DEPTH_4ARY }, () => [
      zeroDigest(),
      zeroDigest(),
      zeroDigest(),
    ]);
    for (let k = 0; k < height; k++) {
      const idxK = globalPos >>> (2 * k);
      const chSlot = idxK & 3;
      const baseK = idxK & ~3;
      let si = 0;
      for (let ch = 0; ch < 4; ch++) {
        if (ch !== chSlot) {
          const sib = this.nodes[k].get(baseK + ch);
          if (!sib) throw new Error(`Missing forest node at level=${k}, idx=${baseK + ch}`);
          siblings[k][si++] = sib.slice();
        }
      }
    }
    return {
      spendSk: spendSk.slice(),
      nk: nk.slice(),
      rho: rho.slice(),
      amount,
      assetId: [assetId[0], assetId[1]],
      slot,
      height,
      basePos,
      localPath,
      siblings,
    };
  }
}

// =============================================================================
// 2. Spent notes: 64 shards, each an indexed Merkle tree (SHA-256, depth 30) plus a short queue
// =============================================================================

function hashImtLeaf(val: Uint8Array, nextVal: Uint8Array, nextIdx: number): Uint8Array {
  const ni = new Uint8Array(4);
  new DataView(ni.buffer).setUint32(0, nextIdx >>> 0, true);
  return sha256Slices(utf8("AUDR-IMTL|"), val, nextVal, ni);
}

function hashImtNode(level: number, left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Slices(utf8("AUDR-IMTN|"), new Uint8Array([level & 0xff]), left, right);
}

export const EMPTY_IMT_NODES: readonly Uint8Array[] = (() => {
  const nodes: Uint8Array[] = new Array(IMT_DEPTH);
  nodes[0] = sha256Slices(utf8("AUDR-IMTE|"));
  for (let k = 1; k < IMT_DEPTH; k++) {
    nodes[k] = hashImtNode(k - 1, nodes[k - 1], nodes[k - 1]);
  }
  return nodes;
})();

export const IMT_SENTINEL_LEAF: Uint8Array = hashImtLeaf(
  new Uint8Array(32),
  new Uint8Array(32).fill(0xff),
  0,
);

export const IMT_INIT_ROOT: Uint8Array = (() => {
  let cur = IMT_SENTINEL_LEAF;
  for (let k = 0; k < IMT_DEPTH; k++) {
    cur = hashImtNode(k, cur, EMPTY_IMT_NODES[k]);
  }
  return cur;
})();

export function imtActiveDepth(nextIdx: number): number {
  if (nextIdx <= 1) return 0;
  return 32 - Math.clz32((nextIdx - 1) >>> 0);
}

/** Length of a witness made from a tree that holds `base` nullifiers. */
export function imtWitnessLen(base: number): number {
  return IMT_WITNESS_HDR + imtActiveDepth(base + 1) * 32;
}

/**
 * One nullifier shard as of one moment. A note is spent when its nullifier is in the tree under `root` OR in `pending`:
 * a spend that lands while others do is queued first and folded into the tree later.
 */
export interface ImtShardSnapshot {
  shardId: number;
  /** Leaves of the tree, the sentinel included. */
  nextIdx: number;
  root: Uint8Array; // 32 B
  /** Spent, but not in the tree yet, oldest first (at most `IMT_RING`). */
  pending: Uint8Array[];
}

/** Checks that `nf32` is NOT spent as of `shard`: the witness excludes it from the tree, and it is not pending. */
export function verifyImtUnspent(shard: ImtShardSnapshot, nf32: Uint8Array, witnessBytes: Uint8Array): boolean {
  const { nextIdx, root, pending } = shard;
  if (!Number.isInteger(nextIdx) || nextIdx <= 0 || nextIdx > IMT_MAX_LEAVES_PER_SHARD) return false;
  if (!isByteArray(root, 32) || !isByteArray(nf32, 32) || imtShardOf(nf32) !== shard.shardId) return false;
  if (!Array.isArray(pending) || !pending.every((p) => isByteArray(p, 32) && !bytesEqual(p, nf32))) return false;
  if (!isByteArray(witnessBytes, imtWitnessLen(nextIdx - 1))) return false;
  const lowVal = witnessBytes.subarray(0, 32);
  const lowNextVal = witnessBytes.subarray(32, 64);
  const dv = new DataView(witnessBytes.buffer, witnessBytes.byteOffset, IMT_WITNESS_HDR);
  const lowNextIdx = dv.getUint32(64, true);
  const lowIdx = dv.getUint32(68, true);
  if (dv.getUint32(72, true) !== nextIdx - 1 || lowIdx >= nextIdx) return false;
  if (!(bytesCompare(lowVal, nf32) < 0 && bytesCompare(nf32, lowNextVal) < 0)) return false;
  let h = hashImtLeaf(lowVal, lowNextVal, lowNextIdx);
  for (let k = 0; k < IMT_DEPTH; k++) {
    const off = IMT_WITNESS_HDR + k * 32;
    const sib = off < witnessBytes.length ? witnessBytes.subarray(off, off + 32) : EMPTY_IMT_NODES[k];
    h = ((lowIdx >>> k) & 1) === 0 ? hashImtNode(k, h, sib) : hashImtNode(k, sib, h);
  }
  return bytesEqual(h, root);
}

export interface ImtLeaf {
  val: Uint8Array;
  nextVal: Uint8Array;
  nextIdx: number;
}

const IMT_MAX_VALUE: Uint8Array = new Uint8Array(32).fill(0xff);

/** Mirror of one shard: the tree, and the nullifiers that are spent but not folded into it yet. */
export class ImtShardClient {
  readonly leaves: ImtLeaf[];
  /** Spent and not in the tree yet, oldest first. */
  readonly pending: Uint8Array[] = [];
  private readonly byHex = new Map<string, number>();
  private readonly nodes: Array<Map<number, Uint8Array>>;
  /**
   * Leaf indexes in ascending order of value, so a predecessor is found by binary search. Anyone can choose which
   * shard their nullifiers land in, so no step may cost more because one shard holds many of them.
   */
  private order: number[] = [0];

  constructor() {
    this.leaves = [{ val: new Uint8Array(32), nextVal: new Uint8Array(32).fill(0xff), nextIdx: 0 }];
    this.byHex.set(bytesToHex(this.leaves[0].val), 0);
    this.nodes = Array.from({ length: IMT_DEPTH + 1 }, () => new Map<number, Uint8Array>());
    this.nodes[0].set(0, IMT_SENTINEL_LEAF);
    let cur = IMT_SENTINEL_LEAF;
    for (let k = 0; k < IMT_DEPTH; k++) {
      cur = hashImtNode(k, cur, EMPTY_IMT_NODES[k]);
      this.nodes[k + 1].set(0, cur);
    }
  }

  /**
   * Builds a shard from all of its nullifiers, given in the order they were spent. The first `folded` of them (all, unless
   * told otherwise) are in the tree and the rest are pending. Every leaf is linked and every node is hashed once.
   */
  static fromNullifiers(claims: readonly Uint8Array[], folded = claims.length): ImtShardClient {
    if (!Number.isInteger(folded) || folded < 0 || folded > claims.length || claims.length - folded > IMT_RING) {
      throw new RangeError(`A shard with ${claims.length} nullifiers cannot have ${folded} of them in its tree`);
    }
    const shard = new ImtShardClient();
    const nullifiers = claims.slice(0, folded);
    if (nullifiers.length > 0) shard.buildTree(nullifiers);
    for (const nf of claims.slice(folded)) {
      assertNullifier(nf);
      if (shard.contains(nf)) throw new Error("Nullifier already present in IMT shard");
      shard.pending.push(nf.slice());
    }
    return shard;
  }

  private buildTree(nullifiers: readonly Uint8Array[]): void {
    if (nullifiers.length >= IMT_MAX_LEAVES_PER_SHARD) throw new Error("IMT shard capacity reached");
    const { leaves, byHex, nodes } = this;
    for (const nf of nullifiers) {
      assertNullifier(nf);
      const hex = bytesToHex(nf);
      if (byHex.has(hex)) throw new Error("Nullifier already present in IMT shard");
      byHex.set(hex, leaves.length);
      leaves.push({ val: nf.slice(), nextVal: IMT_MAX_VALUE.slice(), nextIdx: 0 });
    }
    const order = leaves.map((_, i) => i).sort((a, b) => bytesCompare(leaves[a].val, leaves[b].val));
    if (bytesEqual(leaves[order[order.length - 1]].val, IMT_MAX_VALUE)) {
      throw new Error("Invalid IMT non-membership interval");
    }
    for (let i = 0; i + 1 < order.length; i++) {
      const leaf = leaves[order[i]];
      leaf.nextVal = leaves[order[i + 1]].val.slice();
      leaf.nextIdx = order[i + 1];
    }
    // The first leaf in order is always the zero sentinel; the last one keeps the closing link set above.
    this.order = order;
    leaves.forEach((leaf, i) => nodes[0].set(i, hashImtLeaf(leaf.val, leaf.nextVal, leaf.nextIdx)));
    for (let k = 0, width = leaves.length; k < IMT_DEPTH; k++) {
      width = Math.ceil(width / 2);
      for (let pos = 0; pos < width; pos++) {
        nodes[k + 1].set(pos, hashImtNode(k, this.nodeAt(k, pos * 2), this.nodeAt(k, pos * 2 + 1)));
      }
    }
  }

  private clone(): ImtShardClient {
    const copy = new ImtShardClient();
    copy.leaves.length = 0;
    for (const leaf of this.leaves) copy.leaves.push({ ...leaf });
    for (const [hex, idx] of this.byHex) copy.byHex.set(hex, idx);
    this.nodes.forEach((level, k) => {
      for (const [pos, node] of level) copy.nodes[k].set(pos, node);
    });
    copy.order = this.order.slice();
    copy.pending.push(...this.pending);
    return copy;
  }

  root(): Uint8Array {
    return (this.nodes[IMT_DEPTH].get(0) ?? IMT_INIT_ROOT).slice();
  }

  /** Leaves of the tree, the sentinel included. */
  nextIdx(): number {
    return this.leaves.length;
  }

  /** Nullifiers spent into this shard so far, in the tree or not. */
  claimed(): number {
    return this.leaves.length - 1 + this.pending.length;
  }

  /** Whether `nf32` is spent: in the tree or pending. */
  contains(nf32: Uint8Array): boolean {
    return this.byHex.has(bytesToHex(nf32)) || this.pending.some((p) => bytesEqual(p, nf32));
  }

  private nodeAt(level: number, idx: number): Uint8Array {
    return this.nodes[level].get(idx) ?? EMPTY_IMT_NODES[level];
  }

  private setLeafHash(idx: number, hash: Uint8Array): void {
    this.nodes[0].set(idx, hash);
    let cur = hash;
    let pos = idx;
    for (let k = 0; k < IMT_DEPTH; k++) {
      const sib = this.nodeAt(k, pos ^ 1);
      cur = (pos & 1) === 0 ? hashImtNode(k, cur, sib) : hashImtNode(k, sib, cur);
      pos >>>= 1;
      this.nodes[k + 1].set(pos, cur);
    }
  }

  /** Position in `order` of the greatest value below `nf32`. Throws when `nf32` is present or is not a valid nullifier. */
  private findLowOrder(nf32: Uint8Array): number {
    assertNullifier(nf32);
    if (this.contains(nf32)) throw new Error("Nullifier already present in IMT shard");
    let lo = 0;
    let hi = this.order.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (bytesCompare(this.leaves[this.order[mid]].val, nf32) < 0) lo = mid + 1;
      else hi = mid;
    }
    if (lo === 0) throw new Error("No predecessor leaf in IMT shard");
    const leaf = this.leaves[this.order[lo - 1]];
    if (!(bytesCompare(leaf.val, nf32) < 0 && bytesCompare(nf32, leaf.nextVal) < 0)) {
      throw new Error("Invalid IMT non-membership interval");
    }
    return lo - 1;
  }

  /**
   * Witness that `nf32` is not in the tree as it is now. Throws when the nullifier is spent, pending ones included. The
   * program accepts it while fewer than `IMT_RING` other spends land in the shard. When one transaction spends two notes,
   * make both witnesses from the same mirror, without `claim` in between: then the second one stays valid too when somebody
   * else's spend lands first.
   */
  buildWitness(nf32: Uint8Array): Uint8Array {
    const lowIdx = this.order[this.findLowOrder(nf32)];
    const leaf = this.leaves[lowIdx];
    const base = this.nextIdx() - 1;
    const actD = imtActiveDepth(base + 1);
    const out = new Uint8Array(imtWitnessLen(base));
    const dv = new DataView(out.buffer);
    out.set(leaf.val, 0);
    out.set(leaf.nextVal, 32);
    dv.setUint32(64, leaf.nextIdx >>> 0, true);
    dv.setUint32(68, lowIdx >>> 0, true);
    dv.setUint32(72, base, true);
    let pos = lowIdx;
    for (let k = 0; k < actD; k++) {
      out.set(this.nodeAt(k, pos ^ 1), IMT_WITNESS_HDR + k * 32);
      pos >>>= 1;
    }
    return out;
  }

  private insert(nf32: Uint8Array): void {
    const n = this.leaves.length;
    if (n >= IMT_MAX_LEAVES_PER_SHARD) throw new Error("IMT shard capacity reached");
    const lowOrder = this.findLowOrder(nf32);
    const lowIdx = this.order[lowOrder];
    const leaf = this.leaves[lowIdx];
    const oldNextVal = leaf.nextVal.slice();
    const oldNextIdx = leaf.nextIdx;
    leaf.nextVal = nf32.slice();
    leaf.nextIdx = n;
    this.setLeafHash(lowIdx, hashImtLeaf(leaf.val, nf32, n));

    this.leaves.push({ val: nf32.slice(), nextVal: oldNextVal, nextIdx: oldNextIdx });
    this.byHex.set(bytesToHex(nf32), n);
    this.order.splice(lowOrder + 1, 0, n);
    this.setLeafHash(n, hashImtLeaf(nf32, oldNextVal, oldNextIdx));
  }

  /**
   * Repeats what the program does with a spend whose witness was made from this mirror as it is now: into the tree when
   * nothing is pending, else to the end of the queue. The program also queues a spend that came with an older witness, which
   * cannot be told from the nullifier; `ImtClient.matchShard` takes that over from the account.
   */
  claim(nf32: Uint8Array): void {
    if (this.pending.length === 0) return this.insert(nf32);
    this.findLowOrder(nf32);
    if (this.pending.length >= IMT_RING) throw new Error("This nullifier shard has no room before pending spends are folded");
    this.pending.push(nf32.slice());
  }

  /** Folds up to `max` pending nullifiers into the tree and returns the witnesses that make the program do the same. */
  fold(max: number = IMT_RING): Uint8Array[] {
    const out: Uint8Array[] = [];
    while (out.length < max && this.pending.length > 0) {
      const nf = this.pending.shift()!;
      out.push(this.buildWitness(nf));
      this.insert(nf);
    }
    return out;
  }

  /** The witnesses `fold` returns, without changing this mirror. */
  foldWitnesses(max: number = IMT_RING): Uint8Array[] {
    return this.pending.length > 0 ? this.clone().fold(max) : [];
  }

  /**
   * This mirror as the on-chain account has it, or an error when the two do not belong together. The account may have been
   * read later than the nullifiers: it still knows its last `IMT_RING` trees and spends.
   */
  matchedTo(account: ParsedImtShard): ImtShardClient {
    const claims = [...this.leaves.slice(1).map((leaf) => leaf.val), ...this.pending];
    const accountFolded = account.nextIdx - 1;
    const folded = Math.min(accountFolded, claims.length);
    const mirror = folded === this.leaves.length - 1 ? this : ImtShardClient.fromNullifiers(claims, folded);
    if (
      account.claimed < claims.length ||
      accountFolded - folded >= IMT_RING ||
      !bytesEqual(mirror.root(), account.roots[folded % IMT_RING]) ||
      !mirror.pending.every((nf, i) => bytesEqual(nf, account.log[(folded + i) % IMT_RING]))
    ) {
      throw new Error(`ImtShard #${account.shard} on-chain verification mismatch`);
    }
    return mirror;
  }
}

function assertNullifier(nf: Uint8Array): void {
  if (nf.length !== 32) throw new RangeError(`IMT nullifier must be exactly 32 bytes (got ${nf.length})`);
}

/** Mirror of all nullifier shards. */
export class ImtClient {
  readonly shards: ImtShardClient[];

  constructor() {
    this.shards = Array.from({ length: IMT_SHARDS }, () => new ImtShardClient());
  }

  /** The shards that hold these nullifiers, given in the order they were spent, all of them folded into the trees. */
  static fromNullifiers(nullifiers: readonly Uint8Array[]): ImtClient {
    const byShard = new Map<number, Uint8Array[]>();
    for (const nf of nullifiers) {
      const shardId = imtShardOf(nf);
      const group = byShard.get(shardId);
      if (group) group.push(nf);
      else byShard.set(shardId, [nf]);
    }
    const imt = new ImtClient();
    for (const [shardId, group] of byShard) imt.shards[shardId] = ImtShardClient.fromNullifiers(group);
    return imt;
  }

  /** The mirror of the shard `nf32` belongs to. */
  shardFor(nf32: Uint8Array): ImtShardClient {
    return this.shards[imtShardOf(nf32)];
  }

  /**
   * Checks the mirror of one shard against its on-chain account, and takes over which of its spends are still pending.
   * Throws when the account does not hold these nullifiers.
   */
  matchShard(account: ParsedImtShard): void {
    this.shards[account.shard] = this.shards[account.shard].matchedTo(account);
  }

  /** Whether `nf32` is spent: in a tree or pending. */
  contains(nf32: Uint8Array): boolean {
    return this.shardFor(nf32).contains(nf32);
  }

  /** True once a nullifier has been spent into the shard, which is when its on-chain account exists. */
  isShardOpen(shardId: number): boolean {
    return this.shards[shardId].claimed() > 0;
  }

  /** How many shards these nullifiers would be the first to use. */
  countNewShards(nullifiers: readonly Uint8Array[]): number {
    return new Set(nullifiers.map(imtShardOf).filter((id) => !this.isShardOpen(id))).size;
  }

  /** The shards of these nullifiers as a permission snapshot lists them. */
  snapshotFor(nullifiers: readonly Uint8Array[]): ImtShardSnapshot[] {
    return [...new Set(nullifiers.map(imtShardOf))].map((shardId) => {
      const shard = this.shards[shardId];
      return { shardId, nextIdx: shard.nextIdx(), root: shard.root(), pending: shard.pending.map((nf) => nf.slice()) };
    });
  }

  buildWitness(nf32: Uint8Array): Uint8Array {
    return this.shardFor(nf32).buildWitness(nf32);
  }

  /** See `ImtShardClient.claim`. */
  claim(nf32: Uint8Array): void {
    this.shardFor(nf32).claim(nf32);
  }
}

// =============================================================================
// 3. Parsers for Audren accounts
// =============================================================================

function magicMatches(data: Uint8Array, expected: string): boolean {
  if (data.length < 8) return false;
  for (let i = 0; i < 8; i++) if (data[i] !== expected.charCodeAt(i)) return false;
  return true;
}

export interface ParsedPoolConfig {
  epoch: number;
  cfgBump: number;
  paused: number;
  timelockDelaySlots: bigint;
  timelockEtaSlot: bigint;
  authority: string;
  guardian: string;
  pendingAuthority: string;
  pendingActionHash: Uint8Array;
  activeMemoPage: number;
  activeCtPage: number;
  minCkptIntervalSlots: bigint;
  /** Rolling SHA-256 head over all `authMemoCount` memos written so far. */
  memoChainHead: Uint8Array;
  /** Rolling SHA-256 head over all `authCtCount` mails written so far. */
  ctChainHead: Uint8Array;
  authMemoCount: number;
  authCtCount: number;
  /** Genesis hash of the cluster this pool is on (`clusterId`). */
  clusterId: Uint8Array;
}

function isAllZeroSlice(bytes: Uint8Array, start = 0, end = bytes.length): boolean {
  let acc = 0;
  for (let i = start; i < end; i++) acc |= bytes[i];
  return acc === 0;
}

export function parsePoolConfig(data: Uint8Array): ParsedPoolConfig {
  if (data.length !== POOL_CONFIG_SIZE || !magicMatches(data, MAGIC.CFG)) {
    throw new Error("Invalid PoolConfig account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const authMemoCount = dv.getUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, true);
  const authCtCount = dv.getUint32(POOL_CFG_AUTH_CT_COUNT_OFF, true);
  const memoChainHead = data.slice(POOL_CFG_MEMO_HEAD_OFF, POOL_CFG_MEMO_HEAD_OFF + 32);
  const ctChainHead = data.slice(POOL_CFG_CT_HEAD_OFF, POOL_CFG_CT_HEAD_OFF + 32);
  const activeMemoPage = dv.getUint32(160, true);
  const activeCtPage = dv.getUint32(164, true);
  const clusterId = data.slice(POOL_CFG_CLUSTER_ID_OFF, POOL_CFG_CLUSTER_ID_OFF + 32);

  if (data[POOL_CFG_AUTH_VERSION_OFF] !== POOL_CFG_AUTH_VERSION_V1) {
    throw new Error(`Invalid PoolConfig: unknown history version ${data[POOL_CFG_AUTH_VERSION_OFF]}`);
  }
  if (!isAllZeroSlice(data, POOL_CFG_AUTH_VERSION_OFF + 1, POOL_CFG_CLUSTER_ID_OFF)) {
    throw new Error("Invalid PoolConfig: non-zero reserved bytes");
  }
  if (authMemoCount === 0 && !isAllZeroSlice(memoChainHead)) {
    throw new Error("Invalid PoolConfig: non-zero memoChainHead with authMemoCount=0");
  }
  if (authCtCount === 0 && !isAllZeroSlice(ctChainHead)) {
    throw new Error("Invalid PoolConfig: non-zero ctChainHead with authCtCount=0");
  }
  // Every memo and mail is counted and hashed when it is written, so the counts also say which pages are being written to.
  if (activeMemoPage !== Math.floor(authMemoCount / COMPACT_MEMO_CAP) || activeCtPage !== Math.floor(authCtCount / CT_PAGE_CAP)) {
    throw new Error("Invalid PoolConfig: the active pages do not match the number of memos and mails");
  }
  if (isAllZeroSlice(clusterId)) throw new Error("Invalid PoolConfig: no cluster id");

  return {
    epoch: dv.getUint32(8, true),
    cfgBump: data[12],
    paused: data[13],
    timelockDelaySlots: dv.getBigUint64(16, true),
    timelockEtaSlot: dv.getBigUint64(24, true),
    authority: base58Encode(data.subarray(32, 64)),
    guardian: base58Encode(data.subarray(64, 96)),
    pendingAuthority: base58Encode(data.subarray(96, 128)),
    pendingActionHash: data.slice(128, 160),
    activeMemoPage,
    activeCtPage,
    minCkptIntervalSlots: dv.getBigUint64(168, true),
    memoChainHead,
    ctChainHead,
    authMemoCount,
    authCtCount,
    clusterId,
  };
}

/**
 * Single rolling SHA-256 history step matching `program/src/helpers.rs::hash_history_step`
 * and `crates/audren-client/src/trees.rs::compute_history_chain_step` byte-for-byte:
 * `SHA256(streamTag || programId || epoch_le32 || ordinal_le32 || prevHead || serializedRecord)`.
 */
export function computeHistoryChainStep(
  streamTag: string,
  programId: string | Uint8Array,
  epoch: number,
  ordinal: number,
  prevHead: Uint8Array,
  serializedRecord: Uint8Array,
): Uint8Array {
  return sha256Slices(
    utf8(streamTag),
    pubkeyBytes(programId),
    u32le(epoch),
    u32le(ordinal),
    prevHead,
    serializedRecord,
  );
}

/**
 * Versioned snapshot identity binding program, epoch, `nextSeq`, `nfCount`, active memo/ct page cursors,
 * memo/ct counts, and both rolling SHA-256 chain heads.
 */
export function computeLedgerSnapshotId(
  programId: string | Uint8Array,
  pool: Pick<ParsedMaspPool, "epoch" | "nextSeq" | "nfCount">,
  config: Pick<
    ParsedPoolConfig,
    "activeMemoPage" | "activeCtPage" | "authMemoCount" | "authCtCount" | "memoChainHead" | "ctChainHead"
  >,
): string {
  return bytesToHex(
    sha256Slices(
      utf8("AUDREN-SNAP-V1|"),
      pubkeyBytes(programId),
      u32le(pool.epoch),
      u32le(pool.nextSeq),
      u32le(pool.nfCount),
      u32le(config.activeMemoPage),
      u32le(config.activeCtPage),
      new Uint8Array([POOL_CFG_AUTH_VERSION_V1]),
      u32le(config.authMemoCount),
      u32le(config.authCtCount),
      config.memoChainHead,
      config.ctChainHead,
    ),
  );
}

export interface ParsedCheckpointSlot {
  seq: number;
  slot: bigint;
  sealedCount: number;
  digits: Uint8Array;
}

export interface ParsedCheckpointRing {
  epoch: number;
  bump: number;
  head: number;
  count: number;
  lastPinSlot: bigint;
  entries: ParsedCheckpointSlot[];
}

export function parseCheckpointRing(data: Uint8Array): ParsedCheckpointRing {
  if (data.length !== CHECKPOINT_RING_SIZE || !magicMatches(data, MAGIC.CKPT)) {
    throw new Error("Invalid CheckpointRing account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const count = data[14];
  if (count > CKPT_RING_CAP) throw new Error(`Invalid CheckpointRing count ${count}`);
  const entries: ParsedCheckpointSlot[] = [];
  for (let i = 0; i < count; i++) {
    const off = CKPT_RING_HDR + i * ACTIVE_CKPT_SIZE;
    entries.push({
      seq: dv.getUint32(off, true),
      slot: dv.getBigUint64(off + 4, true),
      sealedCount: data[off + 12],
      digits: data.slice(off + 13, off + 13 + MERKLE_DEPTH_4ARY),
    });
  }
  return {
    epoch: dv.getUint32(8, true),
    bump: data[12],
    head: data[13],
    count,
    lastPinSlot: dv.getBigUint64(16, true),
    entries,
  };
}

/**
 * What the first half of a spend (`0x13`) fixed for its second half (`0x14`). A field the spend does not have is `null`:
 * the account holds filler bytes there, for a missing note not even zeros.
 */
export interface ParsedProofStateHeader {
  epoch: number;
  suiteId: number;
  flags: number;
  extFlags: number;
  bump: number;
  expirySlot: bigint;
  pubAmount: bigint;
  relayerFee: bigint;
  payer: string;
  proofHash: Uint8Array;
  nf1: Uint8Array;
  /** The second nullifier of a spend with two inputs. */
  nf2: Uint8Array | null;
  /** The commitment of the change note, and of the note for the payee. */
  cmChg: Uint8Array | null;
  cmBob: Uint8Array | null;
  /** Who gets `pubAmount`: a wallet for SOL, a token account otherwise. */
  recipient: string | null;
  /** Who gets `relayerFee`. */
  feeDest: string | null;
  /** The only payer the spend was signed for. */
  boundRelayer: string | null;
  /** The vault that `pubAmount` and `relayerFee` leave. */
  assetVault: string | null;
  /** `sha256(view tag || self backup)` of the change note's memo. */
  sbHash: Uint8Array | null;
  /** `sha256("CH|" || view tag || memo)` of a channel payment, or `sha256("XW|" || mail)` of a first contact. */
  bobMailHash: Uint8Array | null;
  nonce: bigint;
}

export function parseProofStateHeader(data: Uint8Array): ParsedProofStateHeader {
  if (data.length !== PROOF_STATE_SIZE || !magicMatches(data, MAGIC.PROOF_STATE)) {
    throw new Error("Invalid ProofState account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const [flags, extFlags] = [data[13]!, data[14]!];
  const { HAS_PUB_AMOUNT, HAS_RELAYER_FEE } = SPEND_EXT_FLAGS;
  const bytesAt = (off: number, present: boolean) => (present ? data.slice(off, off + 32) : null);
  const keyAt = (off: number, present: boolean) => (present ? base58Encode(data.subarray(off, off + 32)) : null);
  const has = (mask: number) => (flags & mask) !== 0;
  const hasExt = (mask: number) => (extFlags & mask) !== 0;
  return {
    epoch: dv.getUint32(8, true),
    suiteId: data[12],
    flags,
    extFlags,
    bump: data[15],
    expirySlot: dv.getBigUint64(16, true),
    pubAmount: dv.getBigUint64(24, true),
    relayerFee: dv.getBigUint64(32, true),
    payer: base58Encode(data.subarray(40, 72)),
    proofHash: data.slice(72, 104),
    nf1: data.slice(104, 136),
    nf2: bytesAt(136, data[12] === SUITE_2IN_UNION),
    cmChg: bytesAt(168, has(SPEND_FLAGS.HAS_CHG)),
    cmBob: bytesAt(200, has(SPEND_FLAGS.HAS_BOB)),
    recipient: keyAt(232, hasExt(HAS_PUB_AMOUNT)),
    feeDest: keyAt(264, hasExt(HAS_RELAYER_FEE)),
    boundRelayer: keyAt(296, has(SPEND_FLAGS.BOUND_RELAYER)),
    assetVault: keyAt(328, hasExt(HAS_PUB_AMOUNT | HAS_RELAYER_FEE)),
    sbHash: bytesAt(360, has(SPEND_FLAGS.HAS_SB55)),
    bobMailHash: bytesAt(392, has(SPEND_FLAGS.HAS_BOB_CH55 | SPEND_FLAGS.HAS_BOB_XWING)),
    nonce: dv.getBigUint64(4272, true),
  };
}

export interface ParsedMaspPool {
  epoch: number;
  poolBump: number;
  histBump: number;
  sealedCount: number;
  isFull: boolean;
  nextSeq: number;
  nfCount: number;
  digits: Uint8Array;
  activeBasePos: Uint32Array;
  roots: DigestKb[];
  leafPageCount: number;
  nfPageCount: number;
}

export function parseMaspPool(data: Uint8Array): ParsedMaspPool {
  if (data.length !== MASP_POOL_SIZE || !magicMatches(data, MAGIC.POOL)) {
    throw new Error("Invalid MaspPool account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const nextSeq = dv.getUint32(16, true);
  if (nextSeq > EPOCH_CAPACITY) throw new Error(`MaspPool nextSeq ${nextSeq} exceeds epoch capacity`);
  const nfCount = dv.getUint32(32, true);
  const digits = data.slice(20, 20 + MERKLE_DEPTH_4ARY);
  const activeBasePos = new Uint32Array(ACTIVE_SLOTS);
  for (let i = 0; i < ACTIVE_SLOTS; i++) {
    activeBasePos[i] = dv.getUint32(MASP_ACT_BP_OFF + i * 4, true);
  }
  const roots: DigestKb[] = new Array(FOREST_SUBTREES);
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    const d = digestFromBytes(data.subarray(MASP_ROOTS_OFF + i * 32, MASP_ROOTS_OFF + (i + 1) * 32));
    if (!d) throw new Error(`Non-canonical forest root at slot ${i}`);
    roots[i] = d;
  }
  return {
    epoch: dv.getUint32(8, true),
    poolBump: data[12],
    histBump: data[13],
    sealedCount: data[14],
    isFull: data[15] !== 0,
    nextSeq,
    nfCount,
    digits,
    activeBasePos,
    roots,
    leafPageCount: nextSeq === 0 ? 0 : ((nextSeq - 1) >>> 8) + 1,
    nfPageCount: nfCount === 0 ? 0 : ((nfCount - 1) >>> 8) + 1,
  };
}

export interface ParsedImtShard extends ImtShardSnapshot {
  epoch: number;
  shard: number;
  bump: number;
  /** Nullifiers spent into this shard so far. The first `nextIdx - 1` are in the tree, the rest are `pending`. */
  claimed: number;
  frontier: Uint8Array[];
  /** `roots[f % IMT_RING]` is the root of the tree when it held `f` nullifiers. */
  roots: Uint8Array[];
  /** `log[i % IMT_RING]` is the nullifier that was spent as number `i` (from 0). */
  log: Uint8Array[];
}

export function parseImtShard(data: Uint8Array): ParsedImtShard {
  if (data.length !== IMT_SHARD_SIZE || !magicMatches(data, MAGIC.IMT)) {
    throw new Error("Invalid ImtShard account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const list = (off: number, count: number): Uint8Array[] =>
    Array.from({ length: count }, (_, i) => data.slice(off + i * 32, off + (i + 1) * 32));
  const shard = data[12];
  const nextIdx = dv.getUint32(16, true);
  const claimed = dv.getUint32(20, true);
  const folded = nextIdx - 1;
  const root = data.slice(32, 64);
  const roots = list(IMT_ROOTS_OFF, IMT_RING);
  const log = list(IMT_LOG_OFF, IMT_RING);
  if (
    shard >= IMT_SHARDS ||
    nextIdx < 1 ||
    nextIdx > IMT_MAX_LEAVES_PER_SHARD ||
    claimed < folded ||
    claimed - folded > IMT_RING ||
    !bytesEqual(roots[folded % IMT_RING], root)
  ) {
    throw new Error(`Invalid ImtShard #${shard}: its counters or roots contradict each other`);
  }
  return {
    epoch: dv.getUint32(8, true),
    shard,
    shardId: shard,
    bump: data[13],
    nextIdx,
    claimed,
    root,
    frontier: list(IMT_FRONTIER_OFF, IMT_DEPTH),
    roots,
    log,
    pending: Array.from({ length: claimed - folded }, (_, i) => log[(folded + i) % IMT_RING].slice()),
  };
}

export interface ParsedAssetVault {
  epoch: number;
  assetId: AssetIdKb;
  assetKind: number;
  decimals: number;
  /** Which attempt of `deriveAssetId` this vault uses: 0, unless a colliding mint already had the vault before it. */
  attempt: number;
  vaultBump: number;
  vaBump: number;
  guardEnabled: boolean;
  allowFreezable: boolean;
  vataBump: number;
  mintKey: string;
  tokProgKey: string;
  canonVaultKey: string;
  minDeposit: bigint;
  guardMaxOut: bigint;
  guardMaxSingle: bigint;
  guardWindowSlots: bigint;
  winStart: bigint;
  /** Net outflow recorded for the window that began at `winStart`, as of the vault's last guarded flow. */
  winOut: bigint;
  /** Net inflow recorded for the window that began at `winStart`, as of the vault's last guarded flow. */
  winIn: bigint;
  vaultTvlCap: bigint;
  trackedTvl: bigint;
  depositAttester: string;
}

/** Reads an `AssetVault`. Throws unless its mint, decimals and attempt give its asset id. */
export function parseAssetVault(data: Uint8Array): ParsedAssetVault {
  if (data.length !== ASSET_VAULT_SIZE || !magicMatches(data, MAGIC.VAULT)) {
    throw new Error("Invalid AssetVault account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const assetId: AssetIdKb = [dv.getUint32(12, true), dv.getUint32(16, true)];
  const assetKind = data[20];
  const decimals = data[21];
  const attempt = data[VAULT_ATTEMPT_OFF];
  const mintKey = base58Encode(data.subarray(32, 64));
  if (!assetIdIsOf(assetId, { mintKey, decimals, attempt, assetKind })) {
    throw new Error(`Invalid AssetVault account: mint ${mintKey} with ${decimals} decimals is not the asset it claims to hold`);
  }
  return {
    epoch: dv.getUint32(8, true),
    assetId,
    assetKind,
    decimals,
    attempt,
    vaultBump: data[22],
    vaBump: data[23],
    guardEnabled: data[24] !== 0,
    allowFreezable: data[25] !== 0,
    vataBump: data[26],
    mintKey,
    tokProgKey: base58Encode(data.subarray(64, 96)),
    canonVaultKey: base58Encode(data.subarray(96, 128)),
    minDeposit: dv.getBigUint64(128, true),
    guardMaxOut: dv.getBigUint64(136, true),
    guardMaxSingle: dv.getBigUint64(144, true),
    guardWindowSlots: dv.getBigUint64(152, true),
    winStart: dv.getBigUint64(160, true),
    winOut: dv.getBigUint64(168, true),
    winIn: dv.getBigUint64(176, true),
    vaultTvlCap: dv.getBigUint64(192, true),
    trackedTvl: dv.getBigUint64(200, true),
    depositAttester: base58Encode(data.subarray(208, 240)),
  };
}

/** @internal Whether these vault fields give `assetId`, and native SOL and tokens are not mixed up. */
export function assetIdIsOf(
  assetId: AssetIdKb,
  vault: Pick<ParsedAssetVault, "mintKey" | "decimals" | "attempt" | "assetKind">,
): boolean {
  if ((vault.assetKind === ASSET_KIND.NATIVE_SOL) !== (vault.mintKey === SYSTEM_PROGRAM_ID)) return false;
  try {
    const own = deriveAssetId(vault.mintKey, vault.decimals, vault.attempt);
    return own[0] === assetId[0] && own[1] === assetId[1];
  } catch {
    return false;
  }
}

/**
 * Why notes of `asset` cannot be taken for that token in `epoch`, or `null` when they can.
 *
 * A note names its token by a 62-bit hash, short enough that somebody with a lot of hardware can make a worthless mint
 * with the same id. The program keeps one vault per id and epoch, and the vault stores the full mint, so only the vault
 * tells which of the two the notes hold.
 */
export function assetMintProblem(
  vaults: readonly ParsedAssetVault[] | undefined,
  epoch: number,
  asset: AssetRef,
): string | null {
  const { mint, decimals, attempt = 0 } = asset;
  if (!vaults) {
    return `Token ${mint} is not confirmed: pass its on-chain AssetVault (readAssetVaults), because an asset id alone does not identify a mint`;
  }
  let assetId: AssetIdKb;
  try {
    assetId = deriveAssetId(mint, decimals, attempt);
  } catch (err) {
    return `Token ${mint} is not confirmed: ${err instanceof Error ? err.message : "its decimals are not valid"}`;
  }
  const vault = vaults.find(
    (v) => v.epoch === epoch && v.assetId[0] === assetId[0] && v.assetId[1] === assetId[1] && assetIdIsOf(assetId, v),
  );
  if (!vault) return `Token ${mint} with ${decimals} decimals is not confirmed: no AssetVault for it was found in epoch ${epoch}`;
  if (vault.mintKey === mint && vault.decimals === decimals && vault.attempt === attempt) return null;
  return `This is a different token: the on-chain AssetVault behind this asset id holds mint ${vault.mintKey}, not ${mint}`;
}

/** The attempts an `AssetRef` can mean: its own, or every one when it names none. */
function assetAttempts(asset: AssetRef): number[] {
  if (asset.attempt !== undefined) return [asset.attempt];
  return asset.mint === SYSTEM_PROGRAM_ID ? [0] : Array.from({ length: MAX_ASSET_ID_ATTEMPT + 1 }, (_, i) => i);
}

/** @internal Addresses of the vaults that can belong to `assets`. */
export function assetVaultAddresses(programId: string, epoch: number, assets: readonly AssetRef[]): string[] {
  return [
    ...new Set(
      assets.flatMap((a) =>
        assetAttempts(a).map((i) => assetVaultPda(programId, epoch, deriveAssetId(a.mint, a.decimals, i)).address),
      ),
    ),
  ];
}

/** @internal The vaults among `accounts`; anything that is missing, not the program's or not a vault is left out. */
export function parseAssetVaultAccounts(
  accounts: ReadonlyArray<{ data: Uint8Array; owner?: string } | null>,
  programId: string,
): ParsedAssetVault[] {
  return accounts.flatMap((acc) => {
    if (!acc || acc.owner !== programId) return [];
    try {
      return [parseAssetVault(acc.data)];
    } catch {
      return [];
    }
  });
}

/**
 * Reads the vaults of `assets`, for `assetMintProblem` and the verifiers. An asset without an `attempt` is looked up under
 * every attempt. Ids without a vault are left out. Ask for a fixed list of tokens, not for the ones a wallet holds: the RPC
 * sees which vaults are read.
 */
export async function readAssetVaults(
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo" | "getMultipleAccountsRich">,
  opts: { assets: readonly AssetRef[]; programId?: string; epoch?: number; commitment?: string },
): Promise<ParsedAssetVault[]> {
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const addresses = assetVaultAddresses(programId, opts.epoch ?? 0, opts.assets);
  return parseAssetVaultAccounts(await readAccounts(rpc, addresses, opts.commitment), programId);
}

async function readAccounts(
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo" | "getMultipleAccountsRich">,
  addresses: readonly string[],
  commitment: string | undefined,
): Promise<Array<{ data: Uint8Array; owner?: string } | null>> {
  const accounts: Array<{ data: Uint8Array; owner?: string } | null> = [];
  if (typeof rpc.getMultipleAccountsRich === "function") {
    for (let i = 0; i < addresses.length; i += 100) {
      accounts.push(...(await rpc.getMultipleAccountsRich(addresses.slice(i, i + 100), commitment)));
    }
  } else {
    for (let i = 0; i < addresses.length; i += 20) {
      accounts.push(...(await Promise.all(addresses.slice(i, i + 20).map((a) => rpc.getAccountInfo(a, commitment)))));
    }
  }
  if (accounts.length !== addresses.length) throw new Error("The RPC did not answer for every account. Try again.");
  return accounts;
}

/** Where a token's vault is, or where it goes when the token is not registered yet. */
export interface FoundAsset {
  /** The token with its attempt: pass it to `ixDepositMasp` and `ixRegisterAssetVault`. */
  asset: Required<AssetRef>;
  assetId: AssetIdKb;
  /** The token's vault, or `null` when `ixRegisterAssetVault` has to create it first. */
  vault: ParsedAssetVault | null;
}

/**
 * Finds the vault of a token before a deposit or a registration. It is the one of attempt 0, unless a colliding mint has
 * that vault: then the next attempt that is the token's own or still free. A wrong answer from the RPC cannot move funds to
 * another token: the program derives the asset id from the mint account itself and rejects any other vault.
 */
export async function findAsset(
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo" | "getMultipleAccountsRich">,
  opts: { mint: string; decimals: number; programId?: string; epoch?: number; commitment?: string },
): Promise<FoundAsset> {
  const { mint, decimals } = opts;
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts.epoch ?? 0;
  const attempts = assetAttempts({ mint, decimals });
  const addresses = attempts.map((i) => assetVaultPda(programId, epoch, deriveAssetId(mint, decimals, i)).address);
  const accounts = await readAccounts(rpc, addresses, opts.commitment);
  for (const attempt of attempts) {
    const found = { asset: { mint, decimals, attempt }, assetId: deriveAssetId(mint, decimals, attempt) };
    const acc = accounts[attempt];
    if (isNotCreated(acc)) return { ...found, vault: null };
    if (acc.owner !== programId) throw new Error(`The vault address of token ${mint} is not an Audren account on this RPC`);
    const vault = parseAssetVault(acc.data);
    if (vault.epoch !== epoch || !assetIdIsOf(found.assetId, vault)) {
      throw new Error(`The RPC returned the vault of another asset for token ${mint}`);
    }
    if (vault.mintKey === mint) return { ...found, vault };
  }
  throw new Error(`Token ${mint} cannot be registered: other mints already hold all ${attempts.length} of its asset ids`);
}

/**
 * A receiving directory entry as its account has it. Its keys are NOT verified: only the signature of the Solana wallet
 * (`verifyDirectoryEntry`) or an `aud1…` address shows whose they are. To pay somebody, use `lookupReceivingKeys`.
 */
export interface ParsedStealthDir {
  owner: string;
  /** Switched off for good by its owner. The keys and the signature are then all zero. */
  revoked: boolean;
  ownerPk: DigestKb;
  bump: number;
  /** Ed25519 signature of `owner` over `directoryText`. */
  signature: Uint8Array; // 64 B
  xwingPk: Uint8Array;
}

export function parseStealthDir(data: Uint8Array): ParsedStealthDir {
  if (data.length !== STEALTH_DIR_SIZE || !magicMatches(data, MAGIC.DIR)) {
    throw new Error("Invalid StealthDir account");
  }
  const state = data[72];
  if (state !== KEM_MODE_XWING && state !== DIR_REVOKED) throw new Error(`Unknown StealthDir state ${state}`);
  const ownerPk = digestFromBytes(data.subarray(40, 72));
  if (!ownerPk) throw new Error("Non-canonical ownerPk in StealthDir");
  return {
    owner: base58Encode(data.subarray(8, 40)),
    revoked: state === DIR_REVOKED,
    ownerPk,
    bump: data[73],
    signature: data.slice(STEALTH_DIR_SIG_OFF, STEALTH_DIR_SIG_OFF + 64),
    xwingPk: data.slice(STEALTH_DIR_HDR, STEALTH_DIR_HDR + XWING_PK_LEN),
  };
}

export interface ParsedCardAccount {
  tombstone: false;
  cardId: Uint8Array;
  wotsRoot: Uint8Array;
  assetKind: number;
  decimals: number;
  cardBump: number;
  nextTap: number;
  mintKey: string;
  tokProgKey: string;
  recoveryRoot: Uint8Array;
  reclaimDest: string;
  inactivitySlots: bigint;
  reclaimAfterSlot: bigint;
  cardAtaKey: string;
  configHash: Uint8Array;
  /** The Card's number, encrypted for its owner (`openCardHint`). */
  hint: Uint8Array;
}

/**
 * `tombstone` stands for a closed Card: a payment or swap with `CARD_FLAGS.CLOSE_CARD` emptied it, or it was reclaimed with
 * the recovery key or after its inactivity period. The account no longer says whose it was, which taps were used or what they
 * paid.
 */
export type ParsedCardState = { tombstone: true } | ParsedCardAccount;

export function parseCardState(data: Uint8Array): ParsedCardState {
  if (data.length === CARD_TOMBSTONE_SIZE && magicMatches(data, MAGIC.CARD_CLOSED)) {
    return { tombstone: true };
  }
  if (data.length !== CARD_ACCOUNT_SIZE || !magicMatches(data, MAGIC.CARD)) {
    throw new Error("Invalid CardAccount");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return {
    tombstone: false,
    cardId: data.slice(8, 40),
    wotsRoot: data.slice(40, 72),
    assetKind: data[72],
    decimals: data[73],
    cardBump: data[74],
    nextTap: dv.getUint16(76, true),
    mintKey: base58Encode(data.subarray(80, 112)),
    tokProgKey: base58Encode(data.subarray(112, 144)),
    recoveryRoot: data.slice(144, 176),
    reclaimDest: base58Encode(data.subarray(176, 208)),
    inactivitySlots: dv.getBigUint64(208, true),
    reclaimAfterSlot: dv.getBigUint64(216, true),
    cardAtaKey: base58Encode(data.subarray(224, 256)),
    configHash: data.slice(256, 288),
    hint: data.slice(288, 288 + CARD_HINT_LEN),
  };
}

export interface ParsedDefiTicket {
  epoch: number;
  ticketBump: number;
  escrowBump: number;
  refundLeftover: boolean;
  nRouter: number;
  swapInAmount: bigint;
  minOut: bigint;
  expirySlot: bigint;
  fundedDelta: bigint;
  nf1: Uint8Array;
  srcVault: string;
  dstVault: string;
  escrowSrcAta: string;
  escrowDstAta: string;
  routerProg: string;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  /** `EphemeralDefiBundle.defiNonce` of the swap. The spend key and this give every other secret of it. */
  defiNonce: Uint8Array; // 12 B
  escrowSalt: Uint8Array;
  /** Hash of the key that cancels this swap (`AudrenWallet.ticketCancelKey`). */
  cancelHash: Uint8Array;
}

export function parseDefiTicket(data: Uint8Array): ParsedDefiTicket {
  if (data.length !== DEFI_TICKET_SIZE || !magicMatches(data, MAGIC.TKT)) {
    throw new Error("Invalid DefiTicket account");
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return {
    epoch: dv.getUint32(8, true),
    ticketBump: data[12],
    escrowBump: data[13],
    refundLeftover: data[14] !== 0,
    nRouter: data[15],
    swapInAmount: dv.getBigUint64(16, true),
    minOut: dv.getBigUint64(24, true),
    expirySlot: dv.getBigUint64(32, true),
    nf1: data.slice(56, 88),
    srcVault: base58Encode(data.subarray(88, 120)),
    dstVault: base58Encode(data.subarray(120, 152)),
    routerProg: base58Encode(data.subarray(152, 184)),
    routerIxHash: data.slice(184, 216),
    routerAccsHash: data.slice(216, 248),
    defiNonce: data.slice(344, 356),
    fundedDelta: dv.getBigUint64(394, true),
    escrowSrcAta: base58Encode(data.subarray(402, 434)),
    escrowDstAta: base58Encode(data.subarray(434, 466)),
    escrowSalt: data.slice(DEFI_TICKET_SALT_OFF, DEFI_TICKET_SALT_OFF + 32),
    cancelHash: data.slice(DEFI_TICKET_CANCEL_HASH_OFF, DEFI_TICKET_CANCEL_HASH_OFF + 32),
  };
}

export interface CompactMemoEntry {
  globalPos: number;
  flags: number;
  viewTag: Uint8Array; // 3 B
  payload: Uint8Array; // 55 B
}

export interface CiphertextMailEntry {
  globalPos: number;
  kemMode: number;
  viewTag: Uint8Array; // 3 B
  mail: Uint8Array; // 1,166 B
}

export interface GmaRpcAccountReader {
  getAccountInfo(
    pubkey: string,
    commitment?: string,
  ): Promise<{ data: Uint8Array; owner: string; lamports?: bigint } | null>;
  getMultipleAccounts?(pubkeys: string[], commitment?: string): Promise<Array<Uint8Array | null>>;
  getMultipleAccountsRich?(
    pubkeys: string[],
    commitment?: string,
  ): Promise<Array<{ data: Uint8Array; owner: string; lamports?: bigint } | null>>;
  /** Same read plus the slot the answer describes; lets a caller say "not on chain as of slot S". */
  getMultipleAccountsWithContext?(
    pubkeys: string[],
    commitment?: string,
    opts?: { minContextSlot?: number },
  ): Promise<{ slot: number; accounts: Array<{ data: Uint8Array; owner: string; lamports?: bigint } | null> }>;
}

/**
 * Most ledger pages one sync derives and fetches (leaf + nullifier + memo + ciphertext). The page
 * counts come from RPC-supplied account bytes, and every page costs a PDA derivation and a fetch
 * BEFORE any of it can be verified, so the budget is fixed up front. A pool where every note carries
 * a memo and is later spent uses about four pages per 256 notes, so 32,768 pages cover roughly two
 * million notes; raise `maxPages` explicitly for a larger pool.
 */
export const DEFAULT_MAX_SYNC_PAGES = 32_768;

/** @internal Refuses a pool whose page counts exceed what one sync may read. */
export function assertSyncPageBudget(pool: ParsedMaspPool, config: ParsedPoolConfig, maxPages?: number): void {
  const budget = maxPages ?? DEFAULT_MAX_SYNC_PAGES;
  const total = pool.leafPageCount + pool.nfPageCount + (config.activeMemoPage + 1) + (config.activeCtPage + 1);
  if (total > budget) {
    throw new Error(
      `Ledger spans ${total} pages, above this sync's budget of ${budget}. Pass a higher maxPages to sync a pool this large.`,
    );
  }
}

/**
 * High-water marks of one epoch's ledger, as returned by `AudrenLedgerState.floors()` after a verified
 * sync. Persist them and pass them to the next sync: a source that serves an older view of the SAME
 * epoch is refused. Floors recorded for another epoch do not apply (a new epoch starts from zero).
 */
export interface LedgerFloors {
  epoch: number;
  minNextSeq: number;
  minNfCount: number;
  /** `PoolConfig.activeMemoPage` / `activeCtPage` only grow; an older config would hide every later memo or mail page. */
  minActiveMemoPage: number;
  minActiveCtPage: number;
}

export type LedgerFloorCounter = "nextSeq" | "nfCount" | "activeMemoPage" | "activeCtPage";

/**
 * A ledger snapshot is behind a high-water mark the caller persisted (`LedgerFloors`).
 * The source served an older view of the pool; nothing was accepted from it.
 */
export class StaleLedgerSnapshotError extends Error {
  readonly counter: LedgerFloorCounter;
  readonly seen: number;
  readonly floor: number;

  constructor(counter: LedgerFloorCounter, seen: number, floor: number) {
    const where = counter === "nextSeq" || counter === "nfCount" ? "MaspPool" : "PoolConfig";
    super(`Stale ledger snapshot: ${where}.${counter} ${seen} is behind the last value this wallet saw (${floor}).`);
    this.name = "StaleLedgerSnapshotError";
    this.counter = counter;
    this.seen = seen;
    this.floor = floor;
  }
}

function assertLedgerNotBehind(pool: ParsedMaspPool, config: ParsedPoolConfig | null, floors: LedgerFloors | undefined): void {
  if (!floors || floors.epoch !== pool.epoch) return;
  const check = (counter: LedgerFloorCounter, seen: number, floor: number): void => {
    if (!Number.isSafeInteger(floor) || floor < 0) throw new RangeError(`floors: ${counter} floor must be a non-negative integer`);
    if (seen < floor) throw new StaleLedgerSnapshotError(counter, seen, floor);
  };
  check("nextSeq", pool.nextSeq, floors.minNextSeq);
  check("nfCount", pool.nfCount, floors.minNfCount);
  if (config) {
    check("activeMemoPage", config.activeMemoPage, floors.minActiveMemoPage);
    check("activeCtPage", config.activeCtPage, floors.minActiveCtPage);
  }
}

/**
 * A sync reads the `MaspPool` and `PoolConfig` first and the pages after, and anyone can append to the shared pool in
 * between. Ledger pages only grow, so the entries past what that header counts are simply later ones: this returns the
 * last page without them, which is the page as it was when the header was read. Everything the header covers is still
 * verified in full. A page that is malformed or behind the header is returned as it is, for verification to reject.
 */
function pageAsOfHeader(
  kind: LedgerPageKind,
  pageId: number,
  page: Uint8Array,
  pool: ParsedMaspPool,
  config: ParsedPoolConfig,
): Uint8Array {
  const dv = new DataView(page.buffer, page.byteOffset, page.byteLength);
  const [size, countOff, cap, total] = {
    leaf: [LEAF_PAGE_SIZE, 16, LEAF_PAGE_CAP, pool.nextSeq],
    nf: [NF_PAGE_SIZE, 16, NF_PAGE_CAP, pool.nfCount],
    memo: [COMPACT_MEMO_PAGE_SIZE, 16, COMPACT_MEMO_CAP, config.authMemoCount],
    ct: [CT_PAGE_SIZE, 18, CT_PAGE_CAP, config.authCtCount],
  }[kind];
  if (page.length !== size) return page;
  const expected = total - pageId * cap;
  if (dv.getUint16(countOff, true) <= expected) return page;
  const copy = new Uint8Array(page);
  const out = new DataView(copy.buffer);
  out.setUint16(countOff, expected, true);
  if (kind === "ct") out.setUint16(16, CT_PAGE_HDR + expected * CT_REC_TOTAL, true);
  return copy;
}

export type LedgerPageKind = "leaf" | "nf" | "memo" | "ct";

export interface CachedVerifiedLedgerPage {
  data: Uint8Array;
  startHead?: Uint8Array;
  endHead?: Uint8Array;
}

interface InternalCachedPage {
  data: Uint8Array;
  byteLength: number;
  startHead?: Uint8Array;
  endHead?: Uint8Array;
}

const DEFAULT_PAGE_CACHE_MAX_BYTES = 64 * 1024 * 1024; // 64 MiB
const DEFAULT_PAGE_CACHE_MAX_PAGES = 4_096;

/**
 * Bounded session-only in-memory cache of cryptographically verified, owner-authenticated completed ledger pages.
 * Stores private immutable copies so external buffers can never mutate cached pages, enforces both page-count
 * and byte budgets, and supports epoch-scoped eviction on verification mismatch or `resetLedgerFloor`.
 */
export class VerifiedLedgerPageCache {
  private readonly maxBytes: number;
  private readonly maxPages: number;
  private readonly entries = new Map<string, InternalCachedPage>();
  private totalBytes = 0;

  constructor(opts?: { maxBytes?: number; maxPages?: number }) {
    this.maxBytes = Math.max(1024, opts?.maxBytes ?? DEFAULT_PAGE_CACHE_MAX_BYTES);
    this.maxPages = Math.max(1, opts?.maxPages ?? DEFAULT_PAGE_CACHE_MAX_PAGES);
  }

  private static key(scope: string, programId: string, epoch: number, kind: LedgerPageKind, pageId: number): string {
    return `${scope}|${programId}|${epoch}|${kind}|${pageId}`;
  }

  get(
    scope: string,
    programId: string,
    epoch: number,
    kind: LedgerPageKind,
    pageId: number,
  ): CachedVerifiedLedgerPage | null {
    const k = VerifiedLedgerPageCache.key(scope, programId, epoch, kind, pageId);
    const hit = this.entries.get(k);
    if (!hit) return null;
    // Refresh LRU order.
    this.entries.delete(k);
    this.entries.set(k, hit);
    return {
      data: hit.data.slice(),
      ...(hit.startHead ? { startHead: hit.startHead.slice() } : {}),
      ...(hit.endHead ? { endHead: hit.endHead.slice() } : {}),
    };
  }

  set(
    scope: string,
    programId: string,
    epoch: number,
    kind: LedgerPageKind,
    pageId: number,
    data: Uint8Array,
    heads?: { startHead: Uint8Array; endHead: Uint8Array },
  ): void {
    const copy = new Uint8Array(data.byteLength);
    copy.set(data);
    const bytes = copy.byteLength + (heads ? 64 : 0);
    if (bytes > this.maxBytes) return;
    const k = VerifiedLedgerPageCache.key(scope, programId, epoch, kind, pageId);
    const prev = this.entries.get(k);
    if (prev) {
      this.totalBytes -= prev.byteLength;
      this.entries.delete(k);
    }
    while (this.entries.size >= this.maxPages || this.totalBytes + bytes > this.maxBytes) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey)!;
      this.totalBytes -= oldest.byteLength;
      this.entries.delete(oldestKey);
    }
    this.entries.set(k, {
      data: copy,
      byteLength: bytes,
      ...(heads ? { startHead: heads.startHead.slice(), endHead: heads.endHead.slice() } : {}),
    });
    this.totalBytes += bytes;
  }

  evictEpoch(scope: string, programId: string, epoch: number): void {
    const prefix = `${scope}|${programId}|${epoch}|`;
    for (const [k, v] of Array.from(this.entries.entries())) {
      if (k.startsWith(prefix)) {
        this.totalBytes -= v.byteLength;
        this.entries.delete(k);
      }
    }
  }

  clear(): void {
    this.entries.clear();
    this.totalBytes = 0;
  }

  stats(): { pages: number; bytes: number; maxPages: number; maxBytes: number } {
    return {
      pages: this.entries.size,
      bytes: this.totalBytes,
      maxPages: this.maxPages,
      maxBytes: this.maxBytes,
    };
  }
}

/** What one attempt of a ledger sync started from and reused, so a failure can be told from a pool that moved. */
interface LedgerSyncAttempt {
  poolData: Uint8Array | null;
  cfgData: Uint8Array | null;
  /** Read and fill the session page cache. */
  useSessionCache: boolean;
  /** Reuse pages kept from earlier syncs or attempts. */
  reuse: boolean;
  /** Completed pages read by earlier attempts of this sync, not verified yet. */
  fetched: Map<string, Uint8Array>;
  reusedPages: boolean;
  /** An RPC call failed, which says nothing about the pages. */
  readFailed: boolean;
}

const defaultLedgerPageCache = new VerifiedLedgerPageCache();
const rpcScopeIds = new WeakMap<object, string>();
let nextRpcScopeId = 1;

function resolveRpcCacheScope(rpc: GmaRpcAccountReader): string {
  const obj = rpc as unknown as object;
  let id = rpcScopeIds.get(obj);
  if (!id) {
    id = `rpc-${nextRpcScopeId++}`;
    rpcScopeIds.set(obj, id);
  }
  return id;
}

/** Clears the session-only authenticated completed-page cache (call on `resetLedgerFloor`, wallet lock, or cluster/epoch reset). */
export function clearVerifiedLedgerPageCache(): void {
  defaultLedgerPageCache.clear();
}

/** Returns diagnostic counters for the session-only authenticated completed-page cache. */
export function getVerifiedLedgerPageCacheStats(): { pages: number; bytes: number; maxPages: number; maxBytes: number } {
  return defaultLedgerPageCache.stats();
}

export class AudrenLedgerState {
  readonly epoch: number;
  readonly pool: ParsedMaspPool;
  readonly config: ParsedPoolConfig;
  readonly checkpointRing: ParsedCheckpointRing | null;
  readonly forest: RedundantForestClient;
  readonly imt: ImtClient;
  readonly leaves: DigestKb[];
  readonly spentNullifiers: Uint8Array[];
  readonly memos: CompactMemoEntry[];
  readonly mails: CiphertextMailEntry[];

  private constructor(
    epoch: number,
    pool: ParsedMaspPool,
    config: ParsedPoolConfig,
    checkpointRing: ParsedCheckpointRing | null,
    forest: RedundantForestClient,
    imt: ImtClient,
    leaves: DigestKb[],
    spentNullifiers: Uint8Array[],
    memos: CompactMemoEntry[],
    mails: CiphertextMailEntry[],
  ) {
    this.epoch = epoch;
    this.pool = pool;
    this.config = config;
    this.checkpointRing = checkpointRing;
    this.forest = forest;
    this.imt = imt;
    this.leaves = leaves;
    this.spentNullifiers = spentNullifiers;
    this.memos = memos;
    this.mails = mails;
  }

  /** Reconstruct & cryptographically verify full epoch ledger (forest, spent notes, memos and X-Wing mails) purely from raw `gMA` account bytes. */
  static fromGmaVerified(params: {
    programId?: string;
    poolData: Uint8Array;
    cfgData: Uint8Array;
    ckptData?: Uint8Array | null;
    leafPages: readonly Uint8Array[];
    nfPages?: readonly Uint8Array[];
    memoPages: readonly (Uint8Array | null)[];
    ctPages: readonly (Uint8Array | null)[];
    imtShardAccounts?: ReadonlyArray<{ shardId: number; data: Uint8Array }>;
    /** High-water marks persisted from an earlier verified sync; a snapshot behind any of them is rejected as stale. */
    floors?: LedgerFloors;
    /** Optional session-verified page boundary heads supplied exclusively by `VerifiedLedgerPageCache`. */
    verifiedBoundaryHeads?: {
      memo?: ReadonlyMap<number, { startHead: Uint8Array; endHead: Uint8Array }>;
      ct?: ReadonlyMap<number, { startHead: Uint8Array; endHead: Uint8Array }>;
    };
    /** Optional output collector populated with verified completed-page boundary heads after full chain verification passes. */
    outBoundaryHeads?: {
      memo: Map<number, { startHead: Uint8Array; endHead: Uint8Array }>;
      ct: Map<number, { startHead: Uint8Array; endHead: Uint8Array }>;
    };
  }): AudrenLedgerState {
    const pid = params.programId ?? DEFAULT_PROGRAM_ID;
    const pidBytes = pubkeyBytes(pid);
    const pool = parseMaspPool(params.poolData);
    const config = parsePoolConfig(params.cfgData);
    assertLedgerNotBehind(pool, config, params.floors);
    const checkpointRing = params.ckptData ? parseCheckpointRing(params.ckptData) : null;
    if (pool.epoch !== config.epoch) {
      throw new Error(`Epoch mismatch between MaspPool (${pool.epoch}) and PoolConfig (${config.epoch})`);
    }
    if (checkpointRing && checkpointRing.epoch !== pool.epoch) {
      throw new Error(`Epoch mismatch between MaspPool (${pool.epoch}) and CheckpointRing (${checkpointRing.epoch})`);
    }
    const epoch = pool.epoch;
    if (params.leafPages.length !== pool.leafPageCount) {
      throw new Error(`Incomplete LeafPage sequence: got ${params.leafPages.length}, expected ${pool.leafPageCount}`);
    }

    const leaves: DigestKb[] = [];
    for (let pidIdx = 0; pidIdx < params.leafPages.length; pidIdx++) {
      const d = params.leafPages[pidIdx];
      if (d.length !== LEAF_PAGE_SIZE || !magicMatches(d, MAGIC.LEAF)) {
        throw new Error(`Invalid LeafPage #${pidIdx}`);
      }
      const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
      if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pidIdx) {
        throw new Error(`LeafPage #${pidIdx} epoch/id mismatch`);
      }
      const count = dv.getUint16(16, true);
      if (count > LEAF_PAGE_CAP) throw new Error(`Invalid LeafPage #${pidIdx} count ${count}`);
      if (pidIdx + 1 < params.leafPages.length && count !== LEAF_PAGE_CAP) {
        throw new Error(`Non-full interior LeafPage #${pidIdx}`);
      }
      for (let s = 0; s < count; s++) {
        const cm = digestFromBytes(d.subarray(LEAF_PAGE_HDR + s * 32, LEAF_PAGE_HDR + (s + 1) * 32));
        if (!cm) throw new Error(`Non-canonical commitment at LeafPage #${pidIdx} slot ${s}`);
        leaves.push(cm);
      }
    }
    if (leaves.length !== pool.nextSeq) {
      throw new Error(`Leaf count (${leaves.length}) != MaspPool.nextSeq (${pool.nextSeq})`);
    }

    const forest = RedundantForestClient.fromLeafCommitments(leaves);
    if (
      forest.nextSeq !== pool.nextSeq ||
      forest.sealedCount !== pool.sealedCount ||
      !bytesEqual(forest.digits, pool.digits)
    ) {
      throw new Error("Reconstructed RedundantForest state mismatch against MaspPool");
    }
    for (let i = 0; i < ACTIVE_SLOTS; i++) {
      if (forest.activeBasePos[i] !== pool.activeBasePos[i]) {
        throw new Error(`Reconstructed RedundantForest activeBasePos[${i}] mismatch`);
      }
    }
    for (let i = 0; i < FOREST_SUBTREES; i++) {
      if (!digestEqual(forest.roots[i], pool.roots[i])) {
        throw new Error(`Reconstructed RedundantForest root[${i}] mismatch`);
      }
    }

    if (params.memoPages.length !== config.activeMemoPage + 1) {
      throw new Error(
        `Incomplete CompactMemoPage sequence: got ${params.memoPages.length}, expected ${config.activeMemoPage + 1}`,
      );
    }
    const memos: CompactMemoEntry[] = [];
    const computedMemoHeads = new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>();
    let memoChainHead: Uint8Array = new Uint8Array(32);
    let memoCacheContiguous = true;
    for (let pageId = 0; pageId < params.memoPages.length; pageId++) {
      const d = params.memoPages[pageId];
      if (!d || (d.length === 0 && pageId === config.activeMemoPage)) {
        if (pageId === config.activeMemoPage) continue;
        throw new Error(`Missing historical CompactMemoPage #${pageId}`);
      }
      if (d.length !== COMPACT_MEMO_PAGE_SIZE || !magicMatches(d, MAGIC.CMP)) {
        throw new Error(`Invalid CompactMemoPage #${pageId}`);
      }
      const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
      if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pageId) {
        throw new Error(`CompactMemoPage #${pageId} epoch/id mismatch`);
      }
      const count = dv.getUint16(16, true);
      if (count > COMPACT_MEMO_CAP) throw new Error(`Invalid CompactMemoPage #${pageId} count ${count}`);
      if (pageId < config.activeMemoPage && count !== COMPACT_MEMO_CAP) {
        throw new Error(`Non-full interior CompactMemoPage #${pageId}`);
      }
      if (pageId === config.activeMemoPage && count === COMPACT_MEMO_CAP) {
        throw new Error(`Active CompactMemoPage #${pageId} is full: PoolConfig is older than its pages (inconsistent snapshot)`);
      }
      const baseOrd = pageId * COMPACT_MEMO_CAP;
      const isFullPage = pageId < config.activeMemoPage;
      const cachedHead =
        isFullPage && memoCacheContiguous
          ? params.verifiedBoundaryHeads?.memo?.get(pageId)
          : undefined;
      const useCachedPageHead = Boolean(cachedHead && bytesEqual(cachedHead.startHead, memoChainHead));
      const pageStartHead = isFullPage ? memoChainHead.slice() : null;

      for (let i = 0; i < count; i++) {
        const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
        if (d[off] !== 0) {
          throw new Error(`Invalid CompactMemoPage #${pageId} entry ${i}: non-zero tree_idx`);
        }
        const globalPos = dv.getUint32(off + 1, true);
        if (globalPos >= pool.nextSeq) {
          throw new Error(`CompactMemoPage #${pageId} entry points past MaspPool.nextSeq (inconsistent snapshot)`);
        }
        const flags = d[off + 5];
        if (flags > MEMO_FLAG.CONTACT_CH) {
          throw new Error(`Invalid CompactMemoPage #${pageId} entry ${i}: unknown flags ${flags}`);
        }
        if (!useCachedPageHead) {
          memoChainHead = computeHistoryChainStep(
            DOM_MEMO_CHAIN,
            pidBytes,
            epoch,
            baseOrd + i,
            memoChainHead,
            d.subarray(off, off + COMPACT_MEMO_ENTRY),
          );
        }
        memos.push({
          globalPos,
          flags,
          viewTag: d.slice(off + 6, off + 6 + VIEW_TAG_LEN),
          payload: d.slice(off + 9, off + 9 + SELF_BACKUP_LEN),
        });
      }
      if (useCachedPageHead && cachedHead) {
        memoChainHead = cachedHead.endHead.slice();
        computedMemoHeads.set(pageId, { startHead: cachedHead.startHead.slice(), endHead: cachedHead.endHead.slice() });
      } else {
        memoCacheContiguous = false;
        if (pageStartHead) {
          computedMemoHeads.set(pageId, { startHead: pageStartHead, endHead: memoChainHead.slice() });
        }
      }
    }
    if (config.authMemoCount !== memos.length) {
      throw new Error(`PoolConfig counts ${config.authMemoCount} memos, but the pages hold ${memos.length}`);
    }
    if (!bytesEqual(memoChainHead, config.memoChainHead)) {
      throw new Error("CompactMemoPage rolling SHA-256 history mismatch against PoolConfig.memoChainHead");
    }

    if (params.ctPages.length !== config.activeCtPage + 1) {
      throw new Error(
        `Incomplete CiphertextPage sequence: got ${params.ctPages.length}, expected ${config.activeCtPage + 1}`,
      );
    }
    const mails: CiphertextMailEntry[] = [];
    const computedCtHeads = new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>();
    let ctChainHead: Uint8Array = new Uint8Array(32);
    let ctCacheContiguous = true;
    for (let pageId = 0; pageId < params.ctPages.length; pageId++) {
      const d = params.ctPages[pageId];
      if (!d || (d.length === 0 && pageId === config.activeCtPage)) {
        if (pageId === config.activeCtPage) continue;
        throw new Error(`Missing historical CiphertextPage #${pageId}`);
      }
      if (d.length !== CT_PAGE_SIZE || !magicMatches(d, MAGIC.CTP)) {
        throw new Error(`Invalid CiphertextPage #${pageId}`);
      }
      const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
      if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pageId) {
        throw new Error(`CiphertextPage #${pageId} epoch/id mismatch`);
      }
      const writeOff = dv.getUint16(16, true);
      const count = dv.getUint16(18, true);
      if (count > CT_PAGE_CAP || writeOff !== CT_PAGE_HDR + count * CT_REC_TOTAL) {
        throw new Error(`Invalid CiphertextPage #${pageId} cursor`);
      }
      if (pageId < config.activeCtPage && count !== CT_PAGE_CAP) {
        throw new Error(`Non-full interior CiphertextPage #${pageId}`);
      }
      if (pageId === config.activeCtPage && count === CT_PAGE_CAP) {
        throw new Error(`Active CiphertextPage #${pageId} is full: PoolConfig is older than its pages (inconsistent snapshot)`);
      }
      const baseOrd = pageId * CT_PAGE_CAP;
      const isFullPage = pageId < config.activeCtPage;
      const cachedHead =
        isFullPage && ctCacheContiguous
          ? params.verifiedBoundaryHeads?.ct?.get(pageId)
          : undefined;
      const useCachedPageHead = Boolean(cachedHead && bytesEqual(cachedHead.startHead, ctChainHead));
      const pageStartHead = isFullPage ? ctChainHead.slice() : null;

      for (let i = 0; i < count; i++) {
        const off = CT_PAGE_HDR + i * CT_REC_TOTAL;
        const recLen = dv.getUint16(off, true);
        const treeIdx = d[off + 2];
        const kemMode = d[off + 3];
        const globalPos = dv.getUint32(off + 4, true);
        const viewTag = d.slice(off + 8, off + 8 + VIEW_TAG_LEN);
        const padByte = d[off + 11];
        if (treeIdx !== 0 || kemMode !== KEM_MODE_XWING || recLen !== STEALTH_XWING_MAIL_LEN || padByte !== 0) {
          throw new Error(`Invalid CiphertextPage #${pageId} record`);
        }
        if (globalPos >= pool.nextSeq) {
          throw new Error(`CiphertextPage #${pageId} record points past MaspPool.nextSeq (inconsistent snapshot)`);
        }
        const embeddedVt = d.subarray(
          off + CT_REC_HDR + XWING_CT_LEN,
          off + CT_REC_HDR + XWING_CT_LEN + VIEW_TAG_LEN,
        );
        if (!bytesEqual(viewTag, embeddedVt)) {
          throw new Error(`Invalid CiphertextPage #${pageId} record: viewTag mismatch`);
        }
        if (!useCachedPageHead) {
          ctChainHead = computeHistoryChainStep(
            DOM_MAIL_CHAIN,
            pidBytes,
            epoch,
            baseOrd + i,
            ctChainHead,
            d.subarray(off, off + CT_REC_TOTAL),
          );
        }
        mails.push({
          globalPos,
          kemMode,
          viewTag,
          mail: d.slice(off + CT_REC_HDR, off + CT_REC_HDR + recLen),
        });
      }
      if (useCachedPageHead && cachedHead) {
        ctChainHead = cachedHead.endHead.slice();
        computedCtHeads.set(pageId, { startHead: cachedHead.startHead.slice(), endHead: cachedHead.endHead.slice() });
      } else {
        ctCacheContiguous = false;
        if (pageStartHead) {
          computedCtHeads.set(pageId, { startHead: pageStartHead, endHead: ctChainHead.slice() });
        }
      }
    }
    if (config.authCtCount !== mails.length) {
      throw new Error(`PoolConfig counts ${config.authCtCount} mails, but the pages hold ${mails.length}`);
    }
    if (!bytesEqual(ctChainHead, config.ctChainHead)) {
      throw new Error("CiphertextPage rolling SHA-256 history mismatch against PoolConfig.ctChainHead");
    }

    const spentNullifiers: Uint8Array[] = [];
    const nfPages = params.nfPages ?? [];
    if (pool.nfPageCount > 0 || nfPages.length > 0) {
      if (nfPages.length !== pool.nfPageCount) {
        throw new Error(`Incomplete NullifierPage sequence: got ${nfPages.length}, expected ${pool.nfPageCount}`);
      }
      for (let pageId = 0; pageId < nfPages.length; pageId++) {
        const d = nfPages[pageId];
        if (d.length !== NF_PAGE_SIZE || !magicMatches(d, MAGIC.NF_PAGE)) {
          throw new Error(`Invalid NullifierPage #${pageId}`);
        }
        const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
        if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pageId) {
          throw new Error(`NullifierPage #${pageId} epoch/id mismatch`);
        }
        const count = dv.getUint16(16, true);
        if (count > NF_PAGE_CAP) throw new Error(`Invalid NullifierPage #${pageId} count ${count}`);
        if (pageId + 1 < nfPages.length && count !== NF_PAGE_CAP) {
          throw new Error(`Non-full interior NullifierPage #${pageId}`);
        }
        for (let s = 0; s < count; s++) {
          spentNullifiers.push(d.slice(NF_PAGE_HDR + s * 32, NF_PAGE_HDR + (s + 1) * 32));
        }
      }
      if (spentNullifiers.length !== pool.nfCount) {
        throw new Error(`Nullifier count (${spentNullifiers.length}) != MaspPool.nfCount (${pool.nfCount})`);
      }
    }
    const imt = ImtClient.fromNullifiers(spentNullifiers);

    const state = new AudrenLedgerState(
      epoch,
      pool,
      config,
      checkpointRing,
      forest,
      imt,
      leaves,
      spentNullifiers,
      memos,
      mails,
    );
    if (params.imtShardAccounts) {
      for (const { shardId, data } of params.imtShardAccounts) {
        const parsed = parseImtShard(data);
        if (parsed.epoch !== epoch || parsed.shard !== shardId) {
          throw new Error(`ImtShard #${shardId} epoch/id mismatch`);
        }
        imt.matchShard(parsed);
      }
    }
    if (params.outBoundaryHeads) {
      for (const [k, v] of computedMemoHeads) params.outBoundaryHeads.memo.set(k, v);
      for (const [k, v] of computedCtHeads) params.outBoundaryHeads.ct.set(k, v);
    }
    return state;
  }

  /** Fetch & verify full epoch ledger (forest, spent notes, memos and X-Wing mails) directly from any standard Solana RPC via `getMultipleAccounts`. */
  static async syncFromRpc(
    rpc: GmaRpcAccountReader,
    opts?: {
      programId?: string;
      epoch?: number;
      commitment?: string;
      verifyTouchedShards?: boolean;
      /** High-water marks persisted from an earlier verified sync; a snapshot behind any of them is rejected as stale. */
      floors?: LedgerFloors;
      /** Ceiling on the ledger pages one sync will derive and fetch (default `DEFAULT_MAX_SYNC_PAGES`). */
      maxPages?: number;
      /**
       * A ledger is read in several RPC calls. Notes and spends that land while it is read do not disturb it: the
       * result is the ledger as of the `MaspPool` and `PoolConfig` read first. When the pieces still do not fit, for
       * example because one RPC node lags behind another, the read is repeated if `MaspPool` or `PoolConfig` has moved
       * meanwhile, up to this many attempts in total (default 4). Pages kept from earlier reads are dropped only when
       * they fail against accounts that have not moved. A fresh read that fails against unmoved accounts is not repeated.
       */
      maxAttempts?: number;
      /** Optional explicit session cache scope key (defaults to a per-RPC-instance token). */
      cacheScope?: string;
      /** Enable session-only authenticated completed-page reuse (default `true`; set `false` for forced cold fetch). */
      usePageCache?: boolean;
    },
  ): Promise<AudrenLedgerState> {
    const requested = opts?.maxAttempts ?? 4;
    if (!Number.isSafeInteger(requested) || requested < 1) throw new RangeError("maxAttempts must be a positive integer");
    const maxAttempts = requested;
    const pid = opts?.programId ?? DEFAULT_PROGRAM_ID;
    const epoch = opts?.epoch ?? 0;
    const commitment = opts?.commitment ?? "confirmed";
    const poolKey = maspPoolPda(pid, epoch).address;
    const cfgKey = poolConfigPda(pid, epoch).address;
    const scope = opts?.cacheScope ?? resolveRpcCacheScope(rpc);
    const attemptState: LedgerSyncAttempt = {
      poolData: null,
      cfgData: null,
      useSessionCache: opts?.usePageCache !== false,
      reuse: true,
      fetched: new Map(),
      reusedPages: false,
      readFailed: false,
    };
    /** Whether the accounts this attempt started from have moved since; `null` when that cannot be read. */
    const headerMoved = async (): Promise<boolean | null> => {
      const { poolData, cfgData } = attemptState;
      if (!poolData || !cfgData) return null;
      try {
        let nowPool: Uint8Array | null;
        let nowCfg: Uint8Array | null;
        if (rpc.getMultipleAccountsRich) {
          const [pAcc, cAcc] = await rpc.getMultipleAccountsRich([poolKey, cfgKey], commitment);
          nowPool = pAcc && pAcc.owner === pid ? pAcc.data : null;
          nowCfg = cAcc && cAcc.owner === pid ? cAcc.data : null;
        } else {
          const [pAcc, cAcc] = await Promise.all([
            rpc.getAccountInfo(poolKey, commitment),
            rpc.getAccountInfo(cfgKey, commitment),
          ]);
          nowPool = pAcc && (pAcc.owner === pid || pAcc.owner === "") ? pAcc.data : null;
          nowCfg = cAcc && (cAcc.owner === pid || cAcc.owner === "") ? cAcc.data : null;
        }
        if (!nowPool || !nowCfg) return null;
        return !bytesEqual(nowPool, poolData) || !bytesEqual(nowCfg, cfgData);
      } catch {
        return null;
      }
    };
    for (let attempt = 1; ; attempt++) {
      attemptState.poolData = null;
      attemptState.cfgData = null;
      attemptState.reusedPages = false;
      attemptState.readFailed = false;
      const last = attempt >= maxAttempts;
      try {
        return await AudrenLedgerState.syncFromRpcOnce(rpc, opts, scope, attemptState);
      } catch (err) {
        // Reused pages are at fault only when every read worked and the accounts they were checked against still stand.
        const reusedAndRead = attemptState.reusedPages && !attemptState.readFailed;
        if (last && !reusedAndRead) throw err;
        const moved = await headerMoved();
        if (reusedAndRead && moved === false) {
          defaultLedgerPageCache.evictEpoch(scope, pid, epoch);
          attemptState.fetched.clear();
          attemptState.reuse = false;
          if (last) throw err;
          continue;
        }
        if (last || moved !== true) throw err;
        // The last attempt trusts nothing kept from earlier, in case a kept page is what keeps failing.
        if (attempt + 1 >= maxAttempts) attemptState.reuse = false;
      }
    }
  }

  private static async syncFromRpcOnce(
    rpc: GmaRpcAccountReader,
    opts:
      | {
          programId?: string;
          epoch?: number;
          commitment?: string;
          verifyTouchedShards?: boolean;
          floors?: LedgerFloors;
          maxPages?: number;
        }
      | undefined,
    cacheScope: string,
    attempt: LedgerSyncAttempt,
  ): Promise<AudrenLedgerState> {
    const pid = opts?.programId ?? DEFAULT_PROGRAM_ID;
    const epoch = opts?.epoch ?? 0;
    const commitment = opts?.commitment ?? "confirmed";
    const poolKey = maspPoolPda(pid, epoch).address;
    const cfgKey = poolConfigPda(pid, epoch).address;
    const ckptKey = checkpointRingPda(pid, epoch).address;

    const readManyVerified = async (
      keys: string[],
    ): Promise<{ data: Array<Uint8Array | null>; ownerVerified: boolean }> => {
      try {
        return await readMany(keys);
      } catch (err) {
        attempt.readFailed = true;
        throw err;
      }
    };
    const readMany = async (
      keys: string[],
    ): Promise<{ data: Array<Uint8Array | null>; ownerVerified: boolean }> => {
      if (keys.length === 0) return { data: [], ownerVerified: true };
      const out: Array<Uint8Array | null> = [];
      let allOwnerVerified = true;
      for (let off = 0; off < keys.length; off += 100) {
        const batch = keys.slice(off, off + 100);
        if (rpc.getMultipleAccountsRich) {
          const res = await rpc.getMultipleAccountsRich(batch, commitment);
          out.push(...res.map((a) => (a && a.owner === pid ? a.data : null)));
        } else if (rpc.getMultipleAccounts) {
          allOwnerVerified = false;
          out.push(...(await rpc.getMultipleAccounts(batch, commitment)));
        } else {
          const res = await Promise.all(batch.map((k) => rpc.getAccountInfo(k, commitment)));
          for (const a of res) {
            if (!a) {
              out.push(null);
            } else if (a.owner === pid) {
              out.push(a.data);
            } else if (a.owner === "") {
              allOwnerVerified = false;
              out.push(a.data);
            } else {
              out.push(null);
            }
          }
        }
      }
      return { data: out, ownerVerified: allOwnerVerified };
    };

    const hdrRead = await readManyVerified([poolKey, cfgKey, ckptKey]);
    const [poolData, cfgData, ckptData] = hdrRead.data;
    if (!poolData || !cfgData) {
      throw new Error(`Audren epoch #${epoch} is not initialized on RPC (missing MaspPool or PoolConfig)`);
    }
    attempt.poolData = poolData;
    attempt.cfgData = cfgData;
    const pool = parseMaspPool(poolData);
    const config = parsePoolConfig(cfgData);
    if (pool.epoch !== epoch || config.epoch !== epoch) throw new Error(`Audren epoch #${epoch} accounts report a different epoch`);
    assertLedgerNotBehind(pool, config, opts?.floors);
    assertSyncPageBudget(pool, config, opts?.maxPages);

    const canUseCache = attempt.useSessionCache && hdrRead.ownerVerified;
    const verifyShards = opts?.verifyTouchedShards !== false;
    /** A completed page kept from an earlier sync, or from an earlier attempt of this one. Completed pages never change. */
    const kept = (kind: LedgerPageKind, pageId: number): CachedVerifiedLedgerPage | null => {
      if (!attempt.reuse) return null;
      const cached =
        canUseCache && (kind !== "nf" || verifyShards)
          ? defaultLedgerPageCache.get(cacheScope, pid, epoch, kind, pageId)
          : null;
      if (cached && ((kind !== "memo" && kind !== "ct") || (cached.startHead && cached.endHead))) return cached;
      const data = attempt.fetched.get(`${kind}|${pageId}`);
      return data ? { data } : null;
    };

    const leafPagesRaw: Array<Uint8Array | null> = new Array(pool.leafPageCount).fill(null);
    const nfPagesRaw: Array<Uint8Array | null> = new Array(pool.nfPageCount).fill(null);
    const memoPages: Array<Uint8Array | null> = new Array(config.activeMemoPage + 1).fill(null);
    const ctPages: Array<Uint8Array | null> = new Array(config.activeCtPage + 1).fill(null);

    const verifiedBoundaryHeads: {
      memo: Map<number, { startHead: Uint8Array; endHead: Uint8Array }>;
      ct: Map<number, { startHead: Uint8Array; endHead: Uint8Array }>;
    } = { memo: new Map(), ct: new Map() };

    const missingKeys: string[] = [];
    const missingTargets: Array<{ kind: LedgerPageKind; pageId: number }> = [];

    for (let i = 0; i < pool.leafPageCount; i++) {
      const completed = i + 1 < pool.leafPageCount;
      const cached = completed ? kept("leaf", i) : null;
      if (cached) {
        leafPagesRaw[i] = cached.data;
        attempt.reusedPages = true;
      } else {
        missingKeys.push(leafPagePda(pid, epoch, i).address);
        missingTargets.push({ kind: "leaf", pageId: i });
      }
    }
    for (let i = 0; i < pool.nfPageCount; i++) {
      const completed = i + 1 < pool.nfPageCount;
      const cached = completed ? kept("nf", i) : null;
      if (cached) {
        nfPagesRaw[i] = cached.data;
        attempt.reusedPages = true;
      } else {
        missingKeys.push(nfPagePda(pid, epoch, i).address);
        missingTargets.push({ kind: "nf", pageId: i });
      }
    }
    for (let i = 0; i < config.activeMemoPage + 1; i++) {
      const completed = i < config.activeMemoPage;
      const cached = completed ? kept("memo", i) : null;
      if (cached) {
        memoPages[i] = cached.data;
        if (cached.startHead && cached.endHead) {
          verifiedBoundaryHeads.memo.set(i, { startHead: cached.startHead, endHead: cached.endHead });
        }
        attempt.reusedPages = true;
      } else {
        missingKeys.push(memoPagePda(pid, epoch, i).address);
        missingTargets.push({ kind: "memo", pageId: i });
      }
    }
    for (let i = 0; i < config.activeCtPage + 1; i++) {
      const completed = i < config.activeCtPage;
      const cached = completed ? kept("ct", i) : null;
      if (cached) {
        ctPages[i] = cached.data;
        if (cached.startHead && cached.endHead) {
          verifiedBoundaryHeads.ct.set(i, { startHead: cached.startHead, endHead: cached.endHead });
        }
        attempt.reusedPages = true;
      } else {
        missingKeys.push(ctPagePda(pid, epoch, i).address);
        missingTargets.push({ kind: "ct", pageId: i });
      }
    }

    const lastPageId: Record<LedgerPageKind, number> = {
      leaf: pool.leafPageCount - 1,
      nf: pool.nfPageCount - 1,
      memo: config.activeMemoPage,
      ct: config.activeCtPage,
    };
    const isFull = (kind: LedgerPageKind, page: Uint8Array): boolean => {
      if (page.length < 20) return false;
      const count = new DataView(page.buffer, page.byteOffset, page.byteLength).getUint16(kind === "ct" ? 18 : 16, true);
      return count === { leaf: LEAF_PAGE_CAP, nf: NF_PAGE_CAP, memo: COMPACT_MEMO_CAP, ct: CT_PAGE_CAP }[kind];
    };
    const pagesRead = await readManyVerified(missingKeys);
    for (let idx = 0; idx < missingTargets.length; idx++) {
      const { kind, pageId } = missingTargets[idx];
      const read = pagesRead.data[idx];
      if (read && pagesRead.ownerVerified && pageId < lastPageId[kind] && isFull(kind, read)) {
        attempt.fetched.set(`${kind}|${pageId}`, read);
      }
      const d = read && pageId === lastPageId[kind] ? pageAsOfHeader(kind, pageId, read, pool, config) : read;
      if (kind === "leaf") leafPagesRaw[pageId] = d;
      else if (kind === "nf") nfPagesRaw[pageId] = d;
      else if (kind === "memo") memoPages[pageId] = d;
      else ctPages[pageId] = d;
    }

    if (leafPagesRaw.some((x) => !x)) throw new Error("Missing LeafPage account on RPC");
    if (nfPagesRaw.some((x) => !x)) throw new Error("Missing NullifierPage account on RPC");

    const outBoundaryHeads = {
      memo: new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>(),
      ct: new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>(),
    };

    const state = AudrenLedgerState.fromGmaVerified({
      programId: pid,
      poolData,
      cfgData,
      ckptData,
      leafPages: leafPagesRaw as Uint8Array[],
      nfPages: nfPagesRaw as Uint8Array[],
      memoPages,
      ctPages,
      floors: opts?.floors,
      verifiedBoundaryHeads,
      outBoundaryHeads,
    });

    let shardsOwnerVerified = true;
    if (verifyShards && state.spentNullifiers.length > 0) {
      ({ ownerVerified: shardsOwnerVerified } = await state.matchTouchedShards(pid, readManyVerified));
    }

    // Promote strictly verified, owner-authenticated completed pages into the bounded session cache.
    if (canUseCache && pagesRead.ownerVerified) {
      for (let i = 0; i + 1 < pool.leafPageCount; i++) {
        const d = leafPagesRaw[i];
        if (d) defaultLedgerPageCache.set(cacheScope, pid, epoch, "leaf", i, d);
      }
      if (verifyShards && shardsOwnerVerified) {
        for (let i = 0; i + 1 < pool.nfPageCount; i++) {
          const d = nfPagesRaw[i];
          if (d) defaultLedgerPageCache.set(cacheScope, pid, epoch, "nf", i, d);
        }
      }
      for (let i = 0; i < config.activeMemoPage; i++) {
        const d = memoPages[i];
        const heads = outBoundaryHeads.memo.get(i);
        if (d && heads) defaultLedgerPageCache.set(cacheScope, pid, epoch, "memo", i, d, heads);
      }
      for (let i = 0; i < config.activeCtPage; i++) {
        const d = ctPages[i];
        const heads = outBoundaryHeads.ct.get(i);
        if (d && heads) defaultLedgerPageCache.set(cacheScope, pid, epoch, "ct", i, d, heads);
      }
    }

    return state;
  }

  /**
   * @internal Checks this ledger's spent notes against the shard accounts, and learns which of them are still pending. The
   * accounts may be read later than the pages: spends that landed in between are recognized and left out.
   */
  async matchTouchedShards(
    programId: string,
    readMany: (keys: string[]) => Promise<{ data: Array<Uint8Array | null>; ownerVerified: boolean }>,
  ): Promise<{ ownerVerified: boolean }> {
    const touched = [...new Set(this.spentNullifiers.map(imtShardOf))];
    const { data, ownerVerified } = await readMany(touched.map((s) => imtShardPda(programId, this.epoch, s).address));
    touched.forEach((s, i) => {
      const d = data[i];
      if (!d) throw new Error(`ImtShard #${s} missing on RPC`);
      const parsed = parseImtShard(d);
      if (parsed.epoch !== this.epoch || parsed.shard !== s) throw new Error(`ImtShard #${s} epoch/id mismatch`);
      this.imt.matchShard(parsed);
    });
    return { ownerVerified };
  }

  forestSnapshotHash(): Uint8Array {
    return this.forest.snapshotHash();
  }

  /** The high-water marks of this verified snapshot: persist them and pass them to the next sync as `floors`. */
  floors(): LedgerFloors {
    return {
      epoch: this.epoch,
      minNextSeq: this.pool.nextSeq,
      minNfCount: this.pool.nfCount,
      minActiveMemoPage: this.config.activeMemoPage,
      minActiveCtPage: this.config.activeCtPage,
    };
  }
}

/** The two append-only lists of the pool, and how to read the pages at their end. */
const TAILS = {
  spends: { count: "nfCount", page: "NullifierPage", pda: nfPagePda, magic: MAGIC.NF_PAGE, size: NF_PAGE_SIZE, header: NF_PAGE_HDR, capacity: NF_PAGE_CAP },
  notes: { count: "nextSeq", page: "LeafPage", pda: leafPagePda, magic: MAGIC.LEAF, size: LEAF_PAGE_SIZE, header: LEAF_PAGE_HDR, capacity: LEAF_PAGE_CAP },
} as const;
/** Most pages one check reads of a list (64 pages = 16,384 entries since the reference point). */
const MAX_TAIL_PAGES_PER_CHECK = 64;

interface TailReadOptions {
  programId?: string;
  epoch?: number;
  commitment?: string;
  minContextSlot?: number;
}

/** Reads the pool, and then which entries its lists got since a reference point. */
async function openPoolTail(rpc: GmaRpcAccountReader, opts: TailReadOptions) {
  const pid = opts.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts.epoch ?? 0;
  const commitment = opts.commitment ?? "confirmed";
  if (opts.minContextSlot !== undefined && !rpc.getMultipleAccountsWithContext) {
    throw new Error("minContextSlot needs an RPC client with getMultipleAccountsWithContext");
  }
  let oldestSlot: number | undefined;
  const readOwned = async (keys: string[]): Promise<Array<Uint8Array | null>> => {
    if (rpc.getMultipleAccountsWithContext) {
      const res = await rpc.getMultipleAccountsWithContext(keys, commitment, { minContextSlot: opts.minContextSlot });
      oldestSlot = oldestSlot === undefined ? res.slot : Math.min(oldestSlot, res.slot);
      return res.accounts.map((a) => (a && a.owner === pid ? a.data : null));
    }
    const accounts = rpc.getMultipleAccountsRich
      ? await rpc.getMultipleAccountsRich(keys, commitment)
      : await Promise.all(keys.map((k) => rpc.getAccountInfo(k, commitment)));
    return accounts.map((a) => (a && a.owner === pid ? a.data : null));
  };

  const [poolData] = await readOwned([maspPoolPda(pid, epoch).address]);
  if (!poolData) throw new Error(`Audren epoch #${epoch} MaspPool missing on RPC`);
  const pool = parseMaspPool(poolData);
  if (pool.epoch !== epoch) throw new Error("MaspPool epoch mismatch");

  return {
    pool,
    /** The slot `pool` was read at. */
    poolSlot: oldestSlot,
    /** The lowest slot of all reads so far. */
    asOfSlot: () => oldestSlot,
    /**
     * Which of `wanted` the list `name` got since entry `since`. The pages are read after the pool and may hold later entries
     * already: with `exact` those do not count, so that the answer describes the list as it was at `poolSlot`.
     */
    async find(name: keyof typeof TAILS, wanted: readonly Uint8Array[], since: number, exact = false): Promise<boolean[]> {
      const list = TAILS[name];
      const total = pool[list.count];
      if (!Number.isInteger(since) || since < 0) throw new RangeError(`The count of ${name} at the reference point must be a non-negative integer`);
      if (wanted.some((entry) => entry.length !== 32)) throw new RangeError("Nullifiers and note commitments are 32 bytes");
      if (total < since) throw new Error("Solana RPC answered from a pool state older than the reference point; retry or use another RPC.");
      const found = wanted.map(() => false);
      if (total === since || wanted.length === 0) return found;

      const firstPage = Math.floor(since / list.capacity);
      const lastPage = Math.floor((total - 1) / list.capacity);
      if (lastPage - firstPage + 1 > MAX_TAIL_PAGES_PER_CHECK) {
        throw new Error(`Too many ${name} since the reference point for a tail check; sync the full ledger instead.`);
      }
      const pageIds = Array.from({ length: lastPage - firstPage + 1 }, (_, i) => firstPage + i);
      const pages = await readOwned(pageIds.map((id) => list.pda(pid, epoch, id).address));
      pageIds.forEach((pageId, i) => {
        const d = pages[i];
        if (!d || d.length !== list.size || !magicMatches(d, list.magic)) throw new Error(`${list.page} #${pageId} missing or invalid on RPC`);
        const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
        if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pageId) throw new Error(`${list.page} #${pageId} epoch/id mismatch`);
        const held = dv.getUint16(16, true);
        const expected = Math.min(list.capacity, total - pageId * list.capacity);
        if (held > list.capacity || held < expected) {
          throw new Error(`${list.page} #${pageId} is older than MaspPool.${list.count}; retry or use another RPC.`);
        }
        const start = Math.max(0, since - pageId * list.capacity);
        for (let slot = start; slot < (exact ? expected : held); slot++) {
          const entry = d.subarray(list.header + slot * 32, list.header + (slot + 1) * 32);
          wanted.forEach((w, n) => {
            if (!found[n] && bytesEqual(entry, w)) found[n] = true;
          });
        }
      });
      return found;
    },
  };
}

/**
 * Answers "did these nullifiers land on Solana?" from the chain itself, with a small read that does
 * not depend on which notes a wallet owns: the live `MaspPool` plus the tail `NullifierPage`s written
 * since `sinceNfCount` (the pool's `nfCount` when the spend was built).
 *
 * A `true` means the note is spent, by whatever: `findSpendOutcome` says whether it was by a certain payment. A `false`
 * means it was not spent as of `asOfSlot`. Decide "it can no longer land" by comparing `asOfSlot`,
 * not a separately fetched slot, with `validUntilSlot`. `asOfSlot` is present when the RPC client
 * offers `getMultipleAccountsWithContext` (`SolanaRpcClient` does).
 *
 * Throws when the RPC answers from a state older than `sinceNfCount` or `minContextSlot`: an older
 * view cannot say whether the spend landed.
 */
export async function findNullifiersOnChain(
  rpc: GmaRpcAccountReader,
  nullifiers: readonly Uint8Array[],
  opts: { sinceNfCount: number; programId?: string; epoch?: number; commitment?: string; minContextSlot?: number },
): Promise<{ spent: boolean[]; nfCount: number; asOfSlot?: number }> {
  const tail = await openPoolTail(rpc, opts);
  const spent = await tail.find("spends", nullifiers, opts.sinceNfCount);
  return { spent, nfCount: tail.pool.nfCount, asOfSlot: tail.asOfSlot() };
}

/**
 * Answers "are these note commitments on Solana?" for notes appended since `sinceNextSeq` (the pool's
 * `nextSeq` when the spend was built), with a small read that does not depend on which notes a wallet
 * owns: the live `MaspPool` plus its tail `LeafPage`s.
 *
 * Throws when the RPC answers from a state older than `sinceNextSeq` or `minContextSlot`.
 */
export async function findLeafCommitmentsOnChain(
  rpc: GmaRpcAccountReader,
  commitments: readonly Uint8Array[],
  opts: { sinceNextSeq: number; programId?: string; epoch?: number; commitment?: string; minContextSlot?: number },
): Promise<{ found: boolean[]; nextSeq: number; asOfSlot?: number }> {
  const tail = await openPoolTail(rpc, opts);
  const found = await tail.find("notes", commitments, opts.sinceNextSeq);
  return { found, nextSeq: tail.pool.nextSeq, asOfSlot: tail.asOfSlot() };
}

/**
 * What tells later how a payment ended. Store it before the payment leaves the device: after a crash or a timeout nothing else
 * can. It is plain JSON, and shows nothing that is not public once the payment is on Solana.
 */
export interface SpendRecord {
  programId: string;
  epoch: number;
  /** The nullifiers of the notes it spends, in hex. */
  nullifiers: string[];
  /** The commitments of the notes it creates, in hex: the change and the recipient's. They tell this payment from another one with the same note. */
  outputs: string[];
  validUntilSlot: number;
  /** How many spends and notes the pool held when the payment was built. */
  sinceNfCount: number;
  sinceNextSeq: number;
}

/** The `SpendRecord` of a spend that was built from `ledger`. `outputs` are its `cmChg` and `cmBob`, as far as it has them. */
export function recordSpend(
  ledger: Pick<AudrenLedgerState, "pool" | "epoch">,
  spend: { nullifiers: readonly Uint8Array[]; outputs: readonly (DigestKb | undefined)[]; validUntilSlot: bigint; programId?: string },
): SpendRecord {
  const { nullifiers, outputs, validUntilSlot, programId = DEFAULT_PROGRAM_ID } = spend;
  const record: SpendRecord = {
    programId,
    epoch: ledger.epoch,
    nullifiers: nullifiers.map(bytesToHex),
    outputs: outputs.flatMap((cm) => (cm ? [bytesToHex(digestToBytes(cm))] : [])),
    validUntilSlot: Number(validUntilSlot),
    sinceNfCount: ledger.pool.nfCount,
    sinceNextSeq: ledger.pool.nextSeq,
  };
  checkSpendRecord(record);
  return record;
}

function checkSpendRecord({ nullifiers, outputs, validUntilSlot }: SpendRecord): void {
  const isDigestList = (list: unknown, min: number): boolean =>
    Array.isArray(list) && list.length >= min && list.length <= 2 && list.every((hex) => typeof hex === "string" && /^[0-9a-f]{64}$/.test(hex));
  if (!isDigestList(nullifiers, 1) || !isDigestList(outputs, 0) || !Number.isSafeInteger(validUntilSlot) || validUntilSlot < 0) {
    throw new RangeError("This is not the complete record of a spend. It needs 1 or 2 nullifiers, up to 2 outputs and validUntilSlot, as recordSpend writes them.");
  }
}

/**
 * How a payment ended:
 *
 * - `"landed"`: it is on Solana. Final.
 * - `"failed"`: it is not and never will be, because it expired or something else spent the note. Final. Only now is it safe to
 *   pay again.
 * - `"open"`: it can still land. Do not pay again; ask again later.
 * - `"spent"`: the note is spent, and this payment creates no note to recognize it by (it withdraws a whole note). It landed,
 *   unless you used the same note for something else.
 */
export type SpendOutcome = "landed" | "failed" | "open" | "spent";

/**
 * How a payment ended, from Solana alone: whatever a gateway or a timeout said before. The answer describes the pool at one
 * slot. Throws when the RPC does not say which one, or is behind the record.
 */
export async function findSpendOutcome(
  rpc: GmaRpcAccountReader,
  record: SpendRecord,
  opts?: { commitment?: string },
): Promise<SpendOutcome> {
  checkSpendRecord(record);
  const tail = await openPoolTail(rpc, { programId: record.programId, epoch: record.epoch, commitment: opts?.commitment });
  const { poolSlot } = tail;
  if (poolSlot === undefined) {
    throw new Error("This RPC client does not say which slot an answer describes, so nobody can tell whether the payment has expired. Use SolanaRpcClient, or add getMultipleAccountsWithContext.");
  }
  const spent = await tail.find("spends", record.nullifiers.map(hexToBytes), record.sinceNfCount, true);
  const outputs = await tail.find("notes", record.outputs.map(hexToBytes), record.sinceNextSeq, true);
  return judgeSpend({ spent, outputs, sameView: true, tooLate: poolSlot > record.validUntilSlot });
}

// =============================================================================
// 4. Recovered Note & High-Level Wallet Cold-Recovery Facade
// =============================================================================

/** What a recovery scan covered of the repeat payments people sent over contact channels. */
export interface ContactChannelScanStatus {
  /**
   * `false` when the scan stopped at `maxChannelChecks`, so payments can be missing from this result. They are safe on
   * chain: scan again with the same wallet or viewing-key object and the scan continues where it stopped.
   */
  complete: boolean;
  /** Checks known to be left when `complete` is `false`. */
  remainingChecks: number;
  /**
   * How many senders have rotated their channel so far that a later payment from them could lie past
   * `MAX_CHANNEL_ROTATIONS`, where this scan does not look. Pass a higher `maxChannelRotations` to look further.
   */
  channelsAtRotationLimit: number;
}

/** What each channel has already been checked against, for one viewing key and one ledger epoch. */
interface ChannelScanProgress {
  /** The repeat-payment memos seen so far, and a hash of them with their notes. They only ever get more. */
  memoCount: number;
  memoHash: string;
  /** Per channel: how many of the memos were checked at each rotation, and which ones matched there. */
  channels: Map<string, { checked: number[]; hits: Map<number, number[]> }>;
}

/** Lives exactly as long as the viewing key it belongs to, and holds no key: channels are identified by a hash. */
const channelScanProgress = new WeakMap<object, Map<number, ChannelScanProgress>>();

function channelId(ch: ContactChannel): string {
  return bytesToHex(sha256Slices(utf8("AUDR-CH-SCAN-ID|"), digestToBytes(ch.peerOwnerPk), u32le(ch.rotEpoch), ch.exportChannelKey()));
}

/** Loads the progress that still applies to `memos`; starts over when the memos seen before are not a prefix of them. */
function loadChannelScanProgress(
  owner: object,
  epoch: number,
  memos: readonly CompactMemoEntry[],
  leaves: readonly DigestKb[],
): ChannelScanProgress {
  let byEpoch = channelScanProgress.get(owner);
  if (!byEpoch) channelScanProgress.set(owner, (byEpoch = new Map()));
  const prev = byEpoch.get(epoch);
  const hasher = sha256.create();
  const record = new Uint8Array(4 + VIEW_TAG_LEN + SELF_BACKUP_LEN + 32);
  const recordView = new DataView(record.buffer);
  let prefixHash = "";
  for (let i = 0; i <= memos.length; i++) {
    if (prev && i === prev.memoCount) prefixHash = bytesToHex(hasher.clone().digest());
    if (i === memos.length) break;
    const m = memos[i];
    recordView.setUint32(0, m.globalPos, true);
    record.set(m.viewTag, 4);
    record.set(m.payload, 4 + VIEW_TAG_LEN);
    record.set(digestToBytes(leaves[m.globalPos]), 4 + VIEW_TAG_LEN + SELF_BACKUP_LEN);
    hasher.update(record);
  }
  const progress: ChannelScanProgress = {
    memoCount: memos.length,
    memoHash: bytesToHex(hasher.digest()),
    channels: prev && prev.memoHash === prefixHash ? prev.channels : new Map(),
  };
  byEpoch.set(epoch, progress);
  return progress;
}

/**
 * Finds the repeat payments sent over `channels`.
 *
 * Rotations are searched in ascending order, every channel at one rotation before any channel at the next, each memo
 * once per channel and rotation. The search goes `maxRotations` past the highest rotation that held a payment, so an
 * earlier rotation that arrives late and a long run of rotations are both found. What a sender can cost the recipient is
 * bounded three ways: the rotations of one channel (`MAX_CHANNEL_ROTATIONS`), the checks of one call (`maxChecks`), and
 * the repeats: `owner` (the viewing key) remembers what was checked, so the next scan only looks at new memos and at what
 * this one left. Because all channels advance together, one sender's channel cannot use up the checks of the others.
 */
function scanContactChannelMemos(
  owner: object,
  ledger: Pick<AudrenLedgerState, "epoch" | "memos" | "leaves">,
  incomingChannels: readonly ContactChannel[],
  alreadySeen: ReadonlySet<number>,
  opts: { maxRotations?: number; maxChecks?: number },
): {
  hits: Array<{ globalPos: number; note: DecryptedNote }>;
  channels: ContactChannel[];
  status: ContactChannelScanStatus;
} {
  const maxRotations = opts.maxRotations ?? DEFAULT_CHANNEL_ROTATION_GAP;
  const maxChecks = opts.maxChecks ?? DEFAULT_MAX_CHANNEL_CHECKS;
  if (!Number.isSafeInteger(maxRotations) || maxRotations < 0) {
    throw new RangeError("maxChannelRotations must be a non-negative integer");
  }
  if (maxChecks !== Infinity && (!Number.isSafeInteger(maxChecks) || maxChecks < 0)) {
    throw new RangeError("maxChannelChecks must be a non-negative integer or Infinity");
  }

  // The same first message can be on chain more than once. It is one channel.
  const byId = new Map<string, ContactChannel>();
  for (const ch of incomingChannels) {
    const id = channelId(ch);
    if (!byId.has(id)) byId.set(id, ch);
  }
  const channels = [...byId.values()];
  const status: ContactChannelScanStatus = { complete: true, remainingChecks: 0, channelsAtRotationLimit: 0 };
  if (channels.length === 0) return { hits: [], channels, status };

  const { leaves } = ledger;
  const memos = ledger.memos.filter((m) => m.flags === MEMO_FLAG.CONTACT_CH && m.globalPos < leaves.length);
  const progress = loadChannelScanProgress(owner, ledger.epoch, memos, leaves);
  const known = progress.channels;
  progress.channels = new Map();
  const states = [...byId].map(([id, ch]) => {
    const seen = known.get(id) ?? { checked: [], hits: new Map<number, number[]>() };
    progress.channels.set(id, seen);
    return { ch, baseEpoch: ch.rotEpoch, probe: ch.clone(), seen, highest: Math.max(-1, ...seen.hits.keys()) };
  });

  const ceiling = Math.max(MAX_CHANNEL_ROTATIONS, maxRotations);
  const lastRotation = (highest: number): number =>
    highest < 0 ? maxRotations : Math.max(highest, Math.min(ceiling, highest + maxRotations));
  const hits: Array<{ globalPos: number; note: DecryptedNote }> = [];
  const done = new Uint8Array(memos.length);
  memos.forEach((m, i) => {
    if (alreadySeen.has(m.globalPos)) done[i] = 1;
  });

  let checksLeft = maxChecks;
  for (let rot = 0, searching = true; searching; rot++) {
    searching = false;
    for (const st of states) {
      if (rot > lastRotation(st.highest)) continue;
      searching = true;
      if (rot > 0) st.probe.rotate();
      const open = (i: number): boolean => {
        const m = memos[i];
        const note = st.probe.openPayment(CH_DIR_INIT_TO_RESP, m.viewTag, m.payload, leaves[m.globalPos]);
        if (!note) return false;
        if (!done[i]) hits.push({ globalPos: m.globalPos, note });
        done[i] = 1;
        return true;
      };
      const earlier = st.seen.hits.get(rot) ?? [];
      for (const i of earlier) open(i);
      const from = st.seen.checked[rot] ?? 0;
      const to = Math.min(memos.length, from + checksLeft);
      if (to > from) {
        const tagMatches = st.probe.viewTagMatcher(CH_DIR_INIT_TO_RESP);
        const found: number[] = [];
        for (let i = from; i < to; i++) {
          if (!done[i] && tagMatches(memos[i].viewTag, memos[i].payload) && open(i)) found.push(i);
        }
        checksLeft -= to - from;
        st.seen.checked[rot] = to;
        if (found.length > 0) {
          st.seen.hits.set(rot, [...earlier, ...found]);
          st.highest = Math.max(st.highest, rot);
        }
      }
      status.remainingChecks += memos.length - Math.max(from, to);
    }
  }
  status.complete = status.remainingChecks === 0;
  for (const st of states) {
    if (st.highest >= 0 && st.highest + maxRotations > ceiling) status.channelsAtRotationLimit += 1;
    while (st.ch.rotEpoch < st.baseEpoch + st.highest) st.ch.rotate();
  }
  return { hits, channels, status };
}

export interface RecoveredNote {
  globalPos: number;
  rho: DigestKb;
  amount: bigint;
  assetId: AssetIdKb;
  cm: DigestKb;
  /** 88-bit encrypted invoice/order reference (`11 B`, all-zero if unused). */
  invRef: Uint8Array;
  /** Non-null only for ephemeral DeFi output/refund notes when recovered with cold `spendSk`. */
  ephemSpendSk?: DigestKb;
  /** Non-null only for ephemeral DeFi output/refund notes (available to BOTH cold wallet and watch-only `fvk`!). */
  ephemNk?: DigestKb;
  /** Nullifier bytes (`32 B`) if `nk` is present (`FullViewingKey` or full wallet; `undefined` for merchant `ivk`). */
  nullifierBytes?: Uint8Array;
  source: "self_backup" | "xwing" | "contact_channel" | "defi_dst" | "defi_refund";
  /**
   * `true` when the note's amount and asset were checked against the on-chain commitment. A DeFi
   * output or refund read with a viewing key alone is `false`: recomputing its commitment needs the
   * cold spend key, so the amount shown is what the memo says, matched only by a 24-bit view tag.
   * Such notes are listed but never counted in `unspent`.
   */
  commitmentAuthenticated: boolean;
}

export interface WalletRecoveryResult {
  notes: RecoveredNote[];
  unspent: RecoveredNote[];
  incomingChannels: ContactChannel[];
  /** What the scan covered of repeat payments. When `channelScan.complete` is `false`, scan again to find the rest. */
  channelScan: ContactChannelScanStatus;
}

export class AudrenWallet {
  readonly masterSeed: Uint8Array;
  readonly identity: AudrenIdentity;

  private constructor(masterSeed: Uint8Array) {
    this.masterSeed = masterSeed.slice();
    this.identity = AudrenIdentity.fromSeed(masterSeed);
  }

  static fromSeed(masterSeed32: Uint8Array): AudrenWallet {
    return new AudrenWallet(masterSeed32);
  }

  static generate(): AudrenWallet {
    return new AudrenWallet(crypto.getRandomValues(new Uint8Array(32)));
  }

  get spendSk(): DigestKb {
    return this.identity.spendSk;
  }

  get nk(): DigestKb {
    return this.identity.nk;
  }

  get ownerPk(): DigestKb {
    return this.identity.ownerPk;
  }

  get fvk(): FullViewingKey {
    return this.identity.fvk;
  }

  get ivk(): IncomingViewingKey {
    return this.identity.fvk.ivk;
  }

  get xwingPk(): Uint8Array {
    return this.identity.xwingPk;
  }

  get selfBackupKey(): Uint8Array {
    return this.identity.selfBackupKey;
  }

  get defiViewKey(): Uint8Array {
    return this.identity.defiViewKey();
  }

  /** Names both receiving keys of this wallet (`deriveKeyId`): what the short address and the directory signature commit to. */
  get keyId(): Uint8Array {
    return deriveKeyId(this.ownerPk, this.xwingPk);
  }

  fullAddress(): string {
    return encodeFullAddress(digestToBytes(this.ownerPk), this.xwingPk);
  }

  /** The short `aud1…` address. It works once `solanaOwner` has registered these keys (`ixRegisterStealthDir`). */
  compactAddress(solanaOwner: string | Uint8Array): string {
    return encodeCompactAddress(this.keyId, solanaOwner);
  }

  ivkBech32(): string {
    return this.identity.fvk.ivk.toBech32();
  }

  /** The key that cancels an open swap and returns its input (`ixSettleDefiEscrow`), or `null` when the swap is not this wallet's. */
  ticketCancelKey(ticket: Pick<ParsedDefiTicket, "defiNonce" | "cancelHash">): Uint8Array | null {
    const key = deriveTicketCancelKey(this.spendSk, ticket.defiNonce);
    return bytesEqual(ticketCancelHash(key), ticket.cancelHash) ? key : null;
  }

  /**
   * How a private swap ended: what it `received` and how much of the input was `returned`. A cancelled swap received nothing,
   * and one that ran may return a rest. `null` while neither is on Solana: the swap is still open, or was never opened.
   * `ledger` must be loaded after the settlement.
   */
  swapResult(ledger: AudrenLedgerState, swap: { defiNonce: Uint8Array }): { received: bigint; returned: bigint } | null {
    const viewKey = this.defiViewKey;
    const amountOf = (flag: number, isRefund: boolean): bigint | undefined => {
      for (const memo of ledger.memos) {
        const cm = ledger.leaves[memo.globalPos];
        if (memo.flags !== flag || !cm || !bytesEqual(memo.payload.subarray(0, 12), swap.defiNonce)) continue;
        const note = openDefiDynMemo(this.spendSk, viewKey, isRefund, memo.viewTag, memo.payload, cm);
        if (note) return note.amount;
      }
      return undefined;
    };
    const received = amountOf(MEMO_FLAG.DEFI_DST, false);
    const returned = amountOf(MEMO_FLAG.DEFI_REFUND, true);
    return received === undefined && returned === undefined ? null : { received: received ?? 0n, returned: returned ?? 0n };
  }

  exportFvk(): FullViewingKey {
    return this.identity.exportFvk();
  }

  exportIvk(): IncomingViewingKey {
    return this.identity.exportIvk();
  }

  /**
   * Makes a new Spending Card, or opens one of this wallet's own by its `cardNumber`. A new Card gets a random number, and
   * its account keeps that number encrypted, so the seed alone finds the Card again (`matchCardAccountToMasterSeed`).
   * The signer signs only for the Card these terms describe.
   */
  deriveSpendingCard(params: CardTerms & { cardNumber?: bigint; nextTap?: number }): PqSpendingCard {
    const { cardNumber = randomCardNumber(), nextTap, ...terms } = params;
    return PqSpendingCard.fromSeed({ masterSeed: this.masterSeed, cardNumber, terms, nextTap });
  }

  /**
   * 100% Zero-Indexer Cold Seed Recovery directly from a verified `AudrenLedgerState`!
   * Recovers:
   * - All `55 B` SelfBackup deposits & changes (`flags 0, 1`, incl. 88-bit `invRef`),
   * - All `1,166 B` first-contact Hybrid X-Wing stealth mails (automatically instantiating incoming Contact Channels!),
   * - All `55 B` repeat Contact Channel payments across rotated epochs (`flags 4`), up to `maxChannelRotations` (default
   *   64) past the last one that arrived. One call runs at most `maxChannelChecks` checks; `channelScan` in the result
   *   says whether that covered everything, and calling again on the same wallet object continues,
   * - All Ephemeral DeFi swap outputs & partial-fill/timeout refunds (`flags 2, 3`, with `ephemSpendSk` + `ephemNk`!).
   */
  recoverFromLedger(
    ledger: AudrenLedgerState,
    opts?: {
      spentNullifiers?: ReadonlySet<string> | ImtClient;
      maxChannelRotations?: number;
      /** Defaults to `DEFAULT_MAX_CHANNEL_CHECKS`; `Infinity` never stops early. */
      maxChannelChecks?: number;
      extraChannels?: readonly ContactChannel[];
    },
  ): WalletRecoveryResult {
    const notes: RecoveredNote[] = [];
    const incomingChannels: ContactChannel[] = (opts?.extraChannels ?? []).map((c) => c.clone());
    const seenPos = new Set<number>();

    const spentSource = opts?.spentNullifiers ?? ledger.imt;
    const isSpent = (nf: Uint8Array): boolean => {
      if (spentSource instanceof ImtClient) return spentSource.contains(nf);
      return spentSource.has(bytesToHex(nf));
    };

    const pushNote = (globalPos: number, dec: DecryptedNote, source: RecoveredNote["source"]) => {
      if (seenPos.has(globalPos)) return;
      seenPos.add(globalPos);
      const nkUse = dec.ephemNk ?? this.nk;
      const nf = digestToBytes(hashNullifier(nkUse, dec.rho, globalPos));
      notes.push({
        globalPos,
        rho: dec.rho,
        amount: dec.amount,
        assetId: dec.assetId,
        cm: dec.cm,
        invRef: dec.invRef,
        ephemSpendSk: dec.ephemSpendSk,
        ephemNk: dec.ephemNk,
        nullifierBytes: nf,
        source,
        commitmentAuthenticated: true,
      });
    };

    // 1. Scan CiphertextPages with cached XWingScanner so incoming ContactChannels are established BEFORE CompactMemoPages!
    const scanner = this.ivk.buildXwingScanner();
    for (const m of ledger.mails) {
      if (m.globalPos >= ledger.leaves.length) continue;
      const expectedCm = ledger.leaves[m.globalPos];
      const rec = scanner.scanMail(m.mail, expectedCm);
      if (rec) {
        incomingChannels.push(rec.channel);
        pushNote(m.globalPos, rec.note, "xwing");
      }
    }

    // 2. Scan CompactMemoPages (SelfBackups, DeFi outputs/refunds, ContactChannels).
    const dvk = this.defiViewKey;
    for (const m of ledger.memos) {
      if (m.globalPos >= ledger.leaves.length) continue;
      const expectedCm = ledger.leaves[m.globalPos];
      if (m.flags === MEMO_FLAG.DEPOSIT_SB || m.flags === MEMO_FLAG.SPEND_CHG_SB) {
        const dec = openSelfBackupWithKey(this.selfBackupKey, this.ownerPk, m.viewTag, m.payload, expectedCm);
        if (dec) pushNote(m.globalPos, dec, "self_backup");
      } else if (m.flags === MEMO_FLAG.DEFI_DST || m.flags === MEMO_FLAG.DEFI_REFUND) {
        const isRef = m.flags === MEMO_FLAG.DEFI_REFUND;
        const dec = openDefiDynMemo(this.spendSk, dvk, isRef, m.viewTag, m.payload, expectedCm);
        if (dec) pushNote(m.globalPos, dec, isRef ? "defi_refund" : "defi_dst");
      } else if (m.flags === MEMO_FLAG.CONTACT_CH) {
        // `bobCh55` on `0x04 SpendMasp` / `0x14 FinishResumableSpend` writes flag `CONTACT_CH` for
        // repeat ContactChannel payments AND zero-KEM SelfBackup memos (bearer claim links & self-splits).
        const selfDec = openSelfBackupWithKey(this.selfBackupKey, this.ownerPk, m.viewTag, m.payload, expectedCm);
        if (selfDec) {
          pushNote(m.globalPos, selfDec, "self_backup");
        }
      }
    }
    const channelScan = scanContactChannelMemos(this.ivk, ledger, incomingChannels, seenPos, {
      maxRotations: opts?.maxChannelRotations,
      maxChecks: opts?.maxChannelChecks,
    });
    for (const hit of channelScan.hits) pushNote(hit.globalPos, hit.note, "contact_channel");

    notes.sort((a, b) => a.globalPos - b.globalPos);
    const unspent = notes.filter((n) => !n.nullifierBytes || !isSpent(n.nullifierBytes));
    return { notes, unspent, incomingChannels: channelScan.channels, channelScan: channelScan.status };
  }
}

/**
 * Watch-only scan with a `FullViewingKey` (no `spendSk`): finds the same notes the wallet finds and uses `nk` to
 * tell which are spent. A DeFi output or refund is only a hint here, because checking its commitment needs
 * `spendSk`: it is returned in `notes` with `commitmentAuthenticated: false` and never in `unspent`.
 */
export function scanLedgerWithFvk(
  fvk: FullViewingKey,
  ledger: AudrenLedgerState,
  opts?: {
    spentNullifiers?: ReadonlySet<string> | ImtClient;
    maxChannelRotations?: number;
    /** Defaults to `DEFAULT_MAX_CHANNEL_CHECKS`; `Infinity` never stops early. */
    maxChannelChecks?: number;
    extraChannels?: readonly ContactChannel[];
  },
): WalletRecoveryResult {
  const notes: RecoveredNote[] = [];
  const incomingChannels: ContactChannel[] = (opts?.extraChannels ?? []).map((c) => c.clone());
  const seenPos = new Set<number>();

  const spentSource = opts?.spentNullifiers ?? ledger.imt;
  const isSpent = (nf: Uint8Array): boolean => {
    if (spentSource instanceof ImtClient) return spentSource.contains(nf);
    return spentSource.has(bytesToHex(nf));
  };

  const pushNote = (globalPos: number, dec: DecryptedNote, source: RecoveredNote["source"]) => {
    if (seenPos.has(globalPos)) return;
    seenPos.add(globalPos);
    const nkUse = dec.ephemNk ?? fvk.nk;
    const nf = digestToBytes(hashNullifier(nkUse, dec.rho, globalPos));
    notes.push({
      globalPos,
      rho: dec.rho,
      amount: dec.amount,
      assetId: dec.assetId,
      cm: dec.cm,
      invRef: dec.invRef,
      ephemNk: dec.ephemNk,
      nullifierBytes: nf,
      source,
      commitmentAuthenticated: source !== "defi_dst" && source !== "defi_refund",
    });
  };

  const scanner = fvk.ivk.buildXwingScanner();
  for (const m of ledger.mails) {
    if (m.globalPos >= ledger.leaves.length) continue;
    const expectedCm = ledger.leaves[m.globalPos];
    const rec = scanner.scanMail(m.mail, expectedCm);
    if (rec) {
      incomingChannels.push(rec.channel);
      pushNote(m.globalPos, rec.note, "xwing");
    }
  }

  for (const m of ledger.memos) {
    if (m.globalPos >= ledger.leaves.length) continue;
    const expectedCm = ledger.leaves[m.globalPos];
    if (m.flags === MEMO_FLAG.DEPOSIT_SB || m.flags === MEMO_FLAG.SPEND_CHG_SB) {
      const dec = fvk.openSelfBackup(m.viewTag, m.payload, expectedCm);
      if (dec) pushNote(m.globalPos, dec, "self_backup");
    } else if (m.flags === MEMO_FLAG.DEFI_DST || m.flags === MEMO_FLAG.DEFI_REFUND) {
      const isRef = m.flags === MEMO_FLAG.DEFI_REFUND;
      const dec = fvk.openDefiDynMemoWatchOnly(isRef, m.viewTag, m.payload, expectedCm);
      if (dec) pushNote(m.globalPos, dec, isRef ? "defi_refund" : "defi_dst");
    } else if (m.flags === MEMO_FLAG.CONTACT_CH) {
      // `bobCh55` on `0x04 SpendMasp` / `0x14 FinishResumableSpend` writes flag `CONTACT_CH` for
      // repeat ContactChannel payments AND zero-KEM SelfBackup memos (bearer claim links & self-splits).
      const selfDec = fvk.openSelfBackup(m.viewTag, m.payload, expectedCm);
      if (selfDec) {
        pushNote(m.globalPos, selfDec, "self_backup");
      }
    }
  }
  const channelScan = scanContactChannelMemos(fvk.ivk, ledger, incomingChannels, seenPos, {
    maxRotations: opts?.maxChannelRotations,
    maxChecks: opts?.maxChannelChecks,
  });
  for (const hit of channelScan.hits) pushNote(hit.globalPos, hit.note, "contact_channel");

  notes.sort((a, b) => a.globalPos - b.globalPos);
  // Counted as unspent only when the amount is commitment-checked and the nullifier is known to be absent.
  const unspent = notes.filter(
    (n) => n.commitmentAuthenticated && n.nullifierBytes !== undefined && !isSpent(n.nullifierBytes),
  );
  return { notes, unspent, incomingChannels: channelScan.channels, channelScan: channelScan.status };
}

/** Merchant `IncomingViewingKey` Scanner (ZERO `spendSk`, ZERO `nk`): detects incoming X-Wing + ContactChannel payments & 88-bit `invRef`! */
export function scanLedgerWithIvk(
  ivk: IncomingViewingKey,
  ledger: AudrenLedgerState,
  maxChannelRotations = 64,
  opts?: {
    /** Defaults to `DEFAULT_MAX_CHANNEL_CHECKS`; `Infinity` never stops early. */
    maxChannelChecks?: number;
  },
): { notes: RecoveredNote[]; incomingChannels: ContactChannel[]; channelScan: ContactChannelScanStatus } {
  const notes: RecoveredNote[] = [];
  const incomingChannels: ContactChannel[] = [];
  const seenPos = new Set<number>();

  const scanner = ivk.buildXwingScanner();
  for (const m of ledger.mails) {
    if (m.globalPos >= ledger.leaves.length) continue;
    const expectedCm = ledger.leaves[m.globalPos];
    const rec = scanner.scanMail(m.mail, expectedCm);
    if (rec) {
      incomingChannels.push(rec.channel);
      if (!seenPos.has(m.globalPos)) {
        seenPos.add(m.globalPos);
        notes.push({
          globalPos: m.globalPos,
          rho: rec.note.rho,
          amount: rec.note.amount,
          assetId: rec.note.assetId,
          cm: rec.note.cm,
          invRef: rec.note.invRef,
          source: "xwing",
          commitmentAuthenticated: true,
        });
      }
    }
  }

  const channelScan = scanContactChannelMemos(ivk, ledger, incomingChannels, seenPos, {
    maxRotations: maxChannelRotations,
    maxChecks: opts?.maxChannelChecks,
  });
  for (const hit of channelScan.hits) {
    if (seenPos.has(hit.globalPos)) continue;
    seenPos.add(hit.globalPos);
    notes.push({
      globalPos: hit.globalPos,
      rho: hit.note.rho,
      amount: hit.note.amount,
      assetId: hit.note.assetId,
      cm: hit.note.cm,
      invRef: hit.note.invRef,
      source: "contact_channel",
      commitmentAuthenticated: true,
    });
  }
  notes.sort((a, b) => a.globalPos - b.globalPos);
  return { notes, incomingChannels: channelScan.channels, channelScan: channelScan.status };
}
