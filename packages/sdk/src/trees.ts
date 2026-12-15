/**
 * Zero-Indexer Pure `gMA` Trees (Depth-31 Commitment Tree + Depth-30 SHA-256 IMT),
 * `CompactLedgerPage`/`KemPage` Scanner, `ReadOnlyViewKey`, and `AudrenWallet`.
 */

import {
  COMPACT_DEP_MEMO_LEN,
  COMPACT_TX_MEMO_LEN,
  DEFAULT_PROGRAM_ID,
  DOM,
  IMT_DEPTH,
  IMT_WITNESS_LEN,
  KEM_ENTRY_LEN,
  MAGIC,
  PAGE_HDR_LEN,
  PAGE_LEN,
  POOL_LEN,
  POOL_OFF,
  TREE_DEPTH,
  WSOL_MINT,
  XWING_CT_LEN,
} from "./constants.js";
import { encodeCompactAddress, encodeFullAddress } from "./address.js";
import { deriveSpendingCard, type DerivedSpendingCard } from "./lms.js";
import {
  ContactChannelTable,
  decodeDepositMemo,
  decodeTxMemoBody,
  deriveChannelSs,
  deriveKb4,
  deriveKb8,
  probeDepositSelfViewTag,
  probeTxSelfViewTag,
} from "./memos.js";
import {
  bytesEqual,
  bytesToHex,
  deriveAssetIdKb,
  kemIdFromPk,
  kemPagePda,
  ledgerPagePda,
  poolPda,
  pubkeyBytes,
  sha256Slices,
  utf8,
} from "./pda.js";
import {
  computeNoteCmKb,
  computeNullifierKb,
  digestFromBytes,
  digestToBytes,
  DOM_NK,
  DOM_PK,
  DOM_STEALTH,
  merkleCompressKb,
  spongeHash1,
  spongeHash2,
  zeroDigestAt,
  type DigestKb,
} from "./poseidon2.js";
import { xwingDecapsulate, xwingDerivePublicKey } from "./xwing.js";

const ZERO_32 = new Uint8Array(32);

function cmp32(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function imtLeafHash(val: Uint8Array, nextVal: Uint8Array, nextIdx: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, nextIdx, true);
  return sha256Slices(utf8(DOM.IMT_LEAF), val, nextVal, b);
}

export function imtNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Slices(utf8(DOM.IMT_NODE), left, right);
}

export function verifyImtNonMembership(
  expectedNfRoot: Uint8Array,
  nf: Uint8Array,
  witness: Uint8Array,
): boolean {
  if (nf.length !== 32 || bytesEqual(nf, ZERO_32) || witness.length !== IMT_WITNESS_LEN) return false;
  const dv = new DataView(witness.buffer, witness.byteOffset, witness.byteLength);
  const lowIdx = dv.getBigUint64(0, true);
  const lowVal = witness.subarray(8, 40);
  const lowNextVal = witness.subarray(40, 72);
  const lowNextIdx = dv.getBigUint64(72, true);
  if (cmp32(nf, lowVal) <= 0) return false;
  if (!bytesEqual(lowNextVal, ZERO_32) && cmp32(nf, lowNextVal) >= 0) return false;
  let cur = imtLeafHash(lowVal, lowNextVal, lowNextIdx);
  let p = lowIdx;
  for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
    const sib = witness.subarray(80 + lvl * 32, 80 + (lvl + 1) * 32);
    cur = (p & 1n) === 0n ? imtNodeHash(cur, sib) : imtNodeHash(sib, cur);
    p >>= 1n;
  }
  return bytesEqual(cur, expectedNfRoot);
}

const IMT_ZEROS: Uint8Array[] = (() => {
  const arr: Uint8Array[] = [ZERO_32.slice()];
  for (let i = 1; i <= IMT_DEPTH; i++) arr.push(imtNodeHash(arr[i - 1], arr[i - 1]));
  return arr;
})();

export class CommitmentTree {
  private nodes: Map<bigint, DigestKb>[] = Array.from({ length: TREE_DEPTH + 1 }, () => new Map());
  nextBundleIdx = 0n;

  get(lvl: number, idx: bigint): DigestKb {
    return this.nodes[lvl].get(idx) ?? zeroDigestAt(lvl);
  }

  root(): DigestKb {
    return this.get(TREE_DEPTH, 0n);
  }

  rootBytes(): Uint8Array {
    return digestToBytes(this.root());
  }

  appendBundle(c0: DigestKb, c1: DigestKb, c2: DigestKb): bigint {
    const b = this.nextBundleIdx++;
    const base = b * 4n;
    const z0 = zeroDigestAt(0);
    const leaves = [c0, c1, c2, z0];
    for (let i = 0; i < 4; i++) {
      if (!bytesEqual(digestToBytes(leaves[i]), digestToBytes(z0))) {
        this.nodes[0].set(base + BigInt(i), leaves[i]);
      }
    }
    const h01 = merkleCompressKb(c0, c1);
    const h23 = bytesEqual(digestToBytes(c2), digestToBytes(z0))
      ? zeroDigestAt(1)
      : merkleCompressKb(c2, z0);
    this.nodes[1].set(base / 2n, h01);
    this.nodes[1].set(base / 2n + 1n, h23);
    let cur = merkleCompressKb(h01, h23);
    let idx = b;
    this.nodes[2].set(idx, cur);
    for (let lvl = 2; lvl < TREE_DEPTH; lvl++) {
      const sib = this.get(lvl, idx ^ 1n);
      cur = (idx & 1n) === 0n ? merkleCompressKb(cur, sib) : merkleCompressKb(sib, cur);
      idx >>= 1n;
      this.nodes[lvl + 1].set(idx, cur);
    }
    return b;
  }

  path(leafIdx: number): DigestKb[] {
    const out: DigestKb[] = [];
    let idx = BigInt(leafIdx);
    for (let lvl = 0; lvl < TREE_DEPTH; lvl++) {
      out.push(this.get(lvl, idx ^ 1n));
      idx >>= 1n;
    }
    return out;
  }
}

interface ImtLeaf {
  val: Uint8Array;
  nextVal: Uint8Array;
  nextIdx: bigint;
}

export class IndexedNullifierTree {
  private nodes: Map<bigint, Uint8Array>[] = Array.from({ length: IMT_DEPTH + 1 }, () => new Map());
  private leaves: ImtLeaf[] = [{ val: ZERO_32.slice(), nextVal: ZERO_32.slice(), nextIdx: 0n }];
  private sorted: { hex: string; val: Uint8Array; idx: bigint }[] = [
    { hex: bytesToHex(ZERO_32), val: ZERO_32.slice(), idx: 0n },
  ];

  constructor(initSentinel = true) {
    if (initSentinel) this.setLeaf(0n, imtLeafHash(ZERO_32, ZERO_32, 0n));
  }

  private getNode(lvl: number, idx: bigint): Uint8Array {
    return this.nodes[lvl].get(idx) ?? IMT_ZEROS[lvl];
  }

  root(): Uint8Array {
    return this.getNode(IMT_DEPTH, 0n);
  }

  private setLeaf(idx: bigint, hash: Uint8Array): void {
    this.nodes[0].set(idx, hash);
    let cur = hash;
    let p = idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      const sib = this.getNode(lvl, p ^ 1n);
      cur = (p & 1n) === 0n ? imtNodeHash(cur, sib) : imtNodeHash(sib, cur);
      p >>= 1n;
      this.nodes[lvl + 1].set(p, cur);
    }
  }

  private proof(idx: bigint): Uint8Array[] {
    const out: Uint8Array[] = [];
    let p = idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      out.push(this.getNode(lvl, p ^ 1n));
      p >>= 1n;
    }
    return out;
  }

  private findLowPos(val: Uint8Array): number {
    let lo = 0;
    let hi = this.sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (cmp32(this.sorted[mid].val, val) < 0) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }

  insert(nf: Uint8Array): Uint8Array {
    if (bytesEqual(nf, ZERO_32)) throw new Error("zero nullifier forbidden");
    const pos = this.findLowPos(nf);
    if (pos < 0) throw new Error("nullifier out of order");
    const lowEntry = this.sorted[pos];
    if (pos + 1 < this.sorted.length && bytesEqual(this.sorted[pos + 1].val, nf)) {
      throw new Error("nullifier already spent");
    }
    const lowIdx = lowEntry.idx;
    const oldLow = { ...this.leaves[Number(lowIdx)] };
    const sibs = this.proof(lowIdx);

    const witness = new Uint8Array(IMT_WITNESS_LEN);
    const dv = new DataView(witness.buffer);
    dv.setBigUint64(0, lowIdx, true);
    witness.set(oldLow.val, 8);
    witness.set(oldLow.nextVal, 40);
    dv.setBigUint64(72, oldLow.nextIdx, true);
    for (let i = 0; i < IMT_DEPTH; i++) witness.set(sibs[i], 80 + i * 32);

    const newIdx = BigInt(this.leaves.length);
    const updLow: ImtLeaf = { val: oldLow.val, nextVal: nf.slice(), nextIdx: newIdx };
    const newLeaf: ImtLeaf = { val: nf.slice(), nextVal: oldLow.nextVal, nextIdx: oldLow.nextIdx };
    this.leaves[Number(lowIdx)] = updLow;
    this.leaves.push(newLeaf);
    this.sorted.splice(pos + 1, 0, { hex: bytesToHex(nf), val: nf.slice(), idx: newIdx });
    this.setLeaf(lowIdx, imtLeafHash(updLow.val, updLow.nextVal, updLow.nextIdx));
    this.setLeaf(newIdx, imtLeafHash(newLeaf.val, newLeaf.nextVal, newLeaf.nextIdx));
    return witness;
  }

  nonMembershipWitness(nf: Uint8Array): Uint8Array {
    if (bytesEqual(nf, ZERO_32)) throw new Error("zero nullifier forbidden");
    const pos = this.findLowPos(nf);
    if (pos < 0) throw new Error("nullifier out of order");
    if (pos + 1 < this.sorted.length && bytesEqual(this.sorted[pos + 1].val, nf)) {
      throw new Error("nullifier already spent");
    }
    const lowIdx = this.sorted[pos].idx;
    const oldLow = this.leaves[Number(lowIdx)];
    const sibs = this.proof(lowIdx);
    const witness = new Uint8Array(IMT_WITNESS_LEN);
    const dv = new DataView(witness.buffer);
    dv.setBigUint64(0, lowIdx, true);
    witness.set(oldLow.val, 8);
    witness.set(oldLow.nextVal, 40);
    dv.setBigUint64(72, oldLow.nextIdx, true);
    for (let i = 0; i < IMT_DEPTH; i++) witness.set(sibs[i], 80 + i * 32);
    return witness;
  }

  /**
   * Generate sequential witnesses `(w0, w1)` for a 2-nullifier transaction in O(IMT_DEPTH)
   * time and O(IMT_DEPTH) memory using a sparse node overlay — ZERO full-tree cloning!
   */
  preparePair(nf0: Uint8Array, nf1: Uint8Array): [Uint8Array, Uint8Array] {
    if (bytesEqual(nf0, ZERO_32) || bytesEqual(nf1, ZERO_32) || bytesEqual(nf0, nf1)) {
      throw new Error("invalid or duplicate nullifier pair");
    }
    const w0 = this.nonMembershipWitness(nf0);
    const dv0 = new DataView(w0.buffer);
    const low0Idx = dv0.getBigUint64(0, true);
    const oldLow0 = this.leaves[Number(low0Idx)];
    const new0Idx = BigInt(this.leaves.length);
    const updLow0: ImtLeaf = { val: oldLow0.val, nextVal: nf0, nextIdx: new0Idx };
    const newLeaf0: ImtLeaf = { val: nf0, nextVal: oldLow0.nextVal, nextIdx: oldLow0.nextIdx };

    // Sparse O(IMT_DEPTH) overlay for the temporary insertion of nf0
    const overlay: Map<bigint, Uint8Array>[] = Array.from({ length: IMT_DEPTH + 1 }, () => new Map());
    const getOv = (lvl: number, idx: bigint): Uint8Array =>
      overlay[lvl].get(idx) ?? this.getNode(lvl, idx);
    const setOv = (idx: bigint, hash: Uint8Array) => {
      overlay[0].set(idx, hash);
      let cur = hash;
      let p = idx;
      for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
        const sib = getOv(lvl, p ^ 1n);
        cur = (p & 1n) === 0n ? imtNodeHash(cur, sib) : imtNodeHash(sib, cur);
        p >>= 1n;
        overlay[lvl + 1].set(p, cur);
      }
    };
    setOv(low0Idx, imtLeafHash(updLow0.val, updLow0.nextVal, updLow0.nextIdx));
    setOv(new0Idx, imtLeafHash(newLeaf0.val, newLeaf0.nextVal, newLeaf0.nextIdx));

    // Find predecessor of nf1 considering both base sorted entries and newly inserted nf0
    const pos1 = this.findLowPos(nf1);
    if (pos1 < 0) throw new Error("nullifier out of order");
    if (pos1 + 1 < this.sorted.length && bytesEqual(this.sorted[pos1 + 1].val, nf1)) {
      throw new Error("nullifier already spent");
    }
    const baseLow1 = this.sorted[pos1];
    let low1Idx = baseLow1.idx;
    let low1Leaf: ImtLeaf = low1Idx === low0Idx ? updLow0 : this.leaves[Number(low1Idx)];
    if (cmp32(nf0, nf1) < 0 && cmp32(baseLow1.val, nf0) < 0) {
      low1Idx = new0Idx;
      low1Leaf = newLeaf0;
    }

    const w1 = new Uint8Array(IMT_WITNESS_LEN);
    const dv1 = new DataView(w1.buffer);
    dv1.setBigUint64(0, low1Idx, true);
    w1.set(low1Leaf.val, 8);
    w1.set(low1Leaf.nextVal, 40);
    dv1.setBigUint64(72, low1Leaf.nextIdx, true);
    let p1 = low1Idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      w1.set(getOv(lvl, p1 ^ 1n), 80 + lvl * 32);
      p1 >>= 1n;
    }
    return [w0, w1];
  }
}

export type LedgerRecord =
  | { kind: "deposit"; bidx: bigint; cm0: Uint8Array; memo21: Uint8Array }
  | { kind: "transact"; bidx: bigint; nOut: number; nf0: Uint8Array; nf1: Uint8Array; cms: Uint8Array[]; memos: Uint8Array[] }
  | { kind: "exit"; nf0: Uint8Array; nf1: Uint8Array };

export interface KemEntry {
  bidx: bigint;
  slot: number;
  ct: Uint8Array;
}

export interface RecoveredNote {
  leafIdx: number;
  amount: bigint;
  eph: DigestKb;
  blind4: Uint32Array;
  assetId: DigestKb;
  nullifier: Uint8Array;
}

export interface GmaRpcAccountReader {
  getAccountInfo(address: string, commitment?: string): Promise<{ data: Uint8Array; lamports: bigint; owner: string } | null>;
  getMultipleAccounts(addresses: string[], commitment?: string): Promise<Array<Uint8Array | null>>;
}

export interface GmaSyncResult {
  ledger: GmaLedgerState;
  poolPda: string;
  poolData: Uint8Array;
  ledgerPages: Uint8Array[];
  kemPages: Array<Uint8Array | null>;
  ledgerPageSeq: number;
  kemPageSeq: number;
  nextBundleIdx: bigint;
  incremental: boolean;
  pagesFetched: number;
}

export interface HistoricalLedgerSnapshot {
  slot: bigint;
  recordCount: number;
  cmRoot: Uint8Array;
  nfRoot: Uint8Array;
  cmTree: CommitmentTree;
  imt: IndexedNullifierTree;
  spentNfs: Set<string>;
}

export class GmaLedgerState {
  constructor(
    readonly records: LedgerRecord[],
    readonly kems: KemEntry[],
    readonly cmTree: CommitmentTree,
    readonly imt: IndexedNullifierTree,
    readonly spentNfs: Set<string>,
  ) {}

  /**
   * Reconstruct and root-verify pool state from raw `PoolState`, `CompactLedgerPage #0..=ledgerSeq`,
   * and `KemPage #0..=kemSeq` account buffers.
   *
   * Fresh-pool vs missing-RPC distinction:
   * - Passing `[]` when the pool already has bundles fails closed so callers cannot silently skip querying `KemPage #0`.
   * - Passing `[null]` (exact slot count `kemSeq + 1 === 1` with `null` in slot 0) when `kemSeq === 0` and zero
   *   ledger `Transact` records reference a KEM capsule succeeds cleanly — representing a fresh self-deposit pool
   *   where Solana RPC explicitly confirmed `KemPage #0` has never been created on-chain yet.
   * - Any `null` slot when `kemSeq > 0`, `expSeq > 0`, or `minExpectedKems > 0` fails closed immediately.
   */
  static fromPagesVerified(
    poolData: Uint8Array,
    ledgerPages: ReadonlyArray<Uint8Array>,
    kemPages: ReadonlyArray<Uint8Array | null | undefined>,
  ): GmaLedgerState {
    if (poolData.length < POOL_LEN || !bytesEqual(poolData.subarray(0, 8), utf8(MAGIC.POOL))) {
      throw new Error("Invalid PoolState");
    }
    const pdv = new DataView(poolData.buffer, poolData.byteOffset, poolData.byteLength);
    const expectedLedgerSeq = pdv.getUint32(POOL_OFF.LEDGER_SEQ, true);
    const expectedKemSeq = pdv.getUint32(POOL_OFF.KEM_SEQ, true);
    const expectedBundles = pdv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true);
    if ((expectedBundles > 0n || ledgerPages.length > 0) && ledgerPages.length !== expectedLedgerSeq + 1) {
      throw new Error(
        `Incomplete CompactLedgerPage sequence: expected ${expectedLedgerSeq + 1} pages (0..=${expectedLedgerSeq}), got ${ledgerPages.length}`,
      );
    }
    if (expectedKemSeq > 0 && kemPages.length !== expectedKemSeq + 1) {
      throw new Error(
        `Incomplete KemPage sequence: expected ${expectedKemSeq + 1} pages (0..=${expectedKemSeq}), got ${kemPages.length}`,
      );
    }
    const cmTree = new CommitmentTree();
    const imt = new IndexedNullifierTree();
    const spentNfs = new Set<string>();
    const records: LedgerRecord[] = [];
    const z0 = zeroDigestAt(0);
    let minExpectedKems = 0;

    for (let expSeq = 0; expSeq < ledgerPages.length; expSeq++) {
      const d = ledgerPages[expSeq];
      if (d.length !== PAGE_LEN || !bytesEqual(d.subarray(0, 8), utf8(MAGIC.LEDGER))) {
        throw new Error(`Invalid CompactLedgerPage #${expSeq}`);
      }
      const dv = new DataView(d.buffer, d.byteOffset, PAGE_LEN);
      if (dv.getUint32(8, true) !== expSeq) throw new Error("Ledger page sequence mismatch");
      const cur = dv.getUint32(12, true);
      let p = PAGE_HDR_LEN;
      while (p + 2 <= cur) {
        const rlen = dv.getUint16(p, true);
        p += 2;
        const rec = d.subarray(p, p + rlen);
        p += rlen;
        const kind = rec[0];
        if (kind === 1) {
          const cm0 = rec.slice(1, 33);
          const memo21 = rec.slice(33, 33 + COMPACT_DEP_MEMO_LEN);
          const bidx = cmTree.appendBundle(digestFromBytes(cm0)!, z0, z0);
          records.push({ kind: "deposit", bidx, cm0, memo21 });
        } else if (kind === 2) {
          const nOut = rec[1] & 0x03;
          minExpectedKems += (rec[1] >> 2) & 0x03;
          const nf0 = rec.slice(2, 34);
          const nf1 = rec.slice(34, 66);
          imt.insert(nf0);
          imt.insert(nf1);
          spentNfs.add(bytesToHex(nf0));
          spentNfs.add(bytesToHex(nf1));
          const cms: Uint8Array[] = [new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)];
          let q = 66;
          for (let i = 0; i < nOut; i++) {
            cms[i] = rec.slice(q, q + 32);
            q += 32;
          }
          const memos: Uint8Array[] = [];
          for (let i = 0; i < nOut; i++) {
            memos.push(rec.slice(q, q + COMPACT_TX_MEMO_LEN));
            q += COMPACT_TX_MEMO_LEN;
          }
          const bidx = cmTree.appendBundle(
            nOut >= 1 ? digestFromBytes(cms[0])! : z0,
            nOut >= 2 ? digestFromBytes(cms[1])! : z0,
            nOut >= 3 ? digestFromBytes(cms[2])! : z0,
          );
          records.push({ kind: "transact", bidx, nOut, nf0, nf1, cms, memos });
        } else if (kind === 3) {
          const nf0 = rec.slice(1, 33);
          const nf1 = rec.slice(33, 65);
          imt.insert(nf0);
          imt.insert(nf1);
          spentNfs.add(bytesToHex(nf0));
          spentNfs.add(bytesToHex(nf1));
          records.push({ kind: "exit", nf0, nf1 });
        } else {
          throw new Error(`Unknown ledger record kind ${kind}`);
        }
      }
    }

    if (cmTree.nextBundleIdx !== expectedBundles) {
      throw new Error(`Reconstructed bundle count (${cmTree.nextBundleIdx}) diverges from PoolState (${expectedBundles})!`);
    }
    if (!bytesEqual(cmTree.rootBytes(), poolData.subarray(POOL_OFF.CM_ROOT, POOL_OFF.CM_ROOT + 32))) {
      throw new Error("Reconstructed cm_root diverges from on-chain PoolState!");
    }
    if (!bytesEqual(imt.root(), poolData.subarray(POOL_OFF.NF_ROOT, POOL_OFF.NF_ROOT + 32))) {
      throw new Error("Reconstructed nf_root diverges from on-chain PoolState!");
    }

    if ((expectedBundles > 0n || expectedKemSeq > 0 || minExpectedKems > 0) && kemPages.length !== expectedKemSeq + 1) {
      throw new Error(
        `Incomplete KemPage sequence: expected ${expectedKemSeq + 1} slot(s) (0..=${expectedKemSeq}), got ${kemPages.length}. Query KemPage #0 from RPC and pass null in slot 0 if uninitialized on-chain.`,
      );
    }
    const kems: KemEntry[] = [];
    for (let expSeq = 0; expSeq < kemPages.length; expSeq++) {
      const d = kemPages[expSeq];
      if (d == null) {
        if (expSeq === 0 && expectedKemSeq === 0 && minExpectedKems === 0) {
          // Confirmed absent on-chain on a fresh pool that has not emitted any X-Wing capsule yet.
          continue;
        }
        throw new Error(`Missing KemPage #${expSeq}: expected initialized KemPage account`);
      }
      if (d.length !== PAGE_LEN || !bytesEqual(d.subarray(0, 8), utf8(MAGIC.KEM_PAGE))) {
        throw new Error(`Invalid KemPage #${expSeq}`);
      }
      const dv = new DataView(d.buffer, d.byteOffset, PAGE_LEN);
      if (dv.getUint32(8, true) !== expSeq) throw new Error("KemPage sequence mismatch");
      const cur = dv.getUint32(12, true);
      let p = PAGE_HDR_LEN;
      while (p + 2 <= cur) {
        const rlen = dv.getUint16(p, true);
        p += 2;
        if (rlen !== KEM_ENTRY_LEN) throw new Error("Invalid KEM entry length");
        const rec = d.subarray(p, p + rlen);
        const rdv = new DataView(rec.buffer, rec.byteOffset, rlen);
        kems.push({
          bidx: rdv.getBigUint64(0, true),
          slot: rec[8],
          ct: rec.slice(9, 9 + XWING_CT_LEN),
        });
        p += rlen;
      }
    }
    if (kems.length < minExpectedKems) {
      throw new Error(
        `Incomplete KEM recovery: verified ledger references at least ${minExpectedKems} X-Wing capsules, recovered only ${kems.length}`,
      );
    }

    return new GmaLedgerState(records, kems, cmTree, imt, spentNfs);
  }

  /**
   * Direct zero-indexer cold sync from any ordinary Solana RPC (`getMultipleAccounts`).
   * Works cleanly on both fresh self-deposit pools (uninitialized `KemPage #0`) and populated pools.
   */
  static async syncFromRpc(
    rpc: GmaRpcAccountReader,
    programId: string = DEFAULT_PROGRAM_ID,
    commitment = "confirmed",
  ): Promise<GmaSyncResult> {
    const pda = poolPda(programId).address;
    const poolAcc = await rpc.getAccountInfo(pda, commitment);
    if (!poolAcc || poolAcc.data.length < POOL_LEN) {
      throw new Error(`Pool #0 (${pda}) is not initialized.`);
    }
    const pdv = new DataView(poolAcc.data.buffer, poolAcc.data.byteOffset, poolAcc.data.byteLength);
    const nextBundleIdx = pdv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true);
    const ledgerPageSeq = pdv.getUint32(POOL_OFF.LEDGER_SEQ, true);
    const kemPageSeq = pdv.getUint32(POOL_OFF.KEM_SEQ, true);

    const lAddrs = Array.from({ length: ledgerPageSeq + 1 }, (_, i) => ledgerPagePda(programId, i).address);
    const kAddrs = Array.from({ length: kemPageSeq + 1 }, (_, i) => kemPagePda(programId, i).address);
    const allAddrs = [...lAddrs, ...kAddrs];
    const allRaw: Array<Uint8Array | null> = [];
    for (let i = 0; i < allAddrs.length; i += 100) {
      const slice = allAddrs.slice(i, i + 100);
      const chunk = await rpc.getMultipleAccounts(slice, commitment);
      if (chunk.length !== slice.length) {
        throw new Error(
          `Incomplete RPC getMultipleAccounts response: expected ${slice.length} accounts, got ${chunk.length}.`,
        );
      }
      allRaw.push(...chunk);
    }

    const ledgerPages: Uint8Array[] = [];
    for (let i = 0; i < lAddrs.length; i++) {
      const raw = allRaw[i];
      if (!raw) {
        if (i === 0 && ledgerPageSeq === 0 && nextBundleIdx === 0n) continue;
        throw new Error(`Incomplete pool sync: CompactLedgerPage #${i} missing from RPC.`);
      }
      ledgerPages.push(raw);
    }
    const kemPages: Array<Uint8Array | null> = allRaw.slice(lAddrs.length, lAddrs.length + kAddrs.length);
    const ledger = GmaLedgerState.fromPagesVerified(poolAcc.data, ledgerPages, kemPages);
    return {
      ledger,
      poolPda: pda,
      poolData: poolAcc.data,
      ledgerPages,
      kemPages,
      ledgerPageSeq,
      kemPageSeq,
      nextBundleIdx,
      incremental: false,
      pagesFetched: allAddrs.length,
    };
  }

  /**
   * Warm / incremental `gMA` sync: fetches ONLY `PoolState` plus the active and newly rolled pages
   * since `prev`, verifies BOTH consensus roots against on-chain `PoolState`, and automatically
   * falls back to a full cold rescan on reorg or root divergence.
   */
  static async syncIncrementalFromRpc(
    prev: GmaSyncResult | null,
    rpc: GmaRpcAccountReader,
    programId: string = DEFAULT_PROGRAM_ID,
    commitment = "confirmed",
  ): Promise<GmaSyncResult> {
    if (!prev || prev.poolData.length < POOL_LEN) {
      return GmaLedgerState.syncFromRpc(rpc, programId, commitment);
    }
    const pda = poolPda(programId).address;
    const poolAcc = await rpc.getAccountInfo(pda, commitment);
    if (!poolAcc || poolAcc.data.length < POOL_LEN) {
      throw new Error(`Pool #0 (${pda}) is not initialized.`);
    }
    const pdv = new DataView(poolAcc.data.buffer, poolAcc.data.byteOffset, poolAcc.data.byteLength);
    const nextBundleIdx = pdv.getBigUint64(POOL_OFF.NEXT_BUNDLE, true);
    const ledgerPageSeq = pdv.getUint32(POOL_OFF.LEDGER_SEQ, true);
    const kemPageSeq = pdv.getUint32(POOL_OFF.KEM_SEQ, true);

    // Fast path: identical roots and counters -> 0 page fetches!
    if (
      nextBundleIdx === prev.nextBundleIdx &&
      ledgerPageSeq === prev.ledgerPageSeq &&
      kemPageSeq === prev.kemPageSeq &&
      bytesEqual(
        poolAcc.data.subarray(POOL_OFF.CM_ROOT, POOL_OFF.CM_ROOT + 32),
        prev.poolData.subarray(POOL_OFF.CM_ROOT, POOL_OFF.CM_ROOT + 32),
      ) &&
      bytesEqual(
        poolAcc.data.subarray(POOL_OFF.NF_ROOT, POOL_OFF.NF_ROOT + 32),
        prev.poolData.subarray(POOL_OFF.NF_ROOT, POOL_OFF.NF_ROOT + 32),
      )
    ) {
      return { ...prev, poolData: poolAcc.data, incremental: true, pagesFetched: 0 };
    }

    // Reorg / rollback check -> full cold rescan.
    if (
      nextBundleIdx < prev.nextBundleIdx ||
      ledgerPageSeq < prev.ledgerPageSeq ||
      kemPageSeq < prev.kemPageSeq ||
      prev.ledgerPages.length === 0
    ) {
      return GmaLedgerState.syncFromRpc(rpc, programId, commitment);
    }

    const startLedger = Math.max(0, prev.ledgerPages.length - 1);
    const startKem = Math.max(0, prev.kemPages.length - 1);
    const lAddrs = Array.from(
      { length: ledgerPageSeq - startLedger + 1 },
      (_, idx) => ledgerPagePda(programId, startLedger + idx).address,
    );
    const kAddrs = Array.from(
      { length: kemPageSeq - startKem + 1 },
      (_, idx) => kemPagePda(programId, startKem + idx).address,
    );
    const fetchAddrs = [...lAddrs, ...kAddrs];
    const fetched: Array<Uint8Array | null> = [];
    for (let i = 0; i < fetchAddrs.length; i += 100) {
      const slice = fetchAddrs.slice(i, i + 100);
      const chunk = await rpc.getMultipleAccounts(slice, commitment);
      if (chunk.length !== slice.length) {
        throw new Error(
          `Incomplete RPC getMultipleAccounts response during incremental sync: expected ${slice.length} accounts, got ${chunk.length}.`,
        );
      }
      fetched.push(...chunk);
    }

    const mergedLedger = prev.ledgerPages.slice(0, startLedger);
    for (let i = 0; i < lAddrs.length; i++) {
      const raw = fetched[i];
      if (!raw) return GmaLedgerState.syncFromRpc(rpc, programId, commitment);
      mergedLedger.push(raw);
    }
    const mergedKem: Array<Uint8Array | null> = prev.kemPages.slice(0, startKem);
    for (let i = 0; i < kAddrs.length; i++) {
      const raw = fetched[lAddrs.length + i];
      if (raw === undefined) {
        throw new Error("Incomplete KemPage sequence during incremental sync.");
      }
      mergedKem.push(raw);
    }

    try {
      const ledger = GmaLedgerState.fromPagesVerified(poolAcc.data, mergedLedger, mergedKem);
      return {
        ledger,
        poolPda: pda,
        poolData: poolAcc.data,
        ledgerPages: mergedLedger,
        kemPages: mergedKem,
        ledgerPageSeq,
        kemPageSeq,
        nextBundleIdx,
        incremental: true,
        pagesFetched: fetchAddrs.length,
      };
    } catch {
      // Any inconsistency triggers an automatic full cold verification rescan.
      return GmaLedgerState.syncFromRpc(rpc, programId, commitment);
    }
  }

  /**
   * Reconstruct the exact historical `(cmRoot, nfRoot, cmTree, imt)` after the first `recordCount`
   * verified ledger records — enabling zero-TX historical balance proofs against an agreed finalized
   * snapshot even after the underlying notes have since been spent.
   */
  reconstructHistoricalSnapshot(recordCount: number, slot = 0n): HistoricalLedgerSnapshot {
    if (!Number.isInteger(recordCount) || recordCount < 0 || recordCount > this.records.length) {
      throw new RangeError(`recordCount must be in 0..=${this.records.length}, got ${recordCount}`);
    }
    const cmTree = new CommitmentTree();
    const imt = new IndexedNullifierTree();
    const spentNfs = new Set<string>();
    const z0 = zeroDigestAt(0);
    for (let i = 0; i < recordCount; i++) {
      const r = this.records[i];
      if (r.kind === "deposit") {
        cmTree.appendBundle(digestFromBytes(r.cm0)!, z0, z0);
      } else if (r.kind === "transact") {
        imt.insert(r.nf0);
        imt.insert(r.nf1);
        spentNfs.add(bytesToHex(r.nf0));
        spentNfs.add(bytesToHex(r.nf1));
        cmTree.appendBundle(
          r.nOut >= 1 ? digestFromBytes(r.cms[0])! : z0,
          r.nOut >= 2 ? digestFromBytes(r.cms[1])! : z0,
          r.nOut >= 3 ? digestFromBytes(r.cms[2])! : z0,
        );
      } else {
        imt.insert(r.nf0);
        imt.insert(r.nf1);
        spentNfs.add(bytesToHex(r.nf0));
        spentNfs.add(bytesToHex(r.nf1));
      }
    }
    return {
      slot,
      recordCount,
      cmRoot: cmTree.rootBytes(),
      nfRoot: imt.root(),
      cmTree,
      imt,
      spentNfs,
    };
  }
}

export class ReadOnlyViewKey {
  constructor(
    readonly spendPk: DigestKb,
    readonly nk: DigestKb,
    readonly selfSs: Uint8Array,
    readonly xwingSeed: Uint8Array,
    readonly xwingPk: Uint8Array,
  ) {}

  get compactAddress(): string {
    return encodeCompactAddress(digestToBytes(this.spendPk), kemIdFromPk(this.xwingPk));
  }

  get fullAddress(): string {
    return encodeFullAddress(digestToBytes(this.spendPk), this.xwingPk);
  }

  recoverFromGma(
    gma: GmaLedgerState,
    knownAssets: DigestKb[],
  ): {
    unspent: RecoveredNote[];
    channels: number;
    unknownMintHints: Array<{ bidx: bigint; slot: number; mtag: number }>;
  } {
    const byBidx = new Map<bigint, LedgerRecord>();
    for (const r of gma.records) {
      if (r.kind === "deposit" || r.kind === "transact") byBidx.set(r.bidx, r);
    }
    const table = new ContactChannelTable();
    for (const ke of gma.kems) {
      const xss = xwingDecapsulate(this.xwingSeed, ke.ct);
      const chSs = deriveChannelSs(xss);
      const r = byBidx.get(ke.bidx);
      if (!r) continue;
      let valid = false;
      if (r.kind === "deposit") {
        valid = ke.slot === 0 && decodeDepositMemo(chSs, this.spendPk, r.cm0, r.memo21, knownAssets, false) !== null;
      } else if (r.kind === "transact") {
        valid =
          ke.slot < r.nOut &&
          decodeTxMemoBody(chSs, r.nf0, ke.slot, this.spendPk, r.cms[ke.slot], r.memos[ke.slot], knownAssets) !== null;
      }
      if (valid) table.registerChannel(chSs);
    }

    const unspent: RecoveredNote[] = [];
    const unknownMintHints: Array<{ bidx: bigint; slot: number; mtag: number }> = [];
    for (const r of gma.records) {
      if (r.kind === "deposit") {
        const note = table.tryDecryptDeposit(this.selfSs, this.spendPk, r.cm0, r.memo21, knownAssets);
        if (note) {
          const leafIdx = Number(r.bidx * 4n);
          const nf = digestToBytes(computeNullifierKb(this.nk, digestFromBytes(r.cm0)!, leafIdx));
          if (!gma.spentNfs.has(bytesToHex(nf))) {
            unspent.push({ leafIdx, amount: note.amount, eph: note.eph, blind4: note.blind4, assetId: note.assetId, nullifier: nf });
          }
        } else {
          const probe = probeDepositSelfViewTag(this.selfSs, r.memo21);
          if (probe.matched) {
            const leafIdx = Number(r.bidx * 4n);
            const nf = digestToBytes(computeNullifierKb(this.nk, digestFromBytes(r.cm0)!, leafIdx));
            if (!gma.spentNfs.has(bytesToHex(nf))) {
              unknownMintHints.push({ bidx: r.bidx, slot: 0, mtag: probe.mtag });
            }
          }
        }
      } else if (r.kind === "transact") {
        for (let slot = 0; slot < r.nOut; slot++) {
          const note = table.tryDecryptTx(this.selfSs, this.spendPk, r.nf0, slot, r.cms[slot], r.memos[slot], knownAssets);
          if (note) {
            const leafIdx = Number(r.bidx * 4n + BigInt(slot));
            const nf = digestToBytes(computeNullifierKb(this.nk, digestFromBytes(r.cms[slot])!, leafIdx));
            if (!gma.spentNfs.has(bytesToHex(nf))) {
              unspent.push({ leafIdx, amount: note.amount, eph: note.eph, blind4: note.blind4, assetId: note.assetId, nullifier: nf });
            }
          } else {
            const probe = probeTxSelfViewTag(this.selfSs, r.nf0, slot, r.memos[slot]);
            if (probe.matched) {
              const leafIdx = Number(r.bidx * 4n + BigInt(slot));
              const nf = digestToBytes(computeNullifierKb(this.nk, digestFromBytes(r.cms[slot])!, leafIdx));
              if (!gma.spentNfs.has(bytesToHex(nf))) {
                unknownMintHints.push({ bidx: r.bidx, slot, mtag: probe.mtag });
              }
            }
          }
        }
      }
    }
    return { unspent, channels: table.length, unknownMintHints };
  }
}

export class AudrenWallet {
  private readonly masterSeed: Uint8Array;
  readonly spendSk: DigestKb;
  readonly view: ReadOnlyViewKey;

  private constructor(masterSeed: Uint8Array, spendSk: DigestKb, view: ReadOnlyViewKey) {
    this.masterSeed = masterSeed;
    this.spendSk = spendSk;
    this.view = view;
  }

  static fromSeed(masterSeed: Uint8Array): AudrenWallet {
    if (masterSeed.length !== 32) throw new Error("masterSeed must be 32 bytes");
    const spendSk = deriveKb8(DOM.SPEND_SK, masterSeed, utf8("0"));
    const spendPk = spongeHash1(DOM_PK, spendSk);
    const nk = spongeHash1(DOM_NK, spendSk);
    const selfSs = sha256Slices(utf8(DOM.SELF_SS), masterSeed);
    const xwingSeed = sha256Slices(utf8(DOM.XWING_SEED), masterSeed);
    const xwingPk = xwingDerivePublicKey(xwingSeed);
    return new AudrenWallet(masterSeed.slice(), spendSk, new ReadOnlyViewKey(spendPk, nk, selfSs, xwingSeed, xwingPk));
  }

  deriveSpendingCard(cardNonce: bigint): DerivedSpendingCard {
    return deriveSpendingCard(this.masterSeed, digestToBytes(this.view.spendPk), cardNonce);
  }

  /**
   * Unified 100% Zero-Indexer Cold Recovery from `masterSeed` alone:
   * recovers ordinary deposits, self-memos, X-Wing Contact Channels, AND all `0x16 EmergencySweepCard`
   * token + shielded-rent notes for cards `0..maxCards`!
   */
  recoverAllFromGma(
    gma: GmaLedgerState,
    knownMints: Array<string | Uint8Array>,
    maxCards = 16,
    startCardNonce = 0,
    cardCompatibleMints?: Array<string | Uint8Array>,
  ): {
    unspent: RecoveredNote[];
    channels: number;
    unknownMintHints: Array<{ bidx: bigint; slot: number; mtag: number }>;
    coverage: { mintsScanned: number; cardNonceStart: number; cardNonceEnd: number; kemEntriesScanned: number };
  } {
    const dedupMintBytes = (list: Array<string | Uint8Array>): Uint8Array[] => {
      const seen = new Set<string>();
      const out: Uint8Array[] = [];
      for (const m of list) {
        const b = pubkeyBytes(m);
        const k = bytesToHex(b);
        if (!seen.has(k)) {
          seen.add(k);
          out.push(b);
        }
      }
      return out;
    };
    const mintBytes = dedupMintBytes(knownMints);
    const wsolBytes = pubkeyBytes(WSOL_MINT);
    if (!mintBytes.some((m) => bytesEqual(m, wsolBytes))) {
      mintBytes.push(wsolBytes);
    }
    const assetCache = new Map<string, DigestKb>();
    const getAssetId = (mb: Uint8Array): DigestKb => {
      const k = bytesToHex(mb);
      let hit = assetCache.get(k);
      if (!hit) {
        hit = deriveAssetIdKb(mb);
        assetCache.set(k, hit);
      }
      return hit;
    };
    const wsolAsset = getAssetId(wsolBytes);
    const knownAssets: DigestKb[] = mintBytes.map(getAssetId);
    const cardMintBytes = cardCompatibleMints ? dedupMintBytes(cardCompatibleMints) : mintBytes;
    if (!cardMintBytes.some((m) => bytesEqual(m, wsolBytes))) cardMintBytes.push(wsolBytes);

    const { unspent, channels, unknownMintHints } = this.view.recoverFromGma(gma, knownAssets);
    const seenLeaves = new Set<number>(unspent.map((n) => n.leafIdx));

    interface EmProbe {
      recSweep: Uint8Array;
      mint: Uint8Array;
      isRent: boolean;
      closeCard: boolean;
      maskAmt: bigint;
      maskMtag: number;
      assetId: DigestKb;
    }
    const vtMap = new Map<string, EmProbe[]>();
    const addProbe = (vt: Uint8Array, p: EmProbe) => {
      const k = bytesToHex(vt);
      const arr = vtMap.get(k);
      if (arr) arr.push(p);
      else vtMap.set(k, [p]);
    };

    for (let cn = startCardNonce; cn < startCardNonce + maxCards; cn++) {
      const cnb = new Uint8Array(8);
      new DataView(cnb.buffer).setBigUint64(0, BigInt(cn), true);
      const recClose = sha256Slices(utf8(DOM.REC_CLOSE), this.masterSeed, cnb);
      const recSweep = sha256Slices(utf8(DOM.REC_SWEEP), recClose);
      for (const mint of cardMintBytes) {
        const tokAsset = getAssetId(mint);
        const padT = sha256Slices(utf8(DOM.REC_PAD_T), recSweep, mint);
        const dvT = new DataView(padT.buffer, padT.byteOffset, padT.byteLength);
        addProbe(padT.subarray(0, 3), {
          recSweep,
          mint,
          isRent: false,
          closeCard: false,
          maskAmt: dvT.getBigUint64(3, true),
          maskMtag: dvT.getUint16(11, true),
          assetId: tokAsset,
        });
        for (const closeCard of [false, true]) {
          const rsalt = new Uint8Array(33);
          rsalt.set(mint, 0);
          rsalt[32] = closeCard ? 1 : 0;
          const padR = sha256Slices(utf8(DOM.REC_PAD_R), recSweep, rsalt);
          const dvR = new DataView(padR.buffer, padR.byteOffset, padR.byteLength);
          addProbe(padR.subarray(0, 3), {
            recSweep,
            mint,
            isRent: true,
            closeCard,
            maskAmt: dvR.getBigUint64(3, true),
            maskMtag: dvR.getUint16(11, true),
            assetId: wsolAsset,
          });
        }
      }
    }

    for (const r of gma.records) {
      if (r.kind !== "deposit") continue;
      const leafIdx = Number(r.bidx * 4n);
      if (seenLeaves.has(leafIdx)) continue;
      const probes = vtMap.get(bytesToHex(r.memo21.subarray(0, 3)));
      if (!probes) continue;
      const mdv = new DataView(r.memo21.buffer, r.memo21.byteOffset, r.memo21.byteLength);
      const encAmt = mdv.getBigUint64(11, true);
      const encMtag = mdv.getUint16(19, true);
      for (const pr of probes) {
        if ((encMtag ^ pr.maskMtag) !== (pr.assetId[0] & 0xffff)) continue;
        const amount = encAmt ^ pr.maskAmt;
        let eph: DigestKb;
        let bl4: Uint32Array;
        if (pr.isRent) {
          const rsalt = new Uint8Array(33);
          rsalt.set(pr.mint, 0);
          rsalt[32] = pr.closeCard ? 1 : 0;
          eph = deriveKb8(DOM.REC_EPH_R, pr.recSweep, rsalt);
          bl4 = deriveKb4(DOM.REC_BL_R, pr.recSweep, rsalt);
        } else {
          eph = deriveKb8(DOM.REC_EPH_T, pr.recSweep, pr.mint);
          bl4 = deriveKb4(DOM.REC_BL_T, pr.recSweep, pr.mint);
        }
        const st = spongeHash2(DOM_STEALTH, this.view.spendPk, eph);
        const cm = computeNoteCmKb(st, pr.assetId, amount, bl4);
        if (bytesEqual(digestToBytes(cm), r.cm0)) {
          const nf = digestToBytes(computeNullifierKb(this.view.nk, cm, leafIdx));
          if (!gma.spentNfs.has(bytesToHex(nf))) {
            seenLeaves.add(leafIdx);
            unspent.push({ leafIdx, amount, eph, blind4: bl4, assetId: pr.assetId, nullifier: nf });
          }
          break;
        }
      }
    }
    return {
      unspent,
      channels,
      unknownMintHints,
      coverage: {
        mintsScanned: mintBytes.length,
        cardNonceStart: startCardNonce,
        cardNonceEnd: startCardNonce + maxCards,
        kemEntriesScanned: gma.kems.length,
      },
    };
  }
}
