/**
 * Ultra-Compact 24-Bit View-Tag Memos (`21 B` Deposit, `13 B` Transact/Swap) &
 * Seed-Recoverable Post-Quantum Contact Channels (`O(1)` Pruned Lookahead Scanner).
 */

import { COMPACT_DEP_MEMO_LEN, COMPACT_TX_MEMO_LEN, DOM } from "./constants.js";
import { bytesEqual, sha256Slices, utf8 } from "./pda.js";
import {
  computeNoteCmKb,
  digestFromBytes,
  digestToBytes,
  DOM_BLIND_0,
  DOM_BLIND_1,
  DOM_BLIND_2,
  DOM_STEALTH,
  kbNew,
  spongeHash2,
  type DigestKb,
} from "./poseidon2.js";

export const CHANNEL_LOOKAHEAD = 16;

export function deriveKb8(dom: string, secret: Uint8Array, salt: Uint8Array): DigestKb {
  const d = sha256Slices(utf8(dom), secret, salt);
  const out = new Uint32Array(8);
  const dv = new DataView(d.buffer);
  for (let i = 0; i < 8; i++) out[i] = kbNew(dv.getUint32(i * 4, true));
  return out;
}

export function deriveKb4(dom: string, secret: Uint8Array, salt: Uint8Array): Uint32Array {
  const d = sha256Slices(utf8(dom), secret, salt);
  const out = new Uint32Array(4);
  const dv = new DataView(d.buffer);
  for (let i = 0; i < 4; i++) out[i] = kbNew(dv.getUint32(i * 4, true));
  return out;
}

export function domBlindForSlot(slot: number): number {
  return slot === 0 ? DOM_BLIND_0 : slot === 1 ? DOM_BLIND_1 : DOM_BLIND_2;
}

export function effBlindForSlot(slot: number, nf0: DigestKb, rawBlind: DigestKb): Uint32Array {
  return spongeHash2(domBlindForSlot(slot), nf0, rawBlind).slice(0, 4);
}

export function deriveChannelSs(xwingSs: Uint8Array): Uint8Array {
  return sha256Slices(utf8(DOM.CHAN_SS), xwingSs);
}

export function channelViewTag(channelSs: Uint8Array, k: number): Uint8Array {
  const kb = new Uint8Array(4);
  new DataView(kb.buffer).setUint32(0, k >>> 0, true);
  return sha256Slices(utf8(DOM.CHAN_VT), channelSs, kb).slice(0, 3);
}

function vt3Key(vt: Uint8Array, off = 0): number {
  return vt[off] | (vt[off + 1] << 8) | (vt[off + 2] << 16);
}

export interface DecryptedNote {
  amount: bigint;
  eph: DigestKb;
  blind4: Uint32Array;
  assetId: DigestKb;
}

export interface DepositMemoEncoded {
  stealth: DigestKb;
  blind4: Uint32Array;
  memo: Uint8Array;
  commitment: DigestKb;
  /** 8-byte `DOM_DEP_PAD` XOR mask needed when passing `DEP_FLAGS.DYNAMIC_MEMO` (e.g. Token-2022 transfer-fee mints). */
  dynMask: bigint;
}

export function encodeDepositMemo(
  ss: Uint8Array,
  depNonce: Uint8Array,
  pkAddr: DigestKb,
  assetId: DigestKb,
  amount: bigint,
  chanK?: number,
): DepositMemoEncoded {
  const vt =
    chanK !== undefined
      ? channelViewTag(ss, chanK)
      : sha256Slices(utf8(DOM.DEP_VT), ss, depNonce).slice(0, 3);
  const pad = sha256Slices(utf8(DOM.DEP_PAD), ss, depNonce);
  const eph = deriveKb8(DOM.DEP_EPH, ss, depNonce);
  const blind4 = deriveKb4(DOM.DEP_BL4, ss, depNonce);
  const stealth = spongeHash2(DOM_STEALTH, pkAddr, eph);
  const ab = digestToBytes(assetId);
  const padDv = new DataView(pad.buffer);
  const dynMask = padDv.getBigUint64(0, true);
  const encAmt = amount ^ dynMask;
  const mtag = ab[0] | (ab[1] << 8);
  const encMtag = mtag ^ (pad[8] | (pad[9] << 8));
  const memo = new Uint8Array(COMPACT_DEP_MEMO_LEN);
  memo.set(vt, 0);
  memo.set(depNonce, 3);
  const mdv = new DataView(memo.buffer);
  mdv.setBigUint64(11, encAmt, true);
  mdv.setUint16(19, encMtag, true);
  const commitment = computeNoteCmKb(stealth, assetId, amount, blind4);
  return { stealth, blind4, memo, commitment, dynMask };
}

/**
 * Checks whether a 21 B deposit memo matches our 24-bit self view-tag (`DOM_DEP_VT`) — used to detect
 * shielded notes belonging to our wallet whose token mint is not yet in `knownAssets`!
 */
export function probeDepositSelfViewTag(ss: Uint8Array, memo: Uint8Array): { matched: boolean; mtag: number } {
  const depNonce = memo.subarray(3, 11);
  const vt = sha256Slices(utf8(DOM.DEP_VT), ss, depNonce);
  if (vt[0] !== memo[0] || vt[1] !== memo[1] || vt[2] !== memo[2]) return { matched: false, mtag: 0 };
  const pad = sha256Slices(utf8(DOM.DEP_PAD), ss, depNonce);
  const mdv = new DataView(memo.buffer, memo.byteOffset, COMPACT_DEP_MEMO_LEN);
  const mtag = mdv.getUint16(19, true) ^ (pad[8] | (pad[9] << 8));
  return { matched: true, mtag };
}

/** Checks whether a 13 B transact memo matches our 24-bit self view-tag (`DOM_TX_VT`). */
export function probeTxSelfViewTag(
  ss: Uint8Array,
  nf0Bytes: Uint8Array,
  slot: number,
  memo: Uint8Array,
): { matched: boolean; mtag: number } {
  const salt = new Uint8Array(33);
  salt.set(nf0Bytes, 0);
  salt[32] = slot;
  const svt = sha256Slices(utf8(DOM.TX_VT), ss, salt);
  if (svt[0] !== memo[0] || svt[1] !== memo[1] || svt[2] !== memo[2]) return { matched: false, mtag: 0 };
  const pad = sha256Slices(utf8(DOM.TX_PAD), ss, salt);
  const mdv = new DataView(memo.buffer, memo.byteOffset, COMPACT_TX_MEMO_LEN);
  const mtag = mdv.getUint16(11, true) ^ (pad[8] | (pad[9] << 8));
  return { matched: true, mtag };
}

export function decodeDepositMemo(
  ss: Uint8Array,
  pkAddr: DigestKb,
  cmOnchain: Uint8Array,
  memo: Uint8Array,
  knownAssets: DigestKb[],
  checkSelfVt: boolean,
): DecryptedNote | null {
  const depNonce = memo.subarray(3, 11);
  if (checkSelfVt) {
    const vt = sha256Slices(utf8(DOM.DEP_VT), ss, depNonce);
    if (vt[0] !== memo[0] || vt[1] !== memo[1] || vt[2] !== memo[2]) return null;
  }
  const pad = sha256Slices(utf8(DOM.DEP_PAD), ss, depNonce);
  const padDv = new DataView(pad.buffer);
  const mdv = new DataView(memo.buffer, memo.byteOffset, COMPACT_DEP_MEMO_LEN);
  const amount = mdv.getBigUint64(11, true) ^ padDv.getBigUint64(0, true);
  const mtag = mdv.getUint16(19, true) ^ (pad[8] | (pad[9] << 8));
  const eph = deriveKb8(DOM.DEP_EPH, ss, depNonce);
  const blind4 = deriveKb4(DOM.DEP_BL4, ss, depNonce);
  const stealth = spongeHash2(DOM_STEALTH, pkAddr, eph);
  for (const assetId of knownAssets) {
    const ab = digestToBytes(assetId);
    if ((ab[0] | (ab[1] << 8)) === mtag) {
      const cm = digestToBytes(computeNoteCmKb(stealth, assetId, amount, blind4));
      if (bytesEqual(cm, cmOnchain)) return { amount, eph, blind4, assetId };
    }
  }
  return null;
}

export interface TxMemoEncoded {
  stealth: DigestKb;
  rawBlind: DigestKb;
  effBlind4: Uint32Array;
  memo: Uint8Array;
  dynMask: bigint;
}

export function encodeTxMemo(
  ss: Uint8Array,
  nf0: DigestKb,
  slot: number,
  pkAddr: DigestKb,
  assetId: DigestKb,
  amount: bigint,
  chanK?: number,
): TxMemoEncoded {
  const nf0b = digestToBytes(nf0);
  const salt = new Uint8Array(33);
  salt.set(nf0b, 0);
  salt[32] = slot;
  const vt =
    chanK !== undefined
      ? channelViewTag(ss, chanK)
      : sha256Slices(utf8(DOM.TX_VT), ss, salt).slice(0, 3);
  const pad = sha256Slices(utf8(DOM.TX_PAD), ss, salt);
  const padDv = new DataView(pad.buffer);
  const dynMask = padDv.getBigUint64(0, true);
  const eph = deriveKb8(DOM.TX_EPH, ss, salt);
  const rawBlind = deriveKb8(DOM.TX_RAWBL, ss, salt);
  const effBlind4 = effBlindForSlot(slot, nf0, rawBlind);
  const stealth = spongeHash2(DOM_STEALTH, pkAddr, eph);
  const ab = digestToBytes(assetId);
  const encAmt = amount ^ dynMask;
  const encMtag = (ab[0] | (ab[1] << 8)) ^ (pad[8] | (pad[9] << 8));
  const memo = new Uint8Array(COMPACT_TX_MEMO_LEN);
  memo.set(vt, 0);
  const mdv = new DataView(memo.buffer);
  mdv.setBigUint64(3, encAmt, true);
  mdv.setUint16(11, encMtag, true);
  return { stealth, rawBlind, effBlind4, memo, dynMask };
}

export function decodeTxMemoBody(
  ss: Uint8Array,
  nf0Bytes: Uint8Array,
  slot: number,
  pkAddr: DigestKb,
  cmOnchain: Uint8Array,
  memo: Uint8Array,
  knownAssets: DigestKb[],
): DecryptedNote | null {
  const nf0 = digestFromBytes(nf0Bytes);
  if (!nf0) return null;
  const salt = new Uint8Array(33);
  salt.set(nf0Bytes, 0);
  salt[32] = slot;
  const pad = sha256Slices(utf8(DOM.TX_PAD), ss, salt);
  const padDv = new DataView(pad.buffer);
  const mdv = new DataView(memo.buffer, memo.byteOffset, COMPACT_TX_MEMO_LEN);
  const amount = mdv.getBigUint64(3, true) ^ padDv.getBigUint64(0, true);
  const mtag = mdv.getUint16(11, true) ^ (pad[8] | (pad[9] << 8));
  const eph = deriveKb8(DOM.TX_EPH, ss, salt);
  const rawBlind = deriveKb8(DOM.TX_RAWBL, ss, salt);
  const blind4 = effBlindForSlot(slot, nf0, rawBlind);
  const stealth = spongeHash2(DOM_STEALTH, pkAddr, eph);
  for (const assetId of knownAssets) {
    const ab = digestToBytes(assetId);
    if ((ab[0] | (ab[1] << 8)) === mtag) {
      const cm = digestToBytes(computeNoteCmKb(stealth, assetId, amount, blind4));
      if (bytesEqual(cm, cmOnchain)) return { amount, eph, blind4, assetId };
    }
  }
  return null;
}

export class ContactChannelTable {
  private channels: { ss: Uint8Array; baseK: number; nextIndexK: number; consumed: Set<number> }[] = [];
  private index = new Map<number, Array<{ cid: number; k: number }>>();

  get length(): number {
    return this.channels.length;
  }

  registerChannel(channelSs: Uint8Array): number {
    for (let i = 0; i < this.channels.length; i++) {
      if (bytesEqual(this.channels[i].ss, channelSs)) return i;
    }
    const cid = this.channels.length;
    this.channels.push({ ss: channelSs.slice(), baseK: 0, nextIndexK: CHANNEL_LOOKAHEAD, consumed: new Set() });
    for (let k = 0; k < CHANNEL_LOOKAHEAD; k++) this.insertTag(cid, k);
    return cid;
  }

  private insertTag(cid: number, k: number): void {
    const key = vt3Key(channelViewTag(this.channels[cid].ss, k));
    const bucket = this.index.get(key);
    if (bucket) bucket.push({ cid, k });
    else this.index.set(key, [{ cid, k }]);
  }

  private removeTag(cid: number, k: number): void {
    const key = vt3Key(channelViewTag(this.channels[cid].ss, k));
    const bucket = this.index.get(key);
    if (bucket) {
      const filtered = bucket.filter((e) => !(e.cid === cid && e.k === k));
      if (filtered.length === 0) this.index.delete(key);
      else this.index.set(key, filtered);
    }
  }

  private advanceWindow(cid: number, matchedK: number): void {
    const ch = this.channels[cid];
    // Remove ONLY the matched counter so earlier out-of-order counters remain live!
    this.removeTag(cid, matchedK);
    ch.consumed.add(matchedK);
    // Prune permanently dropped counters older than matchedK - CHANNEL_LOOKAHEAD to keep memory strictly bounded
    const minKeep = Math.max(0, matchedK - CHANNEL_LOOKAHEAD);
    while (ch.baseK < minKeep) {
      ch.consumed.delete(ch.baseK);
      this.removeTag(cid, ch.baseK);
      ch.baseK++;
    }
    while (ch.consumed.has(ch.baseK)) {
      ch.consumed.delete(ch.baseK);
      ch.baseK++;
    }
    const targetEnd = Math.max(matchedK + 1 + CHANNEL_LOOKAHEAD, ch.baseK + CHANNEL_LOOKAHEAD);
    while (ch.nextIndexK < targetEnd) {
      this.insertTag(cid, ch.nextIndexK);
      ch.nextIndexK++;
    }
  }

  tryDecryptDeposit(
    selfSs: Uint8Array,
    pkAddr: DigestKb,
    cmOnchain: Uint8Array,
    memo: Uint8Array,
    knownAssets: DigestKb[],
  ): DecryptedNote | null {
    const self = decodeDepositMemo(selfSs, pkAddr, cmOnchain, memo, knownAssets, true);
    if (self) return self;
    const cands = this.index.get(vt3Key(memo));
    if (!cands) return null;
    for (const { cid, k } of [...cands]) {
      const dec = decodeDepositMemo(this.channels[cid].ss, pkAddr, cmOnchain, memo, knownAssets, false);
      if (dec) {
        this.advanceWindow(cid, k);
        return dec;
      }
    }
    return null;
  }

  tryDecryptTx(
    selfSs: Uint8Array,
    pkAddr: DigestKb,
    nf0Bytes: Uint8Array,
    slot: number,
    cmOnchain: Uint8Array,
    memo: Uint8Array,
    knownAssets: DigestKb[],
  ): DecryptedNote | null {
    const salt = new Uint8Array(33);
    salt.set(nf0Bytes, 0);
    salt[32] = slot;
    const svt = sha256Slices(utf8(DOM.TX_VT), selfSs, salt);
    if (svt[0] === memo[0] && svt[1] === memo[1] && svt[2] === memo[2]) {
      const self = decodeTxMemoBody(selfSs, nf0Bytes, slot, pkAddr, cmOnchain, memo, knownAssets);
      if (self) return self;
    }
    const cands = this.index.get(vt3Key(memo));
    if (!cands) return null;
    for (const { cid, k } of [...cands]) {
      const dec = decodeTxMemoBody(this.channels[cid].ss, nf0Bytes, slot, pkAddr, cmOnchain, memo, knownAssets);
      if (dec) {
        this.advanceWindow(cid, k);
        return dec;
      }
    }
    return null;
  }
}
