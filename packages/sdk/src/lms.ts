/**
 * Pure TypeScript RFC 8554 / NIST SP 800-208 `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4`.
 * Powers Audren Everyday 1-TX `$0.001` Spending Cards (`0x12..=0x16`).
 */

import {
  DOM,
  LMOTS_P,
  LMOTS_SIG_LEN,
  LMS_HEIGHT,
  LMS_LEAVES,
  LMS_TOTAL_SIG_LEN,
} from "./constants.js";
import { bytesEqual, sha256Slices, utf8 } from "./pda.js";

const D_PBLC = new Uint8Array([0x80, 0x80]);
const D_MESG = new Uint8Array([0x81, 0x81]);
const D_LEAF = new Uint8Array([0x82, 0x82]);
const D_INTR = new Uint8Array([0x83, 0x83]);

function u16be(v: number): Uint8Array {
  return new Uint8Array([(v >>> 8) & 0xff, v & 0xff]);
}

function u32be(v: number): Uint8Array {
  return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
}

function lmotsChecksumW4(qHash: Uint8Array): Uint8Array {
  let sum = 0;
  for (let i = 0; i < 32; i++) {
    sum += 15 - ((qHash[i] >>> 4) & 0x0f);
    sum += 15 - (qHash[i] & 0x0f);
  }
  return u16be((sum << 4) & 0xffff);
}

function lmotsCoefW4(qHash: Uint8Array, idx: number, csum: Uint8Array): number {
  if (idx < 64) {
    const b = qHash[idx >>> 1];
    return (idx & 1) === 0 ? (b >>> 4) & 0x0f : b & 0x0f;
  }
  if (idx === 64) return (csum[0] >>> 4) & 0x0f;
  if (idx === 65) return csum[0] & 0x0f;
  return (csum[1] >>> 4) & 0x0f;
}

function otsSecretStart(seed: Uint8Array, lmsI: Uint8Array, q: number, i: number): Uint8Array {
  return sha256Slices(lmsI, u32be(q), u16be(i), new Uint8Array([0xff]), seed);
}

function computeOtsPk(seed: Uint8Array, lmsI: Uint8Array, q: number): Uint8Array {
  const qBe = u32be(q);
  const yFlat = new Uint8Array(LMOTS_P * 32);
  for (let i = 0; i < LMOTS_P; i++) {
    const iBe = u16be(i);
    let tmp = otsSecretStart(seed, lmsI, q, i);
    for (let j = 0; j < 15; j++) tmp = sha256Slices(lmsI, qBe, iBe, new Uint8Array([j]), tmp);
    yFlat.set(tmp, i * 32);
  }
  return sha256Slices(lmsI, qBe, D_PBLC, yFlat);
}

export class LmsCardKeypair {
  readonly seed: Uint8Array;
  readonly lmsI: Uint8Array;
  private readonly nodes: Uint8Array[];

  private constructor(seed: Uint8Array, lmsI: Uint8Array, nodes: Uint8Array[]) {
    this.seed = seed;
    this.lmsI = lmsI;
    this.nodes = nodes;
  }

  static generate(seed: Uint8Array, lmsI: Uint8Array): LmsCardKeypair {
    if (seed.length !== 32 || lmsI.length !== 16) throw new Error("Invalid LMS seed or identifier");
    const nodes: Uint8Array[] = new Array(2 * LMS_LEAVES);
    for (let q = 0; q < LMS_LEAVES; q++) {
      const pk = computeOtsPk(seed, lmsI, q);
      const nodeNum = LMS_LEAVES + q;
      nodes[nodeNum] = sha256Slices(lmsI, u32be(nodeNum), D_LEAF, pk);
    }
    for (let r = LMS_LEAVES - 1; r >= 1; r--) {
      nodes[r] = sha256Slices(lmsI, u32be(r), D_INTR, nodes[2 * r], nodes[2 * r + 1]);
    }
    return new LmsCardKeypair(seed.slice(), lmsI.slice(), nodes);
  }

  root(): Uint8Array {
    return this.nodes[1].slice();
  }

  sign(q: number, msg: Uint8Array, randomizerC?: Uint8Array): Uint8Array {
    if (q < 0 || q >= LMS_LEAVES) throw new Error(`LMS index ${q} out of range 0..1023`);
    const c = randomizerC ?? crypto.getRandomValues(new Uint8Array(32));
    if (c.length !== 32) throw new Error("LMS randomizer C must be 32 bytes");
    const qBe = u32be(q);
    const qHash = sha256Slices(this.lmsI, qBe, D_MESG, c, msg);
    const csum = lmotsChecksumW4(qHash);
    const sig = new Uint8Array(LMS_TOTAL_SIG_LEN);
    sig.set(c, 0);
    for (let i = 0; i < LMOTS_P; i++) {
      const a = lmotsCoefW4(qHash, i, csum);
      const iBe = u16be(i);
      let tmp = otsSecretStart(this.seed, this.lmsI, q, i);
      for (let j = 0; j < a; j++) tmp = sha256Slices(this.lmsI, qBe, iBe, new Uint8Array([j]), tmp);
      sig.set(tmp, 32 + i * 32);
    }
    let nodeNum = LMS_LEAVES + q;
    for (let h = 0; h < LMS_HEIGHT; h++) {
      sig.set(this.nodes[nodeNum ^ 1], LMOTS_SIG_LEN + h * 32);
      nodeNum >>>= 1;
    }
    return sig;
  }
}

export function verifyLmsH10(
  root: Uint8Array,
  lmsI: Uint8Array,
  q: number,
  msg: Uint8Array,
  sig: Uint8Array,
): boolean {
  if (q < 0 || q >= LMS_LEAVES || sig.length !== LMS_TOTAL_SIG_LEN) return false;
  const qBe = u32be(q);
  const c = sig.subarray(0, 32);
  const qHash = sha256Slices(lmsI, qBe, D_MESG, c, msg);
  const csum = lmotsChecksumW4(qHash);
  const kcFlat = new Uint8Array(LMOTS_P * 32);
  for (let i = 0; i < LMOTS_P; i++) {
    const a = lmotsCoefW4(qHash, i, csum);
    const iBe = u16be(i);
    let tmp: Uint8Array = sig.slice(32 + i * 32, 32 + (i + 1) * 32);
    for (let j = a; j < 15; j++) tmp = sha256Slices(lmsI, qBe, iBe, new Uint8Array([j]), tmp);
    kcFlat.set(tmp, i * 32);
  }
  const pk = sha256Slices(lmsI, qBe, D_PBLC, kcFlat);
  let nodeNum = LMS_LEAVES + q;
  let cur = sha256Slices(lmsI, u32be(nodeNum), D_LEAF, pk);
  for (let h = 0; h < LMS_HEIGHT; h++) {
    const sib = sig.subarray(LMOTS_SIG_LEN + h * 32, LMOTS_SIG_LEN + (h + 1) * 32);
    const parent = nodeNum >>> 1;
    cur =
      (nodeNum & 1) === 0
        ? sha256Slices(lmsI, u32be(parent), D_INTR, cur, sib)
        : sha256Slices(lmsI, u32be(parent), D_INTR, sib, cur);
    nodeNum = parent;
  }
  return bytesEqual(cur, root);
}

export interface DerivedSpendingCard {
  keypair: LmsCardKeypair;
  lmsRoot: Uint8Array;
  lmsI: Uint8Array;
  recClose: Uint8Array;
  recSweep: Uint8Array;
  recHash: Uint8Array;
}

export function deriveSpendingCard(
  masterSeed: Uint8Array,
  spendPkBytes: Uint8Array,
  cardNonce: bigint,
): DerivedSpendingCard {
  const cn = new Uint8Array(8);
  new DataView(cn.buffer).setBigUint64(0, cardNonce, true);
  const cardSeed = sha256Slices(utf8(DOM.CARD_SEED), masterSeed, cn);
  const lmsI = sha256Slices(utf8(DOM.CARD_I), masterSeed, cn).slice(0, 16);
  const keypair = LmsCardKeypair.generate(cardSeed, lmsI);
  const recClose = sha256Slices(utf8(DOM.REC_CLOSE), masterSeed, cn);
  const recSweep = sha256Slices(utf8(DOM.REC_SWEEP), recClose);
  const recHash = sha256Slices(utf8(DOM.REC_HASH), recSweep, spendPkBytes);
  return { keypair, lmsRoot: keypair.root(), lmsI, recClose, recSweep, recHash };
}
