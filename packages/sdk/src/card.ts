/**
 * 1,024-Tap Tweaked-SHA-256 Hash-Based WOTS+ Post-Quantum Spending Card
 * + Deterministic Stateless Cold-Seed Lost-Phone Recovery (`576 B`, `0x11 CardReclaim`)
 * + 1-TX Everyday Card Swaps (`0x12 CardSwap`).
 *
 * Matches `crates/audren-stark-core/src/wallet.rs::card_pq` and `program/src/card.rs` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import {
  CARD_MAX_TAPS,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  CARD_TREE_HEIGHT,
  WOTS_CHAINS,
  WOTS_N,
  WOTS_SIG_LEN,
} from "./constants.js";
import { bytesEqual, pubkeyBytes, sha256Slices, utf8 } from "./pda.js";

const REC_LEAF_DOMAIN = 0xffff;
const TAG_WOTS = utf8("AUDR-WOTS|");
const TAG_WPK = utf8("AUDR-WPK||");
const TAG_CN = utf8("AUDR-CN|");
const TAG_WSK = utf8("AUDR-WSK||");
const TAG_MSG = utf8("AUDR-CARD-MSG|");
const TAG_REC = utf8("AUDR-CARD-REC|");
const TAG_SWP = utf8("AUDR-CARD-SWP|");

function u16le(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v & 0xffff, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

/** Deterministic unique `card_id` bound to `(cardSeed, recoverySeed, nonce32, assetKind, mintKey, reclaimDest, inactivitySlots)`. */
export function deriveCardId(params: {
  cardSeed: Uint8Array;
  recoverySeed: Uint8Array;
  nonce32: Uint8Array;
  assetKind: number;
  mintKey: string | Uint8Array;
  reclaimDest: string | Uint8Array;
  inactivitySlots: bigint;
}): Uint8Array {
  return sha256Slices(
    utf8("AUDR-CARD-ID||"),
    params.cardSeed,
    params.recoverySeed,
    params.nonce32,
    new Uint8Array([params.assetKind & 0xff]),
    pubkeyBytes(params.mintKey),
    pubkeyBytes(params.reclaimDest),
    u64le(params.inactivitySlots),
  );
}

/** Deterministic `config_hash` seed binding ALL immutable CardAccount parameters into `card_pda`. */
export function computeCardConfigHash(params: {
  assetKind: number;
  mintKey: string | Uint8Array;
  wotsRoot: Uint8Array;
  recoveryRoot: Uint8Array;
  reclaimDest: string | Uint8Array;
  inactivitySlots: bigint;
}): Uint8Array {
  return sha256Slices(
    utf8("AUDR-CARD-CFG|"),
    new Uint8Array([params.assetKind & 0xff]),
    pubkeyBytes(params.mintKey),
    params.wotsRoot,
    params.recoveryRoot,
    pubkeyBytes(params.reclaimDest),
    u64le(params.inactivitySlots),
  );
}

/** Deterministic card key derivation from master wallet seed & `u64` cardNonce (`0n, 1n, 2n, ...`) matching Rust byte-for-byte. */
export function deriveCardSeedsFromMaster(
  masterSeed32: Uint8Array,
  cardNonce: bigint | number,
): { cardSeed: Uint8Array; recoverySeed: Uint8Array; nonce32: Uint8Array } {
  const cn = u64le(typeof cardNonce === "bigint" ? cardNonce : BigInt(cardNonce));
  return {
    cardSeed: sha256Slices(utf8("AUDR-CARD-SEED|"), masterSeed32, cn),
    recoverySeed: sha256Slices(utf8("AUDR-CARD-RECOVER|"), masterSeed32, cn),
    nonce32: sha256Slices(utf8("AUDR-CARD-NONCE|"), cn),
  };
}

function wotsStep(cardId: Uint8Array, leafIdx: number, chain: number, step: number, val16: Uint8Array): Uint8Array {
  const buf = new Uint8Array(62);
  buf.set(TAG_WOTS, 0);
  buf.set(cardId, 10);
  buf[42] = leafIdx & 0xff;
  buf[43] = (leafIdx >>> 8) & 0xff;
  buf[44] = chain & 0xff;
  buf[45] = step & 0xff;
  buf.set(val16, 46);
  return sha256(buf).subarray(0, 16);
}

function digestToWotsDigits(d32: Uint8Array): Uint8Array {
  const digits = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 16; i++) {
    const lo = d32[i] & 0x0f;
    const hi = d32[i] >>> 4;
    digits[i * 2] = lo;
    digits[i * 2 + 1] = hi;
    csum += (15 - lo) + (15 - hi);
  }
  digits[32] = (csum >>> 8) & 0x0f;
  digits[33] = (csum >>> 4) & 0x0f;
  digits[34] = csum & 0x0f;
  return digits;
}

function wotsMsgDigits(
  cardPda: Uint8Array,
  leafIdx: number,
  expirySlot: bigint,
  rand16: Uint8Array,
  recipient: Uint8Array,
  relayer: Uint8Array,
  amount: bigint,
  fee: bigint,
  flags: number,
): Uint8Array {
  const buf = new Uint8Array(153);
  const dv = new DataView(buf.buffer);
  buf.set(TAG_MSG, 0);
  buf.set(cardPda, 14);
  dv.setUint16(46, leafIdx, true);
  dv.setBigUint64(48, expirySlot, true);
  buf.set(rand16, 56);
  buf.set(recipient, 72);
  buf.set(relayer, 104);
  dv.setBigUint64(136, amount, true);
  dv.setBigUint64(144, fee, true);
  buf[152] = flags & 0xff;
  return digestToWotsDigits(sha256(buf));
}

function wotsReclaimDigits(cardPda: Uint8Array, rand16: Uint8Array, reclaimDest: Uint8Array): Uint8Array {
  const buf = new Uint8Array(94);
  buf.set(TAG_REC, 0);
  buf.set(cardPda, 14);
  buf.set(rand16, 46);
  buf.set(reclaimDest, 62);
  return digestToWotsDigits(sha256(buf));
}

function wotsSwapDigits(
  cardPda: Uint8Array,
  leafIdx: number,
  expirySlot: bigint,
  rand16: Uint8Array,
  dstAta: Uint8Array,
  routerProg: Uint8Array,
  boundPayer: Uint8Array,
  maxIn: bigint,
  minOut: bigint,
  flags: number,
  routerIxHash: Uint8Array,
  routerAccsHash: Uint8Array,
): Uint8Array {
  const buf = new Uint8Array(249);
  const dv = new DataView(buf.buffer);
  buf.set(TAG_SWP, 0);
  buf.set(cardPda, 14);
  dv.setUint16(46, leafIdx, true);
  dv.setBigUint64(48, expirySlot, true);
  buf.set(rand16, 56);
  buf.set(dstAta, 72);
  buf.set(routerProg, 104);
  buf.set(boundPayer, 136);
  dv.setBigUint64(168, maxIn, true);
  dv.setBigUint64(176, minOut, true);
  buf[184] = flags & 0xff;
  buf.set(routerIxHash, 185);
  buf.set(routerAccsHash, 217);
  return digestToWotsDigits(sha256(buf));
}

function hashWotsPk(cardId: Uint8Array, leafIdx: number, pkFlat: Uint8Array): Uint8Array {
  const buf = new Uint8Array(44 + WOTS_SIG_LEN);
  buf.set(TAG_WPK, 0);
  buf.set(cardId, 10);
  buf[42] = leafIdx & 0xff;
  buf[43] = (leafIdx >>> 8) & 0xff;
  buf.set(pkFlat, 44);
  return sha256(buf);
}

function hashCardNode(
  cardId: Uint8Array,
  level: number,
  pos: number,
  left: Uint8Array,
  right: Uint8Array,
): Uint8Array {
  const buf = new Uint8Array(107);
  buf.set(TAG_CN, 0);
  buf.set(cardId, 8);
  buf[40] = level & 0xff;
  buf[41] = pos & 0xff;
  buf[42] = (pos >>> 8) & 0xff;
  buf.set(left, 43);
  buf.set(right, 75);
  return sha256(buf);
}

function chainSecret(seed: Uint8Array, cardId: Uint8Array, leafIdx: number, chain: number): Uint8Array {
  const buf = new Uint8Array(77);
  buf.set(TAG_WSK, 0);
  buf.set(seed, 10);
  buf.set(cardId, 42);
  buf[74] = leafIdx & 0xff;
  buf[75] = (leafIdx >>> 8) & 0xff;
  buf[76] = chain & 0xff;
  return sha256(buf).subarray(0, 16);
}

/** Verify one `0x0F CardPay` `896 B` WOTS+ + Depth-10 Merkle signature offline. */
export function verifyCardSig(params: {
  cardId: Uint8Array;
  cardPda: string | Uint8Array;
  expectedRoot: Uint8Array;
  leafIdx: number;
  expirySlot: bigint;
  recipient: string | Uint8Array;
  relayer: string | Uint8Array;
  amount: bigint;
  fee: bigint;
  flags: number;
  proof: Uint8Array;
}): boolean {
  if (params.leafIdx < 0 || params.leafIdx >= CARD_MAX_TAPS || params.proof.length !== CARD_PROOF_LEN) {
    return false;
  }
  const rand16 = params.proof.subarray(0, 16);
  const digits = wotsMsgDigits(
    pubkeyBytes(params.cardPda),
    params.leafIdx,
    params.expirySlot,
    rand16,
    pubkeyBytes(params.recipient),
    pubkeyBytes(params.relayer),
    params.amount,
    params.fee,
    params.flags,
  );
  return verifyWotsTreeProof(params.cardId, params.expectedRoot, params.leafIdx, digits, params.proof);
}

/** Verify one `0x12 CardSwap` `896 B` WOTS+ + Depth-10 Merkle signature offline. */
export function verifyCardSwapSig(params: {
  cardId: Uint8Array;
  cardPda: string | Uint8Array;
  expectedRoot: Uint8Array;
  leafIdx: number;
  expirySlot: bigint;
  dstAta: string | Uint8Array;
  routerProg: string | Uint8Array;
  boundPayer: string | Uint8Array;
  maxIn: bigint;
  minOut: bigint;
  flags: number;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  proof: Uint8Array;
}): boolean {
  if (params.leafIdx < 0 || params.leafIdx >= CARD_MAX_TAPS || params.proof.length !== CARD_PROOF_LEN) {
    return false;
  }
  const rand16 = params.proof.subarray(0, 16);
  const digits = wotsSwapDigits(
    pubkeyBytes(params.cardPda),
    params.leafIdx,
    params.expirySlot,
    rand16,
    pubkeyBytes(params.dstAta),
    pubkeyBytes(params.routerProg),
    pubkeyBytes(params.boundPayer),
    params.maxIn,
    params.minOut,
    params.flags,
    params.routerIxHash,
    params.routerAccsHash,
  );
  return verifyWotsTreeProof(params.cardId, params.expectedRoot, params.leafIdx, digits, params.proof);
}

function verifyWotsTreeProof(
  cardId: Uint8Array,
  expectedRoot: Uint8Array,
  leafIdx: number,
  digits: Uint8Array,
  proof: Uint8Array,
): boolean {
  const pkFlat = new Uint8Array(WOTS_SIG_LEN);
  for (let ch = 0; ch < WOTS_CHAINS; ch++) {
    let cur: Uint8Array = proof.subarray(16 + ch * WOTS_N, 16 + (ch + 1) * WOTS_N);
    for (let s = digits[ch]; s < 15; s++) {
      cur = wotsStep(cardId, leafIdx, ch, s, cur);
    }
    pkFlat.set(cur, ch * WOTS_N);
  }
  let node = hashWotsPk(cardId, leafIdx, pkFlat);
  let idx = leafIdx;
  const pathOff = 16 + WOTS_SIG_LEN;
  for (let lvl = 0; lvl < CARD_TREE_HEIGHT; lvl++) {
    const sib = proof.subarray(pathOff + lvl * 32, pathOff + (lvl + 1) * 32);
    const par = idx >>> 1;
    node = (idx & 1) === 0
      ? hashCardNode(cardId, lvl, par, node, sib)
      : hashCardNode(cardId, lvl, par, sib, node);
    idx = par;
  }
  return bytesEqual(node, expectedRoot);
}

/** Canonical non-colliding `cardNonce` offset by cluster (`devnet` offsets by `1,000,000` so shared seeds never collide with Mainnet cards). */
export function clusterCardNonceOffset(cluster: "mainnet-beta" | "devnet" | "localnet"): number {
  return cluster === "devnet" ? 1_000_000 : 0;
}

/**
 * Compute the `32 B` `recovery_root` for a Spending Card (`525` SHA-256 calls, `< 0.5 ms`)
 * WITHOUT building the 1,024-leaf WOTS+ Merkle tree (`537,600` hashes).
 */
export function deriveCardRecoveryRoot(recoverySeed32: Uint8Array, cardId32: Uint8Array): Uint8Array {
  const pkFlat = new Uint8Array(WOTS_SIG_LEN);
  for (let ch = 0; ch < WOTS_CHAINS; ch++) {
    let cur = chainSecret(recoverySeed32, cardId32, REC_LEAF_DOMAIN, ch);
    for (let s = 0; s < 15; s++) {
      cur = wotsStep(cardId32, REC_LEAF_DOMAIN, ch, s, cur);
    }
    pkFlat.set(cur, ch * WOTS_N);
  }
  return hashWotsPk(cardId32, REC_LEAF_DOMAIN, pkFlat);
}

/**
 * 100% Deterministic, Stateless-Safe Cold-Seed Lost-Phone Recovery (`0x11 CardReclaim mode=0`, `576 B`)
 * in `< 0.5 ms` WITHOUT building the 1,024-leaf WOTS+ tree.
 * Rebuilding from seed across any number of devices ALWAYS produces the exact same `576 B` signature.
 */
export function signCardColdReclaim(
  recoverySeed32: Uint8Array,
  cardId32: Uint8Array,
  cardPda: string | Uint8Array,
  reclaimDest: string | Uint8Array,
): Uint8Array {
  const cardPdaBytes = pubkeyBytes(cardPda);
  const reclaimDestBytes = pubkeyBytes(reclaimDest);
  const rHash = sha256Slices(
    utf8("AUDR-REC-R16||"),
    recoverySeed32,
    cardId32,
    cardPdaBytes,
    reclaimDestBytes,
  );
  const rand16 = rHash.subarray(0, 16);
  const digits = wotsReclaimDigits(cardPdaBytes, rand16, reclaimDestBytes);
  const sig = new Uint8Array(CARD_RECLAIM_SIG_LEN);
  sig.set(rand16, 0);
  for (let ch = 0; ch < WOTS_CHAINS; ch++) {
    let cur = chainSecret(recoverySeed32, cardId32, REC_LEAF_DOMAIN, ch);
    for (let s = 0; s < digits[ch]; s++) {
      cur = wotsStep(cardId32, REC_LEAF_DOMAIN, ch, s, cur);
    }
    sig.set(cur, 16 + ch * WOTS_N);
  }
  return sig;
}

export interface MatchedCardAccount {
  effectiveCardNonce: number;
  displayCardNonce: number;
  nonceOffset: number;
  cardSeed: Uint8Array;
  recoverySeed: Uint8Array;
  nonce32: Uint8Array;
}

export interface PrecomputedCardNonceSeed {
  effectiveCardNonce: number;
  displayCardNonce: number;
  nonceOffset: number;
  cardSeed: Uint8Array;
  recoverySeed: Uint8Array;
  nonce32: Uint8Array;
}

/**
 * Precompute `(cardSeed, recoverySeed, nonce32)` once per candidate nonce so batch card matching
 * runs only 1 SHA-256 (`deriveCardId`) per `(card, nonce)` instead of 4 (4× speedup).
 */
export function precomputeCardNonceSeeds(
  masterSeed32: Uint8Array,
  opts?: {
    startNonce?: number;
    maxNonce?: number;
    nonceOffsets?: readonly number[];
    cluster?: "mainnet-beta" | "devnet" | "localnet";
  },
): PrecomputedCardNonceSeed[] {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const startNonce = Math.max(0, Math.trunc(opts?.startNonce ?? 0));
  const count = Math.min(Math.max(1, Math.trunc(opts?.maxNonce ?? 64)), 4096);
  const offsets = opts?.nonceOffsets
    ? Array.from(new Set(opts.nonceOffsets))
    : opts?.cluster === "devnet"
      ? [1_000_000, 0]
      : [0];
  const out: PrecomputedCardNonceSeed[] = [];
  for (const nonceOffset of offsets) {
    for (let i = 0; i < count; i++) {
      const displayCardNonce = startNonce + i;
      const effectiveCardNonce = nonceOffset + displayCardNonce;
      const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed32, effectiveCardNonce);
      out.push({ effectiveCardNonce, displayCardNonce, nonceOffset, cardSeed, recoverySeed, nonce32 });
    }
  }
  return out;
}

/**
 * Fast ownership matcher for any on-chain `CardAccount` (`AUDRCRD1`).
 * Works across arbitrary assets, arbitrary `inactivitySlots`, and even custom cold-wallet `reclaimDest`s
 * purely from `masterSeed32` — cryptographically verified against both `cardId` AND `recoveryRoot`.
 * Pass `precomputedSeeds` from `precomputeCardNonceSeeds(...)` when scanning many accounts (4× faster).
 */
export function matchCardAccountToMasterSeed(
  masterSeed32: Uint8Array,
  parsedCard: {
    cardId: Uint8Array;
    recoveryRoot: Uint8Array;
    assetKind: number;
    mintKey: string | Uint8Array;
    reclaimDest: string | Uint8Array;
    inactivitySlots: bigint;
  },
  opts?: {
    startNonce?: number;
    maxNonce?: number;
    nonceOffsets?: readonly number[];
    cluster?: "mainnet-beta" | "devnet" | "localnet";
    precomputedSeeds?: readonly PrecomputedCardNonceSeed[];
  },
): MatchedCardAccount | null {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const candidates = opts?.precomputedSeeds ?? precomputeCardNonceSeeds(masterSeed32, opts);
  const mintKeyBytes = parsedCard.assetKind === 0 ? new Uint8Array(32) : pubkeyBytes(parsedCard.mintKey);
  const reclaimDestBytes = pubkeyBytes(parsedCard.reclaimDest);

  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    const candId = deriveCardId({
      cardSeed: c.cardSeed,
      recoverySeed: c.recoverySeed,
      nonce32: c.nonce32,
      assetKind: parsedCard.assetKind,
      mintKey: mintKeyBytes,
      reclaimDest: reclaimDestBytes,
      inactivitySlots: parsedCard.inactivitySlots,
    });
    if (!bytesEqual(candId, parsedCard.cardId)) continue;
    const recRoot = deriveCardRecoveryRoot(c.recoverySeed, candId);
    if (!bytesEqual(recRoot, parsedCard.recoveryRoot)) continue;
    return {
      effectiveCardNonce: c.effectiveCardNonce,
      displayCardNonce: c.displayCardNonce,
      nonceOffset: c.nonceOffset,
      cardSeed: c.cardSeed.slice(),
      recoverySeed: c.recoverySeed.slice(),
      nonce32: c.nonce32.slice(),
    };
  }
  return null;
}

/** Verify deterministic `576 B` Cold-Seed Lost-Phone Recovery signature (`0x11 CardReclaim mode=0`). */
export function verifyCardReclaimSig(params: {
  cardId: Uint8Array;
  cardPda: string | Uint8Array;
  expectedRecoveryRoot: Uint8Array;
  reclaimDest: string | Uint8Array;
  sig: Uint8Array;
}): boolean {
  if (params.sig.length !== CARD_RECLAIM_SIG_LEN) return false;
  const rand16 = params.sig.subarray(0, 16);
  const digits = wotsReclaimDigits(pubkeyBytes(params.cardPda), rand16, pubkeyBytes(params.reclaimDest));
  const pkFlat = new Uint8Array(WOTS_SIG_LEN);
  for (let ch = 0; ch < WOTS_CHAINS; ch++) {
    let cur: Uint8Array = params.sig.subarray(16 + ch * WOTS_N, 16 + (ch + 1) * WOTS_N);
    for (let s = digits[ch]; s < 15; s++) {
      cur = wotsStep(params.cardId, REC_LEAF_DOMAIN, ch, s, cur);
    }
    pkFlat.set(cur, ch * WOTS_N);
  }
  const node = hashWotsPk(params.cardId, REC_LEAF_DOMAIN, pkFlat);
  return bytesEqual(node, params.expectedRecoveryRoot);
}

/**
 * Stateful 1,024-Tap Tweaked-SHA-256 WOTS+ Post-Quantum Spending Card Signer.
 * Enforces strictly monotonic `nextTap` with persist-before-release callback AND
 * 100% deterministic stateless cold-seed recovery (`signReclaim`, `576 B`).
 */
export class PqSpendingCard {
  readonly cardSeed: Uint8Array;
  readonly recoverySeed: Uint8Array;
  readonly cardId: Uint8Array;
  readonly root: Uint8Array;
  readonly recoveryRoot: Uint8Array;
  private _nextTap: number;
  private readonly tree: Uint8Array[];

  private constructor(
    cardSeed: Uint8Array,
    recoverySeed: Uint8Array,
    cardId: Uint8Array,
    root: Uint8Array,
    recoveryRoot: Uint8Array,
    nextTap: number,
    tree: Uint8Array[],
  ) {
    this.cardSeed = cardSeed;
    this.recoverySeed = recoverySeed;
    this.cardId = cardId;
    this.root = root;
    this.recoveryRoot = recoveryRoot;
    this._nextTap = nextTap;
    this.tree = tree;
  }

  static fromPersistedState(
    cardSeed32: Uint8Array,
    recoverySeed32: Uint8Array,
    cardId32: Uint8Array,
    persistedNextTap = 0,
  ): PqSpendingCard {
    const n = CARD_MAX_TAPS;
    const tree: Uint8Array[] = new Array(2 * n);
    const pkFlat = new Uint8Array(WOTS_SIG_LEN);
    for (let leaf = 0; leaf < n; leaf++) {
      for (let ch = 0; ch < WOTS_CHAINS; ch++) {
        let cur = chainSecret(cardSeed32, cardId32, leaf, ch);
        for (let s = 0; s < 15; s++) {
          cur = wotsStep(cardId32, leaf, ch, s, cur);
        }
        pkFlat.set(cur, ch * WOTS_N);
      }
      tree[n + leaf] = hashWotsPk(cardId32, leaf, pkFlat);
    }
    for (let lvl = 0; lvl < CARD_TREE_HEIGHT; lvl++) {
      const nodes = 1 << (CARD_TREE_HEIGHT - 1 - lvl);
      for (let pos = 0; pos < nodes; pos++) {
        const dst = nodes + pos;
        tree[dst] = hashCardNode(cardId32, lvl, pos, tree[dst * 2], tree[dst * 2 + 1]);
      }
    }
    for (let ch = 0; ch < WOTS_CHAINS; ch++) {
      let cur = chainSecret(recoverySeed32, cardId32, REC_LEAF_DOMAIN, ch);
      for (let s = 0; s < 15; s++) {
        cur = wotsStep(cardId32, REC_LEAF_DOMAIN, ch, s, cur);
      }
      pkFlat.set(cur, ch * WOTS_N);
    }
    const recoveryRoot = hashWotsPk(cardId32, REC_LEAF_DOMAIN, pkFlat);
    return new PqSpendingCard(
      cardSeed32.slice(),
      recoverySeed32.slice(),
      cardId32.slice(),
      tree[1].slice(),
      recoveryRoot,
      persistedNextTap,
      tree,
    );
  }

  get nextTap(): number {
    return this._nextTap;
  }

  /** Advance `nextTap` monotonically (`max(local, chain)` — NEVER decreases!). */
  advanceMinTap(minNextTap: number): void {
    if (minNextTap > this._nextTap) this._nextTap = minNextTap;
  }

  private computeProofForDigits(leafIdx: number, rand16: Uint8Array, digits: Uint8Array): Uint8Array {
    const proof = new Uint8Array(CARD_PROOF_LEN);
    proof.set(rand16, 0);
    for (let ch = 0; ch < WOTS_CHAINS; ch++) {
      let cur = chainSecret(this.cardSeed, this.cardId, leafIdx, ch);
      for (let s = 0; s < digits[ch]; s++) {
        cur = wotsStep(this.cardId, leafIdx, ch, s, cur);
      }
      proof.set(cur, 16 + ch * WOTS_N);
    }
    let idx = CARD_MAX_TAPS + leafIdx;
    const pathOff = 16 + WOTS_SIG_LEN;
    for (let lvl = 0; lvl < CARD_TREE_HEIGHT; lvl++) {
      proof.set(this.tree[idx ^ 1], pathOff + lvl * 32);
      idx >>>= 1;
    }
    return proof;
  }

  /**
   * Signing randomness for a `0x0F CardPay` tap, derived from the card secret and the exact message.
   * Signing the same payment again (a retry, a second device, another SDK) yields the identical
   * signature, so one leaf never carries two different signatures for one payment. Signing a
   * DIFFERENT payment on the same leaf is still a one-time-signature reuse; `persistNextTap` and the
   * host's durable tap counter are what prevent that.
   */
  private tapRand16(
    cardPda: Uint8Array,
    leafIdx: number,
    expirySlot: bigint,
    recipient: Uint8Array,
    relayer: Uint8Array,
    amount: bigint,
    fee: bigint,
    flags: number,
  ): Uint8Array {
    return deriveCardTapRand16(this.cardSeed, this.cardId, cardPda, leafIdx, expirySlot, recipient, relayer, amount, fee, flags);
  }

  private _signQueue: Promise<unknown> = Promise.resolve();

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this._signQueue.then(fn, fn);
    this._signQueue = next.catch(() => {});
    return next;
  }

  /** Persist-before-release `0x0F CardPay` signer (`persistNextTap` runs BEFORE any WOTS+ bytes are computed, serialized against concurrent calls). */
  signTapPersisted(params: {
    cardPda: string | Uint8Array;
    leafIdx?: number;
    recipient: string | Uint8Array;
    relayer: string | Uint8Array;
    amount: bigint;
    fee: bigint;
    flags: number;
    expirySlot: bigint;
    /**
     * Override for known-answer tests only. By default the randomness is derived from the card secret
     * and the exact message, which is what makes signing the same payment twice yield one signature.
     */
    rand16?: Uint8Array;
    persistNextTap: (newNextTap: number) => void | Promise<void>;
  }): Promise<{ leafIdx: number; proof: Uint8Array }> {
    return this.runSerialized(async () => {
      const leafIdx = params.leafIdx ?? this._nextTap;
      if (leafIdx < this._nextTap || leafIdx >= CARD_MAX_TAPS) {
        throw new Error(`Card tap index ${leafIdx} already used or exhausted (nextTap=${this._nextTap})`);
      }
      const newNext = leafIdx + 1;
      await params.persistNextTap(newNext);
      this._nextTap = newNext;
      const cardPda = pubkeyBytes(params.cardPda);
      const recipient = pubkeyBytes(params.recipient);
      const relayer = pubkeyBytes(params.relayer);
      const rand16 =
        params.rand16?.slice(0, 16) ??
        this.tapRand16(cardPda, leafIdx, params.expirySlot, recipient, relayer, params.amount, params.fee, params.flags);
      if (rand16.length !== 16) throw new RangeError("rand16 must be 16 bytes");
      const digits = wotsMsgDigits(
        cardPda,
        leafIdx,
        params.expirySlot,
        rand16,
        recipient,
        relayer,
        params.amount,
        params.fee,
        params.flags,
      );
      return { leafIdx, proof: this.computeProofForDigits(leafIdx, rand16, digits) };
    });
  }

  /** Persist-before-release `0x12 CardSwap` signer (`persistNextTap` runs BEFORE any WOTS+ bytes are computed, serialized against concurrent calls). */
  signSwapPersisted(params: {
    cardPda: string | Uint8Array;
    leafIdx?: number;
    dstAta: string | Uint8Array;
    routerProg: string | Uint8Array;
    boundPayer: string | Uint8Array;
    maxIn: bigint;
    minOut: bigint;
    flags: number;
    expirySlot: bigint;
    routerIxHash: Uint8Array;
    routerAccsHash: Uint8Array;
    /**
     * Override for known-answer tests only. By default the randomness is derived from the card secret
     * and the exact message, which is what makes signing the same payment twice yield one signature.
     */
    rand16?: Uint8Array;
    persistNextTap: (newNextTap: number) => void | Promise<void>;
  }): Promise<{ leafIdx: number; proof: Uint8Array }> {
    return this.runSerialized(async () => {
      const leafIdx = params.leafIdx ?? this._nextTap;
      if (leafIdx < this._nextTap || leafIdx >= CARD_MAX_TAPS) {
        throw new Error(`Card tap index ${leafIdx} already used or exhausted (nextTap=${this._nextTap})`);
      }
      const newNext = leafIdx + 1;
      await params.persistNextTap(newNext);
      this._nextTap = newNext;
      const cardPda = pubkeyBytes(params.cardPda);
      const dstAta = pubkeyBytes(params.dstAta);
      const routerProg = pubkeyBytes(params.routerProg);
      const boundPayer = pubkeyBytes(params.boundPayer);
      const rand16 =
        params.rand16?.slice(0, 16) ??
        deriveCardSwapRand16(
        this.cardSeed,
        this.cardId,
        cardPda,
        leafIdx,
        params.expirySlot,
        dstAta,
        routerProg,
        boundPayer,
        params.maxIn,
        params.minOut,
        params.flags,
        params.routerIxHash,
        params.routerAccsHash,
      );
      if (rand16.length !== 16) throw new RangeError("rand16 must be 16 bytes");
      const digits = wotsSwapDigits(
        cardPda,
        leafIdx,
        params.expirySlot,
        rand16,
        dstAta,
        routerProg,
        boundPayer,
        params.maxIn,
        params.minOut,
        params.flags,
        params.routerIxHash,
        params.routerAccsHash,
      );
      return { leafIdx, proof: this.computeProofForDigits(leafIdx, rand16, digits) };
    });
  }

  /**
   * 100% Deterministic, Stateless-Safe Cold-Seed Lost-Phone Recovery (`0x11 CardReclaim mode=0`, `576 B`).
   * Rebuilding from seed across any number of devices ALWAYS produces the exact same `576 B` signature.
   */
  signReclaim(cardPda: string | Uint8Array, reclaimDest: string | Uint8Array): Uint8Array {
    const cardPdaBytes = pubkeyBytes(cardPda);
    const reclaimDestBytes = pubkeyBytes(reclaimDest);
    const rHash = sha256Slices(
      utf8("AUDR-REC-R16||"),
      this.recoverySeed,
      this.cardId,
      cardPdaBytes,
      reclaimDestBytes,
    );
    const rand16 = rHash.subarray(0, 16);
    const digits = wotsReclaimDigits(cardPdaBytes, rand16, reclaimDestBytes);
    const sig = new Uint8Array(CARD_RECLAIM_SIG_LEN);
    sig.set(rand16, 0);
    for (let ch = 0; ch < WOTS_CHAINS; ch++) {
      let cur = chainSecret(this.recoverySeed, this.cardId, REC_LEAF_DOMAIN, ch);
      for (let s = 0; s < digits[ch]; s++) {
        cur = wotsStep(this.cardId, REC_LEAF_DOMAIN, ch, s, cur);
      }
      sig.set(cur, 16 + ch * WOTS_N);
    }
    return sig;
  }
}

/**
 * Deterministic `rand16` of a `0x0F CardPay` signature: the first 16 bytes of
 * `SHA256("AUDR-TAP-R16||" ‖ cardSeed ‖ cardId ‖ cardPda ‖ leafIdx_le16 ‖ expirySlot_le64 ‖ recipient ‖
 * relayer ‖ amount_le64 ‖ fee_le64 ‖ flags)`. Byte-identical to `derive_card_tap_rand16` in the Rust client.
 */
export function deriveCardTapRand16(
  cardSeed: Uint8Array,
  cardId: Uint8Array,
  cardPda: Uint8Array,
  leafIdx: number,
  expirySlot: bigint,
  recipient: Uint8Array,
  relayer: Uint8Array,
  amount: bigint,
  fee: bigint,
  flags: number,
): Uint8Array {
  return sha256Slices(
    utf8("AUDR-TAP-R16||"),
    cardSeed,
    cardId,
    cardPda,
    u16le(leafIdx),
    u64le(expirySlot),
    recipient,
    relayer,
    u64le(amount),
    u64le(fee),
    new Uint8Array([flags & 0xff]),
  ).slice(0, 16);
}

/**
 * Deterministic `rand16` of a `0x12 CardSwap` signature: the first 16 bytes of
 * `SHA256("AUDR-SWP-R16||" ‖ cardSeed ‖ cardId ‖ cardPda ‖ leafIdx_le16 ‖ expirySlot_le64 ‖ dstAta ‖
 * routerProg ‖ boundPayer ‖ maxIn_le64 ‖ minOut_le64 ‖ flags ‖ routerIxHash ‖ routerAccsHash)`.
 * Byte-identical to `derive_card_swap_rand16` in the Rust client.
 */
export function deriveCardSwapRand16(
  cardSeed: Uint8Array,
  cardId: Uint8Array,
  cardPda: Uint8Array,
  leafIdx: number,
  expirySlot: bigint,
  dstAta: Uint8Array,
  routerProg: Uint8Array,
  boundPayer: Uint8Array,
  maxIn: bigint,
  minOut: bigint,
  flags: number,
  routerIxHash: Uint8Array,
  routerAccsHash: Uint8Array,
): Uint8Array {
  return sha256Slices(
    utf8("AUDR-SWP-R16||"),
    cardSeed,
    cardId,
    cardPda,
    u16le(leafIdx),
    u64le(expirySlot),
    dstAta,
    routerProg,
    boundPayer,
    u64le(maxIn),
    u64le(minOut),
    new Uint8Array([flags & 0xff]),
    routerIxHash,
    routerAccsHash,
  ).slice(0, 16);
}

export { u16le };
