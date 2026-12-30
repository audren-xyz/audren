/**
 * 1,024-Tap Tweaked-SHA-256 Hash-Based WOTS+ Post-Quantum Spending Card
 * + Deterministic Stateless Cold-Seed Lost-Phone Recovery (`576 B`, `0x11 CardReclaim`)
 * + 1-TX Everyday Card Swaps (`0x12 CardSwap`).
 *
 * Matches `crates/audren-stark-core/src/wallet.rs::card_pq` and `program/src/card.rs` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import {
  ASSET_KIND,
  CARD_FLAGS,
  CARD_HINT_LEN,
  CARD_MAX_TAPS,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  CARD_TREE_HEIGHT,
  DEFAULT_PROGRAM_ID,
  WOTS_CHAINS,
  WOTS_N,
  WOTS_SIG_LEN,
} from "./constants.js";
import { TimeSlice, checkCardPayment, checkCardSwap } from "./internal.js";
import {
  base58Encode,
  bytesEqual,
  bytesToHex,
  cardAtaPda,
  cardPda as deriveCardPda,
  clusterId,
  pubkeyBytes,
  sha256Slices,
  u16le,
  u32le,
  u64le,
  utf8,
  type ClusterRef,
} from "./pda.js";

const REC_LEAF_DOMAIN = 0xffff;
const TAG_WOTS = utf8("AUDR-WOTS|");
const TAG_WPK = utf8("AUDR-WPK||");
const TAG_CN = utf8("AUDR-CN|");
const TAG_WSK = utf8("AUDR-WSK||");
const TAG_MSG = utf8("AUDR-CARD-MSG|");
const TAG_REC = utf8("AUDR-CARD-REC|");
const TAG_SWP = utf8("AUDR-CARD-SWP|");

const ZERO32 = new Uint8Array(32);
const MAX_U64 = 0xffff_ffff_ffff_ffffn;
const CARD_NUMBER_LEN = 8;
/** Bounded retries inside `signTapPersisted` / `signSwapPersisted` if `advanceMinTap` races with persistence. */
const MAX_SIGN_FLOOR_RETRIES = 4;

const isCardAssetKind = (kind: number): boolean =>
  kind === ASSET_KIND.NATIVE_SOL || kind === ASSET_KIND.SPL_TOKEN || kind === ASSET_KIND.TOKEN_2022;

function canonicalCardMintBytes(assetKind: number, mintKey: string | Uint8Array): Uint8Array {
  if (!isCardAssetKind(assetKind)) {
    throw new RangeError(`assetKind of a card must be ASSET_KIND.NATIVE_SOL, SPL_TOKEN or TOKEN_2022, got ${assetKind}`);
  }
  return assetKind === ASSET_KIND.NATIVE_SOL ? ZERO32 : pubkeyBytes(mintKey);
}

/** What a Card was opened with. All of it is part of the Card's address and of everything the Card signs. */
export interface CardTerms {
  /** Defaults to `DEFAULT_PROGRAM_ID`. */
  programId?: string;
  /** The cluster the Card is on. A Card with the same number on another cluster has other keys and another address. */
  cluster: ClusterRef;
  /** `ASSET_KIND.NATIVE_SOL`, `SPL_TOKEN` or `TOKEN_2022`. */
  assetKind: number;
  mintKey: string | Uint8Array;
  /** The Solana account a lost Card pays back to, for good. */
  reclaimDest: string | Uint8Array;
  /** Slots without a tap after which the Card can be reclaimed. */
  inactivitySlots: bigint;
}

function scopeBytes(terms: Pick<CardTerms, "programId" | "cluster">): Uint8Array[] {
  return [pubkeyBytes(terms.programId ?? DEFAULT_PROGRAM_ID), clusterId(terms.cluster)];
}

/** Number for a new Card: 64 random bits, so that no two Cards of one wallet share their one-time keys. */
export function randomCardNumber(): bigint {
  return new DataView(crypto.getRandomValues(new Uint8Array(CARD_NUMBER_LEN)).buffer).getBigUint64(0, true);
}

/** The keys of Card `cardNumber` of a wallet. */
export function deriveCardSeedsFromMaster(
  masterSeed32: Uint8Array,
  cardNumber: bigint,
): { cardSeed: Uint8Array; recoverySeed: Uint8Array; nonce32: Uint8Array } {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  if (typeof cardNumber !== "bigint") throw new TypeError("A card number is a 64-bit bigint");
  const cn = u64le(cardNumber);
  return {
    cardSeed: sha256Slices(utf8("AUDR-CARD-SEED|"), masterSeed32, cn),
    recoverySeed: sha256Slices(utf8("AUDR-CARD-RECOVER|"), masterSeed32, cn),
    nonce32: sha256Slices(utf8("AUDR-CARD-NONCE|"), cn),
  };
}

/** `card_id`: bound to the program, the cluster, the Card's keys and its terms. */
export function deriveCardId(
  params: CardTerms & { cardSeed: Uint8Array; recoverySeed: Uint8Array; nonce32: Uint8Array },
): Uint8Array {
  return sha256Slices(
    utf8("AUDR-CARD-ID2|"),
    ...scopeBytes(params),
    params.cardSeed,
    params.recoverySeed,
    params.nonce32,
    new Uint8Array([params.assetKind & 0xff]),
    canonicalCardMintBytes(params.assetKind, params.mintKey),
    pubkeyBytes(params.reclaimDest),
    u64le(params.inactivitySlots),
  );
}

function cardHintPad(masterSeed32: Uint8Array, cardId: Uint8Array): Uint8Array {
  return sha256Slices(utf8("AUDR-CARD-HINT|"), masterSeed32, cardId);
}

/** The Card's number, encrypted for its owner. It is stored in the Card account, so the wallet seed alone finds the Card. */
export function sealCardHint(masterSeed32: Uint8Array, cardId: Uint8Array, cardNumber: bigint): Uint8Array {
  const hint = cardHintPad(masterSeed32, cardId).slice(0, CARD_HINT_LEN);
  const number = u64le(cardNumber);
  for (let i = 0; i < CARD_NUMBER_LEN; i++) hint[i] ^= number[i];
  return hint;
}

/** The number behind a Card's hint, or `null` when the hint was not made with this seed. */
export function openCardHint(masterSeed32: Uint8Array, cardId: Uint8Array, hint: Uint8Array): bigint | null {
  const pad = cardHintPad(masterSeed32, cardId);
  if (hint.length !== CARD_HINT_LEN || !bytesEqual(pad.subarray(CARD_NUMBER_LEN, CARD_HINT_LEN), hint.subarray(CARD_NUMBER_LEN))) {
    return null;
  }
  const number = hint.slice(0, CARD_NUMBER_LEN);
  for (let i = 0; i < CARD_NUMBER_LEN; i++) number[i] ^= pad[i];
  return new DataView(number.buffer).getBigUint64(0, true);
}

/** `config_hash`: everything that makes a Card this Card. Its address is derived from it, and every Card signature is over it. */
export function computeCardConfigHash(
  params: CardTerms & { cardId: Uint8Array; wotsRoot: Uint8Array; recoveryRoot: Uint8Array; hint: Uint8Array },
): Uint8Array {
  if (params.hint.length !== CARD_HINT_LEN) throw new RangeError(`hint must be ${CARD_HINT_LEN} bytes`);
  return sha256Slices(
    utf8("AUDR-CARD-CFG2|"),
    ...scopeBytes(params),
    params.cardId,
    new Uint8Array([params.assetKind & 0xff]),
    canonicalCardMintBytes(params.assetKind, params.mintKey),
    params.wotsRoot,
    params.recoveryRoot,
    pubkeyBytes(params.reclaimDest),
    u64le(params.inactivitySlots),
    params.hint,
  );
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
  configHash: Uint8Array,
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
  buf.set(configHash, 14);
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

function wotsReclaimDigits(configHash: Uint8Array, rand16: Uint8Array, reclaimDest: Uint8Array): Uint8Array {
  const buf = new Uint8Array(94);
  buf.set(TAG_REC, 0);
  buf.set(configHash, 14);
  buf.set(rand16, 46);
  buf.set(reclaimDest, 62);
  return digestToWotsDigits(sha256(buf));
}

function wotsSwapDigits(
  configHash: Uint8Array,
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
  buf.set(configHash, 14);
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

function isTapOf(p: { configHash: Uint8Array; leafIdx: number; proof: Uint8Array }): boolean {
  return p.configHash.length === 32 && p.leafIdx >= 0 && p.leafIdx < CARD_MAX_TAPS && p.proof.length === CARD_PROOF_LEN;
}

/** Verify one `0x0F CardPay` `896 B` WOTS+ + Depth-10 Merkle signature offline. */
export function verifyCardSig(params: {
  cardId: Uint8Array;
  /** `computeCardConfigHash` of the Card, also stored in its account. */
  configHash: Uint8Array;
  expectedRoot: Uint8Array;
  leafIdx: number;
  expirySlot: bigint;
  recipient: string | Uint8Array;
  /** As it was signed (`signTapPersisted`): the account that receives the fee, the bound payer, or left out. */
  relayer?: string | Uint8Array;
  amount: bigint;
  fee: bigint;
  flags: number;
  proof: Uint8Array;
}): boolean {
  if (!isTapOf(params)) {
    return false;
  }
  const rand16 = params.proof.subarray(0, 16);
  const digits = wotsMsgDigits(
    params.configHash,
    params.leafIdx,
    params.expirySlot,
    rand16,
    pubkeyBytes(params.recipient),
    pubkeyBytes(params.relayer ?? ZERO32),
    params.amount,
    params.fee,
    params.flags,
  );
  return verifyWotsTreeProof(params.cardId, params.expectedRoot, params.leafIdx, digits, params.proof);
}

/**
 * Domain-separated `dstAta` commitment for `0x12 CardSwap` with `CARD_FLAGS.RE_SHIELD (0x04)`.
 * Byte-identical to `compute_card_swap_reshield_dst` in `audren-stark-core`: binds the canonical
 * MASP vault ATA and every shielded note + dynamic recovery memo field into the WOTS+ signature.
 */
export function computeCardSwapReshieldDst(params: {
  dstAta: string | Uint8Array;
  epoch: number;
  ownerPk: Uint8Array;
  rho: Uint8Array;
  defiNonce: Uint8Array;
  viewTag: Uint8Array;
  mask16: Uint8Array;
}): Uint8Array {
  if (params.ownerPk.length !== 32 || params.rho.length !== 32) {
    throw new RangeError("ownerPk and rho must be 32 bytes");
  }
  if (params.defiNonce.length !== 12 || params.viewTag.length !== 3 || params.mask16.length !== 16) {
    throw new RangeError("defiNonce (12 B), viewTag (3 B), and mask16 (16 B) lengths invalid");
  }
  return sha256Slices(
    utf8("AUDR-CSWP-SHD|"),
    pubkeyBytes(params.dstAta),
    u32le(params.epoch),
    params.ownerPk,
    params.rho,
    params.defiNonce,
    params.viewTag,
    params.mask16,
  );
}

/** Verify one `0x12 CardSwap` `896 B` WOTS+ + Depth-10 Merkle signature offline. */
export function verifyCardSwapSig(params: {
  cardId: Uint8Array;
  /** `computeCardConfigHash` of the Card, also stored in its account. */
  configHash: Uint8Array;
  expectedRoot: Uint8Array;
  leafIdx: number;
  expirySlot: bigint;
  dstAta: string | Uint8Array;
  routerProg: string | Uint8Array;
  /** As it was signed (`signSwapPersisted`): the bound payer, or left out. */
  boundPayer?: string | Uint8Array;
  maxIn: bigint;
  minOut: bigint;
  flags: number;
  routerIxHash: Uint8Array;
  routerAccsHash: Uint8Array;
  proof: Uint8Array;
}): boolean {
  if (!isTapOf(params)) {
    return false;
  }
  const rand16 = params.proof.subarray(0, 16);
  const digits = wotsSwapDigits(
    params.configHash,
    params.leafIdx,
    params.expirySlot,
    rand16,
    pubkeyBytes(params.dstAta),
    pubkeyBytes(params.routerProg),
    pubkeyBytes(params.boundPayer ?? ZERO32),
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

/**
 * Compute the `32 B` `recovery_root` for a Spending Card: 561 SHA-256 calls (35 chain secrets, 35 chains
 * of 15 steps, one key hash), against 575,487 for the 1,024-leaf WOTS+ tree.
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
 * Finds the number and the keys of a Card account (`AUDRCRD2`) of this wallet, or `null` when it is not one of its Cards.
 *
 * Everything about a Card is public once it exists, so anyone can create a second one that repeats its id, hint and recovery
 * root with a signing root of their own, and would spend what is sent there. A match therefore means that every field, the
 * signing root included, is the one this seed derives.
 *
 * A foreign Card costs one hash. An own one takes about a second, in short slices that let other work run. Pass the same
 * `ownConfigHashes` for all accounts, and that second is spent once per Card, however many copies of it there are.
 */
export async function matchCardAccountToMasterSeed(
  masterSeed32: Uint8Array,
  parsedCard: {
    cardId: Uint8Array;
    wotsRoot: Uint8Array;
    recoveryRoot: Uint8Array;
    configHash: Uint8Array;
    hint: Uint8Array;
    assetKind: number;
    mintKey: string | Uint8Array;
    reclaimDest: string | Uint8Array;
    inactivitySlots: bigint;
  },
  scope: Pick<CardTerms, "programId" | "cluster">,
  /** Config hashes of Cards this seed derived before, by card id in hex. They are public values. */
  ownConfigHashes: Map<string, Uint8Array> = new Map(),
): Promise<{ cardNumber: bigint; cardSeed: Uint8Array; recoverySeed: Uint8Array; nonce32: Uint8Array } | null> {
  const cardNumber = openCardHint(masterSeed32, parsedCard.cardId, parsedCard.hint);
  if (cardNumber === null || !isCardAssetKind(parsedCard.assetKind)) return null;
  const terms: CardTerms = {
    programId: scope.programId,
    cluster: scope.cluster,
    assetKind: parsedCard.assetKind,
    mintKey: parsedCard.mintKey,
    reclaimDest: parsedCard.reclaimDest,
    inactivitySlots: parsedCard.inactivitySlots,
  };
  const seeds = deriveCardSeedsFromMaster(masterSeed32, cardNumber);
  const cardId = deriveCardId({ ...terms, ...seeds });
  if (!bytesEqual(cardId, parsedCard.cardId)) return null;
  const { wotsRoot, recoveryRoot, hint, configHash } = parsedCard;
  if (!bytesEqual(computeCardConfigHash({ ...terms, cardId, wotsRoot, recoveryRoot, hint }), configHash)) return null;

  const key = bytesToHex(cardId);
  let own = ownConfigHashes.get(key);
  if (!own) {
    own = computeCardConfigHash({
      ...terms,
      cardId,
      wotsRoot: await deriveCardRootInSlices(seeds.cardSeed, cardId),
      recoveryRoot: deriveCardRecoveryRoot(seeds.recoverySeed, cardId),
      hint: sealCardHint(masterSeed32, cardId, cardNumber),
    });
    ownConfigHashes.set(key, own);
  }
  return bytesEqual(own, configHash) ? { cardNumber, ...seeds } : null;
}

/** Verify deterministic `576 B` Cold-Seed Lost-Phone Recovery signature (`0x11 CardReclaim mode=0`). */
export function verifyCardReclaimSig(params: {
  cardId: Uint8Array;
  configHash: Uint8Array;
  expectedRecoveryRoot: Uint8Array;
  reclaimDest: string | Uint8Array;
  sig: Uint8Array;
}): boolean {
  if (params.sig.length !== CARD_RECLAIM_SIG_LEN || params.configHash.length !== 32) return false;
  const rand16 = params.sig.subarray(0, 16);
  const digits = wotsReclaimDigits(params.configHash, rand16, pubkeyBytes(params.reclaimDest));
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
 * The signer of one Card: 1,024 one-time tap keys (WOTS+) and one one-time recovery key.
 *
 * It is made from the wallet seed, the Card's number and its terms, and signs only for the Card these give. No method takes
 * an address: two signatures of one key over different Cards would let anyone forge a third. A tap index is saved with
 * `persistNextTap` before the signature exists, and is never used twice. `signReclaim` always gives the same bytes.
 */
export class PqSpendingCard {
  readonly cardNumber: bigint;
  readonly terms: Readonly<CardTerms>;
  readonly cardId: Uint8Array;
  readonly root: Uint8Array;
  readonly recoveryRoot: Uint8Array;
  readonly hint: Uint8Array;
  readonly configHash: Uint8Array;
  /** The Card's address (`CardAccount` PDA). */
  readonly address: string;
  private _nextTap: number;
  /** What signatures are made with and over. The public fields are copies, so changing one cannot redirect a one-time key. */
  private readonly own: { cardSeed: Uint8Array; recoverySeed: Uint8Array; cardId: Uint8Array; configHash: Uint8Array };
  private readonly tree: Uint8Array[];

  private constructor(masterSeed32: Uint8Array, cardNumber: bigint, terms: CardTerms, nextTap: number) {
    this.terms = Object.freeze({
      programId: terms.programId ?? DEFAULT_PROGRAM_ID,
      cluster: base58Encode(clusterId(terms.cluster)),
      assetKind: terms.assetKind,
      mintKey: base58Encode(canonicalCardMintBytes(terms.assetKind, terms.mintKey)),
      reclaimDest: base58Encode(pubkeyBytes(terms.reclaimDest)),
      inactivitySlots: terms.inactivitySlots,
    });
    const seeds = deriveCardSeedsFromMaster(masterSeed32, cardNumber);
    const cardId = deriveCardId({ ...this.terms, ...seeds });
    this.tree = buildTapTree(seeds.cardSeed, cardId);
    this.cardNumber = cardNumber;
    this.root = this.tree[1].slice();
    this.recoveryRoot = deriveCardRecoveryRoot(seeds.recoverySeed, cardId);
    this.hint = sealCardHint(masterSeed32, cardId, cardNumber);
    const configHash = computeCardConfigHash({
      ...this.terms,
      cardId,
      wotsRoot: this.root,
      recoveryRoot: this.recoveryRoot,
      hint: this.hint,
    });
    this.own = { cardSeed: seeds.cardSeed, recoverySeed: seeds.recoverySeed, cardId, configHash };
    this.cardId = cardId.slice();
    this.configHash = configHash.slice();
    this.address = deriveCardPda(this.terms.programId!, cardId, configHash).address;
    this._nextTap = nextTap;
  }

  /** Builds the signer of Card `cardNumber`. Takes about a second: it computes all 1,024 tap keys. */
  static fromSeed(params: {
    masterSeed: Uint8Array;
    /** `randomCardNumber()` for a new Card. */
    cardNumber: bigint;
    terms: CardTerms;
    /** First tap index that was never signed, from your own store and the Card account (`selectNextSafeCardTap`). */
    nextTap?: number;
  }): PqSpendingCard {
    const nextTap = params.nextTap ?? 0;
    if (!Number.isInteger(nextTap) || nextTap < 0 || nextTap > CARD_MAX_TAPS) {
      throw new RangeError(`nextTap must be 0..=${CARD_MAX_TAPS}`);
    }
    return new PqSpendingCard(params.masterSeed, params.cardNumber, params.terms, nextTap);
  }

  get nextTap(): number {
    return this._nextTap;
  }

  /**
   * Advance `nextTap` monotonically (`max(local, chain)`, never down): tap keys below `minNextTap` are used up elsewhere.
   * Do NOT call it (or `DiscoveredSpendingCard.openSigner()`) from inside `persistNextTap`; `signTapPersisted` and
   * `signSwapPersisted` advance `nextTap` themselves once `persistNextTap` resolves.
   */
  advanceMinTap(minNextTap: number): void {
    if (minNextTap > this._nextTap) this._nextTap = minNextTap;
  }

  private computeProofForDigits(leafIdx: number, rand16: Uint8Array, digits: Uint8Array): Uint8Array {
    const { cardSeed, cardId } = this.own;
    const proof = new Uint8Array(CARD_PROOF_LEN);
    proof.set(rand16, 0);
    for (let ch = 0; ch < WOTS_CHAINS; ch++) {
      let cur = chainSecret(cardSeed, cardId, leafIdx, ch);
      for (let s = 0; s < digits[ch]; s++) {
        cur = wotsStep(cardId, leafIdx, ch, s, cur);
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

  private _signQueue: Promise<unknown> = Promise.resolve();

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this._signQueue.then(fn, fn);
    this._signQueue = next.catch(() => {});
    return next;
  }

  /** Takes one tap key out of use for good: saved by the caller first, then counted here. Returns its index. */
  private async reserveTap(
    wanted: number | undefined,
    persistNextTap: (newNextTap: number) => void | Promise<void>,
  ): Promise<number> {
    for (let attempt = 0; attempt <= MAX_SIGN_FLOOR_RETRIES; attempt++) {
      const leafIdx = wanted ?? this._nextTap;
      if (!Number.isInteger(leafIdx) || leafIdx < this._nextTap || leafIdx >= CARD_MAX_TAPS) {
        throw new Error(`Card tap index ${leafIdx} already used or exhausted (nextTap=${this._nextTap})`);
      }
      await persistNextTap(leafIdx + 1);
      // An `advanceMinTap(k)` with `k > leafIdx` that ran in the meantime means this key may be used up on-chain already.
      if (this._nextTap <= leafIdx) {
        this._nextTap = leafIdx + 1;
        return leafIdx;
      }
      if (wanted !== undefined) {
        throw new Error(
          `Card tap index ${leafIdx} was superseded by a newer floor (nextTap=${this._nextTap}) during persistence`,
        );
      }
    }
    throw new Error(
      `Card tap floor advanced repeatedly during persistence (nextTap=${this._nextTap}); do not call advanceMinTap() inside persistNextTap and retry signing.`,
    );
  }

  /**
   * Signs a payment (`0x0F CardPay`), the same one always alike. `persistNextTap` must have saved the new counter for good
   * when it resolves. A payment that the program would refuse whatever happens is refused here, before it uses up a tap.
   */
  signTapPersisted(params: {
    leafIdx?: number;
    recipient: string | Uint8Array;
    /**
     * Whom the signature names besides the recipient. With a fee: the account that receives it (`feeDest` of the gateway's
     * quote; for a token card a token account, not the gateway's wallet). Without a fee and with `CARD_FLAGS.BIND_PAYER`: the
     * payer, and nobody else can then send the payment. Otherwise leave it out: anyone may send the payment.
     */
    relayer?: string | Uint8Array;
    amount: bigint;
    fee: bigint;
    /** `CARD_FLAGS.CLOSE_CARD`, `CARD_FLAGS.BIND_PAYER` (only without a fee), both, or `0`. */
    flags: number;
    expirySlot: bigint;
    persistNextTap: (newNextTap: number) => void | Promise<void>;
  }): Promise<{ leafIdx: number; proof: Uint8Array }> {
    return this.runSerialized(async () => {
      // Everything is checked before a tap key is taken out of use.
      const { amount, fee, flags, expirySlot } = params;
      const recipient = pubkeyBytes(params.recipient);
      const relayer = pubkeyBytes(params.relayer ?? ZERO32);
      checkCardPayment({ flags, amount, fee });
      if (isZero(recipient)) throw new RangeError("recipient is missing: the account that gets the money. Nothing was signed.");
      if (fee > 0n && isZero(relayer)) {
        throw new RangeError("relayer is missing: with a fee it is the account that receives the fee, `feeDest` of the gateway's quote. Nothing was signed.");
      }
      if (fee === 0n) checkBoundPayer("relayer", relayer, flags);
      const own = [this.address, cardAtaPda(this.terms.programId!, this.address).address];
      if ((amount > 0n && own.includes(base58Encode(recipient))) || (fee > 0n && own.includes(base58Encode(relayer)))) {
        throw new RangeError("A card cannot pay the card itself. Pass the account of the person who gets the money. Nothing was signed.");
      }
      if (expirySlot < 0n || expirySlot > MAX_U64) {
        throw new RangeError("Card tap expirySlot must be a valid u64");
      }

      const { cardSeed, cardId, configHash } = this.own;
      const leafIdx = await this.reserveTap(params.leafIdx, params.persistNextTap);
      const r16 = deriveCardTapRand16(cardSeed, cardId, configHash, leafIdx, expirySlot, recipient, relayer, amount, fee, flags);
      const digits = wotsMsgDigits(configHash, leafIdx, expirySlot, r16, recipient, relayer, amount, fee, flags);
      return { leafIdx, proof: this.computeProofForDigits(leafIdx, r16, digits) };
    });
  }

  /**
   * Signs a swap (`0x12 CardSwap`), the same one always alike. `persistNextTap` must have saved the new counter for good when
   * it resolves. A swap that the program would refuse whatever happens is refused here, before it uses up a tap.
   */
  signSwapPersisted(params: {
    leafIdx?: number;
    /** The token account that gets the output. With `CARD_FLAGS.RE_SHIELD`: what `computeCardSwapReshieldDst` returns. */
    dstAta: string | Uint8Array;
    routerProg: string | Uint8Array;
    /** With `CARD_FLAGS.BIND_PAYER`: the payer, and nobody else can then send the swap. Otherwise leave it out. */
    boundPayer?: string | Uint8Array;
    maxIn: bigint;
    minOut: bigint;
    flags: number;
    expirySlot: bigint;
    routerIxHash: Uint8Array;
    routerAccsHash: Uint8Array;
    persistNextTap: (newNextTap: number) => void | Promise<void>;
  }): Promise<{ leafIdx: number; proof: Uint8Array }> {
    return this.runSerialized(async () => {
      // Everything is checked before a tap key is taken out of use.
      const { maxIn, minOut, flags, expirySlot } = params;
      const dstAta = pubkeyBytes(params.dstAta);
      const routerProg = pubkeyBytes(params.routerProg);
      const boundPayer = pubkeyBytes(params.boundPayer ?? ZERO32);
      const routerIxHash = params.routerIxHash.slice();
      const routerAccsHash = params.routerAccsHash.slice();
      const programId = this.terms.programId!;
      const swap = { programId, cardAta: cardAtaPda(programId, this.address).address, routerProg: base58Encode(routerProg), dstAta: base58Encode(dstAta) };
      checkCardSwap({ ...swap, flags, maxIn, minOut });
      if (this.terms.assetKind === ASSET_KIND.NATIVE_SOL) {
        throw new RangeError("A SOL card cannot swap; only a card that holds a token can. Nothing was signed.");
      }
      checkBoundPayer("boundPayer", boundPayer, flags);
      if (expirySlot < 0n || expirySlot > MAX_U64) {
        throw new RangeError("Card swap expirySlot must be a valid u64");
      }
      if (routerIxHash.length !== 32 || routerAccsHash.length !== 32) {
        throw new RangeError("routerIxHash and routerAccsHash must be 32 bytes");
      }

      const { cardSeed, cardId, configHash } = this.own;
      const leafIdx = await this.reserveTap(params.leafIdx, params.persistNextTap);
      const r16 = deriveCardSwapRand16(
        cardSeed, cardId, configHash, leafIdx, expirySlot, dstAta, routerProg, boundPayer, maxIn, minOut, flags, routerIxHash, routerAccsHash,
      );
      const digits = wotsSwapDigits(
        configHash,
        leafIdx,
        expirySlot,
        r16,
        dstAta,
        routerProg,
        boundPayer,
        maxIn,
        minOut,
        flags,
        routerIxHash,
        routerAccsHash,
      );
      return { leafIdx, proof: this.computeProofForDigits(leafIdx, r16, digits) };
    });
  }

  /**
   * Signs the return of everything on this Card to its own `reclaimDest` (`0x11 CardReclaim` mode 0, 576 bytes). The recovery
   * key can sign one message only, and this is the only message it ever signs, on every device that holds the seed.
   */
  signReclaim(): Uint8Array {
    const { recoverySeed, cardId, configHash } = this.own;
    return signColdReclaim(recoverySeed, cardId, configHash, pubkeyBytes(this.terms.reclaimDest));
  }
}

function isZero(key: Uint8Array): boolean {
  return key.every((b) => b === 0);
}

/** The program puts the payer into the message when `BIND_PAYER` is set, and zeros otherwise. */
function checkBoundPayer(name: string, key: Uint8Array, flags: number): void {
  const binds = (flags & CARD_FLAGS.BIND_PAYER) !== 0;
  if (binds && isZero(key)) throw new RangeError(`${name} is missing: CARD_FLAGS.BIND_PAYER needs the payer of the transaction. Nothing was signed.`);
  if (!binds && !isZero(key)) {
    throw new RangeError(`${name} names a payer, but the flags do not bind one. Set CARD_FLAGS.BIND_PAYER, or leave out ${name} so that anyone can send it. Nothing was signed.`);
  }
}

function buildTapTree(cardSeed: Uint8Array, cardId: Uint8Array): Uint8Array[] {
  const steps = tapTreeSteps(cardSeed, cardId);
  for (;;) {
    const step = steps.next();
    if (step.done) return step.value;
  }
}

async function deriveCardRootInSlices(cardSeed: Uint8Array, cardId: Uint8Array): Promise<Uint8Array> {
  const slice = new TimeSlice();
  const steps = tapTreeSteps(cardSeed, cardId);
  for (;;) {
    const step = steps.next();
    if (step.done) return step.value[1];
    if (slice.isOver()) await slice.next();
  }
}

/** Merkle tree over all tap keys (root at index 1), one key per step. */
function* tapTreeSteps(cardSeed: Uint8Array, cardId: Uint8Array): Generator<void, Uint8Array[]> {
  const n = CARD_MAX_TAPS;
  const tree: Uint8Array[] = new Array(2 * n);
  const pkFlat = new Uint8Array(WOTS_SIG_LEN);
  for (let leaf = 0; leaf < n; leaf++) {
    for (let ch = 0; ch < WOTS_CHAINS; ch++) {
      let cur = chainSecret(cardSeed, cardId, leaf, ch);
      for (let s = 0; s < 15; s++) {
        cur = wotsStep(cardId, leaf, ch, s, cur);
      }
      pkFlat.set(cur, ch * WOTS_N);
    }
    tree[n + leaf] = hashWotsPk(cardId, leaf, pkFlat);
    yield;
  }
  for (let lvl = 0; lvl < CARD_TREE_HEIGHT; lvl++) {
    const nodes = 1 << (CARD_TREE_HEIGHT - 1 - lvl);
    for (let pos = 0; pos < nodes; pos++) {
      const dst = nodes + pos;
      tree[dst] = hashCardNode(cardId, lvl, pos, tree[dst * 2], tree[dst * 2 + 1]);
    }
  }
  return tree;
}

/** Not exported: it signs for whatever `configHash` it gets, and the recovery key is a one-time key. */
function signColdReclaim(
  recoverySeed: Uint8Array,
  cardId: Uint8Array,
  configHash: Uint8Array,
  reclaimDest: Uint8Array,
): Uint8Array {
  const rand16 = sha256Slices(utf8("AUDR-REC-R16||"), recoverySeed, cardId, configHash, reclaimDest).subarray(0, 16);
  const digits = wotsReclaimDigits(configHash, rand16, reclaimDest);
  const sig = new Uint8Array(CARD_RECLAIM_SIG_LEN);
  sig.set(rand16, 0);
  for (let ch = 0; ch < WOTS_CHAINS; ch++) {
    let cur = chainSecret(recoverySeed, cardId, REC_LEAF_DOMAIN, ch);
    for (let s = 0; s < digits[ch]; s++) {
      cur = wotsStep(cardId, REC_LEAF_DOMAIN, ch, s, cur);
    }
    sig.set(cur, 16 + ch * WOTS_N);
  }
  return sig;
}

/**
 * Deterministic `rand16` of a `0x0F CardPay` signature: the first 16 bytes of
 * `SHA256("AUDR-TAP-R16||" ‖ cardSeed ‖ cardId ‖ configHash ‖ leafIdx_le16 ‖ expirySlot_le64 ‖ recipient ‖
 * relayer ‖ amount_le64 ‖ fee_le64 ‖ flags)`. Byte-identical to `derive_card_tap_rand16` in the Rust client.
 *
 * Signing the exact same payment parameters again yields the identical signature, so an exact retry never
 * produces two distinct signatures on one leaf. Signing ANY different payment on the same leaf still reuses
 * a WOTS+ one-time signature; each active Spending Card therefore requires exclusive single-device durable
 * tap state (`persistNextTap` + origin-wide lock), while recovered or multi-device wallets reclaim via
 * stateless `0x11 CardReclaim mode=0` and open a fresh card.
 */
export function deriveCardTapRand16(
  cardSeed: Uint8Array,
  cardId: Uint8Array,
  configHash: Uint8Array,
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
    configHash,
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
 * `SHA256("AUDR-SWP-R16||" ‖ cardSeed ‖ cardId ‖ configHash ‖ leafIdx_le16 ‖ expirySlot_le64 ‖ dstAta ‖
 * routerProg ‖ boundPayer ‖ maxIn_le64 ‖ minOut_le64 ‖ flags ‖ routerIxHash ‖ routerAccsHash)`.
 * Byte-identical to `derive_card_swap_rand16` in the Rust client.
 */
export function deriveCardSwapRand16(
  cardSeed: Uint8Array,
  cardId: Uint8Array,
  configHash: Uint8Array,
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
    configHash,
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
