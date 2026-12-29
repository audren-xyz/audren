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
  DEFAULT_PROGRAM_ID,
  WOTS_CHAINS,
  WOTS_N,
  WOTS_SIG_LEN,
} from "./constants.js";
import {
  base58Encode,
  bytesEqual,
  bytesToHex,
  cardPda as deriveCardPda,
  pubkeyBytes,
  sha256Slices,
  u16le,
  u32le,
  u64le,
  utf8,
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
/** Bounded retries inside `signTapPersisted` / `signSwapPersisted` if `advanceMinTap` races with persistence. */
const MAX_SIGN_FLOOR_RETRIES = 4;

function canonicalCardMintBytes(assetKind: number, mintKey: string | Uint8Array): Uint8Array {
  return assetKind === 0 ? ZERO32 : pubkeyBytes(mintKey);
}

/**
 * Checks whether an on-chain `expectedCardId` matches the canonical `deriveCardId` for these inputs.
 * Returns the matched 32-byte `cardId`, or `null` if it does not match.
 */
export function matchesDerivedCardId(params: {
  cardSeed: Uint8Array;
  recoverySeed: Uint8Array;
  nonce32: Uint8Array;
  assetKind: number;
  mintKey: string | Uint8Array;
  reclaimDest: string | Uint8Array;
  inactivitySlots: bigint;
  expectedCardId: Uint8Array;
}): Uint8Array | null {
  const canonical = deriveCardId(params);
  return bytesEqual(canonical, params.expectedCardId) ? canonical : null;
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
    canonicalCardMintBytes(params.assetKind, params.mintKey),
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
    canonicalCardMintBytes(params.assetKind, params.mintKey),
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

/** The first card number of each cluster, and the first one past its last. */
const CLUSTER_CARD_NUMBERS = {
  "mainnet-beta": [0, 1_000_000],
  devnet: [1_000_000, 2_000_000],
  localnet: [2_000_000, Infinity],
} as const;

/**
 * Canonical `cardNonce` offset by cluster, so that one seed never opens the same card on two of them: `0` for Mainnet,
 * `1,000,000` for Devnet, `2,000,000` for a local validator.
 */
export function clusterCardNonceOffset(cluster: "mainnet-beta" | "devnet" | "localnet"): number {
  if (!Object.hasOwn(CLUSTER_CARD_NUMBERS, cluster)) {
    throw new RangeError(`Unknown cluster ${JSON.stringify(cluster)}: use "mainnet-beta", "devnet" or "localnet"`);
  }
  return CLUSTER_CARD_NUMBERS[cluster][0];
}

/**
 * Whether a card number belongs to `cluster`. A card signature does not name a cluster, and anyone can create a copy of
 * a card on another cluster from its public account. The number ranges are what keeps them apart: a wallet that only ever
 * opens a cluster's own numbers never signs, on one cluster, something that is valid for a card on another.
 */
export function isClusterCardNonce(effectiveCardNonce: number, cluster: "mainnet-beta" | "devnet" | "localnet"): boolean {
  if (!Number.isSafeInteger(effectiveCardNonce)) return false;
  return effectiveCardNonce >= clusterCardNonceOffset(cluster) && effectiveCardNonce < CLUSTER_CARD_NUMBERS[cluster][1];
}

/** Throws a `RangeError` when `isClusterCardNonce` is false. */
export function assertClusterCardNonce(effectiveCardNonce: number, cluster: "mainnet-beta" | "devnet" | "localnet"): void {
  if (isClusterCardNonce(effectiveCardNonce, cluster)) return;
  throw new RangeError(
    `Card number ${effectiveCardNonce} does not belong to ${cluster}: mainnet cards are numbered below 1000000, devnet cards ` +
      "from there to 1999999, and localnet cards from 2000000 up, because a signature made for one cluster is valid for a " +
      "copy of the card on another. Leave out nonceOffset and nonceOffsets to use this cluster's own numbers.",
  );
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
 * 100% Deterministic, Stateless-Safe Cold-Seed Lost-Phone Recovery (`0x11 CardReclaim mode=0`, `576 B`)
 * without building the 1,024-leaf WOTS+ tree.
 * Rebuilding from seed across any number of devices ALWAYS produces the exact same `576 B` signature.
 *
 * Low-level: this signs whatever address it is given. The recovery key is a ONE-TIME key and depends only on the
 * recovery seed and the card id, both of which a look-alike card shares with the real one, so two signatures for
 * different addresses let anyone forge a third. Only pass the address that this wallet's own roots and terms derive.
 * `DiscoveredSpendingCard.signColdReclaim()` and the `signReclaim` of a card from `AudrenWallet.deriveSpendingCard`
 * check that themselves.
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

export interface PrecomputedCardNonceSeed {
  effectiveCardNonce: number;
  displayCardNonce: number;
  nonceOffset: number;
  cardSeed: Uint8Array;
  recoverySeed: Uint8Array;
  nonce32: Uint8Array;
}

/** Card numbers a seed-only scan covers by default: #0 to #255 of each asset. */
export const CARD_NUMBERS = 256;

/**
 * Precompute `(cardSeed, recoverySeed, nonce32)` once per candidate nonce so batch card matching
 * runs only 1 SHA-256 (`deriveCardId`) per `(card, nonce)` instead of 4. With a `cluster`, a range must start at one of
 * that cluster's own numbers, also when `nonceOffsets` names it, and ends at the last of them.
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
  const count = Math.min(Math.max(1, Math.trunc(opts?.maxNonce ?? CARD_NUMBERS)), 4096);
  const offsets = opts?.nonceOffsets
    ? Array.from(new Set(opts.nonceOffsets))
    : [clusterCardNonceOffset(opts?.cluster ?? "mainnet-beta")];
  const out: PrecomputedCardNonceSeed[] = [];
  for (const nonceOffset of offsets) {
    for (let i = 0; i < count; i++) {
      const displayCardNonce = startNonce + i;
      const effectiveCardNonce = nonceOffset + displayCardNonce;
      if (opts?.cluster && !isClusterCardNonce(effectiveCardNonce, opts.cluster)) {
        if (i === 0) assertClusterCardNonce(effectiveCardNonce, opts.cluster);
        break;
      }
      const { cardSeed, recoverySeed, nonce32 } = deriveCardSeedsFromMaster(masterSeed32, effectiveCardNonce);
      out.push({ effectiveCardNonce, displayCardNonce, nonceOffset, cardSeed, recoverySeed, nonce32 });
    }
  }
  return out;
}

/**
 * Finds the card nonce for which `masterSeed32` derives an on-chain `CardAccount` (`AUDRCRD1`), for any asset,
 * `inactivitySlots` and `reclaimDest`, without building the card's WOTS+ tree. Pass `precomputedSeeds` from
 * `precomputeCardNonceSeeds(...)` when matching many accounts.
 *
 * A match proves that this seed derives the account's `cardId` and `recoveryRoot`, and that its `configHash` is
 * the hash of its own fields. It does not prove `wotsRoot`: `cardId` and `recoveryRoot` are public once a card
 * exists, so anyone can create a second card that carries them with a signing key of their own. Compare
 * `wotsRoot` with `PqSpendingCard.fromPersistedState(...).root` before sending the card any money and before signing
 * anything for it, a reclaim included.
 *
 * With a `cluster`, seeds of another cluster's card numbers match nothing.
 */
export function matchCardAccountToMasterSeed(
  masterSeed32: Uint8Array,
  parsedCard: {
    cardId: Uint8Array;
    wotsRoot: Uint8Array;
    recoveryRoot: Uint8Array;
    configHash: Uint8Array;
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
): PrecomputedCardNonceSeed | null {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const candidates = opts?.precomputedSeeds ?? precomputeCardNonceSeeds(masterSeed32, opts);
  const mintKeyBytes = parsedCard.assetKind === 0 ? ZERO32 : pubkeyBytes(parsedCard.mintKey);
  const reclaimDestBytes = pubkeyBytes(parsedCard.reclaimDest);

  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    if (opts?.cluster && !isClusterCardNonce(c.effectiveCardNonce, opts.cluster)) continue;
    const candId = matchesDerivedCardId({
      cardSeed: c.cardSeed,
      recoverySeed: c.recoverySeed,
      nonce32: c.nonce32,
      assetKind: parsedCard.assetKind,
      mintKey: mintKeyBytes,
      reclaimDest: reclaimDestBytes,
      inactivitySlots: parsedCard.inactivitySlots,
      expectedCardId: parsedCard.cardId,
    });
    if (!candId) continue;
    // `precomputedSeeds` is the caller's: a list made from another seed must not match that seed's cards.
    if (opts?.precomputedSeeds && !bytesEqual(deriveCardSeedsFromMaster(masterSeed32, c.effectiveCardNonce).cardSeed, c.cardSeed)) continue;
    const recRoot = deriveCardRecoveryRoot(c.recoverySeed, candId);
    if (!bytesEqual(recRoot, parsedCard.recoveryRoot)) continue;
    const configHash = computeCardConfigHash({
      assetKind: parsedCard.assetKind,
      mintKey: mintKeyBytes,
      wotsRoot: parsedCard.wotsRoot,
      recoveryRoot: recRoot,
      reclaimDest: reclaimDestBytes,
      inactivitySlots: parsedCard.inactivitySlots,
    });
    if (!bytesEqual(configHash, parsedCard.configHash)) return null;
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
  /** The address of the card this signer belongs to, once it knows it. */
  private cardAddress: string | null = null;
  /** The one card address and destination the one-time recovery key signs. */
  private reclaimTarget: string | null = null;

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
    return new PqSpendingCard(
      cardSeed32.slice(),
      recoverySeed32.slice(),
      cardId32.slice(),
      tree[1].slice(),
      deriveCardRecoveryRoot(recoverySeed32, cardId32),
      persistedNextTap,
      tree,
    );
  }

  get nextTap(): number {
    return this._nextTap;
  }

  /**
   * Ties this signer to the card opened with these terms: from here on it refuses to sign for any other card address,
   * and to reclaim to any other account. The address is derived from this signer's own keys, so a card that carries the
   * same id with somebody else's key is another address. Returns the address.
   */
  bindToCard(card: {
    programId?: string;
    assetKind: number;
    mintKey: string | Uint8Array;
    reclaimDest: string | Uint8Array;
    inactivitySlots: bigint;
  }): string {
    const configHash = computeCardConfigHash({ ...card, wotsRoot: this.root, recoveryRoot: this.recoveryRoot });
    const { address } = deriveCardPda(card.programId ?? DEFAULT_PROGRAM_ID, this.cardId, configHash);
    const target = reclaimTargetOf(address, card.reclaimDest);
    if ((this.cardAddress ?? address) !== address || (this.reclaimTarget ?? target) !== target) {
      throw new Error("This card signer already belongs to another card");
    }
    this.cardAddress = address;
    this.reclaimTarget = target;
    return address;
  }

  private assertOwnCard(cardPda: Uint8Array): void {
    if (this.cardAddress === null || base58Encode(cardPda) === this.cardAddress) return;
    throw new Error(
      `Nothing was signed: ${base58Encode(cardPda)} is not this card's address (${this.cardAddress}). ` +
        "A card with another signing key, other terms or another program has its own address.",
    );
  }

  /**
   * Advance `nextTap` monotonically (`max(local, chain)` — NEVER decreases!).
   * Calling `advanceMinTap(k)` signals that leaves `< k` are externally consumed / off-limits.
   * Do NOT call `advanceMinTap()` (or `DiscoveredSpendingCard.openSigner()`) from inside `persistNextTap`;
   * `signTapPersisted` / `signSwapPersisted` advance `nextTap` automatically once `persistNextTap` resolves.
   */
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
      // Validate ALL fixed-width arguments BEFORE reserving or persisting any tap index!
      const cardPda = pubkeyBytes(params.cardPda);
      const recipient = pubkeyBytes(params.recipient);
      const relayer = pubkeyBytes(params.relayer);
      this.assertOwnCard(cardPda);
      if (!Number.isInteger(params.flags) || params.flags < 0 || params.flags > 0xff) {
        throw new RangeError(`Card flags out of u8 range: ${params.flags}`);
      }
      if (
        params.amount < 0n ||
        params.amount > MAX_U64 ||
        params.fee < 0n ||
        params.fee > MAX_U64 ||
        params.amount + params.fee > MAX_U64
      ) {
        throw new RangeError("Card tap amount and fee must be valid u64 values whose sum does not overflow u64");
      }
      if (params.fee > 0n && (params.flags & 0x02) !== 0) {
        throw new RangeError("Card tap cannot combine CARD_FLAGS.BIND_PAYER (0x02) with fee > 0");
      }
      if (params.amount === 0n && params.fee === 0n && (params.flags & 0x01) === 0) {
        throw new RangeError("Non-closing Card tap requires amount > 0 or fee > 0");
      }
      if (params.expirySlot < 0n || params.expirySlot > MAX_U64) {
        throw new RangeError("Card tap expirySlot must be a valid u64");
      }
      if (params.rand16 !== undefined && params.rand16.length !== 16) {
        throw new RangeError("rand16 must be 16 bytes");
      }

      let leafIdx = -1;
      for (let attempt = 0; attempt <= MAX_SIGN_FLOOR_RETRIES; attempt++) {
        leafIdx = params.leafIdx ?? this._nextTap;
        if (!Number.isInteger(leafIdx) || leafIdx < this._nextTap || leafIdx >= CARD_MAX_TAPS) {
          throw new Error(`Card tap index ${leafIdx} already used or exhausted (nextTap=${this._nextTap})`);
        }
        const newNext = leafIdx + 1;
        await params.persistNextTap(newNext);
        // Any external `advanceMinTap(k)` with `k > leafIdx` while `persistNextTap` ran means leaf `leafIdx`
        // may already be consumed on-chain (`ERR_CARD_REPLAY`); never return it — retry up to the bound.
        if (this._nextTap > leafIdx) {
          if (params.leafIdx !== undefined) {
            throw new Error(
              `Card tap index ${leafIdx} was superseded by a newer floor (nextTap=${this._nextTap}) during persistence`,
            );
          }
          if (attempt === MAX_SIGN_FLOOR_RETRIES) {
            throw new Error(
              `Card tap floor advanced repeatedly during persistence (nextTap=${this._nextTap}); do not call advanceMinTap() inside persistNextTap and retry signing.`,
            );
          }
          continue;
        }
        this._nextTap = newNext;
        break;
      }

      const rand16 =
        params.rand16?.slice(0, 16) ??
        deriveCardTapRand16(
          this.cardSeed,
          this.cardId,
          cardPda,
          leafIdx,
          params.expirySlot,
          recipient,
          relayer,
          params.amount,
          params.fee,
          params.flags,
        );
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
      // Validate ALL fixed-width arguments BEFORE reserving or persisting any tap index!
      const cardPda = pubkeyBytes(params.cardPda);
      const dstAta = pubkeyBytes(params.dstAta);
      const routerProg = pubkeyBytes(params.routerProg);
      const boundPayer = pubkeyBytes(params.boundPayer);
      this.assertOwnCard(cardPda);
      if (!Number.isInteger(params.flags) || (params.flags & ~0x07) !== 0) {
        throw new RangeError(`Card swap flags out of supported bitmask (0x00..0x07): ${params.flags}`);
      }
      if (params.maxIn <= 0n || params.maxIn > MAX_U64 || params.minOut <= 0n || params.minOut > MAX_U64) {
        throw new RangeError("Card swap maxIn and minOut must be positive u64 values");
      }
      if (params.expirySlot < 0n || params.expirySlot > MAX_U64) {
        throw new RangeError("Card swap expirySlot must be a valid u64");
      }
      if (params.routerIxHash.length !== 32 || params.routerAccsHash.length !== 32) {
        throw new RangeError("routerIxHash and routerAccsHash must be 32 bytes");
      }
      if (params.rand16 !== undefined && params.rand16.length !== 16) {
        throw new RangeError("rand16 must be 16 bytes");
      }

      let leafIdx = -1;
      for (let attempt = 0; attempt <= MAX_SIGN_FLOOR_RETRIES; attempt++) {
        leafIdx = params.leafIdx ?? this._nextTap;
        if (!Number.isInteger(leafIdx) || leafIdx < this._nextTap || leafIdx >= CARD_MAX_TAPS) {
          throw new Error(`Card tap index ${leafIdx} already used or exhausted (nextTap=${this._nextTap})`);
        }
        const newNext = leafIdx + 1;
        await params.persistNextTap(newNext);
        // Any external `advanceMinTap(k)` with `k > leafIdx` while `persistNextTap` ran means leaf `leafIdx`
        // may already be consumed on-chain (`ERR_CARD_REPLAY`); never return it — retry up to the bound.
        if (this._nextTap > leafIdx) {
          if (params.leafIdx !== undefined) {
            throw new Error(
              `Card tap index ${leafIdx} was superseded by a newer floor (nextTap=${this._nextTap}) during persistence`,
            );
          }
          if (attempt === MAX_SIGN_FLOOR_RETRIES) {
            throw new Error(
              `Card tap floor advanced repeatedly during persistence (nextTap=${this._nextTap}); do not call advanceMinTap() inside persistNextTap and retry signing.`,
            );
          }
          continue;
        }
        this._nextTap = newNext;
        break;
      }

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
   *
   * The recovery key may sign one message only. A card from `AudrenWallet.deriveSpendingCard` or `openSigner` signs only
   * for its own address and `reclaimDest`; one built with `fromPersistedState` keeps to the first pair it signs for.
   */
  signReclaim(cardPda: string | Uint8Array, reclaimDest: string | Uint8Array): Uint8Array {
    this.assertOwnCard(pubkeyBytes(cardPda));
    const target = reclaimTargetOf(cardPda, reclaimDest);
    if ((this.reclaimTarget ?? target) !== target) {
      throw new Error(
        "Nothing was signed: the recovery key of a card is a one-time key, and this one belongs to another card address " +
          "or reclaim account. Reclaim the card to the reclaimDest it was opened with.",
      );
    }
    this.reclaimTarget = target;
    return signCardColdReclaim(this.recoverySeed, this.cardId, cardPda, reclaimDest);
  }
}

function reclaimTargetOf(cardPda: string | Uint8Array, reclaimDest: string | Uint8Array): string {
  return bytesToHex(pubkeyBytes(cardPda)) + bytesToHex(pubkeyBytes(reclaimDest));
}

/**
 * Deterministic `rand16` of a `0x0F CardPay` signature: the first 16 bytes of
 * `SHA256("AUDR-TAP-R16||" ‖ cardSeed ‖ cardId ‖ cardPda ‖ leafIdx_le16 ‖ expirySlot_le64 ‖ recipient ‖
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
