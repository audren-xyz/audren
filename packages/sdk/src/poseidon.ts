/**
 * Pure TypeScript HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`)
 * permutation & `H(a, b, c) = Perm(a, b, c)[0] + a` compression over BLS12-381 `Fr`, plus
 * canonical Audren v2 note, bundle, nullifier, and height-26 Regular Redundant Binary Forest math.
 *
 * Zero WASM required — runs natively in Node.js, Browsers, and Cloudflare Workers.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  ASSET_ID_DOMAIN,
  BLS12_381_FR_MODULUS,
  DOMAIN_DEP_PRE,
  DOMAIN_DUMMY_NF,
  DOMAIN_EFF_BLIND,
  DOMAIN_EX_NORFD,
  DOMAIN_EX_OUT,
  DOMAIN_EX_PRE,
  DOMAIN_EX_RFD,
  DOMAIN_EX_WITHRFD,
  DOMAIN_EXEC_BUNDLE,
  DOMAIN_NF,
  DOMAIN_NF_INNER,
  DOMAIN_NK,
  DOMAIN_NODE,
  DOMAIN_NOTE,
  DOMAIN_PAIR,
  DOMAIN_PAIR_NF,
  DOMAIN_PK,
  DOMAIN_RHO,
  DOMAIN_STEALTH,
  DOMAIN_TRIPLE,
  FOREST_HEIGHT,
  FOREST_PATH_STEPS,
  MAX_BUNDLES,
  SUBROOT_CHUNK_LEVELS,
  TOTAL_PEAKS,
} from './constants.js';
import {
  POSEIDON2_BLS12_T3_FULL_ROUNDS,
  POSEIDON2_BLS12_T3_MAT_DIAG_M1,
  POSEIDON2_BLS12_T3_PARTIAL_ROUNDS,
  POSEIDON2_BLS12_T3_RC,
} from './poseidon-constants.js';

const utf8Encoder = new TextEncoder();
const ASSET_ID_DOMAIN_BYTES = utf8Encoder.encode(ASSET_ID_DOMAIN);
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const MASK_254 = (1n << 254n) - 1n;

export function modFr(x: bigint): bigint {
  if (typeof x !== 'bigint') {
    throw new RangeError(`Expected bigint field element, got ${typeof x}`);
  }
  const r = x % BLS12_381_FR_MODULUS;
  return r >= 0n ? r : r + BLS12_381_FR_MODULUS;
}

export function isCanonicalFr(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) return false;
  return bytesToBigIntBe(bytes) < BLS12_381_FR_MODULUS;
}

export function bytesToBigIntBe(bytes: Uint8Array): bigint {
  if (!(bytes instanceof Uint8Array)) {
    throw new RangeError(`Expected Uint8Array, got ${String(bytes)}`);
  }
  let acc = 0n;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc = (acc << 8n) | BigInt(bytes[i]!);
  }
  return acc;
}

export function frToBeBytes(v: bigint): Uint8Array {
  let x = modFr(v);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

export function frFromBeBytesStrict(bytes: Uint8Array): bigint {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) {
    throw new RangeError(
      `Expected 32-byte BLS12-381 Fr Uint8Array, got ${bytes instanceof Uint8Array ? bytes.byteLength : String(bytes)}`,
    );
  }
  const v = bytesToBigIntBe(bytes);
  if (v >= BLS12_381_FR_MODULUS) {
    throw new RangeError('Non-canonical BLS12-381 scalar field element (>= r)');
  }
  return v;
}

/** Mask top 2 bits of a 32-byte digest (`bytes[0] &= 0x3f`) so it is strictly `< r` (254 bits). */
export function maskToFrBe(bytes: Uint8Array): Uint8Array {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== 32) {
    throw new RangeError(
      `Expected 32-byte Uint8Array, got ${bytes instanceof Uint8Array ? bytes.byteLength : String(bytes)}`,
    );
  }
  const out = new Uint8Array(32);
  out.set(bytes);
  out[0] = out[0]! & 0x3f;
  return out;
}

export function bytes32ToFrMasked(bytes: Uint8Array): bigint {
  return bytesToBigIntBe(maskToFrBe(bytes)) & MASK_254;
}

function addFr(a: bigint, b: bigint): bigint {
  const s = a + b;
  return s >= BLS12_381_FR_MODULUS ? s - BLS12_381_FR_MODULUS : s;
}

function mulFr(a: bigint, b: bigint): bigint {
  return (a * b) % BLS12_381_FR_MODULUS;
}

function sbox5(x: bigint): bigint {
  const x2 = (x * x) % BLS12_381_FR_MODULUS;
  const x4 = (x2 * x2) % BLS12_381_FR_MODULUS;
  return (x4 * x) % BLS12_381_FR_MODULUS;
}

/**
 * Exact HorizenLabs `POSEIDON2_BLS_3_PARAMS` (`t = 3`, `d = 5`, `R_F = 8`, `R_P = 56`) permutation
 * matching `crates/audren-core::poseidon2` and `crates/audren-circuits::poseidon` bit-for-bit.
 */
export function poseidon2PermT3(a: bigint, b: bigint, c: bigint): [bigint, bigint, bigint] {
  let s0 = modFr(a);
  let s1 = modFr(b);
  let s2 = modFr(c);

  const d0 = POSEIDON2_BLS12_T3_MAT_DIAG_M1[0];
  const d1 = POSEIDON2_BLS12_T3_MAT_DIAG_M1[1];
  const d2 = POSEIDON2_BLS12_T3_MAT_DIAG_M1[2];

  // Initial external linear layer M_E (circ(2, 1, 1)): s_i <- s_i + sum
  {
    const sum = addFr(addFr(s0, s1), s2);
    s0 = addFr(s0, sum);
    s1 = addFr(s1, sum);
    s2 = addFr(s2, sum);
  }

  const halfF = POSEIDON2_BLS12_T3_FULL_ROUNDS >>> 1;
  let r = 0;

  // First 4 external (full) rounds
  for (let i = 0; i < halfF; i++, r++) {
    s0 = sbox5(addFr(s0, POSEIDON2_BLS12_T3_RC[r * 3]!));
    s1 = sbox5(addFr(s1, POSEIDON2_BLS12_T3_RC[r * 3 + 1]!));
    s2 = sbox5(addFr(s2, POSEIDON2_BLS12_T3_RC[r * 3 + 2]!));
    const sum = addFr(addFr(s0, s1), s2);
    s0 = addFr(s0, sum);
    s1 = addFr(s1, sum);
    s2 = addFr(s2, sum);
  }

  // 56 internal (partial) rounds
  for (let i = 0; i < POSEIDON2_BLS12_T3_PARTIAL_ROUNDS; i++, r++) {
    s0 = sbox5(addFr(s0, POSEIDON2_BLS12_T3_RC[r * 3]!));
    const sum = addFr(addFr(s0, s1), s2);
    s0 = addFr(mulFr(s0, d0), sum);
    s1 = addFr(mulFr(s1, d1), sum);
    s2 = addFr(mulFr(s2, d2), sum);
  }

  // Final 4 external (full) rounds
  for (let i = 0; i < halfF; i++, r++) {
    s0 = sbox5(addFr(s0, POSEIDON2_BLS12_T3_RC[r * 3]!));
    s1 = sbox5(addFr(s1, POSEIDON2_BLS12_T3_RC[r * 3 + 1]!));
    s2 = sbox5(addFr(s2, POSEIDON2_BLS12_T3_RC[r * 3 + 2]!));
    const sum = addFr(addFr(s0, s1), s2);
    s0 = addFr(s0, sum);
    s1 = addFr(s1, sum);
    s2 = addFr(s2, sum);
  }

  return [s0, s1, s2];
}

/** Standard Poseidon2 feed-forward 3-to-1 compression `H(a, b, c) = Perm(a, b, c)[0] + a`. */
export function poseidon2Hash3(a: bigint, b: bigint, c: bigint): bigint {
  const aMod = modFr(a);
  const [p0] = poseidon2PermT3(aMod, b, c);
  return addFr(p0, aMod);
}

/** `asset_id = mask_to_fr_be(SHA-256("audren/pq1/asset" || mint_32))`. */
export function deriveAssetId(mintBytes: Uint8Array): bigint {
  if (!(mintBytes instanceof Uint8Array) || mintBytes.byteLength !== 32) {
    throw new RangeError(
      `mintBytes must be a 32-byte Uint8Array, got ${mintBytes instanceof Uint8Array ? mintBytes.byteLength : String(mintBytes)}`,
    );
  }
  const preimage = new Uint8Array(ASSET_ID_DOMAIN_BYTES.byteLength + 32);
  preimage.set(ASSET_ID_DOMAIN_BYTES, 0);
  preimage.set(mintBytes, ASSET_ID_DOMAIN_BYTES.byteLength);
  return bytes32ToFrMasked(sha256(preimage));
}

export function deriveAssetIdBytes(mintBytes: Uint8Array): Uint8Array {
  return frToBeBytes(deriveAssetId(mintBytes));
}

export function deriveSpendPk(spendSk: bigint): bigint {
  return poseidon2Hash3(spendSk, 0n, DOMAIN_PK);
}

export function deriveNullifierKey(spendSk: bigint): bigint {
  return poseidon2Hash3(spendSk, 0n, DOMAIN_NK);
}

export function deriveStealthOwner(spendPk: bigint, tweak: bigint): bigint {
  return poseidon2Hash3(spendPk, tweak, DOMAIN_STEALTH);
}

export function computeDepositUserPre(stealthOwner: bigint, blinding: bigint): bigint {
  return poseidon2Hash3(stealthOwner, blinding, DOMAIN_DEP_PRE);
}

/**
 * Separate-slot multi-asset note commitment (immune to amount+blinding cancellation):
 * `pre = Perm(stealthOwner, assetId, DOMAIN_NOTE)`
 * `cm  = Perm(pre[0] + amount, pre[1] + blinding, pre[2])[0]`.
 */
export function computeNoteCommitment(
  stealthOwner: bigint,
  assetId: bigint,
  amount: bigint,
  blinding: bigint,
): bigint {
  if (amount < 0n || amount > U64_MAX) {
    throw new RangeError(`amount must be u64, got ${String(amount)}`);
  }
  const [p0, p1, p2] = poseidon2PermT3(stealthOwner, assetId, DOMAIN_NOTE);
  const [out0] = poseidon2PermT3(addFr(p0, modFr(amount)), addFr(p1, modFr(blinding)), p2);
  return out0;
}

export function packDepositAmtPos(amount: bigint, bundleIndex: bigint): bigint {
  if (amount < 0n || amount > U64_MAX || bundleIndex < 0n || bundleIndex > U64_MAX) {
    throw new RangeError('packDepositAmtPos expects u64 bigints');
  }
  return amount + (bundleIndex << 64n) + (0xd1n << 128n);
}

export function computeDepositBundle(
  userPre: bigint,
  assetId: bigint,
  amount: bigint,
  bundleIndex: bigint,
): bigint {
  return poseidon2Hash3(userPre, assetId, packDepositAmtPos(amount, bundleIndex));
}

export function computeRho(producerNf0: bigint, slot: number): bigint {
  return poseidon2Hash3(producerNf0, BigInt(slot), DOMAIN_RHO);
}

/**
 * Zcash-style unique output blinding for `Transact` / `ExecViaEscrow` change slot `j ∈ {0, 1, 2}`:
 * `rho_j = P2(nf0, j, DOMAIN_RHO)`
 * `eff_blind_j = P2(blinding_j, rho_j, DOMAIN_EFF_BLIND)`.
 */
export function computeTransactEffBlinding(
  producerNf0: bigint,
  slot: number,
  baseBlinding: bigint,
): bigint {
  const rho = computeRho(producerNf0, slot);
  return poseidon2Hash3(baseBlinding, rho, DOMAIN_EFF_BLIND);
}

export function computePair01(cm0: bigint, cm1: bigint): bigint {
  return poseidon2Hash3(cm0, cm1, DOMAIN_PAIR);
}

export function computePair01Nf(cm0: bigint, cm1: bigint, producerNf0: bigint): bigint {
  return poseidon2Hash3(computePair01(cm0, cm1), producerNf0, DOMAIN_PAIR_NF);
}

export function computeTransactBundle(
  cm0: bigint,
  cm1: bigint,
  cm2: bigint,
  producerNf0: bigint,
): bigint {
  return poseidon2Hash3(computePair01Nf(cm0, cm1, producerNf0), cm2, DOMAIN_TRIPLE);
}

export function computeExecOutPre(
  outStealthOwner: bigint,
  outAssetId: bigint,
  outBlinding: bigint,
): bigint {
  const base = poseidon2Hash3(outStealthOwner, outAssetId, DOMAIN_EX_PRE);
  return poseidon2Hash3(base, outBlinding, DOMAIN_EX_OUT);
}

export function computeExecRfdPre(
  outStealthOwner: bigint,
  inAssetId: bigint,
  rfdBlinding: bigint,
): bigint {
  const base = poseidon2Hash3(outStealthOwner, inAssetId, DOMAIN_EX_PRE);
  return poseidon2Hash3(base, rfdBlinding, DOMAIN_EX_RFD);
}

export function computeExecPre(pair01Nf: bigint, outPre: bigint, rfdPre: bigint): bigint {
  const exNo = poseidon2Hash3(pair01Nf, outPre, DOMAIN_EX_NORFD);
  return poseidon2Hash3(exNo, rfdPre, DOMAIN_EX_WITHRFD);
}

export function packExecAmountsPos(
  actualOut: bigint,
  netRefund: bigint,
  bundleIndex: bigint,
): bigint {
  if (
    actualOut < 0n ||
    actualOut > U64_MAX ||
    netRefund < 0n ||
    netRefund > U64_MAX ||
    bundleIndex < 0n ||
    bundleIndex > U64_MAX
  ) {
    throw new RangeError('packExecAmountsPos expects u64 bigints');
  }
  return actualOut + (netRefund << 64n) + (bundleIndex << 128n);
}

export function computeExecBundle(
  execPre: bigint,
  actualOut: bigint,
  netRefund: bigint,
  bundleIndex: bigint,
): bigint {
  return poseidon2Hash3(
    execPre,
    packExecAmountsPos(actualOut, netRefund, bundleIndex),
    DOMAIN_EXEC_BUNDLE,
  );
}

export function computeRealNullifier(
  nk: bigint,
  bundleLeaf: bigint,
  slotInBundle: number,
): bigint {
  const inner = poseidon2Hash3(bundleLeaf, BigInt(slotInBundle), DOMAIN_NF_INNER);
  return poseidon2Hash3(nk, inner, DOMAIN_NF);
}

export function computeDummyNullifier(nk: bigint, dummyBlinding: bigint): bigint {
  return poseidon2Hash3(nk, dummyBlinding, DOMAIN_DUMMY_NF);
}

export function packU64Pair(lo: bigint, hi: bigint): bigint {
  if (lo < 0n || lo > U64_MAX || hi < 0n || hi > U64_MAX) {
    throw new RangeError('packU64Pair expects u64 bigints');
  }
  return lo + (hi << 64n);
}

/**
 * Pack `(publicAmountOut, relayerFeeAmount, isExecMode)` into one BLS12-381 `Fr`:
 * `publicAmountOut + (relayerFeeAmount << 64) + (isExecMode ? 1 << 128 : 0)`.
 */
export function packPublicAmountsMode(
  publicAmountOut: bigint,
  relayerFeeAmount: bigint,
  isExecMode: boolean,
): bigint {
  if (publicAmountOut < 0n || publicAmountOut > U64_MAX) {
    throw new RangeError(`publicAmountOut must be u64, got ${String(publicAmountOut)}`);
  }
  if (relayerFeeAmount < 0n || relayerFeeAmount > U64_MAX) {
    throw new RangeError(`relayerFeeAmount must be u64, got ${String(relayerFeeAmount)}`);
  }
  return publicAmountOut + (relayerFeeAmount << 64n) + (isExecMode ? 1n << 128n : 0n);
}

export function poseidon2Node(left: bigint, right: bigint): bigint {
  return poseidon2Hash3(left, right, DOMAIN_NODE);
}

/** Compute the height-8 binary Merkle root & 8 sibling hashes for a 256-bundle sealed chunk. */
export function computeBinaryChunk256RootAndSiblings(
  leaves256: readonly bigint[],
  targetOffset: number,
): { root: bigint; siblings: bigint[] } {
  if (leaves256.length !== 256 || targetOffset < 0 || targetOffset >= 256) {
    throw new RangeError('Expected 256 leaves and targetOffset in 0..255');
  }
  let layer = leaves256.slice();
  let idx = targetOffset;
  const siblings: bigint[] = new Array<bigint>(SUBROOT_CHUNK_LEVELS);
  for (let level = 0; level < SUBROOT_CHUNK_LEVELS; level++) {
    siblings[level] = layer[idx ^ 1]!;
    const nextLen = layer.length >>> 1;
    const next = new Array<bigint>(nextLen);
    for (let i = 0; i < nextLen; i++) {
      next[i] = poseidon2Node(layer[i * 2]!, layer[i * 2 + 1]!);
    }
    layer = next;
    idx >>>= 1;
  }
  return { root: layer[0]!, siblings };
}

export interface ForestMerklePath {
  peakHeight: number;
  peakSlot: number;
  dirs: boolean[]; // length FOREST_PATH_STEPS = 25
  siblings: bigint[]; // length FOREST_PATH_STEPS = 25
}

export function forestPathPeakIndex(path: ForestMerklePath): number {
  return path.peakHeight * 2 + path.peakSlot;
}

export function verifyForestPathPeak(bundleLeaf: bigint, path: ForestMerklePath): bigint {
  let cur = modFr(bundleLeaf);
  for (let i = 0; i < path.peakHeight; i++) {
    cur = path.dirs[i]! ? poseidon2Node(path.siblings[i]!, cur) : poseidon2Node(cur, path.siblings[i]!);
  }
  return cur;
}

/**
 * In-memory Height-26 Regular Redundant Binary Forest matching `program/src/forest.rs` &
 * `crates/audren-circuits/src/merkle.rs` bit-for-bit.
 */
export class RedundantForest {
  readonly digits: Uint8Array = new Uint8Array(FOREST_HEIGHT);
  readonly peaks: bigint[] = new Array<bigint>(TOTAL_PEAKS).fill(0n);
  readonly leaves: bigint[] = [];
  readonly subroots: bigint[] = [];

  get count(): bigint {
    return BigInt(this.leaves.length);
  }

  append(leaf: bigint): bigint {
    if (this.count >= MAX_BUNDLES) {
      throw new Error('Forest full (MAX_BUNDLES reached)');
    }
    const lf = modFr(leaf);
    if (lf === 0n) {
      throw new RangeError('Bundle leaf must be non-zero');
    }

    // Regular Redundant Binary Counter (O(1) worst-case 1 merge per append):
    // Always clear the lowest height `h` where `digits[h] === 2`, matching `merkle.rs` & `forest.rs`.
    let mergeH = -1;
    for (let h = 0; h < FOREST_HEIGHT; h++) {
      if (this.digits[h] === 2) {
        mergeH = h;
        break;
      }
    }
    if (mergeH >= 0) {
      if (mergeH + 1 >= FOREST_HEIGHT) {
        throw new Error('Forest full (MAX_BUNDLES reached)');
      }
      const left = this.peaks[2 * mergeH]!;
      const right = this.peaks[2 * mergeH + 1]!;
      const merged = poseidon2Node(left, right);
      if (mergeH === 0) {
        const d1 = this.digits[1]!;
        if (d1 >= 2) throw new Error('corrupt forest digit invariant at h=1');
        this.peaks[0] = lf;
        this.peaks[1] = 0n;
        this.peaks[2 + d1] = merged;
        this.digits[0] = 1;
        this.digits[1] = d1 + 1;
      } else {
        const dNext = this.digits[mergeH + 1]!;
        const d0 = this.digits[0]!;
        if (dNext >= 2 || d0 >= 2) throw new Error('corrupt forest digit invariant');
        this.peaks[2 * mergeH] = 0n;
        this.peaks[2 * mergeH + 1] = 0n;
        this.peaks[2 * (mergeH + 1) + dNext] = merged;
        this.peaks[d0] = lf;
        this.digits[mergeH] = 0;
        this.digits[mergeH + 1] = dNext + 1;
        this.digits[0] = d0 + 1;
      }
      if (mergeH === 7) {
        this.subroots.push(merged);
      }
    } else {
      const d0 = this.digits[0]!;
      if (d0 >= 2) throw new Error('corrupt forest digit invariant at h=0');
      this.peaks[d0] = lf;
      this.digits[0] = d0 + 1;
    }

    const idx = BigInt(this.leaves.length);
    this.leaves.push(lf);
    return idx;
  }

  /** Reconstruct the exact 25-step Merkle path for `bundleIndex` against current peaks. */
  witness(bundleIndex: bigint | number): ForestMerklePath {
    const target = typeof bundleIndex === 'bigint' ? bundleIndex : BigInt(bundleIndex);
    const n = BigInt(this.leaves.length);
    if (target < 0n || target >= n) {
      throw new RangeError(`bundleIndex ${target} out of range (count=${n})`);
    }
    // Peaks are laid out oldest-first from highest height down to height 0, slot 0 then slot 1.
    let cursor = 0n;
    for (let h = FOREST_HEIGHT - 1; h >= 0; h--) {
      const d = this.digits[h]!;
      const span = 1n << BigInt(h);
      for (let slot = 0; slot < d; slot++) {
        if (target < cursor + span) {
          const offset = Number(target - cursor);
          const start = Number(cursor);
          const dirs = new Array<boolean>(FOREST_PATH_STEPS).fill(false);
          const siblings = new Array<bigint>(FOREST_PATH_STEPS).fill(0n);
          let layer = this.leaves.slice(start, start + Number(span));
          let idx = offset;
          for (let lvl = 0; lvl < h; lvl++) {
            dirs[lvl] = (idx & 1) === 1;
            siblings[lvl] = layer[idx ^ 1]!;
            const next = new Array<bigint>(layer.length >>> 1);
            for (let i = 0; i < next.length; i++) {
              next[i] = poseidon2Node(layer[i * 2]!, layer[i * 2 + 1]!);
            }
            layer = next;
            idx >>>= 1;
          }
          return { peakHeight: h, peakSlot: slot, dirs, siblings };
        }
        cursor += span;
      }
    }
    throw new Error('Failed to locate bundleIndex in RedundantForest peaks');
  }
}
